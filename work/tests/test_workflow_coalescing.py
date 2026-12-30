"""Tests for workflow DAG coalescing, container I/O cost modeling, and warm `/scratch` retention."""

from __future__ import annotations

import io
import json
import shutil
import sys
import threading
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import (
    DEFAULT_CONTAINER_IO_MB_S,
    AutoRoutingExecutor,
    BudgetExceededError,
    CloudRunPushExecutor,
    CloudRunTargetSpec,
    ContainerIoProfile,
    ContainerIoStats,
    DryRunPlanExecutor,
    EnvLock,
    EnvSpec,
    ExecutionStatus,
    File,
    GcsCasClient,
    IntegrityError,
    LocalStore,
    PlatformConfig,
    RunResult,
    RunSpec,
    StageRunRecord,
    SubgraphStepSpec,
    TargetSpec,
    build_cloudrun_job_spec,
    cli,
    estimate_container_overhead,
    execute_run_spec,
    load_platform_config,
    optimize_workflow_plan,
    parse_telemetry_container_io,
    resolve_container_io_profile,
    sync_telemetry_from_target,
    use_executor,
)
from work.config import EnvLockEntry
from work.hashing import sha256_bytes
from work.wire import SUBGRAPH_TARGET_REF, decode_spec_value


class _MemGcsTransport:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.uploads: list[tuple[str, str]] = []

    def _p(self, bucket: str, object_path: str) -> Path:
        return self.root / bucket / Path(*object_path.lstrip("/").split("/"))

    def exists(self, bucket: str, object_path: str) -> bool:
        return self._p(bucket, object_path).is_file()

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        p = self._p(bucket, object_path)
        return p.read_bytes() if p.is_file() else None

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        p = self._p(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        self.uploads.append((bucket, object_path))
        return True

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        p = self._p(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, p)
        self.uploads.append((bucket, object_path))
        return True

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        p = self._p(bucket, object_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)

    def list_objects(self, bucket: str, prefix: str) -> list[str]:
        broot = self.root / bucket
        if not broot.is_dir():
            return []
        norm = prefix.lstrip("/")
        return sorted(
            rel
            for fp in broot.rglob("*")
            if fp.is_file() and (rel := fp.relative_to(broot).as_posix()).startswith(norm)
        )


class _SimCloudRunTransport:
    """In-process Cloud Run Job transport executing real `execute_run_spec` per container."""

    def __init__(
        self,
        gcs: _MemGcsTransport,
        *,
        scratch_root: Path,
        app_src: Path,
        barrier: threading.Barrier | None = None,
    ) -> None:
        self.gcs = gcs
        self.scratch_root = scratch_root
        self.app_src = app_src
        self.barrier = barrier
        self._lock = threading.Lock()
        self.launches: list[tuple[str, int, int]] = []  # (target, timeout_s, step_count)
        self.results: list[RunResult] = []
        self._statuses: dict[str, ExecutionStatus] = {}

    def start_execution(
        self,
        target: CloudRunTargetSpec,
        *,
        env_vars: Mapping[str, str],
        task_timeout_s: int,
    ) -> str:
        if self.barrier is not None:
            self.barrier.wait()
        mount = target.gcs_cas_mount.rstrip("/") + "/"
        rel = env_vars["WORK_RUN_SPEC"][len(mount):]
        backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
        spec_p = backing / Path(*rel.split("/"))
        raw_spec = json.loads(spec_p.read_text(encoding="utf-8"))
        step_cnt = len(raw_spec.get("steps", ())) or 1
        with self._lock:
            idx = len(self.launches) + 1
            name = f"{target.job}-exec-{idx:03d}"
            self.launches.append((target.name, task_timeout_s, step_cnt))
        try:
            res = execute_run_spec(
                spec_p,
                cas_dir=self.scratch_root / f"cas_{idx:03d}",
                backing_dir=backing,
                app_src=self.app_src,
            )
            with self._lock:
                self.results.append(res)
            st = ExecutionStatus("succeeded", "ok")
        except Exception as exc:
            st = ExecutionStatus("failed", str(exc))
        with self._lock:
            self._statuses[name] = st
        return name

    def poll_execution(self, target: CloudRunTargetSpec, execution_name: str) -> ExecutionStatus:
        with self._lock:
            return self._statuses[execution_name]

    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
        with self._lock:
            self._statuses[execution_name] = ExecutionStatus("cancelled", "cancelled")


def _fleet() -> tuple[
    TargetSpec, CloudRunTargetSpec, CloudRunTargetSpec, CloudRunTargetSpec
]:
    local_hw = TargetSpec("local", "local", "local", vram_mb=12288, ram_mb=32768)
    cr_bw = CloudRunTargetSpec(
        name="cloudrun-blackwell",
        project="demo-proj",
        region="us-central1",
        job="job-bw",
        bucket="pose-bw-c1",
        vram_mb=91136,
        ram_mb=81920,
        scratch_gb=46,
        cost_usd_per_hour=Decimal("3.19"),
        gcs_bandwidth_mb_s=60.0,
        cold_start_s=45.0,
    )
    cr_l4 = CloudRunTargetSpec(
        name="cloudrun-l4",
        project="demo-proj",
        region="us-east4",
        job="job-l4",
        bucket="pose-e4",
        vram_mb=22528,
        ram_mb=32768,
        scratch_gb=20,
        cost_usd_per_hour=Decimal("1.42"),
        gcs_bandwidth_mb_s=65.0,
        cold_start_s=40.0,
    )
    cr_cpu = CloudRunTargetSpec(
        name="cloudrun-cpu",
        project="demo-proj",
        region="us-central1",
        job="job-cpu",
        bucket="pose-bw-c1",
        vram_mb=0,
        ram_mb=32768,
        scratch_gb=20,
        cost_usd_per_hour=Decimal("0.30"),
        gcs_bandwidth_mb_s=60.0,
        cold_start_s=15.0,
    )
    return local_hw, cr_bw, cr_l4, cr_cpu


def test_container_overhead_math_empirical_calibration_and_config(tmp_path: Path) -> None:
    """Honest container overhead model, async mirror overlap, telemetry sync, and TOML config."""
    # 1. Single stage vs coalesced 3-stage overlap math (`dec20`-like sizes)
    prof = ContainerIoProfile(read_mb_s=60.0, write_mb_s=60.0, cold_start_s=45.0)
    rate = Decimal("3.19")
    single_2dgs = estimate_container_overhead(
        hydrate_bytes=18_000_000_000,
        stage_compute_s=[600.0],
        stage_output_bytes=[10_800_000_000],
        cost_usd_per_hour=rate,
        profile=prof,
    )
    assert single_2dgs.hydrate_s == pytest.approx(300.0)
    assert single_2dgs.unoverlapped_mirror_s == pytest.approx(180.0)
    assert single_2dgs.total_overhead_s == pytest.approx(525.0)
    assert single_2dgs.overhead_usd == pytest.approx(
        rate * Decimal("525.0") / Decimal(3600)
    )

    coalesced_3 = estimate_container_overhead(
        hydrate_bytes=21_000_000_000,
        stage_compute_s=[600.0, 270.0, 45.0],
        stage_output_bytes=[10_800_000_000, 300_000_000, 60_000_000],
        cost_usd_per_hour=rate,
        profile=prof,
    )
    # 10.8 GB gsplat (180s upload) is 100% hidden behind 270s mesh_bake!
    # 0.3 GB world_scan (5s upload) is 100% hidden behind 45s audit!
    # Only the final 60 MB audit output (1.0s) blocks container exit!
    assert coalesced_3.hydrate_s == pytest.approx(350.0)
    assert coalesced_3.unoverlapped_mirror_s == pytest.approx(1.0)
    assert coalesced_3.total_overhead_s == pytest.approx(396.0)

    # 2. Empirical calibration via LocalStore.record_container_io & GCS telemetry sync
    with LocalStore(tmp_path / "io_cas") as store:
        # < 2 samples -> honest defaults (60 MB/s, 0.0s cold start, never fabricated!)
        p0 = resolve_container_io_profile(store, runner_node="cloudrun-blackwell")
        assert p0.read_mb_s == DEFAULT_CONTAINER_IO_MB_S
        assert p0.cold_start_s == 0.0

        store.record_container_io(
            ContainerIoStats(
                run_id="r1",
                ts_ms=1700000001000,
                runner_node="cloudrun-blackwell",
                hydrated_bytes=500_000_000,
                hydrate_s=10.0,  # 50 MB/s
                mirrored_bytes=300_000_000,
                mirror_s=6.0,  # 50 MB/s
                flush_s=2.0,
                cold_start_s=40.0,
                transport="gcs-http",
            )
        )
        # Still only 1 sample -> does not jump prematurely
        p1 = resolve_container_io_profile(store, runner_node="cloudrun-blackwell")
        assert p1.read_mb_s == DEFAULT_CONTAINER_IO_MB_S
        assert p1.cold_start_s == 0.0

        store.record_container_io(
            ContainerIoStats(
                run_id="r2",
                ts_ms=1700000002000,
                runner_node="cloudrun-blackwell",
                hydrated_bytes=600_000_000,
                hydrate_s=10.0,  # 60 MB/s
                mirrored_bytes=400_000_000,
                mirror_s=8.0,  # 50 MB/s
                flush_s=1.0,
                cold_start_s=50.0,
                transport="gcs-http",
            )
        )
        p2 = resolve_container_io_profile(store, runner_node="cloudrun-blackwell")
        assert p2.read_mb_s == pytest.approx(55.0)
        assert p2.write_mb_s == pytest.approx(50.0)
        assert p2.cold_start_s == pytest.approx(45.0)
        assert p2.n_samples == 2

        # Syncing durable telemetry from GCS also ingests container_io!
        gcs = _MemGcsTransport(tmp_path / "io_gcs")
        cas = GcsCasClient("bkt", "staging/cas", transport=gcs)
        cas.write_telemetry(
            "runsync01",
            {
                "kind": "work_telemetry_run/v0",
                "run_id": "runsync01",
                "target_name": "cloudrun-l4",
                "status": "succeeded",
                "ts_ms": 1700000003000,
                "wall_s": 100.0,
                "stage_runs": [
                    StageRunRecord(
                        run_id="runsync01",
                        seq=0,
                        ts_ms=1700000003000,
                        action_key="sha256:" + "a" * 64,
                        op="demo.op",
                        status="ok",
                        runner_node="cloudrun-l4",
                        wall_s=50.0,
                    ).to_dict()
                ],
                "container_io": ContainerIoStats(
                    run_id="runsync01",
                    ts_ms=1700000003000,
                    runner_node="cloudrun-l4",
                    hydrated_bytes=200_000_000,
                    hydrate_s=2.5,
                    mirrored_bytes=100_000_000,
                    mirror_s=2.0,
                    flush_s=1.0,
                    cold_start_s=35.0,
                    transport="gcs-http",
                ).to_dict(),
            },
        )
        assert sync_telemetry_from_target(cas, store) == 1
        l4_rows = store.query_container_io(runner_node="cloudrun-l4")
        assert len(l4_rows) == 1 and l4_rows[0].cold_start_s == pytest.approx(35.0)

    # 3. platform.toml parsing + WORK_MAX_LOCAL_CAS_GB derived from scratch_gb
    plat_p = tmp_path / "platform.toml"
    plat_p.write_text(
        '[project]\nname = "demo"\ndefault_env = "default"\n'
        '[envs.default]\nimage = "img"\nbase_abi = "cu130"\n'
        '[targets.cloudrun-bw]\nkind = "cloudrun"\nproject = "p"\nregion = "us-central1"\n'
        'job = "j"\nbucket = "b"\ncpu = 20\nram_mb = 81920\nvram_mb = 91136\n'
        'gpu_type = "nvidia-rtx-pro-6000"\nscratch_gb = 46\n'
        'cost_usd_per_hour = "3.19"\ngcs_bandwidth_mb_s = 54.5\ncold_start_s = 42.0\n',
        encoding="utf-8",
    )
    cfg = load_platform_config(plat_p)
    bw = cfg.target_for("cloudrun-bw")
    assert bw.gcs_bandwidth_mb_s == pytest.approx(54.5)
    assert bw.cold_start_s == pytest.approx(42.0)

    env_lock = EnvLock(
        envs={
            "default": EnvLockEntry(
                env_name="default",
                image_digest="sha256:" + "a" * 64,
                env_compat_key="sha256:" + "1" * 64,
                base_abi="cu130",
                uv_lock_slice_hash="sha256:" + "2" * 64,
                image_ref="reg/img@sha256:" + "a" * 64,
            )
        }
    )
    job_spec = build_cloudrun_job_spec(bw, cfg, env_lock)
    assert job_spec.env_vars["WORK_MAX_LOCAL_CAS_GB"] == "34"


def test_liveness_and_lru_retention_eliminates_rehydration_and_preserves_partial_ac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multi-stage `RunSpec.steps` hydrates shared inputs ONCE, wires step_refs, & keeps AC."""
    app_src = tmp_path / "app_src"
    pkg = app_src / "coalpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "from dataclasses import dataclass\n"
        "from work import File, output_dir, stage\n"
        "@dataclass(frozen=True)\n"
        "class S1Out:\n"
        "    gsplat: File[None]\n"
        "    tag: str\n"
        "@stage(op='coal.s1')\n"
        "def s1(shared: File[None]) -> S1Out:\n"
        "    p = output_dir() / 'gsplat.bin'\n"
        "    p.write_bytes(shared.path.read_bytes() + b':s1')\n"
        "    return S1Out(gsplat=File.from_path(p), tag='ok')\n"
        "@stage(op='coal.s2')\n"
        "def s2(shared: File[None], gsplat: File[None], extra: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'mesh.bin'\n"
        "    body = shared.path.read_bytes() + gsplat.path.read_bytes() + extra.path.read_bytes()\n"
        "    p.write_bytes(body)\n"
        "    return File.from_path(p)\n"
        "@stage(op='coal.s3')\n"
        "def s3(shared: File[None], mesh: File[None], fail: bool = False) -> File[None]:\n"
        "    if fail:\n"
        "        raise RuntimeError('boom-s3')\n"
        "    p = output_dir() / 'audit.bin'\n"
        "    p.write_bytes(shared.path.read_bytes()[:8] + mesh.path.read_bytes()[-16:])\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )

    backing = tmp_path / "gcs_cas"
    shared_bytes = b"S" * (128 * 1024)
    extra_bytes = b"E" * (64 * 1024)
    with LocalStore(tmp_path / "seed_cas", backing_dir=backing) as seed_st:
        shared_ref = seed_st.put_bytes(shared_bytes)
        extra_ref = seed_st.put_bytes(extra_bytes)

    def _make_steps(*, fail_s3: bool = False) -> tuple[SubgraphStepSpec, ...]:
        shared_node = {
            "__work_type__": "handle",
            "kind": "file",
            "ref": shared_ref.to_dict(),
            "filename": "shared.bin",
            "meta": None,
        }
        extra_node = {
            "__work_type__": "handle",
            "kind": "file",
            "ref": extra_ref.to_dict(),
            "filename": "extra.bin",
            "meta": None,
        }
        return (
            SubgraphStepSpec("s0", "coalpkg.stages:s1", {"shared": shared_node}, {}),
            SubgraphStepSpec(
                "s1",
                "coalpkg.stages:s2",
                {
                    "shared": shared_node,
                    "gsplat": {"__work_type__": "step_ref", "step": 0, "path": ["gsplat"]},
                    "extra": extra_node,
                },
                {},
            ),
            SubgraphStepSpec(
                "s2",
                "coalpkg.stages:s3",
                {
                    "shared": shared_node,
                    "mesh": {"__work_type__": "step_ref", "step": 1, "path": []},
                },
                {"fail": fail_s3},
            ),
        )

    # 1. Uncapped (static liveness protects shared_ref across s0->s1->s2; frees dead extra_ref!)
    monkeypatch.delenv("WORK_MAX_LOCAL_CAS_GB", raising=False)
    spec_p = backing / "runs" / "sub001" / "request.json"
    spec_p.parent.mkdir(parents=True, exist_ok=True)
    spec = RunSpec(
        run_id="sub001",
        target_ref=SUBGRAPH_TARGET_REF,
        inputs={},
        params={},
        dirty=False,
        target_name="cloudrun-blackwell",
        steps=_make_steps(),
    )
    spec_p.write_text(json.dumps(spec.to_dict()), encoding="utf-8")
    cas_live = tmp_path / "cas_live"
    res = execute_run_spec(spec_p, cas_dir=cas_live, backing_dir=backing, app_src=app_src)
    assert res.status == "succeeded"
    assert len(res.step_results) == 3
    assert len(res.stage_runs) == 3
    assert res.container_io is not None
    # Shared + extra hydrated EXACTLY ONCE (zero re-hydration of shared or gsplat or mesh!).
    assert res.container_io.hydrated_bytes == len(shared_bytes) + len(extra_bytes)
    assert res.container_io.mirrored_bytes > 0

    # 2. LRU-capped (WORK_MAX_LOCAL_CAS_GB set): also hydrates shared+extra EXACTLY ONCE!
    monkeypatch.setenv("WORK_MAX_LOCAL_CAS_GB", "1")
    spec_p2 = backing / "runs" / "sub002" / "request.json"
    spec_p2.parent.mkdir(parents=True, exist_ok=True)
    # Use a fresh backing dir so AC misses and all 3 stages execute cleanly under LRU cap.
    backing2 = tmp_path / "gcs_cas2"
    with LocalStore(tmp_path / "seed_cas2", backing_dir=backing2) as seed_st2:
        seed_st2.put_bytes(shared_bytes)
        seed_st2.put_bytes(extra_bytes)
    spec2 = RunSpec(
        run_id="sub002",
        target_ref=SUBGRAPH_TARGET_REF,
        inputs={},
        params={},
        dirty=False,
        target_name="cloudrun-blackwell",
        steps=_make_steps(),
    )
    spec_p2 = backing2 / "runs" / "sub002" / "request.json"
    spec_p2.parent.mkdir(parents=True, exist_ok=True)
    spec_p2.write_text(json.dumps(spec2.to_dict()), encoding="utf-8")
    res2 = execute_run_spec(
        spec_p2, cas_dir=tmp_path / "cas_lru", backing_dir=backing2, app_src=app_src
    )
    assert res2.status == "succeeded" and res2.container_io is not None
    assert res2.container_io.hydrated_bytes == len(shared_bytes) + len(extra_bytes)

    # 3. Failure in step 2 STILL flushes steps 0 & 1 Action Cache entries to backing!
    backing3 = tmp_path / "gcs_cas3"
    with LocalStore(tmp_path / "seed_cas3", backing_dir=backing3) as seed_st3:
        seed_st3.put_bytes(shared_bytes)
        seed_st3.put_bytes(extra_bytes)
    spec_fail = RunSpec(
        run_id="subfail1",
        target_ref=SUBGRAPH_TARGET_REF,
        inputs={},
        params={},
        dirty=False,
        target_name="cloudrun-blackwell",
        steps=_make_steps(fail_s3=True),
    )
    spec_fp = backing3 / "runs" / "subfail1" / "request.json"
    spec_fp.parent.mkdir(parents=True, exist_ok=True)
    spec_fp.write_text(json.dumps(spec_fail.to_dict()), encoding="utf-8")
    with pytest.raises(RuntimeError, match="boom-s3"):
        execute_run_spec(
            spec_fp, cas_dir=tmp_path / "cas_fail", backing_dir=backing3, app_src=app_src
        )
    # Retry with fail_s3=False in a brand new empty scratch CAS -> s0 and s1 HIT GCS AC!
    spec_retry = RunSpec(
        run_id="subretry1",
        target_ref=SUBGRAPH_TARGET_REF,
        inputs={},
        params={},
        dirty=False,
        target_name="cloudrun-blackwell",
        steps=_make_steps(fail_s3=False),
    )
    spec_rp = backing3 / "runs" / "subretry1" / "request.json"
    spec_rp.parent.mkdir(parents=True, exist_ok=True)
    spec_rp.write_text(json.dumps(spec_retry.to_dict()), encoding="utf-8")
    res_retry = execute_run_spec(
        spec_rp, cas_dir=tmp_path / "cas_retry", backing_dir=backing3, app_src=app_src
    )
    assert res_retry.status == "succeeded"
    assert [r.status for r in res_retry.stage_runs] == ["cached", "cached", "ok"]


def test_auto_workflow_coalescing_e2e_dec20_mixed_cold_multienv_and_dynamic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end auto workflow planning & execution: coalesce same-target, split when optimal."""
    local_hw, cr_bw, cr_l4, cr_cpu = _fleet()
    pkg_root = tmp_path / "wf_pkg_root"
    pkg = pkg_root / "wfcoal"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "pipe.py").write_text(
        "from dataclasses import dataclass\n"
        "from work import File, Resources, output_dir, stage, workflow\n"
        "@dataclass(frozen=True)\n"
        "class PairOut:\n"
        "    main: File[None]\n"
        "    side: File[None]\n"
        "@stage(op='wfcoal.train_2dgs', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def train_2dgs(ingest: File[None], geom: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'gsplat.bin'\n"
        "    hdr = ingest.path.read_bytes()[:16] + geom.path.read_bytes()[:16]\n"
        "    p.write_bytes(hdr + b':2dgs')\n"
        "    return File.from_path(p)\n"
        "@stage(op='wfcoal.mesh_bake', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def mesh_bake(ingest: File[None], geom: File[None], gsplat: File[None]) -> PairOut:\n"
        "    m = output_dir() / 'mesh.bin'\n"
        "    s = output_dir() / 'side.bin'\n"
        "    m.write_bytes(gsplat.path.read_bytes() + b':bake')\n"
        "    s.write_bytes(ingest.path.read_bytes()[:8] + b':side')\n"
        "    return PairOut(main=File.from_path(m), side=File.from_path(s))\n"
        "@stage(op='wfcoal.audit', resources=Resources(gpu='required', min_vram_mb=16000))\n"
        "def audit(ingest: File[None], geom: File[None], mesh: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'audit.bin'\n"
        "    p.write_bytes(mesh.path.read_bytes() + b':audit')\n"
        "    return File.from_path(p)\n"
        "@workflow\n"
        "def room_tail(ingest: File[None], geom: File[None]) -> File[None]:\n"
        "    gs = train_2dgs.run(ingest, geom)\n"
        "    baked = mesh_bake.run(ingest, geom, gs)\n"
        "    return audit.run(ingest, geom, baked.main)\n"
        "@stage(\n"
        "    op='wfcoal.env_a_step', env='env_a',\n"
        "    resources=Resources(gpu='required', min_vram_mb=48000),\n"
        ")\n"
        "def env_a_step(x: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'a.bin'\n"
        "    p.write_bytes(x.path.read_bytes() + b':A')\n"
        "    return File.from_path(p)\n"
        "@stage(\n"
        "    op='wfcoal.env_b_step', env='env_b',\n"
        "    resources=Resources(gpu='required', min_vram_mb=48000),\n"
        ")\n"
        "def env_b_step(x: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'b.bin'\n"
        "    p.write_bytes(x.path.read_bytes() + b':B')\n"
        "    return File.from_path(p)\n"
        "@workflow\n"
        "def multi_env_wf(x: File[None]) -> File[None]:\n"
        "    return env_b_step.run(env_a_step.run(x))\n"
        "@stage(op='wfcoal.score_branch', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def score_branch(x: File[None]) -> File[int]:\n"
        "    p = output_dir() / 's.bin'\n"
        "    p.write_bytes(x.path.read_bytes() + b':score')\n"
        "    return File.from_path(p, meta=7)\n"
        "@workflow\n"
        "def dynamic_wf(x: File[None]) -> File[None]:\n"
        "    scored = score_branch.run(x)\n"
        "    if scored.meta == 7:\n"
        "        gs = train_2dgs.run(x, x)\n"
        "        baked = mesh_bake.run(x, x, gs)\n"
        "        return baked.main\n"
        "    return x\n",
        encoding="utf-8",
    )

    plat = PlatformConfig(
        project_name="wfcoal",
        default_env="default",
        default_policy="fastest",
        envs={
            "default": EnvSpec("default", "img:v1", "cu130"),
            "env_a": EnvSpec("env_a", "img:a", "cu130"),
            "env_b": EnvSpec("env_b", "img:b", "cu130"),
        },
        targets={
            "cloudrun-blackwell": cr_bw,
            "cloudrun-l4": cr_l4,
            "cloudrun-cpu": cr_cpu,
        },
    )

    cas_dir = tmp_path / "wf_cas"
    gcs = _MemGcsTransport(tmp_path / "wf_gcs")
    sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "wf_sim", app_src=pkg_root)

    # Seed realistic `dec20` telemetry:
    # - train_2dgs: 600s on BW, 10.8 GB output
    # - mesh_bake: 270s on BW, 300 MB output
    # - audit: 45s on BW ($0.04) vs 45s on CPU ($0.004) vs 45s on L4 ($0.02)
    #   BUT ingest+geom are 18 GB in pose-bw-c1 -> splitting audit to CPU/L4 costs 300s+ hydrate!
    with LocalStore(cas_dir) as store:
        for i in range(3):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"d_2dgs_{i}", seq=0, ts_ms=1700000000000 + i,
                    action_key=f"sha256:{i + 1:064x}", op="wfcoal.train_2dgs", status="ok",
                    runner_node="cloudrun-blackwell", wall_s=600.0, peak_vram_mb=60000,
                    output_stats={"out": {"total_bytes": 10_800_000_000}},
                )
            )
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"d_bake_{i}", seq=0, ts_ms=1700000001000 + i,
                    action_key=f"sha256:{i + 10:064x}", op="wfcoal.mesh_bake", status="ok",
                    runner_node="cloudrun-blackwell", wall_s=270.0, peak_vram_mb=55000,
                    output_stats={"main": {"total_bytes": 300_000_000}},
                )
            )
            for node, ws in (
                ("local", 400.0),
                ("cloudrun-cpu", 45.0),
                ("cloudrun-l4", 45.0),
                ("cloudrun-blackwell", 45.0),
            ):
                store.record_stage_run(
                    StageRunRecord(
                        run_id=f"d_aud_{node}_{i}", seq=0, ts_ms=1700000002000 + i,
                        action_key=f"sha256:{hash((node, i)) & ((1 << 64) - 1):064x}",
                        op="wfcoal.audit", status="ok", runner_node=node, wall_s=ws,
                        output_stats={"out": {"total_bytes": 50_000_000}},
                    )
                )

        # Put small real files in pose-bw-c1 GCS (and also construct an 18 GB planning test!)
        bw_cas = GcsCasClient(cr_bw.bucket, cr_bw.cas_prefix, transport=gcs)
        ing_ref = bw_cas.put_bytes(b"INGEST_DATA_0123456789ABCDEF")
        geo_ref = bw_cas.put_bytes(b"GEOMETRY_DATA_0123456789ABCD")
        ing_h: File[None] = File(ing_ref, "ingest.bin")
        geo_h: File[None] = File(geo_ref, "geom.bin")

        def _make_cr(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
            return CloudRunPushExecutor(
                t,
                plat,
                env_lock=EnvLock(),
                repo_root=pkg_root,
                dirty=False,
                budget_usd=Decimal("10.00"),
                cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                job_transport=sim,
                local_store=store,
                poll_interval_s=0.0,
            )

        sys.path.insert(0, str(pkg_root))
        try:
            mod = __import__("wfcoal.pipe", fromlist=["room_tail"])

            # 1. Exact DP plan on 18 GB inputs in pose-bw-c1: coalesces ALL 3 into 1 BW container
            #    under BOTH `fastest` AND `cheapest`!
            big_ing: File[None] = File(
                ref=ing_ref.__class__(ing_ref.digest, 8_500_000_000, "blob"),
                filename="ingest.bin",
            )
            big_geo: File[None] = File(
                ref=geo_ref.__class__(geo_ref.digest, 9_500_000_000, "blob"),
                filename="geom.bin",
            )
            for pol in ("fastest", "cheapest"):
                planner = DryRunPlanExecutor(
                    store,
                    plat,
                    exec_target="auto",
                    local_target=local_hw,
                    budget_usd=Decimal("10.00"),
                    repo_root=pkg_root,
                    dirty=False,
                    policy=pol,
                    pre_registered_refs={
                        ing_ref.digest: (bw_cas, cr_bw),
                        geo_ref.digest: (bw_cas, cr_bw),
                    },
                    cloudrun_executor_factory=_make_cr,
                )
                planner.trace(mod.room_tail, {"ingest": big_ing, "geom": big_geo})
                opt = optimize_workflow_plan(
                    planner.traced_nodes,
                    planner.entries,
                    platform=plat,
                    candidates=planner.candidates,
                    policy=pol,
                    budget_usd=Decimal("10.00"),
                    io_reader=store,
                )
                assert opt.blocked_error is None
                assert len(opt.batches) == 1
                b0 = opt.batches[0]
                assert b0.kind == "cloud_batch"
                assert b0.target_node == "cloudrun-blackwell"
                assert b0.node_indices == (0, 1, 2)
                assert b0.coalesced_saved_s > 700.0
                assert b0.coalesced_saved_usd > Decimal("0.60")

            # 2. Budget salvation: $2.00 fails if split (~$2.40+), SUCCEEDS coalesced (~$1.12)!
            #    $0.50 fails closed with BudgetExceededError!
            opt_tight = optimize_workflow_plan(
                planner.traced_nodes,
                planner.entries,
                platform=plat,
                candidates=planner.candidates,
                policy="fastest",
                budget_usd=Decimal("1.50"),
                io_reader=store,
            )
            assert opt_tight.blocked_error is None and len(opt_tight.batches) == 1
            opt_too_low = optimize_workflow_plan(
                planner.traced_nodes,
                planner.entries,
                platform=plat,
                candidates=planner.candidates,
                policy="fastest",
                budget_usd=Decimal("0.50"),
                io_reader=store,
            )
            assert isinstance(opt_too_low.blocked_error, BudgetExceededError)

            # 3. End-to-end AutoRoutingExecutor execution of `room_tail`:
            #    ONE single Cloud Run Blackwell container executes all 3 stages!
            router = AutoRoutingExecutor(
                store,
                plat,
                local_target=local_hw,
                repo_root=pkg_root,
                dirty=False,
                budget_usd=Decimal("10.00"),
                policy="fastest",
                cloudrun_executor_factory=_make_cr,
                poll_interval_s=0.0,
            )
            router._register_output_refs(ing_h, bw_cas, cr_bw)
            router._register_output_refs(geo_h, bw_cas, cr_bw)
            with use_executor(router):
                out_audit = mod.room_tail(ing_h, geo_h)
            assert len(sim.launches) == 1
            assert sim.launches[0][0] == "cloudrun-blackwell"
            assert sim.launches[0][2] == 3  # 3 steps coalesced into 1 container!
            assert [r.op for r in router.routed_stages] == [
                "wfcoal.train_2dgs",
                "wfcoal.mesh_bake",
                "wfcoal.audit",
            ]
            assert [r.target for r in router.routed_stages] == [
                "cloudrun-blackwell",
                "cloudrun-blackwell",
                "cloudrun-blackwell",
            ]
            router.ensure_handles_in_local_store(out_audit)
            assert out_audit.ref is not None
            assert store.get_bytes(out_audit.ref.digest).endswith(b":2dgs:bake:audit")

            # Re-running the exact same workflow hits GCS AC for ALL 3 stages (0 new launches)!
            launches_before = len(sim.launches)
            with use_executor(router):
                out_audit2 = mod.room_tail(ing_h, geo_h)
            assert len(sim.launches) == launches_before
            assert out_audit2.ref == out_audit.ref

            # 4. Multi-env workflow NEVER coalesces across different envs (2 containers!)
            sim.launches.clear()
            with use_executor(router):
                out_me = mod.multi_env_wf(ing_h)
            assert len(sim.launches) == 2
            assert [(t, n) for t, _, n in sim.launches] == [
                ("cloudrun-blackwell", 1),
                ("cloudrun-blackwell", 1),
            ]
            router.ensure_handles_in_local_store(out_me)
            assert out_me.ref is not None
            assert store.get_bytes(out_me.ref.digest).endswith(b":A:B")

            # 5. Dynamic Python branch (`if scored.meta == 7:`):
            #    Executes score_branch first (1 container), evaluates REAL meta=7, then coalesces
            #    `train_2dgs -> mesh_bake` suffix into ONE container (not 2)!
            sim.launches.clear()
            fresh_ref = bw_cas.put_bytes(b"DYNAMIC_SEED_DATA_0123456789")
            fresh_h: File[None] = File(fresh_ref, "seed.bin")
            router._register_output_refs(fresh_h, bw_cas, cr_bw)
            with use_executor(router):
                out_dyn = mod.dynamic_wf(fresh_h)
            assert [(t, n) for t, _, n in sim.launches] == [
                ("cloudrun-blackwell", 1),  # score_branch
                ("cloudrun-blackwell", 2),  # train_2dgs + mesh_bake coalesced!
            ]
            router.ensure_handles_in_local_store(out_dyn)
            assert out_dyn.ref is not None
            assert store.get_bytes(out_dyn.ref.digest).endswith(b":2dgs:bake")

            # 6. CLI `work plan --target auto` displays coalesced batch summary cleanly!
            plat_file = tmp_path / "cli_plat.toml"
            plat_file.write_text(
                '[project]\nname = "wfcoal"\ndefault_env = "default"\ndefault_policy = "fastest"\n'
                '[envs.default]\nimage = "img:v1"\nbase_abi = "cu130"\n'
                '[targets.cloudrun-blackwell]\nkind = "cloudrun"\nproject = "demo-proj"\n'
                'region = "us-central1"\njob = "job-bw"\nbucket = "pose-bw-c1"\n'
                'vram_mb = 91136\nram_mb = 81920\nscratch_gb = 46\n'
                'cost_usd_per_hour = "3.19"\ngcs_bandwidth_mb_s = 60.0\ncold_start_s = 45.0\n'
                '[targets.cloudrun-cpu]\nkind = "cloudrun"\nproject = "demo-proj"\n'
                'region = "us-central1"\njob = "job-cpu"\nbucket = "pose-bw-c1"\n'
                'vram_mb = 0\nram_mb = 32768\nscratch_gb = 20\n'
                'cost_usd_per_hour = "0.30"\ngcs_bandwidth_mb_s = 60.0\ncold_start_s = 15.0\n',
                encoding="utf-8",
            )
            loc_in1 = tmp_path / "cli_in1.bin"
            loc_in2 = tmp_path / "cli_in2.bin"
            loc_in1.write_bytes(b"CLI_INGEST_1234567890")
            loc_in2.write_bytes(b"CLI_GEOM_1234567890")
            monkeypatch.setattr(cli, "_probe_local_target", lambda: local_hw)
            monkeypatch.setattr(
                cli,
                "_make_cloudrun_executor",
                lambda t, _p, _a, *, local_store, stderr: _make_cr(t),
            )
            p_out, p_err = io.StringIO(), io.StringIO()
            rc = cli.main(
                [
                    "plan",
                    "wfcoal.pipe:room_tail",
                    "--platform",
                    str(plat_file),
                    "--cas-dir",
                    str(cas_dir),
                    "--budget",
                    "10.00",
                    "--input",
                    f"ingest={loc_in1}",
                    "--input",
                    f"geom={loc_in2}",
                ],
                stdout=p_out,
                stderr=p_err,
            )
            assert rc == 0, p_err.getvalue()
            rendered = p_out.getvalue()
            assert "[batch #1: cloudrun-blackwell" in rendered
            assert "3 stages coalesced" in rendered
            assert "vs split" in rendered
        finally:
            sys.path.remove(str(pkg_root))
            for k in list(sys.modules):
                if k == "wfcoal" or k.startswith("wfcoal."):
                    del sys.modules[k]


def test_mixed_workflow_splits_long_cpu_stage_and_coalesces_gpu_tail(tmp_path: Path) -> None:
    """DP splits off a long cheap CPU stage onto cloudrun-cpu while coalescing the GPU tail."""
    local_hw, cr_bw, cr_l4, cr_cpu = _fleet()
    pkg_root = tmp_path / "mix_pkg_root"
    pkg = pkg_root / "mixwf"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "pipe.py").write_text(
        "from work import File, Resources, output_dir, stage, workflow\n"
        "@stage(op='mix.priors', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def priors(raw: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'priors.bin'\n"
        "    p.write_bytes(raw.path.read_bytes() + b':p')\n"
        "    return File.from_path(p)\n"
        "@stage(op='mix.sfm_ba', resources=Resources(gpu='none', min_ram_mb=4096))\n"
        "def sfm_ba(p_in: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'sfm.bin'\n"
        "    p.write_bytes(p_in.path.read_bytes() + b':ba')\n"
        "    return File.from_path(p)\n"
        "@stage(op='mix.train', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def train(sfm: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'tr.bin'\n"
        "    p.write_bytes(sfm.path.read_bytes() + b':tr')\n"
        "    return File.from_path(p)\n"
        "@stage(op='mix.bake', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def bake(tr: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'bk.bin'\n"
        "    p.write_bytes(tr.path.read_bytes() + b':bk')\n"
        "    return File.from_path(p)\n"
        "@workflow\n"
        "def full_pipe(raw: File[None]) -> File[None]:\n"
        "    return bake.run(train.run(sfm_ba.run(priors.run(raw))))\n",
        encoding="utf-8",
    )
    plat = PlatformConfig(
        project_name="mixwf",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "cu130")},
        targets={
            "cloudrun-blackwell": cr_bw,
            "cloudrun-l4": cr_l4,
            "cloudrun-cpu": cr_cpu,
        },
    )
    # Local has small RAM so sfm_ba uses cloudrun-cpu ($0.30/hr) vs Blackwell ($3.19/hr).
    small_local = TargetSpec("local", "local", "local", vram_mb=0, ram_mb=2048)
    gcs = _MemGcsTransport(tmp_path / "mix_gcs")
    sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "mix_sim", app_src=pkg_root)

    with LocalStore(tmp_path / "mix_cas") as store:
        for i in range(3):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"m_pr_{i}", seq=0, ts_ms=1700000000000 + i,
                    action_key=f"sha256:{i + 1:064x}", op="mix.priors", status="ok",
                    runner_node="cloudrun-blackwell", wall_s=120.0, peak_vram_mb=50000,
                    output_stats={"out": {"total_bytes": 20_000_000}},
                )
            )
            for node, ws in (
                ("cloudrun-cpu", 1200.0),
                ("cloudrun-l4", 1200.0),
                ("cloudrun-blackwell", 1200.0),
            ):
                store.record_stage_run(
                    StageRunRecord(
                        run_id=f"m_ba_{node}_{i}", seq=0, ts_ms=1700000001000 + i,
                        action_key=f"sha256:{hash((node, i, 2)) & ((1 << 64) - 1):064x}",
                        op="mix.sfm_ba", status="ok", runner_node=node, wall_s=ws,
                        output_stats={"out": {"total_bytes": 10_000_000}},
                    )
                )
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"m_tr_{i}", seq=0, ts_ms=1700000002000 + i,
                    action_key=f"sha256:{i + 30:064x}", op="mix.train", status="ok",
                    runner_node="cloudrun-blackwell", wall_s=500.0, peak_vram_mb=60000,
                    output_stats={"out": {"total_bytes": 5_000_000_000}},
                )
            )
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"m_bk_{i}", seq=0, ts_ms=1700000003000 + i,
                    action_key=f"sha256:{i + 40:064x}", op="mix.bake", status="ok",
                    runner_node="cloudrun-blackwell", wall_s=200.0, peak_vram_mb=55000,
                    output_stats={"out": {"total_bytes": 100_000_000}},
                )
            )

        bw_cas = GcsCasClient(cr_bw.bucket, cr_bw.cas_prefix, transport=gcs)
        raw_ref = bw_cas.put_bytes(b"RAW_SCAN")
        raw_h: File[None] = File(raw_ref, "raw.bin")

        sys.path.insert(0, str(pkg_root))
        try:
            mod = __import__("mixwf.pipe", fromlist=["full_pipe"])
            router = AutoRoutingExecutor(
                store,
                plat,
                local_target=small_local,
                repo_root=pkg_root,
                dirty=False,
                budget_usd=Decimal("10.00"),
                policy="cheapest",
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t,
                    plat,
                    env_lock=EnvLock(),
                    repo_root=pkg_root,
                    dirty=False,
                    budget_usd=Decimal("10.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim,
                    local_store=store,
                    poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            router._register_output_refs(raw_h, bw_cas, cr_bw)
            with use_executor(router):
                res = mod.full_pipe(raw_h)
            # 3 containers: [priors on BW], [sfm_ba on CPU], [train + bake coalesced on BW]!
            assert [(t, n) for t, _, n in sim.launches] == [
                ("cloudrun-blackwell", 1),
                ("cloudrun-cpu", 1),
                ("cloudrun-blackwell", 2),
            ]
            router.ensure_handles_in_local_store(res)
            assert res.ref is not None
            assert store.get_bytes(res.ref.digest) == b"RAW_SCAN:p:ba:tr:bk"
        finally:
            sys.path.remove(str(pkg_root))
            for k in list(sys.modules):
                if k == "mixwf" or k.startswith("mixwf."):
                    del sys.modules[k]


def test_adversarial_subgraph_wire_and_validation() -> None:
    """Fail-closed validation of step_ref cycles, dunders, bool indices, bad configs & stats."""
    # 1. Single-stage decode_spec_value rejects step_ref unconditionally!
    with pytest.raises(IntegrityError, match="step_ref is only valid inside subgraph"):
        decode_spec_value({"__work_type__": "step_ref", "step": 0, "path": []})

    # 2. Malformed step_ref in RunSpec.steps (negative, self, forward, bool, dunder, bad path)
    bad_refs: list[dict[str, Any]] = [
        {"__work_type__": "step_ref", "step": -1, "path": []},
        {"__work_type__": "step_ref", "step": 1, "path": []},  # self-cycle on step 1
        {"__work_type__": "step_ref", "step": 2, "path": []},  # forward ref
        {"__work_type__": "step_ref", "step": True, "path": []},  # bool
        {"__work_type__": "step_ref", "step": 0, "path": [-1]},  # negative path idx
        {"__work_type__": "step_ref", "step": 0, "path": [False]},  # bool path elem
        {"__work_type__": "step_ref", "step": 0, "path": ["__class__"]},  # dunder escape
        {"__work_type__": "step_ref", "step": 0, "path": "not_a_list"},
    ]
    for bad in bad_refs:
        with pytest.raises(IntegrityError):
            RunSpec(
                run_id="adv001",
                target_ref=SUBGRAPH_TARGET_REF,
                inputs={},
                params={},
                dirty=False,
                steps=(
                    SubgraphStepSpec("s0", "pkg.mod:fn0", {}, {}),
                    SubgraphStepSpec("s1", "pkg.mod:fn1", {"x": bad}, {}),
                ),
            )

    # 3. Duplicate step_id fails closed!
    with pytest.raises(IntegrityError, match="Duplicate"):
        RunSpec(
            run_id="adv002",
            target_ref=SUBGRAPH_TARGET_REF,
            inputs={},
            params={},
            dirty=False,
            steps=(
                SubgraphStepSpec("dup", "pkg.mod:fn0", {}, {}),
                SubgraphStepSpec("dup", "pkg.mod:fn1", {}, {}),
            ),
        )

    # 4. Corrupt telemetry container_io fails closed!
    with pytest.raises(IntegrityError, match="run_id"):
        parse_telemetry_container_io(
            {
                "container_io": {
                    "run_id": "wrong_id",
                    "ts_ms": 1,
                    "runner_node": "bw",
                }
            },
            expected_run_id="expected_id",
        )
    with pytest.raises(IntegrityError):
        ContainerIoStats.from_dict(
            {"run_id": "r1", "ts_ms": True, "runner_node": "bw"}
        )
    with pytest.raises(IntegrityError):
        ContainerIoStats.from_dict(
            {"run_id": "r1", "ts_ms": 1, "runner_node": "bw", "hydrate_s": float("nan")}
        )

    # 5. Invalid CloudRunTargetSpec I/O config bounds fail loud!
    for bad_kw in (
        {"gcs_bandwidth_mb_s": 0.0},
        {"gcs_bandwidth_mb_s": -5.0},
        {"gcs_bandwidth_mb_s": float("nan")},
        {"gcs_bandwidth_mb_s": True},
        {"cold_start_s": -1.0},
        {"cold_start_s": float("inf")},
        {"cold_start_s": False},
    ):
        with pytest.raises(ValueError):
            CloudRunTargetSpec(
                name="bad", project="p", region="r", job="j", bucket="b", **bad_kw
            )
    assert sha256_bytes(b"ok").startswith("sha256:")


def test_cold_local_prefix_to_coalesced_blackwell_batch_and_parallel_wave(
    tmp_path: Path,
) -> None:
    """Cold local Batch 0 -> coalesced 2-stage BW Batch 1 computes concrete WAN & succeeds.

    Also verifies sibling `run_parallel` branches execute concurrently with thread-safe state.
    """
    local_hw, cr_bw, cr_l4, cr_cpu = _fleet()
    pkg_root = tmp_path / "coldloc_pkg_root"
    pkg = pkg_root / "coldloc"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "pipe.py").write_text(
        "from work import File, Resources, output_dir, run_parallel, stage, workflow\n"
        "@stage(op='coldloc.prep', resources=Resources(gpu='none'))\n"
        "def prep(raw: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'prep.bin'\n"
        "    p.write_bytes(raw.path.read_bytes() + b':prep')\n"
        "    return File.from_path(p)\n"
        "@stage(op='coldloc.gpu1', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def gpu1(x: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'g1.bin'\n"
        "    p.write_bytes(x.path.read_bytes() + b':g1')\n"
        "    return File.from_path(p)\n"
        "@stage(op='coldloc.gpu2', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def gpu2(x: File[None], g1: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'g2.bin'\n"
        "    p.write_bytes(g1.path.read_bytes() + b'+' + x.path.read_bytes()[:4] + b':g2')\n"
        "    return File.from_path(p)\n"
        "@workflow\n"
        "def cold_local_to_coal_gpu(raw: File[None]) -> File[None]:\n"
        "    prepped = prep.run(raw)\n"
        "    g1 = gpu1.run(prepped)\n"
        "    return gpu2.run(prepped, g1)\n"
        "@workflow\n"
        "def parallel_coal_wf(a: File[None], b: File[None]) -> tuple[File[None], File[None]]:\n"
        "    def _branch(inp: File[None]) -> File[None]:\n"
        "        g1 = gpu1.run(inp)\n"
        "        return gpu2.run(inp, g1)\n"
        "    out_a, out_b = run_parallel(lambda: _branch(a), lambda: _branch(b))\n"
        "    return out_a, out_b\n",
        encoding="utf-8",
    )
    plat = PlatformConfig(
        project_name="coldloc",
        default_env="default",
        default_policy="fastest",
        envs={"default": EnvSpec("default", "img:v1", "cu130")},
        targets={
            "cloudrun-blackwell": cr_bw,
            "cloudrun-l4": cr_l4,
            "cloudrun-cpu": cr_cpu,
        },
    )
    gcs = _MemGcsTransport(tmp_path / "coldloc_gcs")
    sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "coldloc_sim", app_src=pkg_root)

    with LocalStore(tmp_path / "coldloc_cas") as store:
        raw_p = tmp_path / "raw_in.bin"
        raw_p.write_bytes(b"SEED_BYTES_0123456789")
        raw_h = File.from_path(raw_p)

        def _make_cr(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
            return CloudRunPushExecutor(
                t,
                plat,
                env_lock=EnvLock(),
                repo_root=pkg_root,
                dirty=False,
                budget_usd=Decimal("10.00"),
                cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                job_transport=sim,
                local_store=store,
                poll_interval_s=0.0,
            )

        sys.path.insert(0, str(pkg_root))
        try:
            mod = __import__("coldloc.pipe", fromlist=["cold_local_to_coal_gpu"])
            router = AutoRoutingExecutor(
                store,
                plat,
                local_target=local_hw,
                repo_root=pkg_root,
                dirty=False,
                budget_usd=Decimal("10.00"),
                policy="cheapest",
                cloudrun_executor_factory=_make_cr,
                poll_interval_s=0.0,
            )
            # 1. Cold local `prep` (ZERO prior history -> unknown output size at Round 1!)
            #    followed by coalesced 2-stage BW container (`gpu1 + gpu2`)!
            with use_executor(router):
                res = mod.cold_local_to_coal_gpu(raw_h)
            assert [(t, n) for t, _, n in sim.launches] == [("cloudrun-blackwell", 2)]
            assert [r.target for r in router.routed_stages] == [
                "local",
                "cloudrun-blackwell",
                "cloudrun-blackwell",
            ]
            router.ensure_handles_in_local_store(res)
            assert res.ref is not None
            assert store.get_bytes(res.ref.digest) == b"SEED_BYTES_0123456789:prep:g1+SEED:g2"

            # 2. Concurrent `run_parallel` wave where each branch coalesces `gpu1 + gpu2`!
            sim.launches.clear()
            a_p, b_p = tmp_path / "pa.bin", tmp_path / "pb.bin"
            a_p.write_bytes(b"AAAA_BRANCH_DATA")
            b_p.write_bytes(b"BBBB_BRANCH_DATA")
            with use_executor(router):
                out_a, out_b = mod.parallel_coal_wf(File.from_path(a_p), File.from_path(b_p))
            assert len(sim.launches) == 2
            assert all(t == "cloudrun-blackwell" and n == 2 for t, _, n in sim.launches)
            router.ensure_handles_in_local_store((out_a, out_b))
            assert out_a.ref is not None and out_b.ref is not None
            assert store.get_bytes(out_a.ref.digest) == b"AAAA_BRANCH_DATA:g1+AAAA:g2"
            assert store.get_bytes(out_b.ref.digest) == b"BBBB_BRANCH_DATA:g1+BBBB:g2"
        finally:
            sys.path.remove(str(pkg_root))
            for k in list(sys.modules):
                if k == "coldloc" or k.startswith("coldloc."):
                    del sys.modules[k]


def test_subgraph_background_prefetch_overlaps_future_dir_inputs_and_handles_cap_and_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Coalesced subgraph prefetches step 2's Dir input during step 0 compute -> 0s hydrate at step 2."""
    import time as time_mod

    app_src = tmp_path / "pf_src"
    pkg = app_src / "pfpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "import time\n"
        "from pathlib import Path\n"
        "from work import Dir, File, output_dir, stage\n"
        "WAIT_SENTINEL: Path | None = None\n"
        "SENTINEL_READY_IN_S0: bool = False\n"
        "FAIL_S0: bool = False\n"
        "@stage(op='pfpkg.depth_cal')\n"
        "def depth_cal(ingest: File[None]) -> File[None]:\n"
        "    global SENTINEL_READY_IN_S0\n"
        "    if WAIT_SENTINEL is not None:\n"
        "        deadline = time.monotonic() + 5.0\n"
        "        while not WAIT_SENTINEL.is_file() and time.monotonic() < deadline:\n"
        "            time.sleep(0.01)\n"
        "        SENTINEL_READY_IN_S0 = WAIT_SENTINEL.is_file()\n"
        "    if FAIL_S0:\n"
        "        raise RuntimeError('abort-depth-cal')\n"
        "    p = output_dir() / 'geom.bin'\n"
        "    p.write_bytes(ingest.path.read_bytes()[:16] + b':geom')\n"
        "    return File.from_path(p)\n"
        "@stage(op='pfpkg.train_2dgs')\n"
        "def train_2dgs(ingest: File[None], geom: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'gsplat.bin'\n"
        "    p.write_bytes(geom.path.read_bytes() + b':2dgs')\n"
        "    return File.from_path(p)\n"
        "@stage(op='pfpkg.mesh_bake')\n"
        "def mesh_bake(ingest: File[None], gsplat: File[None], media: Dir[None]) -> File[None]:\n"
        "    parts = sorted(p.name for p in media.path.iterdir() if p.is_file())\n"
        "    total = sum((media.path / n).stat().st_size for n in parts)\n"
        "    p = output_dir() / 'baked.bin'\n"
        "    p.write_bytes(gsplat.path.read_bytes() + f':bake:{len(parts)}:{total}'.encode())\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )

    backing = tmp_path / "pf_backing"
    ingest_bytes = b"I" * (64 * 1024)
    media_dir = tmp_path / "media_src"
    media_dir.mkdir()
    media_payloads = {
        "cam0.mp4": b"M0" * (16 * 1024),
        "cam1.mp4": b"M1" * (16 * 1024),
        "cam2.mp4": b"M2" * (16 * 1024),
    }
    for fname, body in media_payloads.items():
        (media_dir / fname).write_bytes(body)

    with LocalStore(tmp_path / "pf_seed", backing_dir=backing) as seed_st:
        ingest_ref = seed_st.put_bytes(ingest_bytes)
        media_ref = seed_st.put_dir(media_dir)
        media_entries = json.loads(seed_st.get_bytes(media_ref.digest).decode("utf-8"))["entries"]
        media_child_digests = [str(e["address"]) for e in media_entries]

    def _make_steps() -> tuple[SubgraphStepSpec, ...]:
        ing_node = {
            "__work_type__": "handle",
            "kind": "file",
            "ref": ingest_ref.to_dict(),
            "filename": "ingest.npz",
            "meta": None,
        }
        med_node = {
            "__work_type__": "handle",
            "kind": "dir",
            "ref": media_ref.to_dict(),
            "filename": "media",
            "meta": None,
        }
        return (
            SubgraphStepSpec("s0", "pfpkg.stages:depth_cal", {"ingest": ing_node}, {}),
            SubgraphStepSpec(
                "s1",
                "pfpkg.stages:train_2dgs",
                {
                    "ingest": ing_node,
                    "geom": {"__work_type__": "step_ref", "step": 0, "path": []},
                },
                {},
            ),
            SubgraphStepSpec(
                "s2",
                "pfpkg.stages:mesh_bake",
                {
                    "ingest": ing_node,
                    "gsplat": {"__work_type__": "step_ref", "step": 1, "path": []},
                    "media": med_node,
                },
                {},
            ),
        )

    # 1. Normal run: step 2's 3-blob media Dir prefetches DURING step 0 compute -> 0s hydrate at s2!
    monkeypatch.delenv("WORK_MAX_LOCAL_CAS_GB", raising=False)
    cas_pf = tmp_path / "cas_pf"
    last_media_hex = media_child_digests[-1].split(":", 1)[1]
    last_media_blob = cas_pf / "blobs" / "sha256" / last_media_hex[:2] / last_media_hex

    sys.path.insert(0, str(app_src))
    try:
        pf_mod: Any = __import__(
            "pfpkg.stages", fromlist=["WAIT_SENTINEL", "SENTINEL_READY_IN_S0", "FAIL_S0"]
        )
        pf_mod.WAIT_SENTINEL = last_media_blob
        pf_mod.SENTINEL_READY_IN_S0 = False
        pf_mod.FAIL_S0 = False

        spec_p = backing / "runs" / "pfrun01" / "request.json"
        spec_p.parent.mkdir(parents=True, exist_ok=True)
        spec_p.write_text(
            json.dumps(
                RunSpec(
                    run_id="pfrun01",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=_make_steps(),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        err_buf = io.StringIO()
        res = execute_run_spec(
            spec_p, cas_dir=cas_pf, backing_dir=backing, app_src=app_src, stderr=err_buf
        )
        assert res.status == "succeeded"
        # Step 2's media blob finished prefetching BEFORE step 0 even exited!
        assert pf_mod.SENTINEL_READY_IN_S0 is True
        # And post-s2 backed release still freed dead media cleanly once no future step needed it!
        assert not last_media_blob.exists()
        err_text = err_buf.getvalue()
        assert "[work] hydrate pfpkg.depth_cal:" in err_text
        assert "[work] prefetch:" in err_text
        # Step 2 (mesh_bake) required ZERO blocking foreground hydration!
        assert "[work] hydrate pfpkg.mesh_bake:" not in err_text
        assert res.container_io is not None
        expected_total = (
            len(ingest_bytes)
            + media_ref.size_bytes
            + sum(len(b) for b in media_payloads.values())
        )
        assert res.container_io.hydrated_bytes == expected_total

        # 2. Failure in step 0 cleanly cancels & joins background prefetcher (zero leaked threads!).
        backing_abort = tmp_path / "pf_backing_abort"
        with LocalStore(tmp_path / "pf_seed_ab", backing_dir=backing_abort) as seed_ab:
            seed_ab.put_bytes(ingest_bytes)
            seed_ab.put_dir(media_dir)
        pf_mod.WAIT_SENTINEL = None
        pf_mod.FAIL_S0 = True
        spec_ab = backing_abort / "runs" / "pfabort1" / "request.json"
        spec_ab.parent.mkdir(parents=True, exist_ok=True)
        spec_ab.write_text(
            json.dumps(
                RunSpec(
                    run_id="pfabort1",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=_make_steps(),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        with pytest.raises(RuntimeError, match="abort-depth-cal"):
            execute_run_spec(
                spec_ab, cas_dir=tmp_path / "cas_abort", backing_dir=backing_abort, app_src=app_src
            )
        time_mod.sleep(0.02)
        assert not any(t.name == "work-subgraph-prefetch" for t in threading.enumerate())

        # 3. Tight WORK_MAX_LOCAL_CAS_GB cap: bg prefetch skips overflow WITHOUT evicting live
        #    inputs, never hits ENOSPC, and full subgraph succeeds cleanly!
        #    ingest = 64 KiB; 3 media blobs = 3 * 32 KiB = 96 KiB -> cap at 112 KiB fits ingest
        #    + manifest + 1 media blob, NOT all 3 media blobs!
        cap_gb = f"{(112 * 1024) / (1024 ** 3):.12f}"
        monkeypatch.setenv("WORK_MAX_LOCAL_CAS_GB", cap_gb)
        backing_cap = tmp_path / "pf_backing_cap"
        with LocalStore(tmp_path / "pf_seed_cap", backing_dir=backing_cap) as seed_cap:
            seed_cap.put_bytes(ingest_bytes)
            seed_cap.put_dir(media_dir)
        pf_mod.WAIT_SENTINEL = None
        pf_mod.FAIL_S0 = False
        spec_cap = backing_cap / "runs" / "pfcap01" / "request.json"
        spec_cap.parent.mkdir(parents=True, exist_ok=True)
        spec_cap.write_text(
            json.dumps(
                RunSpec(
                    run_id="pfcap01",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=_make_steps(),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        cas_cap = tmp_path / "cas_cap"
        cap_err = io.StringIO()
        res_cap = execute_run_spec(
            spec_cap, cas_dir=cas_cap, backing_dir=backing_cap, app_src=app_src, stderr=cap_err
        )
        assert res_cap.status == "succeeded"
        assert res_cap.container_io is not None
        assert res_cap.container_io.hydrated_bytes >= expected_total
        # Verify final output blob bytes are intact on backing store!
        out_art = res_cap.outputs[0]
        with LocalStore(tmp_path / "cas_cap_verify", backing_dir=backing_cap) as ver_st:
            assert ver_st.get_bytes(out_art.ref.digest) == (
                ingest_bytes[:16] + b":geom:2dgs:bake:3:98304"
            )
    finally:
        sys.path.remove(str(app_src))
        for k in list(sys.modules):
            if k == "pfpkg" or k.startswith("pfpkg."):
                del sys.modules[k]


def test_subgraph_prefetcher_fg_pause_lru_priority_and_corrupt_manifest_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify fg pause yields immediately, LRU prioritizes current step, & bad manifests don't crash."""
    import errno
    import time as time_mod

    from work import ArtifactRef
    from work import store as store_mod
    from work.wire import _SubgraphInputPrefetcher

    backing = tmp_path / "pf_unit_backing"
    chunk_sz = 16 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 2)

    # 1. Foreground pause cancels in-flight background prefetch immediately & retries after fg ends!
    big_blob = b"Z" * (chunk_sz * 3 + 123)
    with LocalStore(tmp_path / "seed_pause", backing_dir=backing) as seed_st:
        big_ref = seed_st.put_bytes(big_blob)

    orig_read_chunk = store_mod._read_file_chunk
    bg_entered = threading.Event()
    saw_cancel = threading.Event()
    allow_resume = threading.Event()

    def _gated_read(
        path: Path, offset: int, length: int, *, check_eof: bool = False
    ) -> bytes:
        if not bg_entered.is_set():
            bg_entered.set()
            assert allow_resume.wait(timeout=5.0)
        return orig_read_chunk(path, offset, length, check_eof=check_eof)

    monkeypatch.setattr(store_mod, "_read_file_chunk", _gated_read)
    with LocalStore(tmp_path / "cas_pause", backing_dir=backing) as st_p:
        orig_pf = st_p.prefetch_refs
        calls: list[bool] = []

        def _spy_pf(
            refs: Any,
            *,
            cancel_event: threading.Event | None = None,
            non_evicting: bool = False,
            background: bool = False,
        ) -> tuple[int, int]:
            res = orig_pf(
                refs,
                cancel_event=cancel_event,
                non_evicting=non_evicting,
                background=background,
            )
            calls.append(bool(cancel_event is not None and cancel_event.is_set()))
            if cancel_event is not None and cancel_event.is_set():
                saw_cancel.set()
            return res

        monkeypatch.setattr(st_p, "prefetch_refs", _spy_pf)
        pf_err = io.StringIO()
        pf = _SubgraphInputPrefetcher(st_p, [(), (big_ref,)], stderr=pf_err)
        pf.start()
        try:
            pf.advance_step(0)
            pf.on_hydrate_start()
            pf.on_hydrate_end(True)  # Starts background prefetch of step 1's big_ref!
            assert bg_entered.wait(timeout=5.0)
            # Foreground hydration begins -> MUST set cancel_event immediately!
            pf.on_hydrate_start()
            allow_resume.set()
            assert saw_cancel.wait(timeout=5.0)
            # Interrupted ref MUST NOT be permanently marked _done!
            big_key = (big_ref.kind, big_ref.digest)
            assert big_key not in pf._done
            assert not st_p.blob_path(big_ref.digest).exists()
            # Once foreground hydration ends, prefetcher automatically resumes & completes big_ref!
            pf.on_hydrate_end(True)
            deadline = time_mod.monotonic() + 5.0
            while big_key not in pf._done and time_mod.monotonic() < deadline:
                time_mod.sleep(0.01)
            assert big_key in pf._done
            assert st_p.blob_path(big_ref.digest).read_bytes() == big_blob
            assert calls[0] is True and calls[-1] is False
        finally:
            hb, hn, _ = pf.close()
        assert (hb, hn) == (len(big_blob), 1)
    monkeypatch.setattr(store_mod, "_read_file_chunk", orig_read_chunk)

    # 2. Corrupt manifest & transient ENOSPC never crash background thread & log visibly to stderr!
    bad_json_bytes = b"{not valid utf-8 or json \xff"
    bad_schema_bytes = json.dumps({"kind": "wrong/v99", "entries": []}).encode("utf-8")
    enospc_bytes = b"RETRY_AFTER_ENOSPC" * 100
    with LocalStore(tmp_path / "seed_err", backing_dir=backing) as seed_e:
        bad_json_raw = seed_e.put_bytes(bad_json_bytes)
        bad_schema_raw = seed_e.put_bytes(bad_schema_bytes)
        enospc_ref = seed_e.put_bytes(enospc_bytes)
    bad_json_ref = ArtifactRef(bad_json_raw.digest, len(bad_json_bytes), "manifest")
    bad_schema_ref = ArtifactRef(bad_schema_raw.digest, len(bad_schema_bytes), "manifest")

    with LocalStore(tmp_path / "cas_err", backing_dir=backing) as st_e:
        orig_pf_e = st_e.prefetch_refs
        enospc_tripped = [False]

        def _flaky_pf(
            refs: Any,
            *,
            cancel_event: threading.Event | None = None,
            non_evicting: bool = False,
            background: bool = False,
        ) -> tuple[int, int]:
            ref_list = list(refs)
            if (
                len(ref_list) == 1
                and ref_list[0].digest == enospc_ref.digest
                and not enospc_tripped[0]
            ):
                enospc_tripped[0] = True
                raise OSError(errno.ENOSPC, "temporary scratch full")
            return orig_pf_e(
                ref_list,
                cancel_event=cancel_event,
                non_evicting=non_evicting,
                background=background,
            )

        monkeypatch.setattr(st_e, "prefetch_refs", _flaky_pf)
        err_log = io.StringIO()
        pf_e = _SubgraphInputPrefetcher(
            st_e, [(), (bad_json_ref, bad_schema_ref), (enospc_ref,)], stderr=err_log
        )
        pf_e.start()
        try:
            pf_e.advance_step(0)
            pf_e.on_hydrate_start()
            pf_e.on_hydrate_end(True)
            bad_json_key = (bad_json_ref.kind, bad_json_ref.digest)
            bad_schema_key = (bad_schema_ref.kind, bad_schema_ref.digest)
            enospc_key = (enospc_ref.kind, enospc_ref.digest)
            deadline = time_mod.monotonic() + 5.0
            while (
                not (
                    bad_json_key in pf_e._failed_refs
                    and bad_schema_key in pf_e._failed_refs
                    and enospc_key in pf_e._skipped_at_step
                )
                and time_mod.monotonic() < deadline
            ):
                time_mod.sleep(0.01)
            # Background thread stayed alive (never crashed!), suppressed corrupt manifests in
            # _failed_refs (NOT _done!), left ENOSPC skipped, and logged visibly!
            assert pf_e._thread is not None and pf_e._thread.is_alive()
            assert bad_json_key in pf_e._failed_refs and bad_json_key not in pf_e._done
            assert bad_schema_key in pf_e._failed_refs and bad_schema_key not in pf_e._done
            assert enospc_key not in pf_e._done and enospc_key not in pf_e._failed_refs
            assert enospc_key in pf_e._skipped_at_step
            # Advancing step retries the previously ENOSPC-skipped ref and completes it!
            pf_e.advance_step(1)
            deadline2 = time_mod.monotonic() + 5.0
            while enospc_key not in pf_e._done and time_mod.monotonic() < deadline2:
                time_mod.sleep(0.01)
            assert enospc_key in pf_e._done
            assert st_e.blob_path(enospc_ref.digest).read_bytes() == enospc_bytes
        finally:
            pf_e.close()
        warn_text = err_log.getvalue()
        assert "[work] prefetch warning" in warn_text
        assert "UnicodeDecodeError" in warn_text
        assert "ValueError" in warn_text
        assert "temporary scratch full" in warn_text

    # 3. End-to-end LRU priority: step 1's own inputs (ext + step 0 output) outrank step 2's
    #    speculatively prefetched input in LRU!
    app_src = tmp_path / "lru_src"
    pkg = app_src / "lrupkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "import time\n"
        "from pathlib import Path\n"
        "from work import File, active_executor, output_dir, stage\n"
        "WAIT_FUT: Path | None = None\n"
        "FUT_DIGEST: str = ''\n"
        "S1_LRU_SNAPSHOT: dict[str, int] = {}\n"
        "@stage(op='lrupkg.s0')\n"
        "def s0(a: File[None]) -> File[None]:\n"
        "    if WAIT_FUT is not None:\n"
        "        deadline = time.monotonic() + 5.0\n"
        "        while not WAIT_FUT.is_file() and time.monotonic() < deadline:\n"
        "            time.sleep(0.01)\n"
        "    p = output_dir() / 'out0.bin'\n"
        "    p.write_bytes(b'O0' * (16 * 1024))\n"
        "    return File.from_path(p)\n"
        "@stage(op='lrupkg.s1')\n"
        "def s1(a: File[None], out0: File[None]) -> File[None]:\n"
        "    ex = active_executor()\n"
        "    assert ex is not None and a.ref is not None and out0.ref is not None\n"
        "    lru = ex.store._lru_access\n"
        "    S1_LRU_SNAPSHOT['a'] = lru.get(a.ref.digest, -1)\n"
        "    S1_LRU_SNAPSHOT['out0'] = lru.get(out0.ref.digest, -1)\n"
        "    S1_LRU_SNAPSHOT['fut'] = lru.get(FUT_DIGEST, -1)\n"
        "    p = output_dir() / 'out1.bin'\n"
        "    p.write_bytes((a.path.read_bytes()[:8] + out0.path.read_bytes()[:8]) * (3 * 1024))\n"
        "    return File.from_path(p)\n"
        "@stage(op='lrupkg.s2')\n"
        "def s2(out1: File[None], fut: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'out2.bin'\n"
        "    p.write_bytes(out1.path.read_bytes()[:16] + b':' + fut.path.read_bytes()[:8])\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )
    lru_backing = tmp_path / "lru_backing"
    a_bytes = b"A" * (40 * 1024)
    fut_bytes = b"F" * (32 * 1024)
    with LocalStore(tmp_path / "lru_seed", backing_dir=lru_backing) as lru_seed:
        a_ref = lru_seed.put_bytes(a_bytes)
        fut_ref = lru_seed.put_bytes(fut_bytes)

    # Cap at 112 KiB:
    # - After s0: local has a (40K) + fut (32K, prefetched during s0) + out0 (32K) = 104K <= 112K.
    # - Before s1: touch_refs puts s1's own inputs (a & out0) strictly ABOVE speculative fut!
    # - When s1 writes out1 (48K), eviction MUST evict speculative fut BEFORE a or out0!
    monkeypatch.setenv("WORK_MAX_LOCAL_CAS_GB", f"{(112 * 1024) / (1024 ** 3):.12f}")
    cas_lru = tmp_path / "cas_lru"
    fut_hex = fut_ref.digest.split(":", 1)[1]
    fut_local_p = cas_lru / "blobs" / "sha256" / fut_hex[:2] / fut_hex
    a_hex = a_ref.digest.split(":", 1)[1]
    out0_hex = sha256_bytes(b"O0" * (16 * 1024)).split(":", 1)[1]

    orig_unlink = store_mod._unlink_force
    evicted_data_blobs: list[str] = []

    def _spy_unlink(p: Path) -> None:
        if p.name in (fut_hex, a_hex, out0_hex):
            evicted_data_blobs.append(p.name)
        orig_unlink(p)

    monkeypatch.setattr(store_mod, "_unlink_force", _spy_unlink)
    sys.path.insert(0, str(app_src))
    try:
        lru_mod: Any = __import__(
            "lrupkg.stages", fromlist=["WAIT_FUT", "FUT_DIGEST", "S1_LRU_SNAPSHOT"]
        )
        lru_mod.WAIT_FUT = fut_local_p
        lru_mod.FUT_DIGEST = fut_ref.digest
        lru_mod.S1_LRU_SNAPSHOT.clear()
        a_node = {
            "__work_type__": "handle",
            "kind": "file",
            "ref": a_ref.to_dict(),
            "filename": "a.bin",
            "meta": None,
        }
        fut_node = {
            "__work_type__": "handle",
            "kind": "file",
            "ref": fut_ref.to_dict(),
            "filename": "fut.bin",
            "meta": None,
        }
        steps_lru = (
            SubgraphStepSpec("s0", "lrupkg.stages:s0", {"a": a_node}, {}),
            SubgraphStepSpec(
                "s1",
                "lrupkg.stages:s1",
                {
                    "a": a_node,
                    "out0": {"__work_type__": "step_ref", "step": 0, "path": []},
                },
                {},
            ),
            SubgraphStepSpec(
                "s2",
                "lrupkg.stages:s2",
                {
                    "out1": {"__work_type__": "step_ref", "step": 1, "path": []},
                    "fut": fut_node,
                },
                {},
            ),
        )
        spec_lru = lru_backing / "runs" / "lrun01" / "request.json"
        spec_lru.parent.mkdir(parents=True, exist_ok=True)
        spec_lru.write_text(
            json.dumps(
                RunSpec(
                    run_id="lrun01",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=steps_lru,
                ).to_dict()
            ),
            encoding="utf-8",
        )
        res_lru = execute_run_spec(
            spec_lru, cas_dir=cas_lru, backing_dir=lru_backing, app_src=app_src
        )
        assert res_lru.status == "succeeded"
        # Step 1's own inputs (a and step 0 output out0) MUST outrank speculative fut in LRU!
        assert lru_mod.S1_LRU_SNAPSHOT["a"] > lru_mod.S1_LRU_SNAPSHOT["fut"] > 0
        assert lru_mod.S1_LRU_SNAPSHOT["out0"] > lru_mod.S1_LRU_SNAPSHOT["fut"] > 0
        # First data blob evicted MUST be speculative fut, NOT s1's own a or out0!
        assert evicted_data_blobs and evicted_data_blobs[0] == fut_hex
    finally:
        monkeypatch.setattr(store_mod, "_unlink_force", orig_unlink)
        sys.path.remove(str(app_src))
        for k in list(sys.modules):
            if k == "lrupkg" or k.startswith("lrupkg."):
                del sys.modules[k]


def test_corrupt_future_manifest_prefetched_does_not_crash_earlier_step_with_cas_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With WORK_MAX_LOCAL_CAS_GB set, a corrupt future manifest never crashes earlier steps."""
    import time as time_mod

    from work import ArtifactRef

    app_src = tmp_path / "cm_src"
    pkg = app_src / "cmpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "import time\n"
        "from pathlib import Path\n"
        "from work import Dir, File, output_dir, stage\n"
        "WAIT_BAD_LOCAL: Path | None = None\n"
        "STEPS_RAN: list[str] = []\n"
        "@stage(op='cmpkg.s0')\n"
        "def s0(a: File[None]) -> File[None]:\n"
        "    if WAIT_BAD_LOCAL is not None:\n"
        "        deadline = time.monotonic() + 5.0\n"
        "        while not WAIT_BAD_LOCAL.is_file() and time.monotonic() < deadline:\n"
        "            time.sleep(0.01)\n"
        "    STEPS_RAN.append('s0')\n"
        "    p = output_dir() / 'o0.bin'\n"
        "    p.write_bytes(a.path.read_bytes() + b':s0')\n"
        "    return File.from_path(p)\n"
        "@stage(op='cmpkg.s1')\n"
        "def s1(o0: File[None]) -> File[None]:\n"
        "    STEPS_RAN.append('s1')\n"
        "    p = output_dir() / 'o1.bin'\n"
        "    p.write_bytes(o0.path.read_bytes() + b':s1')\n"
        "    return File.from_path(p)\n"
        "@stage(op='cmpkg.s2')\n"
        "def s2(o1: File[None], bad_dir: Dir[None]) -> File[None]:\n"
        "    STEPS_RAN.append('s2')\n"
        "    p = output_dir() / 'o2.bin'\n"
        "    p.write_bytes(o1.path.read_bytes() + str(bad_dir.path).encode())\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )

    backing = tmp_path / "cm_backing"
    a_bytes = b"VALID-INPUT-A" * 64
    a2_bytes = b"VALID-INPUT-A2" * 64
    bad_manifest_bytes = b"\xff\xfe{not valid utf-8 or json"
    with LocalStore(tmp_path / "cm_seed", backing_dir=backing) as seed_st:
        a_ref = seed_st.put_bytes(a_bytes)
        a2_ref = seed_st.put_bytes(a2_bytes)
        bad_raw = seed_st.put_bytes(bad_manifest_bytes)
    bad_m_ref = ArtifactRef(bad_raw.digest, len(bad_manifest_bytes), "manifest")
    bad_hex = bad_m_ref.digest.split(":", 1)[1]

    a_node = {
        "__work_type__": "handle",
        "kind": "file",
        "ref": a_ref.to_dict(),
        "filename": "a.bin",
        "meta": None,
    }
    a2_node = {
        "__work_type__": "handle",
        "kind": "file",
        "ref": a2_ref.to_dict(),
        "filename": "a2.bin",
        "meta": None,
    }
    bad_dir_node = {
        "__work_type__": "handle",
        "kind": "dir",
        "ref": bad_m_ref.to_dict(),
        "filename": "bad_dir",
        "meta": None,
    }

    monkeypatch.setenv("WORK_MAX_LOCAL_CAS_GB", "0.01")
    sys.path.insert(0, str(app_src))
    try:
        cm_mod: Any = __import__("cmpkg.stages", fromlist=["WAIT_BAD_LOCAL", "STEPS_RAN"])

        # 1. 3-step subgraph: s2's corrupt manifest is prefetched onto local disk during s0.
        #    s0 AND s1 (which runs touch_refs with bad_m ALREADY on local disk!) MUST succeed,
        #    and s2 MUST still fail loud when it owns/reads bad_m!
        cas1 = tmp_path / "cm_cas1"
        bad_local_1 = cas1 / "blobs" / "sha256" / bad_hex[:2] / bad_hex
        cm_mod.WAIT_BAD_LOCAL = bad_local_1
        cm_mod.STEPS_RAN.clear()
        steps3 = (
            SubgraphStepSpec("s0", "cmpkg.stages:s0", {"a": a_node}, {}),
            SubgraphStepSpec(
                "s1",
                "cmpkg.stages:s1",
                {"o0": {"__work_type__": "step_ref", "step": 0, "path": []}},
                {},
            ),
            SubgraphStepSpec(
                "s2",
                "cmpkg.stages:s2",
                {
                    "o1": {"__work_type__": "step_ref", "step": 1, "path": []},
                    "bad_dir": bad_dir_node,
                },
                {},
            ),
        )
        spec1 = backing / "runs" / "cmrun01" / "request.json"
        spec1.parent.mkdir(parents=True, exist_ok=True)
        spec1.write_text(
            json.dumps(
                RunSpec(
                    run_id="cmrun01",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=steps3,
                ).to_dict()
            ),
            encoding="utf-8",
        )
        with pytest.raises((UnicodeDecodeError, ValueError)):
            execute_run_spec(spec1, cas_dir=cas1, backing_dir=backing, app_src=app_src)
        assert bad_local_1.is_file(), "Expected s2 corrupt manifest to be prefetched onto local disk"
        assert cm_mod.STEPS_RAN == ["s0", "s1"], (
            f"Earlier steps must succeed and owning step s2 must fail before body: {cm_mod.STEPS_RAN}"
        )

        # 2. 2-step subgraph with corrupt Step 1 manifest ALREADY on local disk before Step 0:
        #    Step 0 MUST NOT crash in touch_refs, and Step 1 MUST fail loud!
        cas2 = tmp_path / "cm_cas2"
        with LocalStore(cas2, backing_dir=backing) as pre_st:
            pre_st.put_bytes(bad_manifest_bytes)
        cm_mod.WAIT_BAD_LOCAL = None
        cm_mod.STEPS_RAN.clear()
        steps2 = (
            SubgraphStepSpec("s0", "cmpkg.stages:s0", {"a": a2_node}, {}),
            SubgraphStepSpec(
                "s1",
                "cmpkg.stages:s2",
                {
                    "o1": {"__work_type__": "step_ref", "step": 0, "path": []},
                    "bad_dir": bad_dir_node,
                },
                {},
            ),
        )
        spec2 = backing / "runs" / "cmrun02" / "request.json"
        spec2.parent.mkdir(parents=True, exist_ok=True)
        spec2.write_text(
            json.dumps(
                RunSpec(
                    run_id="cmrun02",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=steps2,
                ).to_dict()
            ),
            encoding="utf-8",
        )
        with pytest.raises((UnicodeDecodeError, ValueError)):
            execute_run_spec(spec2, cas_dir=cas2, backing_dir=backing, app_src=app_src)
        assert cm_mod.STEPS_RAN == ["s0"]
        _ = time_mod.monotonic()
    finally:
        sys.path.remove(str(app_src))
        for k in list(sys.modules):
            if k == "cmpkg" or k.startswith("cmpkg."):
                del sys.modules[k]


def test_zero_hydrate_step_preserves_bg_prefetch_and_overlapping_fg_coalesces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Zero-hydrate steps never cancel bg prefetch; overlapping fg coalesces onto 1 download."""
    from work import store as store_mod
    from work.wire import _SubgraphInputPrefetcher

    chunk_sz = 16 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 2)

    app_src = tmp_path / "ho_src"
    pkg = app_src / "hopkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "import threading\n"
        "from work import File, output_dir, stage\n"
        "BG_ENTERED: threading.Event | None = None\n"
        "S1_ENTERED: threading.Event | None = None\n"
        "ALLOW_BG_FINISH: threading.Event | None = None\n"
        "@stage(op='hopkg.s0')\n"
        "def s0(a: File[None]) -> File[None]:\n"
        "    if BG_ENTERED is not None:\n"
        "        assert BG_ENTERED.wait(timeout=5.0), 'bg prefetch never started during s0'\n"
        "    p = output_dir() / 'o0.bin'\n"
        "    p.write_bytes(a.path.read_bytes()[:16] + b':o0')\n"
        "    return File.from_path(p)\n"
        "@stage(op='hopkg.s1_local')\n"
        "def s1_local(a: File[None], o0: File[None]) -> File[None]:\n"
        "    if S1_ENTERED is not None:\n"
        "        S1_ENTERED.set()\n"
        "    if ALLOW_BG_FINISH is not None:\n"
        "        ALLOW_BG_FINISH.set()\n"
        "    p = output_dir() / 'o1.bin'\n"
        "    p.write_bytes(a.path.read_bytes()[:8] + o0.path.read_bytes()[:8])\n"
        "    return File.from_path(p)\n"
        "@stage(op='hopkg.s2_consume')\n"
        "def s2_consume(prev: File[None], target: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'o2.bin'\n"
        "    p.write_bytes(prev.path.read_bytes()[:12] + b':' + target.path.read_bytes()[:12])\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )

    backing = tmp_path / "ho_backing"
    a_bytes = b"A" * 4096
    target_bytes = b"T" * (chunk_sz * 3 + 511)
    with LocalStore(tmp_path / "ho_seed", backing_dir=backing) as seed_st:
        a_ref = seed_st.put_bytes(a_bytes)
        t_ref = seed_st.put_bytes(target_bytes)
    t_hex = t_ref.digest.split(":", 1)[1]

    a_node = {
        "__work_type__": "handle",
        "kind": "file",
        "ref": a_ref.to_dict(),
        "filename": "a.bin",
        "meta": None,
    }
    t_node = {
        "__work_type__": "handle",
        "kind": "file",
        "ref": t_ref.to_dict(),
        "filename": "target.bin",
        "meta": None,
    }

    orig_hyd_blob = store_mod._hydrate_backing_blob
    orig_read_chunk = store_mod._read_file_chunk

    sys.path.insert(0, str(app_src))
    try:
        ho_mod: Any = __import__(
            "hopkg.stages", fromlist=["BG_ENTERED", "S1_ENTERED", "ALLOW_BG_FINISH"]
        )

        # 1. Zero-hydrate intermediate step (s1_local: inputs a & o0 already local!) MUST NOT
        #    cancel s2's in-flight background prefetch of `target`!
        bg_entered_1 = threading.Event()
        s1_entered_1 = threading.Event()
        allow_bg_1 = threading.Event()
        target_hyd_calls_1 = 0
        target_cancel_seen_1 = False
        c_lock = threading.Lock()

        def _spy_hyd_1(
            bp: Path,
            tmp: Path,
            size: int,
            *,
            max_workers: int | None = None,
            cancel_event: threading.Event | None = None,
            mem_sem: threading.BoundedSemaphore | None = None,
            ready_budget: store_mod._ReadyMemBudget | None = None,
        ) -> str:
            nonlocal target_hyd_calls_1, target_cancel_seen_1
            if bp.name == t_hex:
                with c_lock:
                    target_hyd_calls_1 += 1
                try:
                    return orig_hyd_blob(
                        bp,
                        tmp,
                        size,
                        max_workers=max_workers,
                        cancel_event=cancel_event,
                        mem_sem=mem_sem,
                        ready_budget=ready_budget,
                    )
                except store_mod._HydrationCancelled:
                    with c_lock:
                        target_cancel_seen_1 = True
                    raise
            return orig_hyd_blob(
                bp,
                tmp,
                size,
                max_workers=max_workers,
                cancel_event=cancel_event,
                mem_sem=mem_sem,
                ready_budget=ready_budget,
            )

        def _gated_read_1(
            path: Path, offset: int, length: int, *, check_eof: bool = False
        ) -> bytes:
            if path.name == t_hex and offset == 0 and not bg_entered_1.is_set():
                bg_entered_1.set()
                assert allow_bg_1.wait(timeout=5.0)
            return orig_read_chunk(path, offset, length, check_eof=check_eof)

        ho_mod.BG_ENTERED = bg_entered_1
        ho_mod.S1_ENTERED = s1_entered_1
        ho_mod.ALLOW_BG_FINISH = allow_bg_1
        monkeypatch.setattr(store_mod, "_hydrate_backing_blob", _spy_hyd_1)
        monkeypatch.setattr(store_mod, "_read_file_chunk", _gated_read_1)

        spec1 = backing / "runs" / "horun01" / "request.json"
        spec1.parent.mkdir(parents=True, exist_ok=True)
        spec1.write_text(
            json.dumps(
                RunSpec(
                    run_id="horun01",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=(
                        SubgraphStepSpec("s0", "hopkg.stages:s0", {"a": a_node}, {}),
                        SubgraphStepSpec(
                            "s1",
                            "hopkg.stages:s1_local",
                            {
                                "a": a_node,
                                "o0": {"__work_type__": "step_ref", "step": 0, "path": []},
                            },
                            {},
                        ),
                        SubgraphStepSpec(
                            "s2",
                            "hopkg.stages:s2_consume",
                            {
                                "prev": {"__work_type__": "step_ref", "step": 1, "path": []},
                                "target": t_node,
                            },
                            {},
                        ),
                    ),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        res1 = execute_run_spec(
            spec1, cas_dir=tmp_path / "ho_cas1", backing_dir=backing, app_src=app_src
        )
        assert res1.status == "succeeded"
        assert s1_entered_1.is_set()
        assert target_cancel_seen_1 is False, "Zero-hydrate s1 wrongly cancelled s2's bg prefetch!"
        assert target_hyd_calls_1 == 1, f"Expected strictly 1 download, got {target_hyd_calls_1}"

        # 2. Foreground step needing the EXACT blob currently in-flight in background prefetch
        #    MUST coalesce onto it (1 download total, NEVER cancelled & restarted from byte 0)!
        bg_entered_2 = threading.Event()
        allow_bg_2 = threading.Event()
        target_hyd_calls_2 = 0
        target_cancel_seen_2 = False

        def _spy_hyd_2(
            bp: Path,
            tmp: Path,
            size: int,
            *,
            max_workers: int | None = None,
            cancel_event: threading.Event | None = None,
            mem_sem: threading.BoundedSemaphore | None = None,
            ready_budget: store_mod._ReadyMemBudget | None = None,
        ) -> str:
            nonlocal target_hyd_calls_2, target_cancel_seen_2
            if bp.name == t_hex:
                with c_lock:
                    target_hyd_calls_2 += 1
                try:
                    return orig_hyd_blob(
                        bp,
                        tmp,
                        size,
                        max_workers=max_workers,
                        cancel_event=cancel_event,
                        mem_sem=mem_sem,
                        ready_budget=ready_budget,
                    )
                except store_mod._HydrationCancelled:
                    with c_lock:
                        target_cancel_seen_2 = True
                    raise
            return orig_hyd_blob(
                bp,
                tmp,
                size,
                max_workers=max_workers,
                cancel_event=cancel_event,
                mem_sem=mem_sem,
                ready_budget=ready_budget,
            )

        def _gated_read_2(
            path: Path, offset: int, length: int, *, check_eof: bool = False
        ) -> bytes:
            if path.name == t_hex and offset == 0 and not bg_entered_2.is_set():
                bg_entered_2.set()
                # Release after 0.15s: long enough for s0 to finish and s1 to enter
                # on_hydrate_start({t_ref.digest}) and coalesce onto _in_flight_hydrations!
                threading.Timer(0.15, allow_bg_2.set).start()
                assert allow_bg_2.wait(timeout=5.0)
            return orig_read_chunk(path, offset, length, check_eof=check_eof)

        ho_mod.BG_ENTERED = bg_entered_2
        ho_mod.S1_ENTERED = None
        ho_mod.ALLOW_BG_FINISH = None
        monkeypatch.setattr(store_mod, "_hydrate_backing_blob", _spy_hyd_2)
        monkeypatch.setattr(store_mod, "_read_file_chunk", _gated_read_2)

        spec2 = backing / "runs" / "horun02" / "request.json"
        spec2.parent.mkdir(parents=True, exist_ok=True)
        spec2.write_text(
            json.dumps(
                RunSpec(
                    run_id="horun02",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=(
                        SubgraphStepSpec("s0", "hopkg.stages:s0", {"a": a_node}, {}),
                        SubgraphStepSpec(
                            "s1",
                            "hopkg.stages:s2_consume",
                            {
                                "prev": {"__work_type__": "step_ref", "step": 0, "path": []},
                                "target": t_node,
                            },
                            {},
                        ),
                    ),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        res2 = execute_run_spec(
            spec2, cas_dir=tmp_path / "ho_cas2", backing_dir=backing, app_src=app_src
        )
        assert res2.status == "succeeded"
        assert target_cancel_seen_2 is False, "Overlapping foreground wrongly cancelled bg prefetch!"
        assert target_hyd_calls_2 == 1, f"Expected 1 coalesced download, got {target_hyd_calls_2}"

        # 3. Direct unit check: disjoint needed_digests STILL cancels active background prefetch,
        #    while overlapping needed_digests leaves active_cancel unset!
        monkeypatch.setattr(store_mod, "_hydrate_backing_blob", orig_hyd_blob)
        bg_ent_3 = threading.Event()
        rel_3 = threading.Event()

        def _gated_read_3(
            path: Path, offset: int, length: int, *, check_eof: bool = False
        ) -> bytes:
            if path.name == t_hex and offset == 0 and not bg_ent_3.is_set():
                bg_ent_3.set()
                assert rel_3.wait(timeout=5.0)
            return orig_read_chunk(path, offset, length, check_eof=check_eof)

        monkeypatch.setattr(store_mod, "_read_file_chunk", _gated_read_3)
        with LocalStore(tmp_path / "ho_cas3", backing_dir=backing) as st3:
            pf3 = _SubgraphInputPrefetcher(st3, [(), (t_ref,)], stderr=io.StringIO())
            pf3.start()
            try:
                pf3.advance_step(0, all_inputs_local=True)
                assert bg_ent_3.wait(timeout=5.0)
                # Overlapping digest MUST NOT set active_cancel!
                pf3.on_hydrate_start(frozenset({t_ref.digest}))
                assert pf3._active_cancel is not None and not pf3._active_cancel.is_set()
                pf3.on_hydrate_end(True)
                # Disjoint digest MUST set active_cancel immediately!
                pf3.on_hydrate_start(frozenset({a_ref.digest}))
                assert pf3._active_cancel is not None and pf3._active_cancel.is_set()
                rel_3.set()
                pf3.on_hydrate_end(True)
            finally:
                pf3.close()
    finally:
        monkeypatch.setattr(store_mod, "_hydrate_backing_blob", orig_hyd_blob)
        monkeypatch.setattr(store_mod, "_read_file_chunk", orig_read_chunk)
        sys.path.remove(str(app_src))
        for k in list(sys.modules):
            if k == "hopkg" or k.startswith("hopkg."):
                del sys.modules[k]


def test_sha_corrupted_future_manifest_on_disk_never_aborts_earlier_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P0 #1 regression: SHA-corrupted local manifest for future step never aborts earlier step."""
    import os
    import stat

    from work import ArtifactRef
    from work.wire import _SubgraphInputPrefetcher

    app_src = tmp_path / "shac_src"
    pkg = app_src / "shacpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "from work import Dir, File, output_dir, stage\n"
        "STEPS_RAN: list[str] = []\n"
        "@stage(op='shacpkg.s0')\n"
        "def s0(a: File[None]) -> File[None]:\n"
        "    STEPS_RAN.append('s0')\n"
        "    p = output_dir() / 'o0.bin'\n"
        "    p.write_bytes(a.path.read_bytes() + b':s0')\n"
        "    return File.from_path(p)\n"
        "@stage(op='shacpkg.s1')\n"
        "def s1(o0: File[None], bad_dir: Dir[None]) -> File[None]:\n"
        "    STEPS_RAN.append('s1')\n"
        "    p = output_dir() / 'o1.bin'\n"
        "    p.write_bytes(o0.path.read_bytes() + str(bad_dir.path).encode())\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )

    backing = tmp_path / "shac_backing"
    cas_dir = tmp_path / "shac_cas"
    a_bytes = b"VALID-STEP0-INPUT" * 32
    child_bytes = b"CHILD-BLOB"
    with LocalStore(tmp_path / "shac_seed", backing_dir=backing) as seed_st:
        a_ref = seed_st.put_bytes(a_bytes)
        c_ref = seed_st.put_bytes(child_bytes)
        m_payload = json.dumps(
            {
                "kind": "manifest/v0",
                "entries": [{"path": "c.bin", "address": c_ref.digest, "size": len(child_bytes)}],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        m_raw = seed_st.put_bytes(m_payload)
    bad_m_ref = ArtifactRef(m_raw.digest, len(m_payload), "manifest")

    # Place manifest in local CAS and mutate its bytes on disk so SHA check raises IntegrityError!
    with LocalStore(cas_dir, backing_dir=backing, max_local_bytes=1024 * 1024) as pre_st:
        pre_st.put_bytes(m_payload)
        m_local = pre_st.blob_path(bad_m_ref.digest)
        os.chmod(m_local, stat.S_IWRITE | stat.S_IREAD)
        m_local.write_bytes(b"CORRUPTED-SHA-ON-DISK!")

        # 1. Canonical expand_local_manifest_digests: None if absent, raises loud by default,
        #    and returns None on corrupt payloads ONLY when ignore_corrupt=True!
        assert pre_st.expand_local_manifest_digests(a_ref.digest) is None
        with pytest.raises(IntegrityError):
            pre_st.expand_local_manifest_digests(bad_m_ref.digest)
        assert pre_st.expand_local_manifest_digests(bad_m_ref.digest, ignore_corrupt=True) is None
        # 2. Default touch_refs fails loud with IntegrityError; ignore_corrupt_manifests skips it!
        with pytest.raises(IntegrityError):
            pre_st.touch_refs([bad_m_ref], ignore_corrupt_manifests=False)
        pre_st.touch_refs([bad_m_ref], ignore_corrupt_manifests=True)
        # 3. _ref_overlaps_digests returns False cleanly instead of crashing foreground thread!
        assert (
            _SubgraphInputPrefetcher._ref_overlaps_digests(
                pre_st, bad_m_ref, frozenset({a_ref.digest})
            )
            is False
        )
        # 4. Default missing_ref_digests fails loud (matching touch_refs);
        #    ignore_corrupt_manifests=True skips corrupt local manifest cleanly!
        with pytest.raises(IntegrityError):
            pre_st.missing_ref_digests([bad_m_ref])
        assert (
            pre_st.missing_ref_digests([bad_m_ref], ignore_corrupt_manifests=True) == frozenset()
        )

    monkeypatch.setenv("WORK_MAX_LOCAL_CAS_GB", "0.01")
    sys.path.insert(0, str(app_src))
    try:
        shac_mod: Any = __import__("shacpkg.stages", fromlist=["STEPS_RAN"])
        shac_mod.STEPS_RAN.clear()
        a_node = {
            "__work_type__": "handle",
            "kind": "file",
            "ref": a_ref.to_dict(),
            "filename": "a.bin",
            "meta": None,
        }
        bad_dir_node = {
            "__work_type__": "handle",
            "kind": "dir",
            "ref": bad_m_ref.to_dict(),
            "filename": "bad_dir",
            "meta": None,
        }
        spec_p = backing / "runs" / "shac01" / "request.json"
        spec_p.parent.mkdir(parents=True, exist_ok=True)
        spec_p.write_text(
            json.dumps(
                RunSpec(
                    run_id="shac01",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=(
                        SubgraphStepSpec("s0", "shacpkg.stages:s0", {"a": a_node}, {}),
                        SubgraphStepSpec(
                            "s1",
                            "shacpkg.stages:s1",
                            {
                                "o0": {"__work_type__": "step_ref", "step": 0, "path": []},
                                "bad_dir": bad_dir_node,
                            },
                            {},
                        ),
                    ),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        with pytest.raises(IntegrityError):
            execute_run_spec(spec_p, cas_dir=cas_dir, backing_dir=backing, app_src=app_src)
        # Step 0 succeeded despite SHA-corrupted future manifest; owning step 1 failed loud!
        assert shac_mod.STEPS_RAN == ["s0"]
    finally:
        sys.path.remove(str(app_src))
        for k in list(sys.modules):
            if k == "shacpkg" or k.startswith("shacpkg."):
                del sys.modules[k]


def test_prefetcher_kind_digest_eviction_re_prefetch_shutdown_stats_and_lru_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1 #7/#8 + P2: (kind, digest) keys, eviction re-prefetch, shutdown stats, LRU order, no blob reads."""
    import time as time_mod

    from work import ArtifactRef, File, LocalInProcExecutor, output_dir, stage
    from work import store as store_mod
    from work.wire import _SubgraphInputPrefetcher

    backing = tmp_path / "pf78_backing"
    child_bytes = b"CHILD-DATA" * 64
    with LocalStore(tmp_path / "pf78_seed", backing_dir=backing) as seed_st:
        child_ref = seed_st.put_bytes(child_bytes)
        man_bytes = json.dumps(
            {
                "kind": "manifest/v0",
                "entries": [
                    {"path": "c.bin", "address": child_ref.digest, "size": len(child_bytes)}
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        man_blob_ref = seed_st.put_bytes(man_bytes)
        evict_ref = seed_st.put_bytes(b"EVICT-ME" * 128)
        shut_ref = seed_st.put_bytes(b"SHUTDOWN-STAT" * 64)
    man_typed_ref = ArtifactRef(man_blob_ref.digest, len(man_bytes), "manifest")

    # 1. (blob, d) completion MUST NOT suppress (manifest, d) from prefetching child blobs,
    #    AND evicting a previously-prefetched ref MUST trigger re-prefetch on next step advance!
    with LocalStore(tmp_path / "pf78_cas", backing_dir=backing) as st:
        pf = _SubgraphInputPrefetcher(
            st, [(), (man_blob_ref, evict_ref), (man_typed_ref,)], stderr=io.StringIO()
        )
        pf.start()
        try:
            pf.advance_step(0, all_inputs_local=True)
            deadline = time_mod.monotonic() + 5.0
            while (
                not (
                    ("blob", man_blob_ref.digest) in pf._done
                    and ("manifest", man_typed_ref.digest) in pf._done
                    and ("blob", evict_ref.digest) in pf._done
                )
                and time_mod.monotonic() < deadline
            ):
                time_mod.sleep(0.01)
            assert ("blob", man_blob_ref.digest) in pf._done
            assert ("manifest", man_typed_ref.digest) in pf._done
            assert st.blob_path(child_ref.digest).is_file()

            # Simulate LRU eviction of `evict_ref` and `child_ref`, then advance step -> re-prefetched!
            st.release_mirrored_blobs([evict_ref.digest, child_ref.digest])
            assert not st.blob_path(child_ref.digest).exists()
            pf.advance_step(1, all_inputs_local=True)
            deadline2 = time_mod.monotonic() + 5.0
            while (
                not st.blob_path(child_ref.digest).is_file()
                and time_mod.monotonic() < deadline2
            ):
                time_mod.sleep(0.01)
            assert st.blob_path(child_ref.digest).read_bytes() == child_bytes
        finally:
            pf.close()

    # 2. Shutdown right after a blob finishes hydrating still reports completed bg stats!
    with LocalStore(tmp_path / "pf78_shut", backing_dir=backing) as st_s:
        orig_pf_refs = st_s.prefetch_refs
        hydrated_ready = threading.Event()
        release_return = threading.Event()

        def _pause_after_hydrate(
            refs: Any,
            *,
            cancel_event: threading.Event | None = None,
            non_evicting: bool = False,
            background: bool = False,
        ) -> tuple[int, int]:
            res = orig_pf_refs(
                refs,
                cancel_event=cancel_event,
                non_evicting=non_evicting,
                background=background,
            )
            hydrated_ready.set()
            assert release_return.wait(timeout=5.0)
            return res

        monkeypatch.setattr(st_s, "prefetch_refs", _pause_after_hydrate)
        pf_s = _SubgraphInputPrefetcher(st_s, [(), (shut_ref,)], stderr=io.StringIO())
        pf_s.start()
        pf_s.advance_step(0, all_inputs_local=True)
        assert hydrated_ready.wait(timeout=5.0)
        close_out: list[tuple[int, int, float]] = []

        def _do_close() -> None:
            close_out.append(pf_s.close())

        t_cl = threading.Thread(target=_do_close)
        t_cl.start()
        deadline_cl = time_mod.monotonic() + 5.0
        while not pf_s._stop.is_set() and time_mod.monotonic() < deadline_cl:
            time_mod.sleep(0.005)
        release_return.set()
        t_cl.join(timeout=5.0)
        assert len(close_out) == 1
        assert close_out[0][0] == shut_ref.size_bytes
        assert close_out[0][1] == 1
        assert close_out[0][2] >= 0.0

    # 3. Descending future-step LRU priority: step 1's future input strictly outranks step 3's!
    app_src = tmp_path / "desc_src"
    pkg = app_src / "descpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "from work import File, active_executor, output_dir, stage\n"
        "NEAR_D: str = ''\n"
        "FAR_D: str = ''\n"
        "LRU_SNAP: dict[str, int] = {}\n"
        "@stage(op='descpkg.s0')\n"
        "def s0(cur: File[None]) -> File[None]:\n"
        "    ex = active_executor()\n"
        "    assert ex is not None and cur.ref is not None\n"
        "    LRU_SNAP['cur'] = ex.store._lru_access.get(cur.ref.digest, -1)\n"
        "    LRU_SNAP['near'] = ex.store._lru_access.get(NEAR_D, -1)\n"
        "    LRU_SNAP['far'] = ex.store._lru_access.get(FAR_D, -1)\n"
        "    p = output_dir() / 'o0.bin'\n"
        "    p.write_bytes(b'o0')\n"
        "    return File.from_path(p)\n"
        "@stage(op='descpkg.use')\n"
        "def use(prev: File[None], x: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'ox.bin'\n"
        "    p.write_bytes(prev.path.read_bytes() + x.path.read_bytes()[:4])\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )
    desc_cas = tmp_path / "desc_cas"
    with LocalStore(desc_cas, backing_dir=backing) as pre_d:
        cur_ref = pre_d.put_bytes(b"CUR" * 32)
        near_ref = pre_d.put_bytes(b"NEAR" * 32)
        far_ref = pre_d.put_bytes(b"FAR" * 32)
    monkeypatch.setenv("WORK_MAX_LOCAL_CAS_GB", "0.01")
    sys.path.insert(0, str(app_src))
    try:
        dm: Any = __import__("descpkg.stages", fromlist=["NEAR_D", "FAR_D", "LRU_SNAP"])
        dm.NEAR_D = near_ref.digest
        dm.FAR_D = far_ref.digest
        dm.LRU_SNAP.clear()

        def _hnode(r: ArtifactRef, fn: str) -> dict[str, Any]:
            return {
                "__work_type__": "handle",
                "kind": "file",
                "ref": r.to_dict(),
                "filename": fn,
                "meta": None,
            }

        desc_spec = backing / "runs" / "desc01" / "request.json"
        desc_spec.parent.mkdir(parents=True, exist_ok=True)
        desc_spec.write_text(
            json.dumps(
                RunSpec(
                    run_id="desc01",
                    target_ref=SUBGRAPH_TARGET_REF,
                    inputs={},
                    params={},
                    dirty=False,
                    target_name="cloudrun-blackwell",
                    steps=(
                        SubgraphStepSpec("s0", "descpkg.stages:s0", {"cur": _hnode(cur_ref, "c")}, {}),
                        SubgraphStepSpec(
                            "s1",
                            "descpkg.stages:use",
                            {
                                "prev": {"__work_type__": "step_ref", "step": 0, "path": []},
                                "x": _hnode(near_ref, "n"),
                            },
                            {},
                        ),
                        SubgraphStepSpec(
                            "s2",
                            "descpkg.stages:use",
                            {
                                "prev": {"__work_type__": "step_ref", "step": 1, "path": []},
                                "x": _hnode(far_ref, "f"),
                            },
                            {},
                        ),
                    ),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        res_d = execute_run_spec(desc_spec, cas_dir=desc_cas, backing_dir=backing, app_src=app_src)
        assert res_d.status == "succeeded"
        assert dm.LRU_SNAP["cur"] > dm.LRU_SNAP["near"] > dm.LRU_SNAP["far"] > 0
    finally:
        sys.path.remove(str(app_src))
        for k in list(sys.modules):
            if k == "descpkg" or k.startswith("descpkg."):
                del sys.modules[k]

    # 4. Post-stage release (release_backed_inputs=True) NEVER reads/hashes kept data blobs!
    with LocalStore(tmp_path / "rel_cas", backing_dir=backing) as st_rel:
        cur_in_ref = st_rel.put_bytes(b"RELEASE-ME" * 64)
        keep_blob_ref = st_rel.put_bytes(b"BIG-FUTURE-DATA" * 256)
        st_rel.put_bytes(child_bytes)
        st_rel.put_bytes(man_bytes)
        read_local_seen: list[str] = []
        orig_read_local = st_rel.read_local_bytes_if_present

        def _spy_read_local(digest: str) -> bytes | None:
            read_local_seen.append(digest)
            return orig_read_local(digest)

        monkeypatch.setattr(st_rel, "read_local_bytes_if_present", _spy_read_local)
        ex_rel = LocalInProcExecutor(st_rel, release_backed_inputs=True)
        ex_rel.set_keep_backed_refs([keep_blob_ref, man_typed_ref])

        @stage(op="test.rel_no_read")
        def _rel_stage(inp: File[None]) -> File[None]:
            out_p = output_dir() / "done.bin"
            out_p.write_bytes(inp.path.read_bytes()[:8])
            return File.from_path(out_p)

        ex_rel.run(_rel_stage, (File(cur_in_ref, "in.bin", None),), {})
        assert keep_blob_ref.digest not in read_local_seen
        assert child_ref.digest not in read_local_seen
        assert not st_rel.blob_path(cur_in_ref.digest).exists()  # Unneeded input released!
        assert st_rel.blob_path(keep_blob_ref.digest).is_file()  # Kept blob preserved!
        assert st_rel.blob_path(child_ref.digest).is_file()  # Kept manifest child preserved!
        _ = store_mod._HYDRATE_CHUNK_BYTES
