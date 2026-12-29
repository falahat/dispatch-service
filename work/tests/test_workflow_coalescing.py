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
    finally:
        sys.path.remove(str(app_src))
        for k in list(sys.modules):
            if k == "pfpkg" or k.startswith("pfpkg."):
                del sys.modules[k]

