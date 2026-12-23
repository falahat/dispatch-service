"""End-to-end tests for durable stage telemetry, RSS/VRAM/driver provenance, and `work history`."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import time
import types
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import cli as cli_mod
from work import executor as executor_mod
from work.cloudrun import (
    AutoRoutingExecutor,
    CloudRunPushExecutor,
    ExecutionStatus,
    execute_run_spec,
    parse_telemetry_run,
    sync_telemetry_from_target,
)
from work.config import ClientConfig, CloudRunTargetSpec, EnvLock, EnvSpec, PlatformConfig
from work.executor import LocalInProcExecutor, TargetSpec, probe_local_gpu_info
from work.gcs import GcloudCliTransport, GcsCasClient
from work.stage import extract_output_meta, output_dir, stage, use_executor, workflow
from work.store import LocalStore
from work.types import (
    CasMissError,
    File,
    IntegrityError,
    ModelRef,
    Provenance,
    Resources,
    StageRunRecord,
)


class _TestGcsTransport:
    """In-memory/filesystem GCS transport recording read/write/list operations."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.read_paths: list[str] = []
        self.written_paths: list[str] = []
        self.listed_prefixes: list[str] = []

    def obj_path(self, bucket: str, object_path: str) -> Path:
        return self.root / bucket / Path(*object_path.lstrip("/").split("/"))

    def exists(self, bucket: str, object_path: str) -> bool:
        return self.obj_path(bucket, object_path).is_file()

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        self.read_paths.append(object_path)
        p = self.obj_path(bucket, object_path)
        return p.read_bytes() if p.is_file() else None

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        p = self.obj_path(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        self.written_paths.append(object_path)
        return True

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        p = self.obj_path(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, p)
        self.written_paths.append(object_path)
        return True

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        p = self.obj_path(bucket, object_path)
        if not p.is_file():
            raise CasMissError(f"gs://{bucket}/{object_path}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)

    def list_objects(self, bucket: str, prefix: str) -> list[str]:
        self.listed_prefixes.append(prefix)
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
    """In-process Cloud Run Job transport calling real `execute_run_spec` on shared GCS dir."""

    def __init__(
        self,
        gcs: _TestGcsTransport,
        *,
        scratch_root: Path,
        app_src: Path,
        poll_error: BaseException | None = None,
    ) -> None:
        self.gcs = gcs
        self.scratch_root = scratch_root
        self.app_src = app_src
        self.poll_error = poll_error
        self.statuses: dict[str, ExecutionStatus] = {}
        self.cancelled: list[str] = []
        self.counter = 0

    def start_execution(
        self,
        target: CloudRunTargetSpec,
        *,
        env_vars: Mapping[str, str],
        task_timeout_s: int,
    ) -> str:
        self.counter += 1
        name = f"{target.job}-exec-{self.counter:03d}"
        if self.poll_error is not None:
            self.statuses[name] = ExecutionStatus("running", "in-flight")
            return name
        mount = target.gcs_cas_mount.rstrip("/") + "/"
        rel = env_vars["WORK_RUN_SPEC"][len(mount):]
        backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
        spec_p = backing / Path(*rel.split("/"))
        try:
            execute_run_spec(
                spec_p,
                cas_dir=self.scratch_root / f"cas_{self.counter}",
                backing_dir=backing,
                app_src=self.app_src,
            )
            self.statuses[name] = ExecutionStatus("succeeded", "ok")
        except Exception as exc:
            self.statuses[name] = ExecutionStatus("failed", str(exc))
        return name

    def poll_execution(self, target: CloudRunTargetSpec, execution_name: str) -> ExecutionStatus:
        if self.poll_error is not None:
            raise self.poll_error
        return self.statuses[execution_name]

    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
        self.cancelled.append(execution_name)
        self.statuses[execution_name] = ExecutionStatus("cancelled", "cancelled")


def _write_pkg_stage(root: Path, name: str, body: str) -> Path:
    pkg = root / name
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    mod_p = pkg / "pipeline.py"
    mod_p.write_text(body, encoding="utf-8")
    return mod_p


def _make_git_repo(root: Path) -> str:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
    (root / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "init"], check=True)
    return subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()


def test_local_rss_sampler_vram_guard_gpu_probe_modelref_and_strict_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify daemon RSS peak sampling, transient GPU probe retry, CUDA error guard,
    unique multi-stage invocation PKs, ModelRef output_meta redaction, and strict schema."""
    # 1. Transient nvidia-smi timeout MUST NOT be permanently cached; retry succeeds later.
    monkeypatch.setattr(executor_mod, "_CACHED_SMI_INFO", None)
    monkeypatch.setattr(executor_mod, "_SMI_UNAVAILABLE", False)
    calls = {"n": 0}

    def _flaky_smi(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise subprocess.TimeoutExpired(cmd="nvidia-smi", timeout=2.0)
        return subprocess.CompletedProcess(
            args[0], 0, stdout="NVIDIA RTX 4090, 550.90.07\n", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", _flaky_smi)
    monkeypatch.delitem(sys.modules, "torch", raising=False)
    assert probe_local_gpu_info() == ("", "")
    assert "torch" not in sys.modules
    # Second call retries and succeeds, then caches.
    assert probe_local_gpu_info() == ("NVIDIA RTX 4090", "550.90.07")
    assert probe_local_gpu_info() == ("NVIDIA RTX 4090", "550.90.07")
    assert calls["n"] == 2

    # When torch is already in sys.modules, driver_version is STILL preserved!
    fake_torch: Any = types.ModuleType("torch")
    fake_cuda = types.SimpleNamespace(
        is_available=lambda: True,
        get_device_name=lambda _idx: "NVIDIA RTX 4090 (Torch)",
        reset_peak_memory_stats=lambda: None,
        max_memory_allocated=lambda: 512 * 1024 * 1024,
        max_memory_reserved=lambda: 768 * 1024 * 1024,
    )
    fake_torch.cuda = fake_cuda
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    assert probe_local_gpu_info() == ("NVIDIA RTX 4090 (Torch)", "550.90.07")

    # 2. Permanent FileNotFoundError caches _SMI_UNAVAILABLE so CPU hosts don't keep spawning.
    monkeypatch.setattr(executor_mod, "_CACHED_SMI_INFO", None)
    monkeypatch.setattr(executor_mod, "_SMI_UNAVAILABLE", False)
    monkeypatch.delitem(sys.modules, "torch", raising=False)
    fnf_calls = {"n": 0}

    def _missing_smi(*_a: Any, **_kw: Any) -> subprocess.CompletedProcess[str]:
        fnf_calls["n"] += 1
        raise FileNotFoundError("nvidia-smi")

    monkeypatch.setattr(subprocess, "run", _missing_smi)
    assert probe_local_gpu_info() == ("", "")
    assert probe_local_gpu_info() == ("", "")
    assert fnf_calls["n"] == 1

    # Restore cached GPU info for local execution tests.
    monkeypatch.setattr(executor_mod, "_CACHED_SMI_INFO", ("NVIDIA RTX 4090", "550.90.07"))
    monkeypatch.setattr(executor_mod, "_SMI_UNAVAILABLE", False)

    # 3. Daemon RSS sampler captures transient mid-stage spike freed before return,
    #    and does NOT carry over process-lifetime HWM to the next stage!
    #    Also verify CPU stages NEVER touch CUDA peak stats, whereas GPU stages DO!
    rss_state: dict[str, int | None] = {"bytes": 100 * 1024 * 1024}
    monkeypatch.setattr(executor_mod, "_sample_current_rss_bytes", lambda: rss_state["bytes"])

    cuda_calls = {"reset": 0, "alloc": 0}
    tracked_torch: Any = types.ModuleType("torch")

    def _track_reset() -> None:
        cuda_calls["reset"] += 1

    def _track_alloc() -> int:
        cuda_calls["alloc"] += 1
        return 1024 * 1024 * 1024

    tracked_torch.cuda = types.SimpleNamespace(
        is_available=lambda: True,
        get_device_name=lambda _i: "NVIDIA RTX 4090",
        reset_peak_memory_stats=_track_reset,
        max_memory_allocated=_track_alloc,
        max_memory_reserved=lambda: 1536 * 1024 * 1024,
    )
    monkeypatch.setitem(sys.modules, "torch", tracked_torch)

    @stage(op="telemetry_test.spike_stage")
    def spike_stage(label: str) -> File[None]:
        # Simulate transient 640 MB allocation held briefly mid-stage, then freed before return!
        rss_state["bytes"] = 640 * 1024 * 1024
        time.sleep(0.12)
        rss_state["bytes"] = 120 * 1024 * 1024
        p = output_dir() / f"{label}.bin"
        p.write_bytes(b"spike")
        return File.from_path(p)

    @stage(op="telemetry_test.light_stage")
    def light_stage(inp: File[None]) -> File[None]:
        p = output_dir() / "light.bin"
        p.write_bytes(inp.path.read_bytes() + b"-ok")
        return File.from_path(p)

    @stage(
        op="telemetry_test.gpu_stage",
        resources=Resources(min_ram_mb=512, gpu="required", min_vram_mb=4096),
    )
    def gpu_stage(tag: str) -> File[None]:
        p = output_dir() / f"{tag}_gpu.bin"
        p.write_bytes(b"gpu")
        return File.from_path(p)

    @workflow(name="telemetry_test.two_step")
    def two_step(label: str) -> File[None]:
        a = spike_stage.run(label=label)
        return light_stage.run(inp=a)

    with LocalStore(tmp_path / "cas_local") as store:
        ex = LocalInProcExecutor(
            store, dirty=True, run_id_prefix="wf_run_01", runner_node="workstation"
        )
        with use_executor(ex):
            two_step(label="v1")

        # CPU stages NEVER reset or read CUDA peak stats, and record peak_vram_mb=None!
        assert cuda_calls["reset"] == 0 and cuda_calls["alloc"] == 0

        # GPU stage DOES reset & read PyTorch CUDA peak VRAM inside gpu_lock!
        with use_executor(ex):
            gpu_stage.run(tag="with_torch")
        assert cuda_calls["reset"] == 1 and cuda_calls["alloc"] == 1
        gpu_rows = store.query_stage_runs(exact_op="telemetry_test.gpu_stage", status="ok")
        assert len(gpu_rows) == 1 and gpu_rows[0].peak_vram_mb == 1536

        # Non-PyTorch GPU stage (torch absent) records peak_vram_mb=None (NOT fake 0 MB)
        # on BOTH StageRunRecord AND Provenance!
        monkeypatch.delitem(sys.modules, "torch", raising=False)
        with use_executor(ex):
            gpu_stage.run(tag="non_torch_colmap")
        non_torch_rows = store.query_stage_runs(exact_op="telemetry_test.gpu_stage", status="ok")
        assert non_torch_rows[0].peak_vram_mb is None
        assert ex.last_provenance is not None
        assert ex.last_provenance.peak_vram_mb is None
        assert Provenance.from_dict(ex.last_provenance.to_dict()).peak_vram_mb is None
        with pytest.raises(IntegrityError):
            Provenance.from_dict({**ex.last_provenance.to_dict(), "peak_vram_mb": True})

        # Unique multi-stage invocation PKs `wf_run_01:0` and `wf_run_01:1`.
        inv0 = store.get_invocation("wf_run_01:0")
        inv1 = store.get_invocation("wf_run_01:1")
        assert inv0 is not None and inv0["op"] == "telemetry_test.spike_stage"
        assert inv1 is not None and inv1["op"] == "telemetry_test.light_stage"

        rows = sorted(
            [
                r for r in store.query_stage_runs(limit=10)
                if r.op in ("telemetry_test.spike_stage", "telemetry_test.light_stage")
            ],
            key=lambda r: r.seq,
        )
        assert len(rows) == 2
        assert rows[0].op == "telemetry_test.spike_stage"
        assert rows[0].peak_rss_mb == 640 and rows[0].peak_vram_mb is None
        assert rows[1].op == "telemetry_test.light_stage"
        assert rows[1].peak_rss_mb == 120 and rows[1].peak_vram_mb is None  # Zero HWM carryover!

        # 4. Faulting CUDA inside GPU stage error handler MUST NOT mask original exception
        #    and MUST record status="error" with peak_vram_mb=None!
        faulty_torch: Any = types.ModuleType("torch")

        def _boom_cuda() -> int:
            raise RuntimeError("CUDA driver context fault")

        faulty_torch.cuda = types.SimpleNamespace(
            is_available=lambda: True,
            get_device_name=lambda _i: "NVIDIA RTX 4090",
            reset_peak_memory_stats=lambda: None,
            max_memory_allocated=_boom_cuda,
            max_memory_reserved=_boom_cuda,
        )
        monkeypatch.setitem(sys.modules, "torch", faulty_torch)

        @stage(
            op="telemetry_test.fail_stage",
            resources=Resources(min_ram_mb=512, gpu="required", min_vram_mb=4096),
        )
        def fail_stage(x: int) -> File[None]:
            raise ValueError(f"stage failed cleanly on {x}")

        with use_executor(ex):
            with pytest.raises(ValueError, match="stage failed cleanly on 42"):
                fail_stage.run(x=42)

        err_rows = store.query_stage_runs(exact_op="telemetry_test.fail_stage", status="error")
        assert len(err_rows) == 1
        assert err_rows[0].error_type == "ValueError"
        assert "stage failed cleanly on 42" in err_rows[0].error_message
        assert err_rows[0].peak_vram_mb is None

    # 5. ModelRef output_meta MUST NOT leak _local_path (top-level or nested inside dataclass).
    @dataclass(frozen=True)
    class _WithModel:
        model: ModelRef
        score: float

    secret_path = tmp_path / "secret_weights_dir"
    mref = ModelRef(name="sam3-v1", digest="sha256:" + "a" * 64, _local_path=secret_path)
    top_meta = extract_output_meta(mref)
    assert top_meta == {"name": "sam3-v1", "digest": "sha256:" + "a" * 64}
    assert "secret_weights_dir" not in json.dumps(top_meta)
    nested_meta = extract_output_meta(_WithModel(model=mref, score=0.95))
    assert nested_meta == {
        "model": {"name": "sam3-v1", "digest": "sha256:" + "a" * 64},
        "score": "0.95",
    }
    assert "secret_weights_dir" not in json.dumps(nested_meta)

    # 6. Strict StageRunRecord.from_dict rejects missing or null mandatory fields.
    valid_payload: dict[str, Any] = {
        "run_id": "r1",
        "seq": 0,
        "ts_ms": 1700000000000,
        "action_key": "sha256:" + "b" * 64,
        "op": "demo.op",
        "status": "ok",
        "runner_node": "local",
        "wall_s": 1.25,
    }
    assert StageRunRecord.from_dict(valid_payload).wall_s == 1.25
    req_keys = ("run_id", "seq", "ts_ms", "action_key", "op", "status", "runner_node", "wall_s")
    for req_key in req_keys:
        missing = dict(valid_payload)
        missing.pop(req_key)
        with pytest.raises(IntegrityError):
            StageRunRecord.from_dict(missing)
        nulled = dict(valid_payload)
        nulled[req_key] = None
        with pytest.raises(IntegrityError):
            StageRunRecord.from_dict(nulled)
    with pytest.raises(IntegrityError):
        StageRunRecord.from_dict({**valid_payload, "wall_s": float("nan")})
    with pytest.raises(IntegrityError):
        StageRunRecord.from_dict({**valid_payload, "seq": True})


def test_durable_gcs_telemetry_sync_mid_wf_failure_cancellation_and_history_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify durable telemetry/runs/ writes, mid-workflow failure row, finally cancellation
    telemetry, AutoRoutingExecutor cached telemetry, GcloudCliTransport prefix/header hygiene,
    zero re-download of failed runs, corrupt JSON IntegrityError, and `work history` CLI."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _make_git_repo(repo)
    _write_pkg_stage(
        repo,
        "tpkg",
        """from pathlib import Path
from work.stage import output_dir, stage, workflow
from work.types import File, Resources

@stage(op="tpkg.step_a", resources=Resources(min_ram_mb=512, gpu="required", min_vram_mb=8000))
def step_a(tag: str) -> File[None]:
    p = output_dir() / f"{tag}.txt"
    p.write_text(f"ok:{tag}", encoding="utf-8")
    return File.from_path(p)

@stage(op="tpkg.step_b", resources=Resources(min_ram_mb=512, gpu="required", min_vram_mb=8000))
def step_b(inp: File[None], boom: bool = False) -> File[None]:
    if boom:
        raise RuntimeError("mid-workflow OOM in step_b")
    p = output_dir() / "b.txt"
    p.write_text(inp.path.read_text(encoding="utf-8") + "+b", encoding="utf-8")
    return File.from_path(p)

@stage(op="tpkg.local_step", resources=Resources(min_ram_mb=256))
def local_step(tag: str) -> File[None]:
    p = output_dir() / f"loc_{tag}.txt"
    p.write_text(f"loc:{tag}", encoding="utf-8")
    return File.from_path(p)

@workflow(name="tpkg.wf")
def wf(tag: str, boom: bool = False) -> File[None]:
    a = step_a.run(tag=tag)
    return step_b.run(inp=a, boom=boom)
""",
    )
    sys.path.insert(0, str(repo))
    try:
        import importlib

        mod = importlib.import_module("tpkg.pipeline")
        step_a = mod.step_a
        local_step = mod.local_step
        wf = mod.wf

        cr_target = CloudRunTargetSpec(
            name="cloud-l4",
            project="proj-demo",
            region="us-central1",
            job="work-l4",
            bucket="demo-bucket",
            cas_prefix="staging/cas",
            telemetry_prefix="telemetry/runs",
            vram_mb=24576,
            ram_mb=32768,
            cost_usd_per_hour=Decimal("1.20"),
            est_wall_s=60,
        )
        platform = PlatformConfig(
            project_name="demo",
            default_env="default",
            default_max_cost_usd=Decimal("10.00"),
            envs={"default": EnvSpec("default", "img:v1", "py311")},
            targets={"cloud-l4": cr_target},
        )
        gcs = _TestGcsTransport(tmp_path / "gcs_root")
        cas_client = GcsCasClient(
            cr_target.bucket,
            cr_target.cas_prefix,
            telemetry_prefix=cr_target.telemetry_prefix,
            transport=gcs,
        )
        sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "cr_scratch", app_src=repo)

        with LocalStore(tmp_path / "cas_a") as store_a:
            cr_ex = CloudRunPushExecutor(
                cr_target,
                platform,
                env_lock=EnvLock(),
                repo_root=repo,
                dirty=True,
                budget_usd=Decimal("10.00"),
                cas_client=cas_client,
                job_transport=sim,
                local_store=store_a,
                poll_interval_s=0.0,
            )
            # 1. Successful run publishes durable telemetry under telemetry/runs/<run_id>.json
            out = cr_ex.execute_target("tpkg.pipeline:step_a", step_a, {"tag": "run1"})
            tel_obj = f"telemetry/runs/{out.run_id}.json"
            assert gcs.exists("demo-bucket", tel_obj)
            assert not tel_obj.startswith("staging/")
            assert len(store_a.query_stage_runs(exact_op="tpkg.step_a", status="ok")) == 1

            # 2. Mid-workflow Cloud Run failure after step_a succeeded records BOTH ok & error!
            with pytest.raises(RuntimeError, match="mid-workflow OOM in step_b"):
                cr_ex.execute_target("tpkg.pipeline:wf", wf, {"tag": "midfail", "boom": True})
            fail_runs = [
                r for r in store_a.query_stage_runs(limit=20)
                if r.op in ("tpkg.step_a", "tpkg.step_b", "tpkg.wf") and r.run_id != out.run_id
            ]
            assert any(r.op == "tpkg.step_a" and r.status == "ok" for r in fail_runs)
            assert any(r.status == "error" for r in fail_runs)

            # 3. parse_telemetry_run appends error row when remote JSON has ok + status=failed.
            mid_raw = {
                "kind": "work_telemetry_run/v0",
                "run_id": "mid_oom_01",
                "target_name": "cloud-l4",
                "op": "tpkg.wf",
                "status": "failed",
                "ts_ms": 1700000001000,
                "wall_s": 12.5,
                "error": "Container killed with OOM (exit 137)",
                "stage_runs": [
                    {
                        "run_id": "mid_oom_01",
                        "seq": 0,
                        "ts_ms": 1700000000500,
                        "action_key": "sha256:" + "c" * 64,
                        "op": "tpkg.step_a",
                        "status": "ok",
                        "runner_node": "cloud-l4",
                        "wall_s": 5.0,
                    }
                ],
            }
            parsed_mid = parse_telemetry_run(mid_raw, expected_run_id="mid_oom_01")
            assert len(parsed_mid) == 2
            assert parsed_mid[0].status == "ok" and parsed_mid[0].seq == 0
            assert parsed_mid[1].status == "error" and parsed_mid[1].seq == 1
            assert "OOM" in parsed_mid[1].error_message

            # Empty/missing op & target_ref on failed telemetry payload MUST raise IntegrityError!
            with pytest.raises(IntegrityError, match="non-empty string 'op'"):
                parse_telemetry_run(
                    {
                        "kind": "work_telemetry_run/v0",
                        "run_id": "empty_op_01",
                        "target_name": "cloud-l4",
                        "op": "",
                        "status": "failed",
                        "ts_ms": 1700000001000,
                        "wall_s": 1.0,
                        "error": "boom",
                        "stage_runs": [],
                    },
                    expected_run_id="empty_op_01",
                )

            # 4. Client interruption cancels Cloud Run & publishes cancelled telemetry!
            interrupted_sim = _SimCloudRunTransport(
                gcs,
                scratch_root=tmp_path / "cr_cancel",
                app_src=repo,
                poll_error=KeyboardInterrupt("user ctrl-c"),
            )
            cr_cancel = CloudRunPushExecutor(
                cr_target,
                platform,
                env_lock=EnvLock(),
                repo_root=repo,
                dirty=True,
                budget_usd=Decimal("10.00"),
                cas_client=cas_client,
                job_transport=interrupted_sim,
                local_store=store_a,
                poll_interval_s=0.0,
            )
            with pytest.raises(KeyboardInterrupt):
                cr_cancel.execute_target("tpkg.pipeline:step_a", step_a, {"tag": "ctrlc"})
            assert len(interrupted_sim.cancelled) == 1
            cancel_rows = [
                r for r in store_a.query_stage_runs(status="error", limit=20)
                if r.error_type == "CloudRunCancelledError"
            ]
            assert len(cancel_rows) == 1
            assert gcs.exists("demo-bucket", f"telemetry/runs/{cancel_rows[0].run_id}.json")

            # 5. AutoRoutingExecutor propagates custom local_target.node to local_executor
            #    AND records status="cached" rows on local & GCS cache hits!
            router = AutoRoutingExecutor(
                store_a,
                platform,
                local_target=TargetSpec(
                    "workstation-4090", "local", "local", vram_mb=0, ram_mb=16384
                ),
                repo_root=repo,
                dirty=True,
                budget_usd=Decimal("10.00"),
                cloudrun_executor_factory=lambda _t: cr_ex,
            )
            with use_executor(router):
                local_step.run(tag="loc1")  # miss -> local ok under workstation-4090
                local_step.run(tag="loc1")  # fast-path local cache hit -> cached row
                step_a.run(tag="run1")      # GCS cache hit -> cached row
            loc_ok = store_a.query_stage_runs(exact_op="tpkg.local_step", status="ok")
            loc_cached = store_a.query_stage_runs(exact_op="tpkg.local_step", status="cached")
            gcs_cached = store_a.query_stage_runs(exact_op="tpkg.step_a", status="cached")
            assert len(loc_ok) == 1 and loc_ok[0].runner_node == "workstation-4090"
            assert len(loc_cached) == 1 and loc_cached[0].runner_node == "workstation-4090"
            assert len(gcs_cached) == 1 and gcs_cached[0].runner_node == "cloud-l4"

            # 5b. Failed Cloud Run result.json with mismatched run_id MUST raise IntegrityError
            #     and NEVER publish corrupt telemetry/runs/<run_id>.json!
            class _TamperedFailTransport:
                def __init__(self, gcs_t: _TestGcsTransport) -> None:
                    self.gcs_t = gcs_t

                def start_execution(
                    self,
                    target: CloudRunTargetSpec,
                    *,
                    env_vars: Mapping[str, str],
                    task_timeout_s: int,
                ) -> str:
                    mount = target.gcs_cas_mount.rstrip("/") + "/"
                    rel = env_vars["WORK_RUN_SPEC"][len(mount):]
                    spec_obj = f"{target.cas_prefix}/{rel}"
                    raw_spec = json.loads(
                        (self.gcs_t.read_bytes(target.bucket, spec_obj) or b"{}").decode("utf-8")
                    )
                    res_obj = f"{target.cas_prefix}/{raw_spec['result_relpath']}"
                    self.gcs_t.write_bytes(
                        target.bucket,
                        res_obj,
                        json.dumps(
                            {
                                "kind": "work_run_result/v0",
                                "run_id": "wrong_run_id_999",
                                "status": "failed",
                                "error": "tampered",
                                "stage_runs": [],
                            }
                        ).encode("utf-8"),
                    )
                    return "tampered-exec-001"

                def poll_execution(
                    self, target: CloudRunTargetSpec, execution_name: str
                ) -> ExecutionStatus:
                    return ExecutionStatus("failed", "container exited 1")

                def cancel_execution(
                    self, target: CloudRunTargetSpec, execution_name: str
                ) -> None:
                    pass

            tel_before = set(cas_client.list_telemetry_run_ids())
            cr_tampered = CloudRunPushExecutor(
                cr_target,
                platform,
                env_lock=EnvLock(),
                repo_root=repo,
                dirty=True,
                budget_usd=Decimal("10.00"),
                cas_client=cas_client,
                job_transport=_TamperedFailTransport(gcs),
                local_store=store_a,
                poll_interval_s=0.0,
            )
            with pytest.raises(IntegrityError, match="Result run_id mismatch"):
                cr_tampered.execute_target("tpkg.pipeline:step_a", step_a, {"tag": "tampered"})
            assert set(cas_client.list_telemetry_run_ids()) == tel_before

        # 6. Sibling prefix `telemetry/runs_archive/` MUST NOT be scanned or listed!
        gcs.write_bytes(
            "demo-bucket",
            "telemetry/runs_archive/stale_01.json",
            b"{not-valid-json",
        )
        # Also write an empty-stage_runs failed run to verify zero infinite re-downloads!
        gcs.write_bytes(
            "demo-bucket",
            "telemetry/runs/empty_fail_01.json",
            json.dumps(
                {
                    "kind": "work_telemetry_run/v0",
                    "run_id": "empty_fail_01",
                    "target_name": "cloud-l4",
                    "op": "tpkg.step_a",
                    "status": "failed",
                    "ts_ms": 1700000002000,
                    "wall_s": 3.0,
                    "error": "image pull failed",
                    "stage_runs": [],
                }
            ).encode("utf-8"),
        )
        gcs.read_paths.clear()
        gcs.listed_prefixes.clear()

        with LocalStore(tmp_path / "cas_b") as store_b:
            first_sync = sync_telemetry_from_target(cas_client, store_b)
            assert first_sync >= 4
            assert gcs.listed_prefixes == ["telemetry/runs/"]
            assert "empty_fail_01" in store_b.known_stage_run_ids()
            # Second sync downloads ZERO objects (empty_fail_01 already recorded!).
            gcs.read_paths.clear()
            assert sync_telemetry_from_target(cas_client, store_b) == 0
            assert gcs.read_paths == []

            # Corrupt telemetry JSON raises IntegrityError fail-loud.
            gcs.write_bytes("demo-bucket", "telemetry/runs/corrupt_01.json", b"{broken json")
            with pytest.raises(IntegrityError):
                sync_telemetry_from_target(cas_client, store_b)
            # Clean up corrupt file so CLI test below succeeds.
            gcs.obj_path("demo-bucket", "telemetry/runs/corrupt_01.json").unlink()

        # 7. GcloudCliTransport.list_objects matches GCS prefix semantics & filters `:` headers!
        seen_uris: list[str] = []

        def _fake_gcloud_ls(cmd: Any, **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_uris.append(str(cmd[-1]))
            stdout = (
                "gs://demo-bucket/telemetry/runs/:\n"
                "gs://demo-bucket/telemetry/runs/sub/\n"
                "gs://demo-bucket/telemetry/runs/r_alpha.json\n"
                "gs://demo-bucket/telemetry/runs/r_beta.json\n"
                "gs://demo-bucket/telemetry/runs_archive/stale.json\n"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

        monkeypatch.setattr(subprocess, "run", _fake_gcloud_ls)
        cli_transport = GcloudCliTransport(gcloud_prefix=("gcloud",), uses_wsl=False)
        assert cli_transport.list_objects("demo-bucket", "telemetry/runs/") == [
            "telemetry/runs/r_alpha.json",
            "telemetry/runs/r_beta.json",
        ]
        assert cli_transport.list_objects("demo-bucket", "telemetry/runs") == [
            "telemetry/runs/r_alpha.json",
            "telemetry/runs/r_beta.json",
            "telemetry/runs_archive/stale.json",
        ]
        assert seen_uris == [
            "gs://demo-bucket/telemetry/runs/**",
            "gs://demo-bucket/telemetry/runs**",
        ]

        # 8. `work history` CLI end-to-end (`--sync-target`, filters, `--json`).
        platform_toml = tmp_path / "platform.toml"
        platform_toml.write_text(
            '[project]\nname = "demo"\ndefault_env = "default"\n'
            '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n'
            '[targets.cloud-l4]\nkind = "cloudrun"\nproject = "proj-demo"\n'
            'region = "us-central1"\njob = "work-l4"\nbucket = "demo-bucket"\n'
            'cas_prefix = "staging/cas"\ntelemetry_prefix = "telemetry/runs"\n'
            'vram_mb = 24576\nram_mb = 32768\ncost_usd_per_hour = 1.20\n',
            encoding="utf-8",
        )
        monkeypatch.setattr(cli_mod, "_make_gcs_cas_client", lambda _t: cas_client)

        buf = io.StringIO()
        err = io.StringIO()
        rc = cli_mod.main(
            [
                "history",
                "--cas-dir", str(tmp_path / "cas_cli"),
                "--platform", str(platform_toml),
                "--sync-target", "cloud-l4",
                "--op", "step_a",
                "--node", "cloud-l4",
                "--status", "ok",
                "--limit", "10",
            ],
            stdout=buf,
            stderr=err,
        )
        assert rc == 0, err.getvalue()
        assert "Synced " in buf.getvalue()
        assert "tpkg.step_a" in buf.getvalue()

        buf_json = io.StringIO()
        rc_j = cli_mod.main(
            [
                "history",
                "--cas-dir", str(tmp_path / "cas_cli"),
                "--status", "error",
                "--json",
            ],
            stdout=buf_json,
            stderr=err,
        )
        assert rc_j == 0, err.getvalue()
        parsed_rows = json.loads(buf_json.getvalue())
        assert any(r["run_id"] == "empty_fail_01" and r["status"] == "error" for r in parsed_rows)

        # 9. Mechanical guardrail: non-default --cas-dir fails loud unless
        #    WORK_ALLOW_EPHEMERAL_CAS=1, and --cas-dir is hidden from normal --help.
        shared_cas = tmp_path / "shared_default_cas"
        monkeypatch.delenv("WORK_ALLOW_EPHEMERAL_CAS", raising=False)
        monkeypatch.setattr(
            cli_mod, "load_client_config", lambda: ClientConfig(local_cas_dir=shared_cas)
        )
        run_help = cli_mod.build_parser().format_help()
        assert "--cas-dir" not in run_help
        err_guard = io.StringIO()
        rc_guard = cli_mod.main(
            [
                "run",
                "tpkg.pipeline:local_step",
                "--local",
                "--cas-dir",
                str(tmp_path / "throwaway_scratch_cas"),
                "--param",
                "tag=blocked",
            ],
            stdout=io.StringIO(),
            stderr=err_guard,
        )
        assert rc_guard != 0
        assert "Refusing non-default --cas-dir" in err_guard.getvalue()

        # Omitting --cas-dir succeeds cleanly and shares ClientConfig().local_cas_dir!
        out_shared = io.StringIO()
        err_shared = io.StringIO()
        rc_shared = cli_mod.main(
            [
                "run",
                "tpkg.pipeline:local_step",
                "--local",
                "--param",
                "tag=shared_ok",
            ],
            stdout=out_shared,
            stderr=err_shared,
        )
        assert rc_shared == 0, err_shared.getvalue()
        with LocalStore(shared_cas) as shared_store:
            shared_rows = shared_store.query_stage_runs(
                exact_op="tpkg.local_step", status="ok"
            )
            assert len(shared_rows) == 1
    finally:
        sys.path.remove(str(repo))
        for k in list(sys.modules):
            if k == "tpkg" or k.startswith("tpkg."):
                del sys.modules[k]


def test_r5_torch_cuda_lazy_init_guard_and_fail_loud_validators(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`is_initialized()==False` skips CUDA VRAM calls; fail-loud seq/prov/gcs/limit checks."""
    # 1. Blocking 3: stubbed torch.cuda with is_initialized()==False MUST NOT call
    #    reset_peak_memory_stats or max_memory_allocated/reserved and records peak_vram_mb=None!
    cuda_calls: list[str] = []
    cuda_initialized = False

    def _fake_device_name(_idx: int = 0) -> str:
        cuda_calls.append("get_device_name")
        return "Fake RTX 5090"

    def _fake_alloc() -> int:
        cuda_calls.append("alloc")
        return 1024 * 1024 * 512

    def _fake_res() -> int:
        cuda_calls.append("res")
        return 1024 * 1024 * 768

    fake_cuda = types.SimpleNamespace(
        is_available=lambda: True,
        is_initialized=lambda: cuda_initialized,
        get_device_name=_fake_device_name,
        reset_peak_memory_stats=lambda: cuda_calls.append("reset"),
        max_memory_allocated=_fake_alloc,
        max_memory_reserved=_fake_res,
    )
    fake_torch = types.SimpleNamespace(cuda=fake_cuda)
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setattr(executor_mod, "_CACHED_SMI_INFO", None)
    monkeypatch.setattr(executor_mod, "_SMI_UNAVAILABLE", True)

    # probe_local_gpu_info MUST NOT call get_device_name when is_initialized() == False!
    assert probe_local_gpu_info() == ("", "")
    assert cuda_calls == []

    @stage(op="r5.non_torch_gpu", resources=Resources(gpu="required", min_vram_mb=256))
    def non_torch_gpu(tag: str) -> File[None]:
        p = output_dir() / "out.txt"
        p.write_text(tag, encoding="utf-8")
        return File.from_path(p)

    @stage(op="r5.torch_boom_gpu", resources=Resources(gpu="required", min_vram_mb=256))
    def torch_boom_gpu(tag: str) -> File[None]:
        nonlocal cuda_initialized
        cuda_initialized = True
        raise RuntimeError(f"boom:{tag}")

    with LocalStore(tmp_path / "cas_r5_c1") as store:
        ex = LocalInProcExecutor(store, dirty=True, runner_node="workstation")
        with use_executor(ex):
            non_torch_gpu.run("colmap")
        assert cuda_calls == []
        assert ex.last_provenance is not None
        assert ex.last_provenance.peak_vram_mb is None
        rows_ok = store.query_stage_runs(exact_op="r5.non_torch_gpu", status="ok")
        assert len(rows_ok) == 1 and rows_ok[0].peak_vram_mb is None

        # Error path re-probes gpu_model cleanly and captures VRAM when stage initialized CUDA!
        with pytest.raises(RuntimeError, match="boom:oom"):
            with use_executor(ex):
                torch_boom_gpu.run("oom")
        rows_err = store.query_stage_runs(exact_op="r5.torch_boom_gpu", status="error")
        assert len(rows_err) == 1
        assert rows_err[0].gpu_model == "Fake RTX 5090"
        assert rows_err[0].peak_vram_mb == 768

        # 5. store.query_stage_runs rejects limit <= 0 or bool!
        with pytest.raises(ValueError, match="positive integer"):
            store.query_stage_runs(limit=0)
        with pytest.raises(ValueError, match="positive integer"):
            store.query_stage_runs(limit=-3)
        with pytest.raises(ValueError, match="positive integer"):
            store.query_stage_runs(limit=True)

    # 2. parse_telemetry_run rejects duplicate seq entries!
    dup_row = {
        "run_id": "dup_seq_01",
        "seq": 0,
        "ts_ms": 1700000000000,
        "action_key": "sha256:" + "1" * 64,
        "op": "r5.op",
        "status": "ok",
        "runner_node": "cloud-l4",
        "wall_s": 1.0,
    }
    with pytest.raises(IntegrityError, match="Duplicate stage_runs seq 0"):
        parse_telemetry_run(
            {
                "kind": "work_telemetry_run/v0",
                "run_id": "dup_seq_01",
                "target_name": "cloud-l4",
                "status": "succeeded",
                "stage_runs": [dup_row, dict(dup_row)],
            },
            expected_run_id="dup_seq_01",
        )

    # 3. Provenance.from_dict rejects bool/negative cpu_count and bool/NaN/inf/neg cost_usd!
    base_prov = {"action_key": "sha256:" + "a" * 64, "op": "r5.op"}
    for bad_cpu in (True, -1, "4"):
        with pytest.raises(IntegrityError, match="cpu_count"):
            Provenance.from_dict({**base_prov, "cpu_count": bad_cpu})
    for bad_cost in (True, -0.5, float("nan"), float("inf"), "1.0"):
        with pytest.raises(IntegrityError, match="cost_usd"):
            Provenance.from_dict({**base_prov, "cost_usd": bad_cost})

    # 4. GcloudCliTransport.list_objects validates bucket & prefix strictly!
    tr = GcloudCliTransport(gcloud_prefix=("gcloud",), uses_wsl=False)
    for bad_bkt in ("", "a/b", "bkt*", "bkt\n"):
        with pytest.raises(ValueError, match="Invalid GCS bucket"):
            tr.list_objects(bad_bkt, "telemetry/runs/")
    for bad_pfx in ("telemetry/*", "a?b", "a[0]", "../escape", "bad\x00pfx"):
        with pytest.raises(ValueError, match="Invalid GCS prefix"):
            tr.list_objects("demo-bucket", bad_pfx)

    # 5. StageRunRecord.__post_init__ / from_dict whitespace & CloudRunTargetSpec prefix!
    for ws_field in ("run_id", "op", "runner_node"):
        with pytest.raises(IntegrityError, match=f"StageRunRecord.{ws_field}"):
            StageRunRecord.from_dict({**dup_row, ws_field: "   "})
    with pytest.raises(ValueError, match="run_id"):
        StageRunRecord(run_id="", ts_ms=1, action_key="", op="r5.op", status="ok")
    with pytest.raises(ValueError, match="wall_s"):
        StageRunRecord(
            run_id="r1", ts_ms=1, action_key="", op="r5.op", status="ok", wall_s=float("nan")
        )
    with pytest.raises(ValueError, match="peak_vram_mb"):
        StageRunRecord(
            run_id="r1", ts_ms=1, action_key="", op="r5.op", status="ok", peak_vram_mb=-1
        )
    with pytest.raises(ValueError, match="seq"):
        StageRunRecord(run_id="r1", ts_ms=1, action_key="", op="r5.op", status="ok", seq=-1)
    for bad_cfg_pfx in ("staging/*", "a?b", "a[0]", "bad\x7fpfx"):
        with pytest.raises(ValueError, match="Invalid Cloud Run telemetry_prefix"):
            CloudRunTargetSpec(
                name="t1", project="p", region="us-east4", job="j", bucket="b",
                telemetry_prefix=bad_cfg_pfx,
            )

    # 6. _publish_telemetry validates payload BEFORE GCS write (rejects duplicate seq)!
    pub_repo = tmp_path / "pub_dup_repo"
    pub_repo.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(pub_repo)], check=True)
    pub_target = CloudRunTargetSpec(
        name="cloud-l4", project="proj-demo", region="us-east4",
        job="work-l4", bucket="demo-bucket", cost_usd_per_hour=Decimal("1.42"),
    )
    pub_plat = PlatformConfig(
        project_name="pubdemo", default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloud-l4": pub_target},
    )
    pub_gcs = _TestGcsTransport(tmp_path / "gcs_pub_dup")
    pub_cas = GcsCasClient(
        pub_target.bucket, pub_target.cas_prefix,
        telemetry_prefix=pub_target.telemetry_prefix, transport=pub_gcs,
    )
    pub_ex = CloudRunPushExecutor(
        pub_target, pub_plat, repo_root=pub_repo, dirty=True,
        budget_usd=Decimal("1.00"), cas_client=pub_cas,
        job_transport=_SimCloudRunTransport(pub_gcs, scratch_root=tmp_path / "s", app_src=pub_repo),
    )
    dup_rec = StageRunRecord.from_dict(dup_row)
    with pytest.raises(IntegrityError, match="Duplicate stage_runs seq 0"):
        pub_ex._publish_telemetry(
            run_id="dup_seq_01",
            exec_name="exec-1",
            status="succeeded",
            target_obj=non_torch_gpu,
            wall_s=1.0,
            is_dirty=True,
            head_sha="",
            stage_runs=(dup_rec, dup_rec),
        )
    assert pub_gcs.written_paths == []
