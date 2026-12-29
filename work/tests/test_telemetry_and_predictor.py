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
from work import hashing as hashing_mod
from work import models as models_mod
from work.cloudrun import (
    CloudRunPushExecutor,
    ExecutionStatus,
    parse_telemetry_run,
    sync_telemetry_from_target,
)
from work.config import (
    ClientConfig,
    CloudRunTargetSpec,
    EnvLock,
    EnvSpec,
    PlatformConfig,
    load_platform_config,
)
from work.executor import LocalInProcExecutor, TargetSpec, probe_local_gpu_info, select_target
from work.gcs import GcloudCliTransport, GcsCasClient
from work.planner import (
    DryRunPlanExecutor,
    PinnedWorkflowEstimate,
    compute_max_cost_usd,
    estimate_pinned_workflow_cost,
    estimate_stage_candidates,
)
from work.planner import (
    extract_stage_features_stateless as _extract_stage_features_stateless,
)
from work.planner import (
    has_symbolic_value as _has_symbolic_value,
)
from work.planner import (
    unmaterialized_output as _unmaterialized_output,
)
from work.predictor import (
    extract_features,
    predict_stage,
    predict_stage_outputs,
)
from work.router import AutoRoutingExecutor
from work.stage import (
    _SymbolicFile,
    _UnmaterializedProxy,
    compute_handle_stats_map,
    compute_output_stats,
    extract_input_meta,
    extract_output_meta,
    output_dir,
    stage,
    use_executor,
    workflow,
)
from work.store import LocalStore
from work.types import (
    BudgetExceededError,
    CasMissError,
    Dir,
    File,
    IntegrityError,
    ModelRef,
    Provenance,
    Resources,
    StageRunRecord,
)
from work.wire import execute_run_spec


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


def test_predictor_stage_agnostic_additive_powerlaw_overflow_collections_and_fallback(
    tmp_path: Path,
) -> None:
    """Verify stage-agnostic linear + power-law ridge LOO, overflow safety, Path/set/seq 0..N
    features, explicit input_stats keys, Dir payload bytes, >= 3 threshold, and gpu_model fallback.
    """
    # 1. Feature extraction: Path, set/frozenset, sequences 0..N (> 8 items!), explicit stats only.
    feats = extract_features(
        semantic_params={
            "cfg_path": Path("configs/high_res.yaml"),
            "tag_set": frozenset({10, 20, 30}),
            "long_list": list(range(1, 16)),  # 15 items (> 8; zero cutoff!)
            "zero_padded_id": "007",
            "decimal_str": "5.0",
        },
        input_meta={"clip": {"bands": [2, 4, 6]}},
        input_stats={"raw_dir": {"total_bytes": 8192}},
    )
    assert feats["param.cfg_path=configs/high_res.yaml"] == 1.0
    assert feats["param.tag_set.__len__"] == 3.0
    assert feats["param.tag_set.__sum__"] == 60.0
    assert feats["param.tag_set.__max__"] == 30.0
    assert feats["param.long_list.__len__"] == 15.0
    assert feats["param.long_list.__sum__"] == 120.0
    assert feats["param.long_list.__max__"] == 15.0
    assert feats["param.zero_padded_id=007"] == 1.0
    assert feats["param.decimal_str"] == 5.0
    assert feats["input.raw_dir.total_bytes"] == 8192.0
    # Explicit stats keys only — must NOT fabricate 0.0 for omitted keys!
    assert "input.raw_dir.file_count" not in feats
    assert "input.raw_dir.max_file_bytes" not in feats

    with LocalStore(tmp_path / "cas_pred") as store:
        # 2. Additive linear scaling with arbitrary stage & param names + >= 3 cold runs threshold.
        op_add = "custom_mesh.remesh_v2"
        for i, (vox, subdiv) in enumerate([(10, 1), (20, 2)]):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"add_{i}",
                    seq=0,
                    ts_ms=1700000000000 + i,
                    action_key=f"sha256:{i:064x}",
                    op=op_add,
                    status="ok",
                    runner_node="gpu-box-a",
                    gpu_model="NVIDIA L4",
                    wall_s=2.0 + 0.5 * vox + 3.0 * subdiv,
                    peak_vram_mb=500 + 20 * vox,
                    peak_rss_mb=300 + 10 * vox,
                    semantic_params={"voxel_density": vox, "subdiv_factor": subdiv},
                )
            )
        # Cached and error runs do NOT count toward MIN_HIST_RUNS = 3!
        store.record_stage_run(
            StageRunRecord(
                run_id="add_cached",
                seq=0,
                ts_ms=1700000000050,
                action_key="sha256:" + "e" * 64,
                op=op_add,
                status="cached",
                runner_node="gpu-box-a",
                gpu_model="NVIDIA L4",
                wall_s=0.0,
                semantic_params={"voxel_density": 30, "subdiv_factor": 3},
            )
        )
        assert (
            predict_stage(
                store,
                op=op_add,
                runner_node="gpu-box-a",
                semantic_params={"voxel_density": 40, "subdiv_factor": 2},
            )
            is None
        )

        # Add 2 more cold runs -> linear fit exact!
        for i, (vox, subdiv) in enumerate([(30, 1), (40, 3)], start=2):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"add_{i}",
                    seq=0,
                    ts_ms=1700000000100 + i,
                    action_key=f"sha256:{i + 10:064x}",
                    op=op_add,
                    status="ok",
                    runner_node="gpu-box-a",
                    gpu_model="NVIDIA L4",
                    wall_s=2.0 + 0.5 * vox + 3.0 * subdiv,
                    peak_vram_mb=500 + 20 * vox,
                    peak_rss_mb=300 + 10 * vox,
                    semantic_params={"voxel_density": vox, "subdiv_factor": subdiv},
                )
            )
        pred_lin = predict_stage(
            store,
            op=op_add,
            runner_node="gpu-box-a",
            cost_usd_per_hour=Decimal("3.60"),
            semantic_params={"voxel_density": 50, "subdiv_factor": 2},
        )
        assert pred_lin is not None
        assert pred_lin.matched_by == "runner_node"
        assert pred_lin.n_samples == 4
        assert abs(pred_lin.wall_s - 33.0) < 0.25  # 2 + 25 + 6 = 33.0
        assert pred_lin.peak_vram_mb is not None and abs(pred_lin.peak_vram_mb - 1500) <= 5
        assert pred_lin.peak_rss_mb is not None and abs(pred_lin.peak_rss_mb - 800) <= 5
        assert pred_lin.wall_s >= 0.0

        # GPU-model fallback when runner_node is new!
        pred_gpu = predict_stage(
            store,
            op=op_add,
            runner_node="brand-new-l4-node",
            gpu_model="NVIDIA L4",
            semantic_params={"voxel_density": 50, "subdiv_factor": 2},
        )
        assert pred_gpu is not None
        assert pred_gpu.matched_by == "gpu_model"
        assert abs(pred_gpu.wall_s - 33.0) < 0.25

        # 3. Multiplicative / inverse-power scaling: wall_s = 4.0 * tiles * depth / workers.
        op_pow = "custom_sim.fluid_step"
        pow_samples = [
            (10, 2, 1),
            (20, 4, 2),
            (40, 2, 8),
            (15, 6, 1),
            (30, 8, 4),
            (25, 3, 2),
        ]
        for idx, (tiles, depth, workers) in enumerate(pow_samples):
            wall = 4.0 * tiles * depth / workers
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"pow_{idx}",
                    seq=0,
                    ts_ms=1700000001000 + idx,
                    action_key=f"sha256:{idx + 100:064x}",
                    op=op_pow,
                    status="ok",
                    runner_node="cloud-a",
                    wall_s=wall,
                    peak_vram_mb=int(100 * tiles),
                    peak_rss_mb=int(50 * tiles),
                    semantic_params={"tiles": tiles, "depth": depth, "workers": workers},
                    input_stats={"mesh_dir": {"total_bytes": tiles * 1024, "file_count": tiles}},
                )
            )
        pred_pow = predict_stage(
            store,
            op=op_pow,
            runner_node="cloud-a",
            semantic_params={"tiles": 20, "depth": 8, "workers": 4},
            input_stats={"mesh_dir": {"total_bytes": 20 * 1024, "file_count": 20}},
        )
        assert pred_pow is not None
        # Expected: 4.0 * 20 * 8 / 4 = 160.0s
        assert abs(pred_pow.wall_s - 160.0) < 3.0

        # 4. Extreme ill-conditioned log-log extrapolation MUST NOT raise OverflowError!
        op_ext = "custom_sim.extreme_extrap"
        for idx, (x_val, y_val) in enumerate([(1.0, 1.0), (1.0001, 2.0), (1.0002, 4.0)]):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"ext_{idx}",
                    seq=0,
                    ts_ms=1700000002000 + idx,
                    action_key=f"sha256:{idx + 200:064x}",
                    op=op_ext,
                    status="ok",
                    runner_node="cloud-a",
                    wall_s=y_val,
                    semantic_params={"tiny_x": x_val},
                )
            )
        pred_ext = predict_stage(
            store,
            op=op_ext,
            runner_node="cloud-a",
            semantic_params={"tiny_x": 1e9},
        )
        assert pred_ext is not None
        assert pred_ext.wall_s >= 0.0 and pred_ext.wall_s < 1e30

        # 5. Exact power-law extrapolation across > 2500x range (NO _LOG_CLAMP_MARGIN truncation!):
        #    wall_s = 1e-4 * n**2 from n=10..40 -> query n=2000 must predict ~400.0s (not 64.55s!)
        op_quad = "custom_sim.quad_scale"
        for idx, n_val in enumerate([10, 20, 30, 40]):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"quad_{idx}",
                    seq=0,
                    ts_ms=1700000002500 + idx,
                    action_key=f"sha256:{idx + 220:064x}",
                    op=op_quad,
                    status="ok",
                    runner_node="cloud-a",
                    wall_s=1e-4 * (n_val ** 2),
                    peak_vram_mb=None,  # Unmeasured (e.g. non-PyTorch GPU stage)
                    peak_rss_mb=None,
                    semantic_params={"n": n_val},
                )
            )
        pred_quad = predict_stage(
            store, op=op_quad, runner_node="cloud-a", semantic_params={"n": 2000}
        )
        assert pred_quad is not None
        assert abs(pred_quad.wall_s - 400.0) < 2.0
        assert pred_quad.peak_vram_mb is None  # Never fabricated as 0 MB!
        assert pred_quad.peak_rss_mb is None

        # 6. 100 unique-tag runs (`room="room_0..99"`) drop singleton one-hot columns:
        #    unbiased prediction on `n_frames=150` AND completes in < 50 ms (no O(p^3) blowup)!
        op_tags = "custom_sim.unique_tags"
        for i in range(100):
            nf = 10 + i
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"utag_{i}",
                    seq=0,
                    ts_ms=1700000003000 + i,
                    action_key=f"sha256:{i + 600:064x}",
                    op=op_tags,
                    status="ok",
                    runner_node="cloud-a",
                    wall_s=1.0 + 0.5 * nf,
                    peak_vram_mb=1000 + 10 * nf,
                    peak_rss_mb=500 + 5 * nf,
                    semantic_params={"room": f"room_{i}", "n_frames": nf},
                )
            )
        t_start = time.monotonic()
        pred_tags = predict_stage(
            store,
            op=op_tags,
            runner_node="cloud-a",
            semantic_params={"room": "room_brand_new", "n_frames": 150},
        )
        elapsed_ms = (time.monotonic() - t_start) * 1000.0
        assert pred_tags is not None
        assert abs(pred_tags.wall_s - 76.0) < 0.5  # 1.0 + 0.5 * 150 = 76.0 (unbiased!)
        assert elapsed_ms < 50.0, f"predict_stage took {elapsed_ms:.1f}ms (expected < 50ms)"


@dataclass(frozen=True)
class _TestClipMeta:
    frames: int
    codec: str


@dataclass(frozen=True)
class _TestInnerPair:
    x: File[_TestClipMeta]
    y: File[_TestClipMeta]


@dataclass(frozen=True)
class _TestOuterBundle:
    inner: _TestInnerPair
    pair: tuple[File[_TestClipMeta], File[_TestClipMeta]]


def test_zero_file_hashing_during_feature_extraction_and_tuple_symbolic_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify O(metadata) feature extraction NEVER calls sha256_file / hash_manifest_dir,
    and tuple-of-handles output_meta / output_stats align 1-to-1 with _SymbolicFile fields."""
    local_file = tmp_path / "video.bin"
    local_file.write_bytes(b"X" * 4096)
    local_dir = tmp_path / "frames_dir"
    local_dir.mkdir()
    (local_dir / "f0.bin").write_bytes(b"A" * 1000)
    (local_dir / "f1.bin").write_bytes(b"B" * 2500)
    local_weights = tmp_path / "unlocked_model.pt"
    local_weights.write_bytes(b"W" * 8192)

    @stage(op="zero_hash.inspect")
    def inspect_stage(
        clip: File[_TestClipMeta],
        frames: Dir[None],
        model: ModelRef,
        stride: int = 2,
    ) -> tuple[File[_TestClipMeta], File[_TestClipMeta]]:
        raise AssertionError("not executed")

    def _forbid_hash(*_args: Any, **_kwargs: Any) -> str:
        raise AssertionError("Stateless feature extraction must NEVER hash local file bytes!")

    monkeypatch.setattr(hashing_mod, "sha256_file", _forbid_hash)
    monkeypatch.setattr(models_mod, "hash_manifest_dir", _forbid_hash)

    bound = inspect_stage.bind_arguments(
        clip=File.from_path(local_file, meta=_TestClipMeta(frames=120, codec="h264")),
        frames=Dir.from_path(local_dir),
        model=ModelRef(name="unlocked_sam", _local_path=local_weights),
        stride=4,
    )
    params, in_meta, in_stats = _extract_stage_features_stateless(inspect_stage, bound)
    assert params == {"stride": 4}
    assert in_meta == {"clip": {"codec": "h264", "frames": 120}}
    assert in_stats["clip"] == {"total_bytes": 4096, "file_count": 1, "max_file_bytes": 4096}
    assert in_stats["frames"] == {"total_bytes": 3500, "file_count": 2, "max_file_bytes": 2500}

    # Symbolic ModelRef MUST return _UnmaterializedProxy and be detected by _has_symbolic_value!
    sym_model = _unmaterialized_output(ModelRef, slot_name="weights")
    assert isinstance(sym_model, _UnmaterializedProxy)
    assert _has_symbolic_value(sym_model) is True

    # Mixed collection with an unresolved symbolic handle MUST NOT report partial byte sums!
    mixed_stats = compute_handle_stats_map(
        {"mixed": [File.from_path(local_file), _SymbolicFile(ref=None)]}
    )
    assert "mixed" not in mixed_stats

    # Nested dataclass + dataclass tuple-field symbolic cascade preserves predicted_meta & stats!
    with LocalStore(tmp_path / "cas_nested") as nested_store:
        for idx, k in enumerate([1, 2, 3, 4]):
            fx = tmp_path / f"nx_{idx}.bin"
            fy = tmp_path / f"ny_{idx}.bin"
            fp0 = tmp_path / f"np0_{idx}.bin"
            fp1 = tmp_path / f"np1_{idx}.bin"
            fx.write_bytes(b"1" * (100 * k))
            fy.write_bytes(b"2" * (200 * k))
            fp0.write_bytes(b"3" * (300 * k))
            fp1.write_bytes(b"4" * (400 * k))
            bundle = _TestOuterBundle(
                inner=_TestInnerPair(
                    x=File.from_path(fx, meta=_TestClipMeta(frames=10 * k, codec="h264")),
                    y=File.from_path(fy, meta=_TestClipMeta(frames=20 * k, codec="h264")),
                ),
                pair=(
                    File.from_path(fp0, meta=_TestClipMeta(frames=30 * k, codec="vp9")),
                    File.from_path(fp1, meta=_TestClipMeta(frames=40 * k, codec="vp9")),
                ),
            )
            nested_store.record_stage_run(
                StageRunRecord(
                    run_id=f"nest_{idx}",
                    seq=0,
                    ts_ms=1700000004000 + idx,
                    action_key=f"sha256:{idx + 750:064x}",
                    op="zero_hash.nested_bundle",
                    status="ok",
                    runner_node="local",
                    wall_s=float(k),
                    semantic_params={"k": k},
                    output_meta=extract_output_meta(bundle),
                    output_stats=compute_output_stats(bundle),
                )
            )
        p_meta_n, p_stats_n = predict_stage_outputs(
            nested_store, op="zero_hash.nested_bundle", semantic_params={"k": 5}
        )
        sym_outer = _unmaterialized_output(
            _TestOuterBundle, pred_meta=p_meta_n, pred_stats=p_stats_n
        )
        assert isinstance(sym_outer, _TestOuterBundle)
        assert isinstance(sym_outer.inner.x, _SymbolicFile)
        assert isinstance(sym_outer.inner.y, _SymbolicFile)
        assert isinstance(sym_outer.pair[0], _SymbolicFile)
        assert isinstance(sym_outer.pair[1], _SymbolicFile)
        assert sym_outer.inner.x.meta == _TestClipMeta(frames=50, codec="h264")
        assert sym_outer.inner.y.meta == _TestClipMeta(frames=100, codec="h264")
        assert sym_outer.pair[0].meta == _TestClipMeta(frames=150, codec="vp9")
        assert sym_outer.pair[1].meta == _TestClipMeta(frames=200, codec="vp9")
        assert sym_outer.inner.x.predicted_stats is not None
        assert sym_outer.inner.x.predicted_stats["total_bytes"] == 500
        assert sym_outer.inner.y.predicted_stats is not None
        assert sym_outer.inner.y.predicted_stats["total_bytes"] == 1000
        assert sym_outer.pair[0].predicted_stats is not None
        assert sym_outer.pair[0].predicted_stats["total_bytes"] == 1500
        assert sym_outer.pair[1].predicted_stats is not None
        assert sym_outer.pair[1].predicted_stats["total_bytes"] == 2000

    # Tuple-of-handles output_meta + output_stats -> predict_stage_outputs -> _unmaterialized_output
    with LocalStore(tmp_path / "cas_tuple") as store:
        for idx, factor in enumerate([1, 2, 3, 4]):
            p_left = tmp_path / f"left_{idx}.bin"
            p_right = tmp_path / f"right_{idx}.bin"
            p_left.write_bytes(b"L" * (1000 * factor))
            p_right.write_bytes(b"R" * (2000 * factor))
            pair = (
                File.from_path(p_left, meta=_TestClipMeta(frames=30 * factor, codec="h264")),
                File.from_path(p_right, meta=_TestClipMeta(frames=60 * factor, codec="vp9")),
            )
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"tup_{idx}",
                    seq=0,
                    ts_ms=1700000003000 + idx,
                    action_key=f"sha256:{idx + 300:064x}",
                    op="zero_hash.split_pair",
                    status="ok",
                    runner_node="local",
                    wall_s=float(factor),
                    semantic_params={"factor": factor},
                    output_meta=extract_output_meta(pair),
                    output_stats=compute_output_stats(pair),
                )
            )

        pred_meta, pred_stats = predict_stage_outputs(
            store, op="zero_hash.split_pair", semantic_params={"factor": 5}
        )
        assert pred_meta["out_0"] == {"codec": "h264", "frames": 150}
        assert pred_meta["out_1"] == {"codec": "vp9", "frames": 300}
        assert pred_stats["out_0"]["total_bytes"] == 5000
        assert pred_stats["out_1"]["total_bytes"] == 10000

        sym_pair = _unmaterialized_output(
            tuple[File[_TestClipMeta], File[_TestClipMeta]],
            pred_meta=pred_meta,
            pred_stats=pred_stats,
        )
        assert isinstance(sym_pair, tuple) and len(sym_pair) == 2
        assert isinstance(sym_pair[0], _SymbolicFile) and isinstance(sym_pair[1], _SymbolicFile)
        assert sym_pair[0].meta == _TestClipMeta(frames=150, codec="h264")
        assert sym_pair[1].meta == _TestClipMeta(frames=300, codec="vp9")
        assert sym_pair[0].predicted_stats == pred_stats["out_0"]
        assert sym_pair[1].predicted_stats == pred_stats["out_1"]
        # Downstream input extraction reads predicted_meta & predicted_stats directly off handle!
        down_meta = extract_input_meta({"left": sym_pair[0], "right": sym_pair[1]})
        down_stats = compute_handle_stats_map({"left": sym_pair[0], "right": sym_pair[1]})
        assert down_meta["left"] == {"codec": "h264", "frames": 150}
        assert down_meta["right"] == {"codec": "vp9", "frames": 300}
        assert down_stats["left"]["total_bytes"] == 5000
        assert down_stats["right"]["total_bytes"] == 10000


def test_fail_loud_work_plan_three_stage_workflow_cascade_and_cost_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify fail-loud CLI `--param` binding & UNAVAILABLE formatting, 3-stage `@workflow`
    `work plan` cache + GCS Dir sizing + device + output-dimension cascade, and exact shared
    cost parity between `work plan` and `work run`."""
    repo = tmp_path / "repo_cascade"
    repo.mkdir()
    _make_git_repo(repo)
    _write_pkg_stage(
        repo,
        "cpkg",
        """from dataclasses import dataclass
from work.stage import output_dir, stage, workflow
from work.types import Dir, File, Resources

@dataclass(frozen=True)
class DeckMeta:
    n_frames: int
    width: int

@stage(
    op="cpkg.ingest",
    resources=Resources(min_ram_mb=512, gpu="required", min_vram_mb=8000),
)
def ingest(tag: str, n_files: int) -> Dir[DeckMeta]:
    d = output_dir() / "frames"
    d.mkdir()
    for i in range(n_files):
        (d / f"f_{i}.bin").write_bytes(b"Z" * 2048)
    return Dir.from_path(d, filename="frames", meta=DeckMeta(n_frames=n_files * 10, width=1920))

@stage(
    op="cpkg.transform",
    resources=Resources(min_ram_mb=512, gpu="required", min_vram_mb=8000),
)
def transform(frames: Dir[DeckMeta], gain: int) -> File[DeckMeta]:
    out = output_dir() / "xf.bin"
    out.write_bytes(b"T" * (gain * 1000))
    return File.from_path(
        out, meta=DeckMeta(n_frames=frames.meta.n_frames * gain, width=frames.meta.width)
    )

@stage(
    op="cpkg.finalize",
    resources=lambda clip: Resources(
        min_ram_mb=512,
        gpu="required",
        min_vram_mb=int(clip.meta.n_frames * 200),
    ),
)
def finalize(clip: File[DeckMeta]) -> File[None]:
    out = output_dir() / "final.bin"
    out.write_bytes(clip.path.read_bytes() + b"!")
    return File.from_path(out)

@workflow(name="cpkg.cascade_wf")
def cascade_wf(tag: str, n_files: int, gain: int) -> File[None]:
    ing = ingest.run(tag=tag, n_files=n_files)
    xf = transform.run(frames=ing, gain=gain)
    return finalize.run(clip=xf)

@stage(
    op="cpkg.gpu_only",
    resources=Resources(min_ram_mb=512, gpu="required", min_vram_mb=24000),
)
def gpu_only(count: int) -> File[None]:
    p = output_dir() / "g.bin"
    p.write_bytes(b"G" * count)
    return File.from_path(p)

@workflow(name="cpkg.gpu_only_wf")
def gpu_only_wf(count: int) -> File[None]:
    return gpu_only.run(count=count)
""",
    )
    sys.path.insert(0, str(repo))
    try:
        import importlib

        mod = importlib.import_module("cpkg.pipeline")
        ingest = mod.ingest
        transform = mod.transform
        finalize = mod.finalize
        cascade_wf = mod.cascade_wf

        # 1. Fail-loud `work plan`: unknown --param and missing required scalar --param fail!
        plat_local = tmp_path / "plat_local.toml"
        plat_local.write_text(
            '[project]\nname = "cpkg"\ndefault_env = "default"\n'
            '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n',
            encoding="utf-8",
        )
        monkeypatch.setattr(
            cli_mod,
            "_probe_local_target",
            lambda: TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
        )
        out_u, err_u = io.StringIO(), io.StringIO()
        rc_unknown = cli_mod.main(
            [
                "plan", "cpkg.pipeline:gpu_only",
                "--platform", str(plat_local),
                "--cas-dir", str(tmp_path / "cas_fail_loud"),
                "--param", "count=4",
                "--param", "bogus_unknown=99",
            ],
            stdout=out_u,
            stderr=err_u,
        )
        assert rc_unknown != 0 and "bogus_unknown" in err_u.getvalue()

        out_m, err_m = io.StringIO(), io.StringIO()
        rc_missing = cli_mod.main(
            [
                "plan", "cpkg.pipeline:gpu_only_wf",
                "--platform", str(plat_local),
                "--cas-dir", str(tmp_path / "cas_fail_loud"),
            ],
            stdout=out_m,
            stderr=err_m,
        )
        assert rc_missing != 0 and "count" in err_m.getvalue()

        # Unavailable local-only workflow MUST NOT print "-> local ($0.00)"!
        out_na, err_na = io.StringIO(), io.StringIO()
        rc_na = cli_mod.main(
            [
                "plan", "cpkg.pipeline:gpu_only_wf",
                "--platform", str(plat_local),
                "--cas-dir", str(tmp_path / "cas_fail_loud"),
                "--param", "count=4",
            ],
            stdout=out_na,
            stderr=err_na,
        )
        assert rc_na == 0, err_na.getvalue()
        assert "UNAVAILABLE" in out_na.getvalue()
        assert "-> local ($0.00)" not in out_na.getvalue()

        # 2. 3-stage `@workflow` cascade: Stage 1 GCS cache hit (Dir) -> Stage 2 predicted miss
        #    -> Stage 3 dynamic VRAM resolves via Stage 2's predicted DeckMeta -> Blackwell!
        l4_target = CloudRunTargetSpec(
            name="cloud-l4",
            project="proj-demo",
            region="us-east4",
            job="work-l4",
            bucket="demo-bucket",
            cas_prefix="staging/cas",
            telemetry_prefix="telemetry/runs",
            vram_mb=24576,
            ram_mb=32768,
            cost_usd_per_hour=Decimal("3.60"),  # $0.001 / s for exact mental math!
        )
        bw_target = CloudRunTargetSpec(
            name="cloud-bw",
            project="proj-demo",
            region="us-central1",
            job="work-bw",
            bucket="demo-bucket",
            cas_prefix="staging/cas",
            telemetry_prefix="telemetry/runs",
            vram_mb=91136,
            ram_mb=81920,
            cost_usd_per_hour=Decimal("7.20"),  # $0.002 / s
        )
        platform = PlatformConfig(
            project_name="cpkg",
            default_env="default",
            default_max_cost_usd=Decimal("10.00"),
            envs={"default": EnvSpec("default", "img:v1", "py311")},
            targets={"cloud-l4": l4_target, "cloud-bw": bw_target},
        )
        gcs = _TestGcsTransport(tmp_path / "gcs_cascade")
        cas_l4 = GcsCasClient(
            l4_target.bucket, l4_target.cas_prefix,
            telemetry_prefix=l4_target.telemetry_prefix, transport=gcs,
        )
        sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "sim_cas", app_src=repo)

        # Warm Stage 1 (`ingest`) into GCS CAS only to prove stateless GCS Dir sizing.
        with LocalStore(tmp_path / "cas_seed_only") as seed_store:
            seed_ex = CloudRunPushExecutor(
                l4_target, platform, env_lock=EnvLock(), repo_root=repo, dirty=True,
                budget_usd=Decimal("10.00"), cas_client=cas_l4, job_transport=sim,
                local_store=seed_store, poll_interval_s=0.0,
            )
            seed_ex.execute_target("cpkg.pipeline:ingest", ingest, {"tag": "warm", "n_files": 5})

        with LocalStore(tmp_path / "cas_plan") as plan_store:
            # Seed >= 3 cold historical runs for `transform` (on cloud-l4) and `finalize` (cloud-bw)
            for idx, (n_f, gain) in enumerate([(2, 1), (4, 2), (6, 3), (8, 2)]):
                n_frames_in = n_f * 10
                total_b_in = n_f * 2048
                n_frames_out = n_frames_in * gain
                wall_xf = float(total_b_in / 1024 * gain * 10)  # linear in bytes*gain -> exact
                plan_store.record_stage_run(
                    StageRunRecord(
                        run_id=f"hist_xf_{idx}",
                        seq=0,
                        ts_ms=1700000010000 + idx,
                        action_key=f"sha256:{idx + 400:064x}",
                        op=transform.op,
                        status="ok",
                        runner_node="cloud-l4",
                        wall_s=wall_xf,
                        peak_vram_mb=4000,
                        peak_rss_mb=2000,
                        semantic_params={"gain": gain},
                        input_meta={"frames": {"n_frames": n_frames_in, "width": 1920}},
                        input_stats={
                            "frames": {
                                "total_bytes": total_b_in,
                                "file_count": n_f,
                                "max_file_bytes": 2048,
                            }
                        },
                        output_meta={"n_frames": n_frames_out, "width": 1920},
                        output_stats={
                            "out": {
                                "total_bytes": gain * 1000,
                                "file_count": 1,
                                "max_file_bytes": gain * 1000,
                            }
                        },
                    )
                )
            for idx, frames_val in enumerate([100, 150, 200, 250]):
                plan_store.record_stage_run(
                    StageRunRecord(
                        run_id=f"hist_fin_{idx}",
                        seq=0,
                        ts_ms=1700000020000 + idx,
                        action_key=f"sha256:{idx + 500:064x}",
                        op=finalize.op,
                        status="ok",
                        runner_node="cloud-bw",
                        wall_s=float(frames_val * 2.0),  # 2s per frame -> 400s @ 200 frames ($0.80)
                        peak_vram_mb=int(frames_val * 180),
                        peak_rss_mb=4096,
                        input_meta={"clip": {"n_frames": frames_val, "width": 1920}},
                        input_stats={"clip": {"total_bytes": frames_val * 20, "file_count": 1}},
                    )
                )

            def _factory(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
                return CloudRunPushExecutor(
                    t, platform, env_lock=EnvLock(), repo_root=repo, dirty=True,
                    budget_usd=Decimal("10.00"),
                    cas_client=GcsCasClient(
                        t.bucket, t.cas_prefix, telemetry_prefix=t.telemetry_prefix, transport=gcs
                    ),
                    job_transport=sim, local_store=plan_store, poll_interval_s=0.0,
                )

            planner = DryRunPlanExecutor(
                plan_store,
                platform,
                exec_target="auto",
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
                budget_usd=Decimal("5.00"),
                repo_root=repo,
                dirty=True,
                cloudrun_executor_factory=_factory,
            )
            # Query: tag="warm", n_files=5 (50 frames, 10240 bytes in GCS Dir), gain=4
            # -> transform predicts n_frames = 50 * 4 = 200, wall_s ~ 400s ($0.40 on L4)
            # -> finalize dynamic min_vram_mb = 200 * 200 = 40000MB (> 24576MB L4 -> routes to BW!)
            # -> finalize predicts wall_s ~ 400s ($0.80 on BW)
            planner.trace(cascade_wf, {"tag": "warm", "n_files": 5, "gain": 4})
            assert planner.traced_complete
            assert len(planner.entries) == 3

            e_ing, e_xf, e_fin = planner.entries
            assert e_ing.cached is True and e_ing.estimated_cost_usd == Decimal("0.00")
            assert e_xf.cached is False and e_xf.target_node == "cloud-l4"
            assert e_xf.prediction is not None
            assert abs(e_xf.prediction.wall_s - 400.0) < 15.0
            assert e_xf.predicted_output_meta["n_frames"] == 200
            assert e_fin.cached is False and e_fin.target_node == "cloud-bw"
            assert e_fin.resources is not None and e_fin.resources.min_vram_mb == 40000
            assert e_fin.prediction is not None
            assert abs(e_fin.prediction.wall_s - 400.0) < 10.0
            assert e_fin.estimated_cost_usd == Decimal("0.80")

            # 3. Shared cost parity between `work plan` and `work run`:
            #    With predictor, transform costs ~$0.40 on L4 (> $0.10) and BW at $7.20/hr
            #    cannot even buy 60s at $0.10 -> BOTH DryRunPlanExecutor & AutoRoutingExecutor
            #    reject $0.10!
            est_cands, est_preds = estimate_stage_candidates(
                plan_store,
                transform,
                [TargetSpec.from_cloudrun_target(l4_target)],
                semantic_params={"gain": 4},
                input_meta={"frames": {"n_frames": 50, "width": 1920}},
                input_stats={
                    "frames": {"total_bytes": 10240, "file_count": 5, "max_file_bytes": 2048}
                },
            )
            assert "cloud-l4" in est_preds
            l4_est = est_cands[0].estimated_cost_usd()
            assert l4_est == e_xf.estimated_cost_usd
            assert l4_est is not None and l4_est > Decimal("0.30")

            tight_planner = DryRunPlanExecutor(
                plan_store,
                platform,
                exec_target="auto",
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
                budget_usd=Decimal("0.10"),
                repo_root=repo,
                dirty=True,
                cloudrun_executor_factory=_factory,
            )
            tight_planner.trace(cascade_wf, {"tag": "warm", "n_files": 5, "gain": 4})
            assert isinstance(tight_planner.entries[1].blocked_error, BudgetExceededError)

            tight_router = AutoRoutingExecutor(
                plan_store,
                platform,
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
                repo_root=repo,
                dirty=True,
                budget_usd=Decimal("0.10"),
                cloudrun_executor_factory=_factory,
            )
            with use_executor(tight_router):
                with pytest.raises(BudgetExceededError):
                    cascade_wf(tag="warm", n_files=5, gain=4)

            # 4. Blocked stages AND pinned workflow `work plan` BOTH display predictions
            #    and enforce aggregated predicted cost against `--budget`!
            plat_cloud = tmp_path / "plat_cloud.toml"
            plat_cloud.write_text(
                '[project]\nname = "cpkg"\ndefault_env = "default"\n'
                '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n'
                '[targets.cloud-l4]\nkind = "cloudrun"\nproject = "proj-demo"\n'
                'region = "us-east4"\njob = "work-l4"\nbucket = "demo-bucket"\n'
                'cas_prefix = "staging/cas"\ntelemetry_prefix = "telemetry/runs"\n'
                'vram_mb = 24576\nram_mb = 32768\ncost_usd_per_hour = "3.60"\n'
                '[targets.cloud-bw]\nkind = "cloudrun"\nproject = "proj-demo"\n'
                'region = "us-central1"\njob = "work-bw"\nbucket = "demo-bucket"\n'
                'cas_prefix = "staging/cas"\ntelemetry_prefix = "telemetry/runs"\n'
                'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "7.20"\n',
                encoding="utf-8",
            )
            monkeypatch.setattr(
                cli_mod,
                "_make_cloudrun_executor",
                lambda cr_t, _p, _a, *, local_store, stderr: _factory(cr_t),
            )
            # 4a. Budget-blocked auto plan STILL displays `[pred: ~...s, ...]` on BLOCKED line!
            out_blk, err_blk = io.StringIO(), io.StringIO()
            rc_blk = cli_mod.main(
                [
                    "plan", "cpkg.pipeline:cascade_wf",
                    "--platform", str(plat_cloud),
                    "--cas-dir", str(tmp_path / "cas_plan"),
                    "--budget", "0.10",
                    "--param", "tag=warm",
                    "--param", "n_files=5",
                    "--param", "gain=4",
                ],
                stdout=out_blk,
                stderr=err_blk,
            )
            assert rc_blk != 0 and "exceed budget" in err_blk.getvalue()
            assert "BLOCKED" in out_blk.getvalue()
            assert "[pred: ~" in out_blk.getvalue()

            # 4b. Pinned workflow `work plan --target cloud-bw` aggregates per-stage predictions
            #     for BOTH display and budget enforcement (static est is $0.12; predicted > $1.00)!
            # Seed `transform` history on `cloud-bw` too so both uncached stages are predicted.
            for idx, (n_f, gain) in enumerate([(2, 1), (4, 2), (6, 3), (8, 2)]):
                n_frames_in = n_f * 10
                total_b_in = n_f * 2048
                plan_store.record_stage_run(
                    StageRunRecord(
                        run_id=f"hist_xf_bw_{idx}",
                        seq=0,
                        ts_ms=1700000030000 + idx,
                        action_key=f"sha256:{idx + 800:064x}",
                        op=transform.op,
                        status="ok",
                        runner_node="cloud-bw",
                        wall_s=float(total_b_in / 1024 * gain * 5),  # 200s @ 5*4 ($0.40 on BW)
                        peak_vram_mb=4000,
                        peak_rss_mb=2000,
                        semantic_params={"gain": gain},
                        input_meta={"frames": {"n_frames": n_frames_in, "width": 1920}},
                        input_stats={
                            "frames": {
                                "total_bytes": total_b_in,
                                "file_count": n_f,
                                "max_file_bytes": 2048,
                            }
                        },
                        output_meta={"n_frames": n_frames_in * gain, "width": 1920},
                        output_stats={"out": {"total_bytes": gain * 1000, "file_count": 1}},
                    )
                )
            # Budget $0.50 would pass static $0.12, MUST fail against aggregated ~$1.20 prediction!
            out_pin_blk, err_pin_blk = io.StringIO(), io.StringIO()
            rc_pin_blk = cli_mod.main(
                [
                    "plan", "cpkg.pipeline:cascade_wf",
                    "--platform", str(plat_cloud),
                    "--cas-dir", str(tmp_path / "cas_plan"),
                    "--target", "cloud-bw",
                    "--budget", "0.50",
                    "--param", "tag=warm",
                    "--param", "n_files=5",
                    "--param", "gain=4",
                ],
                stdout=out_pin_blk,
                stderr=err_pin_blk,
            )
            assert rc_pin_blk != 0 and "exceeds budget $0.50" in err_pin_blk.getvalue()
            assert "[pred: ~" in out_pin_blk.getvalue()

            out_pin_ok, err_pin_ok = io.StringIO(), io.StringIO()
            rc_pin_ok = cli_mod.main(
                [
                    "plan", "cpkg.pipeline:cascade_wf",
                    "--platform", str(plat_cloud),
                    "--cas-dir", str(tmp_path / "cas_plan"),
                    "--target", "cloud-bw",
                    "--budget", "5.00",
                    "--param", "tag=warm",
                    "--param", "n_files=5",
                    "--param", "gain=4",
                ],
                stdout=out_pin_ok,
                stderr=err_pin_ok,
            )
            assert rc_pin_ok == 0, err_pin_ok.getvalue()
            assert "[pred: ~" in out_pin_ok.getvalue()
            assert "cpkg.transform" in out_pin_ok.getvalue()
            assert "cpkg.finalize" in out_pin_ok.getvalue()
    finally:
        sys.path.remove(str(repo))
        for k in list(sys.modules):
            if k == "cpkg" or k.startswith("cpkg."):
                del sys.modules[k]


def test_r4_scalar_meta_unwrapping_slot_key_alignment_and_partial_stats(tmp_path: Path) -> None:
    """Scalar `File[bool](False)`/str/int, uppercase `plyFile`, and partial `predicted_stats`."""

    @dataclass(frozen=True)
    class _MixedOut:
        plyFile: File[bool]
        tagFile: File[str]
        cntFile: File[int]
        pair: tuple[File[bool], File[int]]

    f_bool = tmp_path / "flag.bin"
    f_bool.write_bytes(b"a" * 1024)
    f_str = tmp_path / "tag.bin"
    f_str.write_bytes(b"b" * 2048)
    f_int = tmp_path / "cnt.bin"
    f_int.write_bytes(b"c" * 512)

    real_out = _MixedOut(
        plyFile=File.from_path(f_bool, meta=False),
        tagFile=File.from_path(f_str, meta="h264"),
        cntFile=File.from_path(f_int, meta=240),
        pair=(File.from_path(f_bool, meta=False), File.from_path(f_int, meta=42)),
    )

    # 1. Top-level scalar File[bool](False) / File[str] / File[int] round-trip!
    top_bool_meta = extract_output_meta(File.from_path(f_bool, meta=False))
    assert top_bool_meta == {"value": False}
    sym_bool = _unmaterialized_output(File[bool], pred_meta=top_bool_meta)
    assert isinstance(sym_bool, _SymbolicFile)
    assert sym_bool.meta is False
    assert extract_input_meta({"flag": sym_bool}) == {"flag": False}

    sym_str = _unmaterialized_output(File[str], pred_meta=extract_output_meta(real_out.tagFile))
    assert isinstance(sym_str, _SymbolicFile) and sym_str.meta == "h264"
    assert extract_input_meta({"codec": sym_str}) == {"codec": "h264"}

    sym_int = _unmaterialized_output(File[int], pred_meta=extract_output_meta(real_out.cntFile))
    assert isinstance(sym_int, _SymbolicFile) and sym_int.meta == 240
    assert extract_input_meta({"fps": sym_int}) == {"fps": 240}

    # 2. Nested dataclass + uppercase `plyFile` + tuple of scalar-meta Files!
    out_meta = extract_output_meta(real_out)
    out_stats = compute_output_stats(real_out)
    sym_dc = _unmaterialized_output(_MixedOut, pred_meta=out_meta, pred_stats=out_stats)
    assert isinstance(sym_dc, _MixedOut)
    assert isinstance(sym_dc.plyFile, _SymbolicFile)
    assert sym_dc.plyFile.meta is False
    assert sym_dc.tagFile.meta == "h264"
    assert sym_dc.cntFile.meta == 240
    assert sym_dc.pair[0].meta is False
    assert sym_dc.pair[1].meta == 42
    assert sym_dc.plyFile.predicted_stats is not None
    assert sym_dc.plyFile.predicted_stats["total_bytes"] == 1024
    assert extract_input_meta({"m": sym_dc.plyFile}) == {"m": False}

    # 3. Partial predicted_stats (without optional `max_file_bytes`) inside a list must NOT crash!
    partial_sym = _SymbolicFile(predicted_stats={"total_bytes": 4096, "file_count": 1})
    stats_map = compute_handle_stats_map({"clips": [partial_sym]})
    assert stats_map == {
        "clips": {
            "total_bytes": 4096,
            "file_count": 1,
            "max_file_bytes": 4096,
            "handle_count": 1,
        }
    }


def test_r4_local_plan_never_contacts_gcs_and_pinned_wf_run_plan_budget_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--target local` never contacts GCS; pinned workflow `work run` & `work plan` agree 1:1."""
    repo = tmp_path / "r4_parity_repo"
    pkg = repo / "r4pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "wf.py").write_text(
        "from __future__ import annotations\n"
        "from pathlib import Path\n"
        "from work import File, Resources, stage, workflow, output_dir\n"
        "@stage(op='r4.s1', resources=Resources(gpu='none', min_ram_mb=256))\n"
        "def s1(n: int) -> File[None]:\n"
        "    p = output_dir() / 's1.txt'\n"
        "    p.write_text(str(n), encoding='utf-8')\n"
        "    return File.from_path(p)\n"
        "@stage(op='r4.s2', resources=Resources(gpu='none', min_ram_mb=256))\n"
        "def s2(inp: File[None], m: int) -> File[None]:\n"
        "    p = output_dir() / 's2.txt'\n"
        "    p.write_text(f'{inp.path.read_text()}:{m}', encoding='utf-8')\n"
        "    return File.from_path(p)\n"
        "@workflow(name='r4.pipe')\n"
        "def pipe(n: int, m: int) -> File[None]:\n"
        "    return s2.run(s1.run(n), m)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    bw_target = CloudRunTargetSpec(
        name="cloud-bw",
        project="proj-demo",
        region="us-central1",
        job="work-bw",
        bucket="demo-bucket",
        cas_prefix="staging/cas",
        telemetry_prefix="telemetry/runs",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("7.20"),  # $0.002/s
    )
    platform = PlatformConfig(
        project_name="r4pkg",
        default_env="default",
        default_max_cost_usd=Decimal("5.00"),
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloud-bw": bw_target},
    )
    plat_toml = tmp_path / "r4_plat.toml"
    plat_toml.write_text(
        '[project]\nname = "r4pkg"\ndefault_env = "default"\n'
        '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n'
        '[targets.cloud-bw]\nkind = "cloudrun"\nproject = "proj-demo"\n'
        'region = "us-central1"\njob = "work-bw"\nbucket = "demo-bucket"\n'
        'cas_prefix = "staging/cas"\ntelemetry_prefix = "telemetry/runs"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "7.20"\n',
        encoding="utf-8",
    )

    sys.path.insert(0, str(repo))
    try:
        wf_mod = __import__("r4pkg.wf", fromlist=["s1", "s2", "pipe"])
        gcs = _TestGcsTransport(tmp_path / "gcs_r4")
        sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "sim_r4", app_src=repo)

        with LocalStore(tmp_path / "cas_r4") as store:
            # 1. `--target local` plan NEVER calls cloudrun_executor_factory or contacts GCS!
            gcs_calls: list[str] = []

            def _forbid_gcs(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
                gcs_calls.append(t.name)
                raise AssertionError(f"local plan must NEVER instantiate GCS for {t.name}")

            local_planner = DryRunPlanExecutor(
                store,
                platform,
                exec_target="local",
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
                budget_usd=Decimal("0.00"),
                repo_root=repo,
                dirty=True,
                cloudrun_executor_factory=_forbid_gcs,
            )
            local_planner.trace(wf_mod.pipe, {"n": 10, "m": 5})
            assert local_planner.traced_complete is True
            assert gcs_calls == []
            assert gcs.read_paths == [] and gcs.written_paths == []

            # 2. Partial-history pinned workflow: seed ONLY `s1` (predicts 400s -> $0.80 on BW),
            #    leave `s2` completely unpredicted -> lower bound is `est >=$0.80`!
            #    BOTH `work plan --target cloud-bw --budget 0.50` AND
            #    `CloudRunPushExecutor.execute_target(..., budget_usd=0.50)` MUST fail closed!
            for idx in range(3):
                store.record_stage_run(
                    StageRunRecord(
                        run_id=f"r4_s1_{idx}",
                        seq=0,
                        ts_ms=1700000000000 + idx,
                        action_key=f"sha256:{idx + 900:064x}",
                        op="r4.s1",
                        status="ok",
                        runner_node="cloud-bw",
                        wall_s=400.0,
                        peak_vram_mb=None,
                        peak_rss_mb=1024,
                        semantic_params={"n": 10 + idx},
                    )
                )

            cr_ex = CloudRunPushExecutor(
                bw_target,
                platform,
                env_lock=EnvLock(),
                repo_root=repo,
                dirty=True,
                budget_usd=Decimal("0.50"),
                cas_client=GcsCasClient(
                    bw_target.bucket,
                    bw_target.cas_prefix,
                    telemetry_prefix=bw_target.telemetry_prefix,
                    transport=gcs,
                ),
                job_transport=sim,
                local_store=store,
                poll_interval_s=0.0,
            )
            monkeypatch.setattr(
                cli_mod,
                "_make_cloudrun_executor",
                lambda _t, _p, _a, *, local_store, stderr: cr_ex,
            )

            out_p, err_p = io.StringIO(), io.StringIO()
            rc_p = cli_mod.main(
                [
                    "plan", "r4pkg.wf:pipe",
                    "--platform", str(plat_toml),
                    "--cas-dir", str(tmp_path / "cas_r4"),
                    "--target", "cloud-bw",
                    "--budget", "0.50",
                    "--param", "n=10",
                    "--param", "m=5",
                ],
                stdout=out_p,
                stderr=err_p,
            )
            assert rc_p != 0 and "exceeds budget $0.50" in err_p.getvalue()
            assert "est >=$0.80" in out_p.getvalue()
            assert "est UNKNOWN" in out_p.getvalue()  # s2 line shows honest UNKNOWN!

            # `work run` / `CloudRunPushExecutor.execute_target` enforces the EXACT same $0.80
            # lower bound and rejects with ZERO Cloud Run launches!
            with pytest.raises(BudgetExceededError, match="exceeds remaining budget \\$0\\.50"):
                cr_ex.execute_target("r4pkg.wf:pipe", wf_mod.pipe, {"n": 10, "m": 5})
            assert sim.counter == 0

            # Verify estimate_pinned_workflow_cost directly returns a `PinnedWorkflowEstimate`.
            pin_planner = DryRunPlanExecutor(
                store,
                platform,
                exec_target="cloud-bw",
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
                budget_usd=Decimal("5.00"),
                repo_root=repo,
                dirty=True,
                pinned_env="default",
                cloudrun_executor_factory=lambda _t: cr_ex,
            )
            pin_planner.trace(wf_mod.pipe, {"n": 10, "m": 5})
            wf_est = estimate_pinned_workflow_cost(
                bw_target, pin_planner.entries, pin_planner.traced_complete
            )
            assert wf_est == PinnedWorkflowEstimate(
                cost_usd=Decimal("0.80"),
                total_wall_s=400.0,
                max_vram_mb=None,
                max_rss_mb=1024,
                is_lower_bound=True,
            )
    finally:
        sys.path.remove(str(repo))
        for k in list(sys.modules):
            if k == "r4pkg" or k.startswith("r4pkg."):
                del sys.modules[k]


def test_no_fake_est_wall_s_honest_unknown_timeout_ceiling_and_total_dollar_ranking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No fake `est_wall_s`: TOML fails loud, plan shows UNKNOWN+ceiling, total-$ ranking."""
    # 1. `platform.toml` declaring removed `est_wall_s` fails loud with ValueError!
    bad_toml = tmp_path / "bad_est.toml"
    bad_toml.write_text(
        '[project]\nname = "demo"\ndefault_env = "default"\n'
        '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n'
        '[targets.l4]\nkind = "cloudrun"\nproject = "p"\nregion = "us-east4"\n'
        'job = "j"\nbucket = "b"\ncost_usd_per_hour = "1.42"\nest_wall_s = 300\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="removed 'est_wall_s'"):
        load_platform_config(bad_toml)

    # 2. `select_target` total-dollar ranking when ALL qualified paid targets have predictions,
    #    falling back to lowest declared `cost_usd_per_hour` when any lacks a prediction!
    l4_spec = TargetSpec(
        "cloudrun-l4", "l4", "cloud",
        vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
        estimated_wall_s=1000.0,  # $0.394 total
    )
    bw_spec = TargetSpec(
        "cloudrun-blackwell", "bw", "cloud",
        vram_mb=91136, ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
        estimated_wall_s=250.0,  # $0.222 total -> 3.5x faster beats L4 on total dollars!
    )
    gpu_res = Resources(gpu="required", min_vram_mb=16000)
    chosen_pred = select_target(gpu_res, [l4_spec, bw_spec], budget_usd=Decimal("5.00"))
    assert chosen_pred.node == "cloudrun-blackwell"

    bw_unknown = TargetSpec(
        "cloudrun-blackwell", "bw", "cloud",
        vram_mb=91136, ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
        estimated_wall_s=None,
    )
    chosen_fallback = select_target(gpu_res, [l4_spec, bw_unknown], budget_usd=Decimal("5.00"))
    assert chosen_fallback.node == "cloudrun-l4"

    # Both unknown: picks lowest $/hr (L4) if budget buys >= 60s, fails loud if < 60s!
    l4_unknown = TargetSpec(
        "cloudrun-l4", "l4", "cloud",
        vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
        estimated_wall_s=None,
    )
    assert l4_unknown.estimated_cost_usd() is None
    assert select_target(gpu_res, [l4_unknown, bw_unknown], budget_usd=Decimal("0.50")).node == (
        "cloudrun-l4"
    )
    with pytest.raises(BudgetExceededError, match="below minimum 60s"):
        select_target(gpu_res, [l4_unknown, bw_unknown], budget_usd=Decimal("0.02"))

    # 3. `compute_max_cost_usd` respects BOTH budget AND target.max_timeout_s!
    cr_bw = CloudRunTargetSpec(
        name="cloudrun-blackwell",
        project="proj-demo",
        region="us-central1",
        job="bw-job",
        bucket="demo-bucket",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
        max_timeout_s=3600,
    )
    assert compute_max_cost_usd(cr_bw, Decimal("100.00"), 3600) == Decimal("3.19")
    assert compute_max_cost_usd(cr_bw, Decimal("2.00"), 2257) == Decimal("2.00")

    # 4. `work plan` displays honest `est UNKNOWN; max <=$...` without history, and
    #    `est ~$...; $.../hr; max <=$... [pred: ...]` with >= 3 cold runs!
    repo = tmp_path / "unk_repo"
    pkg = repo / "unkpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "st.py").write_text(
        "from __future__ import annotations\n"
        "from work import File, Resources, stage, output_dir\n"
        "@stage(op='unk.heavy', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def heavy(n: int) -> File[None]:\n"
        "    p = output_dir() / 'out.bin'\n"
        "    p.write_bytes(b'x' * n)\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    plat_toml = tmp_path / "unk_plat.toml"
    plat_toml.write_text(
        '[project]\nname = "unkpkg"\ndefault_env = "default"\n'
        '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n'
        '[targets.cloudrun-blackwell]\nkind = "cloudrun"\nproject = "proj-demo"\n'
        'region = "us-central1"\njob = "bw-job"\nbucket = "demo-bucket"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 7200\n',
        encoding="utf-8",
    )
    plat_cfg = load_platform_config(plat_toml)
    gcs = _TestGcsTransport(tmp_path / "gcs_unk")
    sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "sim_unk", app_src=repo)
    monkeypatch.setattr(
        cli_mod,
        "_make_cloudrun_executor",
        lambda cr_t, _p, _a, *, local_store, stderr: CloudRunPushExecutor(
            cr_t, plat_cfg, env_lock=EnvLock(), repo_root=repo, dirty=True,
            budget_usd=Decimal("5.00"),
            cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
            job_transport=sim, local_store=local_store, poll_interval_s=0.0,
        ),
    )

    sys.path.insert(0, str(repo))
    try:
        cas_dir = tmp_path / "cas_unk"
        # 4a. Without history: shows `est UNKNOWN; max <=$5.00; $3.19/hr; timeout<=5642s`!
        out_u, err_u = io.StringIO(), io.StringIO()
        rc_u = cli_mod.main(
            [
                "plan", "unkpkg.st:heavy",
                "--platform", str(plat_toml),
                "--cas-dir", str(cas_dir),
                "--budget", "5.00",
                "--param", "n=100",
            ],
            stdout=out_u,
            stderr=err_u,
        )
        assert rc_u == 0, err_u.getvalue()
        assert (
            "cloudrun-blackwell (est UNKNOWN; max <=$5.00; $3.19/hr; timeout<=5642s)"
            in out_u.getvalue()
        )
        assert "$0.27" not in out_u.getvalue()

        # 4b. With >= 3 cold runs (~886s -> $0.78): shows `est ~$0.78; $3.19/hr; max <=$5.00`!
        with LocalStore(cas_dir) as st:
            for idx in range(3):
                st.record_stage_run(
                    StageRunRecord(
                        run_id=f"unk_hist_{idx}",
                        seq=0,
                        ts_ms=1700000000000 + idx,
                        action_key=f"sha256:{idx + 950:064x}",
                        op="unk.heavy",
                        status="ok",
                        runner_node="cloudrun-blackwell",
                        wall_s=886.0,
                        peak_vram_mb=49000,
                        peak_rss_mb=8192,
                        semantic_params={"n": 100 + idx},
                    )
                )
        out_k, err_k = io.StringIO(), io.StringIO()
        rc_k = cli_mod.main(
            [
                "plan", "unkpkg.st:heavy",
                "--platform", str(plat_toml),
                "--cas-dir", str(cas_dir),
                "--budget", "5.00",
                "--param", "n=100",
            ],
            stdout=out_k,
            stderr=err_k,
        )
        assert rc_k == 0, err_k.getvalue()
        assert (
            "cloudrun-blackwell (est ~$0.79; $3.19/hr; max <=$5.00; timeout<=5642s)"
            in out_k.getvalue()
        )
        assert "[pred: ~886.00s, vram~49000MB, rss~8192MB, n=3/runner_node]" in out_k.getvalue()
    finally:
        sys.path.remove(str(repo))
        for k in list(sys.modules):
            if k == "unkpkg" or k.startswith("unkpkg."):
                del sys.modules[k]


def test_r5_no_zero_imputation_missing_continuous_and_unpredicted_symbolic(
    tmp_path: Path,
) -> None:
    """Never zero-impute missing continuous features; unpredicted upstream stays UNKNOWN."""
    with LocalStore(tmp_path / "cas_r5_nozero") as store:
        # 1a. Missing an active varying continuous driver (input_meta) fails closed to None
        #     (zero magic cutoffs, zero -33% imputation bias); passing input_meta predicts exact!
        for k in (1, 2, 3, 4):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"col_{k}",
                    seq=0,
                    ts_ms=1700000000000 + k,
                    action_key=f"sha256:{k + 10:064x}",
                    op="r5.collinear",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(k * 10.0),
                    peak_vram_mb=k * 1000,
                    peak_rss_mb=k * 500,
                    input_meta={"clip": {"n_frames": k * 10}},
                    input_stats={
                        "clip": {
                            "total_bytes": k * 1000,
                            "file_count": 1,
                            "max_file_bytes": k * 1000,
                        }
                    },
                )
            )
        assert (
            predict_stage(
                store,
                op="r5.collinear",
                runner_node="cloud-bw",
                cost_usd_per_hour=Decimal("3.60"),
                input_meta=None,
                input_stats={
                    "clip": {"total_bytes": 5000, "file_count": 1, "max_file_bytes": 5000}
                },
            )
            is None
        )
        pred_col = predict_stage(
            store,
            op="r5.collinear",
            runner_node="cloud-bw",
            cost_usd_per_hour=Decimal("3.60"),
            input_meta={"clip": {"n_frames": 50}},
            input_stats={
                "clip": {"total_bytes": 5000, "file_count": 1, "max_file_bytes": 5000}
            },
        )
        assert pred_col is not None
        assert abs(pred_col.wall_s - 50.0) < 1.0
        assert pred_col.peak_vram_mb is not None and abs(pred_col.peak_vram_mb - 5000) < 100

        # Querying with NEITHER input_stats NOR input_meta MUST return None (never 0.0s)!
        pred_empty = predict_stage(
            store,
            op="r5.collinear",
            runner_node="cloud-bw",
            cost_usd_per_hour=Decimal("3.60"),
        )
        assert pred_empty is None

        # 1b. Non-collinear missing input_meta when unrelated param varies -> returns None!
        for idx, (nf, gain) in enumerate([(10, 1), (20, 2), (30, 1), (40, 2)]):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"noncol_{idx}",
                    seq=0,
                    ts_ms=1700000010000 + idx,
                    action_key=f"sha256:{idx + 20:064x}",
                    op="r5.noncollinear",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(10.0 * nf + 2.0 * gain),
                    semantic_params={"gain": gain},
                    input_meta={"clip": {"n_frames": nf}},
                    input_stats={"clip": {"total_bytes": 1000, "file_count": 1}},
                )
            )
        assert (
            predict_stage(
                store,
                op="r5.noncollinear",
                runner_node="cloud-bw",
                cost_usd_per_hour=Decimal("3.60"),
                semantic_params={"gain": 2},
                input_meta=None,
                input_stats={"clip": {"total_bytes": 1000, "file_count": 1}},
            )
            is None
        )

        # 1c. Legacy rows missing a newer continuous field must NOT get 0.0 imputed:
        #     with only 2 modern rows (< 3), fails closed; with 3 modern rows, fits on them cleanly!
        for k in (1, 2, 3, 4):
            sem: dict[str, Any] = {"extra_knob": k * 100} if k >= 3 else {}
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"leg_{k}",
                    seq=0,
                    ts_ms=1700000020000 + k,
                    action_key=f"sha256:{k + 30:064x}",
                    op="r5.legacy",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(k * 10.0),
                    semantic_params=sem,
                    input_stats={"clip": {"total_bytes": k * 1000, "file_count": 1}},
                )
            )
        assert (
            predict_stage(
                store,
                op="r5.legacy",
                runner_node="cloud-bw",
                cost_usd_per_hour=Decimal("3.60"),
                semantic_params={"extra_knob": 500},
                input_stats={"clip": {"total_bytes": 5000, "file_count": 1}},
            )
            is None
        )
        store.record_stage_run(
            StageRunRecord(
                run_id="leg_5",
                seq=0,
                ts_ms=1700000020005,
                action_key=f"sha256:{35:064x}",
                op="r5.legacy",
                status="ok",
                runner_node="cloud-bw",
                wall_s=50.0,
                semantic_params={"extra_knob": 500},
                input_stats={"clip": {"total_bytes": 5000, "file_count": 1}},
            )
        )
        pred_leg = predict_stage(
            store,
            op="r5.legacy",
            runner_node="cloud-bw",
            cost_usd_per_hour=Decimal("3.60"),
            semantic_params={"extra_knob": 600},
            input_stats={"clip": {"total_bytes": 6000, "file_count": 1}},
        )
        assert pred_leg is not None and abs(pred_leg.wall_s - 60.0) < 1.0

        # 1d. Parameter name literally containing '=' stays numeric (not singleton indicator)!
        for k in (1, 2, 3, 4):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"eq_{k}",
                    seq=0,
                    ts_ms=1700000030000 + k,
                    action_key=f"sha256:{k + 40:064x}",
                    op="r5.eqparam",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(k * 10.0),
                    semantic_params={"a=b": k},
                )
            )
        pred_eq = predict_stage(
            store,
            op="r5.eqparam",
            runner_node="cloud-bw",
            cost_usd_per_hour=Decimal("3.60"),
            semantic_params={"a=b": 5},
        )
        assert pred_eq is not None and abs(pred_eq.wall_s - 50.0) < 1.0

    # 1e. 2-stage workflow where upstream has 0 runs -> downstream MUST return None / est UNKNOWN
    #     and MUST NOT fabricate $0.00 to bypass --budget!
    repo = tmp_path / "r5_two_stage"
    pkg = repo / "r5two"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "pipe.py").write_text(
        "from __future__ import annotations\n"
        "from work import File, Resources, stage, workflow, output_dir\n"
        "@stage(op='r5two.up', resources=Resources(gpu='none', min_ram_mb=256))\n"
        "def up(n: int) -> File[None]:\n"
        "    p = output_dir() / 'up.bin'\n"
        "    p.write_bytes(b'u' * n)\n"
        "    return File.from_path(p)\n"
        "@stage(op='r5two.down', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def down(inp: File[None]) -> File[None]:\n"
        "    p = output_dir() / 'down.bin'\n"
        "    p.write_bytes(inp.path.read_bytes())\n"
        "    return File.from_path(p)\n"
        "@workflow(name='r5two.wf')\n"
        "def wf(n: int) -> File[None]:\n"
        "    return down.run(up.run(n))\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    bw = CloudRunTargetSpec(
        name="cloud-bw",
        project="proj-demo",
        region="us-central1",
        job="bw-job",
        bucket="demo-bucket",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("7.20"),
    )
    plat = PlatformConfig(
        project_name="r5two",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloud-bw": bw},
    )
    gcs = _TestGcsTransport(tmp_path / "gcs_r5two")
    sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "sim_r5two", app_src=repo)
    sys.path.insert(0, str(repo))
    try:
        mod = __import__("r5two.pipe", fromlist=["wf"])
        with LocalStore(tmp_path / "cas_r5two") as st:
            for k in (1, 2, 3, 4):
                st.record_stage_run(
                    StageRunRecord(
                        run_id=f"down_{k}",
                        seq=0,
                        ts_ms=1700000000000 + k,
                        action_key=f"sha256:{k + 50:064x}",
                        op="r5two.down",
                        status="ok",
                        runner_node="cloud-bw",
                        wall_s=float(k * 100.0),
                        peak_vram_mb=k * 10000,
                        input_stats={
                            "inp": {
                                "total_bytes": k * 10000,
                                "file_count": 1,
                                "max_file_bytes": k * 10000,
                            }
                        },
                    )
                )

            def _mk_planner(bud: str) -> DryRunPlanExecutor:
                return DryRunPlanExecutor(
                    st,
                    plat,
                    exec_target="auto",
                    local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
                    budget_usd=Decimal(bud),
                    repo_root=repo,
                    dirty=True,
                    cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                        t, plat, env_lock=EnvLock(), repo_root=repo, dirty=True,
                        budget_usd=Decimal(bud),
                        cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                        job_transport=sim, local_store=st, poll_interval_s=0.0,
                    ),
                )

            # Budget $0.00 MUST block downstream (NEVER fabricate $0.00 / 0.0001s)!
            p_zero = _mk_planner("0.00")
            p_zero.trace(mod.wf, {"n": 50000})
            assert len(p_zero.entries) == 2
            assert p_zero.entries[1].prediction is None
            assert isinstance(p_zero.entries[1].blocked_error, BudgetExceededError)

            # Budget $2.00 allows downstream bounded by timeout with honest est UNKNOWN (None)!
            p_ok = _mk_planner("2.00")
            p_ok.trace(mod.wf, {"n": 50000})
            assert len(p_ok.entries) == 2
            assert p_ok.entries[1].blocked_error is None
            assert p_ok.entries[1].prediction is None
            assert p_ok.entries[1].estimated_cost_usd is None
            assert p_ok.entries[1].max_cost_usd == Decimal("2.00")
    finally:
        sys.path.remove(str(repo))
        for mod_k in list(sys.modules):
            if mod_k == "r5two" or mod_k.startswith("r5two."):
                del sys.modules[mod_k]


def test_r5_multi_target_total_dollar_cache_lookup_and_lock_and_all_exports(
    tmp_path: Path,
) -> None:
    """Multi-target total-$ cache HIT at $0.00, blocked prediction, unlocked trace, __all__."""
    import work as work_mod
    from work import cloudrun as cloudrun_mod
    from work import planner as planner_mod

    # Cleanup 6: all public estimation & telemetry symbols exported in canonical __all__ + work!
    for sym_name in (
        "PinnedWorkflowEstimate",
        "compute_max_cost_usd",
        "estimate_pinned_workflow_cost",
        "estimate_stage_candidates",
    ):
        assert sym_name in planner_mod.__all__
        assert sym_name in work_mod.__all__
    for sym_name in (
        "parse_telemetry_run",
        "sync_telemetry_from_target",
    ):
        assert sym_name in cloudrun_mod.__all__
        assert sym_name in work_mod.__all__

    repo = tmp_path / "r5_bkt_repo"
    pkg = repo / "r5bkt"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "st.py").write_text(
        "from __future__ import annotations\n"
        "from work import File, Resources, stage, workflow, output_dir\n"
        "@stage(op='r5bkt.gpu_job', resources=Resources(gpu='required', min_vram_mb=16000))\n"
        "def gpu_job(tag: str) -> File[None]:\n"
        "    p = output_dir() / 'out.txt'\n"
        "    p.write_text(f'DONE:{tag}', encoding='utf-8')\n"
        "    return File.from_path(p)\n"
        "LOCK_WAS_HELD: list[bool] = []\n"
        "@workflow(name='r5bkt.wf')\n"
        "def wf(tag: str) -> File[None]:\n"
        "    return gpu_job.run(tag)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

    cr_l4 = CloudRunTargetSpec(
        name="cr-l4",
        project="proj-demo",
        region="us-east4",
        job="job-l4",
        bucket="bkt-l4",
        vram_mb=22528,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    cr_bw = CloudRunTargetSpec(
        name="cr-bw",
        project="proj-demo",
        region="us-central1",
        job="job-bw",
        bucket="bkt-bw",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
    )
    plat = PlatformConfig(
        project_name="r5bkt",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cr-l4": cr_l4, "cr-bw": cr_bw},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384)
    gcs = _TestGcsTransport(tmp_path / "gcs_r5bkt")
    sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "sim_r5bkt", app_src=repo)

    def _seed_pair(st: LocalStore) -> None:
        # L4: 3600s ($1.42 total) vs BW: 300s ($0.27 total) -> BW wins total-dollar ranking!
        for i in range(3):
            st.record_stage_run(
                StageRunRecord(
                    run_id=f"seed_l4_{i}",
                    seq=0,
                    ts_ms=1700000000000 + i,
                    action_key=f"sha256:{i + 600:064x}",
                    op="r5bkt.gpu_job",
                    status="ok",
                    runner_node="cr-l4",
                    wall_s=3600.0,
                    peak_vram_mb=18000,
                )
            )
            st.record_stage_run(
                StageRunRecord(
                    run_id=f"seed_bw_{i}",
                    seq=0,
                    ts_ms=1700000001000 + i,
                    action_key=f"sha256:{i + 700:064x}",
                    op="r5bkt.gpu_job",
                    status="ok",
                    runner_node="cr-bw",
                    wall_s=300.0,
                    peak_vram_mb=18000,
                )
            )

    sys.path.insert(0, str(repo))
    try:
        mod = __import__("r5bkt.st", fromlist=["gpu_job", "wf"])

        # Run 1 (budget=$1.00): routes to `cr-bw` ($0.27 < $1.42) and caches ONLY in `bkt-bw`!
        with LocalStore(tmp_path / "cas_run1") as st1:
            _seed_pair(st1)
            r1 = AutoRoutingExecutor(
                st1, plat, local_target=local_hw, repo_root=repo, dirty=True,
                budget_usd=Decimal("1.00"),
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat, env_lock=EnvLock(), repo_root=repo, dirty=True,
                    budget_usd=Decimal("1.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=st1, poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            with use_executor(r1):
                out1 = mod.gpu_job.run("clip_bw")
            assert out1.ref is not None
            assert sim.counter == 1
            assert r1.routed_stages[-1].target == "cr-bw"
            assert not any(p.startswith("bkt-l4") for p in gcs.written_paths)

        # Run 2 (budget=$0.00, fresh LocalStore with ONLY seeded telemetry, NO local AC!):
        # lookup(), run(), DryRunPlanExecutor.trace(), and DryRunPlanExecutor.lookup() MUST ALL
        # hit `bkt-bw` at $0.00 with ZERO new Cloud Run launches!
        with LocalStore(tmp_path / "cas_run2") as st2:
            _seed_pair(st2)

            def _factory2(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
                return CloudRunPushExecutor(
                    t, plat, env_lock=EnvLock(), repo_root=repo, dirty=True,
                    budget_usd=Decimal("0.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=st2, poll_interval_s=0.0,
                )

            r2 = AutoRoutingExecutor(
                st2, plat, local_target=local_hw, repo_root=repo, dirty=True,
                budget_usd=Decimal("0.00"),
                cloudrun_executor_factory=_factory2,
                poll_interval_s=0.0,
            )
            with use_executor(r2):
                lu = mod.gpu_job.lookup("clip_bw")
                assert lu is not None and lu.ref == out1.ref
                out2 = mod.gpu_job.run("clip_bw")
            assert out2.ref == out1.ref
            assert sim.counter == 1  # ZERO new launches!
            assert r2.routed_stages[-1].cached is True
            assert r2.routed_stages[-1].target == "cr-bw"

            planner2 = DryRunPlanExecutor(
                st2, plat, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("0.00"), repo_root=repo, dirty=True,
                cloudrun_executor_factory=_factory2,
            )
            with use_executor(planner2):
                p_lu = mod.gpu_job.lookup("clip_bw")
                assert p_lu is not None and p_lu.ref == out1.ref
            planner2.trace(mod.gpu_job, {"tag": "clip_bw"})
            assert len(planner2.entries) == 1
            assert planner2.entries[0].cached is True
            assert planner2.entries[0].target_node == "cr-bw"
            assert planner2.entries[0].estimated_cost_usd == Decimal("0.00")

            # Uncached input blocked at $0.10 MUST attach cheapest predicted target (cr-bw 300s)!
            planner_blk = DryRunPlanExecutor(
                st2, plat, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("0.10"), repo_root=repo, dirty=True,
                cloudrun_executor_factory=_factory2,
            )
            planner_blk.trace(mod.gpu_job, {"tag": "uncached_clip"})
            assert len(planner_blk.entries) == 1
            assert isinstance(planner_blk.entries[0].blocked_error, BudgetExceededError)
            assert planner_blk.entries[0].prediction is not None
            assert abs(planner_blk.entries[0].prediction.wall_s - 300.0) < 1.0

            # Cleanup 1: CloudRunPushExecutor does NOT hold _budget_ledger._lock during trace!
            cr_wf = CloudRunPushExecutor(
                cr_bw, plat, env_lock=EnvLock(), repo_root=repo, dirty=True,
                budget_usd=Decimal("0.10"),
                cas_client=GcsCasClient(cr_bw.bucket, cr_bw.cas_prefix, transport=gcs),
                job_transport=sim, local_store=st2, poll_interval_s=0.0,
            )
            lock_states: list[bool] = []

            @workflow(name="r5bkt.lock_probe")
            def lock_probe(tag: str) -> File[None]:
                lock_states.append(cr_wf._budget_ledger._lock.locked())
                res: File[None] = mod.gpu_job.run(tag)
                return res

            with pytest.raises(BudgetExceededError):
                cr_wf.execute_target("r5bkt.st:wf", lock_probe, {"tag": "uncached_clip"})
            assert lock_states == [False]
    finally:
        sys.path.remove(str(repo))
        for k in list(sys.modules):
            if k == "r5bkt" or k.startswith("r5bkt."):
                del sys.modules[k]


def test_r6_schema_poisoning_negative_extrap_dual_ridge_pinned_wf_explain_miss_and_tuples(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R6 #1-#5 & #8: schema poisoning, no negative clamp, dual p>>n, pinned wf, miss, tuples."""
    from work import predictor as pred_mod
    from work.types import NoQualifiedTargetError

    with LocalStore(tmp_path / "cas_r6") as store:
        # 1a. 1 empty/legacy row MUST NOT poison 5 modern rows (nor trigger flat mean)!
        store.record_stage_run(
            StageRunRecord(
                run_id="poison_legacy",
                seq=0,
                ts_ms=1700000000000,
                action_key="sha256:" + "1" * 64,
                op="r6.modern",
                status="ok",
                runner_node="cloud-bw",
                wall_s=999.0,
            )
        )
        for k in (1, 2, 3, 4, 5):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"modern_{k}",
                    seq=0,
                    ts_ms=1700000000000 + k,
                    action_key=f"sha256:{k + 10:064x}",
                    op="r6.modern",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(k * 10.0),
                    input_meta={"clip": {"n_frames": k * 10}},
                )
            )
        pred_mod_ok = predict_stage(
            store,
            op="r6.modern",
            runner_node="cloud-bw",
            cost_usd_per_hour=Decimal("3.60"),
            input_meta={"clip": {"n_frames": 80}},
        )
        assert pred_mod_ok is not None and abs(pred_mod_ok.wall_s - 80.0) < 1.0
        assert (
            predict_stage(
                store,
                op="r6.modern",
                runner_node="cloud-bw",
                cost_usd_per_hour=Decimal("3.60"),
            )
            is None
        )

        # 1b. Fewer than MIN_HIST_RUNS schema-compatible rows -> returns None (not flat mean)!
        for idx, (wall, meta) in enumerate(
            [
                (100.0, {}),
                (200.0, {}),
                (10.0, {"clip": {"n_frames": 10}}),
                (20.0, {"clip": {"n_frames": 20}}),
            ]
        ):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"sparse_{idx}",
                    seq=0,
                    ts_ms=1700000010000 + idx,
                    action_key=f"sha256:{idx + 20:064x}",
                    op="r6.sparse",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=wall,
                    input_meta=meta,
                )
            )
        assert (
            predict_stage(
                store,
                op="r6.sparse",
                runner_node="cloud-bw",
                cost_usd_per_hour=Decimal("3.60"),
                input_meta={"clip": {"n_frames": 50}},
            )
            is None
        )

        # 1c. Singular solver failure MUST return None (never silent flat-mean fallback)!
        with monkeypatch.context() as mp:
            mp.setattr(pred_mod, "_cholesky_factor", lambda _m: None)
            assert (
                predict_stage(
                    store,
                    op="r6.modern",
                    runner_node="cloud-bw",
                    cost_usd_per_hour=Decimal("3.60"),
                    input_meta={"clip": {"n_frames": 80}},
                )
                is None
            )

        # 2a. Negative linear extrapolation MUST NOT clamp to 0.0s / $0.00!
        #     wall_s = 1.8 * n_frames - 160 (positive on [100..400], negative at n=10 and n=0).
        for idx, nf in enumerate((100, 200, 300, 400)):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"neg_{idx}",
                    seq=0,
                    ts_ms=1700000020000 + idx,
                    action_key=f"sha256:{idx + 30:064x}",
                    op="r6.neg_lin",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(1.8 * nf - 160.0),
                    peak_vram_mb=int(18 * nf - 1600),
                    semantic_params={"n_frames": nf},
                )
            )
        # Positive query n_frames=10 -> falls back cleanly to strictly positive log-log power-law!
        pred_pos_fb = predict_stage(
            store,
            op="r6.neg_lin",
            runner_node="cloud-bw",
            cost_usd_per_hour=Decimal("3.60"),
            semantic_params={"n_frames": 10},
        )
        assert pred_pos_fb is not None and pred_pos_fb.wall_s > 0.0
        assert pred_pos_fb.peak_vram_mb is not None and pred_pos_fb.peak_vram_mb > 0
        # Non-positive query n_frames=0 -> no log-log fallback -> returns None (NEVER 0.0s)!
        assert (
            predict_stage(
                store,
                op="r6.neg_lin",
                runner_node="cloud-bw",
                cost_usd_per_hour=Decimal("3.60"),
                semantic_params={"n_frames": 0},
            )
            is None
        )

        # 2b. Wide p >> n (n=5, p=200) uses dual kernel O(n^3) fast and accurately!
        for k in (1, 2, 3, 4, 5):
            wide_params = {f"f_{j:03d}": float(k * (j + 1)) for j in range(200)}
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"wide_{k}",
                    seq=0,
                    ts_ms=1700000030000 + k,
                    action_key=f"sha256:{k + 40:064x}",
                    op="r6.wide",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(k * 10.0),
                    semantic_params=wide_params,
                )
            )
        t_start = time.monotonic()
        pred_wide = predict_stage(
            store,
            op="r6.wide",
            runner_node="cloud-bw",
            cost_usd_per_hour=Decimal("3.60"),
            semantic_params={f"f_{j:03d}": float(6 * (j + 1)) for j in range(200)},
        )
        elapsed_wide = time.monotonic() - t_start
        assert pred_wide is not None and abs(pred_wide.wall_s - 60.0) < 1.0
        assert elapsed_wide < 0.25

    # 4b. TargetSpec.__post_init__ validates invariants fail-loud!
    with pytest.raises(ValueError, match="node"):
        TargetSpec("", "l", "local")
    with pytest.raises(ValueError, match="vram_mb"):
        TargetSpec("n", "l", "local", vram_mb=-1)
    with pytest.raises(ValueError, match="cost_usd_per_hour"):
        TargetSpec("n", "l", "cloud", cost_usd_per_hour=Decimal("-1.00"))
    with pytest.raises(ValueError, match="estimated_wall_s"):
        TargetSpec("n", "l", "cloud", estimated_wall_s=float("nan"))
    with pytest.raises(ValueError, match="estimated_wall_s"):
        TargetSpec("n", "l", "cloud", estimated_wall_s=-5.0)
    with pytest.raises(ValueError, match="estimated_wall_s"):
        TargetSpec("n", "l", "cloud", estimated_wall_s=True)

    # 8. Plain non-handle tuple field `resolution: tuple[int, int]` survives predicted-meta!
    @dataclass(frozen=True)
    class _VideoBundle:
        clip: File[None]
        resolution: tuple[int, int]

    f_clip = tmp_path / "clip.bin"
    f_clip.write_bytes(b"v" * 256)
    vb = _VideoBundle(clip=File.from_path(f_clip), resolution=(1920, 1080))
    vb_meta = extract_output_meta(vb)
    assert vb_meta["resolution"] == [1920, 1080]
    sym_vb = _unmaterialized_output(_VideoBundle, pred_meta=vb_meta)
    assert isinstance(sym_vb, _VideoBundle)
    assert sym_vb.resolution == (1920, 1080)

    # 3 & 5. Pinned-workflow cold pre-launch validation (multi-env, VRAM, single dirty warning)
    #        + `work plan --explain-miss` on budget-blocked entries at --budget 0.00!
    repo = tmp_path / "r6_wf_repo"
    pkg = repo / "r6pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "wf.py").write_text(
        "from __future__ import annotations\n"
        "from work import File, Resources, stage, workflow, output_dir\n"
        "@stage(op='r6.ok_stage', resources=Resources(gpu='required', min_vram_mb=16000))\n"
        "def ok_stage(tag: str) -> File[None]:\n"
        "    p = output_dir() / 'ok.txt'\n"
        "    p.write_text(tag, encoding='utf-8')\n"
        "    return File.from_path(p)\n"
        "@stage(op='r6.other_env', env='other', resources=Resources(gpu='none'))\n"
        "def other_env(tag: str) -> File[None]:\n"
        "    p = output_dir() / 'other.txt'\n"
        "    p.write_text(tag, encoding='utf-8')\n"
        "    return File.from_path(p)\n"
        "@stage(op='r6.huge_vram', resources=Resources(gpu='required', min_vram_mb=96000))\n"
        "def huge_vram(tag: str) -> File[None]:\n"
        "    p = output_dir() / 'huge.txt'\n"
        "    p.write_text(tag, encoding='utf-8')\n"
        "    return File.from_path(p)\n"
        "@workflow(name='r6.multi_env_wf')\n"
        "def multi_env_wf(tag: str) -> File[None]:\n"
        "    ok_stage.run(tag)\n"
        "    return other_env.run(tag)\n"
        "@workflow(name='r6.huge_vram_wf')\n"
        "def huge_vram_wf(tag: str) -> File[None]:\n"
        "    return huge_vram.run(tag)\n"
        "@workflow(name='r6.ok_wf')\n"
        "def ok_wf(tag: str) -> File[None]:\n"
        "    return ok_stage.run(tag)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    # Make working tree dirty so interactive=True triggers dirty warning!
    (pkg / "dirty.txt").write_text("uncommitted", encoding="utf-8")

    l4 = CloudRunTargetSpec(
        name="cr-l4",
        project="proj-demo",
        region="us-east4",
        job="job-l4",
        bucket="demo-bucket",
        vram_mb=22528,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    plat = PlatformConfig(
        project_name="r6pkg",
        default_env="default",
        envs={
            "default": EnvSpec("default", "img:v1", "py311"),
            "other": EnvSpec("other", "img:v2", "py311"),
        },
        targets={"cr-l4": l4},
    )
    plat_toml = tmp_path / "r6_plat.toml"
    plat_toml.write_text(
        '[project]\nname = "r6pkg"\ndefault_env = "default"\n'
        '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n'
        '[envs.other]\nimage = "img:v2"\nbase_abi = "py311"\n'
        '[targets.cr-l4]\nkind = "cloudrun"\nproject = "proj-demo"\n'
        'region = "us-east4"\njob = "job-l4"\nbucket = "demo-bucket"\n'
        'vram_mb = 22528\nram_mb = 32768\ncost_usd_per_hour = "1.42"\n',
        encoding="utf-8",
    )
    gcs = _TestGcsTransport(tmp_path / "gcs_r6")
    sim = _SimCloudRunTransport(gcs, scratch_root=tmp_path / "sim_r6", app_src=repo)

    sys.path.insert(0, str(repo))
    try:
        mod = __import__("r6pkg.wf", fromlist=["ok_stage", "multi_env_wf", "huge_vram_wf", "ok_wf"])
        # Cold LocalStore (ZERO stage_runs history!) MUST still validate multi-env & VRAM!
        with LocalStore(tmp_path / "cas_r6_cold") as cold_st:
            err_buf = io.StringIO()
            cr_ex = CloudRunPushExecutor(
                l4,
                plat,
                env_lock=EnvLock(),
                repo_root=repo,
                dirty=None,
                interactive=True,
                budget_usd=Decimal("5.00"),
                cas_client=GcsCasClient(l4.bucket, l4.cas_prefix, transport=gcs),
                job_transport=sim,
                local_store=cold_st,
                poll_interval_s=0.0,
                stderr=err_buf,
            )
            with pytest.raises(NoQualifiedTargetError, match="Cannot pin multi-env workflow"):
                cr_ex.execute_target("r6pkg.wf:multi_env_wf", mod.multi_env_wf, {"tag": "a"})
            with pytest.raises(NoQualifiedTargetError, match="min_vram_mb=96000"):
                cr_ex.execute_target("r6pkg.wf:huge_vram_wf", mod.huge_vram_wf, {"tag": "a"})
            assert sim.counter == 0

            # Single dirty warning on successful pinned workflow run (NOT duplicated by trace)!
            err_once = io.StringIO()
            cr_once = CloudRunPushExecutor(
                l4,
                plat,
                env_lock=EnvLock(),
                repo_root=repo,
                dirty=None,
                interactive=True,
                budget_usd=Decimal("5.00"),
                cas_client=GcsCasClient(l4.bucket, l4.cas_prefix, transport=gcs),
                job_transport=sim,
                local_store=cold_st,
                poll_interval_s=0.0,
                stderr=err_once,
            )
            cr_once.execute_target("r6pkg.wf:ok_wf", mod.ok_wf, {"tag": "v1"})
            assert err_once.getvalue().count("Dirty git tree detected") == 1

            # 5. `work plan --explain-miss` at default `--budget 0.00` emits `miss:` on BLOCKED!
            from work.types import ActionRecord

            cold_st.ac_put(
                ActionRecord(
                    action_key="sha256:" + "a" * 64,
                    invocation_address="sha256:" + "b" * 64,
                    op="r6.ok_stage",
                    env_compat_key="env1",
                    stage_code_digest="sha256:" + "c" * 64,
                    inputs={},
                    outputs={},
                    meta={},
                    semantic_params={"tag": "old_tag"},
                    provenance=Provenance(
                        "sha256:" + "a" * 64, "r6.ok_stage", "env1", "sha256:" + "c" * 64
                    ),
                ),
                dirty=True,
                components={"semantic_params": {"tag": "old_tag"}},
            )
            monkeypatch.setattr(
                cli_mod,
                "_make_cloudrun_executor",
                lambda cr_t, _p, _a, *, local_store, stderr: CloudRunPushExecutor(
                    cr_t, plat, env_lock=EnvLock(), repo_root=repo, dirty=True,
                    budget_usd=Decimal("0.00"),
                    cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=local_store, poll_interval_s=0.0,
                ),
            )
            monkeypatch.setattr(
                cli_mod,
                "_probe_local_target",
                lambda: TargetSpec("local", "local", "local", vram_mb=0, ram_mb=16384),
            )
            out_em, err_em = io.StringIO(), io.StringIO()
            rc_em = cli_mod.main(
                [
                    "plan", "r6pkg.wf:ok_stage",
                    "--platform", str(plat_toml),
                    "--cas-dir", str(tmp_path / "cas_r6_cold"),
                    "--budget", "0.00",
                    "--explain-miss",
                    "--param", "tag=new_tag",
                ],
                stdout=out_em,
                stderr=err_em,
            )
            assert rc_em != 0
            assert "BLOCKED" in out_em.getvalue()
            assert "miss:" in out_em.getvalue()
    finally:
        sys.path.remove(str(repo))
        for mod_k in list(sys.modules):
            if mod_k == "r6pkg" or mod_k.startswith("r6pkg."):
                del sys.modules[mod_k]


def test_r7_symbolic_dir_no_defaults_centered_targets_collapse_guard_and_cholesky_cap(
    tmp_path: Path,
) -> None:
    """R7 #2-#6: _SymbolicDir stats, no dc defaults, centered 1e10 targets, collapse guard, cap."""
    from dataclasses import field as dc_field

    from work.predictor import MAX_HIST_RUNS
    from work.stage import _SymbolicDir

    # #2. _SymbolicDir MUST NOT fabricate file_count=1 or max_file_bytes=total_bytes
    #     (neither standalone NOR inside collections)!
    sym_dir = _SymbolicDir(predicted_stats={"total_bytes": 4096})
    dir_stats = compute_handle_stats_map({"frames": sym_dir})
    assert dir_stats == {"frames": {"total_bytes": 4096}}
    assert compute_handle_stats_map({"dirs": [sym_dir]}) == {
        "dirs": {"handle_count": 1, "total_bytes": 4096}
    }
    sym_dir_cnt = _SymbolicDir(predicted_stats={"file_count": 50})
    assert compute_handle_stats_map({"dirs": [sym_dir_cnt]}) == {
        "dirs": {"handle_count": 1, "file_count": 50}
    }
    sym_file = _SymbolicFile(predicted_stats={"total_bytes": 4096})
    file_stats = compute_handle_stats_map({"clip": sym_file})
    assert file_stats == {
        "clip": {"total_bytes": 4096, "file_count": 1, "max_file_bytes": 4096}
    }

    # #R9-3. `_fit_ridge_loo` with 1e200 floats MUST NOT raise OverflowError!
    from work.predictor import _fit_ridge_loo

    huge_mse_f, huge_pred_f = _fit_ridge_loo(
        [[1e200, 2e200, 3e200, 4e200]], [5e200], [10.0, 20.0, 30.0, 40.0], log_target=False
    )
    assert isinstance(huge_mse_f, float) and (huge_pred_f is None or isinstance(huge_pred_f, float))
    huge_mse_y, huge_pred_y = _fit_ridge_loo(
        [[1.0, 2.0, 3.0, 4.0]], [5.0], [1e200, 2e200, 3e200, 4e200], log_target=False
    )
    assert huge_mse_y == float("inf") and huge_pred_y is None

    # #3. Unpredicted non-handle dataclass fields MUST become _UnmaterializedProxy (no defaults)!
    @dataclass(frozen=True)
    class _DefaultedOut:
        clip: File[None]
        flag: bool = True
        tags: list[str] = dc_field(default_factory=lambda: ["static_default"])

    sym_dc = _unmaterialized_output(_DefaultedOut, pred_meta={})
    assert isinstance(sym_dc, _DefaultedOut)
    sym_flag: Any = sym_dc.flag
    sym_tags: Any = sym_dc.tags
    assert isinstance(sym_flag, _UnmaterializedProxy)
    assert isinstance(sym_tags, _UnmaterializedProxy)

    with LocalStore(tmp_path / "cas_r7") as store:
        # #4. Large-offset targets (1e10 + 10*k) in BOTH primal (p <= n) and dual (p > n)!
        base = 10_000_000_000.0
        for k in (1, 2, 3, 4):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"offset_primal_{k}",
                    seq=0,
                    ts_ms=1700000000000 + k,
                    action_key=f"sha256:{k + 100:064x}",
                    op="r7.offset_primal",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=base + 10.0 * k,
                    semantic_params={"k": k},
                )
            )
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"offset_dual_{k}",
                    seq=0,
                    ts_ms=1700000010000 + k,
                    action_key=f"sha256:{k + 110:064x}",
                    op="r7.offset_dual",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=base + 10.0 * k,
                    semantic_params={f"f{j:02d}": float(k * (j + 1)) for j in range(20)},
                )
            )
        p_primal = predict_stage(
            store, op="r7.offset_primal", runner_node="cloud-bw", semantic_params={"k": 5}
        )
        assert p_primal is not None and abs(p_primal.wall_s - (base + 50.0)) < 1e-2
        p_dual = predict_stage(
            store,
            op="r7.offset_dual",
            runner_node="cloud-bw",
            semantic_params={f"f{j:02d}": float(5 * (j + 1)) for j in range(20)},
        )
        assert p_dual is not None and abs(p_dual.wall_s - (base + 50.0)) < 1e-2

        # #5. Collapse guard: filtering to rows with `b` collapses varying `a` to constant 1 != 5!
        for idx, (sem_p, w_s) in enumerate(
            [
                ({"a": 1, "b": 10}, 10.0),
                ({"a": 1, "b": 20}, 20.0),
                ({"a": 1, "b": 30}, 30.0),
                ({"a": 2}, 100.0),
            ]
        ):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"collapse_{idx}",
                    seq=0,
                    ts_ms=1700000020000 + idx,
                    action_key=f"sha256:{idx + 120:064x}",
                    op="r7.collapse",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=w_s,
                    semantic_params=sem_p,
                )
            )
        # Query with a=5 != 1 (collapsed constant!) MUST fail closed to None!
        assert (
            predict_stage(
                store, op="r7.collapse", runner_node="cloud-bw", semantic_params={"a": 5, "b": 40}
            )
            is None
        )
        # Query matching collapsed a=1 predicts b=40 -> 40.0s cleanly!
        p_same_a = predict_stage(
            store, op="r7.collapse", runner_node="cloud-bw", semantic_params={"a": 1, "b": 40}
        )
        assert p_same_a is not None and abs(p_same_a.wall_s - 40.0) < 1.0

        # #6. Bounded sample window (MAX_HIST_RUNS=64) + fast SPD Cholesky!
        for k in range(1, 81):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"cap_{k:03d}",
                    seq=0,
                    ts_ms=1700000030000 + k,
                    action_key=f"sha256:{k + 200:064x}",
                    op="r7.capped",
                    status="ok",
                    runner_node="cloud-bw",
                    wall_s=float(2.0 * k),
                    semantic_params={f"x{j}": float(k + j) for j in range(10)},
                )
            )
        t0 = time.monotonic()
        p_cap = predict_stage(
            store,
            op="r7.capped",
            runner_node="cloud-bw",
            semantic_params={f"x{j}": float(90 + j) for j in range(10)},
        )
        elapsed_cap = time.monotonic() - t0
        assert p_cap is not None
        assert p_cap.n_samples == MAX_HIST_RUNS == 64
        assert abs(p_cap.wall_s - 180.0) < 1.0
        assert elapsed_cap < 0.25


def test_r10_ieee754_safe_exp_decimal_quantize_and_overflow_guards() -> None:
    """R10: exact IEEE-754 `_safe_exp`, Decimal overflow quantization, and float/sum overflow."""
    import math

    from work import predictor as pred_mod
    from work.executor import quantize_usd
    from work.planner import PlannedStageEntry, estimate_pinned_workflow_cost
    from work.predictor import StagePrediction

    # 1. Exact IEEE-754 _safe_exp: NaN/-inf/+inf -> NaN, finite overflow -> +inf, underflow -> 0.0.
    assert math.isnan(pred_mod._safe_exp(float("nan")))
    assert math.isnan(pred_mod._safe_exp(float("-inf")))
    assert math.isnan(pred_mod._safe_exp(float("inf")))
    assert math.isinf(pred_mod._safe_exp(1000.0)) and pred_mod._safe_exp(1000.0) > 0.0
    assert pred_mod._safe_exp(-1000.0) == 0.0

    # Strictly positive power-law underflowing to 0.0 must be rejected cleanly (not returned as 0).
    _, underflow_pred = pred_mod._fit_best_model(
        [([1.0, 10.0, 100.0, 1000.0], 1e300, False)],
        [1000.0, 100.0, 10.0, 1.0],
    )
    assert underflow_pred is None or underflow_pred > 0.0

    # 2. Decimal quantize overflow (>= 1e26 USD) keeps huge Decimal & triggers BudgetExceededError.
    huge_wall_s = 1e30
    huge_target = TargetSpec(
        node="cloud-bw",
        lane="cloud-bw",
        tier="cloud",
        vram_mb=24000,
        ram_mb=32000,
        egress="none",
        cost_usd_per_hour=Decimal("3.60"),
        idle=True,
        estimated_wall_s=huge_wall_s,
    )
    huge_cost = huge_target.estimated_cost_usd()
    assert huge_cost is not None and huge_cost > Decimal("1e25")
    assert quantize_usd(Decimal("1e30")) == Decimal("1e30")
    with pytest.raises(BudgetExceededError):
        select_target(Resources(), [huge_target], budget_usd=Decimal("5.00"))

    cr_t = CloudRunTargetSpec(
        name="cloud-bw",
        project="proj",
        region="us-east4",
        job="job",
        bucket="bkt",
        cost_usd_per_hour=Decimal("3.60"),
    )
    huge_pred = StagePrediction(
        wall_s=huge_wall_s,
        peak_vram_mb=None,
        peak_rss_mb=None,
        cost_usd=huge_cost,
        n_samples=3,
        matched_by="runner_node",
    )
    entry = PlannedStageEntry(
        op="r10.huge",
        env_name="default",
        resources=Resources(),
        target_node="cloud-bw",
        target_tier="cloud",
        cache_record=None,
        cached=False,
        estimated_cost_usd=huge_cost,
        cost_usd_per_hour=Decimal("3.60"),
        task_timeout_s=3600,
        prediction=huge_pred,
        max_cost_usd=Decimal("5.00"),
    )
    wf_est = estimate_pinned_workflow_cost(cr_t, [entry], traced_complete=True)
    assert wf_est.cost_usd is not None and wf_est.cost_usd > Decimal("1e25")

    # 3. _parse_numeric catches OverflowError (10**400) & _flatten_sequence skips non-finite sum.
    feats = extract_features(
        semantic_params={"giant_int": 10**400, "big_pair": [1e308, 1e308]},
        input_stats={"slot": {"giant_stat": 10**400, "ok_bytes": 123}},
    )
    assert "param.giant_int" not in feats
    assert "param.big_pair.__sum__" not in feats
    assert feats["param.big_pair.__max__"] == 1e308
    assert "input.slot.giant_stat" not in feats
    assert feats["input.slot.ok_bytes"] == 123.0


def test_r11_overflow_safe_mean_rescaled_ridge_decimal_division_and_strict_float() -> None:
    """R11: overflow-safe mean, rescaled ridge, Decimal budget/sum safety, and _strict_float."""
    import math

    from work import predictor as pred_mod
    from work.executor import quantize_usd
    from work.planner import (
        PlannedStageEntry,
        compute_task_timeout_s,
        estimate_pinned_workflow_cost,
    )
    from work.predictor import StagePrediction, _ExtractedFeatures

    # 1. Overflow-safe constant-feature mean (no inf leak on [0.0, 1e308, 1e308]).
    empty = _ExtractedFeatures(numeric={}, indicators={})
    mean_pred = pred_mod._predict_scalar([empty, empty, empty], [0.0, 1e308, 1e308], empty)
    assert mean_pred is not None and math.isfinite(mean_pred)
    assert abs(mean_pred - (2.0 / 3.0) * 1e308) / 1e308 < 1e-12

    # 2. quantize_usd fails loud on non-finite Decimal; estimate_pinned_workflow_cost sums Decimal.
    for bad_dec in (Decimal("Infinity"), Decimal("-Infinity"), Decimal("NaN")):
        with pytest.raises(ValueError, match="finite"):
            quantize_usd(bad_dec)

    cr_free = CloudRunTargetSpec(
        name="free-sim",
        project="proj",
        region="us-east4",
        job="job",
        bucket="bkt",
        cost_usd_per_hour=Decimal("0.00"),
    )
    cr_paid = CloudRunTargetSpec(
        name="paid-sim",
        project="proj",
        region="us-east4",
        job="job",
        bucket="bkt",
        cost_usd_per_hour=Decimal("3.60"),
        max_timeout_s=3600,
    )
    giant_pred = StagePrediction(
        wall_s=1e308,
        peak_vram_mb=None,
        peak_rss_mb=None,
        cost_usd=Decimal("1e305"),
        n_samples=3,
        matched_by="runner_node",
    )
    giant_entry = PlannedStageEntry(
        op="r11.giant",
        env_name="default",
        resources=Resources(),
        target_node="paid-sim",
        target_tier="cloud",
        cache_record=None,
        cached=False,
        estimated_cost_usd=Decimal("1e305"),
        cost_usd_per_hour=Decimal("3.60"),
        task_timeout_s=3600,
        prediction=giant_pred,
        max_cost_usd=Decimal("5.00"),
    )
    wf_free = estimate_pinned_workflow_cost(
        cr_free, [giant_entry, giant_entry], traced_complete=True
    )
    assert wf_free.cost_usd == Decimal("0.00")
    assert wf_free.total_wall_s is None
    wf_paid = estimate_pinned_workflow_cost(
        cr_paid, [giant_entry, giant_entry], traced_complete=True
    )
    assert wf_paid.cost_usd is not None and wf_paid.cost_usd.is_finite()
    assert wf_paid.cost_usd == Decimal("2E+305")
    assert wf_paid.total_wall_s is None

    # 3. Huge budget_usd (>= 1e26) never triggers decimal.DivisionImpossible.
    huge_budget = Decimal("1e26")
    assert compute_task_timeout_s(cr_paid, huge_budget) == 3600
    ok_target = TargetSpec(
        node="paid-sim",
        lane="paid-sim",
        tier="cloud",
        vram_mb=24000,
        ram_mb=32000,
        egress="none",
        cost_usd_per_hour=Decimal("3.60"),
        idle=True,
        estimated_wall_s=10.0,
    )
    assert select_target(Resources(), [ok_target], budget_usd=huge_budget).node == "paid-sim"

    # 4. Rescaled ridge handles large-magnitude varying features (1e200..3e200 -> 4e200).
    big_rows = [
        _ExtractedFeatures(numeric={"x": 1e200}, indicators={}),
        _ExtractedFeatures(numeric={"x": 2e200}, indicators={}),
        _ExtractedFeatures(numeric={"x": 3e200}, indicators={}),
    ]
    big_q = _ExtractedFeatures(numeric={"x": 4e200}, indicators={})
    big_pred = pred_mod._predict_scalar(big_rows, [-10.0, 0.0, 10.0], big_q)
    assert big_pred is not None and abs(big_pred - 20.0) < 0.05

    # 5. StageRunRecord.from_dict raises IntegrityError (not OverflowError) on wall_s=10**400.
    with pytest.raises(IntegrityError, match="overflows float64"):
        StageRunRecord.from_dict(
            {
                "run_id": "r11_ovf",
                "seq": 0,
                "ts_ms": 1700000000000,
                "action_key": "sha256:" + "1" * 64,
                "op": "r11.op",
                "status": "ok",
                "runner_node": "local",
                "wall_s": 10**400,
            }
        )
    with pytest.raises(ValueError, match="overflows float64"):
        StageRunRecord(
            run_id="r11_ovf",
            ts_ms=1700000000000,
            action_key="sha256:" + "1" * 64,
            op="r11.op",
            status="ok",
            wall_s=0.0,
            cost_usd=10**400,
        )


def test_ridge_query_variance_prevents_collinear_nullspace_extrapolation_blowup() -> None:
    """Collinear nullspace queries stay bounded while well-conditioned fits stay sharp."""
    import math as _m
    import random as _r

    from work import predictor as pred_mod
    from work.predictor import _ExtractedFeatures

    # 1. Noisy dual (p=16 > n=12) collinear data with out-of-plane cascade shift (`pitch=0.0152`).
    train_dual: list[_ExtractedFeatures] = []
    targets_dual: list[float] = []
    for i in range(12):
        big = i >= 6
        base_n = 103.0 if big else 20.0
        pitch = (0.0084 if big else 0.0090) + 1e-5 * (i % 6)
        feats: dict[str, float] = {"n_views": base_n, "pitch": pitch}
        for k in range(14):
            jitter = 0.01 * (i % 3) if k < 4 else 0.0
            feats[f"col_{k}"] = base_n * (1.0 + 0.1 * k) + jitter
        train_dual.append(_ExtractedFeatures(numeric=feats, indicators={}))
        targets_dual.append((8000.0 if big else 6800.0) + 250.0 * ((i % 3) - 1))

    q_feats_dual = dict(train_dual[-1].numeric)
    q_feats_dual["pitch"] = 0.0152
    pred_dual = pred_mod._predict_scalar(
        train_dual, targets_dual, _ExtractedFeatures(numeric=q_feats_dual, indicators={})
    )
    assert pred_dual is not None
    assert 5000.0 <= pred_dual <= 15000.0, f"dual collinear query exploded: {pred_dual}"

    # 2. Same collinear nullspace blowup in primal regime (p=4 <= n=12).
    primal_keys = ("n_views", "pitch", "col_0", "col_1")
    train_primal = [
        _ExtractedFeatures(numeric={k: r.numeric[k] for k in primal_keys}, indicators={})
        for r in train_dual
    ]
    q_primal = _ExtractedFeatures(
        numeric={k: q_feats_dual[k] for k in primal_keys}, indicators={}
    )
    pred_primal = pred_mod._predict_scalar(train_primal, targets_dual, q_primal)
    assert pred_primal is not None
    assert 5000.0 <= pred_primal <= 15000.0, f"primal collinear query exploded: {pred_primal}"

    # 3. Exact noiseless power-law scaling stays sharp across 10x extrapolation.
    clean_rows = [
        _ExtractedFeatures(numeric={"x": float(x), "x2": float(x) * 20.0}, indicators={})
        for x in (10, 20, 30, 40)
    ]
    clean_y = [float(x) ** 2 for x in (10, 20, 30, 40)]
    clean_pred = pred_mod._predict_scalar(
        clean_rows,
        clean_y,
        _ExtractedFeatures(numeric={"x": 200.0, "x2": 4000.0}, indicators={}),
    )
    assert clean_pred is not None and abs(clean_pred - 40000.0) / 40000.0 < 0.01

    # 4. Noisy affine-linear & power-law extrapolation across p=1..4 orthogonal & indicator designs.
    xs_lin = [5.0, 10.0, 20.0, 30.0, 40.0, 50.0]
    rng_lin = _r.Random(7)
    ys_lin = [50.0 + 2.0 * x + rng_lin.gauss(0.0, 2.0) for x in xs_lin]
    rows_lin = [_ExtractedFeatures(numeric={"x": x}, indicators={}) for x in xs_lin]
    pred_1000 = pred_mod._predict_scalar(
        rows_lin, ys_lin, _ExtractedFeatures(numeric={"x": 1000.0}, indicators={})
    )
    assert pred_1000 is not None and abs(pred_1000 - 2050.0) / 2050.0 < 0.05

    # 4b. Multi-feature orthogonal (p=4) + numeric+indicator designs must not collapse to lambda=10.
    rng_m = _r.Random(19)
    orth_cols = [
        [10.0, 20.0, 35.0, 50.0, 10.0, 20.0, 35.0, 50.0],
        [1.0, 1.0, 1.0, 1.0, 2.0, 2.0, 2.0, 2.0],
        [1.0, 2.0, 2.0, 1.0, 1.0, 2.0, 2.0, 1.0],
        [1.0, 2.0, 2.0, 1.0, 2.0, 1.0, 1.0, 2.0],
    ]
    rows_orth4 = [
        _ExtractedFeatures(numeric={f"f{k}": orth_cols[k][i] for k in range(4)}, indicators={})
        for i in range(8)
    ]
    ys_orth4 = [50.0 + 2.0 * orth_cols[0][i] + rng_m.gauss(0.0, 2.0) for i in range(8)]
    q_orth4_lin = _ExtractedFeatures(
        numeric={"f0": 1000.0, "f1": 1.5, "f2": 1.5, "f3": 1.5}, indicators={}
    )
    pred_orth4 = pred_mod._predict_scalar(rows_orth4, ys_orth4, q_orth4_lin)
    assert pred_orth4 is not None and abs(pred_orth4 - 2050.0) / 2050.0 < 0.05
    rows_ind = [
        _ExtractedFeatures(
            numeric={"x": orth_cols[0][i]},
            indicators={"flag": 1.0 if orth_cols[1][i] > 1.5 else 0.0},
        )
        for i in range(8)
    ]
    ys_ind = [
        50.0
        + 2.0 * orth_cols[0][i]
        + 10.0 * (1.0 if orth_cols[1][i] > 1.5 else 0.0)
        + rng_m.gauss(0.0, 2.0)
        for i in range(8)
    ]
    pred_ind = pred_mod._predict_scalar(
        rows_ind, ys_ind, _ExtractedFeatures(numeric={"x": 1000.0}, indicators={"flag": 1.0})
    )
    assert pred_ind is not None and abs(pred_ind - 2060.0) / 2060.0 < 0.05
    ys_pow_orth = [
        (orth_cols[0][i] ** 1.5) * _m.exp(rng_m.gauss(0.0, 0.03)) for i in range(8)
    ]
    q_orth4_pow = _ExtractedFeatures(
        numeric={"f0": 200.0, "f1": 1.5, "f2": 1.5, "f3": 1.5}, indicators={}
    )
    pred_pow_orth = pred_mod._predict_scalar(rows_orth4, ys_pow_orth, q_orth4_pow)
    true_pow_200 = 200.0**1.5
    assert pred_pow_orth is not None and abs(pred_pow_orth - true_pow_200) / true_pow_200 < 0.15

    # 5. Direct collinear log_target=True 10x shift (upward & downward) stays bounded
    # (on e895c90 pure LOO MSE, up explodes to ~5.9e13 and dn collapses to ~3.4e-9):
    rng_pow = _r.Random(101)
    log_xs_p = [_m.log(10.0 + 5.0 * i) for i in range(12)]
    log_ps_p = [lx + 0.003 * rng_pow.gauss(0.0, 1.0) for lx in log_xs_p]
    ys_log_p = [_m.exp(1.5 * lx + 0.08 * rng_pow.gauss(0.0, 1.0)) for lx in log_xs_p]
    lx_q60 = _m.log(60.0)
    _, pred_log_up = pred_mod._fit_ridge_loo(
        [log_xs_p, log_ps_p], [lx_q60, lx_q60 + _m.log(10.0)], ys_log_p, log_target=True
    )
    _, pred_log_dn = pred_mod._fit_ridge_loo(
        [log_xs_p, log_ps_p], [lx_q60, lx_q60 - _m.log(10.0)], ys_log_p, log_target=True
    )
    assert pred_log_up is not None and 200.0 < pred_log_up < 10_000.0
    assert pred_log_dn is not None and 10.0 < pred_log_dn < 1_000.0
    # End-to-end `_predict_scalar` on the same collinear power-law family stays bounded:
    rows_p = [
        _ExtractedFeatures(numeric={"x": _m.exp(lx), "pitch": _m.exp(lp)}, indicators={})
        for lx, lp in zip(log_xs_p, log_ps_p, strict=True)
    ]
    pred_col_e2e = pred_mod._predict_scalar(
        rows_p, ys_log_p, _ExtractedFeatures(numeric={"x": 60.0, "pitch": 600.0}, indicators={})
    )
    assert pred_col_e2e is not None and 100.0 < pred_col_e2e < 10_000.0

    # 6. Under-saturated dual near-collinear (n=5, p=10, rank~2 -> df >= 1) + saturated n=3, p=10.
    rng_s = _r.Random(7)
    base_u = [rng_s.gauss(0.0, 1.0) for _ in range(5)]
    base_v = [rng_s.gauss(0.0, 1.0) for _ in range(5)]
    cols_s5 = [base_u, base_v] + [
        [base_u[i] + 0.5 * base_v[i] + 1e-4 * rng_s.gauss(0.0, 1.0) for i in range(5)]
        for _ in range(8)
    ]
    q_s5 = [0.0, 0.0] + [20.0 * ((-1) ** k) for k in range(8)]
    ys_s5 = [-100.0, -110.0, -105.0, -102.0, -108.0]
    _, pred_s5 = pred_mod._fit_ridge_loo(cols_s5, q_s5, ys_s5, log_target=False)
    assert pred_s5 is not None and -140.0 < pred_s5 < -70.0
    cols_s3 = [[rng_s.gauss(0.0, 1.0) for _ in range(3)] for _ in range(10)]
    q_s3 = [rng_s.gauss(0.0, 20.0) for _ in range(10)]
    mse_s3, pred_s3 = pred_mod._fit_ridge_loo(
        cols_s3, q_s3, [-100.0, -110.0, -105.0], log_target=False
    )
    assert _m.isfinite(mse_s3) and pred_s3 is not None and _m.isfinite(pred_s3)

    # 7. Overflow / underflow / constant 1-ULP dust / empty-sample / dual-1e308 parity.
    assert pred_mod._fit_ridge_loo([], [], [], log_target=False) == (float("inf"), None)
    assert pred_mod._fit_ridge_loo([[1.0]], [2.0], [3.0], log_target=False) == (float("inf"), None)

    col4_5 = [
        [1.0, 2.0, 3.0, 4.0, 5.0],
        [1.0, 2.01, 2.99, 4.01, 5.0],
        [2.0, 4.0, 6.0, 8.0, 10.0],
        [1.0, 1.0, 2.0, 2.0, 3.0],
    ]
    q_c4 = [1e160, 0.0, 0.0, 0.0]
    mse_c09, pred_c09 = pred_mod._fit_ridge_loo(col4_5, q_c4, [0.9] * 5, log_target=False)
    assert mse_c09 == 0.0 and pred_c09 == 0.9
    mse_c5, pred_c5 = pred_mod._fit_ridge_loo(col4_5, q_c4, [5.0] * 5, log_target=True)
    assert mse_c5 < 1e-24 and pred_c5 is not None and abs(pred_c5 - 5.0) < 1e-12

    # Targets > sqrt(DBL_MAX) (~1.34e154) and query_pred > 1.34e154 under log_target=True:
    orth_cols_log = [[_m.log(v) for v in orth_cols[0]], *orth_cols[1:]]
    ys_huge = [1e155 * (orth_cols[0][i] / 10.0) * (1.0 + 1e-4 * ((i % 3) - 1)) for i in range(8)]
    mean_log_f0 = sum(orth_cols_log[0]) / len(orth_cols_log[0])
    mse_huge, pred_huge = pred_mod._fit_ridge_loo(
        orth_cols_log, [mean_log_f0 + 1e-12, 1.5, 1.5, 1.5], ys_huge, log_target=True
    )
    assert _m.isfinite(mse_huge) and pred_huge is not None and _m.isfinite(pred_huge)
    col4_5_log = [[_m.log(v) for v in col] for col in col4_5]
    mean_c4 = [sum(col) / len(col) for col in col4_5_log]
    mse_hc, pred_hc = pred_mod._fit_ridge_loo(
        col4_5_log,
        [mean_c4[0] + 1e-12, mean_c4[1], mean_c4[2], mean_c4[3]],
        [1e155 * v for v in col4_5[0]],
        log_target=True,
    )
    assert _m.isfinite(mse_hc) and pred_hc is not None and _m.isfinite(pred_hc)
    ys_pow_huge = [1e140 * (orth_cols[0][i] ** 2) for i in range(8)]
    q_pow_huge = _ExtractedFeatures(
        numeric={"f0": 1e10, "f1": 1.5, "f2": 1.5, "f3": 1.5}, indicators={}
    )
    pred_pow_huge = pred_mod._predict_scalar(rows_orth4, ys_pow_huge, q_pow_huge)
    assert pred_pow_huge is not None and abs(pred_pow_huge - 1e160) / 1e160 < 1e-2
    ys_orth_exact = [10.0 * orth_cols[0][i] for i in range(8)]
    _, pred_orth_160 = pred_mod._fit_ridge_loo(
        orth_cols, [1e160, 1.5, 1.5, 1.5], ys_orth_exact, log_target=False
    )
    assert pred_orth_160 is not None and abs(pred_orth_160 - 1e161) / 1e161 < 1e-3

    # Genuine nonzero tiny noise (1e-12 > ulp(100)) with q_scale ~ 1e160 enters risk path cleanly:
    ys_tiny_noise = [100.0 + 1e-12 * (i % 2) for i in range(5)]
    mse_tn, pred_tn = pred_mod._fit_ridge_loo(col4_5, q_c4, ys_tiny_noise, log_target=False)
    assert _m.isfinite(mse_tn) and pred_tn is not None and _m.isfinite(pred_tn)

    # Opposite-sign near-DBL_MAX targets (non-finite c_max) return (inf, None) cleanly:
    assert pred_mod._fit_ridge_loo(
        [[1.0, 2.0, 3.0]], [4.0], [-1.5e308, 1.5e308, 1.5e308], log_target=False
    ) == (float("inf"), None)

    # Dual huge z_query (~1e308) constant-target and small-target parity with primal:
    d_cols = [[0.0, 1.0, 2.0]] * 5
    mse_dc, pred_dc = pred_mod._fit_ridge_loo(d_cols, [1e308] * 5, [0.9] * 3, log_target=False)
    assert mse_dc == 0.0 and pred_dc == 0.9
    mse_ds, pred_ds = pred_mod._fit_ridge_loo(
        d_cols, [1e308] * 5, [1e-10, 2e-10, 3e-10], log_target=False
    )
    assert _m.isfinite(mse_ds) and pred_ds is not None and abs(pred_ds - 1e298) / 1e298 < 1e-3

    # Non-vacuous small-lambda query_pred overflow (`raw_qp ~ 774 -> inf` at lam=1e-6):
    # preserving lam=1e-6's training-only `min_sig_scale` selects lam=0.1 (~199.3), whereas
    # dropping it after `isfinite(query_pred)` degrades selection to lam=1.0 (~53.9).
    x1_qov = [-3.0, -2.0, -1.0, 0.0, 0.0, 1.0, 2.0, 3.0]
    x2_qov = [a + (0.005 if i % 2 == 0 else -0.005) for i, a in enumerate(x1_qov)]
    ys_qov = [_m.exp(1.0 + 0.5 * a + 200.0 * (b - a)) for a, b in zip(x1_qov, x2_qov, strict=True)]
    mse_qov, pred_qov = pred_mod._fit_ridge_loo(
        [x1_qov, x2_qov], [10.0, 15.0], ys_qov, log_target=True
    )
    assert _m.isfinite(mse_qov) and pred_qov is not None and 150.0 < pred_qov < 250.0

    # Two-pass target centering eliminates `1^T y_c != 0` residual bias on large offsets
    # and rejects non-finite targets (including `[1.0, nan]` where Python min == max == 1.0):
    assert pred_mod._fit_ridge_loo(
        [[0.0, 1.0]], [2.0], [1.0, float("nan")], log_target=False
    ) == (float("inf"), None)
    xs_off = [1.0, 1.001, 1.002, 1.003, 10.0]
    ys_off = [1e12 + 0.01 * (x - 1.0) for x in xs_off]
    rows_off = [_ExtractedFeatures(numeric={"x": x}, indicators={}) for x in xs_off]
    pred_off = pred_mod._predict_scalar(
        rows_off, ys_off, _ExtractedFeatures(numeric={"x": 100.0}, indicators={})
    )
    assert pred_off is not None and abs((pred_off - 1e12) - 0.99) < 0.01
    # Exact-constant huge-magnitude feature columns are dropped cleanly (no `_safe_mean` drift):
    c_huge = 6.45318410473662701e25
    xs_h = [float(i) for i in range(49)]
    ys_h = [100.0 + 20.0 * x for x in xs_h]
    mse_h0, pred_h0 = pred_mod._fit_ridge_loo([xs_h], [100.0], ys_h, log_target=False)
    mse_h1, pred_h1 = pred_mod._fit_ridge_loo(
        [xs_h, [c_huge] * 49], [100.0, c_huge * (1.0 + 1e-15)], ys_h, log_target=False
    )
    assert mse_h0 == mse_h1 and pred_h0 == pred_h1
    assert pred_mod._fit_ridge_loo(
        [[1e100] * 49] * 49, [1e100] * 49, ys_h, log_target=False
    ) == pred_mod._fit_ridge_loo([], [], ys_h, log_target=False)
    # Saturated dual n=20, p=30 where lam=1e-6 skips via `omh <= 1e-7` still detects saturation:
    rng_sk = _r.Random(7)
    out_dir = [19.0] + [-1.0] * 19
    cols_sk = [[out_dir[i] + 1e-6 * rng_sk.gauss(0.0, 1.0) for i in range(20)] for _ in range(12)]
    base_sk = [rng_sk.gauss(0.0, 1.0) for _ in range(20)]
    cols_sk += [[base_sk[i] + 0.35 * rng_sk.gauss(0.0, 1.0) for i in range(20)] for _ in range(18)]
    ys_sk = [100.0 + 200.0 * (cols_sk[-1][i] - cols_sk[-2][i]) for i in range(20)]
    mse_sk, pred_sk = pred_mod._fit_ridge_loo(
        cols_sk, [0.0] * 28 + [-1.0, 1.0], ys_sk, log_target=False
    )
    assert pred_sk is not None and pred_sk > 400.0 and mse_sk < 2000.0
    xs3_off = [0.0, 0.0, 1.0]
    _, pred_log_off = pred_mod._fit_ridge_loo(
        [xs3_off], [2.0], [1e14, 1e14, 1e14 + 1.0], log_target=True
    )
    assert pred_log_off is not None and (pred_log_off - 1e14) > 1.2
    ulp_14 = _m.ulp(1e14)
    _, pred_ulp = pred_mod._fit_ridge_loo(
        [xs3_off], [2.0], [1e14, 1e14, 1e14 + ulp_14], log_target=False
    )
    assert pred_ulp is not None and abs((pred_ulp - 1e14) - 2.0 * ulp_14) < 0.1 * ulp_14
    _, pred_15 = pred_mod._fit_ridge_loo(
        [xs3_off], [2.0], [1e15, 1e15, 1e15 + 0.25], log_target=False
    )
    assert pred_15 is not None and abs((pred_15 - 1e15) - 0.5) < 1e-3

    # 8. Saturated (rank(Z) == n - 1) fits must NOT confound signal with noise (incl. raw mse ovf):
    x1_s3, x2_s3 = [100.0, 200.0, 400.0], [50.0, 200.0, 100.0]
    y_s3 = [10.0 + 0.5 * a + 0.2 * b for a, b in zip(x1_s3, x2_s3, strict=True)]
    _, pred_sat3 = pred_mod._fit_ridge_loo([x1_s3, x2_s3], [1000.0, 500.0], y_s3, log_target=False)
    assert pred_sat3 is not None and abs(pred_sat3 - 610.0) / 610.0 < 1e-3
    sat4_cols = [
        [-1.0, -1.0, 1.0, 1.0],
        [-1.0, 1.0, -1.0, 1.0],
        [-1.0, 1.0, 1.0, -1.0],
    ]
    sat4_y = [
        10.0 + 2.0 * sat4_cols[0][i] + 3.0 * sat4_cols[1][i] + 5.0 * sat4_cols[2][i]
        for i in range(4)
    ]
    _, pred_sat4 = pred_mod._fit_ridge_loo(sat4_cols, [20.0, 30.0, 22.0], sat4_y, log_target=False)
    assert pred_sat4 is not None and abs(pred_sat4 - 250.0) / 250.0 < 1e-3
    # Larger saturated orthogonal DCT n=10, p=9 exact noiseless:
    sat10_cols = [
        [_m.cos(_m.pi * (i + 0.5) * k / 10.0) for i in range(10)] for k in range(1, 10)
    ]
    sat10_y = [100.0 + 50.0 * sat10_cols[0][i] for i in range(10)]
    _, pred_sat10 = pred_mod._fit_ridge_loo(
        sat10_cols, [10.0] + [0.0] * 8, sat10_y, log_target=False
    )
    assert pred_sat10 is not None and abs(pred_sat10 - 600.0) / 600.0 < 5e-3
    # Saturated n=20, p=19 log_target=True where small-lambda raw mse overflows:
    rng_ov = _r.Random(24)
    ov_cols = [[rng_ov.gauss(0.0, 1.0) for _ in range(20)] for _ in range(19)]
    ov_ys = [_m.exp(346.0 + 2.5 * ov_cols[0][i] + 0.2 * rng_ov.gauss(0.0, 1.0)) for i in range(20)]
    mse_ov, pred_ov = pred_mod._fit_ridge_loo(
        ov_cols, [2.0] + [0.0] * 18, ov_ys, log_target=True
    )
    assert _m.isfinite(mse_ov) and pred_ov is not None and mse_ov < 1e305

    # 9. Small-n non-saturated moderate-R^2 (n=3, p=1, R^2=0.70) uses exact (n-1)/n dof factor:
    s_sig, s_err = _m.sqrt(0.7 * 300.0 / 2.0), _m.sqrt(0.3 * 300.0 / 6.0)
    ys_r70 = [
        100.0 + s_sig * (-1.0) + s_err * 1.0,
        100.0 + s_sig * 0.0 + s_err * (-2.0),
        100.0 + s_sig * 1.0 + s_err * 1.0,
    ]
    _, pred_r70 = pred_mod._fit_ridge_loo([[-1.0, 0.0, 1.0]], [10.0], ys_r70, log_target=False)
    ols_r70 = 100.0 + s_sig * 10.0
    assert pred_r70 is not None and pred_r70 > 100.0 + 0.45 * (ols_r70 - 100.0)

    # 10. Primal vs dual exact parity (tr((I-H)^2), var_hat, bias_hat) + query centering:
    rng_eq = _r.Random(42)
    n_id, p_id = 6, 5
    z_mat = [[rng_eq.gauss(0.0, 1.0) for _ in range(n_id)] for _ in range(p_id)]
    for col in z_mat:
        mc = sum(col) / n_id
        for k in range(n_id):
            col[k] -= mc
    z_rows_id = list(zip(*z_mat, strict=True))
    z_q_id = [rng_eq.gauss(0.0, 2.0) for _ in range(p_id)]
    alpha_id = 0.5
    g_id = [
        [pred_mod._dot(ci, cj) + (alpha_id if i == j else 0.0) for j, cj in enumerate(z_mat)]
        for i, ci in enumerate(z_mat)
    ]
    k_id = [
        [pred_mod._dot(ri, rj) + (alpha_id if i == j else 0.0) for j, rj in enumerate(z_rows_id)]
        for i, ri in enumerate(z_rows_id)
    ]
    lg_id = pred_mod._cholesky_factor(g_id)
    lk_id = pred_mod._cholesky_factor(k_id)
    assert lg_id is not None and lk_id is not None
    inv_m_id = pred_mod._spd_inverse_matrix(lk_id)
    tr_dual = sum(
        (alpha_id * inv_m_id[i][j] - 1.0 / n_id) ** 2
        for i in range(n_id)
        for j in range(n_id)
    )
    inv_g_id = pred_mod._spd_inverse_matrix(lg_id)
    tr_primal = float(n_id - 1 - p_id) + (alpha_id * alpha_id) * sum(
        v * v for row in inv_g_id for v in row
    )
    assert abs(tr_dual - tr_primal) < 1e-13
    aq_pr = pred_mod._solve_spd(lg_id, z_q_id)
    zaq_pr = [pred_mod._dot(r, aq_pr) for r in z_rows_id]
    var_primal = pred_mod._dot(zaq_pr, zaq_pr)
    bias_primal = (alpha_id * alpha_id) * pred_mod._dot(aq_pr, aq_pr)
    kq_id = [pred_mod._dot(r, z_q_id) for r in z_rows_id]
    wq_du = pred_mod._solve_spd(lk_id, kq_id)
    rq_du = [z_q_id[j] - pred_mod._dot(z_mat[j], wq_du) for j in range(p_id)]
    var_dual = pred_mod._dot(wq_du, wq_du)
    bias_dual = pred_mod._dot(rq_du, rq_du)
    assert abs(var_dual - var_primal) < 1e-11
    assert abs(bias_dual - bias_primal) < 1e-11
    # Compensated two-step centering when dev_mean != 0 and mean + dev_mean == mean in float64:
    off_col = [1e14, 1e14 + 0.05, 1e14 + 0.10, 1e14 + 0.15, 1e14 + 0.30]
    m1 = pred_mod._safe_mean(off_col)
    dm1 = pred_mod._safe_mean([v - m1 for v in off_col])
    assert dm1 != 0.0 and m1 + dm1 == m1
    off_y = [100.0 + 200.0 * (v - 1e14) for v in off_col]
    _, pred_off = pred_mod._fit_ridge_loo([off_col], [off_col[0]], off_y, log_target=False)
    assert pred_off is not None and abs(pred_off - 100.0) < 1e-3
