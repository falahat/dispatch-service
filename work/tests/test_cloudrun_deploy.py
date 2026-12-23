"""Unit & end-to-end tests for zero-bash Cloud Run ownership (`work.cloudrun_deploy`)."""

from __future__ import annotations

import io
import json
import os
import sys
import types
from pathlib import Path

import pytest

from work import (
    SCRATCH_DIR_ENV_VARS,
    RunResult,
    RunSpec,
    cli,
    ensure_scratch_dirs,
    prepare_container_environment,
    resolve_exec_spec_config,
    verify_cuda_available,
)
from work.cloudrun_deploy import (
    DEFAULT_CONTAINER_APP_SRC,
    DEFAULT_CONTAINER_BACKING_CAS_DIR,
    DEFAULT_CONTAINER_CAS_DIR,
    DEFAULT_CONTAINER_MODELS_ROOT,
)
from work.hashing import sha256_bytes


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    rc = cli.main(argv, stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def _fake_torch(
    *,
    cuda_available: bool = True,
    device_count: int = 1,
    device_name: str = "NVIDIA RTX PRO 6000 Blackwell",
    total_vram_mb: int = 97887,
    free_vram_mb: int = 95000,
) -> types.ModuleType:
    mod = types.ModuleType("torch")
    cuda = types.SimpleNamespace(
        is_available=lambda: cuda_available,
        device_count=lambda: device_count,
        get_device_name=lambda _idx=0: device_name,
        synchronize=lambda _idx=0: None,
        mem_get_info=lambda _idx=0: (
            free_vram_mb * 1024 * 1024,
            total_vram_mb * 1024 * 1024,
        ),
    )
    mod.cuda = cuda  # type: ignore[attr-defined]
    mod.zeros = lambda *_a, **_kw: [0.0]  # type: ignore[attr-defined]
    return mod


def test_resolve_exec_spec_config_defaults_and_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Missing both positional spec and WORK_RUN_SPEC -> fail loud!
    with pytest.raises(ValueError, match="WORK_RUN_SPEC"):
        resolve_exec_spec_config(env={})

    # 2. Outside container (default paths absent): backing_dir & app_src fall back to None!
    orig_exists = Path.exists
    monkeypatch.setattr(
        Path,
        "exists",
        lambda self: (
            False
            if str(self).replace("\\", "/")
            in (DEFAULT_CONTAINER_BACKING_CAS_DIR, DEFAULT_CONTAINER_APP_SRC)
            else orig_exists(self)
        ),
    )
    cfg_local = resolve_exec_spec_config(env={"WORK_RUN_SPEC": "/tmp/runs/r1/request.json"})
    assert cfg_local.spec_path == Path("/tmp/runs/r1/request.json")
    assert cfg_local.cas_dir == Path(DEFAULT_CONTAINER_CAS_DIR)
    assert cfg_local.backing_dir is None
    assert cfg_local.app_src is None
    assert cfg_local.models_root == Path(DEFAULT_CONTAINER_MODELS_ROOT)
    assert cfg_local.models_lock_explicit is False
    assert cfg_local.require_cuda is False

    # 2b. Inside container (default paths exist): container defaults are selected!
    monkeypatch.setattr(
        Path,
        "exists",
        lambda self: (
            True
            if str(self).replace("\\", "/")
            in (DEFAULT_CONTAINER_BACKING_CAS_DIR, DEFAULT_CONTAINER_APP_SRC)
            else orig_exists(self)
        ),
    )
    cfg = resolve_exec_spec_config(env={"WORK_RUN_SPEC": "/gcs/cas/runs/r1/request.json"})
    assert cfg.backing_dir == Path(DEFAULT_CONTAINER_BACKING_CAS_DIR)
    assert cfg.app_src == Path(DEFAULT_CONTAINER_APP_SRC)
    monkeypatch.undo()

    # 3. Auto-discovers <app_src>/models.lock.json when present; WORK_APP_SRC & APP_SRC respected.
    app_src = tmp_path / "app"
    app_src.mkdir()
    ml = app_src / "models.lock.json"
    ml.write_text("{}\n", encoding="utf-8")
    cfg_env = resolve_exec_spec_config(
        env={
            "WORK_RUN_SPEC": str(tmp_path / "req.json"),
            "CAS_CACHE_DIR": str(tmp_path / "cas"),
            "WORK_BACKING_CAS_DIR": str(tmp_path / "backing"),
            "MODELS_ROOT": str(tmp_path / "weights"),
            "WORK_APP_SRC": str(app_src),
            "WORK_REQUIRE_CUDA": "1",
        }
    )
    assert cfg_env.cas_dir == tmp_path / "cas"
    assert cfg_env.backing_dir == tmp_path / "backing"
    assert cfg_env.models_root == tmp_path / "weights"
    assert cfg_env.app_src == app_src
    assert cfg_env.models_lock == ml
    assert cfg_env.models_lock_explicit is False
    assert cfg_env.require_cuda is True

    # 4. Explicit MODELS_LOCK env var marks models_lock_explicit=True.
    custom_ml = tmp_path / "custom.models.lock.json"
    cfg_ml = resolve_exec_spec_config(
        env={"WORK_RUN_SPEC": str(tmp_path / "req.json"), "MODELS_LOCK": str(custom_ml)}
    )
    assert cfg_ml.models_lock == custom_ml
    assert cfg_ml.models_lock_explicit is True


def test_prepare_container_env_scratch_dirs_and_cuda_guard(tmp_path: Path) -> None:
    env: dict[str, str] = {
        var: str(tmp_path / "scratch" / var.lower()) for var in SCRATCH_DIR_ENV_VARS
    }
    env["WORK_REQUIRE_CUDA"] = "1"

    # Healthy CUDA -> creates all 9 dirs & sets WORK_ALLOW_EPHEMERAL_CAS=1!
    created = prepare_container_environment(env, torch_module=_fake_torch())
    assert len(created) == len(SCRATCH_DIR_ENV_VARS)
    for var in SCRATCH_DIR_ENV_VARS:
        assert Path(env[var]).is_dir()
    assert env["WORK_ALLOW_EPHEMERAL_CAS"] == "1"

    # Unset scratch vars are skipped cleanly.
    assert ensure_scratch_dirs({"WORK_ROOT": str(tmp_path / "only_work")}) == (
        tmp_path / "only_work",
    )

    # CUDA driver unhealthy -> fail loud immediately!
    with pytest.raises(RuntimeError, match="is_available\\(\\) returned False"):
        verify_cuda_available(torch_module=_fake_torch(cuda_available=False))
    with pytest.raises(RuntimeError, match="device_count\\(\\) returned 0"):
        verify_cuda_available(torch_module=_fake_torch(cuda_available=True, device_count=0))

    # WORK_REQUIRE_CUDA=1 in prepare_container_environment fails loud on broken CUDA!
    with pytest.raises(RuntimeError, match="WORK_REQUIRE_CUDA=1"):
        prepare_container_environment(env, torch_module=_fake_torch(cuda_available=False))


def test_cli_exec_spec_builtin_entrypoint_env_vars_and_cuda_fail_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_src = tmp_path / "app_src"
    pkg = app_src / "entrypkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "op.py").write_text(
        "import os\n"
        "import work\n"
        "from work import File, Model, ModelRef, stage\n"
        "@stage\n"
        "def probe(m: ModelRef = Model('w0')) -> File[None]:\n"
        "    out = work.output_dir() / 'probe.txt'\n"
        "    eph = os.environ.get('WORK_ALLOW_EPHEMERAL_CAS')\n"
        "    wt = m.path.read_text('utf-8')\n"
        "    out.write_text(f'ephemeral={eph}|weight={wt}', encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    weights_dir = tmp_path / "weights"
    weights_dir.mkdir()
    w_bytes = b"weights-ok"
    (weights_dir / "w0.bin").write_bytes(w_bytes)
    (app_src / "models.lock.json").write_text(
        json.dumps(
            {
                "w0": {
                    "digest": sha256_bytes(w_bytes),
                    "size_bytes": len(w_bytes),
                    "kind": "blob",
                    "mount_path": "w0.bin",
                    "source": "gcs://b/weights/w0.bin",
                }
            }
        ),
        encoding="utf-8",
    )

    backing = tmp_path / "gcs_cas"
    scratch = tmp_path / "scratch"
    run_id = "entry001"
    spec_path = backing / "runs" / run_id / "request.json"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec = RunSpec(
        run_id=run_id,
        target_ref="entrypkg.op:probe",
        inputs={},
        params={},
        dirty=False,
    )
    spec_path.write_text(json.dumps(spec.to_dict()), encoding="utf-8")

    monkeypatch.setenv("WORK_RUN_SPEC", str(spec_path))
    monkeypatch.setenv("WORK_BACKING_CAS_DIR", str(backing))
    monkeypatch.setenv("MODELS_ROOT", str(weights_dir))
    monkeypatch.setenv("APP_SRC", str(app_src))
    for var in SCRATCH_DIR_ENV_VARS:
        monkeypatch.setenv(var, str(scratch / var.lower()))
    monkeypatch.delenv("MODELS_LOCK", raising=False)
    monkeypatch.delenv("WORK_ALLOW_EPHEMERAL_CAS", raising=False)

    # 1. WORK_REQUIRE_CUDA=1 with unavailable CUDA fails BEFORE user code runs & writes result.json!
    monkeypatch.setenv("WORK_REQUIRE_CUDA", "1")
    monkeypatch.setitem(sys.modules, "torch", _fake_torch(cuda_available=False))
    rc, _, err = _run_cli(["exec-spec"])
    assert rc != 0 and "WORK_REQUIRE_CUDA=1" in err
    result_path = backing / "runs" / run_id / "result.json"
    assert result_path.is_file()
    failed_res = RunResult.from_dict(json.loads(result_path.read_text(encoding="utf-8")))
    assert failed_res.status == "failed" and "WORK_REQUIRE_CUDA=1" in failed_res.error
    assert "entrypkg" not in sys.modules  # Never even imported user code!

    # 2. Healthy CUDA + zero CLI flags -> creates all 9 scratch dirs, sets
    #    WORK_ALLOW_EPHEMERAL_CAS=1, auto-loads models.lock.json, and publishes result.json!
    monkeypatch.setitem(sys.modules, "torch", _fake_torch(cuda_available=True, device_count=1))
    rc, out, err = _run_cli(["exec-spec"])
    assert rc == 0, err
    assert f"EXEC-SPEC OK run_id={run_id}" in out
    assert os.environ.get("WORK_ALLOW_EPHEMERAL_CAS") == "1"
    for var in SCRATCH_DIR_ENV_VARS:
        assert (scratch / var.lower()).is_dir()
    ok_res = RunResult.from_dict(json.loads(result_path.read_text(encoding="utf-8")))
    assert ok_res.status == "succeeded" and len(ok_res.outputs) == 1
    out_digest = ok_res.outputs[0].ref.digest[7:]
    blob_file = backing / "blobs" / "sha256" / out_digest[:2] / out_digest
    assert blob_file.read_text(encoding="utf-8") == "ephemeral=1|weight=weights-ok"

    # 3. Missing explicit MODELS_LOCK fails loud!
    monkeypatch.setenv("MODELS_LOCK", str(tmp_path / "does_not_exist.json"))
    rc, _, err = _run_cli(["exec-spec"])
    assert rc != 0 and "Models lockfile not found" in err

    # 4. Local inference fallback: positional spec_path with no WORK_BACKING_CAS_DIR / APP_SRC
    #    infers backing_dir from spec_path parents and app_src from cwd!
    monkeypatch.delenv("WORK_RUN_SPEC", raising=False)
    monkeypatch.delenv("WORK_BACKING_CAS_DIR", raising=False)
    monkeypatch.delenv("APP_SRC", raising=False)
    monkeypatch.delenv("WORK_APP_SRC", raising=False)
    monkeypatch.delenv("MODELS_LOCK", raising=False)
    monkeypatch.delenv("WORK_REQUIRE_CUDA", raising=False)
    monkeypatch.chdir(app_src)
    result_path.unlink()
    rc, out, err = _run_cli(["exec-spec", str(spec_path), "--cas-dir", str(scratch / "cas2")])
    assert rc == 0, err
    assert f"EXEC-SPEC OK run_id={run_id}" in out
    assert result_path.is_file()
