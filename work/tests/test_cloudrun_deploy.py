"""Unit & end-to-end tests for zero-bash Cloud Run ownership (`work.cloudrun_deploy`)."""

from __future__ import annotations

import errno
import gc
import io
import json
import os
import shutil
import subprocess
import sys
import types
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import (
    CLOUDRUN_SPEC_HASH_LABEL,
    SCRATCH_DIR_ENV_VARS,
    AutoRoutingExecutor,
    BudgetExceededError,
    CasMissError,
    CloudRunJobSpec,
    CloudRunPushExecutor,
    CloudRunTargetSpec,
    DirtyTreeError,
    EnvLock,
    EnvLockEntry,
    EnvSpec,
    ExecutionStatus,
    File,
    GcloudRunDeployTransport,
    GcloudRunJobTransport,
    GcsCasClient,
    LocalStore,
    PlatformConfig,
    Resources,
    RunResult,
    RunSpec,
    TargetSpec,
    build_cloudrun_job_spec,
    build_gcs_lifecycle_policy,
    clear_reconcile_cache,
    cli,
    ensure_scratch_dirs,
    execute_run_spec,
    format_cloudrun_memory,
    load_platform_config,
    prepare_container_environment,
    reconcile_cloudrun_job,
    resolve_exec_spec_config,
    resolve_pinned_image_ref,
    run_container_infra_checks,
    stage,
    verify_cuda_available,
)
from work import cloudrun_deploy as cr_deploy_mod
from work.cloudrun_deploy import (
    _PROCESS_RECONCILE_CACHE,
    DEFAULT_CONTAINER_APP_SRC,
    DEFAULT_CONTAINER_BACKING_CAS_DIR,
    DEFAULT_CONTAINER_CAS_DIR,
    DEFAULT_CONTAINER_MODELS_ROOT,
    READONLY_WEIGHTS_MOUNT_OPTIONS,
    SMOKE_RENAME_ENV_VARS,
    CloudRunVolumeSpec,
)
from work.hashing import sha256_bytes


@stage(resources=Resources(gpu="required", min_vram_mb=80000), register=False)
def _gpu_echo_stage(inp: File[None]) -> File[None]:
    return inp


def test_builtin_smoke_stage_not_registered_and_layout_clean() -> None:
    from work.stage import _registered_stages

    for names in _registered_stages.values():
        assert "cloudrun_infra_smoke" not in names

    # Fresh interpreter check: `import work` alone leaves `_registered_stages` & layout clean!
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import work; from work.stage import _registered_stages, check_registered_layout; "
                "assert _registered_stages == {}, _registered_stages; "
                "assert check_registered_layout() == [], check_registered_layout()"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, probe.stderr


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


def test_image_warp_seed_is_versioned_and_never_overwrites_warm_cache(tmp_path: Path) -> None:
    seed, scratch = tmp_path / "image", tmp_path / "scratch"
    env = {"WORK_WARP_CACHE_SEED": str(seed), "WARP_CACHE_PATH": str(scratch)}
    with pytest.raises(FileNotFoundError):
        prepare_container_environment(env)
    module = Path("1.20.0/wp_test_1234567")
    (seed / module).mkdir(parents=True)
    for ext in (".sm89.cubin", ".sm120.ptx", ".meta", ".cu"):
        (seed / module / (module.name + ext)).write_text(ext)
    prepare_container_environment(env)
    assert sorted(p.read_text() for p in (scratch / module).iterdir()) == [
        ".meta", ".sm120.ptx", ".sm89.cubin"
    ]
    metadata = scratch / module / (module.name + ".meta")
    metadata.write_text("warm")
    prepare_container_environment(env)
    assert metadata.read_text() == "warm"
    with pytest.raises(ValueError, match="must be outside"):
        ensure_scratch_dirs({**env, "WARP_CACHE_PATH": str(seed / "scratch")})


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


class _FakeDeployTransport:
    def __init__(self, initial: dict[str, tuple[bool, str | None]] | None = None) -> None:
        self.jobs: dict[str, tuple[bool, str | None]] = dict(initial or {})
        self.describes: list[str] = []
        self.upserts: list[tuple[str, bool, CloudRunJobSpec]] = []
        self.lifecycles: list[tuple[str, dict[str, Any]]] = []

    def describe_job_spec_hash(self, target: CloudRunTargetSpec) -> tuple[bool, str | None]:
        self.describes.append(target.job)
        return self.jobs.get(target.job, (False, None))

    def upsert_job(self, spec: CloudRunJobSpec, *, exists: bool) -> None:
        self.upserts.append((spec.job, exists, spec))
        self.jobs[spec.job] = (True, spec.spec_hash)

    def apply_bucket_lifecycle(
        self, target: CloudRunTargetSpec, policy: Mapping[str, Any]
    ) -> None:
        self.lifecycles.append((target.bucket, dict(policy)))


def _make_platform_and_lock(
    *,
    digest_hex: str = "a" * 64,
    cpu: int | None = 20,
    gpu_type: str | None = "nvidia-rtx-pro-6000",
    vram_mb: int = 91136,
    ram_mb: int = 81920,
    scratch_gb: int = 46,
) -> tuple[CloudRunTargetSpec, PlatformConfig, EnvLock]:
    target = CloudRunTargetSpec(
        name="cloudrun-blackwell",
        project="double-folio-329121",
        region="us-central1",
        job="pose-stage-blackwell",
        bucket="double-folio-329121-pose-bw-c1",
        cas_prefix="staging/cas",
        weights_prefix="weights",
        cpu=cpu,
        gpu_type=gpu_type,
        scratch_gb=scratch_gb,
        vram_mb=vram_mb,
        ram_mb=ram_mb,
        cost_usd_per_hour=Decimal("3.19"),
        max_timeout_s=10800,
    )
    platform = PlatformConfig(
        project_name="pose-estimation",
        default_env="pose",
        envs={"pose": EnvSpec("pose", "pose/pose-work", "ml-base-cu130-v2")},
        targets={target.name: target},
    )
    img_digest = f"sha256:{digest_hex}"
    env_lock = EnvLock(
        envs={
            "pose": EnvLockEntry(
                env_name="pose",
                image_digest=img_digest,
                env_compat_key="sha256:" + "1" * 64,
                base_abi="ml-base-cu130-v2",
                uv_lock_slice_hash="sha256:" + "2" * 64,
                image_ref=f"us-east4-docker.pkg.dev/double-folio-329121/pose/pose-work@{img_digest}",
            )
        }
    )
    return target, platform, env_lock


def test_platform_toml_declarative_cloudrun_fields_and_validation(tmp_path: Path) -> None:
    plat = tmp_path / "platform.toml"
    plat.write_text(
        '[project]\nname = "pose-estimation"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/pose-work"\nbase_abi = "cu130"\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "double-folio-329121"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "double-folio-329121-pose-bw-c1"\n'
        'cas_prefix = "staging/cas"\nweights_prefix = "weights"\n'
        'cpu = 20\nram_mb = 81920\ngpu_type = "nvidia-rtx-pro-6000"\nvram_mb = 91136\n'
        'scratch_gb = 46\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n'
        '[targets.cloudrun-cpu]\n'
        'kind = "cloudrun"\nproject = "double-folio-329121"\nregion = "us-central1"\n'
        'job = "pose-stage-cpu"\nbucket = "double-folio-329121-pose-bw-c1"\n'
        'cpu = 8\nram_mb = 16384\ngpu_type = ""\nvram_mb = 0\nscratch_gb = 10\n'
        'cost_usd_per_hour = "0.45"\n',
        encoding="utf-8",
    )
    cfg = load_platform_config(plat)
    bw = cfg.target_for("cloudrun-blackwell")
    assert (bw.cpu, bw.gpu_type, bw.scratch_gb, bw.weights_prefix) == (
        20,
        "nvidia-rtx-pro-6000",
        46,
        "weights",
    )
    cpu_t = cfg.target_for("cloudrun-cpu")
    assert cpu_t.gpu_type is None and cpu_t.vram_mb == 0 and cpu_t.scratch_gb == 10

    # Cloud Run ephemeral-disk max 100Gi is accepted!
    max_disk = CloudRunTargetSpec(
        name="max-disk", project="p", region="r", job="j", bucket="b", scratch_gb=100
    )
    assert max_disk.scratch_gb == 100

    # Strict validation bounds & mount-path flag-injection checks fail loud!
    bad_cases: list[dict[str, Any]] = [
        {"scratch_gb": 0},
        {"scratch_gb": 101},
        {"scratch_gb": True},
        {"cpu": 0},
        {"cpu": True},
        {"weights_prefix": "../escape"},
        {"weights_prefix": "weights,readonly=false"},
        {"gpu_type": "--evil", "vram_mb": 22528},
        {"gpu_type": "nvidia-l4", "vram_mb": 0},
        {"gcs_cas_mount": "/"},
        {"gcs_cas_mount": "/gcs/cas/"},
        {"gcs_cas_mount": "/gcs//cas"},
        {"gcs_cas_mount": "/gcs/../etc"},
        {"gcs_cas_mount": "/gcs/cas,readonly=true"},
        {"gcs_cas_mount": "/gcs/cas=1"},
        {"gcs_cas_mount": "/gcs/cas@x"},
        {"gcs_cas_mount": "/gcs/cas;rm"},
        {"gcs_cas_mount": "/gcs/cas bad"},
        {"gcs_cas_mount": "/gcs/cas\n"},
    ]
    for bad_kw in bad_cases:
        with pytest.raises(ValueError):
            CloudRunTargetSpec(
                name="bad",
                project="p",
                region="r",
                job="j",
                bucket="b",
                **bad_kw,
            )


def test_build_cloudrun_job_spec_3_mounts_hardened_env_and_lifecycle() -> None:
    target, platform, env_lock = _make_platform_and_lock()
    spec = build_cloudrun_job_spec(target, platform, env_lock)

    # Hardened 3-mount layout ONLY: /scratch, /weights (RO), /gcs/cas (write-once); ZERO /jit-cache!
    assert [v.mount_path for v in spec.volumes] == ["/scratch", "/weights", "/gcs/cas"]
    assert spec.volumes[0].volume_type == "ephemeral-disk" and spec.volumes[0].size == "46Gi"
    assert spec.volumes[1].readonly is True and spec.volumes[1].only_dir == "weights"
    assert spec.volumes[1].mount_options == READONLY_WEIGHTS_MOUNT_OPTIONS
    assert spec.volumes[2].readonly is False and spec.volumes[2].only_dir == "staging/cas"
    assert spec.volumes[2].mount_options == ()

    args = spec.build_gcloud_args("create")
    joined = " ".join(args)
    assert (
        f"--add-volume=name=weights,type=cloud-storage,bucket={target.bucket},"
        "readonly=true,mount-options=only-dir=weights;enable-buffered-read=true"
    ) in args
    assert (
        f"--add-volume=name=cas,type=cloud-storage,bucket={target.bucket},"
        "mount-options=only-dir=staging/cas"
    ) in args
    assert "jit-cache" not in joined
    assert f"--labels={CLOUDRUN_SPEC_HASH_LABEL}={spec.spec_hash}" in args
    assert len(spec.spec_hash) == 16 and all(c in "0123456789abcdef" for c in spec.spec_hash)
    assert "--gpu=1" in args and "--gpu-type=nvidia-rtx-pro-6000" in args
    assert "--no-gpu-zonal-redundancy" in args
    assert "--cpu=20" in args and "--memory=80Gi" in args
    assert "--clear-volumes" in args and "--clear-volume-mounts" in args
    assert any(a.startswith("--set-env-vars=^@^") for a in args)
    for k, expected_v in (
        ("MODELS_ROOT", "/weights"),
        ("WORK_WEIGHTS_PREFIX", target.weights_prefix),
        ("WORK_ROOT", "/scratch/work"),
        ("CAS_CACHE_DIR", "/scratch/cas"),
        ("WORK_BACKING_CAS_DIR", "/gcs/cas"),
        ("WORK_BACKING_GCS_BUCKET", target.bucket),
        ("WORK_BACKING_GCS_PREFIX", target.cas_prefix),
        ("POSE_SPILL_DIR", "/scratch/spill"),
        ("TMPDIR", "/scratch/tmp"),
        ("WARP_CACHE_PATH", "/scratch/warp"),
        ("TORCH_EXTENSIONS_DIR", "/scratch/torch_extensions"),
        ("CUDA_CACHE_PATH", "/scratch/nv-cache"),
        ("TRITON_CACHE_DIR", "/scratch/triton"),
        ("XDG_CACHE_HOME", "/scratch/xdg"),
        ("LD_LIBRARY_PATH", "/usr/local/nvidia/lib64"),
        ("NVIDIA_DRIVER_CAPABILITIES", "compute,utility,video"),
        ("WORK_REQUIRE_CUDA", "1"),
    ):
        assert spec.env_vars[k] == expected_v

    # Deterministic spec_hash changes when pinned digest or scratch_gb changes!
    _, _, lock2 = _make_platform_and_lock(digest_hex="b" * 64)
    spec2 = build_cloudrun_job_spec(target, platform, lock2)
    assert spec2.spec_hash != spec.spec_hash

    # CPU-only target omits GPU flags on create, emits --gpu=0 on update (GPU -> CPU downgrade)!
    cpu_t, cpu_plat, cpu_lock = _make_platform_and_lock(
        cpu=4, gpu_type=None, vram_mb=0, ram_mb=1536, scratch_gb=10
    )
    cpu_spec = build_cloudrun_job_spec(cpu_t, cpu_plat, cpu_lock)
    assert cpu_spec.memory == "1536Mi"
    assert "WORK_REQUIRE_CUDA" not in cpu_spec.env_vars
    cpu_create_args = cpu_spec.build_gcloud_args("create")
    assert not any(a.startswith("--gpu") for a in cpu_create_args)
    cpu_update_args = cpu_spec.build_gcloud_args("update")
    assert "--gpu=0" in cpu_update_args
    assert not any(a.startswith("--gpu-type") for a in cpu_update_args)
    assert "--no-gpu-zonal-redundancy" not in cpu_update_args

    # Mount-path containment & prefix overlap guards fail loud!
    for bad_mount in ("/scratch", "/scratch/cas", "/weights", "/weights/sub"):
        bad_m_t = CloudRunTargetSpec(
            name="bad-m", project="p", region="r", job="j", bucket="b",
            cpu=4, ram_mb=4096, gcs_cas_mount=bad_mount,
        )
        with pytest.raises(ValueError, match="overlaps reserved mount"):
            build_cloudrun_job_spec(bad_m_t, platform, env_lock)

    for cas_p, w_p, match_re in (
        ("weights", "weights", "overlaps weights_prefix"),
        ("weights/cas", "weights", "overlaps weights_prefix"),
        ("staging/cas", "staging/cas/sub", "overlaps weights_prefix"),
        ("telemetry", "weights", "protected bucket prefix"),
        ("telemetry/cas", "weights", "protected bucket prefix"),
    ):
        bad_p_t = CloudRunTargetSpec(
            name="bad-p", project="p", region="r", job="j", bucket="b",
            cpu=4, ram_mb=4096, cas_prefix=cas_p, weights_prefix=w_p,
        )
        with pytest.raises(ValueError, match=match_re):
            build_cloudrun_job_spec(bad_p_t, platform, env_lock)

    # Lifecycle policy expires staging/ at 30d; protects weights/ & telemetry/!
    policy = build_gcs_lifecycle_policy(target)
    rules = policy["lifecycle"]["rule"]
    assert len(rules) == 1
    assert rules[0]["action"] == {"type": "Delete"}
    assert rules[0]["condition"] == {"age": 30, "matchesPrefix": ["staging/"]}

    # Refuses lifecycle policy if weights_prefix or telemetry_prefix is under staging/!
    bad_w = CloudRunTargetSpec(
        name="bad-w", project="p", region="r", job="j", bucket="b", weights_prefix="staging/w"
    )
    with pytest.raises(ValueError, match="weights_prefix"):
        build_gcs_lifecycle_policy(bad_w)
    bad_tel = CloudRunTargetSpec(
        name="bad-tel", project="p", region="r", job="j", bucket="b", telemetry_prefix="staging/tel"
    )
    with pytest.raises(ValueError, match="telemetry_prefix"):
        build_gcs_lifecycle_policy(bad_tel)

    # Mismatched image_ref digest fails loud!
    bad_lock = EnvLock(
        envs={
            "pose": EnvLockEntry(
                env_name="pose",
                image_digest="sha256:" + "a" * 64,
                env_compat_key="sha256:" + "1" * 64,
                base_abi="cu130",
                uv_lock_slice_hash="sha256:" + "2" * 64,
                image_ref="reg/img@sha256:" + "f" * 64,
            )
        }
    )
    with pytest.raises(ValueError, match="digest mismatch"):
        resolve_pinned_image_ref(platform, bad_lock)
    assert format_cloudrun_memory(32768) == "32Gi"


def test_reconciler_gcloud_transport_and_auto_reconcile_in_executor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_reconcile_cache()
    target, platform, env_lock = _make_platform_and_lock()
    transport = _FakeDeployTransport()

    # 1. Missing job -> creates & caches in process!
    r1 = reconcile_cloudrun_job(target, platform, env_lock, transport=transport)
    assert r1.action == "created"
    assert len(transport.describes) == 1 and len(transport.upserts) == 1
    assert transport.upserts[0][1] is False  # exists=False -> create

    # 2. Second reconcile hits per-process cache -> 0 gcloud calls!
    r2 = reconcile_cloudrun_job(target, platform, env_lock, transport=transport)
    assert r2.action == "cached"
    assert len(transport.describes) == 1 and len(transport.upserts) == 1

    # 3. Legacy job without work-spec-hash label -> updates (NOT creates)!
    legacy_tr = _FakeDeployTransport(initial={target.job: (True, None)})
    r3 = reconcile_cloudrun_job(
        target, platform, env_lock, transport=legacy_tr, apply_lifecycle=True
    )
    assert r3.action == "updated" and r3.lifecycle_applied is True
    assert legacy_tr.upserts[0][1] is True  # exists=True -> update
    assert len(legacy_tr.lifecycles) == 1

    # 4. Up-to-date job skips upsert!
    r4 = reconcile_cloudrun_job(
        target, platform, env_lock, transport=legacy_tr, use_cache=False
    )
    assert r4.action == "up-to-date" and len(legacy_tr.upserts) == 1

    # 5. GcloudRunDeployTransport: 404 -> (False, None), 403 -> raises RuntimeError,
    #    sanitized job names containing infra keywords (quota-test, billing-job) -> (False, None)!
    calls: list[list[str]] = []

    def _fake_subproc(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[Any]:
        calls.append(cmd)
        if cmd[1:4] == ["run", "jobs", "describe"]:
            job_arg = cmd[4]
            if job_arg == "cannot-find-job":
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    "",
                    "ERROR: (gcloud.run.jobs.describe) Cannot find job [cannot-find-job].",
                )
            if job_arg in ("missing-job", "quota-test", "billing-job"):
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    "",
                    f"ERROR: (gcloud.run.jobs.describe) The job [{job_arg}] could not be found.",
                )
            if job_arg == "missing-proj-job":
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    "",
                    "ERROR: project [quota-proj] not found. The job [missing-proj-job] not found.",
                )
            if job_arg == "forbidden-job":
                return subprocess.CompletedProcess(
                    cmd, 1, "", "ERROR: PERMISSION_DENIED: 403 Forbidden"
                )
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps({"metadata": {"labels": {"work-spec-hash": "0123456789abcdef"}}}),
                "",
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_subproc)
    gc_tr = GcloudRunDeployTransport(gcloud_prefix=("gcloud",), uses_wsl=False)
    assert gc_tr.describe_job_spec_hash(target) == (True, "0123456789abcdef")

    for jname in ("missing-job", "cannot-find-job", "quota-test", "billing-job"):
        mt = CloudRunTargetSpec(name="t-miss", project="p", region="r", job=jname, bucket="b")
        assert gc_tr.describe_job_spec_hash(mt) == (False, None)

    proj_miss_t = CloudRunTargetSpec(
        name="t-pmiss", project="quota-proj", region="r", job="missing-proj-job", bucket="b"
    )
    with pytest.raises(RuntimeError, match="not found"):
        gc_tr.describe_job_spec_hash(proj_miss_t)

    forb_t = CloudRunTargetSpec(
        name="t-forb", project="p", region="r", job="forbidden-job", bucket="b"
    )
    with pytest.raises(RuntimeError, match="403"):
        gc_tr.describe_job_spec_hash(forb_t)

    bw_t, bw_plat, bw_lock = _make_platform_and_lock()
    gc_tr.apply_bucket_lifecycle(bw_t, build_gcs_lifecycle_policy(bw_t))
    assert calls[-1][:5] == ["gcloud", "storage", "buckets", "update", f"gs://{bw_t.bucket}"]
    assert any(a.startswith("--lifecycle-file=") for a in calls[-1])

    # 6. WeakKeyDictionary automatically evicts GC'd transports (zero id() collision risk)!
    clear_reconcile_cache()
    temp_tr: _FakeDeployTransport | None = _FakeDeployTransport()
    assert reconcile_cloudrun_job(bw_t, bw_plat, bw_lock, transport=temp_tr).action == "created"
    assert len(_PROCESS_RECONCILE_CACHE) == 1
    temp_tr = None
    gc.collect()
    assert len(_PROCESS_RECONCILE_CACHE) == 0

    # 7. Injected gcloud_prefix defaults uses_wsl=False without calling resolve_gcloud_command(),
    #    and CloudRunPushExecutor forwards both _prefix and _uses_wsl from GcloudRunJobTransport!
    def _boom() -> tuple[tuple[str, ...], bool]:
        raise AssertionError("resolve_gcloud_command must not be called")

    monkeypatch.setattr(cr_deploy_mod, "resolve_gcloud_command", _boom)
    injected_tr = GcloudRunDeployTransport(gcloud_prefix=("/custom/gcloud",))
    assert injected_tr._cmd_base() == (("/custom/gcloud",), False)
    cr_ex = CloudRunPushExecutor(
        bw_t,
        bw_plat,
        env_lock=bw_lock,
        repo_root=tmp_path,
        job_transport=GcloudRunJobTransport(
            gcloud_prefix=("wsl", "-e", "/snap/bin/gcloud"), uses_wsl=True
        ),
    )
    assert isinstance(cr_ex.deploy_transport, GcloudRunDeployTransport)
    assert cr_ex.deploy_transport._cmd_base() == (("wsl", "-e", "/snap/bin/gcloud"), True)

    # 8. PROTECTED_BUCKET_PREFIXES is actively enforced in build_gcs_lifecycle_policy!
    monkeypatch.setattr(cr_deploy_mod, "PROTECTED_BUCKET_PREFIXES", ("weights", "staging"))
    with pytest.raises(ValueError, match="protected prefix"):
        build_gcs_lifecycle_policy(bw_t)


def test_cli_deploy_dry_run_and_live_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plat = tmp_path / "platform.toml"
    plat.write_text(
        '[project]\nname = "pose-estimation"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/pose-work"\nbase_abi = "cu130"\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "double-folio-329121"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "double-folio-329121-pose-bw-c1"\n'
        'cpu = 20\nram_mb = 81920\ngpu_type = "nvidia-rtx-pro-6000"\nvram_mb = 91136\n'
        'scratch_gb = 46\ncost_usd_per_hour = "3.19"\n',
        encoding="utf-8",
    )
    lock_file = tmp_path / "env.lock.json"
    d_hex = "c" * 64
    lock_file.write_text(
        json.dumps(
            {
                "kind": "env_lock/v0",
                "envs": {
                    "pose": {
                        "image_digest": f"sha256:{d_hex}",
                        "env_compat_key": "sha256:" + "1" * 64,
                        "base_abi": "cu130",
                        "uv_lock_slice_hash": "sha256:" + "2" * 64,
                        "image_ref": f"us-east4-docker.pkg.dev/p/pose/pose-work@sha256:{d_hex}",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    # 1. `work deploy --dry-run --apply-lifecycle` works offline and prints exact flags + policy!
    rc, out, err = _run_cli([
        "deploy", "--target", "cloudrun-blackwell", "--dry-run", "--apply-lifecycle",
        "--platform", str(plat), "--env-lock", str(lock_file),
    ])
    assert rc == 0, err
    assert "DRY-RUN cloudrun-blackwell job=pose-stage-blackwell" in out
    assert "work-spec-hash=" in out
    assert "jit-cache" not in out
    assert "staging/" in out

    # 2. Live `work deploy --apply-lifecycle` creates job & lifecycle; 2nd run is UP-TO-DATE!
    fake_tr = _FakeDeployTransport()
    monkeypatch.setattr(cli, "_make_deploy_transport", lambda: fake_tr)
    rc, out1, err = _run_cli([
        "deploy", "--apply-lifecycle", "--platform", str(plat), "--env-lock", str(lock_file),
    ])
    assert rc == 0, err
    assert "CREATED cloudrun-blackwell" in out1 and "LIFECYCLE gs://" in out1
    assert len(fake_tr.upserts) == 1 and len(fake_tr.lifecycles) == 1

    rc, out2, err = _run_cli([
        "deploy", "--platform", str(plat), "--env-lock", str(lock_file),
    ])
    assert rc == 0, err
    assert "UP-TO-DATE cloudrun-blackwell" in out2
    assert len(fake_tr.upserts) == 1


def test_container_infra_smoke_checks_pass_and_fail_loud(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = tmp_path / "scratch"
    weights = tmp_path / "weights"
    backing = tmp_path / "gcs_cas"
    for p in (scratch, weights, backing):
        p.mkdir(parents=True)
    (weights / "model.bin").write_bytes(b"w")

    env = {
        "WORK_ROOT": str(scratch / "work"),
        "WARP_CACHE_PATH": str(scratch / "warp"),
        "TORCH_EXTENSIONS_DIR": str(scratch / "torch_extensions"),
        "TMPDIR": str(scratch / "tmp"),
        "MODELS_ROOT": str(weights),
        "WORK_BACKING_CAS_DIR": str(backing),
    }
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: shutil._ntuple_diskusage(50 * 1024**3, 5 * 1024**3, 45 * 1024**3),
    )

    # 1. All 3 checks PASS (even with < 50% free, proving zero 0.5 magic multiplier)!
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: shutil._ntuple_diskusage(47 * 1000**3, 40 * 1000**3, 7 * 1000**3),
    )
    report = run_container_infra_checks(
        nonce="ok1",
        expected_vram_mb=91136,
        expected_scratch_gb=46,
        env=env,
        torch_module=_fake_torch(total_vram_mb=97887, free_vram_mb=95000),
    )
    assert report["cuda"]["checked"] is True
    assert report["cuda"]["total_vram_mb"] == 97887
    assert report["scratch"]["total_bytes"] == 47 * 1000**3
    assert report["scratch"]["free_bytes"] == 7 * 1000**3
    assert set(report["scratch"]["rename_dirs"]) == set(SMOKE_RENAME_ENV_VARS)
    assert report["weights"]["entries"] == 1
    assert report["backing_cas"]["write_once_digest"].startswith("sha256:")
    assert not (backing / "runs" / "smoke_ok1").exists()  # Cleaned up!

    # 2. Low VRAM fails loud!
    with pytest.raises(RuntimeError, match="VRAM check failed"):
        run_container_infra_checks(
            nonce="lowvram",
            expected_vram_mb=91136,
            expected_scratch_gb=46,
            env=env,
            torch_module=_fake_torch(total_vram_mb=22000, free_vram_mb=20000),
        )

    # 3. GCS FUSE EMFILE on populated-directory os.rename() fails loud!
    def _fail_emfile(_s: Any, _d: Any) -> None:
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(os, "rename", _fail_emfile)
    with pytest.raises(RuntimeError, match="populated-directory os.rename"):
        run_container_infra_checks(
            nonce="emfile", expected_vram_mb=0, expected_scratch_gb=46, env=env
        )
    monkeypatch.undo()

    # 4. Undersized /scratch total capacity or 0 free bytes fails loud!
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: shutil._ntuple_diskusage(10 * 1024**3, 1 * 1024**3, 9 * 1024**3),
    )
    with pytest.raises(RuntimeError, match="total capacity check failed"):
        run_container_infra_checks(
            nonce="smalldisk", expected_vram_mb=0, expected_scratch_gb=46, env=env
        )
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: shutil._ntuple_diskusage(50 * 1024**3, 50 * 1024**3, 0),
    )
    with pytest.raises(RuntimeError, match="free space check failed"):
        run_container_infra_checks(
            nonce="fulldisk", expected_vram_mb=0, expected_scratch_gb=46, env=env
        )

    # 5. Broken kernel/FUSE O_EXCL (os.open succeeds on existing probe) fails loud!
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: shutil._ntuple_diskusage(50 * 1024**3, 5 * 1024**3, 45 * 1024**3),
    )
    orig_open = os.open

    def _broken_o_excl(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        if "write_once_probe.bin" in str(path) and (flags & os.O_EXCL) and Path(path).exists():
            return orig_open(path, os.O_RDONLY)
        return orig_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(os, "open", _broken_o_excl)
    with pytest.raises(RuntimeError, match="kernel/FUSE O_EXCL guard failed"):
        run_container_infra_checks(
            nonce="oexcl", expected_vram_mb=0, expected_scratch_gb=46, env=env
        )


def test_cli_remote_cloudrun_smoke_auto_reconciles_and_runs_at_small_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clear_reconcile_cache()

    class _FsGcs:
        def __init__(self, root: Path) -> None:
            self.root = root

        def _p(self, bucket: str, obj: str) -> Path:
            return self.root / bucket / Path(*obj.strip("/").split("/"))

        def exists(self, bucket: str, obj: str) -> bool:
            return self._p(bucket, obj).is_file()

        def read_bytes(self, bucket: str, obj: str) -> bytes | None:
            p = self._p(bucket, obj)
            return p.read_bytes() if p.is_file() else None

        def write_bytes(
            self, bucket: str, obj: str, data: bytes, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, obj)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return True

        def upload_file(
            self, src: Path, bucket: str, obj: str, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, obj)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, p)
            return True

        def download_file(self, bucket: str, obj: str, dest: Path) -> None:
            p = self._p(bucket, obj)
            if not p.is_file():
                raise CasMissError(f"gs://{bucket}/{obj}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)

        def list_objects(self, bucket: str, prefix: str) -> list[str]:
            broot = self.root / bucket
            if not broot.is_dir():
                return []
            norm = prefix.lstrip("/")
            return sorted(
                p.relative_to(broot).as_posix()
                for p in broot.rglob("*")
                if p.is_file() and p.relative_to(broot).as_posix().startswith(norm)
            )

    gcs = _FsGcs(tmp_path / "gcs_smoke")
    deploy_tr = _FakeDeployTransport()
    cont_scratch = tmp_path / "cont_scratch"
    cont_weights = tmp_path / "cont_weights"
    cont_weights.mkdir()
    starts: list[dict[str, Any]] = []

    class _SmokeJobs:
        def start_execution(
            self, target: CloudRunTargetSpec, *, env_vars: Mapping[str, str], task_timeout_s: int
        ) -> str:
            exec_name = f"{target.job}-smoke-{len(starts) + 1}"
            starts.append({"name": exec_name, "timeout": task_timeout_s})
            mount = target.gcs_cas_mount.rstrip("/") + "/"
            rel = env_vars["WORK_RUN_SPEC"][len(mount):]
            backing = gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
            monkeypatch.setenv("WORK_ROOT", str(cont_scratch / "work"))
            monkeypatch.setenv("WARP_CACHE_PATH", str(cont_scratch / "warp"))
            monkeypatch.setenv("TORCH_EXTENSIONS_DIR", str(cont_scratch / "torch_extensions"))
            monkeypatch.setenv("TMPDIR", str(cont_scratch / "tmp"))
            monkeypatch.setenv("MODELS_ROOT", str(cont_weights))
            monkeypatch.setenv("WORK_BACKING_CAS_DIR", str(backing))
            execute_run_spec(
                backing / Path(*rel.split("/")),
                cas_dir=cont_scratch / "cas",
                backing_dir=backing,
                app_src=repo,
            )
            return exec_name

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            return ExecutionStatus("succeeded")

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            return None

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / "README.md").write_text("smoke\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    head_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()

    plat = tmp_path / "platform.toml"
    plat.write_text(
        '[project]\nname = "pose-estimation"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/pose-work"\nbase_abi = "cu130"\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "double-folio-329121"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "double-folio-329121-pose-bw-c1"\n'
        'cpu = 20\nram_mb = 81920\ngpu_type = "nvidia-rtx-pro-6000"\nvram_mb = 91136\n'
        'scratch_gb = 46\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    lock_file = tmp_path / "env.lock.json"
    d_hex = "d" * 64
    lock_file.write_text(
        json.dumps(
            {
                "kind": "env_lock/v0",
                "envs": {
                    "pose": {
                        "image_digest": f"sha256:{d_hex}",
                        "env_compat_key": "sha256:" + "1" * 64,
                        "base_abi": "cu130",
                        "uv_lock_slice_hash": "sha256:" + "2" * 64,
                        "image_revision": head_sha,
                        "image_ref": f"us-east4-docker.pkg.dev/p/pose/pose-work@sha256:{d_hex}",
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _p: shutil._ntuple_diskusage(50 * 1024**3, 5 * 1024**3, 45 * 1024**3),
    )
    monkeypatch.setitem(sys.modules, "torch", _fake_torch(total_vram_mb=97887, free_vram_mb=95000))
    monkeypatch.setattr(
        cli,
        "_make_cloudrun_executor",
        lambda cr_target, platform, args, *, local_store, stderr: CloudRunPushExecutor(
            cr_target,
            platform,
            env_lock=cli._load_env_lock_for_cli(args, repo_root=repo),
            repo_root=repo,
            clean=bool(args.clean),
            dirty=True if args.dirty else (False if args.clean else None),
            budget_usd=Decimal(args.budget),
            cas_client=GcsCasClient(cr_target.bucket, cr_target.cas_prefix, transport=gcs),
            job_transport=_SmokeJobs(),
            deploy_transport=deploy_tr,
            local_store=local_store,
            poll_interval_s=0.0,
            stderr=stderr,
        ),
    )

    # 1. Fail closed at --budget 0.00 (and --budget 0.01 < 60s), reject bad flag combos!
    rc, _, err = _run_cli([
        "smoke", "--target", "cloudrun-blackwell",
        "--platform", str(plat), "--env-lock", str(lock_file),
    ])
    assert rc != 0 and "requires --budget > 0.00" in err
    rc, _, err = _run_cli([
        "smoke", "--target", "cloudrun-blackwell", "--budget", "0.01",
        "--platform", str(plat), "--env-lock", str(lock_file),
        "--cas-dir", str(tmp_path / "lcas"),
    ])
    assert rc != 0 and "below minimum 60s" in err
    rc, _, err = _run_cli(
        ["smoke", "some.mod:fn", "--target", "cloudrun-blackwell", "--budget", "0.10"]
    )
    assert rc != 0 and "does not accept a positional spec" in err
    rc, _, err = _run_cli(
        ["smoke", "--local", "--target", "cloudrun-blackwell", "--budget", "0.10"]
    )
    assert rc != 0 and "Cannot combine --local" in err
    rc, _, err = _run_cli(["smoke", "--clean", "--dirty", "--target", "cloudrun-blackwell"])
    assert rc != 0 and "Cannot pass both --clean and --dirty" in err
    rc, _, err = _run_cli(["smoke"])
    assert rc != 0 and "requires a stage/workflow spec" in err
    assert starts == [] and deploy_tr.upserts == []

    # 2. `work smoke --target cloudrun-blackwell --budget 0.10 --clean`:
    #    - Enforces clean repo matching image_revision
    #    - Works at $0.10 (ZERO est_wall_s reliance; timeout=112s!)
    #    - Auto-reconciles the Cloud Run job BEFORE launching!
    #    - Executes live CUDA/VRAM + /scratch rename + /weights + /gcs/cas write-once checks!
    rc, out, err = _run_cli([
        "smoke", "--target", "cloudrun-blackwell", "--budget", "0.10", "--clean",
        "--platform", str(plat), "--env-lock", str(lock_file),
        "--cas-dir", str(tmp_path / "lcas"),
    ])
    assert rc == 0, err
    assert "SMOKE PASS cloudrun-blackwell" in out
    assert "timeout=112s" in out
    assert len(deploy_tr.upserts) == 1
    assert len(starts) == 1 and starts[0]["timeout"] == 112

    # 3. Second `work smoke` hits per-process reconcile cache (0 extra upserts) and STILL runs live!
    rc, out2, err = _run_cli([
        "smoke", "--target", "cloudrun-blackwell", "--budget", "0.10",
        "--platform", str(plat), "--env-lock", str(lock_file),
        "--cas-dir", str(tmp_path / "lcas"),
    ])
    assert rc == 0, err
    assert len(deploy_tr.upserts) == 1
    assert len(starts) == 2

    # 4. Dirty repo -> `--clean` FAILS LOUD on BOTH remote AND local smoke; `--dirty` succeeds!
    (repo / "README.md").write_text("dirty-edit\n", encoding="utf-8")
    rc, _, err = _run_cli([
        "smoke", "--target", "cloudrun-blackwell", "--budget", "0.10", "--clean",
        "--platform", str(plat), "--env-lock", str(lock_file),
        "--cas-dir", str(tmp_path / "lcas"),
    ])
    assert rc != 0 and "Clean run refused" in err
    assert len(starts) == 2

    rc, _, err = _run_cli([
        "smoke", "--target", "cloudrun-blackwell", "--budget", "0.10", "--dirty",
        "--platform", str(plat), "--env-lock", str(lock_file),
        "--cas-dir", str(tmp_path / "lcas"),
    ])
    assert rc == 0, err
    assert len(starts) == 3

    monkeypatch.chdir(repo)
    rc, _, err = _run_cli([
        "smoke", "work.cloudrun_deploy:cloudrun_infra_smoke", "--local", "--clean",
        "--platform", str(plat), "--env-lock", str(lock_file),
        "--param", "nonce=loc1", "--param", "expected_vram_mb=0",
        "--param", "expected_scratch_gb=0",
        "--cas-dir", str(tmp_path / "lcas"),
    ])
    assert rc != 0 and "Clean run refused" in err
    assert isinstance(BudgetExceededError("x"), Exception)
    assert isinstance(DirtyTreeError("x"), Exception)


def test_reconcile_runs_before_gcs_uploads_and_remote_hydrates_local_cas(
    tmp_path: Path,
) -> None:
    clear_reconcile_cache()

    class _RecordingGcs:
        def __init__(self) -> None:
            self.blobs: dict[str, bytes] = {}
            self.writes: list[str] = []
            self.reads: list[str] = []

        def exists(self, _bucket: str, obj: str) -> bool:
            return obj in self.blobs

        def read_bytes(self, _bucket: str, obj: str) -> bytes | None:
            self.reads.append(obj)
            return self.blobs.get(obj)

        def write_bytes(
            self, _bucket: str, obj: str, data: bytes, *, if_not_exists: bool = False
        ) -> bool:
            self.writes.append(obj)
            if if_not_exists and obj in self.blobs:
                return False
            self.blobs[obj] = data
            return True

        def upload_file(
            self, src: Path, _bucket: str, obj: str, *, if_not_exists: bool = False
        ) -> bool:
            return self.write_bytes(_bucket, obj, src.read_bytes(), if_not_exists=if_not_exists)

        def download_file(self, _bucket: str, obj: str, dest: Path) -> None:
            self.reads.append(obj)
            if obj not in self.blobs:
                raise CasMissError(obj)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(self.blobs[obj])

        def list_objects(self, _bucket: str, prefix: str) -> list[str]:
            norm = prefix.lstrip("/")
            return sorted(k for k in self.blobs if k.startswith(norm))

    class _NoopJobs:
        def start_execution(
            self, target: CloudRunTargetSpec, *, env_vars: Mapping[str, str], task_timeout_s: int
        ) -> str:
            raise AssertionError("start_execution must not run")

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            return ExecutionStatus("succeeded")

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            return None

    class _FailingDeploy:
        def describe_job_spec_hash(self, target: CloudRunTargetSpec) -> tuple[bool, str | None]:
            raise RuntimeError("reconcile exploded")

        def upsert_job(self, spec: CloudRunJobSpec, *, exists: bool) -> None:
            raise AssertionError("unreachable")

        def apply_bucket_lifecycle(
            self, target: CloudRunTargetSpec, policy: Mapping[str, Any]
        ) -> None:
            raise AssertionError("unreachable")

    target, platform, env_lock = _make_platform_and_lock()
    rec_gcs = _RecordingGcs()
    cas = GcsCasClient(target.bucket, target.cas_prefix, transport=rec_gcs)
    src = tmp_path / "in.bin"
    src.write_bytes(b"payload-should-not-upload")

    # 1. Reconcile failure runs BEFORE uploading inputs or spec.json and refunds budget!
    ex_fail = CloudRunPushExecutor(
        target,
        platform,
        env_lock=env_lock,
        repo_root=tmp_path,
        dirty=False,
        budget_usd=Decimal("5.00"),
        cas_client=cas,
        job_transport=_NoopJobs(),
        deploy_transport=_FailingDeploy(),
    )
    with pytest.raises(RuntimeError, match="reconcile exploded"):
        ex_fail.execute_target("mod:fn", _gpu_echo_stage, {"inp": File.from_path(src)})
    assert rec_gcs.writes == []
    assert ex_fail.remaining_budget_usd == Decimal("5.00")

    # 2. Declarative target (cpu != None) with auto_reconcile=True & deploy_transport=None fails!
    ex_missing_tr = CloudRunPushExecutor(
        target,
        platform,
        env_lock=env_lock,
        repo_root=tmp_path,
        dirty=False,
        budget_usd=Decimal("5.00"),
        cas_client=cas,
        job_transport=_NoopJobs(),
        deploy_transport=None,
        auto_reconcile=True,
    )
    with pytest.raises(RuntimeError, match="deploy_transport is None"):
        ex_missing_tr.execute_target("mod:fn", _gpu_echo_stage, {"inp": File.from_path(src)})
    assert rec_gcs.writes == []

    # 3. GcsReadMaterializer uses local_store across lookup/run/auto (0 GCS reads on hit)!
    payload = b"remote-output-bytes"
    out_ref = cas.put_bytes(payload)
    meta_payload = json.dumps(
        {"result": {"__slot__": "return", "filename": "out.bin", "meta": None}}
    ).encode("utf-8")
    meta_ref = cas.put_bytes(meta_payload, media_type="application/json")
    run_id = "hydr001"
    rec_result = RunResult(
        run_id=run_id,
        status="succeeded",
        outputs=(),
        stage_outputs={
            "return": {
                "kind": "blob",
                "address": out_ref.digest,
                "size": out_ref.size_bytes,
                "media_type": out_ref.media_type,
                "filename": "out.bin",
            }
        },
        stage_meta={"__meta_ref__": meta_ref.digest},
        provenance={},
    )

    class _FakeRunJobs:
        def start_execution(
            self, target: CloudRunTargetSpec, *, env_vars: Mapping[str, str], task_timeout_s: int
        ) -> str:
            rel = env_vars["WORK_RUN_SPEC"].split(target.gcs_cas_mount.rstrip("/") + "/", 1)[1]
            spec_d = cas.read_json(f"{target.cas_prefix}/{rel}")
            assert spec_d is not None
            res = RunResult(
                run_id=str(spec_d["run_id"]),
                status="succeeded",
                outputs=rec_result.outputs,
                stage_outputs=rec_result.stage_outputs,
                stage_meta=rec_result.stage_meta,
                provenance=rec_result.provenance,
            )
            cas.write_json(f"{target.cas_prefix}/{spec_d['result_relpath']}", res.to_dict())
            return f"{target.job}-exec-1"

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            return ExecutionStatus("succeeded")

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            return None

    with LocalStore(tmp_path / "lcas_hydr") as lstore:
        lstore.put_bytes(meta_payload, media_type="application/json")
        cr_ok = CloudRunPushExecutor(
            target,
            platform,
            env_lock=env_lock,
            repo_root=tmp_path,
            dirty=False,
            budget_usd=Decimal("5.00"),
            cas_client=cas,
            job_transport=_FakeRunJobs(),
            deploy_transport=_FakeDeployTransport(),
            local_store=lstore,
            poll_interval_s=0.0,
        )
        router = AutoRoutingExecutor(
            lstore,
            platform,
            local_target=TargetSpec("local", "local", "local", vram_mb=16384, ram_mb=32768),
            env_lock=env_lock,
            repo_root=tmp_path,
            dirty=False,
            budget_usd=Decimal("5.00"),
            cloudrun_executor_factory=lambda _t: cr_ok,
        )
        reads_before = len(rec_gcs.reads)
        out_handle = router.run(_gpu_echo_stage, (File.from_path(src),), {})
        assert out_handle.ref is not None and out_handle.ref.digest == out_ref.digest
        out_handle2 = cr_ok.run(_gpu_echo_stage, (File.from_path(src),), {})
        assert out_handle2.ref is not None and out_handle2.ref.digest == out_ref.digest
        # Neither router.run nor cr_ok.run hit GCS for the overflowed __meta_ref__ blob!
        meta_hex = meta_ref.digest.split(":", 1)[1]
        assert not any(meta_hex in r for r in rec_gcs.reads[reads_before:])


def test_direct_vpc_egress_declarative_config_args_and_spec_hash(tmp_path: Path) -> None:
    plat = tmp_path / "vpc_platform.toml"
    plat.write_text(
        '[project]\nname = "pose-estimation"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/pose-work"\nbase_abi = "cu130"\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "double-folio-329121"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "double-folio-329121-pose-bw-c1"\n'
        'cpu = 20\nram_mb = 81920\ngpu_type = "nvidia-rtx-pro-6000"\nvram_mb = 91136\n'
        'scratch_gb = 46\ncost_usd_per_hour = "3.19"\n'
        'vpc_network = "default"\nvpc_subnet = "default"\nvpc_egress = "all-traffic"\n',
        encoding="utf-8",
    )
    cfg = load_platform_config(plat)
    bw = cfg.target_for("cloudrun-blackwell")
    assert (bw.vpc_network, bw.vpc_subnet, bw.vpc_egress) == (
        "default",
        "default",
        "all-traffic",
    )

    base_t, base_plat, base_lock = _make_platform_and_lock()
    base_spec = build_cloudrun_job_spec(base_t, base_plat, base_lock)
    vpc_spec = build_cloudrun_job_spec(bw, cfg, base_lock)
    assert vpc_spec.spec_hash != base_spec.spec_hash

    create_args = vpc_spec.build_gcloud_args("create")
    assert "--network=default" in create_args
    assert "--subnet=default" in create_args
    assert "--vpc-egress=all-traffic" in create_args
    assert "--clear-network" not in create_args

    # Update with partial VPC emits ONLY explicitly configured flags (never invalid empty
    # `--network=` / `--subnet=`).
    net_only_spec = CloudRunJobSpec(
        **{**base_spec.__dict__, "vpc_network": "default", "vpc_subnet": None, "vpc_egress": None}
    )
    net_only_create = net_only_spec.build_gcloud_args("create")
    assert "--network=default" in net_only_create
    assert not any(a.startswith(("--subnet", "--vpc-egress")) for a in net_only_create)
    net_only_update = net_only_spec.build_gcloud_args("update")
    assert "--network=default" in net_only_update
    assert "--vpc-egress=private-ranges-only" in net_only_update
    assert not any(a.startswith("--subnet") for a in net_only_update)
    assert "--clear-network" not in net_only_update

    sub_only_spec = CloudRunJobSpec(
        **{**base_spec.__dict__, "vpc_network": None, "vpc_subnet": "my-sub", "vpc_egress": None}
    )
    sub_only_update = sub_only_spec.build_gcloud_args("update")
    assert "--subnet=my-sub" in sub_only_update
    assert "--vpc-egress=private-ranges-only" in sub_only_update
    assert not any(a.startswith("--network") for a in sub_only_update)
    assert "--clear-network" not in sub_only_update

    net_all_egress_spec = CloudRunJobSpec(
        **{
            **base_spec.__dict__,
            "vpc_network": "default",
            "vpc_subnet": None,
            "vpc_egress": "all-traffic",
        }
    )
    net_all_egress_update = net_all_egress_spec.build_gcloud_args("update")
    assert "--network=default" in net_all_egress_update
    assert "--vpc-egress=all-traffic" in net_all_egress_update
    assert not any(a.startswith("--subnet") for a in net_all_egress_update)

    # Full Shared VPC resource paths are accepted cleanly on both TargetSpec and JobSpec!
    shared_net = "projects/host-proj-1/global/networks/shared-vpc"
    shared_sub = "projects/host-proj-1/regions/us-central1/subnetworks/shared-sub"
    shared_target = CloudRunTargetSpec(
        name="shared-vpc",
        project="p",
        region="us-central1",
        job="j",
        bucket="b",
        vpc_network=shared_net,
        vpc_subnet=shared_sub,
        vpc_egress="private-ranges-only",
    )
    assert shared_target.vpc_network == shared_net
    assert shared_target.vpc_subnet == shared_sub
    shared_spec = CloudRunJobSpec(
        **{
            **base_spec.__dict__,
            "vpc_network": shared_net,
            "vpc_subnet": shared_sub,
            "vpc_egress": "private-ranges-only",
        }
    )
    shared_update = shared_spec.build_gcloud_args("update")
    assert f"--network={shared_net}" in shared_update
    assert f"--subnet={shared_sub}" in shared_update
    assert "--vpc-egress=private-ranges-only" in shared_update

    # Target without VPC omits --network/--clear-network on create, emits --clear-network on update!
    base_create = base_spec.build_gcloud_args("create")
    assert not any(a.startswith(("--network", "--subnet", "--vpc-egress")) for a in base_create)
    assert "--clear-network" not in base_create
    base_update = base_spec.build_gcloud_args("update")
    assert "--clear-network" in base_update

    # Fail-loud validation on invalid/empty/whitespace/malformed Shared VPC paths!
    bad_vpc_cases: tuple[dict[str, Any], ...] = (
        {"vpc_egress": "all-traffic"},
        {"vpc_network": "default", "vpc_egress": "invalid-mode"},
        {"vpc_network": "--bad-flag"},
        {"vpc_subnet": "bad subnet"},
        {"vpc_network": ""},
        {"vpc_network": "   "},
        {"vpc_network": " default "},
        {"vpc_subnet": ""},
        {"vpc_subnet": "  "},
        {"vpc_network": "default", "vpc_egress": ""},
        {"vpc_network": "default", "vpc_egress": "   "},
        {"vpc_network": "default", "vpc_egress": " all-traffic "},
        {"vpc_network": shared_sub},
        {"vpc_subnet": shared_net},
        {"vpc_network": "projects/host/global/networks/"},
        {"vpc_network": "projects/HOST/global/networks/net"},
        {"vpc_subnet": "projects/host/regions/us-central1/subnetworks/bad;rm"},
    )
    for bad_kw in bad_vpc_cases:
        with pytest.raises(ValueError):
            CloudRunTargetSpec(
                name="bad-vpc", project="p", region="r", job="j", bucket="b", **bad_kw
            )
        with pytest.raises(ValueError):
            CloudRunJobSpec(**{**base_spec.__dict__, **bad_kw})

    # TOML loader also rejects empty/whitespace VPC strings loudly (zero silent coercion to None)!
    for bad_toml_line in (
        'vpc_network = ""\n',
        'vpc_network = "   "\n',
        'vpc_subnet = ""\n',
        'vpc_network = "default"\nvpc_egress = ""\n',
        'vpc_network = "default"\nvpc_egress = "   "\n',
    ):
        empty_toml = tmp_path / "empty_vpc.toml"
        empty_toml.write_text(
            '[project]\nname = "demo"\ndefault_env = "pose"\n'
            '[envs.pose]\nimage = "img"\nbase_abi = "cu130"\n'
            '[targets.t]\nkind = "cloudrun"\nproject = "p"\nregion = "r"\njob = "j"\nbucket = "b"\n'
            + bad_toml_line,
            encoding="utf-8",
        )
        with pytest.raises(ValueError):
            load_platform_config(empty_toml)

    # Readonly /weights GCSFuse mount_options validation & spec_hash sensitivity!
    plain_weights = CloudRunVolumeSpec(
        name="weights",
        volume_type="cloud-storage",
        mount_path="/weights",
        bucket=base_t.bucket,
        readonly=True,
        only_dir="weights",
    )
    tuned_weights = CloudRunVolumeSpec(
        name="weights",
        volume_type="cloud-storage",
        mount_path="/weights",
        bucket=base_t.bucket,
        readonly=True,
        only_dir="weights",
        mount_options=READONLY_WEIGHTS_MOUNT_OPTIONS,
    )
    assert "mount_options" not in plain_weights.to_dict()
    assert tuned_weights.to_dict()["mount_options"] == list(READONLY_WEIGHTS_MOUNT_OPTIONS)
    assert READONLY_WEIGHTS_MOUNT_OPTIONS == ("enable-buffered-read=true",)
    assert plain_weights.add_volume_flag().endswith("mount-options=only-dir=weights")
    assert tuned_weights.add_volume_flag().endswith(
        "mount-options=only-dir=weights;enable-buffered-read=true"
    )
    alt_spec = CloudRunJobSpec(
        **{
            **base_spec.__dict__,
            "volumes": (base_spec.volumes[0], plain_weights, base_spec.volumes[2]),
        }
    )
    assert alt_spec.spec_hash != base_spec.spec_hash

    with pytest.raises(ValueError, match="only valid on cloud-storage"):
        CloudRunVolumeSpec(
            name="scratch",
            volume_type="ephemeral-disk",
            mount_path="/scratch",
            size="10Gi",
            mount_options=("enable-buffered-read=true",),
        )
    for bad_opt in (
        "--enable-buffered-read=true",
        "only-dir=weights",
        "enable-buffered-read=true;bad=1",
        "enable-buffered-read=true,bad=1",
        "enable-buffered-read",
        "bad opt=1",
    ):
        with pytest.raises(ValueError, match="Invalid Cloud Run GCSFuse mount option"):
            CloudRunVolumeSpec(
                name="weights",
                volume_type="cloud-storage",
                mount_path="/weights",
                bucket="b",
                readonly=True,
                only_dir="weights",
                mount_options=(bad_opt,),
            )
    with pytest.raises(ValueError, match="Duplicate Cloud Run GCSFuse mount option"):
        CloudRunVolumeSpec(
            name="weights",
            volume_type="cloud-storage",
            mount_path="/weights",
            bucket="b",
            readonly=True,
            only_dir="weights",
            mount_options=("metadata-cache-ttl-secs=-1", "metadata-cache-ttl-secs=60"),
        )

    bad_toml = tmp_path / "bad_vpc.toml"
    bad_toml.write_text(
        '[project]\nname = "demo"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "img"\nbase_abi = "cu130"\n'
        '[targets.t]\nkind = "cloudrun"\nproject = "p"\nregion = "r"\njob = "j"\nbucket = "b"\n'
        'vpc_network = 123\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="vpc_network must be a string"):
        load_platform_config(bad_toml)


def test_direct_vpc_declarative_update_transitions_reset_egress_and_clear_stale_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Blocker 2: Direct VPC updates reset egress & clear stale subnet/network declaratively."""
    clear_reconcile_cache()
    base_t, base_plat, base_lock = _make_platform_and_lock()

    def _target_with_vpc(
        vpc_network: str | None,
        vpc_subnet: str | None,
        vpc_egress: Any,
    ) -> tuple[CloudRunTargetSpec, PlatformConfig]:
        t = CloudRunTargetSpec(
            name=base_t.name,
            project=base_t.project,
            region=base_t.region,
            job=base_t.job,
            bucket=base_t.bucket,
            cas_prefix=base_t.cas_prefix,
            weights_prefix=base_t.weights_prefix,
            cpu=base_t.cpu,
            gpu_type=base_t.gpu_type,
            scratch_gb=base_t.scratch_gb,
            vram_mb=base_t.vram_mb,
            ram_mb=base_t.ram_mb,
            cost_usd_per_hour=base_t.cost_usd_per_hour,
            max_timeout_s=base_t.max_timeout_s,
            vpc_network=vpc_network,
            vpc_subnet=vpc_subnet,
            vpc_egress=vpc_egress,
        )
        plat = PlatformConfig(
            project_name=base_plat.project_name,
            default_env=base_plat.default_env,
            envs=base_plat.envs,
            targets={t.name: t},
        )
        return t, plat

    # 1. Transition `all-traffic` -> `None` with (network+subnet): single update explicitly
    #    emits `--vpc-egress=private-ranges-only` (ZERO drift!) and NO extra `--clear-network`.
    t_all, p_all = _target_with_vpc("default", "my-sub", "all-traffic")
    t_def, p_def = _target_with_vpc("default", "my-sub", None)
    spec_all = build_cloudrun_job_spec(t_all, p_all, base_lock)
    spec_def = build_cloudrun_job_spec(t_def, p_def, base_lock)
    assert spec_all.spec_hash != spec_def.spec_hash

    live_payload: dict[str, Any] = {
        "metadata": {"labels": {CLOUDRUN_SPEC_HASH_LABEL: spec_all.spec_hash}},
        "spec": {
            "template": {
                "metadata": {
                    "annotations": {
                        "run.googleapis.com/network-interfaces": json.dumps(
                            [{"network": "default", "subnetwork": "my-sub"}]
                        ),
                        "run.googleapis.com/vpc-access-egress": "all-traffic",
                    }
                }
            }
        },
    }
    recorded: list[list[str]] = []
    fail_clear_once = [False]

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[Any]:
        recorded.append(cmd)
        if cmd[1:4] == ["run", "jobs", "describe"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps(live_payload), "")
        if "--clear-network" in cmd and fail_clear_once[0]:
            fail_clear_once[0] = False
            return subprocess.CompletedProcess(cmd, 1, "", "transient clear error")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    tr = GcloudRunDeployTransport(gcloud_prefix=("gcloud",), uses_wsl=False)
    res_egress = reconcile_cloudrun_job(
        t_def, p_def, base_lock, transport=tr, use_cache=False
    )
    assert res_egress.action == "updated"
    assert len(recorded) == 2  # describe + 1 update (no --clear-network needed)
    upd1 = recorded[1]
    assert "--network=default" in upd1
    assert "--subnet=my-sub" in upd1
    assert "--vpc-egress=private-ranges-only" in upd1
    assert "--clear-network" not in upd1

    # 2. Transition (network+subnet) -> (network-only): MUST run `--clear-network` first
    #    (without stamping spec_hash), then `update` with `--network=default` & default egress!
    recorded.clear()
    t_net_only, p_net_only = _target_with_vpc("default", None, None)
    spec_net_only = build_cloudrun_job_spec(t_net_only, p_net_only, base_lock)
    res_net = reconcile_cloudrun_job(
        t_net_only, p_net_only, base_lock, transport=tr, use_cache=False
    )
    assert res_net.action == "updated"
    assert len(recorded) == 3  # describe + clear-network + update
    clear_cmd, upd2 = recorded[1], recorded[2]
    assert "--clear-network" in clear_cmd
    assert not any(a.startswith("--labels=") for a in clear_cmd)
    assert "--network=default" in upd2
    assert "--vpc-egress=private-ranges-only" in upd2
    assert not any(a.startswith("--subnet=") for a in upd2)
    assert f"--labels={CLOUDRUN_SPEC_HASH_LABEL}={spec_net_only.spec_hash}" in upd2

    # 3. Transition (network+subnet) -> (subnet-only) with Cloud Run v2 describe JSON:
    #    MUST also run `--clear-network` first to drop the stale network!
    recorded.clear()
    live_payload = {
        "labels": {CLOUDRUN_SPEC_HASH_LABEL: spec_all.spec_hash},
        "template": {
            "template": {
                "vpcAccess": {
                    "networkInterfaces": [{"network": "default", "subnetwork": "my-sub"}]
                }
            }
        },
    }
    t_sub_only, p_sub_only = _target_with_vpc(None, "other-sub", None)
    res_sub = reconcile_cloudrun_job(
        t_sub_only, p_sub_only, base_lock, transport=tr, use_cache=False
    )
    assert res_sub.action == "updated"
    assert len(recorded) == 3
    assert "--clear-network" in recorded[1]
    assert "--subnet=other-sub" in recorded[2]
    assert "--vpc-egress=private-ranges-only" in recorded[2]
    assert not any(a.startswith("--network=") for a in recorded[2])

    # 4. Live job has NO VPC -> (network-only): single update (no redundant --clear-network)!
    recorded.clear()
    live_payload = {"metadata": {"labels": {CLOUDRUN_SPEC_HASH_LABEL: "0000000000000000"}}}
    res_novpc = reconcile_cloudrun_job(
        t_net_only, p_net_only, base_lock, transport=tr, use_cache=False
    )
    assert res_novpc.action == "updated"
    assert len(recorded) == 2
    assert "--network=default" in recorded[1]
    assert "--vpc-egress=private-ranges-only" in recorded[1]
    assert "--clear-network" not in recorded[1]

    # 5. Failure during pre-update `--clear-network` fails loud & never runs Step 2!
    recorded.clear()
    live_payload = {
        "metadata": {"labels": {CLOUDRUN_SPEC_HASH_LABEL: spec_all.spec_hash}},
        "spec": {
            "template": {
                "metadata": {
                    "annotations": {
                        "run.googleapis.com/network-interfaces": json.dumps(
                            [{"network": "default", "subnetwork": "my-sub"}]
                        )
                    }
                }
            }
        },
    }
    fail_clear_once[0] = True
    with pytest.raises(RuntimeError, match="clear-network failed"):
        reconcile_cloudrun_job(
            t_net_only, p_net_only, base_lock, transport=tr, use_cache=False
        )
    assert len(recorded) == 2  # describe + failed clear-network; Step 2 NEVER ran!

    # 6. Direct upsert_job(exists=True) without prior describe conservatively clears first
    #    for partial VPC specs so unknown stale fields can never survive.
    recorded.clear()
    fresh_tr = GcloudRunDeployTransport(gcloud_prefix=("gcloud",), uses_wsl=False)
    fresh_tr.upsert_job(spec_net_only, exists=True)
    assert len(recorded) == 2
    assert "--clear-network" in recorded[0]
    assert "--network=default" in recorded[1]
