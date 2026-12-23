"""Zero-bash Cloud Run ownership: built-in `work exec-spec` entrypoint, scratch prep, CUDA guard."""

from __future__ import annotations

import importlib
import os
from collections.abc import Mapping, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "DEFAULT_CONTAINER_APP_SRC",
    "DEFAULT_CONTAINER_BACKING_CAS_DIR",
    "DEFAULT_CONTAINER_CAS_DIR",
    "DEFAULT_CONTAINER_MODELS_ROOT",
    "SCRATCH_DIR_ENV_VARS",
    "ExecSpecConfig",
    "ensure_scratch_dirs",
    "prepare_container_environment",
    "resolve_exec_spec_config",
    "verify_cuda_available",
]

DEFAULT_CONTAINER_CAS_DIR = "/scratch/cas"
DEFAULT_CONTAINER_BACKING_CAS_DIR = "/gcs/cas"
DEFAULT_CONTAINER_MODELS_ROOT = "/weights"
DEFAULT_CONTAINER_APP_SRC = "/app/src"

SCRATCH_DIR_ENV_VARS: tuple[str, ...] = (
    "WORK_ROOT",
    "CAS_CACHE_DIR",
    "POSE_SPILL_DIR",
    "TMPDIR",
    "WARP_CACHE_PATH",
    "TORCH_EXTENSIONS_DIR",
    "CUDA_CACHE_PATH",
    "TRITON_CACHE_DIR",
    "XDG_CACHE_HOME",
)


def _first_nonempty(*values: str | None) -> str:
    for val in values:
        if val is not None:
            stripped = val.strip()
            if stripped:
                return stripped
    return ""


@dataclass(frozen=True)
class ExecSpecConfig:
    """Resolved container-side configuration for `work exec-spec`."""

    spec_path: Path
    cas_dir: Path
    backing_dir: Path | None
    app_src: Path | None
    models_root: Path
    models_lock: Path | None
    models_lock_explicit: bool
    scratch_src: Path | None
    require_cuda: bool


def resolve_exec_spec_config(
    *,
    spec_path: str | None = None,
    cas_dir: str | None = None,
    backing_cas_dir: str | None = None,
    app_src: str | None = None,
    scratch_src: str | None = None,
    models_lock: str | None = None,
    models_root: str | None = None,
    env: Mapping[str, str] | None = None,
) -> ExecSpecConfig:
    """Resolve `work exec-spec` paths from CLI flags, env vars, and hardened container defaults."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    raw_spec_val = spec_path if spec_path is not None else eff_env.get("WORK_RUN_SPEC", "")
    raw_spec = raw_spec_val.strip()
    if not raw_spec:
        raise ValueError("exec-spec requires a spec_path argument or WORK_RUN_SPEC env var")

    eff_cas = _first_nonempty(cas_dir, eff_env.get("CAS_CACHE_DIR"), DEFAULT_CONTAINER_CAS_DIR)
    raw_backing = _first_nonempty(backing_cas_dir, eff_env.get("WORK_BACKING_CAS_DIR"))
    eff_backing: Path | None
    if raw_backing:
        eff_backing = Path(raw_backing)
    elif Path(DEFAULT_CONTAINER_BACKING_CAS_DIR).exists():
        eff_backing = Path(DEFAULT_CONTAINER_BACKING_CAS_DIR)
    else:
        eff_backing = None

    eff_models_root = _first_nonempty(
        models_root, eff_env.get("MODELS_ROOT"), DEFAULT_CONTAINER_MODELS_ROOT
    )
    raw_app_src = _first_nonempty(app_src, eff_env.get("WORK_APP_SRC"), eff_env.get("APP_SRC"))
    eff_app_src: Path | None
    if raw_app_src:
        eff_app_src = Path(raw_app_src)
    elif Path(DEFAULT_CONTAINER_APP_SRC).exists():
        eff_app_src = Path(DEFAULT_CONTAINER_APP_SRC)
    else:
        eff_app_src = None

    eff_models_lock: Path | None
    models_lock_explicit: bool
    ml_search_root = eff_app_src if eff_app_src is not None else Path.cwd()
    if models_lock is not None and models_lock.strip():
        eff_models_lock = Path(models_lock.strip())
        models_lock_explicit = True
    elif env_ml := eff_env.get("MODELS_LOCK", "").strip():
        eff_models_lock = Path(env_ml)
        models_lock_explicit = True
    elif (cand := ml_search_root / "models.lock.json").is_file():
        eff_models_lock = cand
        models_lock_explicit = False
    else:
        eff_models_lock = None
        models_lock_explicit = False

    eff_scratch = Path(scratch_src.strip()) if (scratch_src and scratch_src.strip()) else None
    require_cuda = eff_env.get("WORK_REQUIRE_CUDA", "").strip() == "1"
    return ExecSpecConfig(
        spec_path=Path(raw_spec),
        cas_dir=Path(eff_cas),
        backing_dir=eff_backing,
        app_src=eff_app_src,
        models_root=Path(eff_models_root),
        models_lock=eff_models_lock,
        models_lock_explicit=models_lock_explicit,
        scratch_src=eff_scratch,
        require_cuda=require_cuda,
    )


def ensure_scratch_dirs(env: Mapping[str, str] | None = None) -> tuple[Path, ...]:
    """Create (`mkdir -p`) all configured NVMe scratch directories that are set in `env`."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    created: list[Path] = []
    seen: set[Path] = set()
    for var in SCRATCH_DIR_ENV_VARS:
        raw = eff_env.get(var, "").strip()
        if not raw:
            continue
        p = Path(raw)
        if p not in seen:
            p.mkdir(parents=True, exist_ok=True)
            seen.add(p)
            created.append(p)
    return tuple(created)


def verify_cuda_available(*, torch_module: Any | None = None) -> tuple[int, str]:
    """Fail loud if CUDA driver or GPU device is unavailable (guards silent CPU fallback)."""
    if torch_module is None:
        try:
            torch_mod: Any = importlib.import_module("torch")
        except ImportError as exc:
            raise RuntimeError(
                f"WORK_REQUIRE_CUDA=1 but PyTorch could not be imported: {exc}"
            ) from exc
    else:
        torch_mod = torch_module
    cuda = getattr(torch_mod, "cuda", None)
    if cuda is None:
        raise RuntimeError("WORK_REQUIRE_CUDA=1 but torch.cuda is unavailable")
    if not bool(cuda.is_available()):
        raise RuntimeError(
            "WORK_REQUIRE_CUDA=1 but torch.cuda.is_available() returned False "
            "(GPU driver unhealthy or unavailable on Cloud Run host)"
        )
    count = int(cuda.device_count())
    if count <= 0:
        raise RuntimeError(
            f"WORK_REQUIRE_CUDA=1 but torch.cuda.device_count() returned {count}"
        )
    get_name = getattr(cuda, "get_device_name", None)
    device_name = str(get_name(0)) if callable(get_name) else "cuda:0"
    return count, device_name


def prepare_container_environment(
    env: MutableMapping[str, str] | None = None,
    *,
    check_cuda: bool = True,
    torch_module: Any | None = None,
) -> tuple[Path, ...]:
    """Prepare NVMe scratch dirs, set `WORK_ALLOW_EPHEMERAL_CAS=1`, and optionally probe CUDA."""
    eff_env: MutableMapping[str, str] = os.environ if env is None else env
    created = ensure_scratch_dirs(eff_env)
    eff_env["WORK_ALLOW_EPHEMERAL_CAS"] = "1"
    if check_cuda and eff_env.get("WORK_REQUIRE_CUDA", "").strip() == "1":
        verify_cuda_available(torch_module=torch_module)
    return created
