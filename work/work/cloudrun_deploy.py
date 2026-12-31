"""Zero-bash Cloud Run ownership: entrypoint prep, job reconciler, lifecycle, and remote smoke."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import uuid
import weakref
from collections.abc import Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol, TextIO, TypeVar

from .config import (
    CloudRunTargetSpec,
    EnvLock,
    PlatformConfig,
    VpcEgressMode,
    _validate_vpc_config,
)
from .gcs import _win_to_wsl_path, resolve_gcloud_command
from .hashing import canonical_json, sha256_bytes
from .stage import Stage, Workflow, output_dir, stage
from .store import _unlink_force, _write_once_bytes, safe_rmtree
from .types import ArtifactRef, File, validate_digest

__all__ = [
    "CLOUDRUN_SMOKE_TARGET_REF",
    "CLOUDRUN_SPEC_HASH_LABEL",
    "DEFAULT_CONTAINER_APP_SRC",
    "DEFAULT_CONTAINER_BACKING_CAS_DIR",
    "DEFAULT_CONTAINER_CAS_DIR",
    "DEFAULT_CONTAINER_MODELS_ROOT",
    "PROTECTED_BUCKET_PREFIXES",
    "READONLY_WEIGHTS_MOUNT_OPTIONS",
    "SCRATCH_DIR_ENV_VARS",
    "SMOKE_RENAME_ENV_VARS",
    "STAGING_TTL_DAYS",
    "CloudRunDeployResult",
    "CloudRunDeployTransport",
    "CloudRunJobSpec",
    "CloudRunVolumeSpec",
    "ExecSpecConfig",
    "GcloudRunDeployTransport",
    "build_cloudrun_job_spec",
    "build_gcs_lifecycle_policy",
    "clear_reconcile_cache",
    "cloudrun_infra_smoke",
    "ensure_scratch_dirs",
    "format_cloudrun_memory",
    "prepare_container_environment",
    "reconcile_cloudrun_job",
    "resolve_exec_spec_config",
    "resolve_pinned_image_ref",
    "run_cloudrun_smoke",
    "run_container_infra_checks",
    "verify_cuda_available",
]

CLOUDRUN_SPEC_HASH_LABEL = "work-spec-hash"
CLOUDRUN_SMOKE_TARGET_REF = "work.cloudrun_deploy:cloudrun_infra_smoke"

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
SMOKE_RENAME_ENV_VARS: tuple[str, ...] = (
    "WARP_CACHE_PATH",
    "TORCH_EXTENSIONS_DIR",
    "TMPDIR",
)
PROTECTED_BUCKET_PREFIXES: tuple[str, ...] = ("weights", "telemetry")
READONLY_WEIGHTS_MOUNT_OPTIONS: tuple[str, ...] = (
    "enable-buffered-read=true",
)
STAGING_TTL_DAYS = 30

_ENV_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_GCSFUSE_MOUNT_OPT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,63}=[A-Za-z0-9._:/-]{1,128}\Z")
_IMAGE_REF_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._/:@-]{1,511}\Z")
_NONCE_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
_RUN_JOB_INFRA_ERR_RE = re.compile(
    r"\b(permission|denied|unauthenticated|forbidden|credentials?|account|quota|billing"
    r"|command not found|executable|project\s+['\"\[]?[^\s'\"\]]+['\"\]]?\s+not\s+found)\b"
    r"|\b(?:401|403|500|502|503|504)\b",
    re.IGNORECASE,
)
_RUN_JOB_NOT_FOUND_RE = re.compile(
    r"(\bjob\b[^\n]*(?:could not be found|not found|does not exist)"
    r"|\bcannot\s+find\s+job\b"
    r"|\bresource\b[^\n]*\bjob\b[^\n]*\bdoes not exist\b"
    r"|\bnot_found\b)",
    re.IGNORECASE,
)

_JobKey = tuple[str, str, str]
_CacheEntry = tuple[str, bool]
_RECONCILE_CACHE_LOCK = threading.Lock()
_GCLOUD_RECONCILE_CACHE: dict[_JobKey, _CacheEntry] = {}
_PROCESS_RECONCILE_CACHE: weakref.WeakKeyDictionary[
    CloudRunDeployTransport, dict[_JobKey, _CacheEntry]
] = weakref.WeakKeyDictionary()


def clear_reconcile_cache() -> None:
    """Clear the process-wide Cloud Run job reconciliation cache."""
    with _RECONCILE_CACHE_LOCK:
        _GCLOUD_RECONCILE_CACHE.clear()
        _PROCESS_RECONCILE_CACHE.clear()


def _first_nonempty(*values: str | None) -> str:
    for val in values:
        if val is not None:
            stripped = val.strip()
            if stripped:
                return stripped
    return ""


def _posix_paths_overlap(a: str, b: str) -> bool:
    pa, pb = PurePosixPath(a), PurePosixPath(b)
    return pa == pb or pa.is_relative_to(pb) or pb.is_relative_to(pa)


# ---------------------------------------------------------------------------
# 1. Built-in Container Entrypoint (`work exec-spec`)
# ---------------------------------------------------------------------------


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
        if var == "WARP_CACHE_PATH" and (seed := eff_env.get("WORK_WARP_CACHE_SEED", "").strip()):
            # Trusted, image-owned artifacts only. Never replace a warm cache, or
            # source executable kernels from a run request or shared object store.
            if not any(p.iterdir()):
                if p.resolve().is_relative_to(Path(seed).resolve()):
                    raise ValueError("WARP_CACHE_PATH must be outside WORK_WARP_CACHE_SEED")
                shutil.copytree(seed, p, dirs_exist_ok=True, ignore=shutil.ignore_patterns("*.cu"))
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


# ---------------------------------------------------------------------------
# 2. Declarative Cloud Run Job Spec, Lifecycle Policy, and Auto-Reconciler
# ---------------------------------------------------------------------------


def format_cloudrun_memory(ram_mb: int) -> str:
    """Format MiB memory bound to Cloud Run `--memory` flag (`Gi` when exact, else `Mi`)."""
    if isinstance(ram_mb, bool) or not isinstance(ram_mb, int) or ram_mb < 1:
        raise ValueError(f"Cloud Run ram_mb must be an integer >= 1, got {ram_mb!r}")
    return f"{ram_mb // 1024}Gi" if ram_mb % 1024 == 0 else f"{ram_mb}Mi"


def resolve_pinned_image_ref(
    platform: PlatformConfig, env_lock: EnvLock, env_name: str | None = None
) -> str:
    """Resolve an immutable `@sha256:...` container image ref from `env.lock.json`."""
    env_spec = platform.env_for(env_name)
    entry = env_lock.get(env_spec.name)
    if entry is None:
        raise ValueError(
            f"Cannot build Cloud Run job spec: env {env_spec.name!r} is missing from env.lock.json"
        )
    validate_digest(entry.image_digest)
    if entry.image_ref:
        if "@" in entry.image_ref:
            repo_part, pinned_digest = entry.image_ref.split("@", 1)
            if pinned_digest != entry.image_digest:
                raise ValueError(
                    f"env.lock.json image_ref digest mismatch for {env_spec.name!r}: "
                    f"{pinned_digest!r} != {entry.image_digest!r}"
                )
            resolved = f"{repo_part}@{entry.image_digest}"
        else:
            resolved = f"{entry.image_ref}@{entry.image_digest}"
    elif env_spec.image:
        resolved = f"{env_spec.image.split('@', 1)[0]}@{entry.image_digest}"
    else:
        raise ValueError(
            f"Env {env_spec.name!r} has neither image_ref in env.lock.json nor "
            "image in platform.toml"
        )
    if not _IMAGE_REF_RE.match(resolved) or "@sha256:" not in resolved:
        raise ValueError(f"Invalid digest-pinned Cloud Run image reference: {resolved!r}")
    return resolved


@dataclass(frozen=True)
class CloudRunVolumeSpec:
    """Single Cloud Run Job volume + mount declaration."""

    name: str
    volume_type: Literal["ephemeral-disk", "cloud-storage"]
    mount_path: str
    size: str | None = None
    bucket: str | None = None
    readonly: bool = False
    only_dir: str | None = None
    mount_options: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.mount_options:
            if self.volume_type != "cloud-storage":
                raise ValueError(
                    "mount_options is only valid on cloud-storage volumes, "
                    f"got {self.volume_type!r}"
                )
            seen_keys: set[str] = set()
            for opt in self.mount_options:
                if (
                    not isinstance(opt, str)
                    or not _GCSFUSE_MOUNT_OPT_RE.match(opt)
                    or opt.startswith("only-dir=")
                ):
                    raise ValueError(f"Invalid Cloud Run GCSFuse mount option: {opt!r}")
                opt_key = opt.split("=", 1)[0]
                if opt_key in seen_keys:
                    raise ValueError(f"Duplicate Cloud Run GCSFuse mount option: {opt_key!r}")
                seen_keys.add(opt_key)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "type": self.volume_type,
            "mount_path": self.mount_path,
        }
        if self.volume_type == "ephemeral-disk":
            d["size"] = self.size
        else:
            d["bucket"] = self.bucket
            d["readonly"] = self.readonly
            d["only_dir"] = self.only_dir
            if self.mount_options:
                d["mount_options"] = list(self.mount_options)
        return d

    def add_volume_flag(self) -> str:
        if self.volume_type == "ephemeral-disk":
            if not self.size:
                raise ValueError(f"ephemeral-disk volume {self.name!r} missing size")
            return f"--add-volume=name={self.name},type=ephemeral-disk,size={self.size}"
        if not self.bucket or not self.only_dir:
            raise ValueError(f"cloud-storage volume {self.name!r} missing bucket or only_dir")
        parts = [f"name={self.name}", "type=cloud-storage", f"bucket={self.bucket}"]
        if self.readonly:
            parts.append("readonly=true")
        opts = [f"only-dir={self.only_dir}", *self.mount_options]
        parts.append(f"mount-options={';'.join(opts)}")
        return f"--add-volume={','.join(parts)}"

    def add_volume_mount_flag(self) -> str:
        return f"--add-volume-mount=volume={self.name},mount-path={self.mount_path}"


@dataclass(frozen=True)
class CloudRunJobSpec:
    """Canonical desired Cloud Run Job definition hashed into `--labels=work-spec-hash=<hash>`."""

    project: str
    region: str
    job: str
    bucket: str
    image: str
    cpu: int
    memory: str
    gpu: int
    gpu_type: str | None
    gpu_zonal_redundancy: bool
    task_timeout_s: int
    tasks: int
    max_retries: int
    env_vars: dict[str, str]
    volumes: tuple[CloudRunVolumeSpec, ...]
    vpc_network: str | None = None
    vpc_subnet: str | None = None
    vpc_egress: VpcEgressMode | None = None

    def __post_init__(self) -> None:
        _validate_vpc_config(
            f"Cloud Run job spec {self.job!r}",
            self.vpc_network,
            self.vpc_subnet,
            self.vpc_egress,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "kind": "work_cloudrun_job_spec/v1",
            "project": self.project,
            "region": self.region,
            "job": self.job,
            "bucket": self.bucket,
            "image": self.image,
            "cpu": self.cpu,
            "memory": self.memory,
            "gpu": self.gpu,
            "gpu_type": self.gpu_type,
            "gpu_zonal_redundancy": self.gpu_zonal_redundancy,
            "task_timeout_s": self.task_timeout_s,
            "tasks": self.tasks,
            "max_retries": self.max_retries,
            "env_vars": dict(sorted(self.env_vars.items())),
            "volumes": [v.to_dict() for v in self.volumes],
        }
        if (
            self.vpc_network is not None
            or self.vpc_subnet is not None
            or self.vpc_egress is not None
        ):
            d["vpc_network"] = self.vpc_network
            d["vpc_subnet"] = self.vpc_subnet
            d["vpc_egress"] = self.vpc_egress
        return d

    @property
    def spec_hash(self) -> str:
        payload = canonical_json(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:16]

    def build_gcloud_args(
        self,
        action: Literal["create", "update"],
        *,
        gcloud_prefix: Sequence[str] = ("gcloud",),
    ) -> list[str]:
        env_parts: list[str] = []
        for k, v in sorted(self.env_vars.items()):
            if not _ENV_KEY_RE.match(k) or "@" in v or any(ord(c) < 0x20 for c in v):
                raise ValueError(f"Unsafe Cloud Run job env var: {k!r}={v!r}")
            env_parts.append(f"{k}={v}")

        cmd = [
            *gcloud_prefix,
            "beta",
            "run",
            "jobs",
            action,
            self.job,
            "--project",
            self.project,
            "--region",
            self.region,
            f"--image={self.image}",
            f"--cpu={self.cpu}",
            f"--memory={self.memory}",
        ]
        if self.gpu < 0:
            raise ValueError(f"Cloud Run job spec gpu must be >= 0, got {self.gpu!r}")
        if self.gpu > 0:
            if not self.gpu_type:
                raise ValueError("GPU Cloud Run job spec requires gpu_type")
            cmd.extend([f"--gpu={self.gpu}", f"--gpu-type={self.gpu_type}"])
            if not self.gpu_zonal_redundancy:
                cmd.append("--no-gpu-zonal-redundancy")
        elif action == "update":
            cmd.append("--gpu=0")
        cmd.extend(
            [
                f"--task-timeout={self.task_timeout_s}s",
                f"--tasks={self.tasks}",
                f"--max-retries={self.max_retries}",
                "--command=",
                "--args=",
                f"--set-env-vars=^@^{'@'.join(env_parts)}",
                f"--labels={CLOUDRUN_SPEC_HASH_LABEL}={self.spec_hash}",
                "--clear-volumes",
                "--clear-volume-mounts",
            ]
        )
        for vol in self.volumes:
            cmd.append(vol.add_volume_flag())
            cmd.append(vol.add_volume_mount_flag())
        # Declarative Direct VPC contract: emit only explicitly configured `--network`/`--subnet`
        # flags (never empty `--network=` / `--subnet=`), ALWAYS emit `--vpc-egress` on update
        # (defaulting to `private-ranges-only`) so clearing `all-traffic` resets the live job,
        # and emit `--clear-network` on update when Direct VPC is omitted completely.
        if self.vpc_network is not None or self.vpc_subnet is not None:
            if self.vpc_network is not None:
                cmd.append(f"--network={self.vpc_network}")
            if self.vpc_subnet is not None:
                cmd.append(f"--subnet={self.vpc_subnet}")
            if action == "update":
                cmd.append(f"--vpc-egress={self.vpc_egress or 'private-ranges-only'}")
            elif self.vpc_egress is not None:
                cmd.append(f"--vpc-egress={self.vpc_egress}")
        elif action == "update":
            cmd.append("--clear-network")
        cmd.append("--quiet")
        return cmd

    def build_clear_network_args(
        self, *, gcloud_prefix: Sequence[str] = ("gcloud",)
    ) -> list[str]:
        """Build a pre-update `--clear-network` command (without stamping `spec_hash`)."""
        return [
            *gcloud_prefix,
            "beta",
            "run",
            "jobs",
            "update",
            self.job,
            "--project",
            self.project,
            "--region",
            self.region,
            "--clear-network",
            "--quiet",
        ]


def build_cloudrun_job_spec(
    target: CloudRunTargetSpec,
    platform: PlatformConfig,
    env_lock: EnvLock,
    *,
    env_name: str | None = None,
) -> CloudRunJobSpec:
    """Build the hardened 3-mount, zero-`/jit-cache` Cloud Run job spec from `platform.toml`."""
    if target.cpu is None:
        raise ValueError(
            f"Cloud Run target {target.name!r} must declare cpu in platform.toml to deploy"
        )
    if target.ram_mb <= 0:
        raise ValueError(
            f"Cloud Run target {target.name!r} must declare ram_mb > 0 in platform.toml to deploy"
        )
    if target.vram_mb > 0 and target.gpu_type is None:
        raise ValueError(
            f"Cloud Run target {target.name!r} declares vram_mb={target.vram_mb} "
            "but omits gpu_type in platform.toml"
        )
    if target.vram_mb == 0 and target.gpu_type is not None:
        raise ValueError(
            f"Cloud Run target {target.name!r} declares gpu_type={target.gpu_type!r} "
            "but vram_mb=0 in platform.toml"
        )
    for reserved_mount in ("/scratch", DEFAULT_CONTAINER_MODELS_ROOT):
        if _posix_paths_overlap(target.gcs_cas_mount, reserved_mount):
            raise ValueError(
                f"Cloud Run target {target.name!r} gcs_cas_mount={target.gcs_cas_mount!r} "
                f"overlaps reserved mount {reserved_mount!r}"
            )
    if _posix_paths_overlap(target.cas_prefix, target.weights_prefix):
        raise ValueError(
            f"Cloud Run target {target.name!r} cas_prefix={target.cas_prefix!r} "
            f"overlaps weights_prefix={target.weights_prefix!r}"
        )
    for protected in PROTECTED_BUCKET_PREFIXES:
        if _posix_paths_overlap(target.cas_prefix, protected):
            raise ValueError(
                f"Cloud Run target {target.name!r} cas_prefix={target.cas_prefix!r} "
                f"overlaps protected bucket prefix {protected!r}"
            )

    image = resolve_pinned_image_ref(platform, env_lock, env_name=env_name)
    max_local_cas_gb = max(1, (target.scratch_gb * 3) // 4)
    env_vars: dict[str, str] = {
        "MODELS_ROOT": DEFAULT_CONTAINER_MODELS_ROOT,
        "WORK_WEIGHTS_PREFIX": target.weights_prefix,
        "WORK_ROOT": "/scratch/work",
        "CAS_CACHE_DIR": DEFAULT_CONTAINER_CAS_DIR,
        "WORK_MAX_LOCAL_CAS_GB": str(max_local_cas_gb),
        "WORK_BACKING_CAS_DIR": target.gcs_cas_mount,
        "WORK_BACKING_GCS_BUCKET": target.bucket,
        "WORK_BACKING_GCS_PREFIX": target.cas_prefix,
        "POSE_SPILL_DIR": "/scratch/spill",
        "TMPDIR": "/scratch/tmp",
        "WARP_CACHE_PATH": "/scratch/warp",
        "TORCH_EXTENSIONS_DIR": "/scratch/torch_extensions",
        "CUDA_CACHE_PATH": "/scratch/nv-cache",
        "TRITON_CACHE_DIR": "/scratch/triton",
        "XDG_CACHE_HOME": "/scratch/xdg",
        "LD_LIBRARY_PATH": "/usr/local/nvidia/lib64",
        "NVIDIA_DRIVER_CAPABILITIES": "compute,utility,video",
    }
    if target.vram_mb > 0:
        env_vars["WORK_REQUIRE_CUDA"] = "1"

    volumes = (
        CloudRunVolumeSpec(
            name="scratch",
            volume_type="ephemeral-disk",
            mount_path="/scratch",
            size=f"{target.scratch_gb}Gi",
        ),
        CloudRunVolumeSpec(
            name="weights",
            volume_type="cloud-storage",
            mount_path=DEFAULT_CONTAINER_MODELS_ROOT,
            bucket=target.bucket,
            readonly=True,
            only_dir=target.weights_prefix,
            mount_options=READONLY_WEIGHTS_MOUNT_OPTIONS,
        ),
        CloudRunVolumeSpec(
            name="cas",
            volume_type="cloud-storage",
            mount_path=target.gcs_cas_mount,
            bucket=target.bucket,
            readonly=False,
            only_dir=target.cas_prefix,
        ),
    )

    return CloudRunJobSpec(
        project=target.project,
        region=target.region,
        job=target.job,
        bucket=target.bucket,
        image=image,
        cpu=target.cpu,
        memory=format_cloudrun_memory(target.ram_mb),
        gpu=1 if target.vram_mb > 0 else 0,
        gpu_type=target.gpu_type if target.vram_mb > 0 else None,
        gpu_zonal_redundancy=False,
        task_timeout_s=target.max_timeout_s,
        tasks=1,
        max_retries=0,
        env_vars=env_vars,
        volumes=volumes,
        vpc_network=target.vpc_network,
        vpc_subnet=target.vpc_subnet,
        vpc_egress=target.vpc_egress,
    )


def build_gcs_lifecycle_policy(
    target: CloudRunTargetSpec, *, staging_ttl_days: int = STAGING_TTL_DAYS
) -> dict[str, Any]:
    """Build GCS lifecycle policy: 30d Delete TTL on `staging/` (`weights/`/`telemetry/` safe)."""
    if (
        isinstance(staging_ttl_days, bool)
        or not isinstance(staging_ttl_days, int)
        or staging_ttl_days < 1
    ):
        raise ValueError(f"staging_ttl_days must be an integer >= 1, got {staging_ttl_days!r}")
    delete_prefix = "staging/"
    for protected in PROTECTED_BUCKET_PREFIXES:
        if _posix_paths_overlap(delete_prefix, protected):
            raise ValueError(
                f"Refusing GCS lifecycle policy: Delete prefix {delete_prefix!r} "
                f"overlaps protected prefix {protected!r}"
            )
    if _posix_paths_overlap(target.weights_prefix, delete_prefix):
        raise ValueError(
            f"Refusing GCS lifecycle policy: weights_prefix={target.weights_prefix!r} "
            f"overlaps TTL-expired {delete_prefix!r} prefix"
        )
    if _posix_paths_overlap(target.telemetry_prefix, delete_prefix):
        raise ValueError(
            f"Refusing GCS lifecycle policy: telemetry_prefix={target.telemetry_prefix!r} "
            f"overlaps TTL-expired {delete_prefix!r} prefix"
        )
    return {
        "lifecycle": {
            "rule": [
                {
                    "action": {"type": "Delete"},
                    "condition": {"age": staging_ttl_days, "matchesPrefix": [delete_prefix]},
                }
            ]
        }
    }


def _is_run_job_not_found(
    stderr: str,
    *,
    project: str = "",
    region: str = "",
    job: str = "",
) -> bool:
    sanitized = stderr
    for ident in sorted({s for s in (project, region, job) if s}, key=len, reverse=True):
        sanitized = re.sub(
            rf"(?<![A-Za-z0-9._-]){re.escape(ident)}(?![A-Za-z0-9._-])",
            "<id>",
            sanitized,
            flags=re.IGNORECASE,
        )
    if _RUN_JOB_INFRA_ERR_RE.search(sanitized):
        return False
    return bool(_RUN_JOB_NOT_FOUND_RE.search(sanitized))


class CloudRunDeployTransport(Protocol):
    """Injectable transport boundary for Cloud Run Job provisioning & GCS lifecycle updates."""

    def describe_job_spec_hash(self, target: CloudRunTargetSpec) -> tuple[bool, str | None]: ...
    def upsert_job(self, spec: CloudRunJobSpec, *, exists: bool) -> None: ...
    def apply_bucket_lifecycle(
        self, target: CloudRunTargetSpec, policy: Mapping[str, Any]
    ) -> None: ...


def _extract_live_vpc_fields(payload: Mapping[str, Any]) -> tuple[bool, bool]:
    """Return `(has_network, has_subnet)` from a Cloud Run `jobs describe --format=json` payload."""
    has_network = False
    has_subnet = False

    def _scan_interfaces(raw_list: Any) -> None:
        nonlocal has_network, has_subnet
        if not isinstance(raw_list, list):
            return
        for item in raw_list:
            if not isinstance(item, Mapping):
                continue
            if item.get("network"):
                has_network = True
            if item.get("subnetwork") or item.get("subnet"):
                has_subnet = True

    # Knative v1 format returned by `gcloud run jobs describe --format=json`.
    spec = payload.get("spec")
    template = spec.get("template") if isinstance(spec, Mapping) else None
    t_meta = template.get("metadata") if isinstance(template, Mapping) else None
    annotations = t_meta.get("annotations") if isinstance(t_meta, Mapping) else None
    if isinstance(annotations, Mapping):
        raw_ni = annotations.get("run.googleapis.com/network-interfaces")
        if isinstance(raw_ni, str) and raw_ni.strip():
            _scan_interfaces(json.loads(raw_ni))
        elif isinstance(raw_ni, list):
            _scan_interfaces(raw_ni)

    # Cloud Run Admin v2 format (`template.template.vpcAccess.networkInterfaces`).
    v2_outer = payload.get("template")
    v2_inner = v2_outer.get("template") if isinstance(v2_outer, Mapping) else None
    vpc_access = v2_inner.get("vpcAccess") if isinstance(v2_inner, Mapping) else None
    if isinstance(vpc_access, Mapping):
        _scan_interfaces(vpc_access.get("networkInterfaces"))

    return has_network, has_subnet


def _needs_clear_network_before_update(
    spec: CloudRunJobSpec, live_vpc: tuple[bool, bool] | None
) -> bool:
    """Return True iff updating `spec` requires `--clear-network` first to drop stale VPC fields."""
    if spec.vpc_network is None and spec.vpc_subnet is None:
        return False
    if spec.vpc_network is not None and spec.vpc_subnet is not None:
        return False
    if live_vpc is None:
        return True
    live_has_network, live_has_subnet = live_vpc
    if spec.vpc_subnet is None and live_has_subnet:
        return True
    if spec.vpc_network is None and live_has_network:
        return True
    return False


class GcloudRunDeployTransport:
    """Direct `gcloud beta run jobs` + `gcloud storage buckets update` reconciler transport."""

    def __init__(
        self,
        *,
        gcloud_prefix: Sequence[str] | None = None,
        uses_wsl: bool | None = None,
    ) -> None:
        self._prefix = tuple(gcloud_prefix) if gcloud_prefix is not None else None
        self._uses_wsl: bool | None = (
            (False if gcloud_prefix is not None else None) if uses_wsl is None else uses_wsl
        )
        self._vpc_lock = threading.Lock()
        self._described_vpc: dict[_JobKey, tuple[bool, bool]] = {}

    def _cmd_base(self) -> tuple[tuple[str, ...], bool]:
        if self._prefix is None:
            resolved_prefix, resolved_wsl = resolve_gcloud_command()
            self._prefix = resolved_prefix
            if self._uses_wsl is None:
                self._uses_wsl = resolved_wsl
        return self._prefix, bool(self._uses_wsl)

    def describe_job_spec_hash(self, target: CloudRunTargetSpec) -> tuple[bool, str | None]:
        prefix, _ = self._cmd_base()
        job_key: _JobKey = (target.project, target.region, target.job)
        proc = subprocess.run(
            [
                *prefix,
                "run",
                "jobs",
                "describe",
                target.job,
                "--project",
                target.project,
                "--region",
                target.region,
                "--format=json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            if _is_run_job_not_found(
                proc.stderr, project=target.project, region=target.region, job=target.job
            ):
                with self._vpc_lock:
                    self._described_vpc.pop(job_key, None)
                return False, None
            raise RuntimeError(
                f"gcloud run jobs describe failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        payload = json.loads(proc.stdout) or {}
        if isinstance(payload, Mapping):
            live_vpc = _extract_live_vpc_fields(payload)
            with self._vpc_lock:
                self._described_vpc[job_key] = live_vpc
        labels = (payload.get("metadata") or {}).get("labels") or payload.get("labels") or {}
        raw_hash = labels.get(CLOUDRUN_SPEC_HASH_LABEL) if isinstance(labels, Mapping) else None
        return True, (str(raw_hash) if raw_hash else None)

    def upsert_job(self, spec: CloudRunJobSpec, *, exists: bool) -> None:
        prefix, _ = self._cmd_base()
        job_key: _JobKey = (spec.project, spec.region, spec.job)
        action: Literal["create", "update"] = "update" if exists else "create"
        if exists:
            with self._vpc_lock:
                live_vpc = self._described_vpc.get(job_key)
            if _needs_clear_network_before_update(spec, live_vpc):
                clear_cmd = spec.build_clear_network_args(gcloud_prefix=prefix)
                clear_proc = subprocess.run(clear_cmd, capture_output=True, text=True, check=False)
                if clear_proc.returncode != 0:
                    raise RuntimeError(
                        f"gcloud beta run jobs update --clear-network failed "
                        f"({clear_proc.returncode}): {clear_proc.stderr.strip()}"
                    )
                with self._vpc_lock:
                    self._described_vpc[job_key] = (False, False)
        cmd = spec.build_gcloud_args(action, gcloud_prefix=prefix)
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"gcloud beta run jobs {action} failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        with self._vpc_lock:
            self._described_vpc[job_key] = (
                spec.vpc_network is not None,
                spec.vpc_subnet is not None,
            )

    def apply_bucket_lifecycle(
        self, target: CloudRunTargetSpec, policy: Mapping[str, Any]
    ) -> None:
        prefix, uses_wsl = self._cmd_base()
        with tempfile.TemporaryDirectory(prefix="work_gcs_lifecycle_") as td:
            policy_file = Path(td) / "lifecycle.json"
            policy_file.write_text(
                json.dumps(dict(policy), indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            cli_path = _win_to_wsl_path(policy_file.resolve()) if uses_wsl else str(policy_file)
            cmd = [
                *prefix,
                "storage",
                "buckets",
                "update",
                f"gs://{target.bucket}",
                "--project",
                target.project,
                f"--lifecycle-file={cli_path}",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"gcloud storage buckets update lifecycle failed ({proc.returncode}): "
                    f"{proc.stderr.strip()}"
                )


@dataclass(frozen=True)
class CloudRunDeployResult:
    target_name: str
    job: str
    spec_hash: str
    action: Literal["cached", "up-to-date", "created", "updated", "dry-run"]
    lifecycle_applied: bool
    command: tuple[str, ...] = ()
    lifecycle_policy: dict[str, Any] | None = None


def reconcile_cloudrun_job(
    target: CloudRunTargetSpec,
    platform: PlatformConfig,
    env_lock: EnvLock,
    *,
    env_name: str | None = None,
    transport: CloudRunDeployTransport | None = None,
    dry_run: bool = False,
    apply_lifecycle: bool = False,
    staging_ttl_days: int = STAGING_TTL_DAYS,
    use_cache: bool = True,
    cache: dict[_JobKey, _CacheEntry] | None = None,
    stderr: TextIO | None = None,
) -> CloudRunDeployResult:
    """Idempotently reconcile a Cloud Run Job (and optional GCS lifecycle) from `platform.toml`."""
    spec = build_cloudrun_job_spec(target, platform, env_lock, env_name=env_name)
    policy = (
        build_gcs_lifecycle_policy(target, staging_ttl_days=staging_ttl_days)
        if apply_lifecycle
        else None
    )

    if dry_run:
        return CloudRunDeployResult(
            target_name=target.name,
            job=spec.job,
            spec_hash=spec.spec_hash,
            action="dry-run",
            lifecycle_applied=False,
            command=tuple(spec.build_gcloud_args("create")),
            lifecycle_policy=policy,
        )

    eff_transport = transport if transport is not None else GcloudRunDeployTransport()
    job_key: _JobKey = (spec.project, spec.region, spec.job)

    if use_cache:
        with _RECONCILE_CACHE_LOCK:
            if cache is not None:
                bucket_cache = cache
            elif isinstance(eff_transport, GcloudRunDeployTransport):
                bucket_cache = _GCLOUD_RECONCILE_CACHE
            else:
                bucket_cache = _PROCESS_RECONCILE_CACHE.get(eff_transport, {})
            cached = bucket_cache.get(job_key)
        if (
            cached is not None
            and cached[0] == spec.spec_hash
            and (not apply_lifecycle or cached[1])
        ):
            return CloudRunDeployResult(
                target_name=target.name,
                job=spec.job,
                spec_hash=spec.spec_hash,
                action="cached",
                lifecycle_applied=False,
            )

    exists, deployed_hash = eff_transport.describe_job_spec_hash(target)
    action: Literal["up-to-date", "created", "updated"]
    if exists and deployed_hash == spec.spec_hash:
        action = "up-to-date"
    else:
        if stderr is not None:
            verb = "Updating" if exists else "Creating"
            stderr.write(
                f"[work deploy] {verb} Cloud Run job {spec.job} ({target.name}) "
                f"hash={spec.spec_hash} (was {deployed_hash or 'none'})\n"
            )
            stderr.flush()
        eff_transport.upsert_job(spec, exists=exists)
        action = "updated" if exists else "created"

    lifecycle_applied = False
    if apply_lifecycle and policy is not None:
        eff_transport.apply_bucket_lifecycle(target, policy)
        lifecycle_applied = True

    with _RECONCILE_CACHE_LOCK:
        if cache is not None:
            write_cache = cache
        elif isinstance(eff_transport, GcloudRunDeployTransport):
            write_cache = _GCLOUD_RECONCILE_CACHE
        else:
            write_cache = _PROCESS_RECONCILE_CACHE.setdefault(eff_transport, {})
        prev = write_cache.get(job_key)
        prev_lc = prev[1] if (prev is not None and prev[0] == spec.spec_hash) else False
        write_cache[job_key] = (spec.spec_hash, prev_lc or lifecycle_applied)

    return CloudRunDeployResult(
        target_name=target.name,
        job=spec.job,
        spec_hash=spec.spec_hash,
        action=action,
        lifecycle_applied=lifecycle_applied,
        lifecycle_policy=policy,
    )


# ---------------------------------------------------------------------------
# 3. Remote Cloud Run Infrastructure Self-Test (`work smoke --target <cloudrun>`)
# ---------------------------------------------------------------------------


def run_container_infra_checks(
    *,
    nonce: str,
    expected_vram_mb: int = 0,
    expected_scratch_gb: int = 46,
    scratch_root: Path | None = None,
    weights_root: Path | None = None,
    backing_cas_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    torch_module: Any | None = None,
) -> dict[str, Any]:
    """Verify CUDA + VRAM, `/scratch` free space & POSIX dir rename, `/weights`, and `/gcs/cas`."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    if not nonce or not _NONCE_RE.match(nonce):
        raise ValueError(f"Invalid smoke nonce: {nonce!r}")

    # 1. Live CUDA init + VRAM check (when vram_mb > 0).
    cuda_report: dict[str, Any]
    if expected_vram_mb > 0:
        if torch_module is None:
            try:
                torch_mod: Any = importlib.import_module("torch")
            except ImportError as exc:
                raise RuntimeError(
                    f"Smoke CUDA check failed: PyTorch not importable: {exc}"
                ) from exc
        else:
            torch_mod = torch_module
        dev_count, dev_name = verify_cuda_available(torch_module=torch_mod)
        probe_tensor = torch_mod.zeros(1, device="cuda:0")
        torch_mod.cuda.synchronize(0)
        del probe_tensor
        free_bytes, total_bytes = torch_mod.cuda.mem_get_info(0)
        total_vram_mb = int(total_bytes) // (1024 * 1024)
        free_vram_mb = int(free_bytes) // (1024 * 1024)
        if total_vram_mb < expected_vram_mb:
            raise RuntimeError(
                f"Smoke VRAM check failed: GPU {dev_name!r} reports {total_vram_mb} MiB total, "
                f"below declared target vram_mb={expected_vram_mb} MiB"
            )
        if free_vram_mb <= 0:
            raise RuntimeError(
                f"Smoke VRAM check failed: GPU {dev_name!r} reports {free_vram_mb} MiB free"
            )
        cuda_report = {
            "checked": True,
            "device_count": dev_count,
            "device_name": dev_name,
            "total_vram_mb": total_vram_mb,
            "free_vram_mb": free_vram_mb,
        }
    else:
        cuda_report = {"checked": False}

    # 2. /scratch free space + real POSIX os.rename() of a populated directory in cache dirs.
    if scratch_root is not None:
        eff_scratch = Path(scratch_root)
    elif work_root_raw := eff_env.get("WORK_ROOT", "").strip():
        eff_scratch = Path(work_root_raw).parent
    else:
        eff_scratch = Path("/scratch")
    if not eff_scratch.is_dir():
        raise RuntimeError(f"Smoke /scratch check failed: directory does not exist: {eff_scratch}")
    usage = shutil.disk_usage(eff_scratch)
    if usage.free <= 0:
        raise RuntimeError(
            f"Smoke /scratch free space check failed at {eff_scratch}: 0 bytes free"
        )
    if expected_scratch_gb > 0:
        min_total_bytes = expected_scratch_gb * (1000**3)
        if usage.total < min_total_bytes:
            raise RuntimeError(
                f"Smoke /scratch total capacity check failed at {eff_scratch}: "
                f"{usage.total / (1024**3):.2f} GiB total < declared {expected_scratch_gb} GB "
                f"({min_total_bytes} bytes)"
            )

    rename_checked: dict[str, str] = {}
    for var in SMOKE_RENAME_ENV_VARS:
        raw_dir = eff_env.get(var, "").strip()
        if not raw_dir:
            raise RuntimeError(f"Smoke POSIX rename check failed: env var {var} is not set")
        base_dir = Path(raw_dir)
        base_dir.mkdir(parents=True, exist_ok=True)
        src_dir = base_dir / f".work_smoke_src_{nonce}_{var.lower()}"
        dst_dir = base_dir / f".work_smoke_dst_{nonce}_{var.lower()}"
        try:
            nested = src_dir / "nested"
            nested.mkdir(parents=True, exist_ok=True)
            (nested / "probe.bin").write_bytes(b"posix-dir-rename-ok")
            os.rename(src_dir, dst_dir)
            if (
                src_dir.exists()
                or (dst_dir / "nested" / "probe.bin").read_bytes() != b"posix-dir-rename-ok"
            ):
                raise RuntimeError(
                    f"Populated directory rename verification failed in {var}={base_dir}"
                )
            rename_checked[var] = str(base_dir)
        except OSError as exc:
            raise RuntimeError(
                f"Smoke POSIX populated-directory os.rename() failed in {var}={base_dir}: {exc}"
            ) from exc
        finally:
            safe_rmtree(src_dir)
            safe_rmtree(dst_dir)

    # 3. /weights readability + /gcs/cas write-once blob round-trip.
    raw_weights = eff_env.get("MODELS_ROOT", DEFAULT_CONTAINER_MODELS_ROOT).strip()
    eff_weights = (
        Path(weights_root)
        if weights_root is not None
        else Path(raw_weights or DEFAULT_CONTAINER_MODELS_ROOT)
    )
    if not eff_weights.is_dir():
        raise RuntimeError(f"Smoke /weights check failed: directory does not exist: {eff_weights}")
    try:
        weights_entries = len(list(eff_weights.iterdir()))
    except OSError as exc:
        raise RuntimeError(
            f"Smoke /weights readability check failed at {eff_weights}: {exc}"
        ) from exc

    raw_backing = eff_env.get("WORK_BACKING_CAS_DIR", DEFAULT_CONTAINER_BACKING_CAS_DIR).strip()
    eff_backing = (
        Path(backing_cas_dir)
        if backing_cas_dir is not None
        else Path(raw_backing or DEFAULT_CONTAINER_BACKING_CAS_DIR)
    )
    if not eff_backing.is_dir():
        raise RuntimeError(
            f"Smoke /gcs/cas check failed: backing CAS directory does not exist: {eff_backing}"
        )
    probe_dir = eff_backing / "runs" / f"smoke_{nonce}"
    probe_file = probe_dir / "write_once_probe.bin"
    payload = f"work-smoke-write-once:{nonce}".encode()
    expected_digest = sha256_bytes(payload)
    try:
        if not _write_once_bytes(probe_file, payload):
            raise RuntimeError(f"Smoke write-once probe already existed at {probe_file}")
        try:
            fd = os.open(str(probe_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            pass
        else:
            os.close(fd)
            raise RuntimeError(
                f"Smoke kernel/FUSE O_EXCL guard failed: duplicate create succeeded at {probe_file}"
            )
        if _write_once_bytes(probe_file, b"forbidden-overwrite"):
            raise RuntimeError(f"Smoke write-once O_EXCL guard failed at {probe_file}")
        if sha256_bytes(probe_file.read_bytes()) != expected_digest:
            raise RuntimeError(f"Smoke write-once readback checksum mismatch at {probe_file}")
    except OSError as exc:
        raise RuntimeError(
            f"Smoke /gcs/cas write-once round-trip failed at {eff_backing}: {exc}"
        ) from exc
    finally:
        _unlink_force(probe_file)
        try:
            probe_dir.rmdir()
        except OSError:
            pass

    return {
        "kind": "work_cloudrun_smoke/v1",
        "nonce": nonce,
        "cuda": cuda_report,
        "scratch": {
            "root": str(eff_scratch),
            "total_bytes": usage.total,
            "free_bytes": usage.free,
            "total_gb": round(usage.total / (1024**3), 2),
            "free_gb": round(usage.free / (1024**3), 2),
            "rename_dirs": rename_checked,
        },
        "weights": {"root": str(eff_weights), "entries": weights_entries},
        "backing_cas": {"root": str(eff_backing), "write_once_digest": expected_digest},
    }


@stage(register=False)
def cloudrun_infra_smoke(
    *,
    nonce: str,
    expected_vram_mb: int = 0,
    expected_scratch_gb: int = 46,
) -> File[None]:
    """Built-in Cloud Run container self-test stage invoked by `work smoke --target <cloudrun>`."""
    report = run_container_infra_checks(
        nonce=nonce,
        expected_vram_mb=expected_vram_mb,
        expected_scratch_gb=expected_scratch_gb,
    )
    out_path = output_dir() / "smoke_report.json"
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return File.from_path(out_path)


class _SmokeOutputItem(Protocol):
    @property
    def ref(self) -> ArtifactRef: ...


class _SmokeRunResult(Protocol):
    @property
    def outputs(self) -> Sequence[_SmokeOutputItem]: ...


class _SmokeOutcome(Protocol):
    @property
    def execution_name(self) -> str: ...
    @property
    def result(self) -> _SmokeRunResult: ...


_OutcomeT = TypeVar("_OutcomeT", bound=_SmokeOutcome, covariant=True)


class _SmokeCasClient(Protocol):
    def get_bytes(self, digest: str) -> bytes: ...


class _SmokeExecutor(Protocol[_OutcomeT]):
    @property
    def target(self) -> CloudRunTargetSpec: ...
    @property
    def cas_client(self) -> _SmokeCasClient: ...

    def execute_target(
        self,
        target_ref: str,
        target_obj: Stage[Any, Any] | Workflow[Any, Any],
        call_kwargs: Mapping[str, Any],
        *,
        budget_usd: Decimal | None = None,
        skip_cache_check: bool = False,
    ) -> _OutcomeT: ...


def run_cloudrun_smoke(
    cr_ex: _SmokeExecutor[_OutcomeT],
    *,
    budget_usd: Decimal,
    nonce: str | None = None,
) -> tuple[_OutcomeT, dict[str, Any]]:
    """Dispatch the live Cloud Run container self-test through `CloudRunPushExecutor`."""
    eff_nonce = nonce if nonce is not None else uuid.uuid4().hex
    outcome = cr_ex.execute_target(
        CLOUDRUN_SMOKE_TARGET_REF,
        cloudrun_infra_smoke,
        {
            "nonce": eff_nonce,
            "expected_vram_mb": cr_ex.target.vram_mb,
            "expected_scratch_gb": cr_ex.target.scratch_gb,
        },
        budget_usd=budget_usd,
        skip_cache_check=True,
    )
    if not outcome.result.outputs:
        raise RuntimeError(
            f"Cloud Run smoke execution {outcome.execution_name} produced no smoke_report.json"
        )
    raw_report = cr_ex.cas_client.get_bytes(outcome.result.outputs[0].ref.digest)
    report = json.loads(raw_report.decode("utf-8"))
    if not isinstance(report, dict) or report.get("nonce") != eff_nonce:
        raise RuntimeError(f"Cloud Run smoke report invalid or nonce mismatch: {report!r}")
    return outcome, report
