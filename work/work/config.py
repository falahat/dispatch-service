"""Configuration loaders for `client.toml`, `platform.toml`, and `env.lock.json`."""

from __future__ import annotations

import dataclasses
import json
import math
import os
import re
import time
import tomllib
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from .hashing import canonical_json, sha256_bytes
from .io import check_manifest_relpath
from .types import EgressPolicy, validate_digest

TargetTier = Literal["cloud", "lan", "local"]
RoutingPolicy = Literal["cheapest", "fastest"]
VpcEgressMode = Literal["private-ranges-only", "all-traffic"]

_TARGET_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_GCP_IDENT_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")
_VPC_NETWORK_PATH_RE = re.compile(
    r"\Aprojects/[a-z0-9][a-z0-9._-]{0,127}/global/networks/[a-z0-9][a-z0-9._-]{0,127}\Z"
)
_VPC_SUBNET_PATH_RE = re.compile(
    r"\Aprojects/[a-z0-9][a-z0-9._-]{0,127}/regions/[a-z0-9][a-z0-9._-]{0,127}"
    r"/subnetworks/[a-z0-9][a-z0-9._-]{0,127}\Z"
)
_GCS_PREFIX_SEG_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")
_MOUNT_PATH_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z")
_GIT_REV_RE = re.compile(r"\A[0-9a-fA-F]{7,64}\Z")


def validate_git_revision(revision: str) -> str:
    """Validate a git commit OID (`7..64` hex chars; empty allowed) and normalize lowercase."""
    if revision == "":
        return ""
    if not isinstance(revision, str) or not _GIT_REV_RE.match(revision):
        raise ValueError(
            f"Invalid git revision {revision!r}; expected 7-64 hex commit OID"
        )
    return revision.lower()


def git_revision_matches(head_sha: str, image_revision: str) -> bool:
    """Return True if full `head_sha` matches a full or abbreviated hex `image_revision`."""
    rev = validate_git_revision(image_revision)
    if not rev:
        return True
    head = head_sha.strip().lower()
    if not head or len(rev) > len(head):
        return False
    return head.startswith(rev)


def _validate_gcp_ident(field_name: str, value: str) -> str:
    if not isinstance(value, str) or not _GCP_IDENT_RE.match(value):
        raise ValueError(f"Invalid Cloud Run target {field_name}: {value!r}")
    return value


def _validate_vpc_config(
    owner: str,
    vpc_network: str | None,
    vpc_subnet: str | None,
    vpc_egress: str | None,
) -> tuple[str | None, str | None, VpcEgressMode | None]:
    """Strictly validate Direct VPC fields (short names or Shared VPC resource paths)."""
    if vpc_network is not None:
        if not isinstance(vpc_network, str) or not (
            _GCP_IDENT_RE.match(vpc_network) or _VPC_NETWORK_PATH_RE.match(vpc_network)
        ):
            raise ValueError(f"Invalid {owner} vpc_network: {vpc_network!r}")
    if vpc_subnet is not None:
        if not isinstance(vpc_subnet, str) or not (
            _GCP_IDENT_RE.match(vpc_subnet) or _VPC_SUBNET_PATH_RE.match(vpc_subnet)
        ):
            raise ValueError(f"Invalid {owner} vpc_subnet: {vpc_subnet!r}")
    egress_typed: VpcEgressMode | None = None
    if vpc_egress is not None:
        if not isinstance(vpc_egress, str) or vpc_egress not in (
            "private-ranges-only",
            "all-traffic",
        ):
            raise ValueError(
                f"Invalid {owner} vpc_egress: {vpc_egress!r}; "
                "expected 'private-ranges-only' or 'all-traffic'"
            )
        egress_typed = (
            "all-traffic" if vpc_egress == "all-traffic" else "private-ranges-only"
        )
    if egress_typed is not None and vpc_network is None and vpc_subnet is None:
        raise ValueError(
            f"{owner} sets vpc_egress={egress_typed!r} without vpc_network or vpc_subnet"
        )
    return vpc_network, vpc_subnet, egress_typed


def _validate_gcs_prefix(field_name: str, prefix: str) -> str:
    if not isinstance(prefix, str):
        raise ValueError(f"Invalid Cloud Run {field_name}: {prefix!r}")
    cleaned = prefix.strip().strip("/")
    if (
        not cleaned
        or "\\" in cleaned
        or "//" in cleaned
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned)
        or any(
            seg in (".", "..") or not _GCS_PREFIX_SEG_RE.match(seg)
            for seg in cleaned.split("/")
        )
    ):
        raise ValueError(f"Invalid Cloud Run {field_name}: {prefix!r}")
    return cleaned


def _validate_cas_prefix(prefix: str) -> str:
    return _validate_gcs_prefix("cas_prefix", prefix)


def _validate_mount_path(mount: str) -> str:
    if (
        not isinstance(mount, str)
        or not _MOUNT_PATH_RE.fullmatch(mount)
        or mount.endswith("/")
        or "//" in mount
        or any(seg in (".", "..") for seg in mount.split("/")[1:])
    ):
        raise ValueError(f"Invalid Cloud Run gcs_cas_mount: {mount!r}")
    return mount


@dataclass(frozen=True)
class ClientConfig:
    registry: str = ""
    local_cas_dir: Path = field(default_factory=lambda: Path.home() / ".cache" / "work-cas")
    identity_hex: str = ""

    @property
    def local_ac_db(self) -> Path:
        return self.local_cas_dir / "ac.sqlite3"


def env_lockfiles(paths: object) -> tuple[str, ...]:
    if not isinstance(paths, list | tuple):
        raise ValueError("Expected an array of project-relative lockfile paths")
    for path in paths:
        if Path(check_manifest_relpath(path)).as_posix() != path or ":" in path or path == ".":
            raise ValueError(f"Expected a project-relative lockfile path: {path!r}")
    return tuple(paths)


@dataclass(frozen=True)
class EnvSpec:
    name: str
    image: str
    base_abi: str
    uv_lock_group: str = ""
    cache_epoch: int = 1
    egress: EgressPolicy = "none"
    python: str = "/opt/venv/bin/python"
    code_roots: tuple[str, ...] = ()
    lockfiles: tuple[str, ...] = ()


@dataclass(frozen=True)
class DirtyConfig:
    respect_gitignore: bool = True
    max_dirty_bundle_mb: int = 25


@dataclass(frozen=True)
class CloudRunTargetSpec:
    name: str
    project: str
    region: str
    job: str
    bucket: str
    kind: Literal["cloudrun"] = "cloudrun"
    cas_prefix: str = "staging/cas"
    telemetry_prefix: str = "telemetry/runs"
    weights_prefix: str = "weights"
    cpu: int | None = None
    gpu_type: str | None = None
    scratch_gb: int = 46
    vram_mb: int = 0
    ram_mb: int = 0
    egress: EgressPolicy = "none"
    cost_usd_per_hour: Decimal = Decimal("0.00")
    max_timeout_s: int = 10800
    gcs_cas_mount: str = "/gcs/cas"
    gcs_bandwidth_mb_s: float | None = None
    cold_start_s: float | None = None
    vpc_network: str | None = None
    vpc_subnet: str | None = None
    vpc_egress: VpcEgressMode | None = None

    def __post_init__(self) -> None:
        if not _TARGET_NAME_RE.match(self.name) or self.name in ("auto", "local"):
            raise ValueError(f"Invalid target name: {self.name!r}")
        if self.kind != "cloudrun":
            raise ValueError(f"Unsupported target kind for {self.name!r}: {self.kind!r}")
        _validate_gcp_ident("project", self.project)
        _validate_gcp_ident("region", self.region)
        _validate_gcp_ident("job", self.job)
        _validate_gcp_ident("bucket", self.bucket)
        object.__setattr__(self, "cas_prefix", _validate_gcs_prefix("cas_prefix", self.cas_prefix))
        object.__setattr__(
            self,
            "telemetry_prefix",
            _validate_gcs_prefix("telemetry_prefix", self.telemetry_prefix),
        )
        object.__setattr__(
            self, "weights_prefix", _validate_gcs_prefix("weights_prefix", self.weights_prefix)
        )
        object.__setattr__(self, "gcs_cas_mount", _validate_mount_path(self.gcs_cas_mount))
        if self.cpu is not None:
            if isinstance(self.cpu, bool) or not isinstance(self.cpu, int) or self.cpu < 1:
                raise ValueError(f"cpu must be an integer >= 1, got {self.cpu!r}")
        if self.gpu_type is not None:
            if not isinstance(self.gpu_type, str):
                raise ValueError(f"Invalid Cloud Run target gpu_type: {self.gpu_type!r}")
            cleaned_gpu = self.gpu_type.strip()
            if not cleaned_gpu:
                object.__setattr__(self, "gpu_type", None)
            else:
                _validate_gcp_ident("gpu_type", cleaned_gpu)
                object.__setattr__(self, "gpu_type", cleaned_gpu)
        if (
            isinstance(self.scratch_gb, bool)
            or not isinstance(self.scratch_gb, int)
            or not (1 <= self.scratch_gb <= 100)
        ):
            raise ValueError(f"scratch_gb must be an integer in 1..100, got {self.scratch_gb!r}")
        if self.vram_mb < 0 or self.ram_mb < 0:
            raise ValueError(f"Negative hardware bounds in CloudRunTargetSpec: {self}")
        if self.gpu_type is not None and self.vram_mb <= 0:
            raise ValueError(
                f"Cloud Run target {self.name!r} sets gpu_type={self.gpu_type!r} "
                f"but vram_mb={self.vram_mb}; GPU targets must declare vram_mb > 0"
            )
        if self.cost_usd_per_hour.is_nan() or self.cost_usd_per_hour.is_infinite():
            raise ValueError(f"Non-finite cost_usd_per_hour in CloudRunTargetSpec: {self}")
        if self.cost_usd_per_hour < Decimal("0"):
            raise ValueError(f"Negative cost_usd_per_hour in CloudRunTargetSpec: {self}")
        if self.max_timeout_s < 60:
            raise ValueError(f"max_timeout_s must be >= 60, got {self.max_timeout_s}")
        if self.gcs_bandwidth_mb_s is not None:
            if (
                isinstance(self.gcs_bandwidth_mb_s, bool)
                or not isinstance(self.gcs_bandwidth_mb_s, int | float)
                or not math.isfinite(float(self.gcs_bandwidth_mb_s))
                or float(self.gcs_bandwidth_mb_s) <= 0.0
            ):
                raise ValueError(
                    "gcs_bandwidth_mb_s must be a finite number > 0 or None, "
                    f"got {self.gcs_bandwidth_mb_s!r}"
                )
            object.__setattr__(self, "gcs_bandwidth_mb_s", float(self.gcs_bandwidth_mb_s))
        if self.cold_start_s is not None:
            if (
                isinstance(self.cold_start_s, bool)
                or not isinstance(self.cold_start_s, int | float)
                or not math.isfinite(float(self.cold_start_s))
                or float(self.cold_start_s) < 0.0
            ):
                raise ValueError(
                    f"cold_start_s must be a finite number >= 0 or None, got {self.cold_start_s!r}"
                )
            object.__setattr__(self, "cold_start_s", float(self.cold_start_s))
        _validate_vpc_config(
            f"Cloud Run target {self.name!r}",
            self.vpc_network,
            self.vpc_subnet,
            self.vpc_egress,
        )


@dataclass(frozen=True)
class PlatformConfig:
    project_name: str
    default_env: str
    default_max_cost_usd: Decimal = Decimal("0.00")
    envs: dict[str, EnvSpec] = field(default_factory=dict)
    stage_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    dirty: DirtyConfig = field(default_factory=DirtyConfig)
    jit_cache_prefix: str = "jit-cache"
    targets: dict[str, CloudRunTargetSpec] = field(default_factory=dict)
    default_policy: RoutingPolicy = "cheapest"
    source_path: Path | None = field(default=None, repr=False, compare=False)

    def config_sources(self, lock: EnvLock | None) -> tuple[Path, ...]:
        return tuple(p for p in (self.source_path, lock.source_path if lock else None) if p)

    def __post_init__(self) -> None:
        if self.default_policy not in ("cheapest", "fastest"):
            raise ValueError(
                f"Invalid default_policy {self.default_policy!r}; "
                "expected 'cheapest' or 'fastest'"
            )

    def env_for(self, name: str | None = None) -> EnvSpec:
        key = name or self.default_env
        if key not in self.envs:
            raise KeyError(f"Unknown env {key!r} in platform.toml (known: {sorted(self.envs)})")
        return self.envs[key]

    def target_for(self, name: str) -> CloudRunTargetSpec:
        if name not in self.targets:
            raise KeyError(
                f"Unknown target {name!r} in platform.toml (known: {sorted(self.targets)})"
            )
        return self.targets[name]


@dataclass(frozen=True)
class EnvLockEntry:
    env_name: str
    image_digest: str
    env_compat_key: str
    base_abi: str
    uv_lock_slice_hash: str
    cache_epoch: int = 1
    image_revision: str = ""
    updated_ts: int = 0
    image_ref: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "image_revision", validate_git_revision(self.image_revision))

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d.pop("env_name", None)
        return d

    @classmethod
    def from_dict(cls, env_name: str, d: dict[str, Any]) -> EnvLockEntry:
        return cls(
            env_name, str(d["image_digest"]), str(d["env_compat_key"]),
            str(d.get("base_abi", "")), str(d.get("uv_lock_slice_hash", "")),
            int(d.get("cache_epoch", 1)), str(d.get("image_revision", "")),
            int(d.get("updated_ts", 0)), str(d.get("image_ref", "")),
        )


@dataclass(frozen=True)
class EnvLock:
    envs: dict[str, EnvLockEntry] = field(default_factory=dict)
    source_path: Path | None = field(default=None, repr=False, compare=False)

    def get(self, env_name: str) -> EnvLockEntry | None:
        return self.envs.get(env_name)


def load_client_config(path: Path | None = None) -> ClientConfig:
    cfg_path = path if path is not None else (Path.home() / ".config" / "work" / "client.toml")
    if not cfg_path.is_file():
        return ClientConfig()
    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    cas_raw = raw.get("local_cas_dir")
    return ClientConfig(
        registry=str(raw.get("registry", "")),
        local_cas_dir=(
            Path(str(cas_raw)).expanduser() if cas_raw else (Path.home() / ".cache" / "work-cas")
        ),
        identity_hex=str(raw.get("identity_hex", "")),
    )


def load_platform_config(path: Path) -> PlatformConfig:
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    if "burst" in raw:
        raise ValueError(
            "Legacy [burst.*] pull-lane configuration has been removed; "
            "declare push targets under [targets.<name>] with kind = 'cloudrun'."
        )
    proj, dirty_raw = raw.get("project", {}), raw.get("dirty", {})
    envs = {
        str(k): EnvSpec(
            str(k), str(s.get("image", "")), str(s.get("base_abi", "")),
            str(s.get("uv_lock_group", "")), int(s.get("cache_epoch", 1)),
            "allowed" if str(s.get("egress", "none")) == "allowed" else "none",
            str(s.get("python", "/opt/venv/bin/python")),
            tuple(str(r) for r in s.get("code_roots", [])),
            env_lockfiles(s.get("lockfiles", ())),
        )
        for k, s in raw.get("envs", {}).items()
    }
    dirty = DirtyConfig(
        bool(dirty_raw.get("respect_gitignore", True)),
        int(dirty_raw.get("max_dirty_bundle_mb", 25)),
    )
    if dirty.max_dirty_bundle_mb < 1:
        raise ValueError("dirty.max_dirty_bundle_mb must be >= 1")
    targets: dict[str, CloudRunTargetSpec] = {}
    for k, t in raw.get("targets", {}).items():
        if not isinstance(t, dict):
            raise ValueError(f"[targets.{k}] must be a TOML table")
        kind = str(t.get("kind", ""))
        if kind != "cloudrun":
            raise ValueError(f"[targets.{k}] has unsupported kind={kind!r}; expected 'cloudrun'")
        if "est_wall_s" in t:
            raise ValueError(
                f"[targets.{k}] declares removed 'est_wall_s'; remove static duration "
                "placeholders (empirical telemetry or hard timeout ceiling is used instead)."
            )
        name = str(k)
        raw_cpu = t.get("cpu")
        if raw_cpu is not None and (isinstance(raw_cpu, bool) or not isinstance(raw_cpu, int)):
            raise ValueError(f"[targets.{name}] cpu must be an integer, got {raw_cpu!r}")
        raw_gpu_type = t.get("gpu_type")
        if raw_gpu_type is not None and not isinstance(raw_gpu_type, str):
            raise ValueError(f"[targets.{name}] gpu_type must be a string, got {raw_gpu_type!r}")
        raw_scratch = t.get("scratch_gb", 46)
        if isinstance(raw_scratch, bool) or not isinstance(raw_scratch, int):
            raise ValueError(
                f"[targets.{name}] scratch_gb must be an integer, got {raw_scratch!r}"
            )
        raw_weights = t.get("weights_prefix", "weights")
        if not isinstance(raw_weights, str):
            raise ValueError(
                f"[targets.{name}] weights_prefix must be a string, got {raw_weights!r}"
            )
        raw_gcs_bw = t.get("gcs_bandwidth_mb_s")
        if raw_gcs_bw is not None and (
            isinstance(raw_gcs_bw, bool) or not isinstance(raw_gcs_bw, int | float)
        ):
            raise ValueError(
                f"[targets.{name}] gcs_bandwidth_mb_s must be a number, got {raw_gcs_bw!r}"
            )
        raw_cold_s = t.get("cold_start_s")
        if raw_cold_s is not None and (
            isinstance(raw_cold_s, bool) or not isinstance(raw_cold_s, int | float)
        ):
            raise ValueError(
                f"[targets.{name}] cold_start_s must be a number, got {raw_cold_s!r}"
            )
        raw_vpc_net = t.get("vpc_network")
        if raw_vpc_net is not None and not isinstance(raw_vpc_net, str):
            raise ValueError(
                f"[targets.{name}] vpc_network must be a string, got {raw_vpc_net!r}"
            )
        raw_vpc_sub = t.get("vpc_subnet")
        if raw_vpc_sub is not None and not isinstance(raw_vpc_sub, str):
            raise ValueError(
                f"[targets.{name}] vpc_subnet must be a string, got {raw_vpc_sub!r}"
            )
        raw_vpc_eg = t.get("vpc_egress")
        if raw_vpc_eg is not None and not isinstance(raw_vpc_eg, str):
            raise ValueError(
                f"[targets.{name}] vpc_egress must be a string, got {raw_vpc_eg!r}"
            )
        _, _, vpc_eg_typed = _validate_vpc_config(
            f"[targets.{name}]", raw_vpc_net, raw_vpc_sub, raw_vpc_eg
        )
        targets[name] = CloudRunTargetSpec(
            name=name,
            kind="cloudrun",
            project=str(t.get("project", "")),
            region=str(t.get("region", "")),
            job=str(t.get("job", "")),
            bucket=str(t.get("bucket", "")),
            cas_prefix=str(t.get("cas_prefix", "staging/cas")),
            telemetry_prefix=str(t.get("telemetry_prefix", "telemetry/runs")),
            weights_prefix=raw_weights,
            cpu=raw_cpu,
            gpu_type=raw_gpu_type,
            scratch_gb=raw_scratch,
            vram_mb=int(t.get("vram_mb", 0)),
            ram_mb=int(t.get("ram_mb", 0)),
            egress="allowed" if str(t.get("egress", "none")) == "allowed" else "none",
            cost_usd_per_hour=Decimal(str(t.get("cost_usd_per_hour", "0.00"))),
            max_timeout_s=int(t.get("max_timeout_s", 10800)),
            gcs_cas_mount=str(t.get("gcs_cas_mount", "/gcs/cas")),
            gcs_bandwidth_mb_s=float(raw_gcs_bw) if raw_gcs_bw is not None else None,
            cold_start_s=float(raw_cold_s) if raw_cold_s is not None else None,
            vpc_network=raw_vpc_net,
            vpc_subnet=raw_vpc_sub,
            vpc_egress=vpc_eg_typed,
        )
    raw_policy = proj.get("default_policy", "cheapest")
    if not isinstance(raw_policy, str) or raw_policy not in ("cheapest", "fastest"):
        raise ValueError(
            f"Invalid [project].default_policy {raw_policy!r}; expected 'cheapest' or 'fastest'"
        )
    default_policy: RoutingPolicy = "fastest" if raw_policy == "fastest" else "cheapest"
    return PlatformConfig(
        str(proj.get("name", Path(path).parent.name)),
        str(proj.get("default_env", next(iter(envs), "default"))),
        Decimal(str(proj.get("default_max_cost_usd", "0.00"))),
        envs,
        {str(k): dict(v) for k, v in raw.get("stages", {}).items()},
        dirty,
        str(raw.get("cache", {}).get("jit_cache_prefix", "jit-cache")),
        targets,
        default_policy=default_policy, source_path=path.resolve(),
    )


def compute_env_compat_key(base_abi: str, uv_lock_slice_hash: str, cache_epoch: int = 1) -> str:
    payload = {
        "base_abi": base_abi,
        "uv_lock_slice_hash": uv_lock_slice_hash,
        "cache_epoch": int(cache_epoch),
    }
    return sha256_bytes(canonical_json(payload).encode("utf-8"))


def hash_uv_lock_slice(uv_lock_path: Path | None, group: str = "") -> str:
    if uv_lock_path is None or not Path(uv_lock_path).is_file():
        return sha256_bytes(f"no-uv-lock:{group}".encode())
    raw = tomllib.loads(Path(uv_lock_path).read_text(encoding="utf-8"))
    pkgs: list[dict[str, Any]] = [
        {
            "name": str(pkg.get("name", "")),
            "version": str(pkg.get("version", "")),
            "wheels": sorted(
                (
                    {"url": str(w.get("url", "")), "hash": str(w.get("hash", ""))}
                    for w in pkg.get("wheels", [])
                    if isinstance(w, dict)
                    and any(t in str(w.get("url", "")).lower() for t in ("linux", "none-any"))
                ),
                key=lambda i: (i["url"], i["hash"]),
            ),
        }
        for pkg in raw.get("package", [])
        if isinstance(pkg, dict)
    ]
    pkgs.sort(key=lambda i: (str(i["name"]), str(i["version"])))
    return sha256_bytes(canonical_json({"group": group, "packages": pkgs}).encode("utf-8"))


def hash_lockfiles(paths: Sequence[Path], group: str = "") -> str:
    """Deterministically hash one or more pip/text lockfiles (order- & CRLF-independent)."""
    if not paths:
        raise ValueError("hash_lockfiles requires at least one lockfile path")
    entries: list[dict[str, str]] = []
    for raw_p in paths:
        p = Path(raw_p)
        if not p.is_file():
            raise FileNotFoundError(f"Lockfile not found: {p}")
        norm = p.read_bytes().replace(b"\r\n", b"\n")
        entries.append({"name": p.name, "sha256": sha256_bytes(norm)})
    entries.sort(key=lambda e: (e["name"], e["sha256"]))
    return sha256_bytes(canonical_json({"group": group, "lockfiles": entries}).encode("utf-8"))


def load_env_lock(path: Path) -> EnvLock:
    if not (lock_path := Path(path)).is_file():
        return EnvLock()
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    envs_raw = raw.get("envs", raw) if isinstance(raw, dict) else {}
    return EnvLock(
        {
            str(k): EnvLockEntry.from_dict(str(k), v)
            for k, v in envs_raw.items()
            if isinstance(v, dict) and "image_digest" in v
        },
        source_path=lock_path.resolve(),
    )


def write_env_lock(
    lock_path: Path,
    env_name: str,
    *,
    image_digest: str,
    base_abi: str,
    uv_lock_slice_hash: str,
    cache_epoch: int = 1,
    image_revision: str = "",
    image_ref: str | None = None,
) -> EnvLock:
    """Atomically write/update `env.lock.json` without touching `platform.toml`."""
    validate_digest(image_digest)
    updated = dict(load_env_lock(lock_path).envs)
    existing = updated.get(env_name)
    if image_ref is not None:
        resolved_ref = image_ref
    elif existing is not None and existing.image_ref:
        resolved_ref = f"{existing.image_ref.split('@', 1)[0]}@{image_digest}"
    else:
        resolved_ref = ""
    updated[env_name] = EnvLockEntry(
        env_name, image_digest,
        compute_env_compat_key(base_abi, uv_lock_slice_hash, cache_epoch),
        base_abi, uv_lock_slice_hash, cache_epoch, image_revision,
        int(time.time() * 1000), resolved_ref,
    )
    payload = {"kind": "env_lock/v0", "envs": {k: updated[k].to_dict() for k in sorted(updated)}}
    dest = Path(lock_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    try:
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return EnvLock(updated, dest.resolve())
