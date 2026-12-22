"""Configuration loaders for `client.toml`, `platform.toml`, and `env.lock.json`."""

from __future__ import annotations

import dataclasses
import json
import os
import time
import tomllib
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from .hashing import canonical_json, sha256_bytes
from .types import EgressPolicy, validate_digest

TargetTier = Literal["cloud", "lan", "local"]


@dataclass(frozen=True)
class ClientConfig:
    control_plane: str = ""
    cas_url: str = ""
    registry: str = ""
    local_cas_dir: Path = field(default_factory=lambda: Path.home() / ".cache" / "work-cas")
    credential: Path | None = None
    identity_hex: str = ""

    @property
    def local_ac_db(self) -> Path:
        return self.local_cas_dir / "ac.sqlite3"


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


@dataclass(frozen=True)
class DirtyConfig:
    respect_gitignore: bool = True
    max_dirty_bundle_mb: int = 25


@dataclass(frozen=True)
class BurstLaneSpec:
    lane: str
    node: str = ""
    tier: TargetTier = "cloud"
    vram_mb: int = 0
    ram_mb: int = 0
    egress: EgressPolicy = "none"
    cost_usd_per_hour: Decimal = Decimal("0.00")
    est_wall_s: float = 300.0
    min_cost_estimate_usd: Decimal = Decimal("0.01")

    def __post_init__(self) -> None:
        if not self.lane.strip():
            raise ValueError("BurstLaneSpec.lane must be non-empty")
        if not self.node:
            object.__setattr__(self, "node", self.lane)
        if self.vram_mb < 0 or self.ram_mb < 0 or self.est_wall_s < 0.0:
            raise ValueError(f"Negative bounds in BurstLaneSpec: {self}")
        if self.cost_usd_per_hour < Decimal("0") or self.min_cost_estimate_usd < Decimal("0"):
            raise ValueError(f"Negative cost in BurstLaneSpec: {self}")


@dataclass(frozen=True)
class PlatformConfig:
    project_name: str
    default_env: str
    default_max_cost_usd: Decimal = Decimal("0.00")
    envs: dict[str, EnvSpec] = field(default_factory=dict)
    stage_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    dirty: DirtyConfig = field(default_factory=DirtyConfig)
    jit_cache_prefix: str = "jit-cache"
    burst_lanes: dict[str, BurstLaneSpec] = field(default_factory=dict)

    def env_for(self, name: str | None = None) -> EnvSpec:
        key = name or self.default_env
        if key not in self.envs:
            raise KeyError(f"Unknown env {key!r} in platform.toml (known: {sorted(self.envs)})")
        return self.envs[key]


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

    def get(self, env_name: str) -> EnvLockEntry | None:
        return self.envs.get(env_name)


def load_client_config(path: Path | None = None) -> ClientConfig:
    cfg_path = path if path is not None else (Path.home() / ".config" / "work" / "client.toml")
    if not cfg_path.is_file():
        return ClientConfig()
    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    cas_raw, cred_raw = raw.get("local_cas_dir"), raw.get("credential")
    return ClientConfig(
        str(raw.get("control_plane", "")), str(raw.get("cas_url", "")),
        str(raw.get("registry", "")),
        Path(str(cas_raw)).expanduser() if cas_raw else (Path.home() / ".cache" / "work-cas"),
        Path(str(cred_raw)).expanduser() if cred_raw else None,
        str(raw.get("identity_hex", "")),
    )


def load_platform_config(path: Path) -> PlatformConfig:
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    proj, dirty_raw = raw.get("project", {}), raw.get("dirty", {})
    envs = {
        str(k): EnvSpec(
            str(k), str(s.get("image", "")), str(s.get("base_abi", "")),
            str(s.get("uv_lock_group", "")), int(s.get("cache_epoch", 1)),
            "allowed" if str(s.get("egress", "none")) == "allowed" else "none",
            str(s.get("python", "/opt/venv/bin/python")),
            tuple(str(r) for r in s.get("code_roots", [])),
        )
        for k, s in raw.get("envs", {}).items()
    }
    dirty = DirtyConfig(
        bool(dirty_raw.get("respect_gitignore", True)),
        int(dirty_raw.get("max_dirty_bundle_mb", 25)),
    )
    if dirty.max_dirty_bundle_mb < 1:
        raise ValueError("dirty.max_dirty_bundle_mb must be >= 1")
    burst_lanes: dict[str, BurstLaneSpec] = {}
    for k, b in raw.get("burst", {}).items():
        if not isinstance(b, dict):
            continue
        lane_name = str(b.get("lane", k))
        t_raw = str(b.get("tier", "cloud"))
        tier: TargetTier = "local" if t_raw == "local" else ("lan" if t_raw == "lan" else "cloud")
        burst_lanes[lane_name] = BurstLaneSpec(
            lane=lane_name,
            node=str(b.get("node", lane_name)),
            tier=tier,
            vram_mb=int(b.get("vram_mb", 0)),
            ram_mb=int(b.get("ram_mb", 0)),
            egress="allowed" if str(b.get("egress", "none")) == "allowed" else "none",
            cost_usd_per_hour=Decimal(str(b.get("cost_usd_per_hour", "0.00"))),
            est_wall_s=float(b.get("est_wall_s", 300.0)),
            min_cost_estimate_usd=Decimal(str(b.get("min_cost_estimate_usd", "0.01"))),
        )
    return PlatformConfig(
        str(proj.get("name", Path(path).parent.name)),
        str(proj.get("default_env", next(iter(envs), "default"))),
        Decimal(str(proj.get("default_max_cost_usd", "0.00"))),
        envs,
        {str(k): dict(v) for k, v in raw.get("stages", {}).items()},
        dirty,
        str(raw.get("cache", {}).get("jit_cache_prefix", "jit-cache")),
        burst_lanes,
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
    pkgs = sorted(
        (
            {
                "name": str(pkg.get("name", "")),
                "version": str(pkg.get("version", "")),
                "wheels": sorted(
                    (
                        {"url": w.get("url", ""), "hash": w.get("hash", "")}
                        for w in pkg.get("wheels", [])
                        if isinstance(w, dict)
                        and any(t in str(w.get("url", "")).lower() for t in ("linux", "none-any"))
                    ),
                    key=lambda i: (i["url"], i["hash"]),
                ),
            }
            for pkg in raw.get("package", [])
            if isinstance(pkg, dict)
        ),
        key=lambda i: (i["name"], i["version"]),
    )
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
        }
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
    return EnvLock(updated)
