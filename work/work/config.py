"""Configuration loaders for `client.toml`, `platform.toml`, and `env.lock.json`.

Design invariant: `write_env_lock()` updates ONLY `env.lock.json` and NEVER mutates
human-edited `platform.toml`.
"""

from __future__ import annotations

import json
import os
import time
import tomllib
import uuid
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from .hashing import canonical_json, sha256_bytes
from .types import EgressPolicy, validate_digest


@dataclass(frozen=True)
class ClientConfig:
    """Per-machine client configuration (`~/.config/work/client.toml`)."""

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
    """Logical execution environment declared under `[envs.<name>]` in `platform.toml`."""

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
    """Guardrails for narrow per-stage `--dirty` code overlays."""

    respect_gitignore: bool = True
    max_dirty_bundle_mb: int = 25


@dataclass(frozen=True)
class PlatformConfig:
    """Repository execution and caching policy (`platform.toml`)."""

    project_name: str
    default_env: str
    default_max_cost_usd: Decimal = Decimal("0.00")
    envs: dict[str, EnvSpec] = field(default_factory=dict)
    stage_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    dirty: DirtyConfig = field(default_factory=DirtyConfig)
    jit_cache_prefix: str = "jit-cache"

    def env_for(self, name: str | None = None) -> EnvSpec:
        key = name or self.default_env
        if key not in self.envs:
            raise KeyError(f"Unknown env {key!r} in platform.toml (known: {sorted(self.envs)})")
        return self.envs[key]


@dataclass(frozen=True)
class EnvLockEntry:
    """Machine-updated pinned digest and compatibility key for one environment."""

    env_name: str
    image_digest: str
    env_compat_key: str
    base_abi: str
    uv_lock_slice_hash: str
    cache_epoch: int = 1
    image_revision: str = ""
    updated_ts: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "image_digest": self.image_digest,
            "image_revision": self.image_revision,
            "env_compat_key": self.env_compat_key,
            "base_abi": self.base_abi,
            "uv_lock_slice_hash": self.uv_lock_slice_hash,
            "cache_epoch": self.cache_epoch,
            "updated_ts": self.updated_ts,
        }

    @classmethod
    def from_dict(cls, env_name: str, data: dict[str, Any]) -> EnvLockEntry:
        return cls(
            env_name=env_name,
            image_digest=str(data["image_digest"]),
            image_revision=str(data.get("image_revision", "")),
            env_compat_key=str(data["env_compat_key"]),
            base_abi=str(data.get("base_abi", "")),
            uv_lock_slice_hash=str(data.get("uv_lock_slice_hash", "")),
            cache_epoch=int(data.get("cache_epoch", 1)),
            updated_ts=int(data.get("updated_ts", 0)),
        )


@dataclass(frozen=True)
class EnvLock:
    """Collection of machine-pinned environments from `env.lock.json`."""

    envs: dict[str, EnvLockEntry] = field(default_factory=dict)

    def get(self, env_name: str) -> EnvLockEntry | None:
        return self.envs.get(env_name)


def default_client_config_path() -> Path:
    return Path.home() / ".config" / "work" / "client.toml"


def load_client_config(path: Path | None = None) -> ClientConfig:
    """Load `client.toml`, returning safe local defaults if the file does not exist."""
    cfg_path = path if path is not None else default_client_config_path()
    if not cfg_path.is_file():
        return ClientConfig()
    raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    cas_raw = raw.get("local_cas_dir")
    cred_raw = raw.get("credential")
    return ClientConfig(
        control_plane=str(raw.get("control_plane", "")),
        cas_url=str(raw.get("cas_url", "")),
        registry=str(raw.get("registry", "")),
        local_cas_dir=Path(str(cas_raw)).expanduser()
        if cas_raw
        else (Path.home() / ".cache" / "work-cas"),
        credential=Path(str(cred_raw)).expanduser() if cred_raw else None,
        identity_hex=str(raw.get("identity_hex", "")),
    )


def load_platform_config(path: Path) -> PlatformConfig:
    """Parse repository `platform.toml`."""
    raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    proj = raw.get("project", {})
    envs_raw = raw.get("envs", {})
    envs: dict[str, EnvSpec] = {}
    for env_name, spec in envs_raw.items():
        egress_raw = str(spec.get("egress", "none"))
        egress: Literal["none", "allowed"] = "allowed" if egress_raw == "allowed" else "none"
        roots_raw = spec.get("code_roots", [])
        envs[str(env_name)] = EnvSpec(
            name=str(env_name),
            image=str(spec.get("image", "")),
            base_abi=str(spec.get("base_abi", "")),
            uv_lock_group=str(spec.get("uv_lock_group", "")),
            cache_epoch=int(spec.get("cache_epoch", 1)),
            egress=egress,
            python=str(spec.get("python", "/opt/venv/bin/python")),
            code_roots=tuple(str(r) for r in roots_raw),
        )
    dirty_raw = raw.get("dirty", {})
    dirty = DirtyConfig(
        respect_gitignore=bool(dirty_raw.get("respect_gitignore", True)),
        max_dirty_bundle_mb=int(dirty_raw.get("max_dirty_bundle_mb", 25)),
    )
    if dirty.max_dirty_bundle_mb < 1:
        raise ValueError("dirty.max_dirty_bundle_mb must be >= 1")
    stages_raw = raw.get("stages", {})
    stage_overrides = {str(k): dict(v) for k, v in stages_raw.items()}
    cache_raw = raw.get("cache", {})
    return PlatformConfig(
        project_name=str(proj.get("name", Path(path).parent.name)),
        default_env=str(proj.get("default_env", next(iter(envs), "default"))),
        default_max_cost_usd=Decimal(str(proj.get("default_max_cost_usd", "0.00"))),
        envs=envs,
        stage_overrides=stage_overrides,
        dirty=dirty,
        jit_cache_prefix=str(cache_raw.get("jit_cache_prefix", "jit-cache")),
    )


def compute_env_compat_key(
    base_abi: str,
    uv_lock_slice_hash: str,
    cache_epoch: int = 1,
) -> str:
    """Compute canonical `env_compat_key` from `(base_abi, uv_lock_slice_hash, cache_epoch)`."""
    payload = {
        "base_abi": base_abi,
        "uv_lock_slice_hash": uv_lock_slice_hash,
        "cache_epoch": int(cache_epoch),
    }
    return sha256_bytes(canonical_json(payload).encode("utf-8"))


def hash_uv_lock_slice(uv_lock_path: Path | None, group: str = "") -> str:
    """Hash Linux/platform-independent package versions from `uv.lock` (stable across OSes)."""
    if uv_lock_path is None or not Path(uv_lock_path).is_file():
        return sha256_bytes(f"no-uv-lock:{group}".encode())
    raw = tomllib.loads(Path(uv_lock_path).read_text(encoding="utf-8"))
    packages_raw = raw.get("package", [])
    normalized: list[dict[str, Any]] = []
    for pkg in packages_raw:
        if not isinstance(pkg, dict):
            continue
        wheels = [
            {"url": w.get("url", ""), "hash": w.get("hash", "")}
            for w in pkg.get("wheels", [])
            if isinstance(w, dict)
            and (
                "linux" in str(w.get("url", "")).lower()
                or "none-any" in str(w.get("url", "")).lower()
            )
        ]
        normalized.append(
            {
                "name": str(pkg.get("name", "")),
                "version": str(pkg.get("version", "")),
                "wheels": sorted(wheels, key=lambda item: (item["url"], item["hash"])),
            }
        )
    normalized.sort(key=lambda item: (item["name"], item["version"]))
    return sha256_bytes(canonical_json({"group": group, "packages": normalized}).encode("utf-8"))


def load_env_lock(path: Path) -> EnvLock:
    """Load `env.lock.json` if present, else return an empty `EnvLock`."""
    lock_path = Path(path)
    if not lock_path.is_file():
        return EnvLock()
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    envs_raw = raw.get("envs", raw) if isinstance(raw, dict) else {}
    entries: dict[str, EnvLockEntry] = {}
    for name, item in envs_raw.items():
        if isinstance(item, dict) and "image_digest" in item:
            entries[str(name)] = EnvLockEntry.from_dict(str(name), item)
    return EnvLock(envs=entries)


def write_env_lock(
    lock_path: Path,
    env_name: str,
    *,
    image_digest: str,
    base_abi: str,
    uv_lock_slice_hash: str,
    cache_epoch: int = 1,
    image_revision: str = "",
) -> EnvLock:
    """Atomically write/update `env.lock.json` without touching `platform.toml`."""
    validate_digest(image_digest)
    existing = load_env_lock(lock_path)
    compat_key = compute_env_compat_key(base_abi, uv_lock_slice_hash, cache_epoch)
    entry = EnvLockEntry(
        env_name=env_name,
        image_digest=image_digest,
        image_revision=image_revision,
        env_compat_key=compat_key,
        base_abi=base_abi,
        uv_lock_slice_hash=uv_lock_slice_hash,
        cache_epoch=cache_epoch,
        updated_ts=int(time.time() * 1000),
    )
    updated_envs = dict(existing.envs)
    updated_envs[env_name] = entry
    payload = {
        "kind": "env_lock/v0",
        "envs": {k: updated_envs[k].to_dict() for k in sorted(updated_envs.keys())},
    }
    dest = Path(lock_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    try:
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return EnvLock(envs=updated_envs)
