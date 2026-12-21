"""Model lockfile parsing and checksum-verified syncing (`models.lock.json`).

Weights live in permanent non-LRU storage (never baked into Docker and never evicted by
bazel-remote LRU). `sync_models` verifies existing blobs and manifest directories by
SHA-256 and atomically swaps newly fetched weights only after verification succeeds.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .hashing import canonical_json, sha256_bytes, sha256_file
from .store import safe_rmtree
from .types import ArtifactKind, IntegrityError, ModelRef, validate_digest


@dataclass(frozen=True)
class ModelLockEntry:
    """Single pinned weight entry from `models.lock.json`."""

    name: str
    digest: str
    size_bytes: int
    kind: ArtifactKind
    mount_path: str
    source: str

    def __post_init__(self) -> None:
        validate_digest(self.digest)
        if self.size_bytes < 0:
            raise ValueError(f"size_bytes must be >= 0 for model {self.name!r}")
        _validate_mount_path(self.mount_path)


ModelFetcher = Callable[[ModelLockEntry, Path], None]


def _validate_mount_path(mount_path: str) -> str:
    if (
        not mount_path
        or mount_path.startswith("/")
        or "\\" in mount_path
        or ".." in mount_path.split("/")
    ):
        raise ValueError(f"Unsafe model mount_path: {mount_path!r}")
    return mount_path


def hash_manifest_dir(root: Path) -> str:
    """Compute canonical `manifest/v0` SHA-256 digest of a directory tree (rejecting symlinks)."""
    entries: list[dict[str, Any]] = []

    def _scan(cur: Path, prefix: str) -> None:
        with os.scandir(cur) as listing:
            children = sorted(listing, key=lambda e: e.name)
        for item in children:
            if item.is_symlink():
                raise ValueError(f"Symlink not allowed in model manifest dir: {item.path}")
            rel = f"{prefix}{item.name}"
            if item.is_dir(follow_symlinks=False):
                _scan(Path(item.path), f"{rel}/")
            elif item.is_file(follow_symlinks=False):
                fp = Path(item.path)
                entries.append(
                    {"path": rel, "address": sha256_file(fp), "size": fp.stat().st_size}
                )
            else:
                raise ValueError(f"Non-regular file not allowed in model manifest dir: {item.path}")

    _scan(Path(root), "")
    entries.sort(key=lambda e: str(e["path"]))
    return sha256_bytes(canonical_json({"kind": "manifest/v0", "entries": entries}).encode("utf-8"))


def load_models_lock(path: Path) -> dict[str, ModelLockEntry]:
    """Load `models.lock.json` into a `{name: ModelLockEntry}` mapping."""
    lock_path = Path(path)
    if not lock_path.is_file():
        return {}
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    entries: dict[str, ModelLockEntry] = {}
    for name, item in raw.items():
        if not isinstance(item, dict):
            continue
        kind_raw = str(item.get("kind", "blob"))
        kind: ArtifactKind = "manifest" if kind_raw == "manifest" else "blob"
        entries[str(name)] = ModelLockEntry(
            name=str(name),
            digest=str(item["digest"]),
            size_bytes=int(item.get("size_bytes", 0)),
            kind=kind,
            mount_path=str(item["mount_path"]),
            source=str(item.get("source", "")),
        )
    return entries


def resolve_model_ref(
    ref: ModelRef,
    lock: Mapping[str, ModelLockEntry],
    *,
    models_root: Path | None = None,
) -> ModelRef:
    """Populate `digest`, `mount_path`, and optional `_local_path` on a `ModelRef`."""
    entry = lock.get(ref.name)
    if entry is None:
        if ref._local_path is not None and ref._local_path.exists():
            digest = ref.digest or (
                hash_manifest_dir(ref._local_path)
                if ref._local_path.is_dir()
                else sha256_file(ref._local_path)
            )
            return ModelRef(
                name=ref.name,
                digest=digest,
                mount_path=ref.mount_path or ref._local_path.name,
                _local_path=ref._local_path,
            )
        return ref
    local = ref._local_path
    if local is None and models_root is not None:
        cand = Path(models_root) / entry.mount_path
        if cand.exists():
            local = cand
    return ModelRef(
        name=ref.name,
        digest=entry.digest,
        mount_path=entry.mount_path,
        _local_path=local,
    )


def _fetch_hf(entry: ModelLockEntry, dest: Path) -> None:
    spec = entry.source[5:]
    repo_and_file, _, rev = spec.partition("@")
    parts = [p for p in repo_and_file.split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Invalid hf:// source for {entry.name!r}: {entry.source!r}")
    repo_id = f"{parts[0]}/{parts[1]}"
    subpath = "/".join(parts[2:]) if len(parts) > 2 else ""

    stage_dir = Path(tempfile.mkdtemp(prefix=".hf_stage_", dir=dest.parent))
    try:
        cmd = ["hf", "download", "--local-dir", str(stage_dir)]
        if rev:
            cmd.extend(["--revision", rev])
        cmd.extend(["--", repo_id])
        if subpath:
            cmd.append(subpath)
        subprocess.run(cmd, check=True)
        if entry.kind == "manifest":
            src_dir = (stage_dir / subpath) if subpath else stage_dir
            if dest.exists():
                safe_rmtree(dest)
            shutil.move(str(src_dir), str(dest))
        else:
            if subpath:
                downloaded = stage_dir / subpath
            else:
                files = [p for p in sorted(stage_dir.rglob("*")) if p.is_file()]
                if len(files) != 1:
                    raise IntegrityError(
                        f"hf:// blob source for {entry.name!r} expected 1 file, found {len(files)}"
                    )
                downloaded = files[0]
            os.replace(downloaded, dest)
    finally:
        safe_rmtree(stage_dir)


def _default_fetch(entry: ModelLockEntry, dest: Path) -> None:
    src = entry.source
    dest.parent.mkdir(parents=True, exist_ok=True)
    if src.startswith("hf://"):
        _fetch_hf(entry, dest)
        return
    if src.startswith(("gcs://", "gs://")):
        gs_uri = "gs://" + src.split("://", 1)[1]
        cmd = ["gcloud", "storage", "cp"]
        if entry.kind == "manifest":
            cmd.append("-r")
        cmd.extend(["--", gs_uri, str(dest)])
        subprocess.run(cmd, check=True)
        return
    if src.startswith(("http://", "https://")):
        if entry.kind == "manifest":
            raise ValueError(f"HTTP single-file source cannot fetch manifest model {entry.name!r}")
        subprocess.run(["curl", "-fSL", "-o", str(dest), "--", src], check=True)
        return
    if src.startswith("gh://"):
        if entry.kind == "manifest":
            raise ValueError(f"gh:// single-file source cannot fetch manifest model {entry.name!r}")
        url = f"https://github.com/{src[5:]}"
        subprocess.run(["curl", "-fSL", "-o", str(dest), "--", url], check=True)
        return
    raise ValueError(f"Unsupported model source scheme for {entry.name!r}: {src!r}")


def sync_models(
    lock_path: Path,
    dest_dir: Path,
    *,
    names: Sequence[str] | None = None,
    fetcher: ModelFetcher | None = None,
) -> dict[str, Path]:
    """Verify existing weights by SHA-256 and fetch missing ones with atomic verified swap."""
    entries = load_models_lock(lock_path)
    selected = list(names) if names is not None else sorted(entries.keys())
    root = Path(dest_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    fetch_fn = fetcher if fetcher is not None else _default_fetch
    synced: dict[str, Path] = {}

    for name in selected:
        if name not in entries:
            raise KeyError(f"Model {name!r} not found in {lock_path}")
        entry = entries[name]
        target = (root / entry.mount_path).resolve()
        if os.path.commonpath([str(root), str(target)]) != str(root):
            raise ValueError(f"Model mount_path escapes dest_dir: {entry.mount_path!r}")

        if entry.kind == "manifest":
            if target.is_dir() and hash_manifest_dir(target) == entry.digest:
                synced[name] = target
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_dir = target.with_name(f".{target.name}.sync.{os.getpid()}.{uuid.uuid4().hex}")
            tmp_dir.mkdir(parents=True, exist_ok=True)
            try:
                fetch_fn(entry, tmp_dir)
                if not tmp_dir.is_dir():
                    raise IntegrityError(f"Fetcher did not write expected dir for {name!r}")
                actual = hash_manifest_dir(tmp_dir)
                if actual != entry.digest:
                    raise IntegrityError(
                        f"Model {name!r} manifest mismatch: expected {entry.digest}, got {actual}"
                    )
                if target.exists():
                    safe_rmtree(target)
                os.replace(tmp_dir, target)
                synced[name] = target
            finally:
                safe_rmtree(tmp_dir)
        else:
            if target.is_file() and sha256_file(target) == entry.digest:
                synced[name] = target
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.sync.{os.getpid()}.{uuid.uuid4().hex}")
            try:
                fetch_fn(entry, tmp)
                if not tmp.is_file():
                    raise IntegrityError(f"Fetcher did not write expected file for {name!r}")
                actual = sha256_file(tmp)
                if actual != entry.digest:
                    raise IntegrityError(
                        f"Model {name!r} checksum mismatch: expected {entry.digest}, got {actual}"
                    )
                os.replace(tmp, target)
                synced[name] = target
            finally:
                tmp.unlink(missing_ok=True)

    return synced
