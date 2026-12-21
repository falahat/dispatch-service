"""Model lockfile parsing and checksum-verified syncing (`models.lock.json`).

Weights live in permanent non-LRU storage (never baked into Docker and never evicted by
bazel-remote LRU). `sync_models` verifies existing files by SHA-256 and atomically swaps
newly fetched weights only after checksum verification succeeds.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .hashing import sha256_file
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
            digest = ref.digest or sha256_file(ref._local_path)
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


def _default_fetch(entry: ModelLockEntry, dest: Path) -> None:
    src = entry.source
    dest.parent.mkdir(parents=True, exist_ok=True)
    if src.startswith("hf://"):
        spec = src[5:]
        repo, _, rev = spec.partition("@")
        cmd = ["hf", "download", repo, "--local-dir", str(dest.parent)]
        if rev:
            cmd.extend(["--revision", rev])
    elif src.startswith(("gcs://", "gs://")):
        gs_uri = "gs://" + src.split("://", 1)[1]
        cmd = ["gcloud", "storage", "cp", gs_uri, str(dest)]
    elif src.startswith(("http://", "https://")):
        cmd = ["curl", "-fSL", "-o", str(dest), src]
    elif src.startswith("gh://"):
        cmd = ["curl", "-fSL", "-o", str(dest), f"https://github.com/{src[5:]}"]
    else:
        raise ValueError(f"Unsupported model source scheme for {entry.name!r}: {src!r}")
    subprocess.run(cmd, check=True)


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
        if target.is_file() and sha256_file(target) == entry.digest:
            synced[name] = target
            continue

        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.sync.{os.getpid()}")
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
