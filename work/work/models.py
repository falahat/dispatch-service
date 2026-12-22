"""Model lockfile parsing and checksum-verified syncing (`models.lock.json`)."""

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

from .hashing import canonical_json, sha256_bytes, sha256_file
from .io import walk_regular_files
from .store import safe_rmtree
from .types import ArtifactKind, IntegrityError, ModelRef, validate_digest


@dataclass(frozen=True)
class ModelLockEntry:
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
        mp = self.mount_path
        if (
            not mp
            or len(mp.encode("utf-8")) > 512
            or mp.startswith("/")
            or mp.endswith("/")
            or "//" in mp
            or "\\" in mp
            or any(ord(c) < 0x20 for c in mp)
            or any(seg in (".", "..") for seg in mp.split("/"))
        ):
            raise ValueError(f"Unsafe model mount_path: {mp!r}")


ModelFetcher = Callable[[ModelLockEntry, Path], None]


def hash_manifest_dir(root: Path) -> str:
    entries = [
        {"path": rel, "address": sha256_file(fp), "size": fp.stat().st_size}
        for rel, fp in walk_regular_files(Path(root))
    ]
    return sha256_bytes(canonical_json({"kind": "manifest/v0", "entries": entries}).encode("utf-8"))


def load_models_lock(path: Path) -> dict[str, ModelLockEntry]:
    if not (lock_path := Path(path)).is_file():
        return {}
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    return {
        str(k): ModelLockEntry(
            str(k), str(v["digest"]), int(v.get("size_bytes", 0)),
            "manifest" if str(v.get("kind", "blob")) == "manifest" else "blob",
            str(v["mount_path"]), str(v.get("source", "")),
        )
        for k, v in raw.items()
        if isinstance(v, dict)
    }


def resolve_model_ref(
    ref: ModelRef, lock: Mapping[str, ModelLockEntry], *, models_root: Path | None = None
) -> ModelRef:
    if (entry := lock.get(ref.name)) is None:
        if ref._local_path is not None and ref._local_path.exists():
            digest = ref.digest or (
                hash_manifest_dir(ref._local_path)
                if ref._local_path.is_dir()
                else sha256_file(ref._local_path)
            )
            mp = ref.mount_path or ref._local_path.name
            return ModelRef(ref.name, digest, mp, ref._local_path)
        return ref
    local = ref._local_path
    if local is None and models_root is not None:
        if (cand := Path(models_root) / entry.mount_path).exists():
            local = cand
    return ModelRef(ref.name, entry.digest, entry.mount_path, local)


def _default_fetch(entry: ModelLockEntry, dest: Path) -> None:
    src = entry.source
    dest.parent.mkdir(parents=True, exist_ok=True)
    if src.startswith("hf://"):
        repo_and_file, _, rev = src[5:].partition("@")
        parts = [p for p in repo_and_file.split("/") if p]
        if len(parts) < 2:
            raise ValueError(f"Invalid hf:// source for {entry.name!r}: {src!r}")
        repo_id, subpath = f"{parts[0]}/{parts[1]}", "/".join(parts[2:])
        stage_dir = Path(tempfile.mkdtemp(prefix=".hf_stage_", dir=dest.parent))
        try:
            cmd = ["hf", "download", "--local-dir", str(stage_dir)]
            if rev:
                cmd.extend(["--revision", rev])
            cmd.extend(["--", repo_id, *([subpath] if subpath else [])])
            subprocess.run(cmd, check=True)
            if entry.kind == "manifest":
                safe_rmtree(dest)
                shutil.move(str((stage_dir / subpath) if subpath else stage_dir), str(dest))
            else:
                files = (
                    [stage_dir / subpath]
                    if subpath
                    else [p for p in sorted(stage_dir.rglob("*")) if p.is_file()]
                )
                if len(files) != 1:
                    raise IntegrityError(f"hf:// blob expected 1 file, found {len(files)}")
                os.replace(files[0], dest)
        finally:
            safe_rmtree(stage_dir)
    elif src.startswith(("gcs://", "gs://")):
        gs_uri = "gs://" + src.split("://", 1)[1].rstrip("/")
        if entry.kind == "manifest":
            # Remove empty staging dir so `gcloud storage cp -r` creates `dest` directly
            # instead of nesting `<dest>/<basename>/...`.
            safe_rmtree(dest)
            subprocess.run(
                ["gcloud", "storage", "cp", "-r", "--", gs_uri, str(dest)], check=True
            )
        else:
            subprocess.run(["gcloud", "storage", "cp", "--", gs_uri, str(dest)], check=True)
    elif src.startswith(("http://", "https://", "gh://")):
        if entry.kind == "manifest":
            raise ValueError(f"Single-file URL cannot fetch manifest model {entry.name!r}")
        url = f"https://github.com/{src[5:]}" if src.startswith("gh://") else src
        subprocess.run(["curl", "-fSL", "-o", str(dest), "--", url], check=True)
    else:
        raise ValueError(f"Unsupported model source scheme for {entry.name!r}: {src!r}")


def _swap_dir_safe(tmp_dir: Path, target: Path) -> None:
    backup: Path | None = None
    if target.exists():
        backup = target.with_name(f".{target.name}.bak.{uuid.uuid4().hex}")
        os.replace(target, backup)
    try:
        os.replace(tmp_dir, target)
    except BaseException:
        if backup is not None and backup.exists() and not target.exists():
            os.replace(backup, target)
        raise
    else:
        if backup is not None:
            safe_rmtree(backup)


def _resolve_manifest_root(tmp: Path, entry: ModelLockEntry) -> Path | None:
    if not tmp.is_dir():
        return None
    if hash_manifest_dir(tmp) == entry.digest:
        return tmp
    # Defense-in-depth: if a fetcher (e.g. `gcloud storage cp -r` into an existing dir)
    # nested the model under a single subdirectory matching source/mount basename, hoist it.
    children = list(tmp.iterdir())
    if len(children) == 1 and children[0].is_dir():
        src_base = Path(entry.source.rstrip("/")).name
        mnt_base = Path(entry.mount_path.rstrip("/")).name
        if (
            children[0].name in (src_base, mnt_base)
            and hash_manifest_dir(children[0]) == entry.digest
        ):
            return children[0]
    return None


def sync_models(
    lock_path: Path,
    dest_dir: Path,
    *,
    names: Sequence[str] | None = None,
    fetcher: ModelFetcher | None = None,
) -> dict[str, Path]:
    entries, root = load_models_lock(lock_path), Path(dest_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    fetch_fn, synced = fetcher or _default_fetch, dict[str, Path]()

    for name in (list(names) if names is not None else sorted(entries)):
        if name not in entries:
            raise KeyError(f"Model {name!r} not found in {lock_path}")
        entry = entries[name]
        target = (root / entry.mount_path).resolve()
        if os.path.commonpath([str(root), str(target)]) != str(root):
            raise ValueError(f"Model mount_path escapes dest_dir: {entry.mount_path!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.sync.{os.getpid()}.{uuid.uuid4().hex}")

        if entry.kind == "manifest":
            if target.is_dir() and hash_manifest_dir(target) == entry.digest:
                synced[name] = target
                continue
            tmp.mkdir(parents=True, exist_ok=True)
            try:
                fetch_fn(entry, tmp)
                verified_root = _resolve_manifest_root(tmp, entry)
                if verified_root is None:
                    raise IntegrityError(f"Model {name!r} manifest verification failed")
                _swap_dir_safe(verified_root, target)
                synced[name] = target
            finally:
                safe_rmtree(tmp)
        else:
            if target.is_file() and sha256_file(target) == entry.digest:
                synced[name] = target
                continue
            try:
                fetch_fn(entry, tmp)
                if not tmp.is_file() or sha256_file(tmp) != entry.digest:
                    raise IntegrityError(f"Model {name!r} checksum verification failed")
                os.replace(tmp, target)
                synced[name] = target
            finally:
                tmp.unlink(missing_ok=True)
    return synced
