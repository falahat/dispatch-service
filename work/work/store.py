"""Rule-of-Two Port #1: Local and Remote Content-Addressable Storage & Action Cache.

Security & Windows NTFS invariants:
- Every local CAS read verifies SHA-256 before trusting bytes.
- `safe_rmtree` clears read-only attributes so Windows NTFS never fails with WinError 5.
- `export_output` ALWAYS copies via `shutil.copy2` and NEVER hardlinks user `--out` files
  into immutable CAS storage.
- `RemoteStore` treats `/ac/` strictly as advisory and supports local invalidation on
  downstream `cas_miss` without mutating server-side `/ac/clean/`.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Protocol

from .hashing import canonical_json, sha256_bytes, sha256_file
from .types import (
    ActionRecord,
    ArtifactRef,
    CasMissError,
    IntegrityError,
    validate_digest,
)

_MAX_MANIFEST_ENTRIES = 65536
_MAX_PATH_BYTES = 512
_REF_URI_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,255}$")


def normalize_ref_uri(uri: str) -> str:
    """Strip optional `ref://` scheme and validate wire `ref_uri` format."""
    cleaned = uri[6:] if uri.startswith("ref://") else uri
    if not _REF_URI_RE.match(cleaned) or ".." in cleaned.split("/"):
        raise ValueError(f"Invalid ref URI: {uri!r}")
    return cleaned


def _check_manifest_relpath(rel: object) -> str:
    if (
        not isinstance(rel, str)
        or not rel
        or len(rel.encode("utf-8")) > _MAX_PATH_BYTES
        or rel.startswith("/")
        or "\\" in rel
        or any(ord(c) < 0x20 for c in rel)
        or ".." in rel.split("/")
    ):
        raise ValueError(f"Unsafe manifest path: {rel!r}")
    return rel


def _entry_target(root: Path, rel: str) -> Path:
    parts = _check_manifest_relpath(rel).split("/")
    base = os.path.abspath(root)
    target = os.path.normpath(os.path.join(base, *parts))
    if target == base or os.path.commonpath([base, target]) != base:
        raise ValueError(f"Manifest path escapes destination: {rel!r}")
    return Path(target)


def _clear_readonly_and_retry(func: Any, path_str: str, _exc: BaseException) -> None:
    target = Path(path_str)
    try:
        mode = stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if target.is_dir() else 0)
        os.chmod(path_str, mode)
    except OSError:
        pass
    func(path_str)


def safe_rmtree(path: Path) -> None:
    """Remove a directory tree safely on Windows NTFS even when files are `0o444`."""
    target = Path(path)
    if not target.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_clear_readonly_and_retry)
    else:
        shutil.rmtree(
            target,
            onerror=lambda fn, p, exc_info: _clear_readonly_and_retry(fn, p, exc_info[1]),
        )


def safe_link_or_copy(src: Path, dst: Path) -> bool:
    """Hardlink `src` to `dst` when supported, falling back to `shutil.copy2` on EXDEV/limits.

    Returns `True` if hardlinked, `False` if copied. NEVER use for final user `--out` exports.
    """
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
        dst.unlink()
    try:
        os.link(src, dst)
        return True
    except OSError as exc:
        if exc.errno in (
            errno.EXDEV,
            errno.EMLINK,
            errno.EPERM,
            errno.EACCES,
            errno.ENOTSUP,
            None,
        ) or getattr(exc, "winerror", None) in (17, 1142, 5):
            shutil.copy2(src, dst)
            return False
        shutil.copy2(src, dst)
        return False


def _unlink_force(path: Path) -> None:
    """Remove a file safely on Windows even if its read-only (`0o444`) attribute is set."""
    if not path.exists() and not path.is_symlink():
        return
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    path.unlink(missing_ok=True)


def _copy_verified(src: Path, dst: Path, expected_digest: str) -> Path:
    """Stream-copy `src` to `dst` while verifying SHA-256 (never hardlinking)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.export.{os.getpid()}.{uuid.uuid4().hex}")
    h = hashlib.sha256()
    try:
        with src.open("rb") as rfh, tmp.open("wb") as wfh:
            for chunk in iter(lambda: rfh.read(1 << 20), b""):
                h.update(chunk)
                wfh.write(chunk)
        if "sha256:" + h.hexdigest() != expected_digest:
            raise IntegrityError(f"CAS blob corruption detected for {expected_digest}")
        os.replace(tmp, dst)
        # User-facing exports must be writable regular copies, never readonly CAS links.
        os.chmod(dst, 0o644)
        return dst
    except BaseException:
        _unlink_force(tmp)
        raise


def _validate_manifest(raw: Any) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict)
        or set(raw.keys()) != {"kind", "entries"}
        or raw["kind"] != "manifest/v0"
        or not isinstance(raw["entries"], list)
        or len(raw["entries"]) > _MAX_MANIFEST_ENTRIES
    ):
        raise ValueError("Invalid manifest/v0 object")
    entries: list[dict[str, Any]] = []
    for item in raw["entries"]:
        if (
            not isinstance(item, dict)
            or set(item.keys()) != {"path", "address", "size"}
            or type(item["size"]) is not int
            or item["size"] < 0
        ):
            raise ValueError(f"Malformed manifest entry: {item!r}")
        _check_manifest_relpath(item["path"])
        validate_digest(item["address"])
        entries.append(item)
    return entries


class CasClientProtocol(Protocol):
    """Structural protocol satisfied by Wave 0 `dispatch_client.cas.CasClient`."""

    def head(self, address: str) -> int | None: ...

    def get(self, address: str) -> bytes: ...

    def get_to_file(self, address: str, dest: str | Path) -> int: ...

    def put(self, data: bytes) -> str: ...

    def put_file(self, src: str | Path, sha256_hex: str | None = None) -> str: ...

    def put_json(self, obj: Any) -> str: ...

    def get_json(self, address: str) -> Any: ...

    def put_folder(self, src: str | Path) -> str: ...

    def get_folder(self, address: str, dest: str | Path) -> int: ...

    def ac_get(
        self,
        key_hex: str,
        *,
        namespace: str = "clean",
        identity: str | None = None,
    ) -> dict[str, Any] | None: ...

    def ac_head(
        self,
        key_hex: str,
        *,
        namespace: str = "clean",
        identity: str | None = None,
    ) -> bool: ...

    def ac_put(
        self,
        key_hex: str,
        payload: dict[str, Any],
        *,
        namespace: str = "clean",
        identity: str | None = None,
    ) -> None: ...


class PlaneClientProtocol(Protocol):
    """Structural protocol satisfied by Wave 0 `dispatch_client.client.DispatchClient`."""

    def enqueue(self, jobs: list[dict[str, Any]]) -> list[dict[str, Any]]: ...

    def wait(self, job_id: str) -> dict[str, Any]: ...

    def job(self, job_id: str) -> dict[str, Any]: ...

    def ack(self, job_id: str, disposition: str, reason: str | None = None) -> None: ...

    def completions(self) -> Iterator[dict[str, Any]]: ...

    def fleet(self) -> list[dict[str, Any]]: ...

    def ref_put(self, uri: str, digest: str, media_type: str = "") -> dict[str, Any]: ...

    def ref_get(self, uri: str) -> dict[str, Any]: ...

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]: ...

    def ref_rm(self, uri: str) -> None: ...


class Store(Protocol):
    """Unified CAS + Action Cache + Ref + Invocation store port."""

    def put_bytes(
        self, data: bytes, *, media_type: str = "application/octet-stream"
    ) -> ArtifactRef: ...

    def put_file(
        self, src: Path, *, media_type: str = "application/octet-stream"
    ) -> ArtifactRef: ...

    def put_dir(self, src: Path) -> ArtifactRef: ...

    def put_manifest(self, entries: Sequence[dict[str, Any]]) -> ArtifactRef: ...

    def has_blob(self, digest: str) -> bool: ...

    def blob_size(self, digest: str) -> int: ...

    def get_bytes(self, digest: str) -> bytes: ...

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path: ...

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path: ...

    def export_output(self, ref: ArtifactRef, dest: Path) -> Path: ...

    def ac_get(self, action_key: str, *, dirty: bool = False) -> ActionRecord | None: ...

    def ac_put(
        self,
        record: ActionRecord,
        *,
        dirty: bool = False,
        components: Mapping[str, Any] | None = None,
    ) -> None: ...

    def ac_invalidate(self, action_key: str, *, dirty: bool = False) -> None: ...

    def ac_get_history(self, op: str, *, limit: int = 2) -> list[tuple[str, dict[str, Any]]]: ...

    def ac_find_by_output(self, digest: str) -> ActionRecord | None: ...

    def ref_put(self, uri: str, digest: str, *, media_type: str = "") -> dict[str, Any]: ...

    def ref_get(self, uri: str) -> dict[str, Any] | None: ...

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]: ...

    def ref_rm(self, uri: str) -> bool: ...

    def record_invocation(self, job_id: str, invocation: Mapping[str, Any]) -> None: ...

    def get_invocation(self, job_id: str) -> dict[str, Any] | None: ...


class _SqliteAcIndex:
    """WAL-mode SQLite index backing local `/ac/`, `refs`, and submit-time `invocations`."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS action_cache (
                    action_key TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    op TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    components_json TEXT,
                    updated_ts INTEGER NOT NULL,
                    PRIMARY KEY (action_key, namespace)
                );
                CREATE INDEX IF NOT EXISTS idx_ac_op_ts
                    ON action_cache (op, updated_ts DESC);
                CREATE TABLE IF NOT EXISTS refs (
                    uri TEXT PRIMARY KEY,
                    digest TEXT NOT NULL,
                    media_type TEXT NOT NULL DEFAULT '',
                    updated_ts INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS invocations (
                    job_id TEXT PRIMARY KEY,
                    invocation_json TEXT NOT NULL,
                    created_ts INTEGER NOT NULL
                );
                """
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self._db_path), timeout=30.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def ac_get(self, action_key: str, namespace: str) -> ActionRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_json FROM action_cache WHERE action_key = ? AND namespace = ?",
                (action_key, namespace),
            ).fetchone()
        if row is None:
            return None
        return ActionRecord.from_dict(json.loads(str(row[0])))

    def ac_put(
        self,
        record: ActionRecord,
        namespace: str,
        components: Mapping[str, Any] | None = None,
    ) -> None:
        now = int(time.time() * 1000)
        rec_json = canonical_json(record.to_dict())
        comp_json = canonical_json(dict(components)) if components is not None else None
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO action_cache
                    (action_key, namespace, op, record_json, components_json, updated_ts)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(action_key, namespace) DO UPDATE SET
                    op = excluded.op,
                    record_json = excluded.record_json,
                    components_json = COALESCE(excluded.components_json, components_json),
                    updated_ts = excluded.updated_ts
                """,
                (record.action_key, namespace, record.op, rec_json, comp_json, now),
            )

    def ac_delete(self, action_key: str, namespace: str | None = None) -> None:
        with self._connect() as conn:
            if namespace is None:
                conn.execute("DELETE FROM action_cache WHERE action_key = ?", (action_key,))
            else:
                conn.execute(
                    "DELETE FROM action_cache WHERE action_key = ? AND namespace = ?",
                    (action_key, namespace),
                )

    def ac_history(self, op: str, *, limit: int = 2) -> list[tuple[str, dict[str, Any]]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT action_key, components_json
                FROM action_cache
                WHERE op = ? AND components_json IS NOT NULL
                ORDER BY updated_ts DESC, rowid DESC
                LIMIT ?
                """,
                (op, limit),
            ).fetchall()
        return [(str(r[0]), dict(json.loads(str(r[1])))) for r in rows]

    def ac_find_by_output(self, digest: str) -> ActionRecord | None:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT record_json FROM action_cache ORDER BY updated_ts DESC, rowid DESC"
            ).fetchall()
        for (raw_json,) in rows:
            data = json.loads(str(raw_json))
            outputs = data.get("outputs", {})
            if isinstance(outputs, dict):
                for out_entry in outputs.values():
                    if isinstance(out_entry, dict) and out_entry.get("address") == digest:
                        return ActionRecord.from_dict(data)
        return None

    def ref_put(self, uri: str, digest: str, media_type: str = "") -> dict[str, Any]:
        norm = normalize_ref_uri(uri)
        validate_digest(digest)
        now = int(time.time() * 1000)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO refs (uri, digest, media_type, updated_ts)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(uri) DO UPDATE SET
                    digest = excluded.digest,
                    media_type = excluded.media_type,
                    updated_ts = excluded.updated_ts
                """,
                (norm, digest, media_type, now),
            )
        return {"uri": norm, "digest": digest, "media_type": media_type, "updated_ts": now}

    def ref_get(self, uri: str) -> dict[str, Any] | None:
        norm = normalize_ref_uri(uri)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT uri, digest, media_type, updated_ts FROM refs WHERE uri = ?",
                (norm,),
            ).fetchone()
        if row is None:
            return None
        return {
            "uri": str(row[0]),
            "digest": str(row[1]),
            "media_type": str(row[2]),
            "updated_ts": int(row[3]),
        }

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        clean = prefix[6:] if prefix.startswith("ref://") else prefix
        escaped = clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT uri, digest, media_type, updated_ts
                FROM refs
                WHERE uri LIKE ? ESCAPE '\\'
                ORDER BY uri ASC
                """,
                (f"{escaped}%",),
            ).fetchall()
        return [
            {
                "uri": str(r[0]),
                "digest": str(r[1]),
                "media_type": str(r[2]),
                "updated_ts": int(r[3]),
            }
            for r in rows
        ]

    def ref_rm(self, uri: str) -> bool:
        norm = normalize_ref_uri(uri)
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM refs WHERE uri = ?", (norm,))
            return cur.rowcount > 0

    def record_invocation(self, job_id: str, invocation: Mapping[str, Any]) -> None:
        now = int(time.time() * 1000)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO invocations (job_id, invocation_json, created_ts)
                VALUES (?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    invocation_json = excluded.invocation_json
                """,
                (job_id, canonical_json(dict(invocation)), now),
            )

    def get_invocation(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT invocation_json FROM invocations WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        if row is None:
            return None
        return dict(json.loads(str(row[0])))


class LocalStore:
    """Local filesystem CAS + SQLite WAL Action Cache / Refs / Invocations store."""

    def __init__(self, cas_dir: Path, ac_db: Path | None = None) -> None:
        self.cas_dir = Path(cas_dir)
        self.blobs_dir = self.cas_dir / "blobs" / "sha256"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self._index = _SqliteAcIndex(ac_db if ac_db is not None else (self.cas_dir / "ac.sqlite3"))

    def blob_path(self, digest: str) -> Path:
        hex_part = validate_digest(digest)
        return self.blobs_dir / hex_part[:2] / hex_part

    def has_blob(self, digest: str) -> bool:
        return self.blob_path(digest).is_file()

    def blob_size(self, digest: str) -> int:
        p = self.blob_path(digest)
        if not p.is_file():
            raise CasMissError(digest)
        return p.stat().st_size

    def _commit_blob(self, tmp: Path, target: Path, digest: str) -> None:
        os.chmod(tmp, 0o444)
        try:
            os.replace(tmp, target)
        except PermissionError:
            # On Windows NTFS, concurrent writes to an existing 0o444 blob raise PermissionError.
            if target.is_file() and sha256_file(target) == digest:
                return
            raise

    def put_bytes(
        self, data: bytes, *, media_type: str = "application/octet-stream"
    ) -> ArtifactRef:
        digest = sha256_bytes(data)
        target = self.blob_path(digest)
        if not target.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.put.{os.getpid()}.{uuid.uuid4().hex}")
            try:
                tmp.write_bytes(data)
                self._commit_blob(tmp, target, digest)
            finally:
                _unlink_force(tmp)
        return ArtifactRef(digest=digest, size_bytes=len(data), kind="blob", media_type=media_type)

    def put_file(
        self, src: Path, *, media_type: str = "application/octet-stream"
    ) -> ArtifactRef:
        src_path = Path(src)
        h = hashlib.sha256()
        size = 0
        with src_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
                size += len(chunk)
        digest = "sha256:" + h.hexdigest()
        target = self.blob_path(digest)
        if not target.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.put.{os.getpid()}.{uuid.uuid4().hex}")
            try:
                shutil.copyfile(src_path, tmp)
                self._commit_blob(tmp, target, digest)
            finally:
                _unlink_force(tmp)
        return ArtifactRef(digest=digest, size_bytes=size, kind="blob", media_type=media_type)

    def put_manifest(self, entries: Sequence[dict[str, Any]]) -> ArtifactRef:
        sorted_entries = sorted(entries, key=lambda item: str(item["path"]))
        manifest = {"kind": "manifest/v0", "entries": sorted_entries}
        _validate_manifest(manifest)
        raw = canonical_json(manifest).encode("utf-8")
        ref = self.put_bytes(raw, media_type="application/vnd.dispatch.manifest+json")
        return ArtifactRef(
            digest=ref.digest,
            size_bytes=ref.size_bytes,
            kind="manifest",
            media_type="application/vnd.dispatch.manifest+json",
        )

    def put_dir(self, src: Path) -> ArtifactRef:
        root = Path(src)
        if not root.is_dir():
            raise NotADirectoryError(f"put_dir requires a directory: {root}")
        entries: list[dict[str, Any]] = []

        def _scan(cur: Path, prefix: str) -> None:
            with os.scandir(cur) as listing:
                children = sorted(listing, key=lambda e: e.name)
            for item in children:
                rel = _check_manifest_relpath(f"{prefix}{item.name}")
                if item.is_symlink():
                    raise ValueError(f"Symlink not allowed in manifest: {item.path}")
                if item.is_dir(follow_symlinks=False):
                    _scan(Path(item.path), f"{rel}/")
                elif item.is_file(follow_symlinks=False):
                    ref = self.put_file(Path(item.path))
                    entries.append({"path": rel, "address": ref.digest, "size": ref.size_bytes})
                else:
                    raise ValueError(f"Non-regular file not allowed in manifest: {item.path}")

        _scan(root, "")
        return self.put_manifest(entries)

    def get_bytes(self, digest: str) -> bytes:
        path = self.blob_path(digest)
        if not path.is_file():
            raise CasMissError(digest)
        data = path.read_bytes()
        if sha256_bytes(data) != digest:
            raise IntegrityError(f"Local CAS blob corrupted for {digest}")
        return data

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        src = self.blob_path(ref.digest)
        if not src.is_file():
            raise CasMissError(ref.digest)
        if os.name == "nt":
            # On Windows NTFS, clearing FILE_ATTRIBUTE_READONLY during work_dir cleanup
            # mutates the shared hardlink inode; copy verified bytes to protect CAS blobs.
            return _copy_verified(src, Path(dest), ref.digest)
        # Verify on read before exposing bytes to compute.
        h = hashlib.sha256()
        with src.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if "sha256:" + h.hexdigest() != ref.digest:
            raise IntegrityError(f"Local CAS blob corrupted for {ref.digest}")
        safe_link_or_copy(src, Path(dest))
        return Path(dest)

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        entries = _validate_manifest(json.loads(self.get_bytes(ref.digest).decode("utf-8")))
        dest_path = Path(dest)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".mat_", dir=dest_path.parent))
        try:
            for entry in entries:
                target = _entry_target(staging, entry["path"])
                blob_ref = ArtifactRef(
                    digest=entry["address"], size_bytes=entry["size"], kind="blob"
                )
                self.materialize_blob(blob_ref, target)
            if dest_path.exists():
                safe_rmtree(dest_path)
            os.replace(staging, dest_path)
        except BaseException:
            safe_rmtree(staging)
            raise
        return dest_path

    def export_output(self, ref: ArtifactRef, dest: Path) -> Path:
        """Export an artifact into user-writable `dest` via COPY ONLY (never hardlinked)."""
        dest_path = Path(dest)
        if ref.kind == "blob":
            src = self.blob_path(ref.digest)
            if not src.is_file():
                raise CasMissError(ref.digest)
            return _copy_verified(src, dest_path, ref.digest)
        entries = _validate_manifest(json.loads(self.get_bytes(ref.digest).decode("utf-8")))
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".export_", dir=dest_path.parent))
        try:
            for entry in entries:
                target = _entry_target(staging, entry["path"])
                src = self.blob_path(entry["address"])
                if not src.is_file():
                    raise CasMissError(entry["address"])
                _copy_verified(src, target, entry["address"])
            if dest_path.exists():
                safe_rmtree(dest_path)
            os.replace(staging, dest_path)
        except BaseException:
            safe_rmtree(staging)
            raise
        return dest_path

    def ac_get(self, action_key: str, *, dirty: bool = False) -> ActionRecord | None:
        if dirty:
            rec = self._index.ac_get(action_key, "dirty:local")
            if rec is not None:
                return rec
        return self._index.ac_get(action_key, "clean")

    def ac_put(
        self,
        record: ActionRecord,
        *,
        dirty: bool = False,
        components: Mapping[str, Any] | None = None,
    ) -> None:
        ns = "dirty:local" if dirty else "clean"
        self._index.ac_put(record, ns, components)

    def ac_invalidate(self, action_key: str, *, dirty: bool = False) -> None:
        self._index.ac_delete(action_key, "dirty:local" if dirty else None)

    def ac_get_history(self, op: str, *, limit: int = 2) -> list[tuple[str, dict[str, Any]]]:
        return self._index.ac_history(op, limit=limit)

    def ac_find_by_output(self, digest: str) -> ActionRecord | None:
        return self._index.ac_find_by_output(digest)

    def ref_put(self, uri: str, digest: str, *, media_type: str = "") -> dict[str, Any]:
        return self._index.ref_put(uri, digest, media_type)

    def ref_get(self, uri: str) -> dict[str, Any] | None:
        return self._index.ref_get(uri)

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        return self._index.ref_ls(prefix)

    def ref_rm(self, uri: str) -> bool:
        return self._index.ref_rm(uri)

    def record_invocation(self, job_id: str, invocation: Mapping[str, Any]) -> None:
        self._index.record_invocation(job_id, invocation)

    def get_invocation(self, job_id: str) -> dict[str, Any] | None:
        return self._index.get_invocation(job_id)


class RemoteStore:
    """Remote CAS proxy + advisory `/ac/` + plane `refs` store."""

    def __init__(
        self,
        cas_client: CasClientProtocol,
        plane_client: PlaneClientProtocol,
        *,
        identity_hex: str,
        local_staging_dir: Path,
    ) -> None:
        self.cas_client = cas_client
        self.plane_client = plane_client
        self.identity_hex = identity_hex
        self.local_staging_dir = Path(local_staging_dir)
        self.local_staging_dir.mkdir(parents=True, exist_ok=True)
        self._index = _SqliteAcIndex(self.local_staging_dir / "remote_meta.sqlite3")
        self._invalidated: set[tuple[str, str]] = set()

    def has_blob(self, digest: str) -> bool:
        return self.cas_client.head(digest) is not None

    def blob_size(self, digest: str) -> int:
        size = self.cas_client.head(digest)
        if size is None:
            raise CasMissError(digest)
        return size

    def put_bytes(
        self, data: bytes, *, media_type: str = "application/octet-stream"
    ) -> ArtifactRef:
        digest = self.cas_client.put(data)
        return ArtifactRef(digest=digest, size_bytes=len(data), kind="blob", media_type=media_type)

    def put_file(
        self, src: Path, *, media_type: str = "application/octet-stream"
    ) -> ArtifactRef:
        src_path = Path(src)
        digest = self.cas_client.put_file(src_path)
        return ArtifactRef(
            digest=digest, size_bytes=src_path.stat().st_size, kind="blob", media_type=media_type
        )

    def put_manifest(self, entries: Sequence[dict[str, Any]]) -> ArtifactRef:
        sorted_entries = sorted(entries, key=lambda item: str(item["path"]))
        manifest = {"kind": "manifest/v0", "entries": sorted_entries}
        _validate_manifest(manifest)
        raw = canonical_json(manifest).encode("utf-8")
        digest = self.cas_client.put(raw)
        return ArtifactRef(
            digest=digest,
            size_bytes=len(raw),
            kind="manifest",
            media_type="application/vnd.dispatch.manifest+json",
        )

    def put_dir(self, src: Path) -> ArtifactRef:
        digest = self.cas_client.put_folder(src)
        raw = self.cas_client.get(digest)
        return ArtifactRef(
            digest=digest,
            size_bytes=len(raw),
            kind="manifest",
            media_type="application/vnd.dispatch.manifest+json",
        )

    def get_bytes(self, digest: str) -> bytes:
        try:
            return self.cas_client.get(digest)
        except Exception as exc:
            if getattr(exc, "status", None) == 404:
                raise CasMissError(digest) from exc
            raise

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        dest_path = Path(dest)
        try:
            written = self.cas_client.get_to_file(ref.digest, dest_path)
        except Exception as exc:
            if getattr(exc, "status", None) == 404:
                raise CasMissError(ref.digest) from exc
            raise
        if written != ref.size_bytes:
            _unlink_force(dest_path)
            raise IntegrityError(
                f"Blob size mismatch for {ref.digest}: expected {ref.size_bytes}, got {written}"
            )
        return dest_path

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        dest_path = Path(dest)
        if dest_path.exists():
            safe_rmtree(dest_path)
        try:
            self.cas_client.get_folder(ref.digest, dest_path)
        except Exception as exc:
            if getattr(exc, "status", None) == 404:
                raise CasMissError(ref.digest) from exc
            raise
        return dest_path

    def export_output(self, ref: ArtifactRef, dest: Path) -> Path:
        if ref.kind == "blob":
            return self.materialize_blob(ref, dest)
        return self.materialize_dir(ref, dest)

    def invalidate_ac_local(self, action_key: str) -> None:
        """Mark an advisory `/ac/` entry locally invalid after a downstream `cas_miss`."""
        self._invalidated.add((action_key, "clean"))
        self._invalidated.add((action_key, f"dirty:{self.identity_hex}"))
        self._index.ac_delete(action_key)

    def ac_invalidate(self, action_key: str, *, dirty: bool = False) -> None:
        self.invalidate_ac_local(action_key)

    def ac_get(self, action_key: str, *, dirty: bool = False) -> ActionRecord | None:
        key_hex = validate_digest(action_key)
        if dirty:
            dirty_ns = f"dirty:{self.identity_hex}"
            if (action_key, dirty_ns) not in self._invalidated:
                raw = self.cas_client.ac_get(key_hex, namespace="dirty", identity=self.identity_hex)
                if raw is not None:
                    rec = ActionRecord.from_dict(raw)
                    self._index.ac_put(rec, dirty_ns)
                    return rec
        if (action_key, "clean") not in self._invalidated:
            raw_clean = self.cas_client.ac_get(key_hex, namespace="clean")
            if raw_clean is not None:
                rec = ActionRecord.from_dict(raw_clean)
                self._index.ac_put(rec, "clean")
                return rec
        return None

    def ac_put(
        self,
        record: ActionRecord,
        *,
        dirty: bool = False,
        components: Mapping[str, Any] | None = None,
    ) -> None:
        key_hex = validate_digest(record.action_key)
        ns = f"dirty:{self.identity_hex}" if dirty else "clean"
        self._invalidated.discard((record.action_key, ns))
        try:
            self.cas_client.ac_put(
                key_hex,
                record.to_dict(),
                namespace="dirty" if dirty else "clean",
                identity=self.identity_hex if dirty else None,
            )
        except Exception as exc:
            # Clean /ac/clean/<hex> is write-once: HTTP 409 conflict is idempotent success.
            is_conflict = (
                getattr(exc, "status", None) == 409 or type(exc).__name__ == "CasConflictError"
            )
            if dirty or not is_conflict:
                raise
        self._index.ac_put(record, ns, components)

    def ac_get_history(self, op: str, *, limit: int = 2) -> list[tuple[str, dict[str, Any]]]:
        return self._index.ac_history(op, limit=limit)

    def ac_find_by_output(self, digest: str) -> ActionRecord | None:
        return self._index.ac_find_by_output(digest)

    def ref_put(self, uri: str, digest: str, *, media_type: str = "") -> dict[str, Any]:
        return self.plane_client.ref_put(normalize_ref_uri(uri), digest, media_type=media_type)

    def ref_get(self, uri: str) -> dict[str, Any] | None:
        try:
            return self.plane_client.ref_get(normalize_ref_uri(uri))
        except Exception:
            return None

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        clean = prefix[6:] if prefix.startswith("ref://") else prefix
        return self.plane_client.ref_ls(clean)

    def ref_rm(self, uri: str) -> bool:
        self.plane_client.ref_rm(normalize_ref_uri(uri))
        return True

    def record_invocation(self, job_id: str, invocation: Mapping[str, Any]) -> None:
        self._index.record_invocation(job_id, invocation)

    def get_invocation(self, job_id: str) -> dict[str, Any] | None:
        return self._index.get_invocation(job_id)
