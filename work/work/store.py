"""Rule-of-Two Port #1: Local and Remote Content-Addressable Storage & Action Cache."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Protocol

from .hashing import canonical_json, sha256_bytes, sha256_file
from .io import check_manifest_relpath, walk_regular_files
from .types import ActionRecord, ArtifactRef, CasMissError, IntegrityError, validate_digest

_OCTET = "application/octet-stream"
_MANIFEST_MT = "application/vnd.dispatch.manifest+json"
_MAX_MANIFEST_ENTRIES = 65536
_REF_URI_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,255}$")
_IDENT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_O_WRITE_ONCE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)


def normalize_ref_uri(uri: str) -> str:
    cleaned = uri[6:] if uri.startswith("ref://") else uri
    if not _REF_URI_RE.match(cleaned) or ".." in cleaned.split("/"):
        raise ValueError(f"Invalid ref URI: {uri!r}")
    return cleaned


def _entry_target(root: Path, rel: str) -> Path:
    base = os.path.abspath(root)
    target = os.path.normpath(os.path.join(base, *check_manifest_relpath(rel).split("/")))
    if target == base or os.path.commonpath([base, target]) != base:
        raise ValueError(f"Manifest path escapes destination: {rel!r}")
    return Path(target)


def _clear_readonly_and_retry(func: Any, path_str: str, _exc: BaseException) -> None:
    try:
        mode = stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if Path(path_str).is_dir() else 0)
        os.chmod(path_str, mode)
    except OSError:
        pass
    func(path_str)


def safe_rmtree(path: Path) -> None:
    if not (target := Path(path)).exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(target, onexc=_clear_readonly_and_retry)
    else:
        shutil.rmtree(target, onerror=lambda fn, p, ei: _clear_readonly_and_retry(fn, p, ei[1]))


def _unlink_force(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    path.unlink(missing_ok=True)


def safe_link_or_copy(src: Path, dst: Path) -> bool:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        _unlink_force(dst)
    try:
        os.link(src, dst)
        return True
    except OSError:
        shutil.copy2(src, dst)
        return False


def _write_once_bytes(target: Path, data: bytes) -> bool:
    """Publish immutable `data` at `target` via `O_CREAT|O_EXCL` (GCS FUSE atomic-on-close)."""
    if target.is_file():
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(target), _O_WRITE_ONCE, 0o444)
    except FileExistsError:
        return False
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return True
    except BaseException:
        _unlink_force(target)
        raise


def _mirror_file_write_once(src: Path, target: Path) -> bool:
    """Stream immutable `src` directly to `target` via `O_CREAT|O_EXCL` (no CopyObject)."""
    if target.is_file():
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(str(target), _O_WRITE_ONCE, 0o444)
    except FileExistsError:
        return False
    try:
        with os.fdopen(fd, "wb") as wfh, src.open("rb") as rfh:
            for chunk in iter(lambda: rfh.read(1 << 20), b""):
                wfh.write(chunk)
        return True
    except BaseException:
        _unlink_force(target)
        raise


def _write_atomic_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    except BaseException:
        _unlink_force(tmp)
        raise


def _copy_verified(src: Path, dst: Path, expected_digest: str) -> Path:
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
        os.chmod(dst, 0o644)
        return dst
    except BaseException:
        _unlink_force(tmp)
        raise


def _validate_manifest(raw: Any) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict) or set(raw) != {"kind", "entries"}
        or raw["kind"] != "manifest/v0" or not isinstance(raw["entries"], list)
        or len(raw["entries"]) > _MAX_MANIFEST_ENTRIES
    ):
        raise ValueError("Invalid manifest/v0 object")
    for item in raw["entries"]:
        if (
            not isinstance(item, dict) or set(item) != {"path", "address", "size"}
            or type(item["size"]) is not int or item["size"] < 0
        ):
            raise ValueError(f"Malformed manifest entry: {item!r}")
        check_manifest_relpath(item["path"])
        validate_digest(item["address"])
    return list(raw["entries"])


@contextmanager
def _map_404(digest: str) -> Iterator[None]:
    try:
        yield
    except Exception as exc:
        if getattr(exc, "status", None) == 404:
            raise CasMissError(digest) from exc
        raise


class CasClientProtocol(Protocol):
    def head(self, address: str) -> int | None: ...
    def get(self, address: str) -> bytes: ...
    def get_to_file(self, address: str, dest: str | Path) -> int: ...
    def put(self, data: bytes) -> str: ...
    def put_file(self, src: str | Path, sha256_hex: str | None = None) -> str: ...
    def get_json(self, address: str) -> Any: ...
    def put_folder(self, src: str | Path) -> str: ...
    def get_folder(self, address: str, dest: str | Path) -> int: ...
    def ac_get(
        self, key_hex: str, *, namespace: str = "clean", identity: str | None = None
    ) -> dict[str, Any] | None: ...
    def ac_put(
        self, key_hex: str, payload: dict[str, Any], *,
        namespace: str = "clean", identity: str | None = None,
    ) -> None: ...


class PlaneClientProtocol(Protocol):
    def enqueue(self, jobs: list[dict[str, Any]]) -> list[dict[str, Any]]: ...
    def wait(self, job_id: str) -> dict[str, Any]: ...
    def ack(self, job_id: str, disposition: str, reason: str | None = None) -> None: ...
    def completions(self) -> Iterator[dict[str, Any]]: ...
    def fleet(self) -> list[dict[str, Any]]: ...
    def ref_put(self, uri: str, digest: str, media_type: str = "") -> dict[str, Any]: ...
    def ref_get(self, uri: str) -> dict[str, Any]: ...
    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]: ...
    def ref_rm(self, uri: str) -> None: ...


class Store(Protocol):
    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef: ...
    def put_file(self, src: Path, *, media_type: str = _OCTET) -> ArtifactRef: ...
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
        self, record: ActionRecord, *, dirty: bool = False,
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


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS action_cache ("
    "action_key TEXT NOT NULL, namespace TEXT NOT NULL, op TEXT NOT NULL,"
    "record_json TEXT NOT NULL, components_json TEXT, updated_ts INTEGER NOT NULL,"
    "PRIMARY KEY (action_key, namespace));"
    "CREATE INDEX IF NOT EXISTS idx_ac_op_ts ON action_cache (op, updated_ts DESC);"
    "CREATE TABLE IF NOT EXISTS refs (uri TEXT PRIMARY KEY, digest TEXT NOT NULL,"
    "media_type TEXT NOT NULL DEFAULT '', updated_ts INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS invocations (job_id TEXT PRIMARY KEY,"
    "invocation_json TEXT NOT NULL, created_ts INTEGER NOT NULL);"
)


class _SqliteAcIndex:
    """WAL-mode SQLite index backing local `/ac/`, `refs`, and submit-time `invocations`."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self._db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _run(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._connect() as conn:
            return conn.execute(sql, params).rowcount

    def _rows(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute(sql, params).fetchall()

    def ac_get(self, action_key: str, ns: str) -> ActionRecord | None:
        rows = self._rows(
            "SELECT record_json FROM action_cache WHERE action_key=? AND namespace=?",
            (action_key, ns),
        )
        return ActionRecord.from_dict(json.loads(str(rows[0][0]))) if rows else None

    def ac_put(self, rec: ActionRecord, ns: str, comp: Mapping[str, Any] | None = None) -> None:
        rec_j = canonical_json(rec.to_dict())
        comp_j = canonical_json(dict(comp)) if comp is not None else None
        self._run(
            "INSERT INTO action_cache (action_key,namespace,op,record_json,components_json,"
            "updated_ts) VALUES (?,?,?,?,?,?) ON CONFLICT(action_key,namespace) DO UPDATE SET "
            "op=excluded.op,record_json=excluded.record_json,updated_ts=excluded.updated_ts,"
            "components_json=COALESCE(excluded.components_json,components_json)",
            (rec.action_key, ns, rec.op, rec_j, comp_j, int(time.time() * 1000)),
        )

    def ac_delete(self, action_key: str) -> None:
        self._run("DELETE FROM action_cache WHERE action_key=?", (action_key,))

    def ac_history(self, op: str, *, limit: int = 2) -> list[tuple[str, dict[str, Any]]]:
        rows = self._rows(
            "SELECT action_key,components_json FROM action_cache WHERE op=? AND "
            "components_json IS NOT NULL ORDER BY updated_ts DESC, rowid DESC LIMIT ?",
            (op, limit),
        )
        return [(str(r[0]), dict(json.loads(str(r[1])))) for r in rows]

    def ac_find_by_output(self, digest: str) -> ActionRecord | None:
        sql = "SELECT record_json FROM action_cache ORDER BY updated_ts DESC, rowid DESC"
        for r in self._rows(sql):
            data = json.loads(str(r[0]))
            for entry in dict(data.get("outputs", {})).values():
                if isinstance(entry, dict) and entry.get("address") == digest:
                    return ActionRecord.from_dict(data)
        return None

    def ref_put(self, uri: str, digest: str, media_type: str = "") -> dict[str, Any]:
        norm, now = normalize_ref_uri(uri), int(time.time() * 1000)
        validate_digest(digest)
        self._run(
            "INSERT INTO refs (uri,digest,media_type,updated_ts) VALUES (?,?,?,?) "
            "ON CONFLICT(uri) DO UPDATE SET digest=excluded.digest,"
            "media_type=excluded.media_type,updated_ts=excluded.updated_ts",
            (norm, digest, media_type, now),
        )
        return {"uri": norm, "digest": digest, "media_type": media_type, "updated_ts": now}

    def ref_get(self, uri: str) -> dict[str, Any] | None:
        rows = self._rows(
            "SELECT uri,digest,media_type,updated_ts FROM refs WHERE uri=?",
            (normalize_ref_uri(uri),),
        )
        return dict(rows[0]) if rows else None

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        clean = prefix[6:] if prefix.startswith("ref://") else prefix
        esc = clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        rows = self._rows(
            "SELECT uri,digest,media_type,updated_ts FROM refs "
            "WHERE uri LIKE ? ESCAPE '\\' ORDER BY uri ASC",
            (f"{esc}%",),
        )
        return [dict(r) for r in rows]

    def ref_rm(self, uri: str) -> bool:
        return self._run("DELETE FROM refs WHERE uri=?", (normalize_ref_uri(uri),)) > 0

    def record_invocation(self, job_id: str, inv: Mapping[str, Any]) -> None:
        self._run(
            "INSERT INTO invocations (job_id,invocation_json,created_ts) VALUES (?,?,?) "
            "ON CONFLICT(job_id) DO UPDATE SET invocation_json=excluded.invocation_json",
            (job_id, canonical_json(dict(inv)), int(time.time() * 1000)),
        )

    def get_invocation(self, job_id: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT invocation_json FROM invocations WHERE job_id=?", (job_id,))
        return dict(json.loads(str(rows[0][0]))) if rows else None


class _IndexedStoreMixin:
    _index: _SqliteAcIndex

    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef:
        raise NotImplementedError

    def put_manifest(self, entries: Sequence[dict[str, Any]]) -> ArtifactRef:
        manifest = {"kind": "manifest/v0", "entries": sorted(entries, key=lambda e: str(e["path"]))}
        _validate_manifest(manifest)
        ref = self.put_bytes(canonical_json(manifest).encode("utf-8"), media_type=_MANIFEST_MT)
        return ArtifactRef(ref.digest, ref.size_bytes, "manifest", _MANIFEST_MT)

    def ac_get_history(self, op: str, *, limit: int = 2) -> list[tuple[str, dict[str, Any]]]:
        return self._index.ac_history(op, limit=limit)

    def ac_find_by_output(self, digest: str) -> ActionRecord | None:
        return self._index.ac_find_by_output(digest)

    def record_invocation(self, job_id: str, invocation: Mapping[str, Any]) -> None:
        self._index.record_invocation(job_id, invocation)

    def get_invocation(self, job_id: str) -> dict[str, Any] | None:
        return self._index.get_invocation(job_id)

    def ref_put(self, uri: str, digest: str, *, media_type: str = "") -> dict[str, Any]:
        return self._index.ref_put(uri, digest, media_type)

    def ref_get(self, uri: str) -> dict[str, Any] | None:
        return self._index.ref_get(uri)

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        return self._index.ref_ls(prefix)

    def ref_rm(self, uri: str) -> bool:
        return self._index.ref_rm(uri)


class LocalStore(_IndexedStoreMixin):
    """Local filesystem CAS + SQLite WAL AC, with optional tiered shared `backing_dir`."""

    def __init__(
        self,
        cas_dir: Path,
        ac_db: Path | None = None,
        *,
        backing_dir: Path | None = None,
        identity_hex: str = "local",
        async_backing: bool = False,
    ) -> None:
        self.cas_dir = Path(cas_dir)
        self.blobs_dir = self.cas_dir / "blobs" / "sha256"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.backing_dir = Path(backing_dir) if backing_dir is not None else None
        ident = identity_hex or "local"
        if not _IDENT_RE.match(ident):
            raise ValueError(f"Invalid identity_hex: {identity_hex!r}")
        self.identity_hex = ident
        self._index = _SqliteAcIndex(ac_db if ac_db is not None else (self.cas_dir / "ac.sqlite3"))
        self._backing_lock = threading.Lock()
        self._backing_futures: list[Future[Any]] = []
        self._backing_pool: ThreadPoolExecutor | None = (
            ThreadPoolExecutor(max_workers=1, thread_name_prefix="work-cas-backing")
            if (self.backing_dir is not None and async_backing)
            else None
        )

    def _enqueue_backing(self, fn: Callable[..., Any], *args: Any) -> None:
        """Run a backing-store write either inline or on the single-worker FIFO pool.

        A single FIFO worker strictly preserves blobs-before-AC ordering so a crash
        mid-upload can never publish a dangling Action Cache record on `backing_dir`.
        """
        if self._backing_pool is None:
            fn(*args)
            return
        fut: Future[Any] = self._backing_pool.submit(fn, *args)
        with self._backing_lock:
            self._backing_futures = [f for f in self._backing_futures if not f.done()]
            self._backing_futures.append(fut)

    def flush(self) -> None:
        """Wait for all queued async backing-store uploads and re-raise any error."""
        with self._backing_lock:
            pending = list(self._backing_futures)
            self._backing_futures.clear()
        for fut in pending:
            fut.result()

    def close(self) -> None:
        """Flush pending backing uploads and shut down the background worker."""
        try:
            self.flush()
        finally:
            if self._backing_pool is not None:
                self._backing_pool.shutdown(wait=True)
                self._backing_pool = None

    def __enter__(self) -> LocalStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def blob_path(self, digest: str) -> Path:
        h = validate_digest(digest)
        return self.blobs_dir / h[:2] / h

    def _backing_blob_path(self, digest: str) -> Path | None:
        if self.backing_dir is None:
            return None
        h = validate_digest(digest)
        return self.backing_dir / "blobs" / "sha256" / h[:2] / h

    def _backing_ac_path(self, action_key: str, *, dirty: bool) -> Path | None:
        if self.backing_dir is None:
            return None
        key_hex = validate_digest(action_key)
        if dirty:
            return self.backing_dir / "ac" / "dirty" / self.identity_hex / f"{key_hex}.json"
        return self.backing_dir / "ac" / "clean" / f"{key_hex}.json"

    def _require_blob(self, digest: str) -> Path:
        if (local := self.blob_path(digest)).is_file():
            return local
        if (bp := self._backing_blob_path(digest)) is not None and bp.is_file():
            tmp = self.blobs_dir / f".hyd.{os.getpid()}.{uuid.uuid4().hex}"
            h = hashlib.sha256()
            try:
                with bp.open("rb") as rfh, tmp.open("wb") as wfh:
                    for chunk in iter(lambda: rfh.read(1 << 20), b""):
                        h.update(chunk)
                        wfh.write(chunk)
                if "sha256:" + h.hexdigest() != digest:
                    raise IntegrityError(f"Backing CAS blob corrupted for {digest}")
                self._commit_blob(tmp, local, digest)
                return local
            finally:
                _unlink_force(tmp)
        raise CasMissError(digest)

    def _mirror_blob_to_backing(self, local_blob: Path, digest: str) -> None:
        if (bp := self._backing_blob_path(digest)) is not None:
            self._enqueue_backing(_mirror_file_write_once, local_blob, bp)

    def has_blob(self, digest: str) -> bool:
        if self.blob_path(digest).is_file():
            return True
        bp = self._backing_blob_path(digest)
        return bp is not None and bp.is_file()

    def blob_size(self, digest: str) -> int:
        if (local := self.blob_path(digest)).is_file():
            return local.stat().st_size
        if (bp := self._backing_blob_path(digest)) is not None and bp.is_file():
            return bp.stat().st_size
        raise CasMissError(digest)

    def _commit_blob(self, tmp: Path, target: Path, digest: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(tmp, 0o444)
        try:
            os.rename(tmp, target) if os.name == "nt" else os.replace(tmp, target)
        except (FileExistsError, PermissionError):
            for attempt in range(5):
                try:
                    if target.is_file() and sha256_file(target) == digest:
                        return
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.005 * (attempt + 1))
            raise

    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef:
        digest = sha256_bytes(data)
        target = self.blob_path(digest)
        if not target.is_file():
            tmp = self.blobs_dir / f".put.{os.getpid()}.{uuid.uuid4().hex}"
            try:
                tmp.write_bytes(data)
                self._commit_blob(tmp, target, digest)
            finally:
                _unlink_force(tmp)
        self._mirror_blob_to_backing(target, digest)
        return ArtifactRef(digest, len(data), "blob", media_type)

    def put_file(self, src: Path, *, media_type: str = _OCTET) -> ArtifactRef:
        tmp = self.blobs_dir / f".put.{os.getpid()}.{uuid.uuid4().hex}"
        h, size = hashlib.sha256(), 0
        try:
            with Path(src).open("rb") as rfh, tmp.open("wb") as wfh:
                for chunk in iter(lambda: rfh.read(1 << 20), b""):
                    h.update(chunk)
                    wfh.write(chunk)
                    size += len(chunk)
            digest = "sha256:" + h.hexdigest()
            target = self.blob_path(digest)
            if not target.is_file():
                self._commit_blob(tmp, target, digest)
        finally:
            _unlink_force(tmp)
        self._mirror_blob_to_backing(target, digest)
        return ArtifactRef(digest, size, "blob", media_type)

    def put_dir(self, src: Path) -> ArtifactRef:
        if not Path(src).is_dir():
            raise NotADirectoryError(f"put_dir requires a directory: {src}")
        return self.put_manifest([
            {"path": rel, "address": (r := self.put_file(fp)).digest, "size": r.size_bytes}
            for rel, fp in walk_regular_files(Path(src))
        ])

    def get_bytes(self, digest: str) -> bytes:
        data = self._require_blob(digest).read_bytes()
        if sha256_bytes(data) != digest:
            raise IntegrityError(f"Local CAS blob corrupted for {digest}")
        return data

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        src = self._require_blob(ref.digest)
        if os.name == "nt":
            return _copy_verified(src, Path(dest), ref.digest)
        if sha256_file(src) != ref.digest:
            raise IntegrityError(f"Local CAS blob corrupted for {ref.digest}")
        safe_link_or_copy(src, Path(dest))
        return Path(dest)

    def _extract_manifest(self, ref: ArtifactRef, dest: Path, *, copy_only: bool) -> Path:
        entries = _validate_manifest(json.loads(self.get_bytes(ref.digest).decode("utf-8")))
        dest_path = Path(dest)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".mat_", dir=dest_path.parent))
        try:
            for e in entries:
                target = _entry_target(staging, e["path"])
                bref = ArtifactRef(e["address"], e["size"], "blob")
                if copy_only:
                    _copy_verified(self._require_blob(bref.digest), target, bref.digest)
                else:
                    self.materialize_blob(bref, target)
            safe_rmtree(dest_path)
            os.replace(staging, dest_path)
        except BaseException:
            safe_rmtree(staging)
            raise
        return dest_path

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        return self._extract_manifest(ref, dest, copy_only=False)

    def export_output(self, ref: ArtifactRef, dest: Path) -> Path:
        if ref.kind == "blob":
            return _copy_verified(self._require_blob(ref.digest), Path(dest), ref.digest)
        return self._extract_manifest(ref, dest, copy_only=True)

    def _read_backing_ac(self, action_key: str, *, dirty: bool) -> ActionRecord | None:
        if (bp := self._backing_ac_path(action_key, dirty=dirty)) is None or not bp.is_file():
            return None
        try:
            raw = json.loads(bp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise IntegrityError(f"Malformed backing AC JSON at {bp}: {exc}") from exc
        if not isinstance(raw, Mapping) or raw.get("kind") != "action_record/v0":
            raise IntegrityError(f"Invalid backing ActionRecord schema at {bp}")
        rec = ActionRecord.from_dict(raw)
        if rec.action_key != action_key:
            raise IntegrityError(
                f"Backing AC key mismatch: expected {action_key}, got {rec.action_key}"
            )
        return rec

    def ac_get(self, action_key: str, *, dirty: bool = False) -> ActionRecord | None:
        probes = [("dirty:local", True), ("clean", False)] if dirty else [("clean", False)]
        for ns, is_dirty in probes:
            if (rec := self._index.ac_get(action_key, ns)) is not None:
                return rec
            if (rec := self._read_backing_ac(action_key, dirty=is_dirty)) is not None:
                self._index.ac_put(rec, ns)
                return rec
        return None

    def ac_put(
        self, record: ActionRecord, *, dirty: bool = False,
        components: Mapping[str, Any] | None = None,
    ) -> None:
        self._index.ac_put(record, "dirty:local" if dirty else "clean", components)
        if (bp := self._backing_ac_path(record.action_key, dirty=dirty)) is not None:
            payload = canonical_json(record.to_dict()).encode("utf-8")
            if dirty:
                self._enqueue_backing(_write_atomic_bytes, bp, payload)
            else:
                self._enqueue_backing(_write_once_bytes, bp, payload)

    def ac_invalidate(self, action_key: str, *, dirty: bool = False) -> None:
        self._index.ac_delete(action_key)
        if dirty and (bp := self._backing_ac_path(action_key, dirty=True)) is not None:
            self._enqueue_backing(_unlink_force, bp)


class RemoteStore(_IndexedStoreMixin):
    """Remote CAS proxy + advisory `/ac/` + plane `refs` store."""

    def __init__(
        self, cas_client: CasClientProtocol, plane_client: PlaneClientProtocol, *,
        identity_hex: str, local_staging_dir: Path,
    ) -> None:
        self.cas_client, self.plane_client = cas_client, plane_client
        self.identity_hex, self.local_staging_dir = identity_hex, Path(local_staging_dir)
        self.local_staging_dir.mkdir(parents=True, exist_ok=True)
        self._index = _SqliteAcIndex(self.local_staging_dir / "remote_meta.sqlite3")
        self._invalidated: set[tuple[str, str]] = set()

    def has_blob(self, digest: str) -> bool:
        return self.cas_client.head(digest) is not None

    def blob_size(self, digest: str) -> int:
        if (size := self.cas_client.head(digest)) is None:
            raise CasMissError(digest)
        return size

    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef:
        return ArtifactRef(self.cas_client.put(data), len(data), "blob", media_type)

    def put_file(self, src: Path, *, media_type: str = _OCTET) -> ArtifactRef:
        p = Path(src)
        return ArtifactRef(self.cas_client.put_file(p), p.stat().st_size, "blob", media_type)

    def put_dir(self, src: Path) -> ArtifactRef:
        digest = self.cas_client.put_folder(src)
        return ArtifactRef(digest, self.blob_size(digest), "manifest", _MANIFEST_MT)

    def get_bytes(self, digest: str) -> bytes:
        with _map_404(digest):
            return self.cas_client.get(digest)

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        dest_path = Path(dest)
        with _map_404(ref.digest):
            written = self.cas_client.get_to_file(ref.digest, dest_path)
        if written != ref.size_bytes:
            _unlink_force(dest_path)
            raise IntegrityError(
                f"Blob size mismatch for {ref.digest}: expected {ref.size_bytes}, got {written}"
            )
        return dest_path

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        dest_path = Path(dest)
        safe_rmtree(dest_path)
        with _map_404(ref.digest):
            self.cas_client.get_folder(ref.digest, dest_path)
        return dest_path

    def export_output(self, ref: ArtifactRef, dest: Path) -> Path:
        return (
            self.materialize_blob(ref, dest)
            if ref.kind == "blob" else self.materialize_dir(ref, dest)
        )

    def ac_invalidate(self, action_key: str, *, dirty: bool = False) -> None:
        self._invalidated.add((action_key, "clean"))
        self._invalidated.add((action_key, f"dirty:{self.identity_hex}"))
        self._index.ac_delete(action_key)

    def ac_get(self, action_key: str, *, dirty: bool = False) -> ActionRecord | None:
        key_hex = validate_digest(action_key)
        probes: list[tuple[str, str, str | None]] = (
            [(f"dirty:{self.identity_hex}", "dirty", self.identity_hex), ("clean", "clean", None)]
            if dirty else [("clean", "clean", None)]
        )
        for cache_ns, wire_ns, ident in probes:
            if (action_key, cache_ns) in self._invalidated:
                continue
            raw = self.cas_client.ac_get(key_hex, namespace=wire_ns, identity=ident)
            if raw is not None:
                rec = ActionRecord.from_dict(raw)
                self._index.ac_put(rec, cache_ns)
                return rec
        return None

    def ac_put(
        self, record: ActionRecord, *, dirty: bool = False,
        components: Mapping[str, Any] | None = None,
    ) -> None:
        key_hex = validate_digest(record.action_key)
        ns = f"dirty:{self.identity_hex}" if dirty else "clean"
        self._invalidated.discard((record.action_key, ns))
        try:
            self.cas_client.ac_put(
                key_hex, record.to_dict(),
                namespace="dirty" if dirty else "clean",
                identity=self.identity_hex if dirty else None,
            )
        except Exception as exc:
            is_409 = getattr(exc, "status", None) == 409
            if dirty or not (is_409 or type(exc).__name__ == "CasConflictError"):
                raise
        self._index.ac_put(record, ns, components)

    def ref_put(self, uri: str, digest: str, *, media_type: str = "") -> dict[str, Any]:
        return self.plane_client.ref_put(normalize_ref_uri(uri), digest, media_type=media_type)

    def ref_get(self, uri: str) -> dict[str, Any] | None:
        try:
            return self.plane_client.ref_get(normalize_ref_uri(uri))
        except Exception as exc:
            if getattr(exc, "code", None) == "gone":
                return None
            raise

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        return self.plane_client.ref_ls(prefix[6:] if prefix.startswith("ref://") else prefix)

    def ref_rm(self, uri: str) -> bool:
        self.plane_client.ref_rm(normalize_ref_uri(uri))
        return True
