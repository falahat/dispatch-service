"""Content-Addressable Storage & Action Cache (`LocalStore` with optional tiered `backing_dir`)."""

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
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Protocol

from .hashing import canonical_json, sha256_bytes, sha256_file
from .io import check_manifest_relpath, walk_regular_files
from .types import (
    ActionRecord,
    ArtifactRef,
    CasMissError,
    ContainerIoStats,
    IntegrityError,
    StageRunRecord,
    StageRunStatus,
    validate_digest,
)

_OCTET = "application/octet-stream"
_MANIFEST_MT = "application/vnd.dispatch.manifest+json"
_MAX_MANIFEST_ENTRIES = 65536
_REF_URI_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._/-]{0,255}\Z")
_IDENT_RE = re.compile(r"\A[a-zA-Z0-9_-]{1,64}\Z")
_O_WRITE_ONCE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
_WRITE_BITS = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
_GIB = Decimal(1024 * 1024 * 1024)
# Execution hints for tiered backing_dir I/O (zero semantic or cache-key effect).
_HYDRATE_CHUNK_BYTES = 16 << 20
_HYDRATE_STREAM_READ_CHUNK = 256 << 10
_HYDRATE_WORKERS = 16
_HYDRATE_MAX_INFLIGHT = 20
_MIRROR_CHUNK_BYTES = 16 << 20
_MIRROR_WORKERS = 8
_ACCESS_TOUCH_INTERVAL_MS = 60_000


class _HydrationCancelled(Exception):
    """Internal signal raised when a background hydration/prefetch is cancelled."""


class _PrefetchSkippedNoSpace(Exception):
    """Internal signal raised when a `non_evicting` reservation cannot fit without evicting."""


@dataclass(frozen=True, slots=True)
class BackingTransferStats:
    """Cumulative backing_dir transfer counters for a `LocalStore` session."""

    hydrated_bytes: int
    hydrated_blobs: int
    mirrored_bytes: int
    mirrored_blobs: int
    mirror_wall_s: float
    transport: str = "fuse"
    hydrate_wall_s: float = 0.0
    bg_hydrated_bytes: int = 0
    bg_hydrated_blobs: int = 0

    @property
    def fg_hydrated_bytes(self) -> int:
        return self.hydrated_bytes - self.bg_hydrated_bytes

    @property
    def fg_hydrated_blobs(self) -> int:
        return self.hydrated_blobs - self.bg_hydrated_blobs


class BackingBlobBackend(Protocol):
    """Direct bulk blob transport bypassing FUSE mounts for `LocalStore`."""

    @property
    def transport_label(self) -> str: ...
    def blob_size(
        self, digest: str, *, cancel_event: threading.Event | None = None
    ) -> int | None: ...
    def hydrate_blob_to_temp(
        self,
        digest: str,
        tmp: Path,
        size: int,
        *,
        max_workers: int | None = None,
        cancel_event: threading.Event | None = None,
        mem_sem: threading.BoundedSemaphore | None = None,
        ready_budget: _ReadyMemBudget | None = None,
    ) -> str: ...
    def upload_blob_write_once(self, local_blob: Path, digest: str, size: int) -> bool: ...
    def close(self) -> None: ...


def format_transfer_rate(num_bytes: int, elapsed_s: float) -> str:
    """Format throughput in MiB/s from exact byte count and elapsed wall seconds."""
    if elapsed_s <= 0.0:
        return "inf MiB/s"
    return f"{(num_bytes / (1024.0 * 1024.0)) / elapsed_s:.1f} MiB/s"


def _blob_stat_sig(path: Path) -> tuple[int, int, int, int, int]:
    st = path.stat()
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, stat.S_IMODE(st.st_mode))


def _keep_pending_or_failed(fut: Future[Any]) -> bool:
    return not fut.done() or fut.cancelled() or fut.exception() is not None


def _read_file_chunk(path: Path, offset: int, length: int, *, check_eof: bool = False) -> bytes:
    """Read exact `length` bytes at `offset` using an independent OS file descriptor."""
    want = length + 1 if check_eof else length
    parts: list[bytes] = []
    got = 0
    if sys.platform != "win32":
        fd = os.open(str(path), os.O_RDONLY)
        try:
            while got < want:
                part = os.pread(fd, want - got, offset + got)
                if not part:
                    break
                parts.append(part)
                got += len(part)
        finally:
            os.close(fd)
    else:
        with path.open("rb", buffering=0) as rfh:
            rfh.seek(offset)
            while got < want:
                part = rfh.read(want - got)
                if not part:
                    break
                parts.append(part)
                got += len(part)
    if got != length:
        raise IntegrityError(
            f"Backing CAS blob size changed during hydration of {path.name}: "
            f"expected {length} bytes at offset {offset}, read {got}"
        )
    return parts[0] if len(parts) == 1 else b"".join(parts)


def _pwrite_all(wfd: int, data: bytes, offset: int) -> None:
    if sys.platform != "win32":
        mv = memoryview(data)
        written, total = 0, len(data)
        while written < total:
            n = os.pwrite(wfd, mv[written:], offset + written)
            if n <= 0:
                raise OSError(errno.EIO, f"Short pwrite at offset {offset + written}")
            written += n
    else:
        raise RuntimeError("_pwrite_all is POSIX-only")


def _pread_all(rfd: int, length: int, offset: int) -> bytes:
    if sys.platform != "win32":
        parts: list[bytes] = []
        got = 0
        while got < length:
            part = os.pread(rfd, length - got, offset + got)
            if not part:
                raise OSError(errno.EIO, f"Short pread at offset {offset + got}")
            parts.append(part)
            got += len(part)
        return parts[0] if len(parts) == 1 else b"".join(parts)
    raise RuntimeError("_pread_all is POSIX-only")


def _acquire_sem_cancelable(
    sem: threading.BoundedSemaphore, cancel_event: threading.Event | None
) -> None:
    """Acquire a RAM-budget semaphore slot, aborting promptly when `cancel_event` is set."""
    if cancel_event is None:
        sem.acquire()
        return
    while True:
        if cancel_event.is_set():
            raise _HydrationCancelled()
        if sem.acquire(timeout=0.05):
            if cancel_event.is_set():
                sem.release()
                raise _HydrationCancelled()
            return


class _ReadyMemBudget:
    """Shared lock + counter capping permits retained in `ready_mem` strictly below sem capacity."""

    __slots__ = ("lock", "cap", "held")

    def __init__(self, cap: int) -> None:
        if cap < 0:
            raise ValueError(f"_ReadyMemBudget cap must be >= 0, got {cap}")
        self.lock = threading.Lock()
        self.cap = cap
        self.held = 0

    def try_acquire(self) -> bool:
        with self.lock:
            if self.held < self.cap:
                self.held += 1
                return True
            return False

    def release(self, n: int = 1) -> None:
        if n <= 0:
            return
        with self.lock:
            if n > self.held:
                raise RuntimeError(
                    f"_ReadyMemBudget underflow: release({n}) with held={self.held}"
                )
            self.held -= n


def _hydrate_chunks_to_temp(
    tmp: Path,
    size: int,
    *,
    chunk_bytes: int,
    max_workers: int,
    max_inflight_cap: int,
    read_chunk: Callable[[int, int, bool], bytes],
    chunk_pool: ThreadPoolExecutor | None = None,
    cancel_event: threading.Event | None = None,
    abort_event: threading.Event | None = None,
    mem_sem: threading.BoundedSemaphore | None = None,
    ready_budget: _ReadyMemBudget | None = None,
) -> str:
    """Hydrate `size` bytes into `tmp` via parallel `read_chunk(offset, length, is_last)`."""
    if (mem_sem is None) != (ready_budget is None):
        raise ValueError(
            "mem_sem and ready_budget must either both be provided or both be None"
        )
    if cancel_event is not None and cancel_event.is_set():
        raise _HydrationCancelled()
    n_chunks = (size + chunk_bytes - 1) // chunk_bytes
    eff_workers = max(1, min(max_workers, n_chunks, max_inflight_cap))
    window_cap = min(max_inflight_cap, eff_workers + max(1, eff_workers // 4))
    max_inflight = max(eff_workers, min(n_chunks, window_cap))
    h = hashlib.sha256()

    def _chunk_bounds(idx: int) -> tuple[int, int, bool]:
        offset = idx * chunk_bytes
        return offset, min(chunk_bytes, size - offset), idx == n_chunks - 1

    write_at: Callable[[bytes, int], None]
    read_at: Callable[[int, int], bytes]
    close_target: Callable[[], None]
    if sys.platform != "win32":
        wfd = os.open(str(tmp), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.ftruncate(wfd, size)
        except BaseException:
            os.close(wfd)
            raise

        def _posix_write(data: bytes, offset: int) -> None:
            _pwrite_all(wfd, data, offset)

        def _posix_read(length: int, offset: int) -> bytes:
            return _pread_all(wfd, length, offset)

        write_at, read_at, close_target = _posix_write, _posix_read, lambda: os.close(wfd)
    else:
        wfh = tmp.open("x+b")
        try:
            wfh.truncate(size)
        except BaseException:
            wfh.close()
            raise
        io_lock = threading.Lock()

        def _win_write(data: bytes, offset: int) -> None:
            with io_lock:
                wfh.seek(offset)
                mv = memoryview(data)
                written, total = 0, len(data)
                while written < total:
                    n = wfh.write(mv[written:])
                    if n <= 0:
                        raise OSError(errno.EIO, f"Short write at offset {offset + written}")
                    written += n

        def _win_read(length: int, offset: int) -> bytes:
            with io_lock:
                wfh.seek(offset)
                parts: list[bytes] = []
                got = 0
                while got < length:
                    part = wfh.read(length - got)
                    if not part:
                        raise OSError(errno.EIO, f"Short read at offset {offset + got}")
                    parts.append(part)
                    got += len(part)
                return parts[0] if len(parts) == 1 else b"".join(parts)

        write_at, read_at, close_target = _win_write, _win_read, wfh.close

    try:
        # Unified decoupled out-of-order write + in-order SHA-256 across POSIX and Windows:
        # - Workers acquire a slot from `eff_mem_sem` BEFORE downloading.
        # - Across ALL concurrent blobs sharing `eff_mem_sem`, `ready_mem` may retain at most
        #   `eff_ready_budget.cap = sem_cap // 2 < sem_cap` permits, so at least
        #   `sem_cap - ready_cap >= 1` permits ALWAYS remain available for active downloads.
        # - The main thread processes chunks sequentially at `next_hash_idx` and NEVER blocks
        #   on `eff_mem_sem` (disk rereads hash 1 chunk directly and drop it immediately).
        #   Deadlock is therefore impossible for any sem_cap >= 1, n_blobs >= 1, and order.
        mem_cap = max_inflight
        eff_mem_sem = (
            mem_sem if mem_sem is not None else threading.BoundedSemaphore(mem_cap)
        )
        eff_ready_budget = (
            ready_budget if ready_budget is not None else _ReadyMemBudget(mem_cap // 2)
        )
        cond = threading.Condition()
        ready_mem: dict[int, bytes] = {}
        ready_disk: set[int] = set()
        next_hash_idx = 0
        active_count = 0
        aborted = False
        first_error: BaseException | None = None
        pending: dict[int, Future[None]] = {}

        def _fetch_pwrite(idx: int) -> None:
            nonlocal active_count, first_error
            holds_permit = False
            try:
                if cancel_event is not None and cancel_event.is_set():
                    raise _HydrationCancelled()
                _acquire_sem_cancelable(eff_mem_sem, cancel_event)
                holds_permit = True
                offset, length, is_last = _chunk_bounds(idx)
                data = read_chunk(offset, length, is_last)
                write_at(data, offset)
            except BaseException as exc:
                if holds_permit:
                    eff_mem_sem.release()
                with cond:
                    if first_error is None:
                        first_error = exc
                    active_count -= 1
                    pending.pop(idx, None)
                    cond.notify_all()
                return
            with cond:
                if not aborted and first_error is None and eff_ready_budget.try_acquire():
                    ready_mem[idx] = data
                    holds_permit = False
                else:
                    ready_disk.add(idx)
                if holds_permit:
                    del data
                    eff_mem_sem.release()
                active_count -= 1
                pending.pop(idx, None)
                cond.notify_all()

        pool_cm: Any = (
            nullcontext(chunk_pool)
            if chunk_pool is not None
            else ThreadPoolExecutor(
                max_workers=eff_workers, thread_name_prefix="work-cas-hyd"
            )
        )
        with pool_cm as pool:
            next_submit = 0
            try:
                while True:
                    h_idx: int | None = None
                    h_data: bytes | None = None
                    with cond:
                        while (
                            first_error is None
                            and active_count < eff_workers
                            and next_submit < n_chunks
                        ):
                            if cancel_event is not None and cancel_event.is_set():
                                raise _HydrationCancelled()
                            idx_sub = next_submit
                            fut = pool.submit(_fetch_pwrite, idx_sub)
                            active_count += 1
                            pending[idx_sub] = fut
                            next_submit += 1
                        if cancel_event is not None and cancel_event.is_set():
                            raise _HydrationCancelled()
                        if first_error is not None:
                            raise first_error
                        if next_hash_idx in ready_mem:
                            h_idx = next_hash_idx
                            h_data = ready_mem.pop(next_hash_idx)
                            next_hash_idx += 1
                        elif next_hash_idx in ready_disk:
                            h_idx = next_hash_idx
                            ready_disk.remove(next_hash_idx)
                            next_hash_idx += 1
                        else:
                            if next_hash_idx >= n_chunks:
                                break
                            cond.wait(timeout=0.05 if cancel_event is not None else None)
                            continue
                    if h_data is not None:
                        try:
                            if cancel_event is not None and cancel_event.is_set():
                                raise _HydrationCancelled()
                            h.update(h_data)
                        finally:
                            h_data = None
                            eff_ready_budget.release()
                            eff_mem_sem.release()
                    else:
                        assert h_idx is not None
                        if cancel_event is not None and cancel_event.is_set():
                            raise _HydrationCancelled()
                        off, ln, _ = _chunk_bounds(h_idx)
                        reread = read_at(ln, off)
                        h.update(reread)
                        del reread
            except BaseException:
                if abort_event is not None:
                    abort_event.set()  # Stop in-flight reads before joining the workers.
                with cond:
                    aborted = True
                    to_cancel = list(pending.values())
                    held_mem = len(ready_mem)
                    ready_mem.clear()
                if held_mem > 0:
                    eff_ready_budget.release(held_mem)
                    for _ in range(held_mem):
                        eff_mem_sem.release()
                for fut in to_cancel:
                    fut.cancel()
                # Join already-running workers BEFORE closing `wfd`/`wfh` (shared pool safety!).
                for fut in to_cancel:
                    try:
                        fut.result()
                    except BaseException:
                        pass
                raise
    finally:
        close_target()
    return "sha256:" + h.hexdigest()


def _hydrate_backing_blob(
    bp: Path,
    tmp: Path,
    size: int,
    *,
    max_workers: int | None = None,
    cancel_event: threading.Event | None = None,
    mem_sem: threading.BoundedSemaphore | None = None,
    ready_budget: _ReadyMemBudget | None = None,
) -> str:
    """Hydrate `bp` -> `tmp` with exact single-pass SHA-256 (parallel chunks when large)."""
    if cancel_event is not None and cancel_event.is_set():
        raise _HydrationCancelled()
    chunk_bytes = _HYDRATE_CHUNK_BYTES
    eff_max_workers = _HYDRATE_WORKERS if max_workers is None else max_workers
    if size <= chunk_bytes or eff_max_workers <= 1:
        h = hashlib.sha256()
        read_sz = min(
            max(size, 1),
            chunk_bytes if cancel_event is None else _HYDRATE_STREAM_READ_CHUNK,
        )
        bytes_read = 0
        with bp.open("rb") as rfh, tmp.open("wb") as wfh:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise _HydrationCancelled()
                chunk = rfh.read(read_sz)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > size:
                    raise IntegrityError(
                        f"Backing CAS blob size mismatch during hydration of {bp.name}: "
                        f"expected {size} bytes, read > {size}"
                    )
                h.update(chunk)
                wfh.write(chunk)
        if bytes_read != size:
            raise IntegrityError(
                f"Backing CAS blob size mismatch during hydration of {bp.name}: "
                f"expected {size} bytes, read {bytes_read}"
            )
        return "sha256:" + h.hexdigest()

    return _hydrate_chunks_to_temp(
        tmp,
        size,
        chunk_bytes=chunk_bytes,
        max_workers=eff_max_workers,
        max_inflight_cap=_HYDRATE_MAX_INFLIGHT,
        read_chunk=lambda off, ln, is_last: _read_file_chunk(bp, off, ln, check_eof=is_last),
        cancel_event=cancel_event,
        mem_sem=mem_sem,
        ready_budget=ready_budget,
    )


def parse_max_local_cas_bytes(raw: str | None) -> int | None:
    """Parse `WORK_MAX_LOCAL_CAS_GB` (positive GiB float/int) into bytes, or `None` if unset."""
    if raw is None or not raw.strip():
        return None
    try:
        gb = Decimal(raw.strip())
    except InvalidOperation as exc:
        raise ValueError(f"Invalid WORK_MAX_LOCAL_CAS_GB value: {raw!r}") from exc
    if gb.is_nan() or gb.is_infinite() or gb <= Decimal("0"):
        raise ValueError(f"WORK_MAX_LOCAL_CAS_GB must be finite > 0, got {raw!r}")
    num_bytes = int(gb * _GIB)
    if num_bytes < 1:
        raise ValueError(f"WORK_MAX_LOCAL_CAS_GB resolved to < 1 byte: {raw!r}")
    return num_bytes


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
        path.unlink(missing_ok=True)
        return
    except PermissionError:
        if path.is_symlink():
            raise
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    path.unlink(missing_ok=True)


def _unlink_consumed(src_p: Path, target: Path) -> None:
    """Unlink consumed regular `src_p` (skipping symlinks, multi-links, or `target`)."""
    try:
        st = src_p.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return
    try:
        if target.exists() and os.path.samefile(src_p, target):
            return
    except OSError:
        pass
    _unlink_force(src_p)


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
            chunk_sz = min(max(os.fstat(rfh.fileno()).st_size, 1), _MIRROR_CHUNK_BYTES)
            for chunk in iter(lambda: rfh.read(chunk_sz), b""):
                wfh.write(chunk)
        return True
    except BaseException:
        _unlink_force(target)
        raise


def _replace_path_retry(
    src: Path, dst: Path, *, max_attempts: int = 5, base_delay_s: float = 0.05
) -> None:
    """Atomically replace `dst` with `src`, retrying transient Windows `PermissionError`."""
    if max_attempts < 1:
        raise ValueError(f"max_attempts must be >= 1, got {max_attempts}")
    for attempt in range(max_attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt >= max_attempts - 1:
                raise
            time.sleep(min(0.8, base_delay_s * (2**attempt)))


def _write_atomic_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    except BaseException:
        _unlink_force(tmp)
        raise


def _sha256_file_with_size(path: Path) -> tuple[str, int]:
    """Compute `("sha256:<hex>", byte_size)` in a single streaming read pass."""
    h, size = hashlib.sha256(), 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return "sha256:" + h.hexdigest(), size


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


def manifest_payload_stats(raw_manifest: bytes) -> tuple[int, int]:
    """Return `(payload_bytes, file_count)` from a validated `manifest/v0` JSON blob."""
    entries = _validate_manifest(json.loads(raw_manifest.decode("utf-8")))
    return sum(int(e["size"]) for e in entries), len(entries)


class Store(Protocol):
    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef: ...
    def put_file(
        self, src: Path, *, media_type: str = _OCTET, consume_src: bool = False
    ) -> ArtifactRef: ...
    def put_dir(self, src: Path, *, consume_src: bool = False) -> ArtifactRef: ...
    def put_manifest(self, entries: Sequence[dict[str, Any]]) -> ArtifactRef: ...
    def has_blob(self, digest: str) -> bool: ...
    def blob_size(self, digest: str) -> int: ...
    def get_bytes(self, digest: str) -> bytes: ...
    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path: ...
    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path: ...
    def materialize_view(self, ref: ArtifactRef) -> Path: ...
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
    def record_run(self, run_id: str, manifest: Mapping[str, Any]) -> None: ...
    def get_run(self, run_id: str) -> dict[str, Any] | None: ...
    def record_stage_run(self, record: StageRunRecord) -> bool: ...
    def record_stage_runs(self, records: Sequence[StageRunRecord]) -> int: ...
    def query_stage_runs(
        self,
        *,
        exact_op: str | None = None,
        op_substr: str | None = None,
        runner_node: str | None = None,
        gpu_model: str | None = None,
        status: StageRunStatus | None = None,
        limit: int = 100,
    ) -> list[StageRunRecord]: ...
    def known_stage_run_ids(self) -> set[str]: ...
    def record_container_io(self, stats: ContainerIoStats) -> bool: ...
    def query_container_io(
        self, *, runner_node: str | None = None, limit: int = 32
    ) -> list[ContainerIoStats]: ...


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS action_cache ("
    "action_key TEXT NOT NULL, namespace TEXT NOT NULL, op TEXT NOT NULL,"
    "record_json TEXT NOT NULL, components_json TEXT, updated_ts INTEGER NOT NULL,"
    "accessed_ts INTEGER,"
    "PRIMARY KEY (action_key, namespace));"
    "CREATE INDEX IF NOT EXISTS idx_ac_op_ts ON action_cache (op, updated_ts DESC);"
    "CREATE TABLE IF NOT EXISTS refs (uri TEXT PRIMARY KEY, digest TEXT NOT NULL,"
    "media_type TEXT NOT NULL DEFAULT '', updated_ts INTEGER NOT NULL, accessed_ts INTEGER);"
    "CREATE TABLE IF NOT EXISTS invocations (job_id TEXT PRIMARY KEY,"
    "invocation_json TEXT NOT NULL, created_ts INTEGER NOT NULL);"
    "CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY,"
    "manifest_json TEXT NOT NULL, created_ts INTEGER NOT NULL, accessed_ts INTEGER);"
    "CREATE TABLE IF NOT EXISTS stage_runs ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "run_id TEXT NOT NULL, seq INTEGER NOT NULL DEFAULT 0,"
    "ts_ms INTEGER NOT NULL, action_key TEXT NOT NULL DEFAULT '',"
    "op TEXT NOT NULL, status TEXT NOT NULL,"
    "runner_node TEXT NOT NULL DEFAULT 'local', gpu_model TEXT NOT NULL DEFAULT '',"
    "cpu_count INTEGER NOT NULL DEFAULT 0, wall_s REAL NOT NULL DEFAULT 0.0,"
    "cost_usd REAL NOT NULL DEFAULT 0.0, peak_rss_mb INTEGER,"
    "peak_vram_mb INTEGER, dirty INTEGER NOT NULL DEFAULT 0,"
    "git_sha TEXT NOT NULL DEFAULT '', semantic_params_json TEXT NOT NULL DEFAULT '{}',"
    "input_meta_json TEXT NOT NULL DEFAULT '{}', output_meta_json TEXT NOT NULL DEFAULT '{}',"
    "input_stats_json TEXT NOT NULL DEFAULT '{}', output_stats_json TEXT NOT NULL DEFAULT '{}',"
    "error_type TEXT NOT NULL DEFAULT '', error_message TEXT NOT NULL DEFAULT '',"
    "UNIQUE(run_id, seq));"
    "CREATE INDEX IF NOT EXISTS idx_stage_runs_op_node_ts "
    "ON stage_runs (op, runner_node, status, ts_ms DESC);"
    "CREATE INDEX IF NOT EXISTS idx_stage_runs_op_gpu_ts "
    "ON stage_runs (op, gpu_model, status, ts_ms DESC);"
    "CREATE INDEX IF NOT EXISTS idx_stage_runs_ts ON stage_runs (ts_ms DESC);"
    "CREATE TABLE IF NOT EXISTS container_io ("
    "run_id TEXT PRIMARY KEY, ts_ms INTEGER NOT NULL, runner_node TEXT NOT NULL,"
    "hydrated_bytes INTEGER NOT NULL DEFAULT 0, hydrate_s REAL NOT NULL DEFAULT 0.0,"
    "mirrored_bytes INTEGER NOT NULL DEFAULT 0, mirror_s REAL NOT NULL DEFAULT 0.0,"
    "flush_s REAL NOT NULL DEFAULT 0.0, cold_start_s REAL NOT NULL DEFAULT 0.0,"
    "transport TEXT NOT NULL DEFAULT 'fuse');"
    "CREATE INDEX IF NOT EXISTS idx_container_io_node_ts "
    "ON container_io (runner_node, ts_ms DESC);"
)

_STAGE_RUN_INSERT_SQL = (
    "INSERT OR IGNORE INTO stage_runs ("
    "run_id, seq, ts_ms, action_key, op, status, runner_node, gpu_model, cpu_count,"
    "wall_s, cost_usd, peak_rss_mb, peak_vram_mb, dirty, git_sha,"
    "semantic_params_json, input_meta_json, output_meta_json,"
    "input_stats_json, output_stats_json, error_type, error_message"
    ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)


def _stage_run_params(record: StageRunRecord) -> tuple[Any, ...]:
    return (
        record.run_id,
        record.seq,
        record.ts_ms,
        record.action_key,
        record.op,
        record.status,
        record.runner_node,
        record.gpu_model,
        record.cpu_count,
        record.wall_s,
        record.cost_usd,
        record.peak_rss_mb,
        record.peak_vram_mb,
        1 if record.dirty else 0,
        record.git_sha,
        canonical_json(record.semantic_params),
        canonical_json(record.input_meta),
        canonical_json(record.output_meta),
        canonical_json(record.input_stats),
        canonical_json(record.output_stats),
        record.error_type,
        record.error_message,
    )


def _stage_run_from_row(row: sqlite3.Row) -> StageRunRecord:
    return StageRunRecord.from_dict(
        {
            "run_id": str(row["run_id"]),
            "seq": int(row["seq"]),
            "ts_ms": int(row["ts_ms"]),
            "action_key": str(row["action_key"]),
            "op": str(row["op"]),
            "status": str(row["status"]),
            "runner_node": str(row["runner_node"]),
            "gpu_model": str(row["gpu_model"]),
            "cpu_count": int(row["cpu_count"]),
            "wall_s": float(row["wall_s"]),
            "cost_usd": float(row["cost_usd"]),
            "peak_rss_mb": (
                None if row["peak_rss_mb"] is None else int(row["peak_rss_mb"])
            ),
            "peak_vram_mb": (
                None if row["peak_vram_mb"] is None else int(row["peak_vram_mb"])
            ),
            "dirty": bool(row["dirty"]),
            "git_sha": str(row["git_sha"]),
            "semantic_params": json.loads(str(row["semantic_params_json"])),
            "input_meta": json.loads(str(row["input_meta_json"])),
            "output_meta": json.loads(str(row["output_meta_json"])),
            "input_stats": json.loads(str(row["input_stats_json"])),
            "output_stats": json.loads(str(row["output_stats_json"])),
            "error_type": str(row["error_type"]),
            "error_message": str(row["error_message"]),
        }
    )


@dataclass(frozen=True, slots=True)
class GcIndexSnapshot:
    """Read-only SQLite metadata snapshot consumed by `work.gc`."""

    ac_rows: tuple[tuple[str, str, str, str, int, int | None], ...]
    ref_rows: tuple[tuple[str, str, str, int, int | None], ...]
    run_rows: tuple[tuple[str, str, int, int | None], ...]
    inv_rows: tuple[tuple[str, str, int], ...]
    stage_run_max_ts: dict[str, int]
    stage_run_count: int
    container_io_count: int
    db_size_bytes: int


class _SqliteAcIndex:
    """WAL-mode SQLite index backing local `/ac/`, `refs`, and submit-time `invocations`."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)
            for table in ("action_cache", "refs", "runs"):
                cols = {
                    str(r["name"])
                    for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
                }
                if "accessed_ts" not in cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN accessed_ts INTEGER")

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

    @staticmethod
    def _needs_touch(prev_ts: Any, now_ms: int) -> bool:
        return prev_ts is None or (now_ms - int(prev_ts)) >= _ACCESS_TOUCH_INTERVAL_MS

    def ac_get(
        self, action_key: str, ns: str, *, touch: bool = True
    ) -> ActionRecord | None:
        rows = self._rows(
            "SELECT record_json, accessed_ts FROM action_cache WHERE action_key=? AND namespace=?",
            (action_key, ns),
        )
        if not rows:
            return None
        row = rows[0]
        rec = ActionRecord.from_dict(json.loads(str(row["record_json"])))
        if touch:
            now = int(time.time() * 1000)
            if self._needs_touch(row["accessed_ts"], now):
                self._run(
                    "UPDATE action_cache SET accessed_ts=? WHERE action_key=? AND namespace=?",
                    (now, action_key, ns),
                )
        return rec

    def ac_put(self, rec: ActionRecord, ns: str, comp: Mapping[str, Any] | None = None) -> None:
        rec_j = canonical_json(rec.to_dict())
        comp_j = canonical_json(dict(comp)) if comp is not None else None
        now = int(time.time() * 1000)
        self._run(
            "INSERT INTO action_cache (action_key,namespace,op,record_json,components_json,"
            "updated_ts,accessed_ts) VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(action_key,namespace) DO UPDATE SET "
            "op=excluded.op,record_json=excluded.record_json,updated_ts=excluded.updated_ts,"
            "accessed_ts=excluded.accessed_ts,"
            "components_json=COALESCE(excluded.components_json,components_json)",
            (rec.action_key, ns, rec.op, rec_j, comp_j, now, now),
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
            "INSERT INTO refs (uri,digest,media_type,updated_ts,accessed_ts) VALUES (?,?,?,?,?) "
            "ON CONFLICT(uri) DO UPDATE SET digest=excluded.digest,"
            "media_type=excluded.media_type,updated_ts=excluded.updated_ts,"
            "accessed_ts=excluded.accessed_ts",
            (norm, digest, media_type, now, now),
        )
        return {"uri": norm, "digest": digest, "media_type": media_type, "updated_ts": now}

    def ref_get(self, uri: str, *, touch: bool = True) -> dict[str, Any] | None:
        norm = normalize_ref_uri(uri)
        rows = self._rows(
            "SELECT uri,digest,media_type,updated_ts,accessed_ts FROM refs WHERE uri=?",
            (norm,),
        )
        if not rows:
            return None
        r = rows[0]
        if touch:
            now = int(time.time() * 1000)
            if self._needs_touch(r["accessed_ts"], now):
                self._run("UPDATE refs SET accessed_ts=? WHERE uri=?", (now, norm))
        return {
            "uri": str(r["uri"]),
            "digest": str(r["digest"]),
            "media_type": str(r["media_type"]),
            "updated_ts": int(r["updated_ts"]),
        }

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

    def record_run(self, run_id: str, manifest: Mapping[str, Any]) -> None:
        now = int(time.time() * 1000)
        self._run(
            "INSERT INTO runs (run_id,manifest_json,created_ts,accessed_ts) VALUES (?,?,?,?) "
            "ON CONFLICT(run_id) DO UPDATE SET manifest_json=excluded.manifest_json,"
            "created_ts=excluded.created_ts,accessed_ts=excluded.accessed_ts",
            (run_id, canonical_json(dict(manifest)), now, now),
        )

    def get_run(self, run_id: str, *, touch: bool = True) -> dict[str, Any] | None:
        rows = self._rows(
            "SELECT manifest_json, accessed_ts FROM runs WHERE run_id=?", (run_id,)
        )
        if not rows:
            return None
        row = rows[0]
        manifest = dict(json.loads(str(row["manifest_json"])))
        if touch:
            now = int(time.time() * 1000)
            if self._needs_touch(row["accessed_ts"], now):
                self._run("UPDATE runs SET accessed_ts=? WHERE run_id=?", (now, run_id))
        return manifest

    def gc_snapshot(self) -> GcIndexSnapshot:
        """Read a consistent snapshot of all GC-relevant metadata tables."""
        with self._connect() as conn:
            ac_rows = tuple(
                (
                    str(r["action_key"]),
                    str(r["namespace"]),
                    str(r["op"]),
                    str(r["record_json"]),
                    int(r["updated_ts"]),
                    None if r["accessed_ts"] is None else int(r["accessed_ts"]),
                )
                for r in conn.execute(
                    "SELECT action_key, namespace, op, record_json, updated_ts, accessed_ts "
                    "FROM action_cache"
                ).fetchall()
            )
            ref_rows = tuple(
                (
                    str(r["uri"]),
                    str(r["digest"]),
                    str(r["media_type"]),
                    int(r["updated_ts"]),
                    None if r["accessed_ts"] is None else int(r["accessed_ts"]),
                )
                for r in conn.execute(
                    "SELECT uri, digest, media_type, updated_ts, accessed_ts FROM refs"
                ).fetchall()
            )
            run_rows = tuple(
                (
                    str(r["run_id"]),
                    str(r["manifest_json"]),
                    int(r["created_ts"]),
                    None if r["accessed_ts"] is None else int(r["accessed_ts"]),
                )
                for r in conn.execute(
                    "SELECT run_id, manifest_json, created_ts, accessed_ts FROM runs"
                ).fetchall()
            )
            inv_rows = tuple(
                (str(r["job_id"]), str(r["invocation_json"]), int(r["created_ts"]))
                for r in conn.execute(
                    "SELECT job_id, invocation_json, created_ts FROM invocations"
                ).fetchall()
            )
            sr_max = {
                str(r["action_key"]): int(r["max_ts"])
                for r in conn.execute(
                    "SELECT action_key, MAX(ts_ms) AS max_ts FROM stage_runs "
                    "WHERE action_key != '' GROUP BY action_key"
                ).fetchall()
            }
            sr_cnt = int(conn.execute("SELECT COUNT(*) FROM stage_runs").fetchone()[0])
            cio_cnt = int(conn.execute("SELECT COUNT(*) FROM container_io").fetchone()[0])
        db_bytes = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self._db_path}{suffix}")
            try:
                db_bytes += p.stat().st_size
            except OSError:
                pass
        return GcIndexSnapshot(
            ac_rows=ac_rows,
            ref_rows=ref_rows,
            run_rows=run_rows,
            inv_rows=inv_rows,
            stage_run_max_ts=sr_max,
            stage_run_count=sr_cnt,
            container_io_count=cio_cnt,
            db_size_bytes=db_bytes,
        )

    def gc_delete_rows(
        self,
        *,
        ac_keys: Sequence[tuple[str, str]],
        run_ids: Sequence[str],
        invocation_ids: Sequence[str],
    ) -> tuple[int, int, int]:
        """Atomically delete evicted cache rows (NEVER touches `refs` or telemetry tables)."""
        ac_del = run_del = inv_del = 0
        with self._connect() as conn:
            if ac_keys:
                ac_del = conn.executemany(
                    "DELETE FROM action_cache WHERE action_key=? AND namespace=?",
                    ac_keys,
                ).rowcount
            if run_ids:
                run_del = conn.executemany(
                    "DELETE FROM runs WHERE run_id=?",
                    [(rid,) for rid in run_ids],
                ).rowcount
            if invocation_ids:
                inv_del = conn.executemany(
                    "DELETE FROM invocations WHERE job_id=?",
                    [(jid,) for jid in invocation_ids],
                ).rowcount
        total_del = max(0, ac_del) + max(0, run_del) + max(0, inv_del)
        if total_del > 0:
            try:
                conn = sqlite3.connect(str(self._db_path), timeout=30.0, isolation_level=None)
                try:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    if total_del >= 50:
                        conn.execute("VACUUM")
                finally:
                    conn.close()
            except sqlite3.OperationalError:
                pass
        return max(0, ac_del), max(0, run_del), max(0, inv_del)

    def record_stage_run(self, record: StageRunRecord) -> bool:
        return self._run(_STAGE_RUN_INSERT_SQL, _stage_run_params(record)) > 0

    def record_stage_runs(self, records: Sequence[StageRunRecord]) -> int:
        if not records:
            return 0
        inserted = 0
        with self._connect() as conn:
            for rec in records:
                rc = conn.execute(_STAGE_RUN_INSERT_SQL, _stage_run_params(rec)).rowcount
                inserted += max(0, rc)
        return inserted

    def query_stage_runs(
        self,
        *,
        exact_op: str | None = None,
        op_substr: str | None = None,
        runner_node: str | None = None,
        gpu_model: str | None = None,
        status: StageRunStatus | None = None,
        limit: int = 100,
    ) -> list[StageRunRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if exact_op is not None:
            clauses.append("op = ?")
            params.append(exact_op)
        if op_substr is not None:
            esc = op_substr.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("op LIKE ? ESCAPE '\\'")
            params.append(f"%{esc}%")
        if runner_node is not None:
            clauses.append("runner_node = ?")
            params.append(runner_node)
        if gpu_model is not None:
            clauses.append("gpu_model = ?")
            params.append(gpu_model)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if isinstance(limit, bool) or limit <= 0:
            raise ValueError(f"limit must be a positive integer, got {limit!r}")
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        sql = f"SELECT * FROM stage_runs {where}ORDER BY ts_ms DESC, id DESC LIMIT ?"
        params.append(int(limit))
        return [_stage_run_from_row(r) for r in self._rows(sql, tuple(params))]

    def known_stage_run_ids(self) -> set[str]:
        return {str(r[0]) for r in self._rows("SELECT DISTINCT run_id FROM stage_runs")}

    def record_container_io(self, stats: ContainerIoStats) -> bool:
        return (
            self._run(
                "INSERT OR IGNORE INTO container_io ("
                "run_id, ts_ms, runner_node, hydrated_bytes, hydrate_s,"
                "mirrored_bytes, mirror_s, flush_s, cold_start_s, transport"
                ") VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    stats.run_id,
                    stats.ts_ms,
                    stats.runner_node,
                    stats.hydrated_bytes,
                    stats.hydrate_s,
                    stats.mirrored_bytes,
                    stats.mirror_s,
                    stats.flush_s,
                    stats.cold_start_s,
                    stats.transport,
                ),
            )
            > 0
        )

    def query_container_io(
        self, *, runner_node: str | None = None, limit: int = 32
    ) -> list[ContainerIoStats]:
        if isinstance(limit, bool) or limit <= 0:
            raise ValueError(f"limit must be a positive integer, got {limit!r}")
        if runner_node is not None:
            sql = (
                "SELECT * FROM container_io WHERE runner_node=? "
                "ORDER BY ts_ms DESC LIMIT ?"
            )
            rows = self._rows(sql, (runner_node, int(limit)))
        else:
            sql = "SELECT * FROM container_io ORDER BY ts_ms DESC LIMIT ?"
            rows = self._rows(sql, (int(limit),))
        return [
            ContainerIoStats(
                run_id=str(r["run_id"]),
                ts_ms=int(r["ts_ms"]),
                runner_node=str(r["runner_node"]),
                hydrated_bytes=int(r["hydrated_bytes"]),
                hydrate_s=float(r["hydrate_s"]),
                mirrored_bytes=int(r["mirrored_bytes"]),
                mirror_s=float(r["mirror_s"]),
                flush_s=float(r["flush_s"]),
                cold_start_s=float(r["cold_start_s"]),
                transport=str(r["transport"]),
            )
            for r in rows
        ]


class _IndexedStoreMixin:
    _index: _SqliteAcIndex

    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef:
        raise NotImplementedError

    def put_manifest(self, entries: Sequence[dict[str, Any]]) -> ArtifactRef:
        manifest = {"kind": "manifest/v0", "entries": sorted(entries, key=lambda e: str(e["path"]))}
        validated = _validate_manifest(manifest)
        payload_bytes = sum(int(e["size"]) for e in validated)
        file_count = len(validated)
        ref = self.put_bytes(canonical_json(manifest).encode("utf-8"), media_type=_MANIFEST_MT)
        return ArtifactRef(
            ref.digest,
            ref.size_bytes,
            "manifest",
            _MANIFEST_MT,
            payload_bytes=payload_bytes,
            file_count=file_count,
        )

    def ac_get_history(self, op: str, *, limit: int = 2) -> list[tuple[str, dict[str, Any]]]:
        return self._index.ac_history(op, limit=limit)

    def ac_find_by_output(self, digest: str) -> ActionRecord | None:
        return self._index.ac_find_by_output(digest)

    def record_invocation(self, job_id: str, invocation: Mapping[str, Any]) -> None:
        self._index.record_invocation(job_id, invocation)

    def get_invocation(self, job_id: str) -> dict[str, Any] | None:
        return self._index.get_invocation(job_id)

    def record_run(self, run_id: str, manifest: Mapping[str, Any]) -> None:
        self._index.record_run(run_id, manifest)

    def get_run(self, run_id: str, *, touch: bool = True) -> dict[str, Any] | None:
        return self._index.get_run(run_id, touch=touch)

    def ref_put(self, uri: str, digest: str, *, media_type: str = "") -> dict[str, Any]:
        return self._index.ref_put(uri, digest, media_type)

    def ref_get(self, uri: str, *, touch: bool = True) -> dict[str, Any] | None:
        return self._index.ref_get(uri, touch=touch)

    def gc_snapshot(self) -> GcIndexSnapshot:
        return self._index.gc_snapshot()

    def gc_delete_rows(
        self,
        *,
        ac_keys: Sequence[tuple[str, str]],
        run_ids: Sequence[str],
        invocation_ids: Sequence[str],
    ) -> tuple[int, int, int]:
        return self._index.gc_delete_rows(
            ac_keys=ac_keys, run_ids=run_ids, invocation_ids=invocation_ids
        )

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        return self._index.ref_ls(prefix)

    def ref_rm(self, uri: str) -> bool:
        return self._index.ref_rm(uri)

    def record_stage_run(self, record: StageRunRecord) -> bool:
        return self._index.record_stage_run(record)

    def record_stage_runs(self, records: Sequence[StageRunRecord]) -> int:
        return self._index.record_stage_runs(records)

    def query_stage_runs(
        self,
        *,
        exact_op: str | None = None,
        op_substr: str | None = None,
        runner_node: str | None = None,
        gpu_model: str | None = None,
        status: StageRunStatus | None = None,
        limit: int = 100,
    ) -> list[StageRunRecord]:
        return self._index.query_stage_runs(
            exact_op=exact_op,
            op_substr=op_substr,
            runner_node=runner_node,
            gpu_model=gpu_model,
            status=status,
            limit=limit,
        )

    def known_stage_run_ids(self) -> set[str]:
        return self._index.known_stage_run_ids()

    def record_container_io(self, stats: ContainerIoStats) -> bool:
        return self._index.record_container_io(stats)

    def query_container_io(
        self, *, runner_node: str | None = None, limit: int = 32
    ) -> list[ContainerIoStats]:
        return self._index.query_container_io(runner_node=runner_node, limit=limit)


@dataclass(frozen=True, slots=True)
class _LocalBlobEntry:
    digest: str
    path: Path
    size_bytes: int
    mtime_ns: int


@dataclass(slots=True)
class _InFlightHydration:
    event: threading.Event
    is_background: bool = False
    error: BaseException | None = None


class LocalStore(_IndexedStoreMixin):
    """Local filesystem CAS + SQLite WAL AC, with optional tiered shared `backing_dir`."""

    def __init__(
        self,
        cas_dir: Path,
        ac_db: Path | None = None,
        *,
        backing_dir: Path | None = None,
        backing_gcs: BackingBlobBackend | None = None,
        identity_hex: str = "local",
        async_backing: bool = False,
        max_local_bytes: int | None = None,
    ) -> None:
        if max_local_bytes is not None and (
            isinstance(max_local_bytes, bool)
            or not isinstance(max_local_bytes, int)
            or max_local_bytes < 1
        ):
            raise ValueError(
                f"max_local_bytes must be a positive int or None, got {max_local_bytes!r}"
            )
        if max_local_bytes is not None and backing_dir is None:
            raise ValueError(
                "max_local_bytes requires backing_dir to be set (cannot evict local CAS "
                "blobs without a durable backing store)"
            )
        if backing_gcs is not None and backing_dir is None:
            raise ValueError("backing_gcs requires backing_dir to be set")
        self.cas_dir = Path(cas_dir)
        self.blobs_dir = self.cas_dir / "blobs" / "sha256"
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.backing_dir = Path(backing_dir) if backing_dir is not None else None
        self._backing_gcs: BackingBlobBackend | None = backing_gcs
        self.max_local_bytes = max_local_bytes
        ident = identity_hex or "local"
        if not _IDENT_RE.match(ident):
            raise ValueError(f"Invalid identity_hex: {identity_hex!r}")
        self.identity_hex = ident
        self._index = _SqliteAcIndex(ac_db if ac_db is not None else (self.cas_dir / "ac.sqlite3"))
        self._backing_lock = threading.Lock()
        self._backing_blob_futures: list[Future[Any]] = []
        self._backing_ac_futures: list[Future[Any]] = []
        self._backing_blob_error: BaseException | None = None
        self._in_flight_mirrors: dict[str, Future[Any]] = {}
        self._confirmed_mirrored: dict[str, int] = {}
        self._pending_mirror_counts: dict[str, int] = {}
        self._sync_mirror_in_flight: set[str] = set()
        self._backing_hydrated_bytes: int = 0
        self._backing_hydrated_blobs: int = 0
        self._backing_bg_hydrated_bytes: int = 0
        self._backing_bg_hydrated_blobs: int = 0
        self._backing_hydrate_wall_s: float = 0.0
        self._hydrate_span_seq: int = 0
        self._active_hydrate_starts: dict[int, float] = {}
        self._pending_hydrate_spans: list[tuple[float, float]] = []
        self._backing_mirrored_bytes: int = 0
        self._backing_mirrored_blobs: int = 0
        self._backing_mirror_wall_s: float = 0.0
        self._mirror_span_start: float | None = None
        self._verified_lock = threading.Lock()
        self._verified_local: dict[str, tuple[int, int, int, int, int]] = {}
        self._hydrate_lock = threading.Lock()
        self._in_flight_hydrations: dict[str, _InFlightHydration] = {}
        self._hydrate_mem_sem: threading.BoundedSemaphore | None = None
        self._hydrate_ready_budget: _ReadyMemBudget | None = None
        self._evict_cond = threading.Condition()
        self._lru_seq: int = 0
        self._lru_access: dict[str, int] = {}
        self._reader_pins: dict[str, dict[int, int]] = {}
        self._reserved_bytes: int = 0
        async_enabled = self.backing_dir is not None and async_backing
        self._backing_pool: ThreadPoolExecutor | None = (
            ThreadPoolExecutor(
                max_workers=_MIRROR_WORKERS, thread_name_prefix="work-cas-backing"
            )
            if async_enabled
            else None
        )
        self._backing_ac_pool: ThreadPoolExecutor | None = (
            ThreadPoolExecutor(max_workers=1, thread_name_prefix="work-cas-ac")
            if async_enabled
            else None
        )

    def backing_stats(self) -> BackingTransferStats:
        """Return cumulative backing-store hydration and mirror counters for this session."""
        with self._backing_lock:
            extra_m = (
                max(0.0, time.monotonic() - self._mirror_span_start)
                if self._mirror_span_start is not None
                else 0.0
            )
            extra_h = sum(e - s for s, e in self._pending_hydrate_spans)
            return BackingTransferStats(
                hydrated_bytes=self._backing_hydrated_bytes,
                hydrated_blobs=self._backing_hydrated_blobs,
                mirrored_bytes=self._backing_mirrored_bytes,
                mirrored_blobs=self._backing_mirrored_blobs,
                mirror_wall_s=self._backing_mirror_wall_s + extra_m,
                transport=(
                    self._backing_gcs.transport_label
                    if self._backing_gcs is not None
                    else "fuse"
                ),
                hydrate_wall_s=self._backing_hydrate_wall_s + extra_h,
                bg_hydrated_bytes=self._backing_bg_hydrated_bytes,
                bg_hydrated_blobs=self._backing_bg_hydrated_blobs,
            )

    def _mark_confirmed_mirrored(self, digest: str, size_bytes: int) -> None:
        with self._backing_lock:
            self._confirmed_mirrored[digest] = size_bytes

    def _get_hydrate_mem_budget(
        self,
    ) -> tuple[threading.BoundedSemaphore, _ReadyMemBudget]:
        with self._hydrate_lock:
            if self._hydrate_mem_sem is None or self._hydrate_ready_budget is None:
                sem_cap = _HYDRATE_MAX_INFLIGHT
                self._hydrate_mem_sem = threading.BoundedSemaphore(sem_cap)
                self._hydrate_ready_budget = _ReadyMemBudget(sem_cap // 2)
            return self._hydrate_mem_sem, self._hydrate_ready_budget

    def _backing_blob_size(
        self, digest: str, *, cancel_event: threading.Event | None = None
    ) -> int | None:
        """Return backing blob byte size (direct GCS when configured, else FUSE backing_dir)."""
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        with self._backing_lock:
            if (confirmed := self._confirmed_mirrored.get(digest)) is not None:
                return confirmed
        if self._backing_gcs is not None:
            sz = (
                self._backing_gcs.blob_size(digest)
                if cancel_event is None
                else self._backing_gcs.blob_size(digest, cancel_event=cancel_event)
            )
            if sz is not None:
                self._mark_confirmed_mirrored(digest, sz)
            return sz
        if (bp := self._backing_blob_path(digest)) is not None:
            try:
                st = bp.stat()
                if stat.S_ISREG(st.st_mode):
                    return st.st_size
            except FileNotFoundError:
                pass
        return None

    def _probe_unconfirmed_gcs_off_lock(self, digests: Iterable[str]) -> bool:
        """Best-effort off-lock GCS stat populating `_confirmed_mirrored`; returns True if any."""
        if self._backing_gcs is None:
            return False
        to_check: list[str] = []
        with self._backing_lock:
            for d in digests:
                if d not in self._confirmed_mirrored and d not in self._pending_mirror_counts:
                    to_check.append(d)
        confirmed_any = False
        for d in to_check:
            try:
                sz = self._backing_gcs.blob_size(d)
            except Exception:
                continue
            if sz is not None:
                self._mark_confirmed_mirrored(d, sz)
                confirmed_any = True
        return confirmed_any

    def _begin_hydrate_span(self) -> tuple[int, float]:
        with self._backing_lock:
            self._hydrate_span_seq += 1
            span_id = self._hydrate_span_seq
            t0 = time.monotonic()
            self._active_hydrate_starts[span_id] = t0
            return span_id, t0

    def _merge_completed_hydrate_span_locked(self, t0: float, t1: float) -> None:
        merged: list[tuple[float, float]] = []
        cur_s, cur_e = t0, t1
        inserted = False
        for s, e in self._pending_hydrate_spans:
            if e < cur_s:
                merged.append((s, e))
            elif cur_e < s:
                if not inserted:
                    merged.append((cur_s, cur_e))
                    inserted = True
                merged.append((s, e))
            else:
                cur_s = min(cur_s, s)
                cur_e = max(cur_e, e)
        if not inserted:
            merged.append((cur_s, cur_e))
        self._pending_hydrate_spans = merged

    def _flush_completed_hydrate_spans_locked(self) -> None:
        if not self._active_hydrate_starts:
            for s, e in self._pending_hydrate_spans:
                self._backing_hydrate_wall_s += e - s
            self._pending_hydrate_spans.clear()
            return
        min_active = min(self._active_hydrate_starts.values())
        keep: list[tuple[float, float]] = []
        for s, e in self._pending_hydrate_spans:
            if e <= min_active:
                self._backing_hydrate_wall_s += e - s
            else:
                keep.append((s, e))
        self._pending_hydrate_spans = keep

    def _end_hydrate_span(self, span_id: int, t0: float, *, completed: bool) -> None:
        t1 = time.monotonic()
        with self._backing_lock:
            self._active_hydrate_starts.pop(span_id, None)
            if completed and t1 > t0:
                self._merge_completed_hydrate_span_locked(t0, t1)
            self._flush_completed_hydrate_spans_locked()

    def _record_backing_hydrated(self, num_bytes: int, *, background: bool = False) -> None:
        with self._backing_lock:
            self._backing_hydrated_bytes += num_bytes
            self._backing_hydrated_blobs += 1
            if background:
                self._backing_bg_hydrated_bytes += num_bytes
                self._backing_bg_hydrated_blobs += 1

    def _record_backing_mirrored(self, num_bytes: int) -> None:
        with self._backing_lock:
            self._backing_mirrored_bytes += num_bytes
            self._backing_mirrored_blobs += 1

    def _latch_backing_blob_error(self, exc: BaseException) -> None:
        with self._backing_lock:
            if self._backing_blob_error is None:
                self._backing_blob_error = exc

    def _mark_verified_local(self, digest: str, path: Path) -> None:
        try:
            sig = _blob_stat_sig(path)
        except OSError:
            return
        if sig[4] & _WRITE_BITS:
            return
        with self._verified_lock:
            self._verified_local[digest] = sig

    def _invalidate_verified_local(self, digest: str) -> None:
        with self._verified_lock:
            self._verified_local.pop(digest, None)

    def _verify_or_trust_local_blob(self, digest: str, path: Path) -> None:
        """Verify `path` matches `digest`, skipping re-hash iff already verified this session."""
        cur_sig = _blob_stat_sig(path)
        if not (cur_sig[4] & _WRITE_BITS):
            with self._verified_lock:
                if self._verified_local.get(digest) == cur_sig:
                    return
        if sha256_file(path) != digest:
            self._invalidate_verified_local(digest)
            raise IntegrityError(f"Local CAS blob corrupted for {digest}")
        try:
            after_sig = _blob_stat_sig(path)
        except OSError:
            return
        if after_sig == cur_sig and not (after_sig[4] & _WRITE_BITS):
            with self._verified_lock:
                self._verified_local[digest] = after_sig

    @property
    def _eviction_active(self) -> bool:
        return self.max_local_bytes is not None

    def _touch_lru(self, digest: str) -> None:
        if not self._eviction_active:
            return
        with self._evict_cond:
            self._lru_seq += 1
            self._lru_access[digest] = self._lru_seq

    def expand_local_manifest_digests(
        self, digest: str, *, ignore_corrupt: bool = False
    ) -> tuple[str, ...] | None:
        """Return child blob digests for a locally cached manifest, or `None` if absent.

        Never hydrates from `backing_dir`. When `ignore_corrupt=False` (default), corrupt
        local bytes or invalid manifest JSON raise loudly; when `ignore_corrupt=True`,
        corrupt/unreadable local manifests return `None` so callers can defer failure to
        the owning step's demand read.
        """
        try:
            raw = self.read_local_bytes_if_present(digest)
            if raw is None:
                return None
            entries = _validate_manifest(json.loads(raw.decode("utf-8")))
        except (
            IntegrityError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            OSError,
        ):
            if not ignore_corrupt:
                raise
            return None
        return tuple(str(item["address"]) for item in entries)

    def touch_refs(
        self, refs: Iterable[ArtifactRef], *, ignore_corrupt_manifests: bool = False
    ) -> None:
        """Refresh LRU recency for locally present `refs` (and local manifest children).

        Only reads local bytes for `kind == "manifest"` refs; never reads or hashes data blobs.
        When `ignore_corrupt_manifests=True`, SHA-corrupted or invalid manifest payloads are
        skipped during LRU expansion so future steps never crash earlier stages.
        """
        if not self._eviction_active:
            return
        expanded: list[str] = []
        manifest_children_cache: dict[str, tuple[str, ...]] = {}
        for ref in refs:
            raw_d = ref.digest
            if not self.blob_path(raw_d).is_file():
                continue
            expanded.append(raw_d)
            if ref.kind == "manifest":
                children = manifest_children_cache.get(raw_d)
                if children is None:
                    loaded = self.expand_local_manifest_digests(
                        raw_d, ignore_corrupt=ignore_corrupt_manifests
                    )
                    children = () if loaded is None else loaded
                    manifest_children_cache[raw_d] = children
                for cd in children:
                    if self.blob_path(cd).is_file():
                        expanded.append(cd)
        if not expanded:
            return
        with self._evict_cond:
            for d in expanded:
                if self.blob_path(d).is_file():
                    self._lru_seq += 1
                    self._lru_access[d] = self._lru_seq

    def missing_ref_digests(
        self, refs: Iterable[ArtifactRef], *, ignore_corrupt_manifests: bool = False
    ) -> frozenset[str]:
        """Return digests for `refs` (and local manifest children) not yet on local disk.

        When a locally present manifest has missing child blobs, both the manifest digest
        and its missing child digests are returned so callers can match either level.
        Raises loudly on corrupt local manifests unless `ignore_corrupt_manifests=True`.
        """
        missing: set[str] = set()
        seen_manifests: set[str] = set()
        for ref in refs:
            d = ref.digest
            if ref.kind != "manifest":
                if not self.blob_path(d).is_file():
                    missing.add(d)
                continue
            if d in seen_manifests:
                continue
            seen_manifests.add(d)
            if not self.blob_path(d).is_file():
                missing.add(d)
                continue
            children = self.expand_local_manifest_digests(
                d, ignore_corrupt=ignore_corrupt_manifests
            )
            if children is None:
                if not self.blob_path(d).is_file():
                    missing.add(d)
                continue
            child_missing = [cd for cd in children if not self.blob_path(cd).is_file()]
            if child_missing:
                missing.add(d)
                missing.update(child_missing)
        return frozenset(missing)

    def _iter_local_blobs(self) -> list[_LocalBlobEntry]:
        items: list[_LocalBlobEntry] = []
        for fanout in self.blobs_dir.iterdir():
            if not fanout.is_dir() or fanout.name.startswith("."):
                continue
            for fp in fanout.iterdir():
                if fp.name.startswith(".") or len(fp.name) != 64:
                    continue
                try:
                    st = fp.stat()
                except FileNotFoundError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    items.append(
                        _LocalBlobEntry(
                            digest=f"sha256:{fp.name}",
                            path=fp,
                            size_bytes=st.st_size,
                            mtime_ns=st.st_mtime_ns,
                        )
                    )
        return items

    def _is_verified_mirrored(self, entry: _LocalBlobEntry) -> bool:
        if self._backing_gcs is not None:
            with self._backing_lock:
                return self._confirmed_mirrored.get(entry.digest) == entry.size_bytes
        bp = self._backing_blob_path(entry.digest)
        if bp is not None and bp.is_file():
            try:
                return bp.stat().st_size == entry.size_bytes
            except FileNotFoundError:
                pass
        return False

    def _evict_mirrored_lru_locked(
        self, incoming_bytes: int, protect_digests: frozenset[str]
    ) -> tuple[int, bool]:
        assert self.max_local_bytes is not None
        blobs = self._iter_local_blobs()
        total = sum(entry.size_bytes for entry in blobs)
        if total + self._reserved_bytes + incoming_bytes <= self.max_local_bytes:
            return total, False
        cur_tid = threading.get_ident()
        blocked_by_other_reader = False
        blobs.sort(
            key=lambda e: (self._lru_access.get(e.digest, 0), e.mtime_ns, e.digest)
        )
        for entry in blobs:
            if total + self._reserved_bytes + incoming_bytes <= self.max_local_bytes:
                break
            if entry.digest in protect_digests or self._is_mirror_pending(entry.digest):
                continue
            pin_map = self._reader_pins.get(entry.digest)
            if pin_map:
                if (
                    any(tid != cur_tid for tid in pin_map)
                    and cur_tid not in pin_map
                    and self._is_verified_mirrored(entry)
                ):
                    blocked_by_other_reader = True
                continue
            if not self._is_verified_mirrored(entry) or self._is_mirror_pending(entry.digest):
                continue
            try:
                _unlink_force(entry.path)
            except FileNotFoundError:
                pass
            self._invalidate_verified_local(entry.digest)
            self._lru_access.pop(entry.digest, None)
            total -= entry.size_bytes
        return total, blocked_by_other_reader

    @contextmanager
    def _reserve_local_capacity(
        self,
        incoming_bytes: int,
        *,
        protect_digests: frozenset[str] = frozenset(),
        target_digest: str | None = None,
        non_evicting: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> Iterator[bool]:
        """Reserve local capacity; yields `True` if `target_digest` already exists on disk."""
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        if not self._eviction_active or incoming_bytes <= 0:
            yield False
            return
        assert self.max_local_bytes is not None
        if incoming_bytes > self.max_local_bytes:
            if non_evicting:
                raise _PrefetchSkippedNoSpace()
            raise OSError(
                errno.ENOSPC,
                f"Blob ({incoming_bytes} bytes) exceeds max_local_bytes={self.max_local_bytes}",
            )
        reserved_here = 0
        already_present = False
        probed_gcs: set[str] = set()
        try:
            while True:
                need_flush = False
                probe_candidates: list[str] = []
                with self._evict_cond:
                    if cancel_event is not None and cancel_event.is_set():
                        raise _HydrationCancelled()
                    if target_digest is not None and self.blob_path(target_digest).is_file():
                        already_present = True
                        break
                    if non_evicting:
                        total = sum(e.size_bytes for e in self._iter_local_blobs())
                        if total + self._reserved_bytes + incoming_bytes <= self.max_local_bytes:
                            self._reserved_bytes += incoming_bytes
                            reserved_here = incoming_bytes
                            break
                        raise _PrefetchSkippedNoSpace()
                    total, blocked_by_reader = self._evict_mirrored_lru_locked(
                        incoming_bytes, protect_digests
                    )
                    if total + self._reserved_bytes + incoming_bytes <= self.max_local_bytes:
                        self._reserved_bytes += incoming_bytes
                        reserved_here = incoming_bytes
                        break
                    if self._backing_gcs is not None:
                        cur_tid = threading.get_ident()
                        with self._backing_lock:
                            probe_candidates = [
                                e.digest
                                for e in self._iter_local_blobs()
                                if e.digest not in protect_digests
                                and e.digest not in probed_gcs
                                and e.digest not in self._confirmed_mirrored
                                and e.digest not in self._pending_mirror_counts
                                and cur_tid not in (self._reader_pins.get(e.digest) or ())
                            ]
                    if not probe_candidates:
                        with self._backing_lock:
                            has_pending = bool(self._pending_mirror_counts)
                        wait_timeout = 0.05 if cancel_event is not None else 5.0
                        if self._reserved_bytes > 0 or blocked_by_reader:
                            self._evict_cond.wait(timeout=wait_timeout)
                            continue
                        if has_pending:
                            if self._backing_pool is not None:
                                need_flush = True
                            else:
                                self._evict_cond.wait(timeout=wait_timeout)
                                continue
                        else:
                            raise OSError(
                                errno.ENOSPC,
                                f"Local CAS cannot fit {incoming_bytes} bytes within "
                                f"max_local_bytes={self.max_local_bytes} "
                                f"({total} bytes un-mirrored/pinned on local disk)",
                            )
                if cancel_event is not None and cancel_event.is_set():
                    raise _HydrationCancelled()
                if probe_candidates:
                    probed_gcs.update(probe_candidates)
                    self._probe_unconfirmed_gcs_off_lock(probe_candidates)
                    continue
                if need_flush:
                    self.flush()
            yield already_present
        finally:
            if reserved_here > 0:
                with self._evict_cond:
                    self._reserved_bytes -= reserved_here
                    self._evict_cond.notify_all()

    def _release_reader_pin(self, digest: str, tid: int) -> None:
        with self._evict_cond:
            cur_map = self._reader_pins.get(digest)
            if cur_map is not None:
                rem = cur_map.get(tid, 0) - 1
                if rem <= 0:
                    cur_map.pop(tid, None)
                else:
                    cur_map[tid] = rem
                if not cur_map:
                    self._reader_pins.pop(digest, None)
            self._evict_cond.notify_all()

    @contextmanager
    def pin_blob(self, digest: str) -> Iterator[Path]:
        """Refcount-pin `digest` so eviction cannot unlink it while a reader is active."""
        if self.backing_dir is None:
            yield self._require_blob(digest)
            return
        tid = threading.get_ident()
        with self._evict_cond:
            tmap = self._reader_pins.setdefault(digest, {})
            tmap[tid] = tmap.get(tid, 0) + 1
        try:
            yield self._require_blob(digest)
        finally:
            self._release_reader_pin(digest, tid)

    def read_local_bytes_if_present(self, digest: str) -> bytes | None:
        """Read & verify locally cached bytes for `digest` while pinned (never hydrates)."""
        local = self.blob_path(digest)
        data: bytes
        if self.backing_dir is None:
            try:
                data = local.read_bytes()
            except FileNotFoundError:
                return None
        else:
            tid = threading.get_ident()
            with self._evict_cond:
                if not local.is_file():
                    return None
                tmap = self._reader_pins.setdefault(digest, {})
                tmap[tid] = tmap.get(tid, 0) + 1
            try:
                try:
                    data = local.read_bytes()
                except FileNotFoundError:
                    return None
            finally:
                self._release_reader_pin(digest, tid)
        if sha256_bytes(data) != digest:
            raise IntegrityError(f"Local CAS blob corrupted for {digest}")
        return data

    def release_mirrored_blobs(self, digests: Iterable[str]) -> int:
        """Unlink local copies of `digests` verified-mirrored on `backing_dir`.

        Never unlinks local-only blobs (`backing_dir is None`), un-mirrored blobs,
        pending-mirror blobs, or reader-pinned blobs. Returns local bytes freed.
        """
        if self.backing_dir is None:
            return 0
        targets = set(digests)
        if not targets:
            return 0
        if self._backing_gcs is not None:
            self._probe_unconfirmed_gcs_off_lock(targets)
        freed = 0
        with self._evict_cond:
            for digest in targets:
                local = self.blob_path(digest)
                if self._reader_pins.get(digest) or self._is_mirror_pending(digest):
                    continue
                try:
                    st = local.stat()
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                entry = _LocalBlobEntry(
                    digest=digest,
                    path=local,
                    size_bytes=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                )
                if not self._is_verified_mirrored(entry) or self._is_mirror_pending(digest):
                    continue
                try:
                    _unlink_force(local)
                except FileNotFoundError:
                    continue
                self._invalidate_verified_local(digest)
                self._lru_access.pop(digest, None)
                freed += entry.size_bytes
            if freed > 0:
                self._evict_cond.notify_all()
        return freed

    def _enqueue_backing_ac(self, fn: Callable[..., Any], *args: Any) -> None:
        """Run an AC write/invalidation strictly AFTER all prior blob mirrors succeed."""
        if self._backing_ac_pool is None:
            fn(*args)
            return
        with self._backing_lock:
            latched = self._backing_blob_error
            barrier_blobs = list(self._backing_blob_futures)

            def _run_after_blobs(
                _latched: BaseException | None = latched,
                _deps: list[Future[Any]] = barrier_blobs,
                _fn: Callable[..., Any] = fn,
                _args: tuple[Any, ...] = args,
            ) -> Any:
                if _latched is not None:
                    raise _latched
                for dep in _deps:
                    dep.result()
                with self._backing_lock:
                    if self._backing_blob_error is not None:
                        raise self._backing_blob_error
                return _fn(*_args)

            fut: Future[Any] = self._backing_ac_pool.submit(_run_after_blobs)
            self._backing_ac_futures = [
                f for f in self._backing_ac_futures if _keep_pending_or_failed(f)
            ]
            self._backing_ac_futures.append(fut)

    def flush(self) -> None:
        """Wait for all queued async backing-store uploads and re-raise any error."""
        with self._backing_lock:
            pending_blobs = list(self._backing_blob_futures)
            pending_ac = list(self._backing_ac_futures)
        first_exc: BaseException | None = None
        for fut in pending_blobs:
            try:
                fut.result()
            except BaseException as exc:
                self._latch_backing_blob_error(exc)
                if first_exc is None:
                    first_exc = exc
        for fut in pending_ac:
            try:
                fut.result()
            except BaseException as exc:
                if first_exc is None:
                    first_exc = exc
        with self._backing_lock:
            done_blobs = {f for f in pending_blobs if f.done()}
            done_ac = {f for f in pending_ac if f.done()}
            self._backing_blob_futures = [
                f
                for f in self._backing_blob_futures
                if _keep_pending_or_failed(f) and f not in done_blobs
            ]
            self._backing_ac_futures = [
                f
                for f in self._backing_ac_futures
                if _keep_pending_or_failed(f) and f not in done_ac
            ]
        if first_exc is not None:
            raise first_exc

    def close(self) -> None:
        """Flush pending backing uploads and shut down background workers."""
        try:
            self.flush()
        finally:
            if self._backing_ac_pool is not None:
                self._backing_ac_pool.shutdown(wait=True)
                self._backing_ac_pool = None
            if self._backing_pool is not None:
                self._backing_pool.shutdown(wait=True)
                self._backing_pool = None
            if self._backing_gcs is not None:
                self._backing_gcs.close()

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

    def _require_blob(
        self,
        digest: str,
        *,
        hydrate_workers: int | None = None,
        expected_size: int | None = None,
        cancel_event: threading.Event | None = None,
        non_evicting: bool = False,
        background: bool = False,
    ) -> Path:
        while True:
            if (local := self.blob_path(digest)).is_file():
                if not background:
                    self._touch_lru(digest)
                return local
            if cancel_event is not None and cancel_event.is_set():
                raise _HydrationCancelled()
            if (bp := self._backing_blob_path(digest)) is None:
                raise CasMissError(digest)
            if self._backing_gcs is None and not bp.is_file():
                raise CasMissError(digest)
            wait_flight: _InFlightHydration | None = None
            my_flight: _InFlightHydration | None = None
            with self._hydrate_lock:
                if local.is_file():
                    if not background:
                        self._touch_lru(digest)
                    return local
                existing = self._in_flight_hydrations.get(digest)
                if existing is not None:
                    wait_flight = existing
                else:
                    my_flight = _InFlightHydration(
                        event=threading.Event(), is_background=background
                    )
                    self._in_flight_hydrations[digest] = my_flight
            if wait_flight is not None:
                if cancel_event is None:
                    wait_flight.event.wait()
                else:
                    while not wait_flight.event.wait(timeout=0.05):
                        if cancel_event.is_set():
                            raise _HydrationCancelled()
                if wait_flight.error is not None:
                    raise wait_flight.error
                continue
            assert my_flight is not None
            try:
                if cancel_event is not None and cancel_event.is_set():
                    raise _HydrationCancelled()
                incoming_bytes = (
                    expected_size
                    if expected_size is not None
                    else self._backing_blob_size(digest, cancel_event=cancel_event)
                )
                if incoming_bytes is None:
                    raise CasMissError(digest)
                with self._reserve_local_capacity(
                    incoming_bytes,
                    protect_digests=frozenset({digest}),
                    target_digest=digest,
                    non_evicting=non_evicting,
                    cancel_event=cancel_event,
                ) as already_present:
                    if local.is_file():
                        if not background:
                            self._touch_lru(digest)
                        return local
                    if already_present:
                        continue
                    if cancel_event is not None and cancel_event.is_set():
                        raise _HydrationCancelled()
                    tmp = self.blobs_dir / f".hyd.{os.getpid()}.{uuid.uuid4().hex}"
                    eff_mem_sem, eff_ready_budget = self._get_hydrate_mem_budget()
                    span_id, span_t0 = self._begin_hydrate_span()
                    span_completed = False
                    try:
                        if self._backing_gcs is not None:
                            actual_digest = self._backing_gcs.hydrate_blob_to_temp(
                                digest,
                                tmp,
                                incoming_bytes,
                                max_workers=hydrate_workers,
                                cancel_event=cancel_event,
                                mem_sem=eff_mem_sem,
                                ready_budget=eff_ready_budget,
                            )
                        else:
                            actual_digest = _hydrate_backing_blob(
                                bp,
                                tmp,
                                incoming_bytes,
                                max_workers=hydrate_workers,
                                cancel_event=cancel_event,
                                mem_sem=eff_mem_sem,
                                ready_budget=eff_ready_budget,
                            )
                        if actual_digest != digest:
                            raise IntegrityError(f"Backing CAS blob corrupted for {digest}")
                        self._commit_blob(tmp, local, digest)
                        self._mark_confirmed_mirrored(digest, incoming_bytes)
                        self._record_backing_hydrated(incoming_bytes, background=background)
                        span_completed = True
                        if not background:
                            self._touch_lru(digest)
                        return local
                    finally:
                        self._end_hydrate_span(span_id, span_t0, completed=span_completed)
                        _unlink_force(tmp)
            except (_HydrationCancelled, _PrefetchSkippedNoSpace):
                # Leave my_flight.error=None so any coalesced foreground waiter retries cleanly.
                raise
            except BaseException as exc:
                # Never propagate speculative background failures (e.g., bad size_hint or
                # transient errors) to coalesced foreground waiters; let foreground retry with
                # authoritative parameters while foreground-owned errors still propagate.
                if not my_flight.is_background:
                    my_flight.error = exc
                raise
            finally:
                with self._hydrate_lock:
                    self._in_flight_hydrations.pop(digest, None)
                    my_flight.event.set()

    def prefetch_blobs(
        self,
        digests: Iterable[str],
        *,
        size_hints: Mapping[str, int] | None = None,
        cancel_event: threading.Event | None = None,
        non_evicting: bool = False,
        background: bool = False,
    ) -> tuple[int, int]:
        """Hydrate missing backing blobs into local CAS in parallel, respecting capacity."""
        if self.backing_dir is None:
            return 0, 0
        if cancel_event is not None and cancel_event.is_set():
            return 0, 0
        candidates: list[str] = []
        seen: set[str] = set()
        for raw_d in digests:
            if raw_d in seen:
                continue
            seen.add(raw_d)
            if self.blob_path(raw_d).is_file():
                continue
            candidates.append(raw_d)
        if not candidates:
            return 0, 0

        resolved_sizes: dict[str, tuple[int, bool]] = {}
        need_stat: list[str] = []
        for d in candidates:
            hint_sz = size_hints.get(d) if size_hints is not None else None
            if (
                hint_sz is not None
                and not isinstance(hint_sz, bool)
                and isinstance(hint_sz, int)
                and hint_sz >= 0
            ):
                resolved_sizes[d] = (hint_sz, True)
            else:
                need_stat.append(d)
        if len(need_stat) == 1:
            if not (cancel_event is not None and cancel_event.is_set()):
                try:
                    sz = self._backing_blob_size(need_stat[0], cancel_event=cancel_event)
                except _HydrationCancelled:
                    return 0, 0
                if sz is not None:
                    resolved_sizes[need_stat[0]] = (sz, False)
        elif len(need_stat) > 1:
            def _stat_one(digest: str) -> int | None:
                if cancel_event is not None and cancel_event.is_set():
                    return None
                try:
                    return self._backing_blob_size(digest, cancel_event=cancel_event)
                except _HydrationCancelled:
                    return None

            with ThreadPoolExecutor(
                max_workers=min(len(need_stat), _HYDRATE_WORKERS),
                thread_name_prefix="work-cas-stat",
            ) as stat_pool:
                for d, sz in zip(
                    need_stat, stat_pool.map(_stat_one, need_stat), strict=True
                ):
                    if sz is not None:
                        resolved_sizes[d] = (sz, False)
        if cancel_event is not None and cancel_event.is_set():
            return 0, 0

        missing: list[tuple[str, int, bool]] = [
            (d, resolved_sizes[d][0], resolved_sizes[d][1])
            for d in candidates
            if d in resolved_sizes
        ]
        if not missing:
            return 0, 0
        if self._eviction_active:
            assert self.max_local_bytes is not None
            if non_evicting:
                with self._evict_cond:
                    used = sum(e.size_bytes for e in self._iter_local_blobs())
                    free_budget = self.max_local_bytes - used - self._reserved_bytes
                fitting: list[tuple[str, int, bool]] = []
                acc = 0
                for item in missing:
                    if acc + item[1] <= free_budget:
                        fitting.append(item)
                        acc += item[1]
                missing = fitting
                if not missing:
                    return 0, 0
            elif sum(sz for _, sz, _ in missing) > self.max_local_bytes:
                return 0, 0

        chunk_bytes = _HYDRATE_CHUNK_BYTES
        before = self.backing_stats()

        def _hydrate_one(
            d: str,
            sz: int,
            from_hint: bool,
            per_w: int,
        ) -> None:
            if cancel_event is not None and cancel_event.is_set():
                return
            try:
                self._require_blob(
                    d,
                    hydrate_workers=per_w,
                    expected_size=sz,
                    cancel_event=cancel_event,
                    non_evicting=non_evicting,
                    background=background,
                )
            except (_HydrationCancelled, _PrefetchSkippedNoSpace):
                return
            except CasMissError:
                if not from_hint:
                    raise

        if len(missing) == 1:
            d0, sz0, fh0 = missing[0]
            _hydrate_one(d0, sz0, fh0, _HYDRATE_WORKERS)
        elif self._backing_gcs is None:
            # FUSE backing: preserve exact small/medium/large batching so multi-chunk
            # stragglers retain parallel chunk workers without oversubscribing threads.
            full_parallel_bytes = chunk_bytes * _HYDRATE_WORKERS
            small = [item for item in missing if item[1] <= chunk_bytes]
            medium = [item for item in missing if chunk_bytes < item[1] < full_parallel_bytes]
            large = [item for item in missing if item[1] >= full_parallel_bytes]

            def _run_fuse_batch(
                items: list[tuple[str, int, bool]], outer_w: int, per_blob_w: int
            ) -> None:
                if cancel_event is not None and cancel_event.is_set():
                    return
                if len(items) == 1:
                    d0, sz0, fh0 = items[0]
                    _hydrate_one(d0, sz0, fh0, per_blob_w)
                    return
                with ThreadPoolExecutor(
                    max_workers=min(len(items), outer_w), thread_name_prefix="work-cas-pre"
                ) as pool:
                    futs = [
                        pool.submit(_hydrate_one, d, sz, fh, per_blob_w)
                        for d, sz, fh in items
                    ]
                    try:
                        for fut in futs:
                            fut.result()
                    except BaseException:
                        for pending_f in futs:
                            pending_f.cancel()
                        raise

            if small:
                _run_fuse_batch(small, _HYDRATE_WORKERS, 1)
            if medium and not (cancel_event is not None and cancel_event.is_set()):
                per_w = (
                    _HYDRATE_WORKERS
                    if len(medium) == 1
                    else max(
                        min(2, _HYDRATE_WORKERS),
                        _HYDRATE_WORKERS // min(len(medium), 4),
                    )
                )
                outer_w = max(1, _HYDRATE_WORKERS // per_w)
                _run_fuse_batch(medium, outer_w, per_w)
            for d, sz, fh in large:
                if cancel_event is not None and cancel_event.is_set():
                    break
                _hydrate_one(d, sz, fh, _HYDRATE_WORKERS)
        else:
            # Direct GCS HTTP shares one bounded `_dl_pool` and store-wide RAM budget:
            # interleave small single-chunk blobs with priority so manifests/small files
            # never starve behind large blobs, while staying work-conserving once drained.
            single = [item for item in missing if item[1] <= chunk_bytes]
            multi = [item for item in missing if item[1] > chunk_bytes]
            outer_w = min(len(missing), _HYDRATE_WORKERS)
            max_multi_while_single = (
                outer_w - min(len(single), max(1, outer_w // 2))
                if single
                else outer_w
            )
            single_q: deque[tuple[str, int, bool]] = deque(single)
            multi_q: deque[tuple[str, int, bool]] = deque(multi)
            q_lock = threading.Lock()
            multi_active = 0
            first_err: BaseException | None = None

            def _worker() -> None:
                nonlocal multi_active, first_err
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        return
                    with q_lock:
                        if first_err is not None:
                            return
                        if multi_q and (not single_q or multi_active < max_multi_while_single):
                            item = multi_q.popleft()
                            is_multi = True
                            multi_active += 1
                        elif single_q:
                            item = single_q.popleft()
                            is_multi = False
                        else:
                            return
                    try:
                        d, sz, fh = item
                        _hydrate_one(d, sz, fh, _HYDRATE_WORKERS if is_multi else 1)
                    except BaseException as exc:
                        with q_lock:
                            if first_err is None:
                                first_err = exc
                        return
                    finally:
                        if is_multi:
                            with q_lock:
                                multi_active -= 1

            with ThreadPoolExecutor(
                max_workers=outer_w, thread_name_prefix="work-cas-pre"
            ) as pool:
                futs = [pool.submit(_worker) for _ in range(outer_w)]
                for fut in futs:
                    fut.result()
            if first_err is not None:
                raise first_err

        after = self.backing_stats()
        if background:
            return (
                after.bg_hydrated_bytes - before.bg_hydrated_bytes,
                after.bg_hydrated_blobs - before.bg_hydrated_blobs,
            )
        return (
            after.fg_hydrated_bytes - before.fg_hydrated_bytes,
            after.fg_hydrated_blobs - before.fg_hydrated_blobs,
        )

    def prefetch_refs(
        self,
        refs: Iterable[ArtifactRef],
        *,
        cancel_event: threading.Event | None = None,
        non_evicting: bool = False,
        background: bool = False,
    ) -> tuple[int, int]:
        """Hydrate missing backing blobs for a batch of blob/manifest `ArtifactRef`s."""
        if self.backing_dir is None:
            return 0, 0
        if cancel_event is not None and cancel_event.is_set():
            return 0, 0
        ref_list = list(refs)
        if not ref_list:
            return 0, 0
        manifest_digests: list[str] = []
        manifest_seen: set[str] = set()
        blob_digests: list[str] = []
        blob_seen: set[str] = set()
        # Drop any size hint where two refs/manifest entries disagree so authoritative stat runs.
        hints: dict[str, int | None] = {}

        def _record_hint(digest: str, size: int) -> None:
            if digest not in hints:
                hints[digest] = size
            elif hints[digest] != size:
                hints[digest] = None

        for r in ref_list:
            _record_hint(r.digest, r.size_bytes)
            if r.kind == "manifest":
                if r.digest not in manifest_seen:
                    manifest_seen.add(r.digest)
                    manifest_digests.append(r.digest)
            else:
                if r.digest not in blob_seen:
                    blob_seen.add(r.digest)
                    blob_digests.append(r.digest)
        before = self.backing_stats()
        if manifest_digests:
            manifest_hints = {
                d: sz for d in manifest_digests if (sz := hints.get(d)) is not None
            }
            self.prefetch_blobs(
                manifest_digests,
                size_hints=manifest_hints,
                cancel_event=cancel_event,
                non_evicting=non_evicting,
                background=background,
            )
            for md in manifest_digests:
                if cancel_event is not None and cancel_event.is_set():
                    break
                if non_evicting:
                    raw_m = self.read_local_bytes_if_present(md)
                    if raw_m is None:
                        continue
                else:
                    raw_m = self.get_bytes(md)
                entries = _validate_manifest(json.loads(raw_m.decode("utf-8")))
                for e in entries:
                    cd = str(e["address"])
                    _record_hint(cd, int(e["size"]))
                    if cd not in blob_seen:
                        blob_seen.add(cd)
                        blob_digests.append(cd)
        if blob_digests and not (cancel_event is not None and cancel_event.is_set()):
            blob_hints = {
                d: sz for d in blob_digests if (sz := hints.get(d)) is not None
            }
            self.prefetch_blobs(
                blob_digests,
                size_hints=blob_hints,
                cancel_event=cancel_event,
                non_evicting=non_evicting,
                background=background,
            )
        after = self.backing_stats()
        if background:
            return (
                after.bg_hydrated_bytes - before.bg_hydrated_bytes,
                after.bg_hydrated_blobs - before.bg_hydrated_blobs,
            )
        return (
            after.fg_hydrated_bytes - before.fg_hydrated_bytes,
            after.fg_hydrated_blobs - before.fg_hydrated_blobs,
        )

    def _is_mirror_pending(self, digest: str) -> bool:
        with self._backing_lock:
            return digest in self._pending_mirror_counts

    def _inc_pending_mirror_unlocked(self, digest: str) -> None:
        """Caller must hold BOTH `_evict_cond` and `_backing_lock`."""
        if not self._pending_mirror_counts and self._mirror_span_start is None:
            self._mirror_span_start = time.monotonic()
        self._pending_mirror_counts[digest] = self._pending_mirror_counts.get(digest, 0) + 1

    def _inc_pending_mirror_locked(self, digest: str) -> None:
        with self._backing_lock:
            self._inc_pending_mirror_unlocked(digest)

    def _inc_pending_mirror(self, digest: str) -> None:
        """Register an in-flight mirror under `_evict_cond -> _backing_lock` lock order."""
        with self._evict_cond:
            self._inc_pending_mirror_locked(digest)

    def _dec_pending_mirror_unlocked(self, digest: str) -> None:
        """Caller must hold BOTH `_evict_cond` and `_backing_lock`."""
        rem = self._pending_mirror_counts.get(digest, 0) - 1
        if rem <= 0:
            self._pending_mirror_counts.pop(digest, None)
        else:
            self._pending_mirror_counts[digest] = rem
        if not self._pending_mirror_counts and self._mirror_span_start is not None:
            self._backing_mirror_wall_s += max(0.0, time.monotonic() - self._mirror_span_start)
            self._mirror_span_start = None

    def _dec_pending_mirror_locked(self, digest: str) -> None:
        with self._backing_lock:
            self._dec_pending_mirror_unlocked(digest)

    def _dec_pending_mirror(self, digest: str) -> None:
        with self._evict_cond:
            self._dec_pending_mirror_locked(digest)
            self._evict_cond.notify_all()

    def _mirror_sync_once(self, digest: str, *, pre_registered: bool = False) -> None:
        """Atomically serialize synchronous backing mirroring per digest."""
        bp = self._backing_blob_path(digest)
        if bp is None:
            if pre_registered:
                self._dec_pending_mirror(digest)
            return
        claimed = False
        try:
            with self._evict_cond:
                while digest in self._sync_mirror_in_flight:
                    self._evict_cond.wait(timeout=5.0)
                with self._backing_lock:
                    already_confirmed = digest in self._confirmed_mirrored
                if already_confirmed or (self._backing_gcs is None and bp.is_file()):
                    return
                self._sync_mirror_in_flight.add(digest)
                claimed = True
                if not pre_registered:
                    self._inc_pending_mirror_locked(digest)
            with self.pin_blob(digest) as pinned_p:
                if self._backing_gcs is not None:
                    size = pinned_p.stat().st_size
                    uploaded = self._backing_gcs.upload_blob_write_once(pinned_p, digest, size)
                    self._mark_confirmed_mirrored(digest, size)
                    if uploaded:
                        self._record_backing_mirrored(size)
                elif _mirror_file_write_once(pinned_p, bp):
                    size = pinned_p.stat().st_size
                    self._mark_confirmed_mirrored(digest, size)
                    self._record_backing_mirrored(size)
        finally:
            if claimed or pre_registered:
                with self._evict_cond:
                    if claimed:
                        self._sync_mirror_in_flight.discard(digest)
                    self._dec_pending_mirror_locked(digest)
                    self._evict_cond.notify_all()

    def _enqueue_mirror_async_locked(self, local_blob: Path, bp: Path, digest: str) -> None:
        """Atomically coalesce or enqueue an async mirror (caller holds `_evict_cond` + lock)."""
        assert self._backing_pool is not None
        existing = self._in_flight_mirrors.get(digest)
        if existing is not None:
            if existing not in self._backing_blob_futures:
                self._backing_blob_futures.append(existing)
            return
        if digest in self._confirmed_mirrored or (self._backing_gcs is None and bp.is_file()):
            return
        self._inc_pending_mirror_unlocked(digest)
        fut_holder: list[Future[Any]] = []

        def _mirror_and_release() -> None:
            try:
                if self._backing_gcs is not None:
                    size = local_blob.stat().st_size
                    uploaded = self._backing_gcs.upload_blob_write_once(local_blob, digest, size)
                    self._mark_confirmed_mirrored(digest, size)
                    if uploaded:
                        self._record_backing_mirrored(size)
                elif _mirror_file_write_once(local_blob, bp):
                    size = local_blob.stat().st_size
                    self._mark_confirmed_mirrored(digest, size)
                    self._record_backing_mirrored(size)
            except BaseException as exc:
                self._latch_backing_blob_error(exc)
                raise
            finally:
                with self._evict_cond, self._backing_lock:
                    cur = self._in_flight_mirrors.get(digest)
                    if cur is None or (fut_holder and cur is fut_holder[0]):
                        self._in_flight_mirrors.pop(digest, None)
                    self._dec_pending_mirror_unlocked(digest)
                    self._evict_cond.notify_all()

        try:
            fut: Future[Any] = self._backing_pool.submit(_mirror_and_release)
            fut_holder.append(fut)
            self._in_flight_mirrors[digest] = fut
            self._backing_blob_futures = [
                f for f in self._backing_blob_futures if _keep_pending_or_failed(f)
            ]
            self._backing_blob_futures.append(fut)
        except BaseException:
            self._in_flight_mirrors.pop(digest, None)
            self._dec_pending_mirror_unlocked(digest)
            self._evict_cond.notify_all()
            raise

    def _mirror_blob_to_backing(
        self, local_blob: Path, digest: str, *, pre_registered: bool = False
    ) -> None:
        if (bp := self._backing_blob_path(digest)) is None:
            if pre_registered:
                self._dec_pending_mirror(digest)
            return
        if self._backing_pool is None:
            self._mirror_sync_once(digest, pre_registered=pre_registered)
            return
        with self._evict_cond, self._backing_lock:
            self._enqueue_mirror_async_locked(local_blob, bp, digest)
            if pre_registered:
                self._dec_pending_mirror_unlocked(digest)
                self._evict_cond.notify_all()

    def has_blob(self, digest: str) -> bool:
        if self.blob_path(digest).is_file():
            return True
        return self._backing_blob_size(digest) is not None

    def blob_size(self, digest: str) -> int:
        try:
            return self.blob_path(digest).stat().st_size
        except FileNotFoundError:
            pass
        if (sz := self._backing_blob_size(digest)) is not None:
            return sz
        raise CasMissError(digest)

    def _verify_pinned_target(
        self, digest: str, target: Path, pin_tid: int | None
    ) -> bool | None:
        """Verify `target` SHA-256, releasing optional `pin_tid` in `finally:`."""
        try:
            for attempt in range(5):
                try:
                    before_sig = _blob_stat_sig(target)
                    ok = sha256_file(target) == digest
                    if ok:
                        after_sig = _blob_stat_sig(target)
                        if after_sig == before_sig and not (after_sig[4] & _WRITE_BITS):
                            with self._verified_lock:
                                self._verified_local[digest] = after_sig
                    return ok
                except FileNotFoundError:
                    return None
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.005 * (attempt + 1))
            return None
        finally:
            if pin_tid is not None:
                self._release_reader_pin(digest, pin_tid)

    def _verify_local_blob_digest(self, digest: str, target: Path) -> bool | None:
        """Reader-pin `digest` and check `target` SHA-256 (`True`=ok, `False`=bad, `None`=gone)."""
        pin_tid: int | None = None
        if self.backing_dir is not None:
            tid = threading.get_ident()
            with self._evict_cond:
                if not target.is_file():
                    return None
                tmap = self._reader_pins.setdefault(digest, {})
                tmap[tid] = tmap.get(tid, 0) + 1
                pin_tid = tid
        elif not target.is_file():
            return None
        return self._verify_pinned_target(digest, target, pin_tid)

    def _commit_blob(self, tmp: Path, target: Path, digest: str) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(tmp, 0o444)
        for attempt in range(3):
            if self.backing_dir is None:
                try:
                    os.rename(tmp, target) if os.name == "nt" else os.replace(tmp, target)
                    self._mark_verified_local(digest, target)
                    return
                except (FileExistsError, PermissionError):
                    verified = self._verify_local_blob_digest(digest, target)
                    if verified is True:
                        return
                    if verified is False or attempt == 2:
                        raise
                    continue
            tid = threading.get_ident()
            pin_tid: int | None = None
            caught: BaseException | None = None
            with self._evict_cond:
                try:
                    os.rename(tmp, target) if os.name == "nt" else os.replace(tmp, target)
                    self._mark_verified_local(digest, target)
                    return
                except (FileExistsError, PermissionError) as exc:
                    if target.is_file():
                        tmap = self._reader_pins.setdefault(digest, {})
                        tmap[tid] = tmap.get(tid, 0) + 1
                        pin_tid = tid
                        caught = exc
                    elif attempt == 2:
                        raise
            if pin_tid is not None:
                verified = self._verify_pinned_target(digest, target, pin_tid)
                if verified is True:
                    return
                if verified is False or attempt == 2:
                    assert caught is not None
                    raise caught

    def _ensure_already_present_mirrored(self, digest: str) -> None:
        """Ensure an already-present blob is durable/queued on `backing_dir` before return."""
        bp = self._backing_blob_path(digest)
        if bp is None:
            return
        if self._backing_pool is None:
            self._mirror_sync_once(digest)
            return
        with self._evict_cond, self._backing_lock:
            if (existing := self._in_flight_mirrors.get(digest)) is not None:
                if existing not in self._backing_blob_futures:
                    self._backing_blob_futures.append(existing)
                return
            if digest in self._confirmed_mirrored or (self._backing_gcs is None and bp.is_file()):
                return
            local_p = self.blob_path(digest)
            if not local_p.is_file():
                if digest in self._confirmed_mirrored or (
                    self._backing_gcs is None and bp.is_file()
                ):
                    return
                raise CasMissError(digest)
            self._enqueue_mirror_async_locked(local_p, bp, digest)

    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef:
        digest = sha256_bytes(data)
        target = self.blob_path(digest)
        if target.is_file():
            self._touch_lru(digest)
            self._ensure_already_present_mirrored(digest)
        else:
            sync_pending = False
            was_already_present = False
            with self._reserve_local_capacity(
                len(data), protect_digests=frozenset({digest}), target_digest=digest
            ) as already_present:
                was_already_present = already_present
                if already_present:
                    if target.is_file():
                        self._touch_lru(digest)
                else:
                    if not target.is_file():
                        tmp = self.blobs_dir / f".put.{os.getpid()}.{uuid.uuid4().hex}"
                        try:
                            tmp.write_bytes(data)
                            self._commit_blob(tmp, target, digest)
                        finally:
                            _unlink_force(tmp)
                    self._touch_lru(digest)
                    if self._backing_pool is not None:
                        self._mirror_blob_to_backing(target, digest)
                    elif self.backing_dir is not None:
                        self._inc_pending_mirror(digest)
                        sync_pending = True
            if was_already_present:
                self._ensure_already_present_mirrored(digest)
            elif sync_pending:
                self._mirror_sync_once(digest, pre_registered=True)
        return ArtifactRef(digest, len(data), "blob", media_type)

    def _can_consume_same_fs(self, src_p: Path) -> bool:
        """Return True iff `src_p` is a single-link regular file on the same device as blobs_dir."""
        try:
            st_src = src_p.lstat()
            st_blobs = self.blobs_dir.stat()
        except OSError:
            return False
        return (
            stat.S_ISREG(st_src.st_mode)
            and st_src.st_nlink == 1
            and st_src.st_dev == st_blobs.st_dev
        )

    def _try_commit_consumed(
        self, src_p: Path, target: Path, digest: str, expected_size: int
    ) -> bool:
        """Zero-copy rename `src_p` into `target` (`0o444`); return False for copy fallback."""
        try:
            st_src = src_p.lstat()
            st_blobs = self.blobs_dir.stat()
        except OSError:
            return False
        if (
            not stat.S_ISREG(st_src.st_mode)
            or st_src.st_nlink != 1
            or st_src.st_dev != st_blobs.st_dev
            or st_src.st_size != expected_size
        ):
            return False
        target.parent.mkdir(parents=True, exist_ok=True)
        orig_mode = stat.S_IMODE(st_src.st_mode)
        try:
            os.chmod(src_p, 0o444)
        except PermissionError:
            return False
        except OSError as exc:
            if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                return False
            raise
        consumed = False
        try:
            if self.backing_dir is None:
                try:
                    os.rename(src_p, target) if os.name == "nt" else os.replace(src_p, target)
                    self._mark_verified_local(digest, target)
                    consumed = True
                    return True
                except (FileExistsError, PermissionError) as exc:
                    caught_local: BaseException = exc
                except OSError as exc:
                    if exc.errno in (errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP):
                        return False
                    raise
                verified = self._verify_local_blob_digest(digest, target)
                if verified is True:
                    _unlink_consumed(src_p, target)
                    consumed = True
                    return True
                if verified is None:
                    return False
                raise caught_local

            tid = threading.get_ident()
            pin_tid: int | None = None
            caught: BaseException | None = None
            with self._evict_cond:
                try:
                    os.rename(src_p, target) if os.name == "nt" else os.replace(src_p, target)
                    self._mark_verified_local(digest, target)
                    consumed = True
                    return True
                except (FileExistsError, PermissionError) as exc:
                    if not target.is_file():
                        return False
                    tmap = self._reader_pins.setdefault(digest, {})
                    tmap[tid] = tmap.get(tid, 0) + 1
                    pin_tid = tid
                    caught = exc
                except OSError as exc:
                    if exc.errno in (errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP):
                        return False
                    raise
            verified = self._verify_pinned_target(digest, target, pin_tid)
            if verified is True:
                _unlink_consumed(src_p, target)
                consumed = True
                return True
            if verified is None:
                return False
            assert caught is not None
            raise caught
        finally:
            if not consumed:
                try:
                    os.chmod(src_p, orig_mode)
                except OSError:
                    pass

    def _copy_file_to_blob(self, src_p: Path) -> tuple[str, int, Path]:
        """Stream-copy `src_p` into a temp file under `blobs_dir` and commit atomically."""
        tmp = self.blobs_dir / f".put.{os.getpid()}.{uuid.uuid4().hex}"
        h, size = hashlib.sha256(), 0
        try:
            with src_p.open("rb") as rfh, tmp.open("wb") as wfh:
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
        return digest, size, target

    def put_file(
        self, src: Path, *, media_type: str = _OCTET, consume_src: bool = False
    ) -> ArtifactRef:
        src_p = Path(src)
        if self._eviction_active:
            digest, size = _sha256_file_with_size(src_p)
            target = self.blob_path(digest)
            if target.is_file():
                self._touch_lru(digest)
                self._ensure_already_present_mirrored(digest)
                if consume_src:
                    _unlink_consumed(src_p, target)
            else:
                sync_pending = False
                was_already_present = False
                unlink_src_after = False
                with self._reserve_local_capacity(
                    size, protect_digests=frozenset({digest}), target_digest=digest
                ) as already_present:
                    was_already_present = already_present
                    if already_present:
                        if target.is_file():
                            self._touch_lru(digest)
                    else:
                        if not target.is_file():
                            committed = consume_src and self._try_commit_consumed(
                                src_p, target, digest, size
                            )
                            if not committed:
                                digest, size, target = self._copy_file_to_blob(src_p)
                                unlink_src_after = consume_src
                        else:
                            unlink_src_after = consume_src
                        self._touch_lru(digest)
                        if self._backing_pool is not None:
                            self._mirror_blob_to_backing(target, digest)
                        elif self.backing_dir is not None:
                            self._inc_pending_mirror(digest)
                            sync_pending = True
                if was_already_present:
                    self._ensure_already_present_mirrored(digest)
                    if consume_src:
                        _unlink_consumed(src_p, target)
                elif sync_pending:
                    self._mirror_sync_once(digest, pre_registered=True)
                if unlink_src_after:
                    _unlink_consumed(src_p, target)
            return ArtifactRef(digest, size, "blob", media_type)

        if consume_src and self._can_consume_same_fs(src_p):
            digest, size = _sha256_file_with_size(src_p)
            target = self.blob_path(digest)
            if target.is_file():
                self._ensure_already_present_mirrored(digest)
                _unlink_consumed(src_p, target)
                return ArtifactRef(digest, size, "blob", media_type)
            if self._try_commit_consumed(src_p, target, digest, size):
                self._mirror_blob_to_backing(target, digest)
                return ArtifactRef(digest, size, "blob", media_type)

        digest, size, target = self._copy_file_to_blob(src_p)
        self._mirror_blob_to_backing(target, digest)
        if consume_src:
            _unlink_consumed(src_p, target)
        return ArtifactRef(digest, size, "blob", media_type)

    def put_dir(self, src: Path, *, consume_src: bool = False) -> ArtifactRef:
        if not Path(src).is_dir():
            raise NotADirectoryError(f"put_dir requires a directory: {src}")
        return self.put_manifest([
            {
                "path": rel,
                "address": (
                    r := (
                        self.put_file(fp, consume_src=True)
                        if consume_src
                        else self.put_file(fp)
                    )
                ).digest,
                "size": r.size_bytes,
            }
            for rel, fp in walk_regular_files(Path(src))
        ])

    def get_bytes(self, digest: str) -> bytes:
        with self.pin_blob(digest) as blob_p:
            data = blob_p.read_bytes()
        if sha256_bytes(data) != digest:
            raise IntegrityError(f"Local CAS blob corrupted for {digest}")
        return data

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        with self.pin_blob(ref.digest) as src:
            if sys.platform == "win32":
                return _copy_verified(src, Path(dest), ref.digest)
            else:
                self._verify_or_trust_local_blob(ref.digest, src)
                safe_link_or_copy(src, Path(dest))
                return Path(dest)

    def _extract_manifest(self, ref: ArtifactRef, dest: Path, *, copy_only: bool) -> Path:
        entries = _validate_manifest(json.loads(self.get_bytes(ref.digest).decode("utf-8")))
        if self.backing_dir is not None and len(entries) > 1:
            self.prefetch_blobs(str(e["address"]) for e in entries)
        dest_path = Path(dest)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".mat_", dir=dest_path.parent))
        try:
            for e in entries:
                target = _entry_target(staging, e["path"])
                bref = ArtifactRef(e["address"], e["size"], "blob")
                if copy_only:
                    with self.pin_blob(bref.digest) as src:
                        _copy_verified(src, target, bref.digest)
                else:
                    self.materialize_blob(bref, target)
            safe_rmtree(dest_path)
            _replace_path_retry(staging, dest_path)
        except BaseException:
            safe_rmtree(staging)
            raise
        return dest_path

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        return self._extract_manifest(ref, dest, copy_only=False)

    def view_path(self, ref: ArtifactRef) -> Path:
        """Return canonical read-only CAS view path, materializing hardlinked directory views."""
        return self.materialize_view(ref)

    def materialize_view(self, ref: ArtifactRef) -> Path:
        """Return canonical zero-copy read-only view inside `<cas_dir>/views/<digest_hex>`."""
        if ref.kind == "blob":
            with self.pin_blob(ref.digest) as src:
                self._verify_or_trust_local_blob(ref.digest, src)
                return src
        digest_hex = validate_digest(ref.digest)
        views_dir = self.cas_dir / "views"
        target_dir = views_dir / digest_hex
        if target_dir.is_dir():
            return target_dir
        entries = _validate_manifest(json.loads(self.get_bytes(ref.digest).decode("utf-8")))
        if self.backing_dir is not None and len(entries) > 1:
            self.prefetch_blobs(str(e["address"]) for e in entries)
        views_dir.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f".view_{digest_hex[:12]}_", dir=views_dir))
        linked_sources: list[Path] = []
        def _cleanup_staging(*, ignore_oserror: bool = False) -> None:
            with self._evict_cond:
                safe_rmtree(staging)
                for src_blob in linked_sources:
                    try:
                        os.chmod(src_blob, 0o444)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        if not ignore_oserror:
                            raise

        try:
            for e in entries:
                bref = ArtifactRef(e["address"], e["size"], "blob")
                with self.pin_blob(bref.digest) as src_blob:
                    self._verify_or_trust_local_blob(bref.digest, src_blob)
                    dst_file = _entry_target(staging, e["path"])
                    if safe_link_or_copy(src_blob, dst_file):
                        linked_sources.append(src_blob)
                    else:
                        os.chmod(dst_file, 0o444)
            if target_dir.is_dir():
                _cleanup_staging()
                return target_dir
            try:
                _replace_path_retry(staging, target_dir)
            except OSError:
                if target_dir.is_dir():
                    _cleanup_staging()
                    return target_dir
                raise
            return target_dir
        except BaseException:
            _cleanup_staging(ignore_oserror=True)
            raise

    def export_output(self, ref: ArtifactRef, dest: Path) -> Path:
        if ref.kind == "blob":
            with self.pin_blob(ref.digest) as src:
                return _copy_verified(src, Path(dest), ref.digest)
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

    def ac_get(
        self, action_key: str, *, dirty: bool = False, touch: bool = True
    ) -> ActionRecord | None:
        probes = [("dirty:local", True), ("clean", False)] if dirty else [("clean", False)]
        for ns, is_dirty in probes:
            if (rec := self._index.ac_get(action_key, ns, touch=touch)) is not None:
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
                self._enqueue_backing_ac(_write_atomic_bytes, bp, payload)
            else:
                self._enqueue_backing_ac(_write_once_bytes, bp, payload)

    def ac_invalidate(self, action_key: str, *, dirty: bool = False) -> None:
        self._index.ac_delete(action_key)
        if dirty and (bp := self._backing_ac_path(action_key, dirty=True)) is not None:
            self._enqueue_backing_ac(_unlink_force, bp)
