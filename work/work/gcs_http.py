"""Direct stdlib HTTPS GCS blob backend bypassing Cloud Run GCSFuse sidecar throughput caps."""

from __future__ import annotations

import hashlib
import http.client
import json
import math
import os
import queue
import random
import re
import socket
import ssl
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable, Mapping
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import nullcontext
from pathlib import Path
from typing import Any, BinaryIO

from .config import _validate_gcp_ident, _validate_gcs_prefix
from .store import _hydrate_chunks_to_temp
from .types import CasMissError, IntegrityError, validate_digest

__all__ = [
    "GcsDirectBlobBackend",
    "backing_gcs_from_env",
]

_DEFAULT_API_BASE_URL = "https://storage.googleapis.com"
_DEFAULT_METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    "service-accounts/default/token"
)
_DEFAULT_IDLE_TTL_S = 45.0
_TOKEN_REFRESH_MARGIN_S = 120.0
_CONNECT_TIMEOUT_S = 15.0
_IO_TIMEOUT_S = 120.0
_MAX_RETRIES = 4
_RETRY_BASE_DELAY_S = 0.25
_MAX_METADATA_BODY_BYTES = 65536
_RETRY_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
_TRANSIENT_IO_ERRORS = (
    http.client.HTTPException,
    ConnectionError,
    TimeoutError,
    socket.timeout,
    socket.gaierror,
    ssl.SSLError,
)
_STALE_REUSE_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
    ssl.SSLEOFError,
)
_CONTENT_RANGE_RE = re.compile(r"\Abytes\s+(\d+)-(\d+)/(\d+|\*)\Z")

# Direct GCS transfer execution hints (zero semantic or cache-key effect).
_DIRECT_DOWNLOAD_CHUNK_BYTES = 16 << 20
_DIRECT_DOWNLOAD_WORKERS = 16
_DIRECT_DOWNLOAD_MAX_INFLIGHT = 20
_DIRECT_COMPOSE_MIN_BYTES = 64 << 20
_DIRECT_COMPOSE_MAX_PARTS = 16
_DIRECT_UPLOAD_WORKERS = 16
_DIRECT_UPLOAD_STREAM_CHUNK = 4 << 20
_POOL_MAX_IDLE = 32


def _parse_http_base(url: str) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid HTTP(S) URL: {url!r}")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.hostname, port, parsed.path.rstrip("/")


def _jittered_backoff_sleep(base_delay_s: float, attempt: int) -> None:
    if base_delay_s > 0.0:
        time.sleep(base_delay_s * (2**attempt) * random.uniform(0.5, 1.0))


class _HttpConnPool:
    """Thread-safe keep-alive `http.client` connection pool with idle-TTL eviction."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout_s: float = _IO_TIMEOUT_S,
        idle_ttl_s: float = _DEFAULT_IDLE_TTL_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.scheme, self.host, self.port, self.base_path = _parse_http_base(base_url)
        self._timeout_s = timeout_s
        self._idle_ttl_s = max(0.0, float(idle_ttl_s))
        self._clock = clock
        self._ssl_ctx = ssl.create_default_context() if self.scheme == "https" else None
        self._idle: queue.LifoQueue[tuple[http.client.HTTPConnection, float]] = queue.LifoQueue(
            maxsize=_POOL_MAX_IDLE
        )
        self._closed = False
        self._close_lock = threading.Lock()

    def _new_conn(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=self._timeout_s, context=self._ssl_ctx
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=self._timeout_s)

    def acquire(self, *, fresh: bool = False) -> tuple[http.client.HTTPConnection, bool]:
        """Return `(conn, reused)`, evicting idle sockets older than `idle_ttl_s`."""
        if not fresh:
            now = self._clock()
            while True:
                try:
                    conn, idle_since = self._idle.get_nowait()
                except queue.Empty:
                    break
                if now - idle_since <= self._idle_ttl_s:
                    return conn, True
                self._close_conn(conn)
        return self._new_conn(), False

    def release(self, conn: http.client.HTTPConnection, *, reusable: bool) -> None:
        if not reusable:
            self._close_conn(conn)
            return
        with self._close_lock:
            if self._closed:
                self._close_conn(conn)
                return
            try:
                self._idle.put_nowait((conn, self._clock()))
            except queue.Full:
                self._close_conn(conn)

    @staticmethod
    def _close_conn(conn: http.client.HTTPConnection) -> None:
        try:
            conn.close()
        except Exception:
            pass

    def close(self) -> None:
        with self._close_lock:
            self._closed = True
        while True:
            try:
                conn, _ = self._idle.get_nowait()
            except queue.Empty:
                break
            self._close_conn(conn)


class _MetadataTokenProvider:
    """Thread-safe GCE / Cloud Run metadata-server OAuth2 Bearer token cache."""

    def __init__(
        self,
        token_url: str = _DEFAULT_METADATA_TOKEN_URL,
        *,
        refresh_margin_s: float = _TOKEN_REFRESH_MARGIN_S,
        clock: Callable[[], float] = time.monotonic,
        retry_base_delay_s: float = _RETRY_BASE_DELAY_S,
    ) -> None:
        parsed = urllib.parse.urlsplit(token_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid metadata token URL: {token_url!r}")
        self._scheme = parsed.scheme
        self._host = parsed.hostname
        self._port = (
            parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        )
        raw_path = parsed.path or "/"
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        self._path = raw_path + (f"?{parsed.query}" if parsed.query else "")
        self._ssl_ctx = ssl.create_default_context() if self._scheme == "https" else None
        self._refresh_margin_s = max(0.0, float(refresh_margin_s))
        self._clock = clock
        self._retry_base_delay_s = max(0.0, float(retry_base_delay_s))
        self._lock = threading.Lock()
        self._token = ""
        self._expires_at = 0.0

    def get_token(
        self, *, force_refresh: bool = False, stale_token: str | None = None
    ) -> str:
        with self._lock:
            now = self._clock()
            token_valid = bool(self._token) and now < self._expires_at - self._refresh_margin_s
            if token_valid and not force_refresh:
                if stale_token is None or self._token != stale_token:
                    return self._token
            last_exc: BaseException | None = None
            for attempt in range(_MAX_RETRIES):
                conn: http.client.HTTPConnection | None = None
                try:
                    conn = (
                        http.client.HTTPSConnection(
                            self._host,
                            self._port,
                            timeout=_CONNECT_TIMEOUT_S,
                            context=self._ssl_ctx,
                        )
                        if self._scheme == "https"
                        else http.client.HTTPConnection(
                            self._host, self._port, timeout=_CONNECT_TIMEOUT_S
                        )
                    )
                    conn.request("GET", self._path, headers={"Metadata-Flavor": "Google"})
                    resp = conn.getresponse()
                    body = resp.read(_MAX_METADATA_BODY_BYTES + 1)
                    if len(body) > _MAX_METADATA_BODY_BYTES:
                        raise RuntimeError(
                            f"Metadata token response exceeded {_MAX_METADATA_BODY_BYTES} bytes"
                        )
                    if resp.status == 200:
                        try:
                            payload = json.loads(body.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            raise RuntimeError(
                                f"Malformed GCE metadata token JSON: {exc}"
                            ) from exc
                        tok = payload.get("access_token") if isinstance(payload, Mapping) else None
                        exp = payload.get("expires_in") if isinstance(payload, Mapping) else None
                        if (
                            not isinstance(tok, str)
                            or not tok
                            or isinstance(exp, bool)
                            or not isinstance(exp, int | float)
                            or not math.isfinite(float(exp))
                            or float(exp) <= 0.0
                        ):
                            raise RuntimeError(
                                f"Malformed GCE metadata token response: {payload!r}"
                            )
                        self._token = tok
                        self._expires_at = self._clock() + float(exp)
                        return self._token
                    if resp.status not in _RETRY_STATUSES or attempt >= _MAX_RETRIES - 1:
                        raise RuntimeError(
                            f"Metadata token request failed (HTTP {resp.status}): "
                            f"{body[:256].decode('utf-8', errors='replace')}"
                        )
                    last_exc = RuntimeError(f"Metadata token HTTP {resp.status}")
                except _TRANSIENT_IO_ERRORS as exc:
                    last_exc = exc
                    if attempt >= _MAX_RETRIES - 1:
                        raise RuntimeError(
                            f"Failed to fetch GCE metadata access token from {self._host}: {exc}"
                        ) from exc
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
                _jittered_backoff_sleep(self._retry_base_delay_s, attempt)
            raise RuntimeError(f"Failed to fetch GCE metadata access token: {last_exc}")


class _RetryableHttpError(RuntimeError):
    """Internal signal for transient HTTP 429/5xx/truncated-read retries."""


class _StaleConnectionError(RuntimeError):
    """Internal signal for a pooled keep-alive socket closed by peer before response."""


class GcsDirectBlobBackend:
    """Direct parallel HTTPS GCS blob hydration & composite upload backend."""

    transport_label: str = "gcs-http"

    def __init__(
        self,
        bucket: str,
        cas_prefix: str,
        *,
        api_base_url: str = _DEFAULT_API_BASE_URL,
        metadata_token_url: str = _DEFAULT_METADATA_TOKEN_URL,
        token_provider: Callable[[str | None], str] | None = None,
        retry_base_delay_s: float = _RETRY_BASE_DELAY_S,
        timeout_s: float = _IO_TIMEOUT_S,
        idle_ttl_s: float = _DEFAULT_IDLE_TTL_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.bucket = _validate_gcp_ident("bucket", bucket)
        self.cas_prefix = _validate_gcs_prefix("cas_prefix", cas_prefix)
        self._quoted_bucket = urllib.parse.quote(self.bucket, safe="")
        self._pool = _HttpConnPool(
            api_base_url, timeout_s=timeout_s, idle_ttl_s=idle_ttl_s, clock=clock
        )
        self._retry_base_delay_s = max(0.0, float(retry_base_delay_s))
        self._upload_sem = threading.BoundedSemaphore(_DIRECT_UPLOAD_WORKERS)
        if token_provider is not None:
            self._get_token: Callable[[str | None], str] = token_provider
        else:
            provider = _MetadataTokenProvider(
                metadata_token_url,
                clock=clock,
                retry_base_delay_s=self._retry_base_delay_s,
            )
            self._get_token = lambda stale: provider.get_token(stale_token=stale)

    def blob_object(self, digest: str) -> str:
        h = validate_digest(digest)
        return f"{self.cas_prefix}/blobs/sha256/{h[:2]}/{h}"

    def _api_path(self, suffix: str) -> str:
        return f"{self._pool.base_path}{suffix}"

    def _sleep_backoff(self, attempt: int) -> None:
        _jittered_backoff_sleep(self._retry_base_delay_s, attempt)

    def _run_with_retry(
        self, op_label: str, fn: Callable[[bool, str], tuple[bool, Any]]
    ) -> Any:
        """Execute `fn(fresh, token) -> (done, result)` with free stale retry & 401 coalescing."""
        stale_token: str | None = None
        auth_refreshed = False
        transient_attempt = 0
        force_fresh = False
        while True:
            token = self._get_token(stale_token)
            stale_token = None
            use_fresh = force_fresh or transient_attempt > 0
            force_fresh = False
            try:
                done, result = fn(use_fresh, token)
                if done:
                    return result
                if auth_refreshed:
                    raise RuntimeError(f"GCS {op_label} failed with HTTP 401 after token refresh")
                auth_refreshed = True
                stale_token = token
                force_fresh = True
            except _StaleConnectionError:
                force_fresh = True
            except (_RetryableHttpError, *_TRANSIENT_IO_ERRORS) as exc:
                if transient_attempt >= _MAX_RETRIES - 1:
                    raise RuntimeError(
                        f"GCS {op_label} failed after {_MAX_RETRIES} attempts: {exc}"
                    ) from exc
                self._sleep_backoff(transient_attempt)
                transient_attempt += 1

    def blob_size(self, digest: str) -> int | None:
        obj = self.blob_object(digest)
        q_obj = urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{self._quoted_bucket}/o/{q_obj}?fields=size")

        def _once(fresh: bool, token: str) -> tuple[bool, int | None]:
            conn, reused = self._pool.acquire(fresh=fresh)
            reusable = False
            try:
                try:
                    conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
                    resp = conn.getresponse()
                except _STALE_REUSE_ERRORS as exc:
                    if reused:
                        raise _StaleConnectionError(str(exc)) from exc
                    raise
                if resp.status == 401:
                    return False, None
                if resp.status == 404:
                    if not resp.will_close:
                        resp.read()
                        reusable = True
                    return True, None
                if resp.status in _RETRY_STATUSES:
                    body = resp.read(256)
                    raise _RetryableHttpError(f"HTTP {resp.status}: {body!r}")
                if resp.status != 200:
                    body = resp.read(256)
                    raise RuntimeError(
                        f"GCS metadata GET {obj} failed (HTTP {resp.status}): "
                        f"{body.decode('utf-8', errors='replace')}"
                    )
                body = resp.read()
                reusable = not resp.will_close
                try:
                    raw = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise IntegrityError(
                        f"Malformed GCS metadata JSON for {digest}: {exc}"
                    ) from exc
                raw_sz = raw.get("size") if isinstance(raw, Mapping) else None
                if isinstance(raw_sz, bool) or not isinstance(raw_sz, int | str):
                    raise IntegrityError(f"Malformed GCS object size for {digest}: {raw!r}")
                try:
                    sz = int(raw_sz)
                except ValueError as exc:
                    raise IntegrityError(
                        f"Non-integer GCS object size for {digest}: {raw_sz!r}"
                    ) from exc
                if sz < 0:
                    raise IntegrityError(f"Negative GCS object size for {digest}: {sz}")
                return True, sz
            finally:
                self._pool.release(conn, reusable=reusable)

        val: int | None = self._run_with_retry(f"stat {obj}", _once)
        return val

    def _download_whole_to_temp(self, obj: str, digest: str, tmp: Path, size: int) -> str:
        q_obj = urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{self._quoted_bucket}/o/{q_obj}?alt=media")

        def _once(fresh: bool, token: str) -> tuple[bool, str]:
            conn, reused = self._pool.acquire(fresh=fresh)
            reusable = False
            try:
                try:
                    conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
                    resp = conn.getresponse()
                except _STALE_REUSE_ERRORS as exc:
                    if reused:
                        raise _StaleConnectionError(str(exc)) from exc
                    raise
                if resp.status == 401:
                    return False, ""
                if resp.status == 404:
                    if not resp.will_close:
                        resp.read()
                        reusable = True
                    raise CasMissError(digest)
                if resp.status in _RETRY_STATUSES:
                    body = resp.read(256)
                    raise _RetryableHttpError(f"HTTP {resp.status}: {body!r}")
                if resp.status != 200:
                    body = resp.read(256)
                    raise RuntimeError(
                        f"GCS GET {obj} failed (HTTP {resp.status}): "
                        f"{body.decode('utf-8', errors='replace')}"
                    )
                cl_hdr = resp.getheader("Content-Length")
                if cl_hdr is not None:
                    try:
                        cl_val = int(cl_hdr.strip())
                    except ValueError as exc:
                        raise IntegrityError(
                            f"Malformed Content-Length for {digest}: {cl_hdr!r}"
                        ) from exc
                    if cl_val != size:
                        raise IntegrityError(
                            f"Backing CAS blob size mismatch for {digest}: "
                            f"expected {size}, got Content-Length {cl_val}"
                        )
                h = hashlib.sha256()
                got = 0
                read_sz = min(max(size, 1), _DIRECT_UPLOAD_STREAM_CHUNK)
                with tmp.open("wb") as wfh:
                    while True:
                        chunk = resp.read(read_sz)
                        if not chunk:
                            break
                        if got + len(chunk) > size:
                            raise IntegrityError(
                                f"Oversize GCS GET for {digest}: "
                                f"expected {size} bytes, received > {size} bytes"
                            )
                        h.update(chunk)
                        wfh.write(chunk)
                        got += len(chunk)
                if got < size:
                    raise _RetryableHttpError(
                        f"Truncated GCS GET for {digest}: expected {size} bytes, got {got}"
                    )
                reusable = not resp.will_close
                return True, "sha256:" + h.hexdigest()
            finally:
                self._pool.release(conn, reusable=reusable)

        actual: str = self._run_with_retry(f"download {obj}", _once)
        return actual

    def _download_range(
        self, obj: str, digest: str, offset: int, length: int, *, total_size: int
    ) -> bytes:
        q_obj = urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{self._quoted_bucket}/o/{q_obj}?alt=media")
        end_byte = offset + length - 1
        range_hdr = f"bytes={offset}-{end_byte}"

        def _once(fresh: bool, token: str) -> tuple[bool, bytes]:
            conn, reused = self._pool.acquire(fresh=fresh)
            reusable = False
            try:
                try:
                    conn.request(
                        "GET",
                        path,
                        headers={"Authorization": f"Bearer {token}", "Range": range_hdr},
                    )
                    resp = conn.getresponse()
                except _STALE_REUSE_ERRORS as exc:
                    if reused:
                        raise _StaleConnectionError(str(exc)) from exc
                    raise
                if resp.status == 401:
                    return False, b""
                if resp.status == 404:
                    if not resp.will_close:
                        resp.read()
                        reusable = True
                    raise CasMissError(digest)
                if resp.status == 416:
                    resp.read(256)
                    raise IntegrityError(
                        f"Backing CAS blob range out of bounds for {digest}: {range_hdr}"
                    )
                if resp.status in _RETRY_STATUSES:
                    body = resp.read(256)
                    raise _RetryableHttpError(f"HTTP {resp.status}: {body!r}")
                if resp.status != 206:
                    body = resp.read(256)
                    raise RuntimeError(
                        f"GCS range GET {obj} ({range_hdr}) returned HTTP {resp.status}: "
                        f"{body.decode('utf-8', errors='replace')}"
                    )
                cr = resp.getheader("Content-Range")
                if cr is None:
                    raise IntegrityError(
                        f"Missing Content-Range header on HTTP 206 for {digest} ({range_hdr})"
                    )
                m = _CONTENT_RANGE_RE.match(cr.strip())
                if m is None:
                    raise IntegrityError(f"Malformed Content-Range for {digest}: {cr!r}")
                r_start, r_end, r_total = int(m.group(1)), int(m.group(2)), m.group(3)
                if (
                    r_start != offset
                    or r_end != end_byte
                    or (r_total != "*" and int(r_total) != total_size)
                ):
                    raise IntegrityError(
                        f"Backing CAS blob range/size mismatch for {digest}: "
                        f"expected {offset}-{end_byte}/{total_size}, got {cr!r}"
                    )
                cl_hdr = resp.getheader("Content-Length")
                if cl_hdr is not None:
                    try:
                        cl_val = int(cl_hdr.strip())
                    except ValueError as exc:
                        raise IntegrityError(
                            f"Malformed Content-Length for {digest} ({range_hdr}): {cl_hdr!r}"
                        ) from exc
                    if cl_val != length:
                        raise IntegrityError(
                            f"Backing CAS blob range Content-Length mismatch for {digest} "
                            f"({range_hdr}): expected {length}, got {cl_val}"
                        )
                data = resp.read(length + 1)
                if len(data) > length:
                    raise IntegrityError(
                        f"Oversize GCS range for {digest} ({range_hdr}): "
                        f"expected {length} bytes, received > {length} bytes"
                    )
                if len(data) < length:
                    raise _RetryableHttpError(
                        f"Truncated GCS range for {digest} ({range_hdr}): "
                        f"expected {length} bytes, got {len(data)}"
                    )
                reusable = not resp.will_close
                return True, data
            finally:
                self._pool.release(conn, reusable=reusable)

        chunk: bytes = self._run_with_retry(f"range GET {obj} {range_hdr}", _once)
        return chunk

    def hydrate_blob_to_temp(
        self, digest: str, tmp: Path, size: int, *, max_workers: int | None = None
    ) -> str:
        obj = self.blob_object(digest)
        chunk_bytes = _DIRECT_DOWNLOAD_CHUNK_BYTES
        eff_max_workers = _DIRECT_DOWNLOAD_WORKERS if max_workers is None else max_workers
        if size <= chunk_bytes or eff_max_workers <= 1:
            return self._download_whole_to_temp(obj, digest, tmp, size)
        return _hydrate_chunks_to_temp(
            tmp,
            size,
            chunk_bytes=chunk_bytes,
            max_workers=eff_max_workers,
            max_inflight_cap=_DIRECT_DOWNLOAD_MAX_INFLIGHT,
            read_chunk=lambda off, ln, _last: self._download_range(
                obj, digest, off, ln, total_size=size
            ),
        )

    def _upload_file_slice(
        self,
        src: Path,
        offset: int,
        length: int,
        object_name: str,
        *,
        if_not_exists: bool,
    ) -> bool:
        q_name = urllib.parse.quote(object_name, safe="")
        query = f"uploadType=media&name={q_name}"
        if if_not_exists:
            query += "&ifGenerationMatch=0"
        path = self._api_path(f"/upload/storage/v1/b/{self._quoted_bucket}/o?{query}")

        def _once(fresh: bool, token: str) -> tuple[bool, bool]:
            # Open & seek local source BEFORE acquiring socket or sending HTTP headers.
            file_cm: Any = src.open("rb") if length > 0 else nullcontext(None)
            with file_cm as fh_raw:
                fh: BinaryIO | None = fh_raw
                if fh is not None:
                    fh.seek(offset)
                conn, reused = self._pool.acquire(fresh=fresh)
                reusable = False
                try:
                    try:
                        conn.putrequest("POST", path)
                        conn.putheader("Authorization", f"Bearer {token}")
                        conn.putheader("Content-Type", "application/octet-stream")
                        conn.putheader("Content-Length", str(length))
                        conn.endheaders()
                    except _STALE_REUSE_ERRORS as exc:
                        if reused:
                            raise _StaleConnectionError(str(exc)) from exc
                        raise
                    send_aborted = False
                    if fh is not None:
                        rem = length
                        while rem > 0:
                            buf = fh.read(min(_DIRECT_UPLOAD_STREAM_CHUNK, rem))
                            if not buf:
                                raise IntegrityError(
                                    f"Unexpected local EOF reading {src} at offset "
                                    f"{offset + (length - rem)}"
                                )
                            try:
                                conn.send(buf)
                            except (
                                BrokenPipeError,
                                ConnectionResetError,
                                ConnectionAbortedError,
                                ssl.SSLEOFError,
                            ):
                                send_aborted = True
                                break
                            rem -= len(buf)
                    try:
                        resp = conn.getresponse()
                    except _STALE_REUSE_ERRORS as exc:
                        if reused:
                            raise _StaleConnectionError(str(exc)) from exc
                        raise
                    if resp.status == 401:
                        return False, False
                    if resp.status == 412 and if_not_exists:
                        if not send_aborted and not resp.will_close:
                            resp.read()
                            reusable = True
                        return True, False
                    if resp.status in _RETRY_STATUSES:
                        body = resp.read(256)
                        raise _RetryableHttpError(f"HTTP {resp.status}: {body!r}")
                    if resp.status not in (200, 201):
                        body = resp.read(256)
                        raise RuntimeError(
                            f"GCS upload {object_name} failed (HTTP {resp.status}): "
                            f"{body.decode('utf-8', errors='replace')}"
                        )
                    if send_aborted:
                        raise _RetryableHttpError(
                            f"GCS upload {object_name} returned HTTP {resp.status} "
                            "after aborted send"
                        )
                    if not resp.will_close:
                        resp.read()
                        reusable = True
                    return True, True
                finally:
                    self._pool.release(conn, reusable=reusable)

        with self._upload_sem:
            created: bool = self._run_with_retry(f"upload {object_name}", _once)
            return created

    def _compose_write_once(self, source_objects: list[str], dest_object: str) -> bool:
        q_dest = urllib.parse.quote(dest_object, safe="")
        path = self._api_path(
            f"/storage/v1/b/{self._quoted_bucket}/o/{q_dest}/compose?ifGenerationMatch=0"
        )
        payload = json.dumps(
            {
                "sourceObjects": [{"name": name} for name in source_objects],
                "destination": {"contentType": "application/octet-stream"},
            },
            separators=(",", ":"),
        ).encode("utf-8")

        def _once(fresh: bool, token: str) -> tuple[bool, bool]:
            conn, reused = self._pool.acquire(fresh=fresh)
            reusable = False
            try:
                try:
                    conn.request(
                        "POST",
                        path,
                        body=payload,
                        headers={
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/json",
                            "Content-Length": str(len(payload)),
                        },
                    )
                    resp = conn.getresponse()
                except _STALE_REUSE_ERRORS as exc:
                    if reused:
                        raise _StaleConnectionError(str(exc)) from exc
                    raise
                if resp.status == 401:
                    return False, False
                if resp.status == 412:
                    if not resp.will_close:
                        resp.read()
                        reusable = True
                    return True, False
                if resp.status in _RETRY_STATUSES:
                    body = resp.read(256)
                    raise _RetryableHttpError(f"HTTP {resp.status}: {body!r}")
                if resp.status not in (200, 201):
                    body = resp.read(256)
                    raise RuntimeError(
                        f"GCS compose {dest_object} failed (HTTP {resp.status}): "
                        f"{body.decode('utf-8', errors='replace')}"
                    )
                if not resp.will_close:
                    resp.read()
                    reusable = True
                return True, True
            finally:
                self._pool.release(conn, reusable=reusable)

        created: bool = self._run_with_retry(f"compose {dest_object}", _once)
        return created

    def _delete_object_best_effort(self, object_name: str) -> None:
        """Single-attempt best-effort DELETE (no backoff stalls during outages)."""
        q_name = urllib.parse.quote(object_name, safe="")
        path = self._api_path(f"/storage/v1/b/{self._quoted_bucket}/o/{q_name}")
        try:
            token = self._get_token(None)
            conn, _ = self._pool.acquire(fresh=False)
            reusable = False
            try:
                conn.request("DELETE", path, headers={"Authorization": f"Bearer {token}"})
                resp = conn.getresponse()
                resp.read()
                if resp.status in (200, 204, 404):
                    reusable = not resp.will_close
            finally:
                self._pool.release(conn, reusable=reusable)
        except Exception:
            pass

    def _verify_existing_size_on_precond(self, digest: str, expected_size: int) -> None:
        existing_sz = self.blob_size(digest)
        if existing_sz is None or existing_sz != expected_size:
            raise IntegrityError(
                f"Backing CAS blob size mismatch on write-once 412 for {digest}: "
                f"expected {expected_size}, got {existing_sz}"
            )

    def upload_blob_write_once(self, local_blob: Path, digest: str, size: int) -> bool:
        dest_obj = self.blob_object(digest)
        compose_min = _DIRECT_COMPOSE_MIN_BYTES
        if size < compose_min:
            created = self._upload_file_slice(
                local_blob, 0, size, dest_obj, if_not_exists=True
            )
            if not created:
                self._verify_existing_size_on_precond(digest, size)
            return created

        # Pre-check before uploading large composite parts to avoid wasted bandwidth.
        if (existing_sz := self.blob_size(digest)) is not None:
            if existing_sz != size:
                raise IntegrityError(
                    f"Backing CAS blob size mismatch for {digest}: "
                    f"expected {size}, got {existing_sz}"
                )
            return False

        n_parts = min(
            _DIRECT_COMPOSE_MAX_PARTS,
            max(2, (size + compose_min - 1) // compose_min),
        )
        base, rem = divmod(size, n_parts)
        nonce = uuid.uuid4().hex
        parts: list[tuple[int, int, str]] = []
        offset = 0
        for idx in range(n_parts):
            part_len = base + (1 if idx < rem else 0)
            parts.append((offset, part_len, f"{self.cas_prefix}/tmp_compose/{nonce}/p{idx:02d}"))
            offset += part_len

        part_names = [name for _, _, name in parts]
        started_parts: list[str] = []
        started_lock = threading.Lock()

        def _upload_part(p_off: int, p_len: int, p_name: str) -> bool:
            with started_lock:
                started_parts.append(p_name)
            return self._upload_file_slice(
                local_blob, p_off, p_len, p_name, if_not_exists=False
            )

        try:
            with ThreadPoolExecutor(
                max_workers=min(n_parts, _DIRECT_UPLOAD_WORKERS),
                thread_name_prefix="work-gcs-up",
            ) as pool:
                futs: list[Future[bool]] = [
                    pool.submit(_upload_part, p_off, p_len, p_name)
                    for p_off, p_len, p_name in parts
                ]
                try:
                    for fut in futs:
                        fut.result()
                except BaseException:
                    for pending in futs:
                        pending.cancel()
                    raise
            created = self._compose_write_once(part_names, dest_obj)
            if not created:
                self._verify_existing_size_on_precond(digest, size)
            return created
        finally:
            with started_lock:
                to_delete = list(started_parts)
            if to_delete:
                try:
                    with ThreadPoolExecutor(
                        max_workers=min(len(to_delete), _DIRECT_UPLOAD_WORKERS),
                        thread_name_prefix="work-gcs-gc",
                    ) as gc_pool:
                        list(gc_pool.map(self._delete_object_best_effort, to_delete))
                except Exception:
                    pass

    def close(self) -> None:
        self._pool.close()


def backing_gcs_from_env(
    env: Mapping[str, str] | None = None,
) -> GcsDirectBlobBackend | None:
    """Build `GcsDirectBlobBackend` from `WORK_BACKING_GCS_BUCKET` + `WORK_BACKING_GCS_PREFIX`."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    raw_bucket = eff_env.get("WORK_BACKING_GCS_BUCKET", "").strip()
    raw_prefix = eff_env.get("WORK_BACKING_GCS_PREFIX", "").strip()
    if not raw_bucket and not raw_prefix:
        return None
    if not raw_bucket or not raw_prefix:
        raise ValueError(
            "Both WORK_BACKING_GCS_BUCKET and WORK_BACKING_GCS_PREFIX must be set together "
            f"(got bucket={raw_bucket!r}, prefix={raw_prefix!r})"
        )
    return GcsDirectBlobBackend(raw_bucket, raw_prefix)
