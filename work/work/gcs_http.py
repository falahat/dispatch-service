"""Direct stdlib HTTPS GCS blob backend bypassing Cloud Run GCSFuse sidecar throughput caps."""

from __future__ import annotations

import errno
import hashlib
import http.client
import json
import math
import os
import queue
import random
import re
import shutil
import socket
import ssl
import stat
import subprocess
import threading
import time
import urllib.parse
import uuid
import warnings
import weakref
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, BinaryIO, Self, TypeVar

from .config import _validate_gcp_ident, _validate_gcs_prefix
from .hashing import sha256_file
from .store import (
    _hydrate_backing_blob,
    _hydrate_chunks_to_temp,
    _HydrationCancelled,
    _ReadyMemBudget,
    _replace_path_retry,
    _unlink_force,
)
from .types import CasMissError, IntegrityError, validate_digest

__all__ = [
    "GcsDirectBlobBackend",
    "GcsHttpTransport",
    "GcsObjectMeta",
    "backing_gcs_from_env",
    "stage_weight",
]


@dataclass(frozen=True, slots=True)
class GcsObjectMeta:
    """Minimal GCS object metadata returned by `list_objects_meta`."""

    name: str
    size_bytes: int
    updated_ms: int


def _parse_gcs_timestamp_ms(raw: Any, label: str) -> int:
    if not isinstance(raw, str) or not raw.strip():
        raise IntegrityError(f"Missing GCS timestamp for {label}: {raw!r}")
    norm = raw.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError as exc:
        raise IntegrityError(f"Malformed GCS timestamp for {label}: {raw!r}") from exc
    if dt.tzinfo is None:
        raise IntegrityError(f"GCS timestamp missing timezone for {label}: {raw!r}")
    return max(0, int(dt.timestamp() * 1000))

_T = TypeVar("_T")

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
_DIRECT_STREAM_READ_CHUNK = 256 << 10
_DIRECT_DOWNLOAD_WORKERS = 16
_DIRECT_DOWNLOAD_MAX_INFLIGHT = 20
_DIRECT_COMPOSE_MIN_BYTES = 64 << 20
# Official GCS JSON compose API maximum source objects per compose call (32).
_DIRECT_COMPOSE_MAX_PARTS = 32
_DIRECT_UPLOAD_WORKERS = 16
_DIRECT_UPLOAD_STREAM_CHUNK = 4 << 20
_POOL_MAX_IDLE = 32
_GCLOUD_TOKEN_TTL_S = 2700.0
_GCLOUD_TOKEN_TIMEOUT_S = 30.0
_MAX_404_BODY_BYTES = 4096
_GCE_ENV_VARS = ("K_SERVICE", "CLOUD_RUN_JOB", "GCE_METADATA_HOST")
_NO_SUCH_OBJECT_PREFIX_RE = re.compile(r"\Ano such object\s*:", re.IGNORECASE)
_RESUMABLE_RANGE_RE = re.compile(r"\Abytes=0-(\d+)\Z")


def _validate_bucket_and_object(bucket: str, object_path: str) -> tuple[str, str]:
    """Validate GCS bucket and object path for HTTP JSON API calls."""
    _validate_list_args(bucket, "")
    if not isinstance(object_path, str):
        raise ValueError(f"Invalid GCS object path: {object_path!r}")
    clean = object_path.lstrip("/")
    if (
        not clean
        or ".." in clean.split("/")
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean)
    ):
        raise ValueError(f"Invalid GCS URI parts: bucket={bucket!r}, object={object_path!r}")
    return bucket, clean


def _verify_http_404_object_miss(body: bytes, op_label: str) -> None:
    """Allowlist genuine GCS object-not-found HTTP 404s; fail loud on bucket/endpoint/proxy 404s."""
    msg = ""
    if body:
        try:
            parsed = json.loads(body.decode("utf-8"))
            if isinstance(parsed, Mapping):
                err = parsed.get("error")
                if isinstance(err, Mapping) and isinstance(err.get("message"), str):
                    msg = err["message"]
                elif isinstance(err, str):
                    msg = err
        except (UnicodeDecodeError, json.JSONDecodeError):
            msg = body.decode("utf-8", errors="replace").strip()
    if _NO_SUCH_OBJECT_PREFIX_RE.match(msg.strip()):
        return
    fallback = body.decode("utf-8", errors="replace").strip() if body else ""
    detail = (msg.strip() or fallback)[:256] or "<empty 404 body>"
    raise RuntimeError(f"GCS {op_label} failed (HTTP 404): {detail}")


def _is_gce_or_cloudrun_env(env: Mapping[str, str] | None = None) -> bool:
    eff = os.environ if env is None else env
    return any(bool(eff.get(var, "").strip()) for var in _GCE_ENV_VARS)


def _resolve_metadata_token_url(
    metadata_token_url: str | None, env: Mapping[str, str]
) -> str:
    if metadata_token_url is not None:
        return metadata_token_url
    host = env.get("GCE_METADATA_HOST", "").strip()
    if host:
        base = (
            host.rstrip("/")
            if host.startswith(("http://", "https://"))
            else f"http://{host.rstrip('/')}"
        )
        return f"{base}/computeMetadata/v1/instance/service-accounts/default/token"
    return _DEFAULT_METADATA_TOKEN_URL


class _GcloudCliTokenProvider:
    """Thread-safe OAuth2 Bearer token cache backed by `gcloud auth print-access-token`."""

    def __init__(
        self,
        *,
        gcloud_prefix: Sequence[str] | None = None,
        ttl_s: float = _GCLOUD_TOKEN_TTL_S,
        timeout_s: float = _GCLOUD_TOKEN_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(ttl_s, bool) or not math.isfinite(float(ttl_s)) or float(ttl_s) <= 0.0:
            raise ValueError(f"ttl_s must be finite > 0, got {ttl_s!r}")
        if (
            isinstance(timeout_s, bool)
            or not math.isfinite(float(timeout_s))
            or float(timeout_s) <= 0.0
        ):
            raise ValueError(f"timeout_s must be finite > 0, got {timeout_s!r}")
        self._prefix: tuple[str, ...] | None = (
            tuple(gcloud_prefix) if gcloud_prefix is not None else None
        )
        self._ttl_s = float(ttl_s)
        self._timeout_s = float(timeout_s)
        self._clock = clock
        self._lock = threading.Lock()
        self._token = ""
        self._expires_at = 0.0

    def _cmd_base(self) -> tuple[str, ...]:
        if self._prefix is None:
            self._prefix, _ = resolve_gcloud_command()
        return self._prefix

    def get_token(self, *, stale_token: str | None = None) -> str:
        with self._lock:
            now = self._clock()
            if self._token and now < self._expires_at:
                if stale_token is None or self._token != stale_token:
                    return self._token
            self._token = ""
            self._expires_at = 0.0
            cmd = [*self._cmd_base(), "auth", "print-access-token"]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=self._timeout_s,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(
                    f"gcloud auth print-access-token timed out after {self._timeout_s:.1f}s"
                ) from exc
            if proc.returncode != 0:
                err = proc.stderr.strip() or proc.stdout.strip()
                raise RuntimeError(
                    f"gcloud auth print-access-token failed ({proc.returncode}): {err}. "
                    "Run 'gcloud auth login' to authenticate."
                )
            tok = proc.stdout.strip()
            if not tok or any(ord(ch) <= 32 or ord(ch) == 127 for ch in tok):
                raise RuntimeError(
                    "gcloud auth print-access-token returned an empty or malformed token"
                )
            self._token = tok
            self._expires_at = self._clock() + self._ttl_s
            return self._token


def resolve_gcloud_command() -> tuple[tuple[str, ...], bool]:
    """Return `(command_prefix, uses_wsl)` for `gcloud`, supporting Windows WSL lookup."""
    if (native := shutil.which("gcloud")) is not None:
        return (native,), False
    if os.name == "nt" and (wsl := shutil.which("wsl")) is not None:
        for cand in ("/snap/bin/gcloud", "/usr/bin/gcloud"):
            if subprocess.run([wsl, "-e", "test", "-x", cand], capture_output=True).returncode == 0:
                return (wsl, "-e", cand), True
        probe = subprocess.run([wsl, "-e", "which", "gcloud"], capture_output=True, text=True)
        if probe.returncode == 0 and (found := probe.stdout.strip()).startswith("/"):
            return (wsl, "-e", found), True
    raise FileNotFoundError(
        "gcloud CLI not found on PATH (and no WSL gcloud found on Windows). "
        "Install Google Cloud SDK or google-cloud-storage."
    )


def _validate_list_args(bucket: str, prefix: str) -> str:
    """Validate GCS bucket and list prefix (reject '/', glob metacharacters, and control chars)."""
    if (
        not isinstance(bucket, str)
        or not bucket
        or "/" in bucket
        or any(ch in "*?[]" or ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in bucket)
    ):
        raise ValueError(f"Invalid GCS bucket: {bucket!r}")
    if not isinstance(prefix, str):
        raise ValueError(f"Invalid GCS prefix: {prefix!r}")
    norm = prefix.lstrip("/")
    if ".." in norm.split("/") or any(
        ch in "*?[]" or ord(ch) < 32 or ord(ch) == 127 for ch in norm
    ):
        raise ValueError(f"Invalid GCS prefix: {prefix!r}")
    return norm


def _parse_content_length(cl_hdr: str | None, label: str) -> int | None:
    if cl_hdr is None:
        return None
    try:
        cl_val = int(cl_hdr.strip())
    except ValueError as exc:
        raise IntegrityError(f"Malformed Content-Length for {label}: {cl_hdr!r}") from exc
    if cl_val < 0:
        raise IntegrityError(f"Negative Content-Length for {label}: {cl_val}")
    return cl_val


def _run_http_with_retry(
    op_label: str,
    get_token: Callable[[str | None], str],
    retry_base_delay_s: float,
    fn: Callable[[bool, str], tuple[bool, _T]],
    *,
    cancel_event: threading.Event | None = None,
) -> _T:
    """Execute `fn(fresh, token) -> (done, result)` with free stale retry & 401 coalescing."""
    stale_token: str | None = None
    auth_refreshed = False
    transient_attempt = 0
    force_fresh = False
    while True:
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        token = get_token(stale_token)
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        stale_token = None
        use_fresh = force_fresh or transient_attempt > 0
        force_fresh = False
        try:
            done, result = fn(use_fresh, token)
            if done:
                return result
            if cancel_event is not None and cancel_event.is_set():
                raise _HydrationCancelled()
            if auth_refreshed:
                raise RuntimeError(f"GCS {op_label} failed with HTTP 401 after token refresh")
            auth_refreshed = True
            stale_token = token
            force_fresh = True
        except _StaleConnectionError:
            if cancel_event is not None and cancel_event.is_set():
                raise _HydrationCancelled() from None
            force_fresh = True
        except (_RetryableHttpError, *_TRANSIENT_IO_ERRORS) as exc:
            if cancel_event is not None and cancel_event.is_set():
                raise _HydrationCancelled() from exc
            if transient_attempt >= _MAX_RETRIES - 1:
                raise RuntimeError(
                    f"GCS {op_label} failed after {_MAX_RETRIES} attempts: {exc}"
                ) from exc
            if cancel_event is None:
                _jittered_backoff_sleep(retry_base_delay_s, transient_attempt)
            else:
                _jittered_backoff_sleep(
                    retry_base_delay_s, transient_attempt, cancel_event=cancel_event
                )
            transient_attempt += 1


def _http_request_with_retry(
    pool: _HttpConnPool,
    get_token: Callable[[str | None], str],
    retry_base_delay_s: float,
    op_label: str,
    method: str,
    path: str,
    on_response: Callable[[http.client.HTTPResponse], tuple[bool, _T]],
    *,
    body: bytes | None = None,
    extra_headers: Mapping[str, str] | None = None,
    cancel_event: threading.Event | None = None,
) -> _T:
    """Run an HTTP request with pooling, stale-socket retry, 401 refresh, and 429/5xx backoff."""

    def _once(fresh: bool, token: str) -> tuple[bool, _T]:
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        conn, reused = pool.acquire(fresh=fresh)
        reusable = False
        try:
            if cancel_event is not None and cancel_event.is_set():
                raise _HydrationCancelled()
            hdrs = {"Authorization": f"Bearer {token}"}
            if extra_headers:
                hdrs.update(extra_headers)
            try:
                conn.request(method, path, body=body, headers=hdrs)
                resp = conn.getresponse()
            except _STALE_REUSE_ERRORS as exc:
                if cancel_event is not None and cancel_event.is_set():
                    raise _HydrationCancelled() from exc
                if reused:
                    raise _StaleConnectionError(str(exc)) from exc
                raise
            if cancel_event is not None and cancel_event.is_set():
                raise _HydrationCancelled()
            if resp.status == 401:
                return False, None  # type: ignore[return-value]
            if resp.status in _RETRY_STATUSES:
                snippet = resp.read(256)
                raise _RetryableHttpError(f"HTTP {resp.status}: {snippet!r}")
            reusable, val = on_response(resp)
            return True, val
        finally:
            pool.release(conn, reusable=reusable)

    return _run_http_with_retry(
        op_label, get_token, retry_base_delay_s, _once, cancel_event=cancel_event
    )


def _stream_request_http(
    conn: http.client.HTTPConnection,
    reused: bool,
    method: str,
    path: str,
    token: str,
    *,
    data: bytes | None = None,
    fh: BinaryIO | None = None,
    src_label: Path | None = None,
    offset: int = 0,
    total_len: int = 0,
    extra_headers: Mapping[str, str] | None = None,
    allow_post_send_stale_retry: bool = True,
) -> tuple[http.client.HTTPResponse, bool]:
    """Send headers + streamed body and read HTTP response, returning `(resp, send_aborted)`."""
    try:
        conn.putrequest(method, path)
        conn.putheader("Authorization", f"Bearer {token}")
        conn.putheader("Content-Type", "application/octet-stream")
        conn.putheader("Content-Length", str(total_len))
        if extra_headers:
            for hk, hv in extra_headers.items():
                conn.putheader(hk, hv)
        conn.endheaders()
    except _STALE_REUSE_ERRORS as exc:
        if reused:
            raise _StaleConnectionError(str(exc)) from exc
        raise
    send_aborted = False
    if data is not None:
        if data:
            try:
                conn.send(data)
            except (
                BrokenPipeError,
                ConnectionResetError,
                ConnectionAbortedError,
                ssl.SSLEOFError,
            ):
                send_aborted = True
    elif fh is not None:
        rem = total_len
        while rem > 0:
            buf = fh.read(min(_DIRECT_UPLOAD_STREAM_CHUNK, rem))
            if not buf:
                raise IntegrityError(
                    f"Unexpected local EOF reading {src_label} at offset "
                    f"{offset + (total_len - rem)}"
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
        if reused and allow_post_send_stale_retry:
            raise _StaleConnectionError(str(exc)) from exc
        raise
    return resp, send_aborted


def _upload_media_http(
    pool: _HttpConnPool,
    get_token: Callable[[str | None], str],
    retry_base_delay_s: float,
    bucket: str,
    object_name: str,
    *,
    data: bytes | None = None,
    src: Path | None = None,
    offset: int = 0,
    length: int = 0,
    if_not_exists: bool = False,
    extra_headers: Mapping[str, str] | None = None,
    sem: threading.BoundedSemaphore | None = None,
) -> bool:
    """Upload bytes or a file slice via GCS JSON media upload with keep-alive + retry."""
    q_bucket = urllib.parse.quote(bucket, safe="")
    q_name = urllib.parse.quote(object_name, safe="")
    query = f"uploadType=media&name={q_name}"
    if if_not_exists:
        query += "&ifGenerationMatch=0"
    path = f"{pool.base_path}/upload/storage/v1/b/{q_bucket}/o?{query}"
    total_len = len(data) if data is not None else length

    def _once(fresh: bool, token: str) -> tuple[bool, bool]:
        file_cm: Any = (
            src.open("rb")
            if (data is None and src is not None and total_len > 0)
            else nullcontext(None)
        )
        with file_cm as fh_raw:
            fh: BinaryIO | None = fh_raw
            if fh is not None:
                fh.seek(offset)
            conn, reused = pool.acquire(fresh=fresh)
            reusable = False
            try:
                resp, send_aborted = _stream_request_http(
                    conn,
                    reused,
                    "POST",
                    path,
                    token,
                    data=data,
                    fh=fh,
                    src_label=src,
                    offset=offset,
                    total_len=total_len,
                    extra_headers=extra_headers,
                )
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
                        f"GCS upload {object_name} returned HTTP {resp.status} after aborted send"
                    )
                if not resp.will_close:
                    resp.read()
                    reusable = True
                return True, True
            finally:
                pool.release(conn, reusable=reusable)

    guard: Any = sem if sem is not None else nullcontext()
    with guard:
        return _run_http_with_retry(
            f"upload {object_name}", get_token, retry_base_delay_s, _once
        )


def _parse_http_base(url: str) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid HTTP(S) URL: {url!r}")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.hostname, port, parsed.path.rstrip("/")


def _jittered_backoff_sleep(
    base_delay_s: float,
    attempt: int,
    *,
    cancel_event: threading.Event | None = None,
) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise _HydrationCancelled()
    if base_delay_s > 0.0:
        delay = base_delay_s * (2**attempt) * random.uniform(0.5, 1.0)
        if cancel_event is None:
            time.sleep(delay)
        elif cancel_event.wait(delay):
            raise _HydrationCancelled()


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
        expired: list[http.client.HTTPConnection] = []
        try:
            with self._close_lock:
                if self._closed:
                    raise RuntimeError("HTTP connection pool is closed")
                if not fresh:
                    now = self._clock()
                    while True:
                        try:
                            conn, idle_since = self._idle.get_nowait()
                        except queue.Empty:
                            break
                        if now - idle_since <= self._idle_ttl_s:
                            return conn, True
                        expired.append(conn)
                return self._new_conn(), False
        finally:
            for stale_conn in expired:
                self._close_conn(stale_conn)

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
        to_close: list[http.client.HTTPConnection] = []
        with self._close_lock:
            self._closed = True
            while True:
                try:
                    conn, _ = self._idle.get_nowait()
                except queue.Empty:
                    break
                to_close.append(conn)
        for conn in to_close:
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


class _OpBorrowLocal(threading.local):
    """Per-thread re-entrancy depth for `GcsDirectBlobBackend` active-operation borrows."""

    depth: int = 0


@dataclass(slots=True)
class _DownloadPoolState:
    """Shared backend operation & download-pool lifecycle synchronized with `close()`."""

    cond: threading.Condition
    holder: list[ThreadPoolExecutor | None]
    closed: bool = False
    active_borrows: int = 0


def _close_backend_resources(
    pool: _HttpConnPool,
    dl_state: _DownloadPoolState,
) -> None:
    with dl_state.cond:
        dl_state.closed = True
        while dl_state.active_borrows > 0:
            dl_state.cond.wait()
        dl_pool = dl_state.holder[0]
        dl_state.holder[0] = None
    if dl_pool is not None:
        dl_pool.shutdown(wait=True)
    pool.close()


class _WeightTransportError(RuntimeError):
    """HTTPS unavailable. Never include data integrity or local I/O errors here."""


class _InsufficientHeadroom(OSError):
    pass


_staging_lock = threading.Lock()
_reservations: dict[int, list[tuple[int, int]]] = {}


def _stage_atomic(
    dst: Path,
    size: int,
    headroom_bytes: int,
    cancel_event: threading.Event | None,
    expected_sha256: str | None,
    write: Callable[[Path], str],
) -> Path:
    """Reserve scratch before concurrent transfers. Publish only complete, verified files."""
    if size < 0 or headroom_bytes < 0:
        raise ValueError("size and headroom_bytes must be non-negative")
    if expected_sha256 is not None:
        validate_digest(expected_sha256)
    if cancel_event is not None and cancel_event.is_set():
        raise CancelledError()
    dst.parent.mkdir(parents=True, exist_ok=True)
    device = dst.parent.stat().st_dev
    part = dst.with_name(f".{dst.name}.{uuid.uuid4().hex}.part")
    reservation = (size, headroom_bytes)
    with _staging_lock:
        # Conservative: outstanding requests may already have written some of their bytes.
        pending = _reservations.setdefault(device, [])
        floor = max([headroom_bytes, *(guard for _, guard in pending)])
        required = size + floor + sum(n for n, _ in pending)
        if shutil.disk_usage(dst.parent).free < required:
            raise _InsufficientHeadroom(errno.ENOSPC, "Insufficient staging headroom", dst)
        pending.append(reservation)
    try:
        digest = write(part)
        if part.stat().st_size != size:
            raise IntegrityError(f"Staged size mismatch for {dst}, expected {size} bytes")
        if expected_sha256 is not None and digest != expected_sha256:
            raise IntegrityError(f"Staged SHA-256 mismatch for {dst}")
        if cancel_event is not None and cancel_event.is_set():
            raise CancelledError()
        _replace_path_retry(part, dst)
        return dst
    except _HydrationCancelled as exc:
        raise CancelledError() from exc
    finally:
        with _staging_lock:
            pending.remove(reservation)
        part.unlink(missing_ok=True)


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
        self._dl_pool_lock = threading.Lock()
        self._downloaded_object_bytes = 0
        self._dl_pool_holder: list[ThreadPoolExecutor | None] = [None]
        self._dl_pool_state = _DownloadPoolState(
            cond=threading.Condition(self._dl_pool_lock),
            holder=self._dl_pool_holder,
        )
        self._op_borrow_tls = _OpBorrowLocal()
        self._dl_pool_workers: int = max(1, _DIRECT_DOWNLOAD_WORKERS)
        self._pool_finalizer = weakref.finalize(
            self,
            _close_backend_resources,
            self._pool,
            self._dl_pool_state,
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

    def _get_download_pool_locked(self) -> ThreadPoolExecutor:
        st = self._dl_pool_state
        if st.closed and not self._op_borrow_tls.depth:
            raise RuntimeError("GcsDirectBlobBackend is closed")
        pool = st.holder[0]
        if pool is None:
            pool = ThreadPoolExecutor(
                max_workers=self._dl_pool_workers, thread_name_prefix="work-gcs-dl"
            )
            st.holder[0] = pool
        return pool

    @contextmanager
    def _borrow_active_op(self) -> Iterator[None]:
        """Track an active backend operation (re-entrant per thread) so `close()` drains it."""
        if self._op_borrow_tls.depth > 0:
            self._op_borrow_tls.depth += 1
            try:
                yield
            finally:
                self._op_borrow_tls.depth -= 1
            return
        st = self._dl_pool_state
        with st.cond:
            if st.closed:
                raise RuntimeError("GcsDirectBlobBackend is closed")
            st.active_borrows += 1
        self._op_borrow_tls.depth = 1
        try:
            yield
        finally:
            self._op_borrow_tls.depth = 0
            with st.cond:
                st.active_borrows -= 1
                if st.active_borrows == 0:
                    st.cond.notify_all()

    @contextmanager
    def _borrow_download_pool(self) -> Iterator[ThreadPoolExecutor]:
        """Borrow the shared download pool while tracking an active backend operation."""
        st = self._dl_pool_state
        counted = self._op_borrow_tls.depth == 0
        with st.cond:
            pool = self._get_download_pool_locked()
            if counted:
                st.active_borrows += 1
        self._op_borrow_tls.depth += 1
        try:
            yield pool
        finally:
            self._op_borrow_tls.depth -= 1
            if counted:
                with st.cond:
                    st.active_borrows -= 1
                    if st.active_borrows == 0:
                        st.cond.notify_all()

    def blob_object(self, digest: str) -> str:
        h = validate_digest(digest)
        return f"{self.cas_prefix}/blobs/sha256/{h[:2]}/{h}"

    def _api_path(self, suffix: str) -> str:
        return f"{self._pool.base_path}{suffix}"

    def blob_size(
        self, digest: str, *, cancel_event: threading.Event | None = None
    ) -> int | None:
        meta = self._object_metadata(self.blob_object(digest), cancel_event=cancel_event)
        return None if meta is None else meta[0]

    def _object_metadata(
        self, obj: str, *, cancel_event: threading.Event | None
    ) -> tuple[int, str] | None:
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        with self._borrow_active_op():
            q_obj = urllib.parse.quote(obj, safe="")
            path = self._api_path(
                f"/storage/v1/b/{self._quoted_bucket}/o/{q_obj}?fields=size,generation"
            )

            def _handle(resp: http.client.HTTPResponse) -> tuple[bool, tuple[int, str] | None]:
                if resp.status == 404:
                    if not resp.will_close:
                        resp.read()
                        return True, None
                    return False, None
                if resp.status != 200:
                    body = resp.read(256)
                    raise RuntimeError(
                        f"GCS metadata GET {obj} failed (HTTP {resp.status}): "
                        f"{body.decode('utf-8', errors='replace')}"
                    )
                body = resp.read()
                try:
                    raw = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise IntegrityError(
                        f"Malformed GCS metadata JSON for {obj}: {exc}"
                    ) from exc
                raw_sz = raw.get("size") if isinstance(raw, Mapping) else None
                if isinstance(raw_sz, bool) or not isinstance(raw_sz, int | str):
                    raise IntegrityError(f"Malformed GCS object size for {obj}: {raw!r}")
                try:
                    sz = int(raw_sz)
                except ValueError as exc:
                    raise IntegrityError(
                        f"Non-integer GCS object size for {obj}: {raw_sz!r}"
                    ) from exc
                if sz < 0:
                    raise IntegrityError(f"Negative GCS object size for {obj}: {sz}")
                return not resp.will_close, (sz, str(raw.get("generation", "")))

            return _http_request_with_retry(
                self._pool,
                self._get_token,
                self._retry_base_delay_s,
                f"stat {obj}",
                "GET",
                path,
                _handle,
                cancel_event=cancel_event,
            )

    def _download_whole_to_temp(
        self,
        obj: str,
        digest: str,
        tmp: Path,
        size: int,
        *,
        cancel_event: threading.Event | None = None,
    ) -> str:
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        q_obj = urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{self._quoted_bucket}/o/{q_obj}?alt=media")

        def _handle(resp: http.client.HTTPResponse) -> tuple[bool, str | None]:
            if resp.status == 404:
                if not resp.will_close:
                    resp.read()
                    return True, None
                return False, None
            if resp.status != 200:
                body = resp.read(256)
                raise RuntimeError(
                    f"GCS GET {obj} failed (HTTP {resp.status}): "
                    f"{body.decode('utf-8', errors='replace')}"
                )
            cl_val = _parse_content_length(resp.getheader("Content-Length"), digest)
            if cl_val is not None and cl_val != size:
                raise IntegrityError(
                    f"Backing CAS blob size mismatch for {digest}: "
                    f"expected {size}, got Content-Length {cl_val}"
                )
            h = hashlib.sha256()
            got = 0
            read_sz = min(
                max(size, 1),
                _DIRECT_UPLOAD_STREAM_CHUNK
                if cancel_event is None
                else _DIRECT_STREAM_READ_CHUNK,
            )
            with tmp.open("wb") as wfh:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        raise _HydrationCancelled()
                    chunk = resp.read(read_sz) if cancel_event is None else resp.read1(read_sz)
                    if not chunk:
                        break
                    if cancel_event is not None and cancel_event.is_set():
                        raise _HydrationCancelled()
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
            return not resp.will_close, "sha256:" + h.hexdigest()

        res = _http_request_with_retry(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            f"download {obj}",
            "GET",
            path,
            _handle,
            cancel_event=cancel_event,
        )
        if res is None:
            raise CasMissError(digest)
        return res

    def _download_range(
        self,
        obj: str,
        digest: str,
        offset: int,
        length: int,
        *,
        total_size: int,
        cancel_event: threading.Event | None = None,
        generation: str | None = None,
    ) -> bytes:
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        q_obj = urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{self._quoted_bucket}/o/{q_obj}?alt=media")
        if generation is not None:
            path += f"&generation={generation}"
        end_byte = offset + length - 1
        range_hdr = f"bytes={offset}-{end_byte}"

        def _handle(resp: http.client.HTTPResponse) -> tuple[bool, bytes | None]:
            if generation is not None and resp.status in (404, 412):
                raise IntegrityError(f"GCS object generation {generation} unavailable for {obj}")
            if resp.status == 404:
                if not resp.will_close:
                    resp.read()
                    return True, None
                return False, None
            if resp.status == 416:
                resp.read(256)
                raise IntegrityError(
                    f"Backing CAS blob range out of bounds for {digest}: {range_hdr}"
                )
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
                or (r_total == "*" and generation is not None)
                or (r_total != "*" and int(r_total) != total_size)
            ):
                raise IntegrityError(
                    f"Backing CAS blob range/size mismatch for {digest}: "
                    f"expected {offset}-{end_byte}/{total_size}, got {cr!r}"
                )
            cl_val = _parse_content_length(
                resp.getheader("Content-Length"), f"{digest} ({range_hdr})"
            )
            if cl_val is not None and cl_val != length:
                raise IntegrityError(
                    f"Backing CAS blob range Content-Length mismatch for {digest} "
                    f"({range_hdr}): expected {length}, got {cl_val}"
                )
            if cancel_event is None:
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
                return not resp.will_close, data
            chunks: list[bytes] = []
            got = 0
            limit = length + 1
            while got < limit:
                if cancel_event.is_set():
                    raise _HydrationCancelled()
                part = resp.read1(min(_DIRECT_STREAM_READ_CHUNK, limit - got))
                if not part:
                    break
                if cancel_event.is_set():
                    raise _HydrationCancelled()
                chunks.append(part)
                got += len(part)
                if got > length:
                    raise IntegrityError(
                        f"Oversize GCS range for {digest} ({range_hdr}): "
                        f"expected {length} bytes, received > {length} bytes"
                    )
            if got < length:
                if generation is not None:
                    raise IntegrityError(f"Truncated GCS range for {obj}: {got} != {length}")
                raise _RetryableHttpError(
                    f"Truncated GCS range for {digest} ({range_hdr}): "
                    f"expected {length} bytes, got {got}"
                )
            data = chunks[0] if len(chunks) == 1 else b"".join(chunks)
            return not resp.will_close, data

        res = _http_request_with_retry(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            f"range GET {obj} {range_hdr}",
            "GET",
            path,
            _handle,
            extra_headers={"Range": range_hdr},
            cancel_event=cancel_event,
        )
        if res is None:
            raise CasMissError(digest)
        return res

    @property
    def downloaded_object_bytes(self) -> int:
        """Bytes published by successful download_object calls, excluding CAS and mount copies."""
        with self._dl_pool_lock:
            return self._downloaded_object_bytes

    def download_object(
        self,
        object_path: str,
        dst: Path,
        *,
        size: int,
        headroom_bytes: int = 0,
        expected_sha256: str | None = None,
        max_workers: int = _DIRECT_DOWNLOAD_WORKERS,
        chunk_bytes: int = _DIRECT_DOWNLOAD_CHUNK_BYTES,
        cancel_event: threading.Event | None = None,
    ) -> Path:
        """Atomically download a bucket-relative object in parallel from one GCS generation.

        Requires the expected byte size. Supply a pinned `sha256:<hex>` to also authenticate
        content. Shares this backend's bounded pool across callers. Raises OSError(ENOSPC)
        if scratch is too small and CancelledError on cancellation. Never sets caller events.
        """
        _, obj = _validate_bucket_and_object(self.bucket, object_path)
        if max_workers < 1 or chunk_bytes < 1:
            raise ValueError("max_workers and chunk_bytes must be positive")

        def write(part: Path) -> str:
            try:
                meta = self._object_metadata(obj, cancel_event=cancel_event)
            except (RuntimeError, OSError, http.client.HTTPException) as exc:
                raise _WeightTransportError(f"GCS stat failed for {obj}: {exc}") from exc
            if meta is None:
                raise _WeightTransportError(f"GCS object missing: {obj}")
            actual, generation = meta
            if actual != size:
                raise IntegrityError(f"GCS size mismatch for {obj}: {actual} != {size}")
            if not re.fullmatch("[1-9][0-9]*", generation):
                raise IntegrityError(f"Invalid GCS generation for {obj}: {generation!r}")
            stop = threading.Event()

            def read(offset: int, length: int, _last: bool) -> bytes:
                try:
                    data = self._download_range(
                        obj, obj, offset, length, total_size=size,
                        generation=generation, cancel_event=stop,
                    )
                except (RuntimeError, OSError, http.client.HTTPException) as exc:
                    raise _WeightTransportError(f"GCS range failed for {obj}: {exc}") from exc
                if len(data) != length:
                    raise IntegrityError(f"Range length mismatch for {obj} at {offset}")
                return data

            with self._borrow_download_pool() as pool:
                return _hydrate_chunks_to_temp(
                    part, size, max_workers=max_workers, chunk_bytes=chunk_bytes,
                    max_inflight_cap=_DIRECT_DOWNLOAD_MAX_INFLIGHT,
                    read_chunk=read, chunk_pool=pool, cancel_event=cancel_event,
                    abort_event=stop,
                )

        with self._borrow_active_op():
            result = _stage_atomic(dst, size, headroom_bytes, cancel_event, expected_sha256, write)
            with self._dl_pool_lock:
                self._downloaded_object_bytes += size
            return result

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
    ) -> str:
        if cancel_event is not None and cancel_event.is_set():
            raise _HydrationCancelled()
        obj = self.blob_object(digest)
        chunk_bytes = _DIRECT_DOWNLOAD_CHUNK_BYTES
        eff_max_workers = _DIRECT_DOWNLOAD_WORKERS if max_workers is None else max_workers
        if size <= chunk_bytes or eff_max_workers <= 1:
            with self._borrow_active_op():
                return self._download_whole_to_temp(
                    obj, digest, tmp, size, cancel_event=cancel_event
                )
        with self._borrow_download_pool() as shared_pool:
            return _hydrate_chunks_to_temp(
                tmp,
                size,
                chunk_bytes=chunk_bytes,
                max_workers=eff_max_workers,
                max_inflight_cap=_DIRECT_DOWNLOAD_MAX_INFLIGHT,
                read_chunk=lambda off, ln, _last: self._download_range(
                    obj, digest, off, ln, total_size=size, cancel_event=cancel_event
                ),
                chunk_pool=shared_pool,
                cancel_event=cancel_event,
                mem_sem=mem_sem,
                ready_budget=ready_budget,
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
        return _upload_media_http(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            self.bucket,
            object_name,
            src=src,
            offset=offset,
            length=length,
            if_not_exists=if_not_exists,
            sem=self._upload_sem,
        )

    def _compose_objects(
        self,
        source_objects: Sequence[str],
        dest_object: str,
        *,
        if_not_exists: bool,
    ) -> bool:
        q_dest = urllib.parse.quote(dest_object, safe="")
        query = "?ifGenerationMatch=0" if if_not_exists else ""
        path = self._api_path(f"/storage/v1/b/{self._quoted_bucket}/o/{q_dest}/compose{query}")
        payload = json.dumps(
            {
                "sourceObjects": [{"name": name} for name in source_objects],
                "destination": {"contentType": "application/octet-stream"},
            },
            separators=(",", ":"),
        ).encode("utf-8")

        def _handle(resp: http.client.HTTPResponse) -> tuple[bool, bool]:
            if resp.status == 412 and if_not_exists:
                if not resp.will_close:
                    resp.read()
                    return True, False
                return False, False
            if resp.status not in (200, 201):
                body = resp.read(256)
                raise RuntimeError(
                    f"GCS compose {dest_object} failed (HTTP {resp.status}): "
                    f"{body.decode('utf-8', errors='replace')}"
                )
            if not resp.will_close:
                resp.read()
                return True, True
            return False, True

        return _http_request_with_retry(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            f"compose {dest_object}",
            "POST",
            path,
            _handle,
            body=payload,
            extra_headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(payload)),
            },
        )

    def _compose_write_once(self, source_objects: Sequence[str], dest_object: str) -> bool:
        return self._compose_objects(source_objects, dest_object, if_not_exists=True)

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
        with self._borrow_active_op():
            return self._upload_blob_write_once_borrowed(local_blob, digest, size)

    def _upload_blob_write_once_borrowed(
        self, local_blob: Path, digest: str, size: int
    ) -> bool:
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

        n_parts = max(2, (size + compose_min - 1) // compose_min)
        base, rem = divmod(size, n_parts)
        nonce = uuid.uuid4().hex
        parts: list[tuple[int, int, str]] = []
        offset = 0
        for idx in range(n_parts):
            part_len = base + (1 if idx < rem else 0)
            parts.append((offset, part_len, f"{self.cas_prefix}/tmp_compose/{nonce}/p{idx:04d}"))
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
            max_compose = max(2, _DIRECT_COMPOSE_MAX_PARTS)
            current_objs: list[str] = part_names
            level = 0
            while len(current_objs) > max_compose:
                batches = [
                    current_objs[i : i + max_compose]
                    for i in range(0, len(current_objs), max_compose)
                ]

                def _compose_level_batch(
                    b_idx: int, batch: list[str], _lvl: int = level
                ) -> str:
                    if len(batch) == 1:
                        return batch[0]
                    inter = f"{self.cas_prefix}/tmp_compose/{nonce}/c{_lvl}_{b_idx:03d}"
                    with started_lock:
                        started_parts.append(inter)
                    self._compose_objects(batch, inter, if_not_exists=False)
                    return inter

                with ThreadPoolExecutor(
                    max_workers=min(len(batches), _DIRECT_UPLOAD_WORKERS),
                    thread_name_prefix="work-gcs-cmp",
                ) as cmp_pool:
                    cmp_futs: list[Future[str]] = [
                        cmp_pool.submit(_compose_level_batch, b_idx, batch)
                        for b_idx, batch in enumerate(batches)
                    ]
                    try:
                        current_objs = [cmp_fut.result() for cmp_fut in cmp_futs]
                    except BaseException:
                        for pending_cmp in cmp_futs:
                            pending_cmp.cancel()
                        raise
                level += 1
            created = self._compose_write_once(current_objs, dest_obj)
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
        self._pool_finalizer()


def _upload_resumable_http(
    pool: _HttpConnPool,
    get_token: Callable[[str | None], str],
    retry_base_delay_s: float,
    bucket: str,
    object_name: str,
    src: Path,
    size: int,
    *,
    if_not_exists: bool,
    extra_headers: Mapping[str, str] | None,
) -> bool:
    """Stream a large file via GCS JSON resumable upload (`uploadType=resumable`)."""
    eff_chunk = _DIRECT_DOWNLOAD_CHUNK_BYTES
    q_bkt, q_obj = urllib.parse.quote(bucket, safe=""), urllib.parse.quote(object_name, safe="")
    query = f"uploadType=resumable&name={q_obj}"
    if if_not_exists:
        query += "&ifGenerationMatch=0"
    init_path = f"{pool.base_path}/upload/storage/v1/b/{q_bkt}/o?{query}"
    init_hdrs = dict(extra_headers or {})
    init_hdrs.update(
        {
            "X-Upload-Content-Type": "application/octet-stream",
            "X-Upload-Content-Length": str(size),
            "Content-Length": "0",
        }
    )

    def _handle_init(resp: http.client.HTTPResponse) -> tuple[bool, str | None]:
        if resp.status == 412 and if_not_exists:
            if not resp.will_close:
                resp.read()
                return True, None
            return False, None
        if resp.status not in (200, 201):
            body = resp.read(256)
            raise RuntimeError(
                f"GCS resumable init {object_name} failed (HTTP {resp.status}): "
                f"{body.decode('utf-8', errors='replace')}"
            )
        loc = resp.getheader("Location")
        if not resp.will_close:
            resp.read()
        if not loc or not loc.strip():
            raise IntegrityError(f"GCS resumable init for {object_name} missing Location header")
        return not resp.will_close, loc.strip()

    session_url = _http_request_with_retry(
        pool,
        get_token,
        retry_base_delay_s,
        f"resumable init {object_name}",
        "POST",
        init_path,
        _handle_init,
        body=b"",
        extra_headers=init_hdrs,
    )
    if session_url is None:
        return False

    parsed_loc = urllib.parse.urlsplit(session_url)
    if parsed_loc.scheme not in ("http", "https") or not parsed_loc.hostname:
        raise IntegrityError(f"Invalid GCS resumable Location URL: {session_url!r}")
    loc_port = (
        parsed_loc.port
        if parsed_loc.port is not None
        else (443 if parsed_loc.scheme == "https" else 80)
    )
    session_path = (parsed_loc.path or "/") + (f"?{parsed_loc.query}" if parsed_loc.query else "")
    same_origin = (parsed_loc.scheme, parsed_loc.hostname, loc_port) == (
        pool.scheme,
        pool.host,
        pool.port,
    )
    if not same_origin and not (
        parsed_loc.scheme == "https" and parsed_loc.hostname.endswith(".googleapis.com")
    ):
        raise IntegrityError(
            f"Refusing GCS resumable Location redirect to untrusted host: {session_url!r}"
        )
    sess_pool = (
        pool
        if same_origin
        else _HttpConnPool(
            f"{parsed_loc.scheme}://{parsed_loc.hostname}:{loc_port}",
            timeout_s=pool._timeout_s,
            idle_ttl_s=pool._idle_ttl_s,
            clock=pool._clock,
        )
    )

    def _query_offset(min_offset: int, max_offset: int) -> tuple[str, int]:
        def _handle_q(resp: http.client.HTTPResponse) -> tuple[bool, tuple[str, int]]:
            if resp.status in (200, 201):
                if not resp.will_close:
                    resp.read()
                if max_offset < size:
                    raise IntegrityError(
                        f"GCS resumable status query {object_name} returned premature "
                        f"HTTP {resp.status} before final chunk "
                        f"(max_offset={max_offset}, size={size})"
                    )
                return not resp.will_close, ("done", size)
            if resp.status == 412 and if_not_exists:
                if not resp.will_close:
                    resp.read()
                return not resp.will_close, ("exists", 0)
            if resp.status == 308:
                rng = resp.getheader("Range")
                if not resp.will_close:
                    resp.read()
                if not rng:
                    q_next = 0
                else:
                    m = _RESUMABLE_RANGE_RE.match(rng.strip())
                    if m is None:
                        raise IntegrityError(f"Malformed GCS resumable Range header: {rng!r}")
                    q_next = int(m.group(1)) + 1
                if q_next < min_offset or q_next > max_offset or q_next >= size:
                    raise IntegrityError(
                        f"GCS resumable status offset out of bounds: {q_next} "
                        f"(expected in [{min_offset}, {min(max_offset, size - 1)}])"
                    )
                return not resp.will_close, ("resume", q_next)
            body = resp.read(256)
            raise RuntimeError(
                f"GCS resumable status query {object_name} failed (HTTP {resp.status}): "
                f"{body.decode('utf-8', errors='replace')}"
            )

        q_hdrs = dict(extra_headers or {})
        q_hdrs.update({"Content-Length": "0", "Content-Range": f"bytes */{size}"})
        return _http_request_with_retry(
            sess_pool,
            get_token,
            retry_base_delay_s,
            f"resumable status {object_name}",
            "PUT",
            session_path,
            _handle_q,
            body=b"",
            extra_headers=q_hdrs,
        )

    try:
        offset = 0
        while offset < size:
            end = min(size, offset + eff_chunk) - 1
            length = end - offset + 1
            cr_hdr = f"bytes {offset}-{end}/{size}"
            chunk_hdrs = dict(extra_headers or {})
            chunk_hdrs["Content-Range"] = cr_hdr
            needs_query = False

            def _put_once(fresh: bool, token: str) -> tuple[bool, tuple[str, int]]:
                nonlocal needs_query
                if needs_query:
                    needs_query = False
                    state, q_off = _query_offset(offset, end + 1)
                    if state != "resume" or q_off > offset:
                        return True, (state, q_off)
                with src.open("rb") as fh:
                    fh.seek(offset)
                    conn, reused = sess_pool.acquire(fresh=fresh)
                    reusable = False
                    try:
                        resp, send_aborted = _stream_request_http(
                            conn,
                            reused,
                            "PUT",
                            session_path,
                            token,
                            fh=fh,
                            src_label=src,
                            offset=offset,
                            total_len=length,
                            extra_headers=chunk_hdrs,
                            allow_post_send_stale_retry=False,
                        )
                        if resp.status == 401:
                            needs_query = True
                            return False, ("resume", offset)
                        if resp.status == 412 and if_not_exists:
                            if not send_aborted and not resp.will_close:
                                resp.read()
                                reusable = True
                            return True, ("exists", 0)
                        if resp.status in _RETRY_STATUSES:
                            body = resp.read(256)
                            needs_query = True
                            raise _RetryableHttpError(f"HTTP {resp.status}: {body!r}")
                        if resp.status in (200, 201):
                            if end + 1 < size:
                                raise IntegrityError(
                                    f"GCS resumable upload {object_name} returned premature "
                                    f"HTTP {resp.status} at {cr_hdr}"
                                )
                            if send_aborted:
                                needs_query = True
                                raise _RetryableHttpError(
                                    f"GCS resumable chunk returned HTTP {resp.status} after aborted send"
                                )
                            if not resp.will_close:
                                resp.read()
                                reusable = True
                            return True, ("done", size)
                        if resp.status == 308:
                            rng = resp.getheader("Range")
                            if not send_aborted and not resp.will_close:
                                resp.read()
                                reusable = True
                            if not rng:
                                acked_next = 0
                            else:
                                m = _RESUMABLE_RANGE_RE.match(rng.strip())
                                if m is None:
                                    raise IntegrityError(
                                        f"Malformed GCS resumable Range header: {rng!r}"
                                    )
                                acked_next = int(m.group(1)) + 1
                            if acked_next < offset or acked_next > end + 1 or acked_next >= size:
                                raise IntegrityError(
                                    f"GCS resumable Range out of bounds: {rng!r} "
                                    f"(offset={offset}, end={end}, size={size})"
                                )
                            if acked_next == offset:
                                needs_query = True
                                raise _RetryableHttpError(
                                    f"GCS resumable upload made zero progress at offset {offset}"
                                )
                            return True, ("resume", acked_next)
                        body = resp.read(256)
                        raise RuntimeError(
                            f"GCS resumable upload {object_name} ({cr_hdr}) failed "
                            f"(HTTP {resp.status}): {body.decode('utf-8', errors='replace')}"
                        )
                    except _TRANSIENT_IO_ERRORS:
                        needs_query = True
                        raise
                    finally:
                        sess_pool.release(conn, reusable=reusable)

            state, next_off = _run_http_with_retry(
                f"resumable upload {object_name} {cr_hdr}",
                get_token,
                retry_base_delay_s,
                _put_once,
            )
            if state == "done":
                return True
            if state == "exists":
                return False
            offset = next_off
        raise IntegrityError(
            f"GCS resumable upload {object_name} reached EOF without HTTP 200/201 confirmation"
        )
    finally:
        if not same_origin:
            sess_pool.close()


class GcsHttpTransport:
    """Zero-dependency direct stdlib HTTPS `GcsTransport` with keep-alive connection pooling."""

    def __init__(
        self,
        *,
        project: str | None = None,
        api_base_url: str = _DEFAULT_API_BASE_URL,
        metadata_token_url: str | None = None,
        token_provider: Callable[[str | None], str] | None = None,
        gcloud_prefix: Sequence[str] | None = None,
        retry_base_delay_s: float = _RETRY_BASE_DELAY_S,
        timeout_s: float = _IO_TIMEOUT_S,
        idle_ttl_s: float = _DEFAULT_IDLE_TTL_S,
        clock: Callable[[], float] = time.monotonic,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._project: str | None = (
            _validate_gcp_ident("project", project) if project is not None else None
        )
        self._base_headers: dict[str, str] = (
            {"X-Goog-User-Project": self._project} if self._project is not None else {}
        )
        self._pool = _HttpConnPool(
            api_base_url, timeout_s=timeout_s, idle_ttl_s=idle_ttl_s, clock=clock
        )
        self._pool_finalizer = weakref.finalize(self, self._pool.close)
        self._retry_base_delay_s = max(0.0, float(retry_base_delay_s))
        eff_env: Mapping[str, str] = os.environ if env is None else env
        if token_provider is not None:
            self._get_token: Callable[[str | None], str] = token_provider
        elif gcloud_prefix is not None:
            cli_prov = _GcloudCliTokenProvider(gcloud_prefix=gcloud_prefix, clock=clock)
            self._get_token = lambda stale: cli_prov.get_token(stale_token=stale)
        elif metadata_token_url is not None or _is_gce_or_cloudrun_env(eff_env):
            meta_prov = _MetadataTokenProvider(
                _resolve_metadata_token_url(metadata_token_url, eff_env),
                clock=clock,
                retry_base_delay_s=self._retry_base_delay_s,
            )
            self._get_token = lambda stale: meta_prov.get_token(stale_token=stale)
        else:
            cli_prov = _GcloudCliTokenProvider(clock=clock)
            self._get_token = lambda stale: cli_prov.get_token(stale_token=stale)

    @property
    def project(self) -> str | None:
        return self._project

    def _api_path(self, suffix: str) -> str:
        return f"{self._pool.base_path}{suffix}"

    def _get(
        self,
        op_label: str,
        path: str,
        on_response: Callable[[http.client.HTTPResponse], tuple[bool, _T]],
    ) -> _T:
        return _http_request_with_retry(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            op_label,
            "GET",
            path,
            on_response,
            extra_headers=self._base_headers or None,
        )

    def exists(self, bucket: str, object_path: str) -> bool:
        bkt, obj = _validate_bucket_and_object(bucket, object_path)
        q_bkt, q_obj = urllib.parse.quote(bkt, safe=""), urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{q_bkt}/o/{q_obj}?fields=size")

        def _handle(resp: http.client.HTTPResponse) -> tuple[bool, bool]:
            if resp.status == 404:
                body = resp.read(_MAX_404_BODY_BYTES + 1)
                _verify_http_404_object_miss(body, f"exists gs://{bkt}/{obj}")
                return (not resp.will_close and len(body) <= _MAX_404_BODY_BYTES), False
            if resp.status != 200:
                body = resp.read(256)
                raise RuntimeError(
                    f"GCS exists gs://{bkt}/{obj} failed (HTTP {resp.status}): "
                    f"{body.decode('utf-8', errors='replace')}"
                )
            resp.read()
            return not resp.will_close, True

        return self._get(f"exists gs://{bkt}/{obj}", path, _handle)

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        bkt, obj = _validate_bucket_and_object(bucket, object_path)
        q_bkt, q_obj = urllib.parse.quote(bkt, safe=""), urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{q_bkt}/o/{q_obj}?alt=media")

        def _handle(resp: http.client.HTTPResponse) -> tuple[bool, bytes | None]:
            if resp.status == 404:
                body = resp.read(_MAX_404_BODY_BYTES + 1)
                _verify_http_404_object_miss(body, f"GET gs://{bkt}/{obj}")
                return (not resp.will_close and len(body) <= _MAX_404_BODY_BYTES), None
            if resp.status != 200:
                body = resp.read(256)
                raise RuntimeError(
                    f"GCS GET gs://{bkt}/{obj} failed (HTTP {resp.status}): "
                    f"{body.decode('utf-8', errors='replace')}"
                )
            cl_val = _parse_content_length(resp.getheader("Content-Length"), f"gs://{bkt}/{obj}")
            data = resp.read(cl_val + 1) if cl_val is not None else resp.read()
            if cl_val is not None:
                if len(data) > cl_val:
                    raise IntegrityError(
                        f"Oversize GCS GET for gs://{bkt}/{obj}: "
                        f"expected {cl_val} bytes, received > {cl_val}"
                    )
                if len(data) < cl_val:
                    raise _RetryableHttpError(
                        f"Truncated GCS GET for gs://{bkt}/{obj}: "
                        f"expected {cl_val} bytes, got {len(data)}"
                    )
            return not resp.will_close, bytes(data)

        return self._get(f"GET gs://{bkt}/{obj}", path, _handle)

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        bkt, obj = _validate_bucket_and_object(bucket, object_path)
        return _upload_media_http(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            bkt,
            obj,
            data=bytes(data),
            if_not_exists=if_not_exists,
            extra_headers=self._base_headers or None,
        )

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        bkt, obj = _validate_bucket_and_object(bucket, object_path)
        src_p = Path(src)
        st = src_p.stat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"upload_file requires a regular file: {src_p}")
        size = st.st_size
        if size >= _DIRECT_DOWNLOAD_CHUNK_BYTES:
            return _upload_resumable_http(
                self._pool,
                self._get_token,
                self._retry_base_delay_s,
                bkt,
                obj,
                src_p,
                size,
                if_not_exists=if_not_exists,
                extra_headers=self._base_headers or None,
            )
        return _upload_media_http(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            bkt,
            obj,
            src=src_p,
            offset=0,
            length=size,
            if_not_exists=if_not_exists,
            extra_headers=self._base_headers or None,
        )

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        bkt, obj = _validate_bucket_and_object(bucket, object_path)
        q_bkt, q_obj = urllib.parse.quote(bkt, safe=""), urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{q_bkt}/o/{q_obj}?alt=media")
        dest_p = Path(dest)
        dest_p.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest_p.with_name(f".{dest_p.name}.http.{os.getpid()}.{uuid.uuid4().hex}")

        def _handle(resp: http.client.HTTPResponse) -> tuple[bool, bool]:
            if resp.status == 404:
                body = resp.read(_MAX_404_BODY_BYTES + 1)
                _verify_http_404_object_miss(body, f"download gs://{bkt}/{obj}")
                return (not resp.will_close and len(body) <= _MAX_404_BODY_BYTES), False
            if resp.status != 200:
                body = resp.read(256)
                raise RuntimeError(
                    f"GCS download gs://{bkt}/{obj} failed (HTTP {resp.status}): "
                    f"{body.decode('utf-8', errors='replace')}"
                )
            cl_val = _parse_content_length(resp.getheader("Content-Length"), f"gs://{bkt}/{obj}")
            got = 0
            with tmp.open("wb") as wfh:
                while True:
                    chunk = resp.read(_DIRECT_UPLOAD_STREAM_CHUNK)
                    if not chunk:
                        break
                    got += len(chunk)
                    if cl_val is not None and got > cl_val:
                        raise IntegrityError(
                            f"Oversize GCS download for gs://{bkt}/{obj}: "
                            f"expected {cl_val} bytes, received > {cl_val}"
                        )
                    wfh.write(chunk)
            if cl_val is not None and got < cl_val:
                raise _RetryableHttpError(
                    f"Truncated GCS download for gs://{bkt}/{obj}: "
                    f"expected {cl_val} bytes, got {got}"
                )
            return not resp.will_close, True

        try:
            found = self._get(f"download gs://{bkt}/{obj}", path, _handle)
            if not found:
                raise CasMissError(f"gs://{bkt}/{obj}")
            _replace_path_retry(tmp, dest_p)
        except BaseException:
            _unlink_force(tmp)
            raise

    def _list_raw_items(
        self, bucket: str, prefix: str, fields: str
    ) -> list[Mapping[str, Any]]:
        norm = _validate_list_args(bucket, prefix)
        q_bkt = urllib.parse.quote(bucket, safe="")
        out: list[Mapping[str, Any]] = []
        page_token: str | None = None
        seen_tokens: set[str] = set()
        while True:
            params: list[tuple[str, str]] = [("fields", fields)]
            if norm:
                params.append(("prefix", norm))
            if page_token is not None:
                params.append(("pageToken", page_token))
            path = self._api_path(f"/storage/v1/b/{q_bkt}/o?{urllib.parse.urlencode(params)}")

            def _handle(resp: http.client.HTTPResponse) -> tuple[bool, Mapping[str, Any]]:
                if resp.status != 200:
                    body = resp.read(256)
                    raise RuntimeError(
                        f"GCS list gs://{bucket}/{norm} failed (HTTP {resp.status}): "
                        f"{body.decode('utf-8', errors='replace')}"
                    )
                body = resp.read()
                try:
                    parsed = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise IntegrityError(
                        f"Malformed GCS list JSON for gs://{bucket}/{norm}: {exc}"
                    ) from exc
                if not isinstance(parsed, Mapping):
                    raise IntegrityError(f"Expected JSON object from GCS list gs://{bucket}/{norm}")
                return not resp.will_close, parsed

            payload = self._get(f"list gs://{bucket}/{norm}", path, _handle)
            items = payload.get("items")
            if items is not None:
                if not isinstance(items, list):
                    raise IntegrityError(
                        f"Malformed GCS list 'items' for gs://{bucket}/{norm}: "
                        f"{type(items).__name__}"
                    )
                for entry in items:
                    if not isinstance(entry, Mapping) or not isinstance(entry.get("name"), str):
                        raise IntegrityError(
                            f"Malformed GCS list item for gs://{bucket}/{norm}: {entry!r}"
                        )
                    if entry["name"].startswith(norm):
                        out.append(entry)
            raw_next = payload.get("nextPageToken")
            if raw_next is None or raw_next == "":
                break
            if not isinstance(raw_next, str) or raw_next in seen_tokens:
                raise IntegrityError(
                    f"Invalid or cyclic GCS list nextPageToken for gs://{bucket}/{norm}: "
                    f"{raw_next!r}"
                )
            seen_tokens.add(raw_next)
            page_token = raw_next
        return out

    def list_objects(self, bucket: str, prefix: str) -> list[str]:
        entries = self._list_raw_items(bucket, prefix, "items(name),nextPageToken")
        return sorted({str(e["name"]) for e in entries})

    def list_objects_meta(self, bucket: str, prefix: str) -> list[GcsObjectMeta]:
        entries = self._list_raw_items(
            bucket, prefix, "items(name,size,updated,timeCreated),nextPageToken"
        )
        by_name: dict[str, GcsObjectMeta] = {}
        for entry in entries:
            name = str(entry["name"])
            raw_sz = entry.get("size")
            if isinstance(raw_sz, bool) or not isinstance(raw_sz, int | str):
                raise IntegrityError(
                    f"Malformed GCS object size for gs://{bucket}/{name}: {raw_sz!r}"
                )
            try:
                sz = int(raw_sz)
            except ValueError as exc:
                raise IntegrityError(
                    f"Non-integer GCS object size for gs://{bucket}/{name}: {raw_sz!r}"
                ) from exc
            if sz < 0:
                raise IntegrityError(f"Negative GCS object size for gs://{bucket}/{name}: {sz}")
            raw_ts = entry.get("updated") or entry.get("timeCreated")
            ts_ms = _parse_gcs_timestamp_ms(raw_ts, f"gs://{bucket}/{name}")
            by_name[name] = GcsObjectMeta(name=name, size_bytes=sz, updated_ms=ts_ms)
        return [by_name[k] for k in sorted(by_name)]

    def delete_object(self, bucket: str, object_path: str) -> bool:
        bkt, obj = _validate_bucket_and_object(bucket, object_path)
        q_bkt, q_obj = urllib.parse.quote(bkt, safe=""), urllib.parse.quote(obj, safe="")
        path = self._api_path(f"/storage/v1/b/{q_bkt}/o/{q_obj}")

        def _handle(resp: http.client.HTTPResponse) -> tuple[bool, bool]:
            if resp.status in (200, 204):
                if not resp.will_close:
                    resp.read()
                return not resp.will_close, True
            if resp.status == 404:
                body = resp.read(_MAX_404_BODY_BYTES + 1)
                _verify_http_404_object_miss(body, f"DELETE gs://{bkt}/{obj}")
                return (not resp.will_close and len(body) <= _MAX_404_BODY_BYTES), False
            body = resp.read(256)
            raise RuntimeError(
                f"GCS DELETE gs://{bkt}/{obj} failed (HTTP {resp.status}): "
                f"{body.decode('utf-8', errors='replace')}"
            )

        return _http_request_with_retry(
            self._pool,
            self._get_token,
            self._retry_base_delay_s,
            f"DELETE gs://{bkt}/{obj}",
            "DELETE",
            path,
            _handle,
            extra_headers=self._base_headers or None,
        )

    def close(self) -> None:
        self._pool_finalizer()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def stage_weight(
    src: Path,
    dst: Path,
    *,
    backend: GcsDirectBlobBackend | None = None,
    object_path: str | None = None,
    headroom_bytes: int = 0,
    expected_sha256: str | None = None,
    max_workers: int = _DIRECT_DOWNLOAD_WORKERS,
    chunk_bytes: int = _DIRECT_DOWNLOAD_CHUNK_BYTES,
    cancel_event: threading.Event | None = None,
) -> Path:
    """Stage one immutable mounted weight to a caller-owned local path, returning the path to use.

    Share a backend from `backing_gcs_from_env()` and close it after all callers finish.
    For files under MODELS_ROOT, use WORK_WEIGHTS_PREFIX unless object_path is explicit.
    Copy from the mount when HTTPS is unavailable. If scratch cannot fit, return src.
    Size, generation, optional `sha256:<hex>` or cancellation errors never trigger fallback.
    """
    if max_workers < 1 or chunk_bytes < 1:
        raise ValueError("max_workers and chunk_bytes must be positive")
    if cancel_event is not None and cancel_event.is_set():
        raise CancelledError()
    size = src.stat().st_size
    if src.resolve() == dst.resolve():
        raise ValueError("Weight source and destination must differ")
    if backend is not None and object_path is None:
        root = os.environ.get("MODELS_ROOT")
        prefix = os.environ.get("WORK_WEIGHTS_PREFIX")
        if root and prefix:
            base = Path(root).resolve()
            path = src.resolve()
            if path.is_relative_to(base):
                prefix = _validate_gcs_prefix("WORK_WEIGHTS_PREFIX", prefix)
                object_path = f"{prefix}/{path.relative_to(base).as_posix()}"
    try:
        if backend is not None and object_path is not None:
            try:
                return backend.download_object(
                    object_path, dst, size=size, headroom_bytes=headroom_bytes,
                    expected_sha256=expected_sha256, max_workers=max_workers,
                    chunk_bytes=chunk_bytes, cancel_event=cancel_event,
                )
            except _WeightTransportError as exc:
                warnings.warn(f"{exc}. Staging from mount instead.", RuntimeWarning, stacklevel=2)
        return _stage_atomic(
            dst, size, headroom_bytes, cancel_event, expected_sha256,
            lambda part: _hydrate_backing_blob(
                src, part, size, max_workers=max_workers, cancel_event=cancel_event
            ),
        )
    except _InsufficientHeadroom:
        if expected_sha256 is not None and sha256_file(src) != expected_sha256:
            raise IntegrityError(f"Source SHA-256 mismatch for {src}") from None
        return src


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
