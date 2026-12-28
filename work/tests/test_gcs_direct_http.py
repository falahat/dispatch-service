"""End-to-end tests for direct stdlib HTTP GCS blob backend (`work.gcs_http`)."""

from __future__ import annotations

import http.client
import http.server
import io
import json
import os
import socket
import ssl
import stat
import threading
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from work import (
    ActionRecord,
    CasMissError,
    GcsDirectBlobBackend,
    IntegrityError,
    LocalStore,
    Provenance,
    RunSpec,
    backing_gcs_from_env,
    cli,
    execute_run_spec,
    run_parallel,
)
from work import gcs_http as gcs_http_mod
from work.gcs_http import _MetadataTokenProvider
from work.hashing import sha256_bytes, sha256_file


def _pattern_bytes(size: int, seed: int = 0) -> bytes:
    if size == 0:
        return b""
    buf = bytearray()
    i = seed
    while len(buf) < size:
        buf.extend(f"{i:08x}".encode("ascii"))
        i += 1
    return bytes(buf[:size])


class _MockGcsServer:
    """Thread-safe HTTP/1.1 keep-alive mock GCS JSON API + GCE metadata server."""

    def __init__(self, bucket: str) -> None:
        self.bucket = bucket
        self.lock = threading.Lock()
        self.objects: dict[str, bytes] = {}
        self.deleted: list[str] = []
        self.valid_tokens: set[str] = set()
        self.token_counter = 0
        self.token_expires_in: float = 3600.0
        self.token_requests = 0
        self.meta_status_override: int | None = None
        self.meta_fail_503_count: int = 0
        self.meta_raw_body_override: bytes | None = None
        self.stat_requests = 0
        self.not_found_requests = 0
        self.range_requests = 0
        self.whole_get_requests = 0
        self.upload_requests = 0
        self.compose_requests = 0
        self.delete_requests = 0
        self.unique_client_ports: set[int] = set()
        self.active_sockets: list[socket.socket] = []
        # Optional fault injection hooks:
        self.fail_get_once: dict[str, int] = {}
        self.fail_upload_once: dict[str, int] = {}
        self.fail_compose_once: int = 0
        self.fail_compose_always: bool = False
        self.fail_upload_always_suffix: str | None = None
        self.fail_delete_always: bool = False
        self.corrupt_range_offset: int | None = None
        self.bad_content_range: bool = False
        self.return_200_on_range: bool = False
        self.force_416_on_range: bool = False
        self.truncate_whole_get_once: int = 0
        self.truncate_range_once: int = 0
        self.oversize_whole_get: bool = False
        self.oversize_range_body: bool = False
        self.reject_first_auth: bool = False
        self.reject_all_auth: bool = False
        self.reject_token_value: str | None = None
        self.on_range_start: Callable[[int], None] | None = None
        self.on_part_upload_start: Callable[[str], None] | None = None

        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def setup(self) -> None:
                super().setup()
                with parent.lock:
                    parent.active_sockets.append(self.connection)

            def _send(
                self,
                status: int,
                body: bytes = b"",
                *,
                content_type: str = "application/json",
                extra_headers: dict[str, str] | None = None,
                close_conn: bool = False,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                if close_conn:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _check_auth(self) -> bool:
                auth = self.headers.get("Authorization", "")
                with parent.lock:
                    parent.unique_client_ports.add(self.client_address[1])
                    if parent.reject_all_auth:
                        self._send(401, b'{"error":"always unauthorized"}', close_conn=True)
                        return False
                    if parent.reject_first_auth:
                        parent.reject_first_auth = False
                        self._send(401, b'{"error":"expired"}', close_conn=True)
                        return False
                    tok = auth[7:] if auth.startswith("Bearer ") else ""
                    if (
                        not tok
                        or tok not in parent.valid_tokens
                        or tok == parent.reject_token_value
                    ):
                        self._send(401, b'{"error":"unauthorized"}', close_conn=True)
                        return False
                return True

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/computeMetadata/v1/instance/service-accounts/default/token":
                    if self.headers.get("Metadata-Flavor") != "Google":
                        self._send(403, b"missing Metadata-Flavor")
                        return
                    with parent.lock:
                        parent.token_requests += 1
                        if parent.meta_fail_503_count > 0:
                            parent.meta_fail_503_count -= 1
                            self._send(503, b"transient metadata error", close_conn=True)
                            return
                        if parent.meta_status_override is not None:
                            self._send(parent.meta_status_override, b"meta error", close_conn=True)
                            return
                        if parent.meta_raw_body_override is not None:
                            self._send(200, parent.meta_raw_body_override, close_conn=True)
                            return
                        parent.token_counter += 1
                        tok = f"tok-{parent.token_counter}"
                        parent.valid_tokens.add(tok)
                        exp = parent.token_expires_in
                    payload = json.dumps(
                        {"access_token": tok, "expires_in": exp, "token_type": "Bearer"}
                    ).encode("utf-8")
                    self._send(200, payload, close_conn=True)
                    return

                if not self._check_auth():
                    return

                prefix = f"/storage/v1/b/{parent.bucket}/o/"
                if not parsed.path.startswith(prefix):
                    self._send(404, b'{"error":"not found"}')
                    return
                obj = urllib.parse.unquote(parsed.path[len(prefix) :])
                qs = urllib.parse.parse_qs(parsed.query)

                with parent.lock:
                    if parent.fail_get_once.get(obj, 0) > 0:
                        parent.fail_get_once[obj] -= 1
                        self._send(503, b'{"error":"transient"}')
                        return
                    data = parent.objects.get(obj)

                if data is None:
                    with parent.lock:
                        parent.not_found_requests += 1
                    self._send(404, b'{"error":"not found"}')
                    return

                if qs.get("alt") != ["media"]:
                    with parent.lock:
                        parent.stat_requests += 1
                    body = json.dumps({"name": obj, "size": str(len(data))}).encode("utf-8")
                    self._send(200, body)
                    return

                rng = self.headers.get("Range")
                if rng is None:
                    with parent.lock:
                        parent.whole_get_requests += 1
                        trunc = parent.truncate_whole_get_once > 0 and len(data) > 4
                        if trunc:
                            parent.truncate_whole_get_once -= 1
                        oversize = parent.oversize_whole_get
                    if trunc and len(data) > 4:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(data[: len(data) // 2])
                        self.close_connection = True
                        return
                    if oversize:
                        # Omit Content-Length + close connection after sending extra bytes!
                        extra = data + b"EXTRA_BYTES"
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(extra)
                        self.close_connection = True
                        return
                    self._send(200, data, content_type="application/octet-stream")
                    return

                assert rng.startswith("bytes=")
                s_start, s_end = rng[6:].split("-", 1)
                start, end = int(s_start), int(s_end)
                with parent.lock:
                    if parent.force_416_on_range:
                        self._send(416, b"forced 416")
                        return
                    if parent.return_200_on_range:
                        self._send(200, data, content_type="application/octet-stream")
                        return
                if start < 0 or end >= len(data) or start > end:
                    self._send(416, b"range out of bounds")
                    return
                if parent.on_range_start is not None:
                    parent.on_range_start(start)
                with parent.lock:
                    parent.range_requests += 1
                    corrupt_off = parent.corrupt_range_offset
                    bad_cr = parent.bad_content_range
                    trunc_rng = parent.truncate_range_once > 0
                    if trunc_rng:
                        parent.truncate_range_once -= 1
                    oversize_rng = parent.oversize_range_body
                slice_bytes = bytearray(data[start : end + 1])
                if corrupt_off is not None and start <= corrupt_off <= end:
                    slice_bytes[corrupt_off - start] ^= 0xFF
                cr_hdr = (
                    f"bytes {start}-{end}/{len(data) + 99}"
                    if bad_cr
                    else f"bytes {start}-{end}/{len(data)}"
                )
                if trunc_rng and len(slice_bytes) > 4:
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Range", cr_hdr)
                    self.send_header("Content-Length", str(len(slice_bytes)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(bytes(slice_bytes[: len(slice_bytes) // 2]))
                    self.close_connection = True
                    return
                if oversize_rng:
                    self.send_response(206)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Range", cr_hdr)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(bytes(slice_bytes) + b"EXTRA")
                    self.close_connection = True
                    return
                self._send(
                    206,
                    bytes(slice_bytes),
                    content_type="application/octet-stream",
                    extra_headers={"Content-Range": cr_hdr},
                )

            def do_POST(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if not self._check_auth():
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                clen = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(clen) if clen > 0 else b""
                if len(body) < clen:
                    self.close_connection = True
                    return

                if parsed.path == f"/upload/storage/v1/b/{parent.bucket}/o":
                    assert qs.get("uploadType") == ["media"]
                    obj = urllib.parse.unquote(qs["name"][0])
                    if_not_exists = qs.get("ifGenerationMatch") == ["0"]
                    if parent.on_part_upload_start is not None and "/tmp_compose/" in obj:
                        parent.on_part_upload_start(obj)
                    with parent.lock:
                        parent.upload_requests += 1
                        if (
                            parent.fail_upload_always_suffix is not None
                            and obj.endswith(parent.fail_upload_always_suffix)
                        ):
                            self._send(500, b'{"error":"permanent part failure"}')
                            return
                        if parent.fail_upload_once.get(obj, 0) > 0:
                            parent.fail_upload_once[obj] -= 1
                            self._send(503, b'{"error":"transient upload"}')
                            return
                        if if_not_exists and obj in parent.objects:
                            self._send(412, b'{"error":"precondition failed"}')
                            return
                        parent.objects[obj] = body
                    resp_b = json.dumps({"name": obj, "size": str(len(body))}).encode("utf-8")
                    self._send(200, resp_b)
                    return

                prefix = f"/storage/v1/b/{parent.bucket}/o/"
                if parsed.path.startswith(prefix) and parsed.path.endswith("/compose"):
                    dest = urllib.parse.unquote(parsed.path[len(prefix) : -len("/compose")])
                    if_not_exists = qs.get("ifGenerationMatch") == ["0"]
                    req_json = json.loads(body.decode("utf-8"))
                    src_names = [str(s["name"]) for s in req_json["sourceObjects"]]
                    with parent.lock:
                        parent.compose_requests += 1
                        if parent.fail_compose_always:
                            self._send(500, b'{"error":"permanent compose error"}')
                            return
                        if parent.fail_compose_once > 0:
                            parent.fail_compose_once -= 1
                            self._send(503, b'{"error":"transient compose"}')
                            return
                        if if_not_exists and dest in parent.objects:
                            self._send(412, b'{"error":"precondition failed"}')
                            return
                        combined = bytearray()
                        for sn in src_names:
                            if sn not in parent.objects:
                                self._send(404, f"missing source {sn}".encode())
                                return
                            combined.extend(parent.objects[sn])
                        parent.objects[dest] = bytes(combined)
                    resp_b = json.dumps(
                        {"name": dest, "size": str(len(combined))}
                    ).encode("utf-8")
                    self._send(200, resp_b)
                    return

                self._send(404, b'{"error":"unknown POST endpoint"}')

            def do_DELETE(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if not self._check_auth():
                    return
                prefix = f"/storage/v1/b/{parent.bucket}/o/"
                if not parsed.path.startswith(prefix):
                    self._send(404, b'{"error":"not found"}')
                    return
                obj = urllib.parse.unquote(parsed.path[len(prefix) :])
                with parent.lock:
                    parent.delete_requests += 1
                    if parent.fail_delete_always:
                        self._send(500, b'{"error":"delete failed"}', close_conn=True)
                        return
                    existed = obj in parent.objects
                    parent.objects.pop(obj, None)
                    parent.deleted.append(obj)
                self._send(204 if existed else 404, b"")

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        raw_host, port = self._httpd.server_address[:2]
        host = raw_host.decode("ascii") if isinstance(raw_host, bytes) else raw_host
        return f"http://{host}:{port}"

    @property
    def token_url(self) -> str:
        return f"{self.base_url}/computeMetadata/v1/instance/service-accounts/default/token"

    def close_all_idle_sockets(self) -> None:
        """Simulate server-side keep-alive idle disconnect on all open client sockets."""
        with self.lock:
            socks = list(self.active_sockets)
            self.active_sockets.clear()
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass

    def seed_blob(self, cas_prefix: str, data: bytes) -> str:
        digest = sha256_bytes(data)
        h = digest.split(":", 1)[1]
        obj = f"{cas_prefix}/blobs/sha256/{h[:2]}/{h}"
        with self.lock:
            self.objects[obj] = data
        return digest

    def close(self) -> None:
        self.close_all_idle_sockets()
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)

    def __enter__(self) -> _MockGcsServer:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def test_metadata_token_caching_coalescing_401_and_error_paths() -> None:
    with _MockGcsServer("demo-bucket") as srv:
        now = [1000.0]
        srv.token_expires_in = 300.0
        provider = _MetadataTokenProvider(
            srv.token_url,
            refresh_margin_s=120.0,
            clock=lambda: now[0],
            retry_base_delay_s=0.002,
        )

        # 1. Concurrent callers coalesce onto 1 metadata fetch.
        toks = run_parallel(*[provider.get_token for _ in range(6)], max_workers=6)
        assert all(t == "tok-1" for t in toks)
        assert srv.token_requests == 1

        # Before refresh margin -> stays cached; past margin -> refreshes to tok-2.
        now[0] = 1170.0
        assert provider.get_token() == "tok-1"
        assert srv.token_requests == 1
        now[0] = 1185.0
        assert provider.get_token() == "tok-2"
        assert srv.token_requests == 2

        # 2. 16 concurrent threads hitting HTTP 401 simultaneously coalesce onto ONLY 1 refresh!
        digest = srv.seed_blob("staging/cas", b"coalesce-401-bytes")
        backend = GcsDirectBlobBackend(
            "demo-bucket",
            "staging/cas",
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        )
        try:
            # Prime initial token (tok-3) on backend.
            assert backend.blob_size(digest) == len(b"coalesce-401-bytes")
            reqs_before = srv.token_requests
            # Revoke tok-3 so ALL 16 concurrent threads hit HTTP 401 simultaneously!
            srv.reject_token_value = "tok-3"
            bar = threading.Barrier(16, timeout=5.0)

            def _stat_synced() -> int | None:
                bar.wait()
                return backend.blob_size(digest)

            sizes = run_parallel(*[_stat_synced for _ in range(16)], max_workers=16)
            assert all(s == len(b"coalesce-401-bytes") for s in sizes)
            assert srv.token_requests == reqs_before + 1  # Strictly ONE coalesced refresh!

            # 3. Persistent 401 terminates with RuntimeError after strictly 1 refresh!
            srv.reject_all_auth = True
            reqs_before_fail = srv.token_requests
            with pytest.raises(RuntimeError, match="HTTP 401 after token refresh"):
                backend.blob_size(digest)
            assert srv.token_requests == reqs_before_fail + 1
            srv.reject_all_auth = False
        finally:
            backend.close()

        # 4. _MetadataTokenProvider error paths: 503 retry recovery, 403/500 fail, malformed JSON,
        #    NaN / non-positive expires_in!
        srv.meta_fail_503_count = 2
        p_retry = _MetadataTokenProvider(srv.token_url, retry_base_delay_s=0.002)
        assert p_retry.get_token().startswith("tok-")

        for bad_status in (403, 500):
            srv.meta_status_override = bad_status
            with pytest.raises(RuntimeError, match=f"HTTP {bad_status}"):
                _MetadataTokenProvider(srv.token_url, retry_base_delay_s=0.001).get_token()
        srv.meta_status_override = None

        for bad_body in (
            b"{not-json",
            b'{"access_token": "", "expires_in": 60}',
            b'{"access_token": "ok", "expires_in": 0}',
            b'{"access_token": "ok", "expires_in": -10}',
            b'{"access_token": "ok", "expires_in": NaN}',
        ):
            srv.meta_raw_body_override = bad_body
            with pytest.raises(RuntimeError, match="Malformed GCE metadata token"):
                _MetadataTokenProvider(srv.token_url, retry_base_delay_s=0.001).get_token()
        srv.meta_raw_body_override = b"X" * (gcs_http_mod._MAX_METADATA_BODY_BYTES + 128)
        with pytest.raises(RuntimeError, match="exceeded"):
            _MetadataTokenProvider(srv.token_url, retry_base_delay_s=0.001).get_token()
        srv.meta_raw_body_override = None


def test_http_pool_stale_sockets_free_retry_and_idle_ttl_eviction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _MockGcsServer("demo-bucket") as srv:
        digest = srv.seed_blob("staging/cas", b"keepalive-ttl-payload")
        now = [100.0]
        backend = GcsDirectBlobBackend(
            "demo-bucket",
            "staging/cas",
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=1.0,  # Large backoff proves stale retry sleeps 0s!
            idle_ttl_s=30.0,
            clock=lambda: now[0],
        )
        try:
            # 1. Populate pool with 8 live keep-alive connections via 8 concurrent stats.
            bar = threading.Barrier(8, timeout=5.0)

            def _warm() -> int | None:
                bar.wait()
                return backend.blob_size(digest)

            assert all(
                s == len(b"keepalive-ttl-payload")
                for s in run_parallel(*[_warm for _ in range(8)], max_workers=8)
            )
            assert backend._pool._idle.qsize() >= 6

            # Server forcefully closes ALL >=6 pooled idle sockets!
            srv.close_all_idle_sockets()

            # 8 concurrent requests MUST ALL succeed with zero backoff sleep!
            sleep_calls: list[tuple[float, int]] = []
            monkeypatch.setattr(
                gcs_http_mod,
                "_jittered_backoff_sleep",
                lambda base_s, att: sleep_calls.append((base_s, att)),
            )
            bar2 = threading.Barrier(8, timeout=5.0)
            t0 = time.monotonic()

            def _after_stale() -> int | None:
                bar2.wait()
                return backend.blob_size(digest)

            assert all(
                s == len(b"keepalive-ttl-payload")
                for s in run_parallel(*[_after_stale for _ in range(8)], max_workers=8)
            )
            assert sleep_calls == []
            assert (time.monotonic() - t0) < 5.0

            # 2. Idle-TTL expiry evicts old pooled sockets and opens a brand-new connection.
            ports_before = set(srv.unique_client_ports)
            now[0] += 35.0  # Exceeds idle_ttl_s=30.0
            assert backend.blob_size(digest) == len(b"keepalive-ttl-payload")
            assert len(srv.unique_client_ports - ports_before) >= 1
        finally:
            backend.close()

    # 3. Bounded termination when even fresh sockets always disconnect (does not infinite-loop).
    fresh_attempts = [0]

    class _AlwaysDropConn(http.client.HTTPConnection):
        def __init__(self) -> None:
            super().__init__("127.0.0.1", 80)

        def request(self, *args: Any, **kwargs: Any) -> None:
            fresh_attempts[0] += 1
            raise http.client.RemoteDisconnected("always drops")

        def close(self) -> None:
            return

    b_drop = GcsDirectBlobBackend(
        "demo-bucket", "staging/cas", token_provider=lambda _s: "t1", retry_base_delay_s=0.0
    )
    monkeypatch.setattr(b_drop._pool, "_new_conn", _AlwaysDropConn)
    try:
        with pytest.raises(RuntimeError, match="failed after 4 attempts"):
            b_drop.blob_size(sha256_bytes(b"drop"))
        assert fresh_attempts[0] == gcs_http_mod._MAX_RETRIES
    finally:
        b_drop.close()


def test_direct_gcs_parallel_range_hydration_integrity_retries_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chunk_sz = 32 * 1024
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_WORKERS", 4)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_MAX_INFLIGHT", 5)

    with _MockGcsServer("demo-bucket") as srv:
        cas_prefix = "staging/cas"
        cases = [
            ("empty", _pattern_bytes(0)),
            ("small", _pattern_bytes(chunk_sz // 2 + 19, seed=1)),
            ("exact_chunk", _pattern_bytes(chunk_sz, seed=2)),
            ("exact_multiple", _pattern_bytes(chunk_sz * 6, seed=3)),
            ("non_multiple", _pattern_bytes(chunk_sz * 9 + 137, seed=4)),
        ]
        seeded = {name: (srv.seed_blob(cas_prefix, data), data) for name, data in cases}

        big_digest, big_data = seeded["non_multiple"]
        big_hex = big_digest.split(":", 1)[1]
        big_obj = f"{cas_prefix}/blobs/sha256/{big_hex[:2]}/{big_hex}"
        srv.fail_get_once[big_obj] = 2
        srv.truncate_whole_get_once = 1  # Small GET truncates once -> retries cleanly!
        srv.truncate_range_once = 1  # Range GET truncates once -> retries cleanly!

        par_bar = threading.Barrier(2, timeout=5.0)
        par_hit = [False]
        par_lock = threading.Lock()
        seen_starts = [0]

        def _on_range(_start: int) -> None:
            with par_lock:
                seen_starts[0] += 1
                do_wait = not par_hit[0] and seen_starts[0] <= 2
            if do_wait:
                try:
                    par_bar.wait()
                    with par_lock:
                        par_hit[0] = True
                except threading.BrokenBarrierError:
                    pass

        srv.on_range_start = _on_range

        backend = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.005,
        )
        backing_dir = tmp_path / "empty_fuse_mount"
        backing_dir.mkdir()
        with LocalStore(
            tmp_path / "cas_hyd", backing_dir=backing_dir, backing_gcs=backend
        ) as st:
            for _name, (digest, data) in seeded.items():
                assert st.has_blob(digest)
                assert st.blob_size(digest) == len(data)
                local_p = st._require_blob(digest)
                assert local_p.read_bytes() == data
                assert sha256_file(local_p) == digest
                assert not (local_p.stat().st_mode & stat.S_IWRITE)
            assert par_hit[0], "Range GETs did not execute concurrently"
            assert srv.range_requests == 6 + 10 + 1  # +1 for retried truncated range
            assert srv.whole_get_requests == 3 + 1  # +1 for retried truncated small GET
            assert len(srv.unique_client_ports) < srv.range_requests
            assert st.backing_stats().transport == "gcs-http"

            # 404 makes strictly 1 request (zero retries) and raises CasMissError!
            nf_before = srv.not_found_requests
            with pytest.raises(CasMissError):
                st._require_blob("sha256:" + "0" * 64)
            assert srv.not_found_requests == nf_before + 1

        # Error checks: corrupt range, bad Content-Range, oversize GET, oversize Range, 200 & 416!
        srv.on_range_start = None
        small_digest, small_data = seeded["small"]

        def _new_backend() -> GcsDirectBlobBackend:
            return GcsDirectBlobBackend(
                "demo-bucket",
                cas_prefix,
                api_base_url=srv.base_url,
                metadata_token_url=srv.token_url,
                retry_base_delay_s=0.002,
            )

        srv.corrupt_range_offset = chunk_sz * 2 + 55
        with LocalStore(tmp_path / "c1", backing_dir=backing_dir, backing_gcs=_new_backend()) as s1:
            with pytest.raises(IntegrityError, match="Backing CAS blob corrupted"):
                s1._require_blob(big_digest)
            assert not s1.blob_path(big_digest).exists()
            assert not list(s1.blobs_dir.glob(".hyd.*"))
        srv.corrupt_range_offset = None

        srv.bad_content_range = True
        with LocalStore(tmp_path / "c2", backing_dir=backing_dir, backing_gcs=_new_backend()) as s2:
            with pytest.raises(IntegrityError, match="range/size mismatch"):
                s2._require_blob(big_digest)
        srv.bad_content_range = False

        srv.oversize_whole_get = True
        with LocalStore(tmp_path / "c3", backing_dir=backing_dir, backing_gcs=_new_backend()) as s3:
            with pytest.raises(IntegrityError, match="Oversize GCS GET"):
                s3._require_blob(small_digest)
            assert not list(s3.blobs_dir.glob(".hyd.*"))
        srv.oversize_whole_get = False

        srv.oversize_range_body = True
        with LocalStore(tmp_path / "c4", backing_dir=backing_dir, backing_gcs=_new_backend()) as s4:
            with pytest.raises(IntegrityError, match="Oversize GCS range"):
                s4._require_blob(big_digest)
        srv.oversize_range_body = False

        srv.return_200_on_range = True
        with LocalStore(tmp_path / "c5", backing_dir=backing_dir, backing_gcs=_new_backend()) as s5:
            with pytest.raises(RuntimeError, match="returned HTTP 200"):
                s5._require_blob(big_digest)
        srv.return_200_on_range = False

        srv.force_416_on_range = True
        with LocalStore(tmp_path / "c6", backing_dir=backing_dir, backing_gcs=_new_backend()) as s6:
            with pytest.raises(IntegrityError, match="range out of bounds"):
                s6._require_blob(big_digest)
        srv.force_416_on_range = False


def test_direct_gcs_upload_edge_cases_composite_412_and_gc_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose_min = 64 * 1024
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MIN_BYTES", compose_min)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MAX_PARTS", 6)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_UPLOAD_WORKERS", 3)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_UPLOAD_STREAM_CHUNK", 16 * 1024)

    with _MockGcsServer("demo-bucket") as srv:
        cas_prefix = "staging/cas"
        backend = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.005,
        )
        try:
            # 1. 0-byte blob upload + 412 idempotency!
            zero_digest = sha256_bytes(b"")
            zero_p = tmp_path / "zero.bin"
            zero_p.write_bytes(b"")
            assert backend.upload_blob_write_once(zero_p, zero_digest, 0) is True
            assert srv.objects[backend.blob_object(zero_digest)] == b""
            assert backend.upload_blob_write_once(zero_p, zero_digest, 0) is False

            # 2. Exact _DIRECT_COMPOSE_MIN_BYTES boundary upload -> takes composite path!
            exact_data = _pattern_bytes(compose_min, seed=5)
            exact_digest = sha256_bytes(exact_data)
            exact_p = tmp_path / "exact.bin"
            exact_p.write_bytes(exact_data)
            assert backend.upload_blob_write_once(exact_p, exact_digest, len(exact_data)) is True
            assert srv.compose_requests == 1
            assert srv.objects[backend.blob_object(exact_digest)] == exact_data
            assert not any("/tmp_compose/" in k for k in srv.objects)

            # 3. Wrong-size existing object on 412 (small) & composite pre-check -> IntegrityError!
            bad_small_data = _pattern_bytes(10 * 1024, seed=6)
            bad_small_digest = sha256_bytes(bad_small_data)
            bad_small_p = tmp_path / "bad_small.bin"
            bad_small_p.write_bytes(bad_small_data)
            srv.objects[backend.blob_object(bad_small_digest)] = b"WRONG-SIZE"
            with pytest.raises(IntegrityError, match="size mismatch on write-once 412"):
                backend.upload_blob_write_once(bad_small_p, bad_small_digest, len(bad_small_data))

            bad_big_data = _pattern_bytes(compose_min * 2, seed=7)
            bad_big_digest = sha256_bytes(bad_big_data)
            bad_big_p = tmp_path / "bad_big.bin"
            bad_big_p.write_bytes(bad_big_data)
            srv.objects[backend.blob_object(bad_big_digest)] = b"WRONG-BIG-SIZE"
            with pytest.raises(IntegrityError, match="Backing CAS blob size mismatch"):
                backend.upload_blob_write_once(bad_big_p, bad_big_digest, len(bad_big_data))

            # 4. Global _upload_sem strictly bounds concurrent part uploads (<= 3)!
            big_data = _pattern_bytes(compose_min * 4 + 333, seed=20)
            big_digest = sha256_bytes(big_data)
            big_p = tmp_path / "big.bin"
            big_p.write_bytes(big_data)
            srv.fail_compose_once = 1
            active_up = [0]
            peak_up = [0]
            up_lock = threading.Lock()
            up_bar = threading.Barrier(2, timeout=5.0)
            up_tripped = [False]

            def _track_part(_obj: str) -> None:
                with up_lock:
                    active_up[0] += 1
                    peak_up[0] = max(peak_up[0], active_up[0])
                    do_bar = not up_tripped[0] and peak_up[0] <= 2
                if do_bar:
                    try:
                        up_bar.wait()
                        with up_lock:
                            up_tripped[0] = True
                    except threading.BrokenBarrierError:
                        pass
                with up_lock:
                    active_up[0] -= 1

            srv.on_part_upload_start = _track_part
            assert backend.upload_blob_write_once(big_p, big_digest, len(big_data)) is True
            assert up_tripped[0]
            assert peak_up[0] <= 3
            assert srv.objects[backend.blob_object(big_digest)] == big_data
            assert not any("/tmp_compose/" in k for k in srv.objects)

            # 5. Temp-part DELETE failure in finally: MUST NOT mask primary compose error!
            srv.on_part_upload_start = None
            srv.fail_compose_always = True
            srv.fail_delete_always = True
            fail_data = _pattern_bytes(compose_min * 3 + 7, seed=40)
            fail_digest = sha256_bytes(fail_data)
            fail_p = tmp_path / "fail.bin"
            fail_p.write_bytes(fail_data)
            del_before = srv.delete_requests
            with pytest.raises(RuntimeError, match="GCS compose"):
                backend.upload_blob_write_once(fail_p, fail_digest, len(fail_data))
            # Single-attempt GC tried once per part (4 parts, no 4x retry storm) & didn't mask!
            assert srv.delete_requests == del_before + 4
            srv.fail_compose_always = False
            srv.fail_delete_always = False

            # 6. Local FS error (missing/truncated file) fails fast with 0 HTTP retries!
            ups_before = srv.upload_requests
            with pytest.raises(FileNotFoundError):
                backend.upload_blob_write_once(tmp_path / "no_such_file.bin", big_digest, 1024)
            assert srv.upload_requests == ups_before

            short_p = tmp_path / "short_local.bin"
            short_p.write_bytes(b"short")
            with pytest.raises(IntegrityError, match="Unexpected local EOF"):
                backend.upload_blob_write_once(short_p, sha256_bytes(b"x" * 100), 100)
        finally:
            backend.close()


def test_streaming_upload_early_401_and_412_on_broken_pipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mid-stream BrokenPipeError/ConnectionResetError reads early 401 (refresh) & 412 (ok)."""
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_UPLOAD_STREAM_CHUNK", 1024)
    data = _pattern_bytes(8192, seed=61)
    digest = sha256_bytes(data)
    src = tmp_path / "stream_early.bin"
    src.write_bytes(data)

    class _FakeResp:
        def __init__(self, status: int, body: bytes = b"{}") -> None:
            self.status = status
            self._body = body
            self.will_close = True

        def read(self, _n: int = -1) -> bytes:
            return self._body

    # 1. Early 401 mid-send -> BrokenPipeError caught, 401 read, token refreshed, retry succeeds!
    tokens_issued: list[str] = []

    def _tok(stale: str | None) -> str:
        tok = f"t{len(tokens_issued) + 1}" if (stale is not None or not tokens_issued) else "t1"
        if tok not in tokens_issued:
            tokens_issued.append(tok)
        return tok

    class _Early401Conn(http.client.HTTPConnection):
        attempt_no = 0

        def __init__(self) -> None:
            super().__init__("127.0.0.1", 80)
            self._sent = 0
            self._my_attempt = 0

        def putrequest(
            self,
            method: str,
            url: str,
            skip_host: bool = False,
            skip_accept_encoding: bool = False,
        ) -> None:
            _Early401Conn.attempt_no += 1
            self._my_attempt = _Early401Conn.attempt_no

        def putheader(self, header: str | bytes, *values: Any) -> None:
            return

        def endheaders(self, message_body: Any = None, **_kw: Any) -> None:
            return

        def send(self, data_buf: Any) -> None:
            self._sent += 1
            if self._my_attempt == 1 and self._sent == 2:
                raise BrokenPipeError("peer sent early 401 and closed")

        def getresponse(self) -> Any:
            return _FakeResp(401) if self._my_attempt == 1 else _FakeResp(200)

        def close(self) -> None:
            return

    b_401 = GcsDirectBlobBackend(
        "demo-bucket", "staging/cas", token_provider=_tok, retry_base_delay_s=0.0
    )
    monkeypatch.setattr(b_401._pool, "_new_conn", _Early401Conn)
    try:
        assert b_401.upload_blob_write_once(src, digest, len(data)) is True
        assert tokens_issued == ["t1", "t2"]
    finally:
        b_401.close()

    # 2. Early 412 mid-send -> ConnectionResetError caught, 412 read -> size-verified False!
    class _Early412Conn(_Early401Conn):
        def send(self, data_buf: Any) -> None:
            self._sent += 1
            if self._sent == 2:
                raise ConnectionResetError("peer sent early 412 and closed")

        def getresponse(self) -> Any:
            return _FakeResp(412)

    b_412 = GcsDirectBlobBackend(
        "demo-bucket", "staging/cas", token_provider=lambda _s: "t1", retry_base_delay_s=0.0
    )
    monkeypatch.setattr(b_412._pool, "_new_conn", _Early412Conn)
    monkeypatch.setattr(b_412, "blob_size", lambda _d: len(data))
    try:
        assert b_412.upload_blob_write_once(src, digest, len(data)) is False
    finally:
        b_412.close()

    # 3. send_aborted=True (e.g. ssl.SSLEOFError / ConnectionAbortedError) + bogus HTTP 200 MUST
    #    be rejected (retried and fail loud, NEVER falsely accepted as uploaded)!
    class _Aborted200Conn(_Early401Conn):
        def send(self, data_buf: Any) -> None:
            self._sent += 1
            if self._sent == 2:
                raise ssl.SSLEOFError("truncated TLS stream")

        def getresponse(self) -> Any:
            return _FakeResp(200)

    b_ab200 = GcsDirectBlobBackend(
        "demo-bucket", "staging/cas", token_provider=lambda _s: "t1", retry_base_delay_s=0.0
    )
    monkeypatch.setattr(b_ab200._pool, "_new_conn", _Aborted200Conn)
    try:
        with pytest.raises(RuntimeError, match="after aborted send"):
            b_ab200.upload_blob_write_once(src, digest, len(data))
    finally:
        b_ab200.close()


def test_exec_spec_lru_eviction_zero_fuse_access_and_cli_env_wiring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", 32 * 1024)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MIN_BYTES", 64 * 1024)

    # 1. backing_gcs_from_env validation + cli._open_local_store wiring!
    assert backing_gcs_from_env({}) is None
    with pytest.raises(ValueError, match="Both WORK_BACKING_GCS_BUCKET"):
        backing_gcs_from_env({"WORK_BACKING_GCS_BUCKET": "my-bucket"})
    with pytest.raises(ValueError, match="Both WORK_BACKING_GCS_BUCKET"):
        backing_gcs_from_env({"WORK_BACKING_GCS_PREFIX": "staging/cas"})

    monkeypatch.setenv("WORK_ALLOW_EPHEMERAL_CAS", "1")
    monkeypatch.setenv("WORK_BACKING_GCS_BUCKET", "cli-bucket")
    monkeypatch.setenv("WORK_BACKING_GCS_PREFIX", "staging/cas")
    with cli._open_local_store(
        str(tmp_path / "cli_cas"), str(tmp_path / "cli_back"), async_backing=False
    ) as cli_st:
        assert isinstance(cli_st._backing_gcs, GcsDirectBlobBackend)
        assert cli_st._backing_gcs.bucket == "cli-bucket"
        assert cli_st._backing_gcs.cas_prefix == "staging/cas"
    monkeypatch.delenv("WORK_BACKING_GCS_BUCKET", raising=False)
    monkeypatch.delenv("WORK_BACKING_GCS_PREFIX", raising=False)

    # 2. LocalStore LRU eviction (max_local_bytes) + release_mirrored_blobs with backing_gcs:
    #    ZERO FUSE bp.stat()/bp.is_file() accesses AND resilient to transient blob_size outage!
    with _MockGcsServer("demo-bucket") as srv:
        cas_prefix = "staging/cas"
        backing_dir = tmp_path / "no_fuse_blobs"
        backing_dir.mkdir()

        def _make_backend() -> GcsDirectBlobBackend:
            return GcsDirectBlobBackend(
                "demo-bucket",
                cas_prefix,
                api_base_url=srv.base_url,
                metadata_token_url=srv.token_url,
                retry_base_delay_s=0.002,
            )

        orig_stat = Path.stat
        orig_is_file = Path.is_file
        fuse_blob_root = (backing_dir / "blobs").resolve()
        fuse_touches: list[Path] = []

        def _forbid_fuse_stat(self: Path, *a: Any, **kw: Any) -> os.stat_result:
            if self.resolve(strict=False).is_relative_to(fuse_blob_root):
                fuse_touches.append(self)
            return orig_stat(self, *a, **kw)

        def _forbid_fuse_is_file(self: Path) -> bool:
            if self.resolve(strict=False).is_relative_to(fuse_blob_root):
                fuse_touches.append(self)
            return orig_is_file(self)

        monkeypatch.setattr(Path, "stat", _forbid_fuse_stat)
        monkeypatch.setattr(Path, "is_file", _forbid_fuse_is_file)

        # Cap = 24 KiB; writing 3 x 12 KiB blobs triggers LRU eviction via direct GCS!
        with LocalStore(
            tmp_path / "lru_gcs_cas",
            backing_dir=backing_dir,
            backing_gcs=_make_backend(),
            async_backing=True,
            max_local_bytes=24 * 1024,
        ) as st_lru:
            r1 = st_lru.put_bytes(_pattern_bytes(12 * 1024, seed=1))
            r2 = st_lru.put_bytes(_pattern_bytes(12 * 1024, seed=2))
            st_lru.flush()
            r3 = st_lru.put_bytes(_pattern_bytes(12 * 1024, seed=3))
            st_lru.flush()
            assert sum(e.size_bytes for e in st_lru._iter_local_blobs()) <= 24 * 1024
            assert st_lru.get_bytes(r1.digest) == _pattern_bytes(12 * 1024, seed=1)
            assert st_lru.get_bytes(r2.digest) == _pattern_bytes(12 * 1024, seed=2)
            assert st_lru.get_bytes(r3.digest) == _pattern_bytes(12 * 1024, seed=3)

        assert fuse_touches == [], f"Unexpected FUSE blob touches: {fuse_touches}"
        monkeypatch.undo()

        # Re-apply monkeypatches needed for rest of test.
        monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", 32 * 1024)
        monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MIN_BYTES", 64 * 1024)

        # Transient blob_size outage during release_mirrored_blobs MUST NOT crash!
        with LocalStore(tmp_path / "pre_seed_cas") as seed_only:
            r_pre = seed_only.put_bytes(b"preexisting-unconfirmed-blob")
        broken_backend = _make_backend()
        monkeypatch.setattr(
            broken_backend,
            "blob_size",
            lambda _d: (_ for _ in ()).throw(RuntimeError("transient GCS outage")),
        )
        with LocalStore(
            tmp_path / "pre_seed_cas",
            backing_dir=backing_dir,
            backing_gcs=broken_backend,
        ) as st_rel:
            assert st_rel.release_mirrored_blobs([r_pre.digest]) == 0
            assert st_rel.blob_path(r_pre.digest).is_file()

        # Pre-existing unconfirmed local blob that DOES exist in GCS is probed off-lock and:
        # (a) cleanly released by release_mirrored_blobs, and
        # (b) when pinned by another thread, _reserve_local_capacity waits for unpin (no ENOSPC!).
        pre_data = _pattern_bytes(16 * 1024, seed=111)
        pre_dig = srv.seed_blob(cas_prefix, pre_data)
        pre_cas = tmp_path / "pre_probe_cas"
        with LocalStore(pre_cas) as seed_pre:
            seed_pre.put_bytes(pre_data)

        with LocalStore(
            pre_cas,
            backing_dir=backing_dir,
            backing_gcs=_make_backend(),
            max_local_bytes=20 * 1024,
        ) as st_probe:
            assert pre_dig not in st_probe._confirmed_mirrored
            pin_held = threading.Event()
            release_pin = threading.Event()

            def _hold_pin() -> None:
                with st_probe.pin_blob(pre_dig):
                    pin_held.set()
                    assert release_pin.wait(timeout=5.0)

            pt = threading.Thread(target=_hold_pin)
            pt.start()
            assert pin_held.wait(timeout=5.0)
            new_data = _pattern_bytes(16 * 1024, seed=112)
            put_done = threading.Event()
            put_err: list[BaseException] = []

            def _put_waiting() -> None:
                try:
                    st_probe.put_bytes(new_data)
                except BaseException as exc:
                    put_err.append(exc)
                finally:
                    put_done.set()

            wt = threading.Thread(target=_put_waiting)
            wt.start()
            # Probe confirms pre_dig in GCS, sees other thread's pin, and WAITS (no ENOSPC!).
            assert not put_done.wait(timeout=0.1)
            release_pin.set()
            pt.join(timeout=5.0)
            wt.join(timeout=5.0)
            assert put_err == []
            assert not st_probe.blob_path(pre_dig).exists()
            assert st_probe.blob_path(sha256_bytes(new_data)).is_file()
            # Re-seed pre_dig locally (unconfirmed) and verify release_mirrored_blobs!
        with LocalStore(pre_cas) as reseed:
            reseed.put_bytes(pre_data)
        with LocalStore(pre_cas, backing_dir=backing_dir, backing_gcs=_make_backend()) as st_rel2:
            assert pre_dig not in st_rel2._confirmed_mirrored
            assert st_rel2.release_mirrored_blobs([pre_dig]) == len(pre_data)
            assert not st_rel2.blob_path(pre_dig).exists()

        # 3. End-to-end execute_run_spec with via=gcs-http telemetry + failed upload AC latch!
        app_src = tmp_path / "app_src"
        pkg = app_src / "directpkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "ops.py").write_text(
            "from work import File, output_dir, stage\n"
            "@stage(register=False)\n"
            "def double_blob(inp: File[None]) -> File[None]:\n"
            "    out = output_dir() / 'doubled.bin'\n"
            "    raw = inp.path.read_bytes()\n"
            "    out.write_bytes(raw + raw)\n"
            "    return File.from_path(out)\n",
            encoding="utf-8",
        )
        in_data = _pattern_bytes(96 * 1024 + 55, seed=77)
        in_digest = srv.seed_blob(cas_prefix, in_data)
        expected_out = in_data + in_data
        expected_out_digest = sha256_bytes(expected_out)

        spec_path = backing_dir / "runs" / "dirrun01" / "request.json"
        spec_path.parent.mkdir(parents=True, exist_ok=True)
        spec = RunSpec(
            run_id="dirrun01",
            target_ref="directpkg.ops:double_blob",
            inputs={
                "inp": {
                    "__work_type__": "handle",
                    "kind": "file",
                    "ref": {
                        "digest": in_digest,
                        "size_bytes": len(in_data),
                        "kind": "blob",
                        "media_type": "application/octet-stream",
                    },
                    "filename": "in.bin",
                    "meta": None,
                }
            },
            params={},
            dirty=False,
        )
        spec_path.write_text(json.dumps(spec.to_dict()), encoding="utf-8")

        backend = _make_backend()
        err_buf = io.StringIO()
        res = execute_run_spec(
            spec_path,
            cas_dir=tmp_path / "scratch_cas",
            backing_dir=backing_dir,
            backing_gcs=backend,
            app_src=app_src,
            stderr=err_buf,
        )
        assert res.status == "succeeded"
        assert res.outputs[0].ref.digest == expected_out_digest
        assert srv.objects[backend.blob_object(expected_out_digest)] == expected_out
        assert not (backing_dir / "blobs").exists()
        assert len(list((backing_dir / "ac" / "clean").glob("*.json"))) == 1
        err_text = err_buf.getvalue()
        assert "[work] hydrate " in err_text and "via=gcs-http)" in err_text
        assert "[work] mirror: " in err_text and "via=gcs-http)" in err_text

        srv.fail_compose_always = True
        ak_abort = sha256_bytes(b"gcs-http-abort-ac")
        st_err = LocalStore(
            tmp_path / "err_gcs_cas",
            backing_dir=backing_dir,
            backing_gcs=_make_backend(),
            async_backing=True,
        )
        try:
            r_fail = st_err.put_bytes(_pattern_bytes(128 * 1024, seed=99))
            st_err.ac_put(
                ActionRecord(
                    ak_abort, ak_abort, "test.gcs_err", "env", "c", {}, {},
                    {"out": {"address": r_fail.digest, "size": r_fail.size_bytes, "kind": "blob"}},
                    {}, Provenance(ak_abort, "test.gcs_err", "env", "c"),
                ),
                dirty=False,
            )
            with pytest.raises(RuntimeError, match="compose"):
                st_err.flush()
        finally:
            st_err.close()
        assert not (backing_dir / "ac" / "clean" / f"{ak_abort[7:]}.json").exists()
