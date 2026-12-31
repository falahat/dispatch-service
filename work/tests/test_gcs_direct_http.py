"""End-to-end tests for direct stdlib HTTP GCS blob backend (`work.gcs_http`)."""

from __future__ import annotations

import http.client
import http.server
import io
import json
import os
import shutil
import socket
import ssl
import stat
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from work import (
    ActionRecord,
    CasMissError,
    GcsCasClient,
    GcsDirectBlobBackend,
    GcsHttpTransport,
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
from work.gcs_http import _GcloudCliTokenProvider, _MetadataTokenProvider, stage_weight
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
        self.range_generations: list[str | None] = []
        self.generation = "17"
        self.whole_get_requests = 0
        self.upload_requests = 0
        self.list_requests = 0
        self.compose_requests = 0
        self.delete_requests = 0
        self.resumable_init_requests = 0
        self.resumable_put_requests = 0
        self.resumable_sessions: dict[str, dict[str, Any]] = {}
        self.seen_user_projects: list[str | None] = []
        self.list_page_size: int | None = None
        self.raw_404_body_override: bytes | None = None
        self.fail_resumable_put_once: int = 0
        self.drop_resumable_put_once: int = 0
        self.drop_resumable_put_after_commit: bool = False
        self.resumable_308_missing_range: bool = False
        self.resumable_308_on_final_chunk: bool = False
        self.resumable_zero_progress_308_count: int = 0
        self.resumable_rewind_range: bool = False
        self.resumable_premature_200_on_chunk0: bool = False
        self.resumable_query_premature_200: bool = False
        self.resumable_query_overshoot_range: bool = False
        self.resumable_location_override: str | None = None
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
        self.on_whole_get_start: Callable[[str], None] | None = None
        self.on_part_upload_start: Callable[[str], None] | None = None
        self.drip_chunk_bytes: int = 0
        self.drip_chunk_delay_s: float = 0.0
        self.on_drip_chunk_sent: Callable[[int], None] | None = None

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
                    parent.seen_user_projects.append(self.headers.get("X-Goog-User-Project"))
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

                list_path = f"/storage/v1/b/{parent.bucket}/o"
                if parsed.path == list_path:
                    qs = urllib.parse.parse_qs(parsed.query)
                    pfx = qs.get("prefix", [""])[0]
                    page_tok = qs.get("pageToken", [None])[0]
                    with parent.lock:
                        parent.list_requests += 1
                        matched = sorted(k for k in parent.objects if k.startswith(pfx))
                        page_sz = parent.list_page_size
                    start_idx = int(page_tok) if page_tok is not None else 0
                    if page_sz is not None and page_sz > 0:
                        page = matched[start_idx : start_idx + page_sz]
                        next_tok = (
                            str(start_idx + page_sz)
                            if start_idx + page_sz < len(matched)
                            else None
                        )
                    else:
                        page = matched[start_idx:]
                        next_tok = None
                    payload_d: dict[str, Any] = {"items": [{"name": n} for n in page]}
                    if next_tok is not None:
                        payload_d["nextPageToken"] = next_tok
                    self._send(200, json.dumps(payload_d).encode("utf-8"))
                    return

                prefix = f"/storage/v1/b/{parent.bucket}/o/"
                if not parsed.path.startswith(prefix):
                    if parsed.path.startswith("/storage/v1/b/"):
                        bkt_err = json.dumps(
                            {
                                "error": {
                                    "code": 404,
                                    "message": "The specified bucket does not exist.",
                                }
                            }
                        ).encode("utf-8")
                        self._send(404, bkt_err)
                        return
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
                    raw_404 = parent.raw_404_body_override

                if data is None:
                    with parent.lock:
                        parent.not_found_requests += 1
                    if raw_404 is not None:
                        self._send(404, raw_404)
                    elif qs.get("alt") == ["media"]:
                        self._send(
                            404,
                            f"No such object: {parent.bucket}/{obj}".encode("utf-8"),
                            content_type="text/html; charset=UTF-8",
                        )
                    else:
                        err_b = json.dumps(
                            {
                                "error": {
                                    "code": 404,
                                    "message": f"No such object: {parent.bucket}/{obj}",
                                }
                            }
                        ).encode("utf-8")
                        self._send(404, err_b)
                    return

                if qs.get("alt") != ["media"]:
                    with parent.lock:
                        parent.stat_requests += 1
                    body = json.dumps(
                        {"name": obj, "size": str(len(data)), "generation": parent.generation}
                    ).encode("utf-8")
                    self._send(200, body)
                    return

                rng = self.headers.get("Range")
                if rng is None:
                    if parent.on_whole_get_start is not None:
                        parent.on_whole_get_start(obj)
                    with parent.lock:
                        parent.whole_get_requests += 1
                        trunc = parent.truncate_whole_get_once > 0 and len(data) > 4
                        if trunc:
                            parent.truncate_whole_get_once -= 1
                        oversize = parent.oversize_whole_get
                        drip_sz = parent.drip_chunk_bytes
                        drip_delay = parent.drip_chunk_delay_s
                        drip_cb = parent.on_drip_chunk_sent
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
                    if drip_sz > 0:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.close_connection = True
                        pos = 0
                        while pos < len(data):
                            try:
                                self.wfile.write(data[pos : pos + drip_sz])
                                self.wfile.flush()
                            except OSError:
                                return
                            pos += drip_sz
                            if drip_cb is not None:
                                drip_cb(pos)
                            if pos < len(data) and drip_delay > 0.0:
                                time.sleep(drip_delay)
                        return
                    self._send(200, data, content_type="application/octet-stream")
                    return

                assert rng.startswith("bytes=")
                s_start, s_end = rng[6:].split("-", 1)
                start, end = int(s_start), int(s_end)
                with parent.lock:
                    parent.range_generations.append(qs.get("generation", [None])[0])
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
                    if qs.get("uploadType") == ["resumable"]:
                        obj = urllib.parse.unquote(qs["name"][0])
                        if_not_exists = qs.get("ifGenerationMatch") == ["0"]
                        total_len = int(self.headers.get("X-Upload-Content-Length", "0"))
                        with parent.lock:
                            parent.resumable_init_requests += 1
                            if if_not_exists and obj in parent.objects:
                                self._send(412, b'{"error":"precondition failed"}')
                                return
                            sid = f"sess-{parent.resumable_init_requests}"
                            parent.resumable_sessions[sid] = {
                                "obj": obj,
                                "total": total_len,
                                "if_not_exists": if_not_exists,
                                "buf": bytearray(),
                            }
                            loc = (
                                parent.resumable_location_override
                                or f"{parent.base_url}/upload/resumable/{sid}"
                            )
                        self._send(200, b"", extra_headers={"Location": loc})
                        return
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

            def do_PUT(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if not self._check_auth():
                    return
                prefix = "/upload/resumable/"
                if not parsed.path.startswith(prefix):
                    self._send(404, b'{"error":"unknown PUT endpoint"}')
                    return
                sid = parsed.path[len(prefix) :]
                clen = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(clen) if clen > 0 else b""
                if len(body) < clen:
                    self.close_connection = True
                    return
                cr = self.headers.get("Content-Range", "").strip()
                with parent.lock:
                    sess = parent.resumable_sessions.get(sid)
                    if sess is None:
                        self._send(404, b'{"error":"unknown session"}')
                        return
                    parent.resumable_put_requests += 1
                    total = int(sess["total"])
                    buf: bytearray = sess["buf"]
                    if cr == f"bytes */{total}":
                        if parent.resumable_query_premature_200:
                            self._send(200, b'{"status":"premature"}')
                            return
                        if parent.resumable_query_overshoot_range:
                            over_end = min(total - 2, len(buf) + 20 * 1024)
                            self._send(308, b"", extra_headers={"Range": f"bytes=0-{over_end}"})
                            return
                        if len(buf) == total:
                            self._send(200, b'{"status":"done"}')
                            return
                        hdrs: dict[str, str] = {}
                        if len(buf) > 0:
                            hdrs["Range"] = f"bytes=0-{len(buf) - 1}"
                        self._send(308, b"", extra_headers=hdrs)
                        return
                    assert cr.startswith("bytes ")
                    span, tot_s = cr[6:].split("/", 1)
                    assert int(tot_s) == total
                    s_start, s_end = span.split("-", 1)
                    start, end = int(s_start), int(s_end)
                    assert len(body) == end - start + 1
                    if parent.resumable_premature_200_on_chunk0 and start == 0 and end + 1 < total:
                        self._send(200, b'{"status":"premature"}')
                        return
                    if parent.drop_resumable_put_once > 0:
                        parent.drop_resumable_put_once -= 1
                        if parent.drop_resumable_put_after_commit and start == len(buf):
                            buf.extend(body)
                        self.close_connection = True
                        return
                    if parent.fail_resumable_put_once > 0:
                        parent.fail_resumable_put_once -= 1
                        self._send(503, b'{"error":"transient resumable put"}')
                        return
                    if parent.resumable_308_missing_range:
                        self._send(308, b"")
                        return
                    if parent.resumable_rewind_range and start > 0:
                        rewind_end = max(0, start - 2)
                        self._send(308, b"", extra_headers={"Range": f"bytes=0-{rewind_end}"})
                        return
                    if parent.resumable_zero_progress_308_count > 0:
                        parent.resumable_zero_progress_308_count -= 1
                        if start == 0:
                            self._send(308, b"")
                        else:
                            self._send(308, b"", extra_headers={"Range": f"bytes=0-{start - 1}"})
                        return
                    if start == len(buf):
                        buf.extend(body)
                    elif start < len(buf):
                        overlap_end = min(end + 1, len(buf))
                        assert body[: overlap_end - start] == bytes(buf[start:overlap_end])
                        if end + 1 > len(buf):
                            buf.extend(body[overlap_end - start :])
                    else:
                        self._send(400, b'{"error":"gap in resumable upload"}')
                        return
                    if len(buf) < total:
                        self._send(308, b"", extra_headers={"Range": f"bytes=0-{len(buf) - 1}"})
                        return
                    if parent.resumable_308_on_final_chunk:
                        self._send(308, b"", extra_headers={"Range": f"bytes=0-{total - 1}"})
                        return
                    obj = str(sess["obj"])
                    if sess["if_not_exists"] and obj in parent.objects:
                        self._send(412, b'{"error":"precondition failed"}')
                        return
                    parent.objects[obj] = bytes(buf)
                self._send(200, json.dumps({"name": obj, "size": str(total)}).encode("utf-8"))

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

        class _Server(http.server.ThreadingHTTPServer):
            # The stdlib backlog of five drops simultaneous connects from the 16-way tests.
            request_queue_size = gcs_http_mod._POOL_MAX_IDLE

        self._httpd = _Server(("127.0.0.1", 0), _Handler)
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


@pytest.fixture
def weight_backend() -> Iterator[tuple[_MockGcsServer, GcsDirectBlobBackend]]:
    with _MockGcsServer("demo-bucket") as srv, closing(
        GcsDirectBlobBackend(
            srv.bucket, "staging/cas", api_base_url=srv.base_url,
            metadata_token_url=srv.token_url, retry_base_delay_s=0.0,
        )
    ) as backend:
        yield srv, backend


def test_stage_weight_parallel_ranges_generation_and_atomic_publish(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    weight_backend: tuple[_MockGcsServer, GcsDirectBlobBackend],
) -> None:
    srv, backend = weight_backend
    src = tmp_path / "mount" / "folder" / "a + b"
    src.parent.mkdir(parents=True)
    dst = tmp_path / "loaded"
    dst.write_bytes(b"old")
    data = _pattern_bytes(1025)
    src.write_bytes(b"0" * len(data))  # detect accidental FUSE usage
    monkeypatch.setenv("MODELS_ROOT", str(tmp_path / "mount"))
    monkeypatch.setenv("WORK_WEIGHTS_PREFIX", "custom/assets")
    srv.objects["custom/assets/folder/a + b"] = data
    first_pair = threading.Barrier(2, timeout=5)

    def overlap(offset: int) -> None:
        if offset < 1024:
            assert dst.read_bytes() == b"old"
            first_pair.wait()

    srv.on_range_start = overlap
    assert stage_weight(
        src, dst, backend=backend, expected_sha256=sha256_bytes(data),
        max_workers=2, chunk_bytes=512,
    ) == dst
    assert dst.read_bytes() == data
    assert srv.range_generations == ["17"] * 3
    assert backend.downloaded_object_bytes == len(data)
    assert not list(tmp_path.glob("*.part"))


def test_stage_weight_integrity_errors_never_fall_back_or_clobber(
    tmp_path: Path, weight_backend: tuple[_MockGcsServer, GcsDirectBlobBackend],
) -> None:
    srv, backend = weight_backend
    src, dst = tmp_path / "source", tmp_path / "out"
    data = _pattern_bytes(100)
    src.write_bytes(data)
    dst.write_bytes(b"previous")
    srv.objects["weight"] = data

    def check_failure(pattern: str) -> None:
        with pytest.raises(IntegrityError, match=pattern):
            stage_weight(
                src, dst, backend=backend, object_path="weight", expected_sha256=sha256_bytes(data)
            )
        assert dst.read_bytes() == b"previous"
        assert backend.downloaded_object_bytes == 0
        assert not list(tmp_path.glob("*.part"))

    srv.truncate_range_once = 1
    check_failure("Truncated")
    srv.bad_content_range = True
    check_failure("range/size mismatch")
    srv.bad_content_range = False
    srv.corrupt_range_offset = 4
    check_failure("SHA-256")
    srv.generation = "invalid"
    check_failure("generation")
    srv.objects["weight"] = data[:-1]
    check_failure("size mismatch")


def test_stage_weight_fuse_fallback_and_headroom(
    tmp_path: Path, weight_backend: tuple[_MockGcsServer, GcsDirectBlobBackend],
) -> None:
    srv, backend = weight_backend
    src, dst = tmp_path / "source", tmp_path / "out"
    src.write_bytes(b"fuse")
    assert stage_weight(src, dst, backend=backend, object_path="x", headroom_bytes=2**60) == src
    assert not dst.exists() and srv.token_requests == 0
    with pytest.raises(OSError, match="headroom"):
        backend.download_object("x", dst, size=4, headroom_bytes=2**60)
    with pytest.warns(RuntimeWarning, match="Staging from mount"):
        assert stage_weight(src, dst, backend=backend, object_path="missing") == dst
    assert dst.read_bytes() == b"fuse"
    assert backend.downloaded_object_bytes == 0
    with pytest.raises(IntegrityError, match="SHA-256"):
        stage_weight(src, dst, expected_sha256=sha256_bytes(b"bad"))
    assert dst.read_bytes() == b"fuse"
    assert not list(tmp_path.glob("*.part"))


def test_weight_cancellation_is_per_download_and_workers_join_before_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    weight_backend: tuple[_MockGcsServer, GcsDirectBlobBackend],
) -> None:
    srv, backend = weight_backend
    data = b"12345678"
    srv.objects.update(bad=data, good=data)
    caller = threading.Event()
    second_read = threading.Event()
    joined = threading.Event()
    original = backend._download_range

    def controlled(obj: str, label: str, off: int, length: int, **kwargs: Any) -> bytes:
        if obj == "good":
            return original(obj, label, off, length, **kwargs)
        if off == 0:
            assert second_read.wait(5)
            return b""  # short-read should interrupt sibling, never publish sparse output
        second_read.set()
        assert kwargs["cancel_event"].wait(5)
        assert list(tmp_path.glob(".bad.*.part"))
        joined.set()
        return data[off:off + length]

    monkeypatch.setattr(backend, "_download_range", controlled)
    with ThreadPoolExecutor(2) as jobs:
        bad = jobs.submit(
            backend.download_object, "bad", tmp_path / "bad",
            size=8, chunk_bytes=4, cancel_event=caller,
        )
        good = jobs.submit(
            backend.download_object, "good", tmp_path / "good",
            size=8, chunk_bytes=4, cancel_event=caller,
        )
        with pytest.raises(IntegrityError, match="length mismatch"):
            bad.result(timeout=10)
        assert joined.is_set() and not caller.is_set()
        assert good.result(timeout=10).read_bytes() == data
    assert backend.downloaded_object_bytes == len(data)
    assert not list(tmp_path.glob("*.part")) and not (tmp_path / "bad").exists()
    caller.set()
    with pytest.raises(CancelledError):
        backend.download_object("good", tmp_path / "bad", size=8, cancel_event=caller)


def test_weight_concurrent_scratch_reservation_and_inflight_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    weight_backend: tuple[_MockGcsServer, GcsDirectBlobBackend],
) -> None:
    srv, backend = weight_backend
    src, dst = tmp_path / "source", tmp_path / "out"
    srv.objects["weight"] = b"data"
    src.write_bytes(b"data")
    active, cancel = threading.Event(), threading.Event()

    def blocked(*args: Any, **kwargs: Any) -> bytes:
        active.set()
        assert kwargs["cancel_event"].wait(5)
        return b"data"

    monkeypatch.setattr(backend, "_download_range", blocked)
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=6))
    with ThreadPoolExecutor(1) as jobs:
        job = jobs.submit(
            backend.download_object, "weight", tmp_path / "first",
            size=4, headroom_bytes=2, cancel_event=cancel,
        )
        assert active.wait(5)
        assert stage_weight(src, dst) == src
        cancel.set()
        with pytest.raises(CancelledError):
            job.result(timeout=10)
    assert not list(tmp_path.glob("*.part")) and not (tmp_path / "first").exists()
    assert stage_weight(src, dst, headroom_bytes=2) == dst


def test_weight_close_during_stat_drains_accepted_work_before_pool_shutdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    weight_backend: tuple[_MockGcsServer, GcsDirectBlobBackend],
) -> None:
    srv, backend = weight_backend
    started, resume = threading.Event(), threading.Event()
    original = backend._object_metadata
    srv.objects["weight"] = b"data"

    def stat_wait(obj: str, **kwargs: Any) -> tuple[int, str] | None:
        started.set()
        assert resume.wait(10)
        return original(obj, **kwargs)

    monkeypatch.setattr(backend, "_object_metadata", stat_wait)
    with ThreadPoolExecutor(2) as jobs:
        job = jobs.submit(backend.download_object, "weight", tmp_path / "out", size=4)
        assert started.wait(5)
        close = jobs.submit(backend.close)
        state = backend._dl_pool_state
        try:
            deadline = time.monotonic() + 5
            while not state.closed and time.monotonic() < deadline:
                time.sleep(0.01)
            assert state.closed and not close.done()
            with pytest.raises(RuntimeError, match="closed"):
                backend.download_object("weight", tmp_path / "late", size=4)
        finally:
            resume.set()
        assert job.result(timeout=10).read_bytes() == b"data"
        close.result(timeout=10)
    assert state.active_borrows == 0 and state.holder[0] is None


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
                lambda base_s, att, **_kw: sleep_calls.append((base_s, att)),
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

        # Path.resolve calls the patched Path.stat on Python 3.12.
        def _forbid_fuse_stat(self: Path, *a: Any, **kw: Any) -> os.stat_result:
            if Path(os.path.realpath(self)).is_relative_to(fuse_blob_root):
                fuse_touches.append(self)
            return orig_stat(self, *a, **kw)

        def _forbid_fuse_is_file(self: Path) -> bool:
            if Path(os.path.realpath(self)).is_relative_to(fuse_blob_root):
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


def test_gcs_http_transport_crud_list_404_allowlist_and_token_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess as sp

    # Use a bucket name containing "bucket" to verify allowlist does not false-positive on it!
    with _MockGcsServer("http-transport-bucket") as srv:
        srv.list_page_size = 2
        with GcsHttpTransport(
            project="demo-proj-1",
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
            env={},
        ) as tr:
            assert tr.project == "demo-proj-1"
            assert tr.exists("http-transport-bucket", "staging/cas/missing.bin") is False
            assert tr.read_bytes("http-transport-bucket", "staging/cas/missing.bin") is None
            with pytest.raises(CasMissError):
                tr.download_file(
                    "http-transport-bucket", "staging/cas/missing.bin", tmp_path / "nope.bin"
                )
            # Keep-alive connection was reused across 404 object misses!
            assert len(srv.unique_client_ports) == 1

            # CRUD + write-once 412 + X-Goog-User-Project header threaded on every call.
            assert tr.write_bytes(
                "http-transport-bucket", "staging/cas/a.bin", b"alpha", if_not_exists=True
            ) is True
            assert tr.write_bytes(
                "http-transport-bucket", "staging/cas/a.bin", b"beta", if_not_exists=True
            ) is False
            assert tr.exists("http-transport-bucket", "staging/cas/a.bin") is True
            assert tr.read_bytes("http-transport-bucket", "staging/cas/a.bin") == b"alpha"

            small_src = tmp_path / "small.bin"
            small_src.write_bytes(b"small-file-payload")
            assert tr.upload_file(
                small_src, "http-transport-bucket", "staging/cas/b.bin", if_not_exists=True
            ) is True
            assert tr.upload_file(
                small_src, "http-transport-bucket", "staging/cas/b.bin", if_not_exists=True
            ) is False
            dl_dest = tmp_path / "dl" / "b.bin"
            tr.download_file("http-transport-bucket", "staging/cas/b.bin", dl_dest)
            assert dl_dest.read_bytes() == b"small-file-payload"

            # Non-regular path (directory) rejected by upload_file!
            with pytest.raises(ValueError, match="regular file"):
                tr.upload_file(tmp_path, "http-transport-bucket", "staging/cas/dir.bin")

            # Paginated list_objects across >1 page!
            for idx in range(5):
                tr.write_bytes(
                    "http-transport-bucket", f"staging/cas/list/k{idx}.json", f"{idx}".encode()
                )
            listed = tr.list_objects("http-transport-bucket", "staging/cas/list/")
            assert listed == [f"staging/cas/list/k{idx}.json" for idx in range(5)]
            assert srv.list_requests == 3
            assert all(p == "demo-proj-1" for p in srv.seen_user_projects)

            # 404 allowlist: bucket 404, proxy HTML 404, plain JSON 404, and empty 404 MUST fail!
            with pytest.raises(RuntimeError, match="specified bucket does not exist"):
                tr.exists("wrong-bucket", "staging/cas/missing.bin")
            with pytest.raises(RuntimeError, match="specified bucket does not exist"):
                tr.read_bytes("wrong-bucket", "staging/cas/missing.bin")
            with pytest.raises(RuntimeError, match="specified bucket does not exist"):
                tr.download_file("wrong-bucket", "staging/cas/missing.bin", tmp_path / "w.bin")

            for bad_404 in (
                b"<html><body>404 Not Found</body></html>",
                b'{"error":"not found"}',
                b"",
            ):
                srv.raw_404_body_override = bad_404
                with pytest.raises(RuntimeError, match="HTTP 404"):
                    tr.exists("http-transport-bucket", "staging/cas/proxy404.bin")
                with pytest.raises(RuntimeError, match="HTTP 404"):
                    tr.read_bytes("http-transport-bucket", "staging/cas/proxy404.bin")
            srv.raw_404_body_override = None

        # GCE_METADATA_HOST activates metadata token provider even without CLOUD_RUN_JOB!
        host_port = urllib.parse.urlsplit(srv.base_url).netloc
        with GcsHttpTransport(
            api_base_url=srv.base_url,
            retry_base_delay_s=0.002,
            env={"GCE_METADATA_HOST": host_port},
        ) as tr_meta:
            assert tr_meta.exists("http-transport-bucket", "staging/cas/a.bin") is True

    # _GcloudCliTokenProvider: TTL caching, 401 eviction on failed refresh, and bad bounds!
    for bad_val in (0, -1.0, float("nan"), float("inf"), True):
        with pytest.raises(ValueError, match="ttl_s"):
            _GcloudCliTokenProvider(gcloud_prefix=("gcloud",), ttl_s=bad_val)
        with pytest.raises(ValueError, match="timeout_s"):
            _GcloudCliTokenProvider(gcloud_prefix=("gcloud",), timeout_s=bad_val)

    now = [100.0]
    calls = [0]
    fail_next = [False]

    def _fake_gcloud(cmd: list[str], **_kw: Any) -> sp.CompletedProcess[str]:
        calls[0] += 1
        if fail_next[0]:
            return sp.CompletedProcess(cmd, 1, "", "reauth required")
        return sp.CompletedProcess(cmd, 0, f"cli-tok-{calls[0]}\n", "")

    monkeypatch.setattr(sp, "run", _fake_gcloud)
    prov = _GcloudCliTokenProvider(
        gcloud_prefix=("gcloud",), ttl_s=60.0, timeout_s=5.0, clock=lambda: now[0]
    )
    assert prov.get_token() == "cli-tok-1"
    assert prov.get_token() == "cli-tok-1"
    assert calls[0] == 1
    # Failed refresh on stale_token MUST evict the rejected token so later callers do NOT reuse it!
    fail_next[0] = True
    with pytest.raises(RuntimeError, match="reauth required"):
        prov.get_token(stale_token="cli-tok-1")
    fail_next[0] = False
    assert prov.get_token() == "cli-tok-3"
    assert calls[0] == 3


def test_gcs_http_transport_resumable_upload_protocol_and_fault_injection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chunk_sz = 16 * 1024
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_UPLOAD_STREAM_CHUNK", 4 * 1024)

    with _MockGcsServer("demo-bucket") as srv:
        payload = _pattern_bytes(chunk_sz * 3 + 777, seed=42)
        src = tmp_path / "big.bin"
        src.write_bytes(payload)

        with GcsHttpTransport(
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        ) as tr:
            # 1. Multi-chunk resumable upload with transient 503 + post-send disconnect recovery!
            srv.fail_resumable_put_once = 1
            srv.drop_resumable_put_once = 1
            srv.drop_resumable_put_after_commit = True
            assert tr.upload_file(src, "demo-bucket", "staging/cas/res1.bin", if_not_exists=True) is True
            assert srv.objects["staging/cas/res1.bin"] == payload

            # 2. Write-once 412 on init -> returns False with 0 PUTs!
            puts_before = srv.resumable_put_requests
            assert tr.upload_file(src, "demo-bucket", "staging/cas/res1.bin", if_not_exists=True) is False
            assert srv.resumable_put_requests == puts_before

            # 3. Post-send disconnect where chunk was NOT committed -> _query_offset retries chunk!
            srv.drop_resumable_put_once = 1
            srv.drop_resumable_put_after_commit = False
            assert tr.upload_file(src, "demo-bucket", "staging/cas/res2.bin", if_not_exists=True) is True
            assert srv.objects["staging/cas/res2.bin"] == payload

            # 4. Zero-progress 308 (acked_next == offset) -> bounded retry recovers cleanly!
            srv.resumable_zero_progress_308_count = 2
            assert tr.upload_file(src, "demo-bucket", "staging/cas/res3.bin", if_not_exists=True) is True
            assert srv.objects["staging/cas/res3.bin"] == payload

            # 5. 308 missing Range header -> MUST NOT advance offset (fails loud after bounded retries)!
            srv.resumable_308_missing_range = True
            with pytest.raises(RuntimeError, match="zero progress"):
                tr.upload_file(src, "demo-bucket", "staging/cas/bad_norange.bin")
            assert "staging/cas/bad_norange.bin" not in srv.objects
            srv.resumable_308_missing_range = False

            # 6. 308 rewinding Range behind offset on chunk 1+ -> immediate IntegrityError!
            srv.resumable_rewind_range = True
            with pytest.raises(IntegrityError, match="out of bounds"):
                tr.upload_file(src, "demo-bucket", "staging/cas/bad_rewind.bin")
            assert "staging/cas/bad_rewind.bin" not in srv.objects
            srv.resumable_rewind_range = False

            # 7. 308 on final chunk instead of 200/201 -> IntegrityError (NEVER returns True)!
            srv.resumable_308_on_final_chunk = True
            with pytest.raises(IntegrityError, match="out of bounds"):
                tr.upload_file(src, "demo-bucket", "staging/cas/bad_final308.bin")
            assert "staging/cas/bad_final308.bin" not in srv.objects
            srv.resumable_308_on_final_chunk = False

            # 8. Untrusted external Location redirect host -> IntegrityError!
            srv.resumable_location_override = "http://evil.example.com/upload/sess-1"
            with pytest.raises(IntegrityError, match="untrusted host"):
                tr.upload_file(src, "demo-bucket", "staging/cas/bad_redirect.bin")
            srv.resumable_location_override = None

            # 9. Premature HTTP 200 on non-final chunk -> IntegrityError (never silent truncation)!
            srv.resumable_premature_200_on_chunk0 = True
            with pytest.raises(IntegrityError, match="premature HTTP 200"):
                tr.upload_file(src, "demo-bucket", "staging/cas/bad_premature200.bin")
            assert "staging/cas/bad_premature200.bin" not in srv.objects
            srv.resumable_premature_200_on_chunk0 = False

            # 10. Premature HTTP 200 from _query_offset before final chunk -> IntegrityError!
            srv.fail_resumable_put_once = 1
            srv.resumable_query_premature_200 = True
            with pytest.raises(IntegrityError, match="premature HTTP 200"):
                tr.upload_file(src, "demo-bucket", "staging/cas/bad_q200.bin")
            assert "staging/cas/bad_q200.bin" not in srv.objects
            srv.resumable_query_premature_200 = False

            # 11. _query_offset returning Range beyond end + 1 -> IntegrityError (no chunk skip)!
            srv.fail_resumable_put_once = 1
            srv.resumable_query_overshoot_range = True
            with pytest.raises(IntegrityError, match="out of bounds"):
                tr.upload_file(src, "demo-bucket", "staging/cas/bad_qover.bin")
            assert "staging/cas/bad_qover.bin" not in srv.objects
            srv.resumable_query_overshoot_range = False

            # 12. Pooled stale socket that resets mid-send during media upload gets free retry!
            sleep_calls: list[tuple[float, int]] = []
            monkeypatch.setattr(
                gcs_http_mod,
                "_jittered_backoff_sleep",
                lambda base_s, att, **_kw: sleep_calls.append((base_s, att)),
            )

            class _StaleSendConn(http.client.HTTPConnection):
                calls = 0

                def __init__(self) -> None:
                    super().__init__("127.0.0.1", 80)
                    _StaleSendConn.calls += 1
                    self._n = _StaleSendConn.calls

                def putrequest(self, *_a: Any, **_kw: Any) -> None:
                    return

                def putheader(self, *_a: Any, **_kw: Any) -> None:
                    return

                def endheaders(self, *_a: Any, **_kw: Any) -> None:
                    return

                def send(self, _buf: Any) -> None:
                    if self._n == 1:
                        raise BrokenPipeError("peer closed idle socket mid-send")

                def getresponse(self) -> Any:
                    if self._n == 1:
                        raise http.client.RemoteDisconnected("peer closed idle socket")

                    class _OkResp:
                        status = 200
                        will_close = True

                        def read(self, _n: int = -1) -> bytes:
                            return b"{}"

                    return _OkResp()

                def close(self) -> None:
                    return

            b_stale = GcsDirectBlobBackend(
                "demo-bucket",
                "staging/cas",
                token_provider=lambda _s: "t1",
                retry_base_delay_s=1.0,
            )
            try:
                stale_conn = _StaleSendConn()
                b_stale._pool.release(stale_conn, reusable=True)
                monkeypatch.setattr(b_stale._pool, "_new_conn", _StaleSendConn)
                small_f = tmp_path / "stale_small.bin"
                small_f.write_bytes(b"stale-media-upload-bytes")
                assert (
                    b_stale.upload_blob_write_once(
                        small_f, sha256_bytes(b"stale-media-upload-bytes"), 24
                    )
                    is True
                )
                assert sleep_calls == []
                assert _StaleSendConn.calls == 2
            finally:
                b_stale.close()


def test_deterministic_transport_lifecycle_cleanup(tmp_path: Path) -> None:
    from decimal import Decimal
    from work import (
        AutoRoutingExecutor,
        CloudRunPushExecutor,
        CloudRunTargetSpec,
        DryRunPlanExecutor,
        EnvSpec,
        PlatformConfig,
        TargetSpec,
    )

    with _MockGcsServer("demo-bucket") as srv:
        # 1. GcsCasClient context manager closes GcsHttpTransport pool deterministically.
        tr1 = GcsHttpTransport(
            api_base_url=srv.base_url, metadata_token_url=srv.token_url, retry_base_delay_s=0.002
        )
        with GcsCasClient("demo-bucket", "staging/cas", transport=tr1) as cas:
            assert cas.has_blob("sha256:" + "0" * 64) is False
        assert tr1._pool._closed is True

        cr_t = CloudRunTargetSpec(
            name="cloudrun-blackwell",
            project="demo-proj",
            region="us-central1",
            job="pose-stage",
            bucket="demo-bucket",
        )
        plat = PlatformConfig(
            project_name="demo",
            default_env="pose",
            envs={"pose": EnvSpec("pose", "img", "cu130")},
            targets={"cloudrun-blackwell": cr_t},
        )

        def _pool_closed(tr: GcsHttpTransport) -> bool:
            return tr._pool._closed

        # 2. CloudRunPushExecutor.__enter__ preserves Self typing & closes transport on exit!
        tr2 = GcsHttpTransport(
            api_base_url=srv.base_url, metadata_token_url=srv.token_url, retry_base_delay_s=0.002
        )
        with CloudRunPushExecutor(
            cr_t,
            plat,
            repo_root=tmp_path,
            budget_usd=Decimal("1.00"),
            cas_client=GcsCasClient("demo-bucket", "staging/cas", transport=tr2),
        ) as cr_ex:
            assert cr_ex.budget_usd == Decimal("1.00")
            assert not _pool_closed(tr2)
        assert _pool_closed(tr2)

        # 3. DryRunPlanExecutor closes cached target cache clients on exit.
        tr3 = GcsHttpTransport(
            api_base_url=srv.base_url, metadata_token_url=srv.token_url, retry_base_delay_s=0.002
        )
        with LocalStore(tmp_path / "plan_cas") as st_plan:
            with DryRunPlanExecutor(
                st_plan,
                plat,
                exec_target="auto",
                budget_usd=Decimal("1.00"),
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=0),
                repo_root=tmp_path,
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t,
                    plat,
                    repo_root=tmp_path,
                    cas_client=GcsCasClient("demo-bucket", "staging/cas", transport=tr3),
                ),
            ) as planner:
                planner._get_cloudrun_executor(cr_t)
                assert not _pool_closed(tr3)
            assert _pool_closed(tr3)

        # 4. AutoRoutingExecutor closes both race-loser and winner executors deterministically!
        created_trs: list[GcsHttpTransport] = []
        race_bar = threading.Barrier(2, timeout=5.0)

        def _racy_factory(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
            tr = GcsHttpTransport(
                api_base_url=srv.base_url,
                metadata_token_url=srv.token_url,
                retry_base_delay_s=0.002,
            )
            created_trs.append(tr)
            race_bar.wait()
            return CloudRunPushExecutor(
                t,
                plat,
                repo_root=tmp_path,
                cas_client=GcsCasClient("demo-bucket", "staging/cas", transport=tr),
            )

        with LocalStore(tmp_path / "router_cas") as st_rt:
            with AutoRoutingExecutor(
                st_rt,
                plat,
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=0),
                repo_root=tmp_path,
                cloudrun_executor_factory=_racy_factory,
            ) as router:
                res_execs = run_parallel(
                    lambda: router._get_cloudrun_executor(cr_t),
                    lambda: router._get_cloudrun_executor(cr_t),
                    max_workers=2,
                )
                assert res_execs[0] is res_execs[1]
                assert len(created_trs) == 2
                # Race loser MUST ALREADY be closed while winner stays open!
                closed_flags = [t._pool._closed for t in created_trs]
                assert closed_flags.count(True) == 1 and closed_flags.count(False) == 1
            # On router exit, BOTH transports are closed!
            assert all(t._pool._closed for t in created_trs)

        # 5. DryRunPlanExecutor with owns_cloudrun_executors=False leaves borrowed pool open!
        tr_borrowed = GcsHttpTransport(
            api_base_url=srv.base_url, metadata_token_url=srv.token_url, retry_base_delay_s=0.002
        )
        borrowed_ex = CloudRunPushExecutor(
            cr_t,
            plat,
            repo_root=tmp_path,
            cas_client=GcsCasClient("demo-bucket", "staging/cas", transport=tr_borrowed),
        )
        try:
            with LocalStore(tmp_path / "borrow_cas") as st_b:
                with DryRunPlanExecutor(
                    st_b,
                    plat,
                    exec_target="auto",
                    budget_usd=Decimal("1.00"),
                    local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=0),
                    repo_root=tmp_path,
                    cloudrun_executor_factory=lambda _t: borrowed_ex,
                    owns_cloudrun_executors=False,
                ) as borrow_planner:
                    borrow_planner._get_cloudrun_executor(cr_t)
                assert not _pool_closed(tr_borrowed)
        finally:
            borrowed_ex.close()
        assert _pool_closed(tr_borrowed)

        # 6. AutoRoutingExecutor concurrent close() during off-lock factory closes late transport!
        in_factory = threading.Event()
        proceed_factory = threading.Event()
        late_trs: list[GcsHttpTransport] = []

        def _slow_factory(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
            tr = GcsHttpTransport(
                api_base_url=srv.base_url,
                metadata_token_url=srv.token_url,
                retry_base_delay_s=0.002,
            )
            late_trs.append(tr)
            in_factory.set()
            assert proceed_factory.wait(timeout=5.0)
            return CloudRunPushExecutor(
                t,
                plat,
                repo_root=tmp_path,
                cas_client=GcsCasClient("demo-bucket", "staging/cas", transport=tr),
            )

        with LocalStore(tmp_path / "close_race_cas") as st_cr:
            rt_race = AutoRoutingExecutor(
                st_cr,
                plat,
                local_target=TargetSpec("local", "local", "local", vram_mb=0, ram_mb=0),
                repo_root=tmp_path,
                cloudrun_executor_factory=_slow_factory,
            )
            worker_exc: list[BaseException] = []

            def _bg_get() -> None:
                try:
                    rt_race._get_cloudrun_executor(cr_t)
                except BaseException as exc:
                    worker_exc.append(exc)

            th = threading.Thread(target=_bg_get)
            th.start()
            assert in_factory.wait(timeout=5.0)
            rt_race.close()
            proceed_factory.set()
            th.join(timeout=5.0)
            assert len(worker_exc) == 1 and isinstance(worker_exc[0], RuntimeError)
            assert len(late_trs) == 1 and late_trs[0]._pool._closed is True
            assert not rt_race._cloudrun_executors


def test_gcs_cas_client_parallel_manifest_upload_and_integrity(tmp_path: Path) -> None:
    src_dir = tmp_path / "bundle_dir"
    src_dir.mkdir()
    for idx in range(6):
        (src_dir / f"f{idx}.bin").write_bytes(_pattern_bytes(4096 + idx * 13, seed=idx + 1))
    # Duplicate payload shares digest with f0.bin -> must only upload once!
    (src_dir / "dup0.bin").write_bytes((src_dir / "f0.bin").read_bytes())

    with _MockGcsServer("demo-bucket") as srv:
        with LocalStore(tmp_path / "src_cas") as st:
            m_ref = st.put_dir(src_dir)
            child_digests = {
                sha256_file(src_dir / f"f{idx}.bin") for idx in range(6)
            }
            manifest_obj = f"staging/cas/blobs/sha256/{m_ref.digest[7:9]}/{m_ref.digest[7:]}"

            par_bar = threading.Barrier(2, timeout=5.0)
            par_hit = [False]
            seen_uploads = [0]
            seen_lock = threading.Lock()
            manifest_saw_all_children = [False]

            class _ObservingTransport(GcsHttpTransport):
                def upload_file(
                    self,
                    src: Path,
                    bucket: str,
                    object_path: str,
                    *,
                    if_not_exists: bool = False,
                ) -> bool:
                    with seen_lock:
                        seen_uploads[0] += 1
                        do_wait = not par_hit[0] and seen_uploads[0] <= 2
                    if do_wait:
                        try:
                            par_bar.wait()
                            with seen_lock:
                                par_hit[0] = True
                        except threading.BrokenBarrierError:
                            pass
                    return super().upload_file(
                        src, bucket, object_path, if_not_exists=if_not_exists
                    )

                def write_bytes(
                    self,
                    bucket: str,
                    object_path: str,
                    data: bytes,
                    *,
                    if_not_exists: bool = False,
                ) -> bool:
                    if object_path == manifest_obj:
                        with srv.lock:
                            manifest_saw_all_children[0] = all(
                                f"staging/cas/blobs/sha256/{d[7:9]}/{d[7:]}" in srv.objects
                                for d in child_digests
                            )
                    return super().write_bytes(
                        bucket, object_path, data, if_not_exists=if_not_exists
                    )

            with GcsCasClient(
                "demo-bucket",
                "staging/cas",
                transport=_ObservingTransport(
                    api_base_url=srv.base_url,
                    metadata_token_url=srv.token_url,
                    retry_base_delay_s=0.002,
                ),
            ) as cas:
                with pytest.raises(ValueError, match="max_workers"):
                    cas.upload_from_local_store(m_ref, st, max_workers=0)

                assert cas.upload_from_local_store(m_ref, st, max_workers=4) == m_ref
                assert par_hit[0], "Manifest child uploads did not run concurrently"
                assert manifest_saw_all_children[0], "Manifest published before all children"
                # Strictly 6 unique children uploaded (dup0.bin deduped) + 1 manifest!
                assert seen_uploads[0] == 6
                assert srv.upload_requests == 7

                # Re-uploading an already-present manifest performs 0 new uploads.
                ups_before = srv.upload_requests
                assert cas.upload_from_local_store(m_ref, st, max_workers=4) == m_ref
                assert srv.upload_requests == ups_before

                # Corrupted local child fails with IntegrityError before uploading child or manifest!
                corrupt_dir = tmp_path / "corrupt_dir"
                corrupt_dir.mkdir()
                (corrupt_dir / "ok.bin").write_bytes(b"ok-child-payload")
                (corrupt_dir / "bad.bin").write_bytes(b"bad-child-payload")
                bad_m_ref = st.put_dir(corrupt_dir)
                bad_digest = sha256_bytes(b"bad-child-payload")
                bad_blob_p = st.blob_path(bad_digest)
                os.chmod(bad_blob_p, stat.S_IWRITE | stat.S_IREAD)
                bad_blob_p.write_bytes(b"CORRUPTED-ON-DISK")
                with pytest.raises(IntegrityError, match="corrupted before GCS upload"):
                    cas.upload_from_local_store(bad_m_ref, st, max_workers=4)
                assert not cas.has_blob(bad_digest)
                assert not cas.has_blob(bad_m_ref.digest)


def test_hierarchical_multi_level_compose_and_gc_on_success_and_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    part_sz = 32 * 1024
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MIN_BYTES", part_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MAX_PARTS", 4)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_UPLOAD_WORKERS", 4)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_UPLOAD_STREAM_CHUNK", 16 * 1024)

    with _MockGcsServer("demo-bucket") as srv:
        backend = GcsDirectBlobBackend(
            "demo-bucket",
            "staging/cas",
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        )
        try:
            # 1. 2-level compose: 11 parts -> 3 intermediates ([4, 4, 3]) -> 1 final compose = 4!
            data = _pattern_bytes(part_sz * 10 + 137, seed=101)
            digest = sha256_bytes(data)
            src = tmp_path / "tree2.bin"
            src.write_bytes(data)
            assert backend.upload_blob_write_once(src, digest, len(data)) is True
            assert srv.objects[backend.blob_object(digest)] == data
            assert srv.compose_requests == 4
            assert srv.delete_requests == 11 + 3
            assert not any("/tmp_compose/" in k for k in srv.objects)

            # 2. 3-level compose (max_parts=2, 5 parts -> [2,2,1] -> [2,1] -> final [2])!
            monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MAX_PARTS", 2)
            data3 = _pattern_bytes(part_sz * 4 + 55, seed=202)
            digest3 = sha256_bytes(data3)
            src3 = tmp_path / "tree3.bin"
            src3.write_bytes(data3)
            cmp_before = srv.compose_requests
            del_before = srv.delete_requests
            assert backend.upload_blob_write_once(src3, digest3, len(data3)) is True
            assert srv.objects[backend.blob_object(digest3)] == data3
            # Level 0: 2 intermediates (+1 carry), Level 1: 1 intermediate (+1 carry), Final: 1 = 4!
            assert srv.compose_requests - cmp_before == 4
            assert srv.delete_requests - del_before == 5 + 3
            assert not any("/tmp_compose/" in k for k in srv.objects)

            # 3. Failure on compose cleans up all started leaves + intermediates cleanly!
            monkeypatch.setattr(gcs_http_mod, "_DIRECT_COMPOSE_MAX_PARTS", 4)
            srv.fail_compose_always = True
            data_f = _pattern_bytes(part_sz * 5 + 11, seed=303)
            digest_f = sha256_bytes(data_f)
            src_f = tmp_path / "tree_fail.bin"
            src_f.write_bytes(data_f)
            with pytest.raises(RuntimeError, match="GCS compose"):
                backend.upload_blob_write_once(src_f, digest_f, len(data_f))
            assert not any("/tmp_compose/" in k for k in srv.objects)
            assert backend.blob_object(digest_f) not in srv.objects
            srv.fail_compose_always = False
        finally:
            backend.close()


def test_prefetch_refs_skips_pre_stat_and_overlaps_multi_blob_shared_pool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import ArtifactRef

    chunk_sz = 32 * 1024
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_WORKERS", 6)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_MAX_INFLIGHT", 12)
    from work import store as store_mod

    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 6)

    with _MockGcsServer("demo-bucket") as srv:
        cas_prefix = "staging/cas"
        blobs = [_pattern_bytes(chunk_sz * 4 + 77, seed=10 + i) for i in range(3)]
        digests = [srv.seed_blob(cas_prefix, b) for b in blobs]
        manifest_obj = {
            "kind": "manifest/v0",
            "entries": [
                {"path": f"vid_{i}.mp4", "address": digests[i], "size": len(blobs[i])}
                for i in range(3)
            ],
        }
        m_bytes = json.dumps(manifest_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        m_digest = srv.seed_blob(cas_prefix, m_bytes)
        m_ref = ArtifactRef(
            m_digest,
            len(m_bytes),
            "manifest",
            "application/vnd.dispatch.manifest+json",
            payload_bytes=sum(len(b) for b in blobs),
            file_count=3,
        )

        # Prove >= 2 distinct large blobs overlap concurrently via the shared download pool!
        active_offsets: list[int] = []
        overlap_bar = threading.Barrier(2, timeout=5.0)
        overlap_hit = [False]
        ov_lock = threading.Lock()

        def _on_range(start: int) -> None:
            if start != 0:
                return
            with ov_lock:
                active_offsets.append(start)
                do_wait = not overlap_hit[0] and len(active_offsets) <= 2
            if do_wait:
                try:
                    overlap_bar.wait()
                    with ov_lock:
                        overlap_hit[0] = True
                except threading.BrokenBarrierError:
                    pass

        srv.on_range_start = _on_range
        backend = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        )
        backing_dir = tmp_path / "empty_backing"
        backing_dir.mkdir()
        with LocalStore(
            tmp_path / "cas_multi", backing_dir=backing_dir, backing_gcs=backend
        ) as st:
            hyd_b, hyd_n = st.prefetch_refs([m_ref])
            assert hyd_n == 4
            assert hyd_b == len(m_bytes) + sum(len(b) for b in blobs)
            # ZERO pre-flight stat requests because sizes came from ArtifactRef + manifest!
            assert srv.stat_requests == 0
            assert overlap_hit[0], "Multi-blob large hydration did not overlap concurrently"
            assert backend._dl_pool_holder[0] is not None
            for d, b in zip(digests, blobs, strict=True):
                assert st.blob_path(d).read_bytes() == b

            # Hinted missing blob is skipped gracefully by prefetch_refs and still raises on demand.
            ghost_d = "sha256:" + "f" * 64
            ghost_ref = ArtifactRef(ghost_d, 128, "blob")
            assert st.prefetch_refs([ghost_ref]) == (0, 0)
            with pytest.raises(CasMissError):
                st.get_bytes(ghost_d)
        # Closing LocalStore deterministically closed BOTH HTTP pool and shared download pool!
        assert backend._pool._closed is True
        assert backend._dl_pool_holder[0] is None


def test_direct_gcs_download_pool_closed_guard_concurrent_close_and_always_shared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Shared pool is always reused, waits for active borrows on close(), & fails loud post-close."""
    chunk_sz = 32 * 1024
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_WORKERS", 6)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_MAX_INFLIGHT", 10)

    with _MockGcsServer("demo-bucket") as srv:
        cas_prefix = "staging/cas"
        big_data = _pattern_bytes(chunk_sz * 4 + 91, seed=88)
        big_digest = srv.seed_blob(cas_prefix, big_data)
        small_data = _pattern_bytes(1024, seed=89)
        small_digest = srv.seed_blob(cas_prefix, small_data)

        backend = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        )
        # 1. max_workers < _dl_pool_workers STILL reuses the shared download pool!
        tmp1 = tmp_path / "sub_workers.tmp"
        assert (
            backend.hydrate_blob_to_temp(big_digest, tmp1, len(big_data), max_workers=2)
            == big_digest
        )
        assert tmp1.read_bytes() == big_data
        assert backend._dl_pool_holder[0] is not None

        # 2. Concurrent close() waits for an active hydrate_blob_to_temp borrow, while any new
        #    caller immediately fails loud with RuntimeError("GcsDirectBlobBackend is closed").
        range0_entered = threading.Event()
        release_range0 = threading.Event()

        def _gate_range0(start: int) -> None:
            if start == 0 and not range0_entered.is_set():
                range0_entered.set()
                assert release_range0.wait(timeout=5.0)

        srv.on_range_start = _gate_range0
        active_res: list[str] = []
        active_err: list[BaseException] = []
        tmp2 = tmp_path / "concurrent.tmp"

        def _run_active() -> None:
            try:
                active_res.append(
                    backend.hydrate_blob_to_temp(
                        big_digest, tmp2, len(big_data), max_workers=2
                    )
                )
            except BaseException as exc:
                active_err.append(exc)

        t_active = threading.Thread(target=_run_active)
        t_active.start()
        assert range0_entered.wait(timeout=5.0)

        close_done = threading.Event()

        def _run_close() -> None:
            backend.close()
            close_done.set()

        t_close = threading.Thread(target=_run_close)
        t_close.start()
        # Wait until close() has latched closed=True under _dl_pool_state.cond.
        deadline = time.monotonic() + 5.0
        while not backend._dl_pool_state.closed and time.monotonic() < deadline:
            time.sleep(0.005)
        assert backend._dl_pool_state.closed is True
        # close() MUST wait for the active borrow instead of shutting down mid-download!
        assert not close_done.is_set()
        assert backend._dl_pool_holder[0] is not None

        # New hydration while closing MUST fail loud immediately without recreating the pool.
        with pytest.raises(RuntimeError, match="GcsDirectBlobBackend is closed"):
            backend.hydrate_blob_to_temp(
                big_digest, tmp_path / "while_closing.tmp", len(big_data), max_workers=2
            )

        # Release the active download -> finishes cleanly, then close() completes!
        release_range0.set()
        t_active.join(timeout=5.0)
        t_close.join(timeout=5.0)
        assert not t_active.is_alive() and not t_close.is_alive()
        assert active_err == []
        assert active_res == [big_digest]
        assert tmp2.read_bytes() == big_data
        assert close_done.is_set()
        assert backend._pool._closed is True
        assert backend._dl_pool_holder == [None]

        # 3. Post-close hydrate_blob_to_temp (multi-chunk & single-chunk), _borrow_download_pool,
        #    and _HttpConnPool.acquire() all fail loud with RuntimeError!
        assert not hasattr(backend, "_get_download_pool")
        with pytest.raises(RuntimeError, match="GcsDirectBlobBackend is closed"):
            backend.hydrate_blob_to_temp(
                big_digest, tmp_path / "after_close_big.tmp", len(big_data)
            )
        assert backend._dl_pool_holder == [None]

        with pytest.raises(RuntimeError, match="GcsDirectBlobBackend is closed"):
            backend.hydrate_blob_to_temp(
                small_digest, tmp_path / "after_close_small.tmp", len(small_data)
            )
        assert backend._dl_pool_holder == [None]

        with pytest.raises(RuntimeError, match="GcsDirectBlobBackend is closed"):
            with backend._borrow_download_pool():
                pass
        assert backend._dl_pool_holder == [None]

        with pytest.raises(RuntimeError, match="HTTP connection pool is closed"):
            backend._pool.acquire()


def test_direct_gcs_close_drains_whole_blob_download_and_upload_and_cancels_http_promptly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P0 #3 + P1 #4: close() drains whole-blob/upload ops; HTTP retries & streams cancel fast."""
    from work.store import _HydrationCancelled

    with _MockGcsServer("demo-bucket") as srv:
        cas_prefix = "staging/cas"
        small_data = _pattern_bytes(4096, seed=191)
        small_digest = srv.seed_blob(cas_prefix, small_data)

        # 1. P0 #3: close() blocks until an active whole-blob (<= 16 MiB) download finishes!
        backend = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        )
        whole_entered = threading.Event()
        release_whole = threading.Event()

        def _gate_whole(_obj: str) -> None:
            if not whole_entered.is_set():
                whole_entered.set()
                assert release_whole.wait(timeout=5.0)

        srv.on_whole_get_start = _gate_whole
        whole_res: list[str] = []
        whole_err: list[BaseException] = []
        out_tmp = tmp_path / "whole_drain.tmp"

        def _run_whole() -> None:
            try:
                whole_res.append(
                    backend.hydrate_blob_to_temp(small_digest, out_tmp, len(small_data))
                )
            except BaseException as exc:
                whole_err.append(exc)

        t_dl = threading.Thread(target=_run_whole)
        t_dl.start()
        assert whole_entered.wait(timeout=5.0)

        close_done = threading.Event()

        def _close_backend() -> None:
            backend.close()
            close_done.set()

        t_close = threading.Thread(target=_close_backend)
        t_close.start()
        deadline = time.monotonic() + 5.0
        while not backend._dl_pool_state.closed and time.monotonic() < deadline:
            time.sleep(0.005)
        assert backend._dl_pool_state.closed is True
        assert not close_done.is_set(), "close() returned before active whole-blob download finished!"
        assert not backend._pool._closed

        # Post-close calls while draining MUST fail loud immediately!
        with pytest.raises(RuntimeError, match="GcsDirectBlobBackend is closed"):
            backend.hydrate_blob_to_temp(
                small_digest, tmp_path / "rejected_whole.tmp", len(small_data)
            )
        with pytest.raises(RuntimeError, match="GcsDirectBlobBackend is closed"):
            backend.blob_size(small_digest)

        release_whole.set()
        t_dl.join(timeout=5.0)
        t_close.join(timeout=5.0)
        assert not t_dl.is_alive() and not t_close.is_alive()
        assert whole_err == [] and whole_res == [small_digest]
        assert out_tmp.read_bytes() == small_data
        pool_closed_after: bool = backend._pool._closed
        assert close_done.is_set() and pool_closed_after is True

        # Post-close pool acquire NEVER creates a new socket!
        with pytest.raises(RuntimeError, match="HTTP connection pool is closed"):
            backend._pool.acquire(fresh=True)
        srv.on_whole_get_start = None

        # 2. Active upload_blob_write_once (with re-entrant 412 blob_size check) is drained by close()!
        backend_up = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        )
        up_src = tmp_path / "up_small.bin"
        up_src.write_bytes(small_data)  # Already exists -> triggers 412 + re-entrant blob_size()!
        up_entered = threading.Event()
        release_up = threading.Event()
        orig_slice = backend_up._upload_file_slice

        def _gated_slice(
            src: Path, offset: int, length: int, object_name: str, *, if_not_exists: bool
        ) -> bool:
            up_entered.set()
            assert release_up.wait(timeout=5.0)
            return orig_slice(src, offset, length, object_name, if_not_exists=if_not_exists)

        monkeypatch.setattr(backend_up, "_upload_file_slice", _gated_slice)
        up_res: list[bool] = []
        up_err: list[BaseException] = []

        def _run_up() -> None:
            try:
                up_res.append(
                    backend_up.upload_blob_write_once(up_src, small_digest, len(small_data))
                )
            except BaseException as exc:
                up_err.append(exc)

        t_up = threading.Thread(target=_run_up)
        t_up.start()
        assert up_entered.wait(timeout=5.0)
        up_close_done = threading.Event()

        def _close_backend_up() -> None:
            backend_up.close()
            up_close_done.set()

        t_up_close = threading.Thread(target=_close_backend_up)
        t_up_close.start()
        deadline2 = time.monotonic() + 5.0
        while not backend_up._dl_pool_state.closed and time.monotonic() < deadline2:
            time.sleep(0.005)
        assert not up_close_done.is_set()
        release_up.set()
        t_up.join(timeout=5.0)
        t_up_close.join(timeout=5.0)
        assert up_err == [] and up_res == [False]
        assert up_close_done.is_set() and backend_up._pool._closed is True

        # 3. P1 #4: Cancellation during HTTP retry backoff aborts in milliseconds (not 10s)!
        backend_c = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=10.0,
        )
        try:
            obj_name = backend_c.blob_object(small_digest)
            srv.fail_get_once[obj_name] = 4
            cancel_retry = threading.Event()
            threading.Timer(0.08, cancel_retry.set).start()
            t0 = time.monotonic()
            with pytest.raises(_HydrationCancelled):
                backend_c.hydrate_blob_to_temp(
                    small_digest,
                    tmp_path / "cancel_backoff.tmp",
                    len(small_data),
                    cancel_event=cancel_retry,
                )
            dt_retry = time.monotonic() - t0
            assert dt_retry < 1.5, f"Cancelled HTTP retry slept {dt_retry:.2f}s!"
            assert srv.fail_get_once[obj_name] == 3  # Strictly 1 attempt before cancel!
            srv.fail_get_once.clear()

            # Range GET retry backoff ALSO cancels in milliseconds!
            monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", 32 * 1024)
            rng_data = _pattern_bytes(64 * 1024 + 17, seed=193)
            rng_digest = srv.seed_blob(cas_prefix, rng_data)
            rng_obj = backend_c.blob_object(rng_digest)
            srv.fail_get_once[rng_obj] = 8
            cancel_rng = threading.Event()
            threading.Timer(0.08, cancel_rng.set).start()
            t_rng = time.monotonic()
            with pytest.raises(_HydrationCancelled):
                backend_c.hydrate_blob_to_temp(
                    rng_digest,
                    tmp_path / "cancel_rng_backoff.tmp",
                    len(rng_data),
                    max_workers=2,
                    cancel_event=cancel_rng,
                )
            assert (time.monotonic() - t_rng) < 1.5
            srv.fail_get_once.clear()

            # 4. P1 #4: Cancellation mid-stream during slow whole-blob HTTP body aborts fast!
            monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", 16 << 20)
            stream_data = _pattern_bytes(64 * 1024, seed=192)
            stream_digest = srv.seed_blob(cas_prefix, stream_data)
            cancel_stream = threading.Event()
            srv.drip_chunk_bytes = 2048
            srv.drip_chunk_delay_s = 0.05
            srv.on_drip_chunk_sent = lambda sent: cancel_stream.set() if sent >= 2048 else None
            t1 = time.monotonic()
            with pytest.raises(_HydrationCancelled):
                backend_c.hydrate_blob_to_temp(
                    stream_digest,
                    tmp_path / "cancel_stream.tmp",
                    len(stream_data),
                    cancel_event=cancel_stream,
                )
            dt_stream = time.monotonic() - t1
            assert dt_stream < 1.0, f"Cancelled streamed HTTP read took {dt_stream:.2f}s!"
            srv.drip_chunk_bytes = 0
            srv.drip_chunk_delay_s = 0.0
            srv.on_drip_chunk_sent = None
        finally:
            backend_c.close()


def test_direct_gcs_foreground_uses_full_read_and_cancelable_uses_read1_polling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Blocker 3: cancel_event=None uses fast full resp.read; cancelable uses resp.read1 polling."""
    from work.store import _HydrationCancelled

    chunk_sz = 128 * 1024
    poll_sz = 16 * 1024
    whole_read_sz = 4 << 20
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_STREAM_READ_CHUNK", poll_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_UPLOAD_STREAM_CHUNK", whole_read_sz)
    monkeypatch.setattr(gcs_http_mod, "_DIRECT_DOWNLOAD_WORKERS", 2)

    with _MockGcsServer("demo-bucket") as srv:
        cas_prefix = "staging/cas"
        whole_data = _pattern_bytes(64 * 1024, seed=221)
        whole_digest = srv.seed_blob(cas_prefix, whole_data)
        range_data = _pattern_bytes(chunk_sz * 2 + 17, seed=222)
        range_digest = srv.seed_blob(cas_prefix, range_data)

        orig_read = http.client.HTTPResponse.read
        orig_read1 = http.client.HTTPResponse.read1
        spy_lock = threading.Lock()
        read_calls: list[int | None] = []
        read1_calls: list[int | None] = []

        def _spy_read(self: http.client.HTTPResponse, amt: int | None = None) -> bytes:
            with spy_lock:
                read_calls.append(amt)
            return orig_read(self, amt)

        def _spy_read1(self: http.client.HTTPResponse, n: int = -1) -> bytes:
            with spy_lock:
                read1_calls.append(n)
            return orig_read1(self, n)

        monkeypatch.setattr(http.client.HTTPResponse, "read", _spy_read)
        monkeypatch.setattr(http.client.HTTPResponse, "read1", _spy_read1)

        backend = GcsDirectBlobBackend(
            "demo-bucket",
            cas_prefix,
            api_base_url=srv.base_url,
            metadata_token_url=srv.token_url,
            retry_base_delay_s=0.002,
        )
        try:
            # Prime token so token HTTP read does not pollute download assertions.
            backend._get_token(None)

            # 1. Foreground whole-blob (cancel_event=None): uses resp.read(size), ZERO read1!
            read_calls.clear()
            read1_calls.clear()
            out_whole = tmp_path / "fg_whole.tmp"
            assert (
                backend.hydrate_blob_to_temp(whole_digest, out_whole, len(whole_data))
                == whole_digest
            )
            assert out_whole.read_bytes() == whole_data
            assert read1_calls == []
            assert len(whole_data) in read_calls

            # 2. Foreground multi-chunk range (cancel_event=None): uses single resp.read(len + 1),
            #    ZERO read1!
            read_calls.clear()
            read1_calls.clear()
            out_range = tmp_path / "fg_range.tmp"
            assert (
                backend.hydrate_blob_to_temp(range_digest, out_range, len(range_data))
                == range_digest
            )
            assert out_range.read_bytes() == range_data
            assert read1_calls == []
            assert all(n is not None for n in read_calls)
            assert sorted(n for n in read_calls if n is not None) == [
                18,
                chunk_sz + 1,
                chunk_sz + 1,
            ]

            # 3. Cancelable range (cancel_event != None): uses resp.read1(<= poll_sz) & aborts!
            read_calls.clear()
            read1_calls.clear()
            cancel_ev = threading.Event()
            out_cancel = tmp_path / "bg_range.tmp"
            assert (
                backend.hydrate_blob_to_temp(
                    range_digest, out_cancel, len(range_data), cancel_event=cancel_ev
                )
                == range_digest
            )
            assert out_cancel.read_bytes() == range_data
            assert read_calls == []
            assert read1_calls and all(n is not None and n <= poll_sz for n in read1_calls)

            # Mid-stream cancel on whole-blob with cancel_event still aborts promptly!
            cancel_mid = threading.Event()
            srv.drip_chunk_bytes = 2048
            srv.drip_chunk_delay_s = 0.04
            srv.on_drip_chunk_sent = lambda sent: cancel_mid.set() if sent >= 2048 else None
            t0 = time.monotonic()
            with pytest.raises(_HydrationCancelled):
                backend.hydrate_blob_to_temp(
                    whole_digest,
                    tmp_path / "bg_whole_cancel.tmp",
                    len(whole_data),
                    cancel_event=cancel_mid,
                )
            assert (time.monotonic() - t0) < 1.0
            srv.drip_chunk_bytes = 0
            srv.drip_chunk_delay_s = 0.0
            srv.on_drip_chunk_sent = None
        finally:
            backend.close()
