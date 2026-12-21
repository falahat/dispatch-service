"""Single-flight HTTP/1.1 invoke server (TCP ``host:port`` or Unix domain socket).

Implements ``contracts/INVOKE.md``:

* ``GET /healthz`` -> readiness + op metadata + live GPU / reclaimable VRAM telemetry.
* ``POST /invoke`` -> atomic single-flight lock (``409 {"error": "busy"}`` on overlap),
  ``200`` with ``outputs``/``metrics``/``meta?`` or ``500`` with ``error_class``/``message``.
* ``Connection: close`` on every response so cancelled or rejected requests never
  misalign a reused connection.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self

from .protocol import (
    BadInputError,
    Contained,
    Executor,
    InvokeRequest,
    InvokeResponse,
    classify_exception,
)

_MAX_REQUEST_BODY_BYTES = 16 << 20  # 16 MiB cap on /invoke JSON control payload
DEFAULT_REQUEST_TIMEOUT_S = 30.0  # socket read/write timeout bounding stalled peers


def parse_invoke_addr(addr: str) -> tuple[str, str | tuple[str, int]]:
    """Parse ``INVOKE_ADDR`` into ``("unix", path)`` or ``("tcp", (host, port))``."""
    if not addr:
        raise ValueError("INVOKE_ADDR must be non-empty")
    if addr.startswith("unix:"):
        sock_path = addr[len("unix:") :]
        if not sock_path:
            raise ValueError("unix INVOKE_ADDR requires a socket path")
        return "unix", sock_path
    if addr.startswith(("/", "./", "../")):
        return "unix", addr

    host, sep, port_str = addr.rpartition(":")
    if not sep or not host:
        raise ValueError(f"INVOKE_ADDR must be host:port or a unix socket path, got {addr!r}")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"invalid port in INVOKE_ADDR {addr!r}") from exc
    if not (0 <= port <= 65535):
        raise ValueError(f"port out of range in INVOKE_ADDR {addr!r}")
    return "tcp", (host, port)


def _build_handler(
    executor: Executor,
    invoke_lock: threading.Lock,
    *,
    request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
) -> type[BaseHTTPRequestHandler]:
    class InvokeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = request_timeout_s

        def address_string(self) -> str:
            # UnixStreamServer yields an empty string client_address rather than (host, port).
            if isinstance(self.client_address, tuple) and self.client_address:
                return str(self.client_address[0])
            return "unix"

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _drain_body(self) -> None:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return
            try:
                remaining = min(max(int(raw_len), 0), _MAX_REQUEST_BODY_BYTES)
            except ValueError:
                return
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)

        def _read_json_body(self) -> Any:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                raise BadInputError("missing Content-Length header")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise BadInputError("invalid Content-Length header") from exc
            if length < 0:
                raise BadInputError("negative Content-Length header")
            if length > _MAX_REQUEST_BODY_BYTES:
                raise BadInputError(f"request body exceeds {_MAX_REQUEST_BODY_BYTES} bytes")
            raw = self.rfile.read(length) if length else b""
            try:
                return json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BadInputError(f"malformed JSON body: {exc}") from exc

        def do_GET(self) -> None:
            if self.path != "/healthz":
                self._send_json(404, {"error_class": "bad_input", "message": "not found"})
                return
            status = executor.health()
            self._send_json(200 if status.ready else 503, status.to_dict())

        def do_POST(self) -> None:
            if self.path != "/invoke":
                self._drain_body()
                self._send_json(404, {"error_class": "bad_input", "message": "not found"})
                return

            if not invoke_lock.acquire(blocking=False):
                self._drain_body()
                self._send_json(409, {"error": "busy"})
                return

            try:
                response: InvokeResponse | None = None
                with Contained() as box:
                    raw = self._read_json_body()
                    request = InvokeRequest.from_dict(raw)
                    response = executor.execute(request)
                if box.error is not None:
                    self._send_json(500, classify_exception(box.error).to_dict())
                    return
                assert response is not None
                self._send_json(200, response.to_dict())
            finally:
                invoke_lock.release()

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return InvokeHandler


if sys.platform != "win32":

    class _ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True
        allow_reuse_address = True

        def server_bind(self) -> None:
            super().server_bind()
            self.server_name = "unix"
            self.server_port = 0


def _create_http_server(
    addr: str, handler_cls: type[BaseHTTPRequestHandler]
) -> tuple[socketserver.BaseServer, Path | None]:
    kind, target = parse_invoke_addr(addr)
    if kind == "unix":
        assert isinstance(target, str)
        if sys.platform != "win32":
            sock_path = Path(target)
            sock_path.parent.mkdir(parents=True, exist_ok=True)
            sock_path.unlink(missing_ok=True)
            return _ThreadingUnixHTTPServer(str(sock_path), handler_cls), sock_path
        raise ValueError("Unix domain sockets are not supported on this platform")

    assert isinstance(target, tuple)
    host, port = target
    if ":" in host:

        class _ThreadingIPv6HTTPServer(ThreadingHTTPServer):
            address_family = socket.AF_INET6

        return _ThreadingIPv6HTTPServer((host, port), handler_cls), None
    return ThreadingHTTPServer((host, port), handler_cls), None


class ComputeServer:
    """Single-flight HTTP/1.1 server hosting an :class:`Executor`."""

    def __init__(
        self,
        addr: str,
        executor: Executor,
        *,
        request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S,
    ) -> None:
        self._executor = executor
        self._invoke_lock = threading.Lock()
        handler_cls = _build_handler(
            executor,
            self._invoke_lock,
            request_timeout_s=request_timeout_s,
        )
        self._httpd, self._unix_path = _create_http_server(addr, handler_cls)
        self._closed = False

    @property
    def address(self) -> str:
        if self._unix_path is not None:
            return str(self._unix_path)
        server_addr = self._httpd.server_address
        if isinstance(server_addr, tuple) and len(server_addr) >= 2:
            host_str = str(server_addr[0])
            port = server_addr[1]
            if ":" in host_str:
                return f"[{host_str}]:{port}"
            return f"{host_str}:{port}"
        return str(server_addr)

    @property
    def url(self) -> str:
        if self._unix_path is not None:
            return f"unix:{self._unix_path}"
        return f"http://{self.address}"

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def shutdown(self) -> None:
        self._httpd.shutdown()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._httpd.server_close()
        finally:
            if self._unix_path is not None:
                try:
                    os.unlink(self._unix_path)
                except OSError:
                    pass
            self._executor.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
