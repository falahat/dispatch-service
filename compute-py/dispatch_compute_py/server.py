"""Single-flight HTTP/1.1 invoke server (TCP ``host:port`` or Unix domain socket)."""

from __future__ import annotations

import contextlib
import json
import os
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self

from .protocol import BadInputError, Executor, InvokeRequest, classify_exception

_MAX_REQUEST_BODY_BYTES = 16 << 20
DEFAULT_REQUEST_TIMEOUT_S = 30.0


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
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"invalid port in INVOKE_ADDR {addr!r}") from exc
    if not (0 <= port <= 65535):
        raise ValueError(f"port out of range in INVOKE_ADDR {addr!r}")
    return "tcp", (host, port)


def _build_handler(
    executor: Executor, invoke_lock: threading.Lock, *, request_timeout_s: float
) -> type[BaseHTTPRequestHandler]:
    class InvokeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = request_timeout_s

        def address_string(self) -> str:
            return (
                str(self.client_address[0])
                if isinstance(self.client_address, tuple) and self.client_address
                else "unix"
            )

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Any:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                raise BadInputError("missing Content-Length header")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise BadInputError("invalid Content-Length header") from exc
            if length < 0 or length > _MAX_REQUEST_BODY_BYTES:
                raise BadInputError(f"Content-Length out of bounds: {length}")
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
                self._send_json(404, {"error_class": "bad_input", "message": "not found"})
                return
            if not invoke_lock.acquire(blocking=False):
                self._send_json(409, {"error": "busy"})
                return
            try:
                try:
                    request = InvokeRequest.from_dict(self._read_json_body())
                    payload = executor.execute(request).to_dict()
                except Exception as exc:
                    self._send_json(500, classify_exception(exc).to_dict())
                    return
                self._send_json(200, payload)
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
            self.server_name, self.server_port = "unix", 0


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
        self, addr: str, executor: Executor, *, request_timeout_s: float = DEFAULT_REQUEST_TIMEOUT_S
    ) -> None:
        self._executor = executor
        self._invoke_lock = threading.Lock()
        handler_cls = _build_handler(
            executor, self._invoke_lock, request_timeout_s=request_timeout_s
        )
        self._httpd, self._unix_path = _create_http_server(addr, handler_cls)
        self._closed = False

    @property
    def address(self) -> str:
        if self._unix_path is not None:
            return str(self._unix_path)
        addr = self._httpd.server_address
        if isinstance(addr, tuple) and len(addr) >= 2:
            host = str(addr[0])
            return f"[{host}]:{addr[1]}" if ":" in host else f"{host}:{addr[1]}"
        return str(addr)

    @property
    def url(self) -> str:
        return (
            f"unix:{self._unix_path}" if self._unix_path is not None else f"http://{self.address}"
        )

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
                with contextlib.suppress(OSError):
                    os.unlink(self._unix_path)
            self._executor.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
