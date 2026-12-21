"""Isolated worker subprocess entry point for one-shot and warm execution.

Invoked by :mod:`dispatch_compute_py.runner` and :mod:`dispatch_compute_py.model_host`
under ``python -I -m dispatch_compute_py._worker``.

Because Python starts in isolated mode (``-I``), ``dispatch_compute_py`` and this module
are imported cleanly from the installed runtime before any ``--code-dir`` overlay is
prepended to ``sys.path``. A dirty ``work_code`` overlay containing shadowing
``sitecustomize.py`` or ``dispatch_compute_py.py`` files therefore cannot hijack worker
startup or shadow ``dispatch_compute_py``.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import signal
import struct
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import IO, Any

from .protocol import (
    BadInputError,
    Contained,
    FatalError,
    InvokeError,
    InvokeRequest,
    InvokeResponse,
    classify_exception,
    safe_join,
)

_MAX_FRAME_BYTES = 16 << 20
_FATAL_EXIT = 3
_ENDS_WARM = frozenset({"oom", "fatal"})


def write_frame(stream: IO[bytes], payload: dict[str, Any]) -> None:
    """Write a 4-byte big-endian length-prefixed UTF-8 JSON frame."""
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(data) > _MAX_FRAME_BYTES:
        raise FatalError(f"worker frame too large: {len(data)} bytes")
    stream.write(struct.pack(">I", len(data)) + data)
    stream.flush()


def read_frame(stream: IO[bytes]) -> dict[str, Any] | None:
    """Read one length-prefixed JSON frame, returning ``None`` on clean EOF."""
    prefix = _read_exact(stream, 4)
    if not prefix:
        return None
    (size,) = struct.unpack(">I", prefix)
    if size == 0 or size > _MAX_FRAME_BYTES:
        raise FatalError(f"invalid worker frame size: {size}")
    body = _read_exact(stream, size)
    if len(body) != size:
        raise FatalError("truncated worker frame")
    doc = json.loads(body.decode("utf-8"))
    if not isinstance(doc, dict):
        raise FatalError("worker frame is not a JSON object")
    return doc


def _read_exact(stream: IO[bytes], n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _configure_sys_path(code_dir: str | None, module_paths: list[str]) -> None:
    # Append operator-configured module paths first, then prepend dirty code_dir at index 0
    # so dirty stage overlays shadow baked-in user modules while never shadowing already-loaded
    # dispatch_compute_py.
    for path_str in reversed(module_paths):
        resolved = str(Path(path_str).resolve())
        if resolved not in sys.path:
            sys.path.insert(0, resolved)
    if code_dir is not None:
        resolved_code = str(Path(code_dir).resolve())
        if not Path(resolved_code).is_dir():
            raise BadInputError(f"code_dir does not exist: {code_dir!r}")
        if resolved_code in sys.path:
            sys.path.remove(resolved_code)
        sys.path.insert(0, resolved_code)


def _load_handler(module_spec: str, op: str) -> tuple[Any, Any]:
    """Import ``module_spec`` (``pkg.mod`` or ``pkg.mod:attr``) and resolve handler for ``op``."""
    mod_name, sep, attr_name = module_spec.partition(":")
    if not mod_name:
        raise FatalError(f"invalid module spec: {module_spec!r}")
    mod = importlib.import_module(mod_name)
    if sep:
        target = getattr(mod, attr_name, None)
        if target is None:
            raise FatalError(f"module {mod_name!r} has no attribute {attr_name!r}")
        handler = target() if isinstance(target, type) else target
        if not callable(handler):
            raise FatalError(f"{module_spec!r} is not callable")
        return mod, handler

    handlers = getattr(mod, "HANDLERS", None)
    if isinstance(handlers, Mapping):
        if op not in handlers:
            raise BadInputError(f"op {op!r} is not registered in {mod_name}.HANDLERS")
        entry = handlers[op]
        handler = entry() if isinstance(entry, type) else entry
        if not callable(handler):
            raise FatalError(f"handler for op {op!r} in {mod_name!r} is not callable")
        return mod, handler

    factory = getattr(mod, "get_handler", None)
    if callable(factory):
        handler = factory(op)
        if not callable(handler):
            raise FatalError(f"{mod_name}.get_handler({op!r}) returned non-callable")
        return mod, handler

    handle = getattr(mod, "handle", None)
    if callable(handle):
        return mod, handle

    raise FatalError(f"module {mod_name!r} defines none of HANDLERS, get_handler, or handle")


def _probe_telemetry(handler: Any, mod: Any) -> dict[str, Any]:
    """Collect optional GPU/VRAM telemetry without forcing a heavy torch import."""
    telemetry: dict[str, Any] = {}

    for obj in (handler, mod):
        if obj is None:
            continue
        gpu_fn = getattr(obj, "gpu_reading", None)
        if callable(gpu_fn):
            with Contained() as box:
                reading = gpu_fn()
            if box.error is None and isinstance(reading, tuple) and len(reading) == 2:
                gpu_name, free_mb = reading
                if (
                    isinstance(gpu_name, str)
                    and isinstance(free_mb, int)
                    and not isinstance(free_mb, bool)
                    and free_mb >= 0
                ):
                    telemetry["gpu"] = gpu_name
                    telemetry["vram_free_mb"] = free_mb
                    break

    for obj in (handler, mod):
        if obj is None:
            continue
        used_fn = getattr(obj, "vram_used_mb", None)
        if callable(used_fn):
            with Contained() as box:
                used = used_fn()
            if (
                box.error is None
                and isinstance(used, int)
                and not isinstance(used, bool)
                and used >= 0
            ):
                telemetry["vram_used_mb"] = used
                break

    # Only query torch if the handler itself already imported it.
    if "gpu" not in telemetry and "torch" in sys.modules:
        with Contained():
            torch = sys.modules["torch"]
            if torch.cuda.is_available():
                free_bytes, _total = torch.cuda.mem_get_info()
                telemetry["gpu"] = str(torch.cuda.get_device_name(0))
                telemetry["vram_free_mb"] = int(free_bytes // (1024 * 1024))
                if "vram_used_mb" not in telemetry:
                    telemetry["vram_used_mb"] = int(torch.cuda.memory_reserved() // (1024 * 1024))

    return telemetry


def _close_quietly(handler: Any, mod: Any) -> None:
    for obj in (handler, mod):
        close_fn = getattr(obj, "close", None)
        if callable(close_fn):
            with Contained():
                close_fn()


def _invoke_once(handler: Any, request: InvokeRequest) -> InvokeResponse:
    outputs_abs = request.outputs_path
    outputs_abs.mkdir(parents=True, exist_ok=True)
    result = handler(request)
    if isinstance(result, InvokeResponse):
        response = result
    elif isinstance(result, dict):
        response = InvokeResponse.from_dict(result)
    else:
        raise FatalError(f"handler returned unsupported type: {type(result).__name__}")
    # Validate outputs/metrics/meta and ensure string output paths resolve inside outputs_path.
    response.to_dict()
    for name, target in response.outputs.items():
        if isinstance(target, str):
            resolved = safe_join(request.workdir, target)
            if outputs_abs not in resolved.parents:
                raise FatalError(f"output {name!r} escapes outputs_dir: {target!r}")
    return response


def _write_response_file(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    os.replace(tmp, path)


def _run_oneshot(args: argparse.Namespace) -> int:
    response_path = Path(args.response_file)
    mod: Any = None
    handler: Any = None
    response: InvokeResponse | None = None
    try:
        with Contained() as box:
            raw_bytes = sys.stdin.buffer.read()
            raw = json.loads(raw_bytes.decode("utf-8"))
            request = InvokeRequest.from_dict(raw)
            if request.dirty and not args.code_dir:
                raise BadInputError("dirty execution requires --code-dir")
            if not request.dirty and args.code_dir:
                raise BadInputError("clean execution refuses --code-dir")
            _configure_sys_path(args.code_dir, args.module_path)
            mod, handler = _load_handler(args.module, request.op)
            response = _invoke_once(handler, request)

        if box.error is None and response is not None:
            payload: dict[str, Any] = {
                "ok": True,
                "response": response.to_dict(),
                "telemetry": _probe_telemetry(handler, mod),
                "pid": os.getpid(),
            }
        else:
            err: InvokeError = classify_exception(box.error or FatalError("empty response"))
            payload = {
                "ok": False,
                "error_class": err.error_class,
                "message": err.message,
                "telemetry": _probe_telemetry(handler, mod),
                "pid": os.getpid(),
            }
    finally:
        _close_quietly(handler, mod)

    _write_response_file(response_path, payload)
    return 0


def _detach_protocol_stdout() -> tuple[IO[bytes], IO[bytes]]:
    """Detach fd 1 into a private binary stream and redirect stdout to stderr so user
    ``print()`` or C-level writes never corrupt the framed JSON channel."""
    proto_fd = os.dup(1)
    try:
        os.dup2(2, 1)
    except OSError:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, 1)
        finally:
            os.close(devnull)
    sys.stdout = sys.stderr
    return sys.stdin.buffer, os.fdopen(proto_fd, "wb", buffering=0)


def _run_warm(args: argparse.Namespace) -> int:
    if args.code_dir:
        raise SystemExit("warm workers never accept --code-dir")
    if not args.op:
        raise SystemExit("warm worker requires --op")

    signal.signal(signal.SIGINT, signal.SIG_IGN)
    proto_in, proto_out = _detach_protocol_stdout()
    _configure_sys_path(None, args.module_path)

    op: str = args.op
    mod: Any = None
    handler: Any = None

    try:
        while True:
            msg = read_frame(proto_in)
            if msg is None:
                break
            cmd = msg.get("cmd")
            if cmd == "stop":
                write_frame(proto_out, {"ok": True, "pid": os.getpid()})
                break
            if cmd != "invoke":
                write_frame(
                    proto_out,
                    {
                        "ok": False,
                        "error_class": "bad_input",
                        "message": f"unknown warm command: {cmd!r}",
                        "pid": os.getpid(),
                    },
                )
                continue

            should_exit = False
            response: InvokeResponse | None = None
            with Contained() as box:
                request = InvokeRequest.from_dict(msg.get("request"))
                if request.dirty:
                    raise FatalError("dirty invocation must never run in a warm worker")
                if request.op != op:
                    raise BadInputError(
                        f"warm worker for op {op!r} received request for {request.op!r}"
                    )
                if handler is None:
                    mod, handler = _load_handler(args.module, op)
                response = _invoke_once(handler, request)

            if box.error is None and response is not None:
                reply: dict[str, Any] = {
                    "ok": True,
                    "response": response.to_dict(),
                    "telemetry": _probe_telemetry(handler, mod),
                    "pid": os.getpid(),
                }
            else:
                err = classify_exception(box.error or FatalError("empty response"))
                should_exit = err.error_class in _ENDS_WARM
                reply = {
                    "ok": False,
                    "error_class": err.error_class,
                    "message": err.message,
                    "telemetry": _probe_telemetry(handler, mod),
                    "pid": os.getpid(),
                }
            write_frame(proto_out, reply)
            if should_exit:
                os._exit(_FATAL_EXIT)
    finally:
        _close_quietly(handler, mod)
        proto_out.close()

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dispatch-compute-py-worker", allow_abbrev=False)
    parser.add_argument("--module", required=True)
    parser.add_argument("--response-file")
    parser.add_argument("--code-dir")
    parser.add_argument("--module-path", action="append", default=[])
    parser.add_argument("--warm", action="store_true")
    parser.add_argument("--op")
    args = parser.parse_args(argv)
    if args.warm:
        return _run_warm(args)
    if not args.response_file:
        raise SystemExit("--response-file is required in one-shot mode")
    return _run_oneshot(args)


if __name__ == "__main__":
    sys.exit(main())
