"""Isolated worker subprocess entry point and shared reply-envelope codec."""

from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import os
import signal
import struct
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import IO, Any

from .protocol import (
    ERROR_CLASSES,
    BadInputError,
    FatalError,
    InvokeError,
    InvokeRequest,
    InvokeResponse,
    classify_exception,
)

_MAX_FRAME_BYTES = 16 << 20
_FATAL_EXIT = 3
_ENDS_WARM = frozenset({"oom", "fatal"})


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def parse_gpu_telemetry(telemetry: dict[str, Any]) -> tuple[str | None, int | None, int | None]:
    gpu = telemetry.get("gpu")
    free_mb = telemetry.get("vram_free_mb")
    used_mb = telemetry.get("vram_used_mb")
    return (
        gpu if isinstance(gpu, str) else None,
        free_mb if _is_nonneg_int(free_mb) else None,
        used_mb if _is_nonneg_int(used_mb) else None,
    )


def write_frame(stream: IO[bytes], payload: dict[str, Any]) -> None:
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(data) > _MAX_FRAME_BYTES:
        raise FatalError(f"worker frame too large: {len(data)} bytes")
    stream.write(struct.pack(">I", len(data)) + data)
    stream.flush()


def read_frame(stream: IO[bytes]) -> dict[str, Any] | None:
    def _read_exact(n: int) -> bytes:
        chunks: list[bytes] = []
        rem = n
        while rem > 0 and (chunk := stream.read(rem)):
            chunks.append(chunk)
            rem -= len(chunk)
        return b"".join(chunks)

    prefix = _read_exact(4)
    if not prefix:
        return None
    (size,) = struct.unpack(">I", prefix)
    if size == 0 or size > _MAX_FRAME_BYTES:
        raise FatalError(f"invalid worker frame size: {size}")
    body = _read_exact(size)
    if len(body) != size:
        raise FatalError("truncated worker frame")
    doc = json.loads(body.decode("utf-8"))
    if not isinstance(doc, dict):
        raise FatalError("worker frame is not a JSON object")
    return doc


def encode_reply(
    *,
    response: InvokeResponse | None = None,
    error: InvokeError | None = None,
    telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the single shared worker reply envelope for one-shot and warm workers."""
    base: dict[str, Any] = {"telemetry": telemetry or {}, "pid": os.getpid()}
    if response is not None:
        return {"ok": True, "response": response.to_dict(), **base}
    err = error or FatalError("empty worker reply")
    return {"ok": False, "error_class": err.error_class, "message": err.message, **base}


def decode_reply(
    doc: Any,
    *,
    request: InvokeRequest | None = None,
    on_telemetry: Callable[[dict[str, Any]], None] | None = None,
) -> InvokeResponse:
    """Decode and validate the shared worker reply envelope."""
    if not isinstance(doc, dict):
        raise FatalError("worker response is not a JSON object")
    if on_telemetry is not None and isinstance(doc.get("telemetry"), dict):
        on_telemetry(doc["telemetry"])
    if doc.get("ok") is True:
        response = InvokeResponse.from_dict(doc.get("response"))
        if request is not None:
            response.validate_for_request(request)
        return response
    err_class = doc.get("error_class")
    message = str(doc.get("message") or "worker failed")
    if not isinstance(err_class, str) or err_class not in ERROR_CLASSES:
        raise FatalError(message)
    raise InvokeError(message, error_class=err_class)


def _configure_sys_path(code_dir: str | None, module_paths: list[str]) -> None:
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
    mod_name, sep, attr_name = module_spec.partition(":")
    if not mod_name:
        raise FatalError(f"invalid module spec: {module_spec!r}")
    mod = importlib.import_module(mod_name)
    if sep:
        target = getattr(mod, attr_name, None)
        if target is None:
            raise FatalError(f"module {mod_name!r} has no attribute {attr_name!r}")
        handler = target() if isinstance(target, type) else target
    elif isinstance(handlers := getattr(mod, "HANDLERS", None), Mapping):
        if op not in handlers:
            raise BadInputError(f"op {op!r} is not registered in {mod_name}.HANDLERS")
        entry = handlers[op]
        handler = entry() if isinstance(entry, type) else entry
    elif callable(factory := getattr(mod, "get_handler", None)):
        handler = factory(op)
    elif callable(handle := getattr(mod, "handle", None)):
        handler = handle
    else:
        raise FatalError(f"module {mod_name!r} defines none of HANDLERS, get_handler, or handle")
    if not callable(handler):
        raise FatalError(f"resolved handler for {module_spec!r} ({op!r}) is not callable")
    return mod, handler


def _probe_telemetry(handler: Any, mod: Any) -> dict[str, Any]:
    """Collect optional GPU/VRAM telemetry without forcing a heavy torch import."""
    telemetry: dict[str, Any] = {}
    for obj in (handler, mod):
        if "gpu" not in telemetry and callable(gpu_fn := getattr(obj, "gpu_reading", None)):
            with contextlib.suppress(Exception):
                reading = gpu_fn()
                if (
                    isinstance(reading, tuple)
                    and len(reading) == 2
                    and isinstance(reading[0], str)
                    and _is_nonneg_int(reading[1])
                ):
                    telemetry["gpu"], telemetry["vram_free_mb"] = reading
        if "vram_used_mb" not in telemetry and callable(
            used_fn := getattr(obj, "vram_used_mb", None)
        ):
            with contextlib.suppress(Exception):
                if _is_nonneg_int(used := used_fn()):
                    telemetry["vram_used_mb"] = used

    if "gpu" not in telemetry and "torch" in sys.modules:
        with contextlib.suppress(Exception):
            torch = sys.modules["torch"]
            if torch.cuda.is_available():
                free_bytes, _total = torch.cuda.mem_get_info()
                telemetry["gpu"] = str(torch.cuda.get_device_name(0))
                telemetry["vram_free_mb"] = int(free_bytes // (1024 * 1024))
                telemetry.setdefault(
                    "vram_used_mb", int(torch.cuda.memory_reserved() // (1024 * 1024))
                )
    return telemetry


def _close_quietly(handler: Any, mod: Any) -> None:
    for obj in (handler, mod):
        if callable(close_fn := getattr(obj, "close", None)):
            with contextlib.suppress(Exception):
                close_fn()


def _invoke_once(handler: Any, request: InvokeRequest) -> InvokeResponse:
    request.outputs_path.mkdir(parents=True, exist_ok=True)
    result = handler(request)
    response = (
        result
        if isinstance(result, InvokeResponse)
        else InvokeResponse.from_dict(result) if isinstance(result, dict) else None
    )
    if response is None:
        raise FatalError(f"handler returned unsupported type: {type(result).__name__}")
    response.validate_for_request(request)
    return response


def _run_oneshot(args: argparse.Namespace) -> int:
    response_path = Path(args.response_file)
    mod: Any = None
    handler: Any = None
    try:
        try:
            request = InvokeRequest.from_dict(json.loads(sys.stdin.buffer.read().decode("utf-8")))
            if request.dirty != bool(args.code_dir):
                raise BadInputError("dirty flag and --code-dir must match")
            _configure_sys_path(args.code_dir, args.module_path)
            mod, handler = _load_handler(args.module, request.op)
            payload = encode_reply(
                response=_invoke_once(handler, request), telemetry=_probe_telemetry(handler, mod)
            )
        except Exception as exc:
            payload = encode_reply(
                error=classify_exception(exc), telemetry=_probe_telemetry(handler, mod)
            )
    finally:
        _close_quietly(handler, mod)

    tmp = response_path.with_suffix(".tmp")
    tmp.write_bytes(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    os.replace(tmp, response_path)
    return 0


def _detach_protocol_stdout() -> tuple[IO[bytes], IO[bytes]]:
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
    if args.code_dir or not args.op:
        raise SystemExit("warm worker requires --op and refuses --code-dir")

    signal.signal(signal.SIGINT, signal.SIG_IGN)
    proto_in, proto_out = _detach_protocol_stdout()
    _configure_sys_path(None, args.module_path)
    op: str = args.op
    mod: Any = None
    handler: Any = None
    try:
        while (msg := read_frame(proto_in)) is not None:
            cmd = msg.get("cmd")
            if cmd == "stop":
                write_frame(proto_out, {"ok": True, "pid": os.getpid()})
                break
            if cmd != "invoke":
                write_frame(
                    proto_out, encode_reply(error=BadInputError(f"unknown warm command: {cmd!r}"))
                )
                continue
            should_exit = False
            try:
                request = InvokeRequest.from_dict(msg.get("request"))
                if request.dirty:
                    raise FatalError("dirty invocation must never run in a warm worker")
                if request.op != op:
                    raise BadInputError(f"warm worker for {op!r} received {request.op!r}")
                if handler is None:
                    mod, handler = _load_handler(args.module, op)
                reply = encode_reply(
                    response=_invoke_once(handler, request),
                    telemetry=_probe_telemetry(handler, mod),
                )
            except Exception as exc:
                err = classify_exception(exc)
                should_exit = err.error_class in _ENDS_WARM
                reply = encode_reply(error=err, telemetry=_probe_telemetry(handler, mod))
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
