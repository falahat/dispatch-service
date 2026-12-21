"""Default thin isolated subprocess executor."""

from __future__ import annotations

import contextlib
import errno
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ._worker import decode_reply, parse_gpu_telemetry
from .protocol import (
    BadInputError,
    FatalError,
    HealthStatus,
    InvokeRequest,
    InvokeResponse,
    OomError,
    TimeoutError_,
)

_MAX_RESPONSE_BYTES = 16 << 20


def build_worker_env(*, dirty: bool, code_dir: Path | None) -> dict[str, str]:
    """Sanitized worker environment: strips ambient Python hooks; dirty exposes ONLY code_dir."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PYTHONPATH", "PYTHONSTARTUP", "PYTHONINSPECT")
    }
    env["PYTHONNOUSERSITE"] = "1"
    if dirty:
        if code_dir is None:
            raise BadInputError("dirty execution requires code_dir")
        env["PYTHONPATH"] = str(code_dir)
    return env


def kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    if sys.platform != "win32":
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
            return
    with contextlib.suppress(OSError):
        proc.kill()


def default_op_label(module: str, ops: Sequence[str]) -> str:
    return (
        ",".join(sorted(set(ops)))
        if ops
        else (module.partition(":")[0].rsplit(".", 1)[-1] or "default")
    )


def _read_regular_nofollow(path: Path, max_bytes: int) -> bytes:
    """TOCTOU-free regular-file read refusing symlinks via ``O_NOFOLLOW`` + ``fstat``."""
    if path.is_symlink():
        raise FatalError("worker response file must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FatalError("worker response file must not be a symlink") from exc
        raise FatalError(f"cannot open worker response: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FatalError("worker response must be a regular file")
        if st.st_size > max_bytes:
            raise FatalError(f"worker response exceeds {max_bytes} bytes")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        raise FatalError(f"worker response exceeds {max_bytes} bytes")
    return raw


class SubprocessRunner:
    """Per-job isolated subprocess executor implementing :class:`Executor`."""

    def __init__(
        self,
        module: str,
        *,
        ops: Sequence[str] = (),
        op_version: int = 1,
        module_paths: Sequence[str | Path] = (),
        python_executable: str | None = None,
    ) -> None:
        if not module:
            raise ValueError("module must be non-empty")
        self._module = module
        self._ops = frozenset(ops)
        self._op_label = default_op_label(module, ops)
        self._op_version = op_version
        self._module_paths = tuple(str(Path(p).resolve()) for p in module_paths)
        self._python = python_executable or sys.executable
        self._telemetry_lock = threading.Lock()
        self._gpu: str | None = None
        self._vram_free_mb: int | None = None

    def health(self) -> HealthStatus:
        with self._telemetry_lock:
            return HealthStatus(
                ready=True,
                op=self._op_label,
                op_version=self._op_version,
                gpu=self._gpu,
                vram_free_mb=self._vram_free_mb,
            )

    def execute(self, request: InvokeRequest) -> InvokeResponse:
        if self._ops and request.op not in self._ops:
            raise BadInputError(f"op {request.op!r} is not served by this compute container")
        remaining = request.remaining_seconds()
        if remaining is not None and remaining <= 0:
            raise TimeoutError_("deadline already passed")

        code_dir = request.resolve_work_code() if request.dirty else None
        env = build_worker_env(dirty=request.dirty, code_dir=code_dir)

        with tempfile.TemporaryDirectory(prefix="dcp-job-") as tmp_dir:
            response_file = Path(tmp_dir) / "response.json"
            cmd = [
                self._python,
                "-I",
                "-m",
                "dispatch_compute_py._worker",
                "--module",
                self._module,
                "--response-file",
                str(response_file),
                *(["--code-dir", str(code_dir)] if code_dir is not None else []),
                *[arg for mp in self._module_paths for arg in ("--module-path", mp)],
            ]
            req_bytes = json.dumps(request.to_dict(), separators=(",", ":")).encode("utf-8")
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                cwd=request.workdir,
                start_new_session=(os.name != "nt"),
            )
            try:
                try:
                    _stdout, stderr = proc.communicate(input=req_bytes, timeout=remaining)
                except subprocess.TimeoutExpired:
                    kill_process_tree(proc)
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.communicate(timeout=5)
                    raise TimeoutError_("invocation exceeded deadline_ts") from None
            finally:
                if proc.poll() is None:
                    kill_process_tree(proc)
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=2)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        with contextlib.suppress(OSError):
                            stream.close()

            if not response_file.is_symlink() and not response_file.exists():
                tail = stderr.decode("utf-8", "replace").strip()[-1024:]
                lower = tail.lower()
                if (
                    proc.returncode in (-9, 137)
                    or "out of memory" in lower
                    or "alloc_failed" in lower
                ):
                    raise OomError(f"worker terminated (exit {proc.returncode}): {tail}")
                raise FatalError(f"worker exited unexpectedly with code {proc.returncode}: {tail}")

            return self._decode_worker_payload(response_file, request=request)

    def _decode_worker_payload(
        self, response_file: Path, *, request: InvokeRequest | None = None
    ) -> InvokeResponse:
        raw_bytes = _read_regular_nofollow(response_file, _MAX_RESPONSE_BYTES)
        try:
            doc: Any = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FatalError(f"unreadable worker response: {exc}") from exc
        return decode_reply(doc, request=request, on_telemetry=self._record_telemetry)

    def _record_telemetry(self, telemetry: dict[str, Any]) -> None:
        gpu, free_mb, _used = parse_gpu_telemetry(telemetry)
        if gpu is not None and free_mb is not None:
            with self._telemetry_lock:
                self._gpu, self._vram_free_mb = gpu, free_mb

    def close(self) -> None:
        pass
