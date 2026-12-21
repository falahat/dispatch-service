"""Default thin isolated subprocess executor.

Every invocation runs in a fresh child process:

* Clean jobs (``dirty=False``) spawn ``python -I -m dispatch_compute_py._worker`` with
  ``PYTHONPATH`` stripped and ``PYTHONNOUSERSITE=1``.
* Dirty jobs (``dirty=True``) strictly resolve ``inputs["work_code"]`` inside
  ``workdir`` (never falling back to ``/app/src``), set ``PYTHONPATH=<code_dir>`` and
  ``PYTHONNOUSERSITE=1``, and spawn ``python -I -m dispatch_compute_py._worker`` with
  ``--code-dir <code_dir>`` so the runtime bootstraps cleanly before the dirty overlay is
  prepended to ``sys.path``.
"""

from __future__ import annotations

import contextlib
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

from .protocol import (
    BadInputError,
    FatalError,
    HealthStatus,
    InvokeError,
    InvokeRequest,
    InvokeResponse,
    OomError,
    TimeoutError_,
)

_MAX_RESPONSE_BYTES = 16 << 20  # 16 MiB cap on worker JSON response file


def build_worker_env(*, dirty: bool, code_dir: Path | None) -> dict[str, str]:
    """Construct a sanitized subprocess environment.

    Strips ambient Python injection variables (``PYTHONPATH``, ``PYTHONSTARTUP``,
    ``PYTHONINSPECT``), forces ``PYTHONNOUSERSITE=1``, and for ``dirty=True`` exposes
    ONLY ``PYTHONPATH=<code_dir>``.
    """
    env = dict(os.environ)
    for var in ("PYTHONPATH", "PYTHONSTARTUP", "PYTHONINSPECT"):
        env.pop(var, None)
    env["PYTHONNOUSERSITE"] = "1"
    if dirty:
        if code_dir is None:
            raise BadInputError("dirty execution requires code_dir")
        env["PYTHONPATH"] = str(code_dir)
    return env


def kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a worker subprocess and (on POSIX) its entire process group."""
    if proc.poll() is not None:
        return
    if sys.platform != "win32":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def default_op_label(module: str, ops: Sequence[str]) -> str:
    if ops:
        return ",".join(sorted(set(ops)))
    base = module.partition(":")[0].rsplit(".", 1)[-1]
    return base or "default"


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

        code_dir: Path | None = None
        if request.dirty:
            code_dir = request.resolve_work_code()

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
            ]
            if code_dir is not None:
                cmd.extend(["--code-dir", str(code_dir)])
            for mp in self._module_paths:
                cmd.extend(["--module-path", mp])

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
                    try:
                        proc.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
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
                err_tail = stderr.decode("utf-8", "replace").strip()[-1024:]
                return self._raise_crash(proc.returncode, err_tail)

            return self._decode_worker_payload(response_file)

    def _decode_worker_payload(self, response_file: Path) -> InvokeResponse:
        if response_file.is_symlink():
            raise FatalError("worker response file must not be a symlink")
        try:
            st = response_file.lstat()
        except OSError as exc:
            raise FatalError(f"cannot stat worker response: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise FatalError("worker response must be a regular file")
        if st.st_size > _MAX_RESPONSE_BYTES:
            raise FatalError(f"worker response exceeds {_MAX_RESPONSE_BYTES} bytes")
        try:
            with response_file.open("rb") as fh:
                raw_bytes = fh.read(_MAX_RESPONSE_BYTES + 1)
        except OSError as exc:
            raise FatalError(f"unreadable worker response: {exc}") from exc
        if len(raw_bytes) > _MAX_RESPONSE_BYTES:
            raise FatalError(f"worker response exceeds {_MAX_RESPONSE_BYTES} bytes")
        try:
            doc: Any = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FatalError(f"unreadable worker response: {exc}") from exc
        if not isinstance(doc, dict):
            raise FatalError("worker response is not a JSON object")

        self._record_telemetry(doc.get("telemetry"))

        if doc.get("ok") is True:
            return InvokeResponse.from_dict(doc.get("response"))

        err_class = doc.get("error_class")
        message = str(doc.get("message") or "worker failed")
        if not isinstance(err_class, str):
            raise FatalError(message)
        raise InvokeError(message, error_class=err_class)

    def _record_telemetry(self, telemetry: Any) -> None:
        if not isinstance(telemetry, dict):
            return
        gpu = telemetry.get("gpu")
        free_mb = telemetry.get("vram_free_mb")
        if isinstance(gpu, str) and isinstance(free_mb, int) and not isinstance(free_mb, bool):
            with self._telemetry_lock:
                self._gpu = gpu
                self._vram_free_mb = free_mb

    @staticmethod
    def _raise_crash(returncode: int, stderr_tail: str) -> InvokeResponse:
        lower = stderr_tail.lower()
        if returncode in (-9, 137) or "out of memory" in lower or "alloc_failed" in lower:
            raise OomError(f"worker terminated (exit {returncode}): {stderr_tail}")
        raise FatalError(f"worker exited unexpectedly with code {returncode}: {stderr_tail}")

    def close(self) -> None:
        pass
