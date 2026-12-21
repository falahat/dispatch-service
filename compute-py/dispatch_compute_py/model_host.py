"""Opt-in per-op warm worker pool (``ModelHost``)."""

from __future__ import annotations

import atexit
import contextlib
import os
import queue
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ._worker import decode_reply, parse_gpu_telemetry, read_frame, write_frame
from .protocol import (
    BadInputError,
    FatalError,
    HealthStatus,
    InvokeError,
    InvokeRequest,
    InvokeResponse,
    TimeoutError_,
)
from .runner import SubprocessRunner, build_worker_env, default_op_label, kill_process_tree

_ENDS_WORKER = frozenset({"oom", "fatal", "timeout"})
_STOP_TIMEOUT_S = 5.0
_STDERR_RING_BYTES = 64 * 1024


class _WarmWorker:
    """Handle to one long-lived warm worker subprocess for a single op."""

    def __init__(
        self, module: str, op: str, *, module_paths: tuple[str, ...], python_executable: str
    ) -> None:
        self.op = op
        self._state_lock = threading.Lock()
        self._last_used = time.monotonic()
        self._gpu: str | None = None
        self._vram_free_mb: int | None = None
        self._vram_used_mb: int | None = None
        self._stopped = False
        self._stderr_lock = threading.Lock()
        self._stderr_buf = bytearray()

        cmd = [
            python_executable,
            "-I",
            "-m",
            "dispatch_compute_py._worker",
            "--warm",
            "--module",
            module,
            "--op",
            op,
            *[arg for mp in module_paths for arg in ("--module-path", mp)],
        ]
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=build_worker_env(dirty=False, code_dir=None),
            start_new_session=(os.name != "nt"),
        )
        assert self._proc.stdin and self._proc.stdout and self._proc.stderr
        self._stdin, self._stdout, self._stderr = (
            self._proc.stdin,
            self._proc.stdout,
            self._proc.stderr,
        )
        self._replies: queue.Queue[dict[str, Any] | Exception | None] = queue.Queue()
        self._reader = threading.Thread(
            target=self._read_loop, name=f"warm-reader-{op}", daemon=True
        )
        self._stderr_drainer = threading.Thread(
            target=self._drain_stderr, name=f"warm-stderr-{op}", daemon=True
        )
        self._reader.start()
        self._stderr_drainer.start()

    @property
    def pid(self) -> int:
        return self._proc.pid

    @property
    def alive(self) -> bool:
        with self._state_lock:
            return not self._stopped and self._proc.poll() is None

    @property
    def last_used(self) -> float:
        with self._state_lock:
            return self._last_used

    def telemetry_snapshot(self) -> tuple[str | None, int | None, int | None]:
        with self._state_lock:
            return self._gpu, self._vram_free_mb, self._vram_used_mb

    def _drain_stderr(self) -> None:
        with contextlib.suppress(Exception):
            while chunk := self._stderr.read(8192):
                with self._stderr_lock:
                    self._stderr_buf.extend(chunk)
                    if len(self._stderr_buf) > _STDERR_RING_BYTES:
                        del self._stderr_buf[: len(self._stderr_buf) - _STDERR_RING_BYTES]

    def _read_loop(self) -> None:
        try:
            while True:
                frame = read_frame(self._stdout)
                self._replies.put(frame)
                if frame is None:
                    return
        except Exception as exc:
            self._replies.put(exc)

    def invoke(self, request: InvokeRequest) -> InvokeResponse:
        remaining = request.remaining_seconds()
        if remaining is not None and remaining <= 0:
            raise TimeoutError_("deadline already passed")
        try:
            write_frame(self._stdin, {"cmd": "invoke", "request": request.to_dict()})
        except OSError as exc:
            raise FatalError(f"warm worker pipe write failed: {exc}") from exc
        try:
            item = self._replies.get(timeout=remaining)
        except queue.Empty:
            self.stop(force=True)
            raise TimeoutError_("invocation exceeded deadline_ts") from None

        with self._state_lock:
            self._last_used = time.monotonic()

        if item is None:
            self._proc.poll()
            self._stderr_drainer.join(timeout=0.5)
            with self._stderr_lock:
                tail = bytes(self._stderr_buf[-1024:]).decode("utf-8", "replace").strip()
            suffix = f": {tail}" if tail else ""
            raise FatalError(
                f"warm worker for {self.op!r} exited (code {self._proc.returncode}){suffix}"
            )
        if isinstance(item, Exception):
            raise FatalError(f"warm worker protocol error: {item}") from item
        return decode_reply(item, request=request, on_telemetry=self._update_telemetry)

    def _update_telemetry(self, telemetry: dict[str, Any]) -> None:
        gpu, free_mb, used_mb = parse_gpu_telemetry(telemetry)
        with self._state_lock:
            if gpu is not None:
                self._gpu = gpu
            if free_mb is not None:
                self._vram_free_mb = free_mb
            if used_mb is not None:
                self._vram_used_mb = used_mb

    def stop(self, *, force: bool = False) -> None:
        with self._state_lock:
            if self._stopped:
                return
            self._stopped = True
        if force:
            kill_process_tree(self._proc)
        elif self._proc.poll() is None:
            with contextlib.suppress(OSError):
                write_frame(self._stdin, {"cmd": "stop"})
        try:
            self._proc.wait(timeout=_STOP_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            kill_process_tree(self._proc)
            with contextlib.suppress(subprocess.TimeoutExpired):
                self._proc.wait(timeout=2.0)

        with contextlib.suppress(OSError):
            self._stdin.close()
        for thread, stream in ((self._reader, self._stdout), (self._stderr_drainer, self._stderr)):
            thread.join(timeout=1.0)
            if not thread.is_alive():
                with contextlib.suppress(OSError):
                    stream.close()


class ModelHost:
    """Per-op warm worker pool with LRU eviction, idle VRAM reaping, and dirty bypass."""

    def __init__(
        self,
        module: str,
        *,
        ops: Sequence[str] = (),
        op_version: int = 1,
        max_warm_ops: int = 1,
        idle_evict_s: float = 120.0,
        reap_interval_s: float | None = None,
        fallback_runner: SubprocessRunner | None = None,
        module_paths: Sequence[str | Path] = (),
        python_executable: str | None = None,
    ) -> None:
        if not module or max_warm_ops < 1 or idle_evict_s <= 0:
            raise ValueError("module must be non-empty, max_warm_ops >= 1, and idle_evict_s > 0")
        self._module = module
        self._ops = frozenset(ops)
        self._op_label = default_op_label(module, ops)
        self._op_version = op_version
        self._max_warm_ops = max_warm_ops
        self._idle_evict_s = idle_evict_s
        self._reap_interval_s = (
            reap_interval_s
            if reap_interval_s is not None
            else min(1.0, max(0.05, idle_evict_s / 4))
        )
        self._module_paths = tuple(str(Path(p).resolve()) for p in module_paths)
        self._python = python_executable or sys.executable
        self._fallback = fallback_runner or SubprocessRunner(
            module,
            ops=ops,
            op_version=op_version,
            module_paths=module_paths,
            python_executable=python_executable,
        )

        self._exec_lock = threading.Lock()
        self._lock = threading.Lock()
        self._workers: OrderedDict[str, _WarmWorker] = OrderedDict()
        self._active_op: str | None = None
        self._evict_gen = 0
        self._gpu: str | None = None
        self._vram_free_mb: int | None = None
        self._saw_vram = False
        self._closed = False

        self._stop_reaper = threading.Event()
        self._reaper = threading.Thread(
            target=self._reap_loop, name="model-host-reaper", daemon=True
        )
        self._reaper.start()
        atexit.register(self.close)

    def warm_ops(self) -> list[str]:
        with self._lock:
            return [op for op, w in self._workers.items() if w.alive]

    def worker_pid(self, op: str) -> int | None:
        with self._lock:
            w = self._workers.get(op)
            return w.pid if w is not None and w.alive else None

    def health(self) -> HealthStatus:
        with self._lock:
            reclaimable_total = 0
            any_used = False
            gpu, free_mb = self._gpu, self._vram_free_mb
            for worker in self._workers.values():
                if not worker.alive:
                    continue
                w_gpu, w_free, w_used = worker.telemetry_snapshot()
                gpu = w_gpu if w_gpu is not None else gpu
                free_mb = w_free if w_free is not None else free_mb
                if w_used is not None:
                    reclaimable_total += w_used
                    any_used = True
            reclaimable = (
                reclaimable_total
                if any_used
                else (0 if self._saw_vram or gpu is not None else None)
            )
            return HealthStatus(
                ready=not self._closed,
                op=self._op_label,
                op_version=self._op_version,
                gpu=gpu,
                vram_free_mb=free_mb,
                vram_reclaimable_mb=reclaimable,
            )

    def execute(self, request: InvokeRequest) -> InvokeResponse:
        if self._ops and request.op not in self._ops:
            raise BadInputError(f"op {request.op!r} is not served by this compute container")
        with self._exec_lock:
            if request.dirty:
                self.evict_all()
                return self._fallback.execute(request)
            worker = self._acquire_worker(request.op)
            try:
                response = worker.invoke(request)
                self._sync_telemetry(worker)
                return response
            except InvokeError as exc:
                self._sync_telemetry(worker)
                if exc.error_class in _ENDS_WORKER or not worker.alive:
                    self._evict_worker(request.op, worker)
                raise
            except BaseException:
                self._evict_worker(request.op, worker)
                raise
            finally:
                with self._lock:
                    if self._active_op == request.op:
                        self._active_op = None

    def _acquire_worker(self, op: str) -> _WarmWorker:
        to_stop: list[_WarmWorker] = []
        with self._lock:
            if self._closed:
                raise FatalError("model host is closed")
            existing = self._workers.get(op)
            if existing is not None:
                if existing.alive:
                    self._workers.move_to_end(op)
                    self._active_op = op
                    return existing
                to_stop.append(self._workers.pop(op))
            while len(self._workers) >= self._max_warm_ops:
                to_stop.append(self._workers.popitem(last=False)[1])
            self._active_op = op
            spawn_gen = self._evict_gen

        for dead in to_stop:
            dead.stop()
        try:
            worker = _WarmWorker(
                self._module, op, module_paths=self._module_paths, python_executable=self._python
            )
        except BaseException:
            with self._lock:
                if self._active_op == op:
                    self._active_op = None
            raise

        stale = False
        with self._lock:
            if self._closed or self._evict_gen != spawn_gen:
                if self._active_op == op:
                    self._active_op = None
                stale = True
            else:
                self._workers[op] = worker
        if stale:
            worker.stop(force=True)
            raise FatalError("model host evicted or closed during worker startup")
        return worker

    def _sync_telemetry(self, worker: _WarmWorker) -> None:
        w_gpu, w_free, w_used = worker.telemetry_snapshot()
        with self._lock:
            if w_gpu is not None:
                self._gpu = w_gpu
            if w_free is not None:
                self._vram_free_mb = w_free
            if w_used is not None:
                self._saw_vram = True

    def _evict_worker(self, op: str, worker: _WarmWorker) -> None:
        with self._lock:
            if self._workers.get(op) is worker:
                self._workers.pop(op, None)
        worker.stop(force=not worker.alive)

    def _reap_loop(self) -> None:
        while not self._stop_reaper.wait(self._reap_interval_s):
            self.reap_idle()

    def reap_idle(self) -> list[str]:
        now = time.monotonic()
        expired: list[tuple[str, _WarmWorker]] = []
        with self._lock:
            for op, w in list(self._workers.items()):
                if op != self._active_op and (
                    not w.alive or (now - w.last_used) >= self._idle_evict_s
                ):
                    expired.append((op, self._workers.pop(op)))
        for _op, w in expired:
            w.stop()
        return [op for op, _ in expired]

    def evict_all(self) -> None:
        with self._lock:
            self._evict_gen += 1
            workers = list(self._workers.values())
            self._workers.clear()
        for w in workers:
            w.stop()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        atexit.unregister(self.close)
        self._stop_reaper.set()
        if threading.current_thread() is not self._reaper:
            self._reaper.join(timeout=5.0)
        self.evict_all()
        self._fallback.close()
