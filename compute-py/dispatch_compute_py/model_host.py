"""Opt-in per-op warm worker pool (``ModelHost``).

Keeps model-heavy ops warm across invocations without coupling unrelated ops into one
process:

* Keyed **per-op** (e.g. ``embed`` never boots ``transcribe`` / Whisper).
* Caps resident warm ops (``max_warm_ops=1`` per GPU by default), synchronously stopping
  the evicted op's subprocess before spawning a new one so CUDA contexts are freed first.
* Background idle reaper shuts down warm subprocesses after ``idle_evict_s`` (default
  120 s) so VRAM returns to 0 and never starves ``dispatcherd`` placement.
* Reports ``vram_reclaimable_mb`` in ``/healthz`` for resident warm workers.
* **Security invariant:** ``dirty=True`` requests ALWAYS bypass warm pools and run in a
  fresh isolated :class:`SubprocessRunner`.
"""

from __future__ import annotations

import atexit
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

from ._worker import read_frame, write_frame
from .protocol import (
    BadInputError,
    Contained,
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


class _WarmWorker:
    """Handle to a single long-lived warm worker subprocess for one op."""

    def __init__(
        self,
        module: str,
        op: str,
        *,
        module_paths: tuple[str, ...],
        python_executable: str,
    ) -> None:
        self.op = op
        self.last_used = time.monotonic()
        self.gpu: str | None = None
        self.vram_free_mb: int | None = None
        self.vram_used_mb: int | None = None
        self._stopped = False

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
        ]
        for mp in module_paths:
            cmd.extend(["--module-path", mp])

        env = build_worker_env(dirty=False, code_dir=None)
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=(os.name != "nt"),
        )
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._stdin = self._proc.stdin
        self._stdout = self._proc.stdout

        # Dedicated reader thread enables portable deadline timeouts on Windows pipes.
        self._replies: queue.Queue[dict[str, Any] | BaseException | None] = queue.Queue()
        self._reader = threading.Thread(
            target=self._read_loop, name=f"warm-reader-{op}", daemon=True
        )
        self._reader.start()

    @property
    def pid(self) -> int:
        return self._proc.pid

    @property
    def alive(self) -> bool:
        return not self._stopped and self._proc.poll() is None

    def _read_loop(self) -> None:
        with Contained() as box:
            while True:
                frame = read_frame(self._stdout)
                self._replies.put(frame)
                if frame is None:
                    return
        if box.error is not None:
            self._replies.put(box.error)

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

        self.last_used = time.monotonic()

        if item is None:
            self._proc.poll()
            raise FatalError(
                f"warm worker for {self.op!r} exited unexpectedly (code {self._proc.returncode})"
            )
        if isinstance(item, BaseException):
            raise FatalError(f"warm worker protocol error: {item}") from item

        self._update_telemetry(item.get("telemetry"))

        if item.get("ok") is True:
            return InvokeResponse.from_dict(item.get("response"))

        err_class = item.get("error_class")
        message = str(item.get("message") or "warm worker failed")
        if not isinstance(err_class, str):
            raise FatalError(message)
        raise InvokeError(message, error_class=err_class)

    def _update_telemetry(self, telemetry: Any) -> None:
        if not isinstance(telemetry, dict):
            return
        gpu = telemetry.get("gpu")
        free_mb = telemetry.get("vram_free_mb")
        used_mb = telemetry.get("vram_used_mb")
        if isinstance(gpu, str):
            self.gpu = gpu
        if isinstance(free_mb, int) and not isinstance(free_mb, bool):
            self.vram_free_mb = free_mb
        if isinstance(used_mb, int) and not isinstance(used_mb, bool) and used_mb >= 0:
            self.vram_used_mb = used_mb

    def stop(self, *, force: bool = False) -> None:
        if self._stopped:
            return
        self._stopped = True
        if force:
            kill_process_tree(self._proc)
        elif self._proc.poll() is None:
            try:
                write_frame(self._stdin, {"cmd": "stop"})
            except OSError:
                pass
            try:
                self._proc.wait(timeout=_STOP_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                kill_process_tree(self._proc)
        try:
            self._proc.wait(timeout=_STOP_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            kill_process_tree(self._proc)
            self._proc.wait(timeout=2.0)
        for stream in (self._stdin, self._stdout, self._proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        self._reader.join(timeout=2.0)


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
        if not module:
            raise ValueError("module must be non-empty")
        if max_warm_ops < 1:
            raise ValueError("max_warm_ops must be >= 1")
        if idle_evict_s <= 0:
            raise ValueError("idle_evict_s must be > 0")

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

        self._lock = threading.Lock()
        self._workers: OrderedDict[str, _WarmWorker] = OrderedDict()
        self._active_op: str | None = None
        self._gpu: str | None = None
        self._vram_free_mb: int | None = None
        self._saw_vram_accounting = False
        self._closed = False

        self._stop_reaper = threading.Event()
        self._reaper = threading.Thread(
            target=self._reap_loop, name="model-host-reaper", daemon=True
        )
        self._reaper.start()
        atexit.register(self.close)

    def warm_ops(self) -> list[str]:
        """Currently resident warm ops (ordered least- to most-recently used)."""
        with self._lock:
            return [op for op, w in self._workers.items() if w.alive]

    def worker_pid(self, op: str) -> int | None:
        """PID of the resident warm worker for ``op``, or ``None`` if cold."""
        with self._lock:
            worker = self._workers.get(op)
            return worker.pid if worker is not None and worker.alive else None

    def health(self) -> HealthStatus:
        with self._lock:
            reclaimable_total = 0
            any_used = False
            gpu = self._gpu
            free_mb = self._vram_free_mb
            for worker in self._workers.values():
                if not worker.alive:
                    continue
                if worker.gpu is not None:
                    gpu = worker.gpu
                if worker.vram_free_mb is not None:
                    free_mb = worker.vram_free_mb
                if worker.vram_used_mb is not None:
                    reclaimable_total += worker.vram_used_mb
                    any_used = True
            reclaimable: int | None = None
            if any_used:
                reclaimable = reclaimable_total
            elif self._saw_vram_accounting or gpu is not None:
                reclaimable = 0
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

        # CRITICAL SECURITY INVARIANT: dirty code overlays NEVER share or touch warm workers.
        if request.dirty:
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
                self._workers.pop(op, None)
                to_stop.append(existing)

            # Evict oldest warm ops before spawning so GPU VRAM is freed first.
            while len(self._workers) >= self._max_warm_ops:
                _old_op, old_worker = self._workers.popitem(last=False)
                to_stop.append(old_worker)
            self._active_op = op

        for dead in to_stop:
            dead.stop()

        try:
            worker = _WarmWorker(
                self._module,
                op,
                module_paths=self._module_paths,
                python_executable=self._python,
            )
        except BaseException:
            with self._lock:
                if self._active_op == op:
                    self._active_op = None
            raise

        with self._lock:
            if self._closed:
                self._active_op = None
                worker.stop(force=True)
                raise FatalError("model host closed during worker startup")
            self._workers[op] = worker
            return worker

    def _sync_telemetry(self, worker: _WarmWorker) -> None:
        with self._lock:
            if worker.gpu is not None:
                self._gpu = worker.gpu
            if worker.vram_free_mb is not None:
                self._vram_free_mb = worker.vram_free_mb
            if worker.vram_used_mb is not None:
                self._saw_vram_accounting = True

    def _evict_worker(self, op: str, worker: _WarmWorker) -> None:
        with self._lock:
            if self._workers.get(op) is worker:
                self._workers.pop(op, None)
        worker.stop(force=not worker.alive)

    def _reap_loop(self) -> None:
        while not self._stop_reaper.wait(self._reap_interval_s):
            self.reap_idle()

    def reap_idle(self) -> list[str]:
        """Evict any idle warm workers past ``idle_evict_s`` (or already dead)."""
        now = time.monotonic()
        expired: list[tuple[str, _WarmWorker]] = []
        with self._lock:
            for op, worker in list(self._workers.items()):
                if op == self._active_op:
                    continue
                if not worker.alive or (now - worker.last_used) >= self._idle_evict_s:
                    self._workers.pop(op)
                    expired.append((op, worker))
        for _op, worker in expired:
            worker.stop()
        return [op for op, _ in expired]

    def evict_all(self) -> None:
        """Stop all resident warm workers immediately."""
        with self._lock:
            workers = list(self._workers.values())
            self._workers.clear()
        for worker in workers:
            worker.stop()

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
