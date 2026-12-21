"""Tests for opt-in ModelHost per-op warm worker pooling, LRU eviction, idle reaping,
VRAM reclaimable telemetry, and mandatory dirty bypass."""

from __future__ import annotations

import http.client
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from dispatch_compute_py import ComputeServer, InvokeError, InvokeRequest, ModelHost

_MULTI_OP_MODULE = """
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from dispatch_compute_py import InvokeRequest, InvokeResponse, OomError

LOADED_OPS: list[str] = []


class _StatefulOp:
    def __init__(self, op_name: str, vram_mb: int) -> None:
        self._op_name = op_name
        self._vram_mb = vram_mb
        self._calls = 0
        self._close_marker: Path | None = None
        LOADED_OPS.append(op_name)

    def gpu_reading(self) -> tuple[str, int]:
        return ("TestGPU-24G", 16384 - self._vram_mb)

    def vram_used_mb(self) -> int:
        return self._vram_mb

    def close(self) -> None:
        if self._close_marker is not None:
            self._close_marker.write_text(f"closed:{self._op_name}:{os.getpid()}", encoding="utf-8")

    def __call__(self, req: InvokeRequest) -> InvokeResponse:
        # Write noisy stdout to verify warm JSON framing stays intact.
        print(f"warm op {self._op_name} noisy stdout", flush=True)

        marker = req.params.get("close_marker")
        if isinstance(marker, str):
            self._close_marker = Path(marker)

        if req.params.get("mode") == "oom":
            raise OomError("simulated VRAM OOM")
        if req.params.get("mode") == "sleep":
            time.sleep(float(req.params.get("seconds", "5.0")))
        if req.params.get("mode") == "flood_logs":
            import sys

            # Exceed OS pipe buffers (4 KiB Windows / 64 KiB Linux) on both stdout and stderr.
            chunk = ("X" * 1023 + "\\n") * 200  # ~200 KiB
            sys.stdout.write(chunk)
            sys.stdout.flush()
            sys.stderr.write(chunk)
            sys.stderr.flush()

        self._calls += 1
        out = req.outputs_path / "out.json"
        out.write_text(
            json.dumps(
                {
                    "source": "clean_warm",
                    "op": self._op_name,
                    "pid": os.getpid(),
                    "calls": self._calls,
                    "loaded_ops": list(LOADED_OPS),
                }
            ),
            encoding="utf-8",
        )
        return InvokeResponse(
            outputs={"out": f"{req.outputs_dir}/out.json"},
            metrics={"pid": os.getpid(), "calls": self._calls},
        )


def get_handler(op: str) -> _StatefulOp:
    vram_map = {"op_a": 2048, "op_b": 3072}
    if op not in vram_map:
        raise ValueError(f"unknown op: {op}")
    return _StatefulOp(op, vram_map[op])
"""

_DIRTY_OVERRIDE = """
from __future__ import annotations

import json
import os

from dispatch_compute_py import InvokeRequest, InvokeResponse


def get_handler(op: str):
    def _run(req: InvokeRequest) -> InvokeResponse:
        out = req.outputs_path / "out.json"
        out.write_text(
            json.dumps({"source": "dirty_isolated", "op": op, "pid": os.getpid()}),
            encoding="utf-8",
        )
        return InvokeResponse(
            outputs={"out": f"{req.outputs_dir}/out.json"},
            metrics={"pid": os.getpid()},
        )

    return _run
"""


def _make_req(
    tmp_path: Path,
    name: str,
    op: str,
    *,
    params: dict[str, Any] | None = None,
    inputs: dict[str, str] | None = None,
    dirty: bool = False,
    deadline_ts: int | None = None,
) -> tuple[InvokeRequest, Path]:
    work = tmp_path / name
    (work / "outputs").mkdir(parents=True, exist_ok=True)
    req = InvokeRequest(
        job_id=f"j_{name}",
        invocation={"kind": "invocation/v0", "op": op, "op_version": 1, "params": params or {}},
        workdir=str(work),
        inputs=inputs or {},
        outputs_dir="outputs",
        deadline_ts=deadline_ts,
        dirty=dirty,
    )
    return req, work


def _read_out(work: Path) -> dict[str, Any]:
    return json.loads((work / "outputs" / "out.json").read_text(encoding="utf-8"))


def test_per_op_isolation_and_max_warm_ops_eviction(tmp_path: Path) -> None:
    mod_dir = tmp_path / "mods"
    mod_dir.mkdir()
    (mod_dir / "multi_ops.py").write_text(_MULTI_OP_MODULE, encoding="utf-8")

    # 1. max_warm_ops=2: op_a and op_b run in distinct warm subprocesses, never loading each other.
    host2 = ModelHost(
        "multi_ops",
        ops=["op_a", "op_b"],
        max_warm_ops=2,
        idle_evict_s=60.0,
        module_paths=[mod_dir],
    )
    try:
        r_a1, w_a1 = _make_req(tmp_path, "m2_a1", "op_a")
        r_a2, w_a2 = _make_req(tmp_path, "m2_a2", "op_a")
        r_b1, w_b1 = _make_req(tmp_path, "m2_b1", "op_b")

        host2.execute(r_a1)
        host2.execute(r_a2)
        host2.execute(r_b1)

        out_a1, out_a2, out_b1 = _read_out(w_a1), _read_out(w_a2), _read_out(w_b1)
        assert out_a1["pid"] == out_a2["pid"]
        assert out_a1["calls"] == 1 and out_a2["calls"] == 2
        assert out_a1["loaded_ops"] == ["op_a"]
        assert out_b1["loaded_ops"] == ["op_b"]
        assert out_b1["pid"] != out_a1["pid"]
        assert host2.warm_ops() == ["op_a", "op_b"]
        assert host2.health().vram_reclaimable_mb == 2048 + 3072
    finally:
        host2.close()

    # 2. max_warm_ops=1 (default): starting op_b evicts op_a first.
    host1 = ModelHost(
        "multi_ops",
        ops=["op_a", "op_b"],
        max_warm_ops=1,
        idle_evict_s=60.0,
        module_paths=[mod_dir],
    )
    try:
        close_marker_a = tmp_path / "op_a_closed.txt"
        r1, w1 = _make_req(tmp_path, "m1_a1", "op_a", params={"close_marker": str(close_marker_a)})
        host1.execute(r1)
        pid_a1 = _read_out(w1)["pid"]
        assert host1.warm_ops() == ["op_a"]
        assert not close_marker_a.exists()

        # Invoking op_b must evict op_a before starting op_b.
        r2, w2 = _make_req(tmp_path, "m1_b1", "op_b")
        host1.execute(r2)
        pid_b1 = _read_out(w2)["pid"]
        assert pid_b1 != pid_a1
        assert close_marker_a.exists(), "op_a warm worker must be closed when evicted"
        assert host1.warm_ops() == ["op_b"]
        assert host1.health().vram_reclaimable_mb == 3072

        # Invoking op_a again spawns a brand new process (calls reset to 1).
        r3, w3 = _make_req(tmp_path, "m1_a2", "op_a")
        host1.execute(r3)
        out_a2 = _read_out(w3)
        assert out_a2["pid"] != pid_a1
        assert out_a2["calls"] == 1
        assert host1.warm_ops() == ["op_a"]
    finally:
        host1.close()


def test_idle_eviction_and_healthz_vram_reclaimable_mb(tmp_path: Path) -> None:
    mod_dir = tmp_path / "mods"
    mod_dir.mkdir()
    (mod_dir / "multi_ops.py").write_text(_MULTI_OP_MODULE, encoding="utf-8")

    host = ModelHost(
        "multi_ops",
        ops=["op_a"],
        max_warm_ops=1,
        idle_evict_s=0.35,
        reap_interval_s=0.05,
        module_paths=[mod_dir],
    )
    server = ComputeServer("127.0.0.1:0", host)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        close_marker = tmp_path / "idle_closed.txt"
        req, _work = _make_req(
            tmp_path, "idle_job", "op_a", params={"close_marker": str(close_marker)}
        )
        host.execute(req)
        assert host.warm_ops() == ["op_a"]

        # Query /healthz over HTTP while warm: vram_reclaimable_mb reflects resident warm op.
        host_str, port_str = server.address.rsplit(":", 1)
        conn = http.client.HTTPConnection(host_str, int(port_str), timeout=5.0)
        try:
            conn.request("GET", "/healthz")
            health_warm = json.loads(conn.getresponse().read().decode("utf-8"))
        finally:
            conn.close()
        assert health_warm["ready"] is True
        assert health_warm["gpu"] == "TestGPU-24G"
        assert health_warm["vram_free_mb"] == 16384 - 2048
        assert health_warm["vram_reclaimable_mb"] == 2048

        # Wait for background idle reaper to evict the warm worker.
        deadline = time.monotonic() + 5.0
        while host.warm_ops() and time.monotonic() < deadline:
            time.sleep(0.05)

        assert host.warm_ops() == []
        assert close_marker.exists()

        conn2 = http.client.HTTPConnection(host_str, int(port_str), timeout=5.0)
        try:
            conn2.request("GET", "/healthz")
            health_cold = json.loads(conn2.getresponse().read().decode("utf-8"))
        finally:
            conn2.close()
        assert health_cold["vram_reclaimable_mb"] == 0
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.close()


def test_dirty_request_bypasses_warm_pool_and_evicts_first(tmp_path: Path) -> None:
    mod_dir = tmp_path / "mods"
    mod_dir.mkdir()
    (mod_dir / "multi_ops.py").write_text(_MULTI_OP_MODULE, encoding="utf-8")

    host = ModelHost(
        "multi_ops",
        ops=["op_a"],
        max_warm_ops=1,
        idle_evict_s=60.0,
        module_paths=[mod_dir],
    )
    try:
        # 1. Warm up op_a cleanly.
        close_marker = tmp_path / "dirty_evicted_warm.txt"
        r1, w1 = _make_req(tmp_path, "warm1", "op_a", params={"close_marker": str(close_marker)})
        host.execute(r1)
        out1 = _read_out(w1)
        warm_pid = out1["pid"]
        assert out1["source"] == "clean_warm"
        assert out1["calls"] == 1
        assert host.warm_ops() == ["op_a"]
        assert not close_marker.exists()

        # 2. Submit dirty=True for op_a with work_code overriding multi_ops.py.
        #    ModelHost MUST evict resident warm workers before running dirty fallback so GPU
        #    VRAM is freed first, and dirty must run in a fresh isolated subprocess.
        w_dirty = tmp_path / "dirty_job"
        code_dir = w_dirty / "inputs" / "work_code"
        code_dir.mkdir(parents=True)
        (w_dirty / "outputs").mkdir(parents=True)
        (code_dir / "multi_ops.py").write_text(_DIRTY_OVERRIDE, encoding="utf-8")
        (code_dir / "sitecustomize.py").write_text("raise RuntimeError('blocked')\n")

        r_dirty = InvokeRequest.from_dict(
            {
                "job_id": "j_dirty",
                "invocation": {
                    "kind": "invocation/v0",
                    "op": "op_a",
                    "op_version": 1,
                    "params": {},
                },
                "workdir": str(w_dirty),
                "inputs": {"work_code": "inputs/work_code"},
                "outputs_dir": "outputs",
                # Even if caller omits dirty=True, presence of work_code forces dirty=True!
                "dirty": False,
            }
        )
        assert r_dirty.dirty is True
        host.execute(r_dirty)
        out_dirty = _read_out(w_dirty)
        assert close_marker.exists(), "warm worker must be evicted before dirty fallback runs"
        assert host.warm_ops() == []
        assert out_dirty["source"] == "dirty_isolated"
        assert out_dirty["pid"] != warm_pid

        # 3. Subsequent clean op_a starts a fresh untainted warm worker.
        r2, w2 = _make_req(tmp_path, "warm2", "op_a")
        host.execute(r2)
        out2 = _read_out(w2)
        assert out2["source"] == "clean_warm"
        assert out2["pid"] != warm_pid
        assert out2["pid"] != out_dirty["pid"]
        assert out2["calls"] == 1
        assert host.warm_ops() == ["op_a"]
    finally:
        host.close()


def test_warm_worker_high_volume_stdout_and_stderr_never_deadlocks(tmp_path: Path) -> None:
    mod_dir = tmp_path / "mods"
    mod_dir.mkdir()
    (mod_dir / "multi_ops.py").write_text(_MULTI_OP_MODULE, encoding="utf-8")

    host = ModelHost(
        "multi_ops",
        ops=["op_a"],
        max_warm_ops=1,
        idle_evict_s=60.0,
        module_paths=[mod_dir],
    )
    try:
        r1, w1 = _make_req(
            tmp_path,
            "flood1",
            "op_a",
            params={"mode": "flood_logs"},
            deadline_ts=int((time.time() + 10.0) * 1000),
        )
        host.execute(r1)
        out1 = _read_out(w1)
        assert out1["calls"] == 1

        # Second flooded call reuses the same warm worker without deadlocking or corrupting frames.
        r2, w2 = _make_req(
            tmp_path,
            "flood2",
            "op_a",
            params={"mode": "flood_logs"},
            deadline_ts=int((time.time() + 10.0) * 1000),
        )
        host.execute(r2)
        out2 = _read_out(w2)
        assert out2["pid"] == out1["pid"]
        assert out2["calls"] == 2
    finally:
        host.close()


def test_warm_worker_evicted_on_oom_and_timeout(tmp_path: Path) -> None:
    mod_dir = tmp_path / "mods"
    mod_dir.mkdir()
    (mod_dir / "multi_ops.py").write_text(_MULTI_OP_MODULE, encoding="utf-8")

    host = ModelHost(
        "multi_ops",
        ops=["op_a"],
        max_warm_ops=1,
        idle_evict_s=60.0,
        module_paths=[mod_dir],
    )
    try:
        r1, w1 = _make_req(tmp_path, "ok1", "op_a")
        host.execute(r1)
        pid1 = _read_out(w1)["pid"]

        # OOM ends and evicts the warm worker.
        r_oom, _ = _make_req(tmp_path, "oom", "op_a", params={"mode": "oom"})
        with pytest.raises(InvokeError) as exc_oom:
            host.execute(r_oom)
        assert exc_oom.value.error_class == "oom"
        assert host.warm_ops() == []

        # Next invoke starts a fresh warm worker.
        r2, w2 = _make_req(tmp_path, "ok2", "op_a")
        host.execute(r2)
        pid2 = _read_out(w2)["pid"]
        assert pid2 != pid1

        # Timeout kills and evicts the warm worker.
        r_to, _ = _make_req(
            tmp_path,
            "timeout",
            "op_a",
            params={"mode": "sleep", "seconds": "10.0"},
            deadline_ts=int((time.time() + 0.4) * 1000),
        )
        with pytest.raises(InvokeError) as exc_to:
            host.execute(r_to)
        assert exc_to.value.error_class == "timeout"
        assert host.warm_ops() == []

        r3, w3 = _make_req(tmp_path, "ok3", "op_a")
        host.execute(r3)
        assert _read_out(w3)["pid"] != pid2
    finally:
        host.close()


def test_concurrent_direct_execute_is_serialized(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    mod_dir = tmp_path / "mods"
    mod_dir.mkdir()
    (mod_dir / "multi_ops.py").write_text(_MULTI_OP_MODULE, encoding="utf-8")

    host = ModelHost(
        "multi_ops",
        ops=["op_a"],
        max_warm_ops=1,
        idle_evict_s=60.0,
        module_paths=[mod_dir],
    )
    try:
        pairs = [_make_req(tmp_path, f"conc_{i}", "op_a") for i in range(4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda p: host.execute(p[0]), pairs))
        outs = [_read_out(w) for _r, w in pairs]
        assert len({o["pid"] for o in outs}) == 1
        assert sorted(o["calls"] for o in outs) == [1, 2, 3, 4]
    finally:
        host.close()
