"""End-to-end tests for ComputeServer + SubprocessRunner over HTTP/1.1."""

from __future__ import annotations

import http.client
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from dispatch_compute_py import ComputeServer, SubprocessRunner, parse_invoke_addr

_DEMO_HANDLER_SOURCE = """
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from dispatch_compute_py import (
    BadInputError,
    FatalError,
    InvokeRequest,
    InvokeResponse,
    OomError,
)


def handle(req: InvokeRequest) -> InvokeResponse:
    params = req.params
    mode = params.get("mode", "ok")

    if mode == "sleep":
        marker = params.get("started_file")
        if isinstance(marker, str):
            Path(marker).write_text(str(os.getpid()), encoding="utf-8")
        time.sleep(float(params.get("seconds", "0.5")))
    elif mode == "oom":
        raise OomError("CUDA out of memory")
    elif mode == "bad_input":
        raise BadInputError("invalid tensor shape")
    elif mode == "fatal":
        raise FatalError("device-side assert triggered")
    elif mode == "crash":
        raise RuntimeError("unexpected failure")

    # Emit stdout noise to confirm response transport is immune to user print().
    print("noisy log line from op handler", flush=True)

    payload: dict[str, object] = {
        "pid": os.getpid(),
        "job_id": req.job_id,
        "op": req.op,
        "hints": req.hints,
        "batch_scale": req.batch_scale,
        "dirty": req.dirty,
    }
    if "data" in req.inputs:
        payload["input_text"] = req.resolve_input("data").read_text(encoding="utf-8")
    if "demo/weights.bin" in req.models:
        model_bytes = req.resolve_model("demo/weights.bin").read_bytes()
        payload["model_len"] = len(model_bytes)

    out_file = req.outputs_path / "result.json"
    out_file.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")

    meta: dict[str, object] = {"worker_pid": os.getpid()}
    if "batch_scale" in req.hints:
        meta["batch_scale"] = req.hints["batch_scale"]
    if "model_len" in payload:
        meta["model_bytes"] = payload["model_len"]

    return InvokeResponse(
        outputs={"result": f"{req.outputs_dir}/result.json"},
        metrics={"pid": os.getpid(), "ok": 1},
        meta=meta,
    )
"""


def _http_request(
    address: str,
    method: str,
    path: str,
    body: dict[str, Any] | bytes | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    host, port_str = address.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port_str), timeout=15.0)
    try:
        headers: dict[str, str] = {}
        raw: bytes | None = None
        if isinstance(body, dict):
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw))
        elif isinstance(body, bytes):
            raw = body
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, json.loads(resp_body)
    finally:
        conn.close()


@pytest.fixture()
def demo_server(tmp_path: Path):
    mod_dir = tmp_path / "app_mods"
    mod_dir.mkdir()
    (mod_dir / "demo_op.py").write_text(_DEMO_HANDLER_SOURCE, encoding="utf-8")

    runner = SubprocessRunner(
        "demo_op",
        ops=["demo"],
        op_version=2,
        module_paths=[mod_dir],
    )
    server = ComputeServer("127.0.0.1:0", runner)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.close()


def _make_workdir(tmp_path: Path, name: str) -> Path:
    work = tmp_path / name
    (work / "inputs").mkdir(parents=True)
    (work / "outputs").mkdir(parents=True)
    return work


def test_healthz_and_isolated_subprocess_invoke(demo_server: ComputeServer, tmp_path: Path) -> None:
    status, headers, health = _http_request(demo_server.address, "GET", "/healthz")
    assert status == 200
    assert headers.get("connection") == "close"
    assert health == {"ready": True, "op": "demo", "op_version": 2}

    # Unknown route returns 404 with Connection: close.
    status404, headers404, _ = _http_request(demo_server.address, "GET", "/nope")
    assert status404 == 404
    assert headers404.get("connection") == "close"

    work1 = _make_workdir(tmp_path, "job1")
    work2 = _make_workdir(tmp_path, "job2")
    req1 = {
        "job_id": "j_1",
        "invocation": {"kind": "invocation/v0", "op": "demo", "op_version": 2, "params": {}},
        "workdir": str(work1),
        "inputs": {},
        "outputs_dir": "outputs",
    }
    req2 = {**req1, "job_id": "j_2", "workdir": str(work2)}

    s1, h1, body1 = _http_request(demo_server.address, "POST", "/invoke", req1)
    s2, h2, body2 = _http_request(demo_server.address, "POST", "/invoke", req2)
    assert s1 == 200 and h1.get("connection") == "close"
    assert s2 == 200 and h2.get("connection") == "close"
    assert body1["outputs"] == {"result": "outputs/result.json"}
    assert body2["outputs"] == {"result": "outputs/result.json"}
    # Each job ran in its own fresh isolated subprocess.
    assert body1["metrics"]["pid"] != body2["metrics"]["pid"]


def test_single_flight_409_concurrency_rejection(
    demo_server: ComputeServer, tmp_path: Path
) -> None:
    work1 = _make_workdir(tmp_path, "slow")
    work2 = _make_workdir(tmp_path, "overlap")
    started = tmp_path / "started.txt"

    slow_req = {
        "job_id": "j_slow",
        "invocation": {
            "kind": "invocation/v0",
            "op": "demo",
            "op_version": 2,
            "params": {"mode": "sleep", "seconds": "0.6", "started_file": str(started)},
        },
        "workdir": str(work1),
        "inputs": {},
        "outputs_dir": "outputs",
    }
    second_req = {
        "job_id": "j_overlap",
        "invocation": {"kind": "invocation/v0", "op": "demo", "op_version": 2, "params": {}},
        "workdir": str(work2),
        "inputs": {},
        "outputs_dir": "outputs",
    }

    first_result: list[tuple[int, dict[str, Any]]] = []

    def run_first() -> None:
        st, _hdrs, body = _http_request(demo_server.address, "POST", "/invoke", slow_req)
        first_result.append((st, body))

    t = threading.Thread(target=run_first, daemon=True)
    t.start()

    deadline = time.monotonic() + 5.0
    while not started.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert started.exists(), "first invocation never started"

    # Concurrent POST /invoke must be rejected immediately with 409 {"error": "busy"}.
    st2, hdrs2, body2 = _http_request(demo_server.address, "POST", "/invoke", second_req)
    assert st2 == 409
    assert hdrs2.get("connection") == "close"
    assert body2 == {"error": "busy"}

    t.join(timeout=10)
    assert first_result and first_result[0][0] == 200

    # Subsequent request succeeds once the single-flight lock is released.
    st3, _hdrs3, body3 = _http_request(demo_server.address, "POST", "/invoke", second_req)
    assert st3 == 200
    assert body3["outputs"] == {"result": "outputs/result.json"}


def test_hints_models_inputs_and_meta_propagation(
    demo_server: ComputeServer, tmp_path: Path
) -> None:
    work = _make_workdir(tmp_path, "rich")
    (work / "inputs" / "data").mkdir(parents=True)
    (work / "inputs" / "data" / "sample.txt").write_text("hello dispatch", encoding="utf-8")
    (work / "models" / "demo").mkdir(parents=True)
    (work / "models" / "demo" / "weights.bin").write_bytes(b"W" * 1234)

    req = {
        "job_id": "j_rich",
        "invocation": {"kind": "invocation/v0", "op": "demo", "op_version": 2, "params": {}},
        "workdir": str(work),
        "inputs": {"data": "inputs/data/sample.txt"},
        "outputs_dir": "outputs",
        "hints": {"batch_scale": "0.5"},
        "models": {"demo/weights.bin": "models/demo/weights.bin"},
    }
    status, _headers, body = _http_request(demo_server.address, "POST", "/invoke", req)
    assert status == 200
    assert body["meta"]["batch_scale"] == "0.5"
    assert body["meta"]["model_bytes"] == 1234

    saved = json.loads((work / "outputs" / "result.json").read_text(encoding="utf-8"))
    assert saved["hints"] == {"batch_scale": "0.5"}
    assert saved["batch_scale"] == 0.5
    assert saved["input_text"] == "hello dispatch"
    assert saved["model_len"] == 1234


def test_deadline_enforcement_kills_subprocess_and_returns_timeout(
    demo_server: ComputeServer, tmp_path: Path
) -> None:
    work = _make_workdir(tmp_path, "timeout")

    # 1. Already-expired deadline fails immediately without spawning.
    past_req = {
        "job_id": "j_past",
        "invocation": {"kind": "invocation/v0", "op": "demo", "op_version": 2, "params": {}},
        "workdir": str(work),
        "inputs": {},
        "outputs_dir": "outputs",
        "deadline_ts": int((time.time() - 5) * 1000),
    }
    s_past, _h, body_past = _http_request(demo_server.address, "POST", "/invoke", past_req)
    assert s_past == 500
    assert body_past["error_class"] == "timeout"

    # 2. Live deadline kills a long-sleeping subprocess promptly.
    started = tmp_path / "timeout_started.txt"
    live_req = {
        "job_id": "j_live_timeout",
        "invocation": {
            "kind": "invocation/v0",
            "op": "demo",
            "op_version": 2,
            "params": {"mode": "sleep", "seconds": "10.0", "started_file": str(started)},
        },
        "workdir": str(work),
        "inputs": {},
        "outputs_dir": "outputs",
        "deadline_ts": int((time.time() + 0.5) * 1000),
    }
    t0 = time.monotonic()
    s_live, _h2, body_live = _http_request(demo_server.address, "POST", "/invoke", live_req)
    elapsed = time.monotonic() - t0
    assert s_live == 500
    assert body_live["error_class"] == "timeout"
    assert elapsed < 4.0


@pytest.mark.parametrize(
    ("mode", "expected_class"),
    [
        ("oom", "oom"),
        ("bad_input", "bad_input"),
        ("fatal", "fatal"),
        ("crash", "unknown"),
    ],
)
def test_structured_error_classes(
    demo_server: ComputeServer,
    tmp_path: Path,
    mode: str,
    expected_class: str,
) -> None:
    work = _make_workdir(tmp_path, f"err_{mode}")
    req = {
        "job_id": f"j_{mode}",
        "invocation": {
            "kind": "invocation/v0",
            "op": "demo",
            "op_version": 2,
            "params": {"mode": mode},
        },
        "workdir": str(work),
        "inputs": {},
        "outputs_dir": "outputs",
    }
    status, _headers, body = _http_request(demo_server.address, "POST", "/invoke", req)
    assert status == 500
    assert body["error_class"] == expected_class
    assert body["message"]


def test_dirty_without_work_code_fails_closed(demo_server: ComputeServer, tmp_path: Path) -> None:
    work = _make_workdir(tmp_path, "dirty_missing")
    # Missing inputs["work_code"] must NEVER fall back to /app/src or clean module.
    req = {
        "job_id": "j_dirty_missing",
        "invocation": {"kind": "invocation/v0", "op": "demo", "op_version": 2, "params": {}},
        "workdir": str(work),
        "inputs": {},
        "outputs_dir": "outputs",
        "dirty": True,
    }
    status, _h, body = _http_request(demo_server.address, "POST", "/invoke", req)
    assert status == 500
    assert body["error_class"] == "bad_input"

    # Path traversal in inputs["work_code"] must also fail closed.
    req_escape = {**req, "inputs": {"work_code": "../app_mods"}}
    status2, _h2, body2 = _http_request(demo_server.address, "POST", "/invoke", req_escape)
    assert status2 == 500
    assert body2["error_class"] == "bad_input"


def test_parse_invoke_addr() -> None:
    assert parse_invoke_addr("127.0.0.1:8080") == ("tcp", ("127.0.0.1", 8080))
    assert parse_invoke_addr("[::1]:9000") == ("tcp", ("::1", 9000))
    assert parse_invoke_addr("/sock/invoke.sock") == ("unix", "/sock/invoke.sock")
    assert parse_invoke_addr("unix:/sock/invoke.sock") == ("unix", "/sock/invoke.sock")
    for bad in ("", "unix:", "no-port", "127.0.0.1:abc", "127.0.0.1:70000"):
        with pytest.raises(ValueError):
            parse_invoke_addr(bad)
