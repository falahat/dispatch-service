"""End-to-end tests for ComputeServer + SubprocessRunner over HTTP/1.1."""

from __future__ import annotations

import http.client
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from dispatch_compute_py import (
    BadInputError,
    ComputeServer,
    FatalError,
    InvokeRequest,
    InvokeResponse,
    SubprocessRunner,
    parse_invoke_addr,
)
from dispatch_compute_py._worker import _probe_telemetry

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


def test_resolve_input_rejects_absolute_paths_without_declared_roots(tmp_path: Path) -> None:
    work = _make_workdir(tmp_path, "abs_check")
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret", encoding="utf-8")

    # Absolute path with empty roots MUST fail closed.
    req_no_roots = InvokeRequest(
        job_id="j_abs1",
        invocation={"op": "demo"},
        workdir=str(work),
        inputs={"data": str(secret)},
        outputs_dir="outputs",
        roots={},
    )
    with pytest.raises(BadInputError, match="requires declared roots"):
        req_no_roots.resolve_input("data")

    # Absolute path outside declared roots MUST fail closed.
    allowed_root = tmp_path / "allowed"
    allowed_root.mkdir()
    req_outside = InvokeRequest(
        job_id="j_abs2",
        invocation={"op": "demo"},
        workdir=str(work),
        inputs={"data": str(secret)},
        outputs_dir="outputs",
        roots={"runs": str(allowed_root)},
    )
    with pytest.raises(BadInputError, match="outside declared roots"):
        req_outside.resolve_input("data")

    # Absolute path inside declared roots succeeds.
    inside = allowed_root / "clip.bin"
    inside.write_bytes(b"ok")
    req_inside = InvokeRequest(
        job_id="j_abs3",
        invocation={"op": "demo"},
        workdir=str(work),
        inputs={"data": str(inside)},
        outputs_dir="outputs",
        roots={"runs": str(allowed_root)},
    )
    assert req_inside.resolve_input("data") == inside.resolve()


def test_defensive_dirty_detection_from_work_code_and_params(tmp_path: Path) -> None:
    work = _make_workdir(tmp_path, "dirty_detect")
    req_from_input = InvokeRequest.from_dict(
        {
            "job_id": "j_d1",
            "invocation": {"op": "demo", "params": {}},
            "workdir": str(work),
            "inputs": {"work_code": "inputs/work_code"},
            "outputs_dir": "outputs",
            "dirty": False,
        }
    )
    assert req_from_input.dirty is True

    req_from_param = InvokeRequest.from_dict(
        {
            "job_id": "j_d2",
            "invocation": {"op": "demo", "params": {"_work_dirty": True}},
            "workdir": str(work),
            "inputs": {},
            "outputs_dir": "outputs",
            "dirty": False,
        }
    )
    assert req_from_param.dirty is True


@pytest.mark.parametrize("bad_scale", ["nan", "NaN", "inf", "-inf", "0", "-0.5", "not-a-float"])
def test_batch_scale_rejects_non_finite_and_non_positive(tmp_path: Path, bad_scale: str) -> None:
    work = _make_workdir(tmp_path, "scale_check")
    with pytest.raises(BadInputError):
        InvokeRequest.from_dict(
            {
                "job_id": "j_scale",
                "invocation": {"op": "demo", "params": {}},
                "workdir": str(work),
                "inputs": {},
                "outputs_dir": "outputs",
                "hints": {"batch_scale": bad_scale},
            }
        )


@pytest.mark.parametrize(
    "bad_output",
    ["../escape.json", "/etc/passwd", "outputs", "outputs/../evil.json"],
)
def test_invoke_response_rejects_invalid_output_paths_on_construction(bad_output: str) -> None:
    with pytest.raises(FatalError):
        InvokeResponse.from_dict({"outputs": {"res": bad_output}, "metrics": {}})
    with pytest.raises(FatalError):
        InvokeResponse(outputs={"res": bad_output})


def test_invoke_response_validates_against_request_outputs_dir(tmp_path: Path) -> None:
    # Default outputs_dir="outputs" rejects outputs pointing to inputs/.
    work = _make_workdir(tmp_path, "out_dir_check")
    req_default = InvokeRequest(
        job_id="j_out1",
        invocation={"op": "demo"},
        workdir=str(work),
        inputs={},
        outputs_dir="outputs",
    )
    resp_wrong = InvokeResponse(outputs={"res": "inputs/stolen.json"})
    with pytest.raises(FatalError, match="must lie inside"):
        resp_wrong.validate_for_request(req_default)

    # Non-default outputs_dir="custom_out" accepts custom_out/* and rejects outputs/*.
    (work / "custom_out").mkdir()
    req_custom = InvokeRequest(
        job_id="j_out2",
        invocation={"op": "demo"},
        workdir=str(work),
        inputs={},
        outputs_dir="custom_out",
    )
    InvokeResponse(outputs={"res": "custom_out/result.json"}).validate_for_request(req_custom)
    with pytest.raises(FatalError, match="must lie inside"):
        InvokeResponse(outputs={"res": "outputs/result.json"}).validate_for_request(req_custom)


def test_decode_worker_payload_rejects_symlink_and_oversized_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = SubprocessRunner("demo_op", ops=["demo"])

    # 1. Symlink response file must be rejected before reading.
    real_target = tmp_path / "real.json"
    real_target.write_text('{"ok": true}', encoding="utf-8")
    link_path = tmp_path / "resp_link.json"
    try:
        link_path.symlink_to(real_target)
        symlink_created = True
    except OSError:
        symlink_created = False

    if symlink_created:
        with pytest.raises(FatalError, match="symlink"):
            runner._decode_worker_payload(link_path)
    else:
        fake_link = tmp_path / "fake_link.json"
        fake_link.write_text('{"ok": true}', encoding="utf-8")
        monkeypatch.setattr(Path, "is_symlink", lambda self: self == fake_link)
        with pytest.raises(FatalError, match="symlink"):
            runner._decode_worker_payload(fake_link)

    # 2. Response file larger than 16 MiB must be rejected before loading.
    huge = tmp_path / "huge.json"
    with huge.open("wb") as fh:
        fh.seek((16 << 20) + 1)
        fh.write(b"\x00")
    with pytest.raises(FatalError, match="exceeds"):
        runner._decode_worker_payload(huge)


def test_probe_telemetry_rejects_bool_vram() -> None:
    class _BoolTelemetry:
        def gpu_reading(self) -> tuple[str, bool]:
            return ("TestGPU", True)

        def vram_used_mb(self) -> bool:
            return True

    assert _probe_telemetry(_BoolTelemetry(), None) == {}


def test_resolve_model_allows_models_root_symlink_and_blocks_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = _make_workdir(tmp_path, "model_sym")
    models_root = tmp_path / "weights_ro"
    model_dir = models_root / "da3"
    model_dir.mkdir(parents=True)
    (model_dir / "w.bin").write_bytes(b"ok")
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "s.bin").write_bytes(b"secret")

    (work / "models").mkdir()
    good_link = work / "models" / "da3"
    bad_link = work / "models" / "evil"
    try:
        good_link.symlink_to(model_dir, target_is_directory=True)
        bad_link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("OS disallows symlink creation without privileges")

    monkeypatch.setenv("MODELS_ROOT", str(models_root))
    req = InvokeRequest.from_dict(
        {
            "job_id": "j_m1",
            "invocation": {"op": "demo", "params": {}},
            "workdir": str(work),
            "inputs": {},
            "outputs_dir": "outputs",
            "models": {"da3": "models/da3"},
        }
    )
    resolved = req.resolve_model("da3")
    assert resolved == work.resolve() / "models" / "da3"
    assert (resolved / "w.bin").read_bytes() == b"ok"

    # Symlink escaping both workdir and MODELS_ROOT MUST be rejected.
    with pytest.raises(BadInputError, match="escapes"):
        InvokeRequest.from_dict(
            {
                "job_id": "j_m2",
                "invocation": {"op": "demo", "params": {}},
                "workdir": str(work),
                "inputs": {},
                "outputs_dir": "outputs",
                "models": {"evil": "models/evil"},
            }
        )
