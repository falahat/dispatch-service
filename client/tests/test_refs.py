"""Unit tests for v0.11 ref_* app verbs (ref_put, ref_get, ref_ls, ref_rm)
against an in-process framed TCP server enforcing wire contract v0.11."""

from __future__ import annotations

import socket
import threading
from typing import Any

import pytest

from dispatch_client import CONTRACT_VERSION, DispatchClient, DispatchError, frame


class _StubRefServer:
    """Minimal length-prefixed JSON server implementing ref_put/ref_get/ref_ls/ref_rm."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self.addr = f"127.0.0.1:{self._sock.getsockname()[1]}"
        self.refs: dict[str, dict[str, Any]] = {}
        self.received: list[frame.Envelope] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                while not self._stop.is_set():
                    try:
                        env = frame.read_message(conn)
                    except (ConnectionError, OSError):
                        break
                    self.received.append(env)
                    self._handle(conn, env)

    def _handle(self, conn: socket.socket, env: frame.Envelope) -> None:
        msg_type = env["type"]
        req_id = env["id"]
        body = env["body"]
        if msg_type == "ref_put":
            entry: dict[str, Any] = {
                "uri": body["uri"],
                "digest": body["digest"],
                "updated_ts": 1_700_000_000_000,
            }
            if "media_type" in body:
                entry["media_type"] = body["media_type"]
            self.refs[body["uri"]] = entry
            frame.write_message(conn, req_id, "ref_result", entry)
        elif msg_type == "wait":
            # Simulate a slow blocking wait that outlasts a short client request timeout.
            threading.Event().wait(0.2)
            frame.write_message(
                conn,
                req_id,
                "job_result",
                {"job_id": body["job_id"], "state": "SUCCEEDED"},
            )
        elif msg_type == "ref_get":
            uri = body["uri"]
            if uri not in self.refs:
                frame.write_message(
                    conn,
                    req_id,
                    "error",
                    {"code": "gone", "message": f"ref not found: {uri}", "retryable": False},
                )
                return
            frame.write_message(conn, req_id, "ref_result", self.refs[uri])
        elif msg_type == "ref_ls":
            prefix = body.get("prefix", "")
            matched = [v for k, v in sorted(self.refs.items()) if k.startswith(prefix)]
            # Mimic Go marshaling empty slice as JSON null.
            frame.write_message(conn, req_id, "refs_result", {"refs": matched or None})
        elif msg_type == "ref_rm":
            uri = body["uri"]
            if uri not in self.refs:
                frame.write_message(
                    conn,
                    req_id,
                    "error",
                    {"code": "gone", "message": f"ref not found: {uri}", "retryable": False},
                )
                return
            del self.refs[uri]
            frame.write_message(conn, req_id, "ok", {})
        else:
            frame.write_message(
                conn,
                req_id,
                "error",
                {"code": "invalid", "message": f"unknown verb {msg_type}", "retryable": False},
            )

    def close(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=5)


@pytest.fixture()
def ref_server():
    server = _StubRefServer()
    try:
        yield server
    finally:
        server.close()


def test_contract_version_is_0_11():
    assert CONTRACT_VERSION == "0.11"
    assert frame.CONTRACT_VERSION == "0.11"


def test_ref_put_get_ls_rm_roundtrip(ref_server: _StubRefServer):
    digest_a = "sha256:" + "1" * 64
    digest_b = "sha256:" + "2" * 64

    with DispatchClient(ref_server.addr, retry_requests=False) as client:
        # Empty list normalizes Go JSON null to [].
        assert client.ref_ls() == []

        put_a = client.ref_put("datasets/audio/ep1.mp3", digest_a, media_type="audio/mpeg")
        assert put_a == {
            "uri": "datasets/audio/ep1.mp3",
            "digest": digest_a,
            "media_type": "audio/mpeg",
            "updated_ts": 1_700_000_000_000,
        }
        put_b = client.ref_put("models/whisper/v3", digest_b)
        assert put_b == {
            "uri": "models/whisper/v3",
            "digest": digest_b,
            "updated_ts": 1_700_000_000_000,
        }

        got_a = client.ref_get("datasets/audio/ep1.mp3")
        assert got_a["uri"] == "datasets/audio/ep1.mp3"
        assert got_a["digest"] == digest_a
        assert got_a["media_type"] == "audio/mpeg"
        assert got_a["updated_ts"] == 1_700_000_000_000

        got_b = client.ref_get("models/whisper/v3")
        assert got_b["digest"] == digest_b
        assert "media_type" not in got_b

        all_refs = client.ref_ls()
        assert [r["uri"] for r in all_refs] == ["datasets/audio/ep1.mp3", "models/whisper/v3"]

        filtered = client.ref_ls(prefix="datasets/")
        assert [r["uri"] for r in filtered] == ["datasets/audio/ep1.mp3"]

        client.ref_rm("datasets/audio/ep1.mp3")
        assert [r["uri"] for r in client.ref_ls()] == ["models/whisper/v3"]

        with pytest.raises(DispatchError) as exc:
            client.ref_get("datasets/audio/ep1.mp3")
        assert exc.value.code == "gone"

    assert all(env["v"] == "0.11" for env in ref_server.received)
    assert [env["type"] for env in ref_server.received] == [
        "ref_ls",
        "ref_put",
        "ref_put",
        "ref_get",
        "ref_get",
        "ref_ls",
        "ref_ls",
        "ref_rm",
        "ref_ls",
        "ref_get",
    ]
    # Verify optional fields omitted cleanly when empty.
    assert ref_server.received[0]["body"] == {}
    assert ref_server.received[2]["body"] == {"uri": "models/whisper/v3", "digest": digest_b}


def test_wait_does_not_inherit_short_request_timeout(ref_server: _StubRefServer):
    with DispatchClient(ref_server.addr, timeout=0.05, retry_requests=False) as client:
        res = client.wait("j_01TEST00000000000000000000")
        assert res["state"] == "SUCCEEDED"
