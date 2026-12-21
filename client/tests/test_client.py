"""Integration tests for DispatchClient against the REAL Go dispatcher.

Builds ``dispatcherd`` from source, starts it with a temp plane.toml on loopback
TCP, and drives the app surface through the Python client. Completions are
produced by connecting to the runner surface as a raw framed client
(hello -> lease -> complete) to push a job into PERSISTING.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

# Make the package importable when run from the client/ dir without an install.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dispatch_client import DispatchClient, DispatchError, frame

GO = os.environ.get("GO", "go")
REPO = Path(__file__).resolve().parents[2]  # dispatch-service/

# A valid CAS address is sha256: + 64 hex; the dispatcher never fetches it.
DUMMY_ADDR = "sha256:" + "ab" * 32


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_for_port(host: str, port: int, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"{host}:{port} never came up")


class Dispatcher:
    """A built-and-running dispatcherd on temp ports/db, for one test."""

    def __init__(self, tmp: Path, binary: Path):
        self.app_port = _free_port()
        self.runner_port = _free_port()
        self.app_addr = f"127.0.0.1:{self.app_port}"
        self.runner_addr = f"127.0.0.1:{self.runner_port}"
        self._db = tmp / "dispatch.db"
        cfg = tmp / "plane.toml"
        cfg.write_text(
            "\n".join(
                [
                    f'db_path = "{self._db.as_posix()}"',
                    f'runner_listen = "{self.runner_addr}"',
                    f'app_listen = "{self.app_addr}"',
                    "lease_ttl_s = 300",
                    "sweep_interval_s = 1",
                    "",
                    "[budget]",
                    'cap_usd = "100.00"',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        self._proc = subprocess.Popen(
            [str(binary), "-config", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        try:
            _wait_for_port("127.0.0.1", self.app_port)
            _wait_for_port("127.0.0.1", self.runner_port)
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)


@pytest.fixture(scope="session")
def dispatcher_binary(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("bin") / "dispatcherd.exe"
    subprocess.run(
        [
            GO,
            "-C",
            str(REPO),
            "build",
            "-o",
            str(out),
            "./dispatcher/cmd/dispatcherd",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert out.exists(), "go build produced no binary"
    return out


@pytest.fixture
def dispatcher(dispatcher_binary, tmp_path) -> Dispatcher:
    d = Dispatcher(tmp_path, dispatcher_binary)
    try:
        yield d
    finally:
        d.stop()


# --- raw runner-surface helper (pushes a job to PERSISTING) ---


class RawRunner:
    """A minimal framed runner client: hello -> lease -> complete."""

    def __init__(self, addr: str, lanes: list[str]):
        host, port = addr.split(":")
        self.sock = socket.create_connection((host, int(port)))
        self.lanes = lanes
        self._id = 0

    def _call(self, msg_type: str, body: dict) -> dict:
        self._id += 1
        frame.write_message(self.sock, f"r{self._id}", msg_type, body)
        return frame.read_message(self.sock)

    def hello(self, runner_id: str = "RUNNER1") -> None:
        env = self._call(
            "hello",
            {
                "contract": frame.CONTRACT_VERSION,
                "runner": {
                    "id": runner_id,
                    "version": "test/0.1",
                    "node": "test-node",
                    "lanes": self.lanes,
                    "capacity": 1,
                },
            },
        )
        assert env["type"] == "hello_ok", env

    def lease_and_complete(self, wait_s: int = 5) -> str:
        """Long-poll for a grant, then complete it. Returns the job_id."""
        env = self._call("lease", {"lanes": self.lanes, "wait_s": wait_s})
        assert env["type"] == "grant", env
        grant = env["body"]
        job = grant["job"]
        inv = job["invocation_address"]
        cres = self._call(
            "complete",
            {
                "lease_id": grant["lease"]["lease_id"],
                "job_id": job["job_id"],
                "attempt": job["attempt"],
                "action_result": {
                    "kind": "action_result/v0",
                    "invocation_address": inv,
                    "outputs": {},
                    "metrics": {},
                    "runner": {"node": "test-node", "version": "test/0.1"},
                },
            },
        )
        assert cres["type"] == "ok", cres
        return job["job_id"]

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()


# --- tests ---


def test_enqueue_idempotency(dispatcher):
    with DispatchClient(dispatcher.app_addr) as client:
        job = {"job_key": "idem-1", "lane": "embed", "invocation_address": DUMMY_ADDR}

        first = client.enqueue([job])
        assert len(first) == 1
        assert first[0]["job_key"] == "idem-1"
        assert first[0]["created"] is True
        job_id = first[0]["job_id"]
        assert job_id.startswith("j_")

        # Same live job_key -> same job_id, created=False.
        second = client.enqueue([job])
        assert second[0]["created"] is False
        assert second[0]["job_id"] == job_id


def test_jobs_read(dispatcher):
    with DispatchClient(dispatcher.app_addr) as client:
        client.enqueue([{"job_key": "read-1", "lane": "embed", "invocation_address": DUMMY_ADDR}])
        res = client.jobs()
        keys = {j["job_key"] for j in res["jobs"]}
        assert "read-1" in keys

        # Filter by lane narrows the view.
        filtered = client.jobs(filter={"lane": "embed"})
        assert all(j["lane"] == "embed" for j in filtered["jobs"])
        assert any(j["job_key"] == "read-1" for j in filtered["jobs"])


def test_fleet_budget_sweep(dispatcher):
    with DispatchClient(dispatcher.app_addr) as client:
        assert isinstance(client.fleet(), list)
        assert isinstance(client.budget(), dict)
        assert isinstance(client.sweep(), dict)


def test_stats_drain_snapshot(dispatcher):
    """The drain-health verb: state counts, windowed events, oldest-queued age."""
    with DispatchClient(dispatcher.app_addr) as client:
        client.enqueue([{"job_key": "st-1", "lane": "embed", "invocation_address": DUMMY_ADDR}])
        view = client.stats()
        assert view["window_s"] == 900  # server default
        cells = {(j["lane"], j["state"]): j["count"] for j in view["jobs"]}
        assert cells[("embed", "QUEUED")] == 1
        # The enqueue itself is a settled event inside the window.
        events = {(a["lane"], a["outcome"]): a["count"] for a in view["attempts"]}
        assert events[("embed", "enqueue")] == 1
        assert view["recent_failures"] == []  # nothing failing
        assert view["oldest_queued_age_s"] >= 0

        # A caller-chosen window rides through.
        assert client.stats(window_s=60)["window_s"] == 60


def test_error_reply_raises(dispatcher):
    with DispatchClient(dispatcher.app_addr) as client:
        # A malformed address fails the enqueue with a per-request error.
        with pytest.raises(DispatchError) as exc:
            client.enqueue(
                [
                    {
                        "job_key": "bad-1",
                        "lane": "embed",
                        "invocation_address": "not-an-address",
                    }
                ]
            )
        assert exc.value.code  # carries a code
        assert exc.value.message


def test_completion_flows_and_ack_drains(dispatcher):
    with DispatchClient(dispatcher.app_addr) as client:
        client.enqueue([{"job_key": "comp-1", "lane": "embed", "invocation_address": DUMMY_ADDR}])

        # Push the job to PERSISTING via the raw runner surface.
        runner = RawRunner(dispatcher.runner_addr, ["embed"])
        runner.hello()
        job_id = runner.lease_and_complete()

        # completions() yields the persisting job; grab the first one.
        got: list[dict] = []
        gen = client.completions()

        def consume():
            for c in gen:
                got.append(c)
                break

        t = threading.Thread(target=consume, daemon=True)
        t.start()
        t.join(timeout=10)
        client.stop_completions()
        runner.close()

        assert got, "no completion received"
        comp = got[0]
        assert comp["job_id"] == job_id
        assert comp["job_key"] == "comp-1"
        assert comp["action_result"]["invocation_address"] == DUMMY_ADDR

        # Ack drains it from PERSISTING -> SUCCEEDED (on the request connection).
        client.ack(job_id, "persisted")
        succeeded = client.jobs(filter={"state": "SUCCEEDED"})
        assert any(j["job_id"] == job_id for j in succeeded["jobs"])

        # A fresh subscription no longer redelivers the acked job.
        redelivered: list[dict] = []
        gen2 = client.completions()

        def consume2():
            try:
                for c in gen2:
                    redelivered.append(c)
            except Exception:
                pass

        t2 = threading.Thread(target=consume2, daemon=True)
        t2.start()
        time.sleep(1.0)
        client.stop_completions()
        t2.join(timeout=5)
        assert all(c["job_id"] != job_id for c in redelivered)


def test_request_timeout_surfaces_instead_of_hanging():
    """A wedged server (accepts, never replies) must raise within the timeout, not hang.

    This is what lets a health poller call the app surface from a supervised loop: the
    read deadline turns a hung dispatcher into an error the caller can degrade on."""
    wedge = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    wedge.bind(("127.0.0.1", 0))
    wedge.listen(2)  # both attempts (the client retries once on a fresh connection)
    port = wedge.getsockname()[1]
    try:
        with DispatchClient(f"127.0.0.1:{port}", timeout=0.5) as client:
            start = time.time()
            with pytest.raises(OSError):
                client.stats()
            # Two bounded attempts, not an unbounded block.
            assert time.time() - start < 5.0
    finally:
        wedge.close()


def test_completions_wait_between_refused_connects(monkeypatch):
    """A dispatcher that is down refuses every connect at once. The completion stream
    waits between tries instead of retrying in a tight loop, and stopping the stream
    ends that wait at once."""
    tries = []

    def refused(address, timeout=None):
        tries.append(address)
        raise ConnectionRefusedError("the dispatcher is down")

    monkeypatch.setattr("dispatch_client.client._connect", refused)
    client = DispatchClient("127.0.0.1:9")
    stream = threading.Thread(target=lambda: list(client.completions()), daemon=True)
    stream.start()
    time.sleep(0.5)
    stopped = time.monotonic()
    client.stop_completions()
    stream.join(timeout=5)
    assert not stream.is_alive()
    assert time.monotonic() - stopped < 0.5, "stopping must end the wait at once"
    assert len(tries) == 1, f"{len(tries)} connects in half a second to a dispatcher that is down"


def test_subscription_takeover(dispatcher):
    """Two subscribe connections: the first receives a takeover frame."""
    host, port = dispatcher.app_addr.split(":")

    # First raw subscription connection.
    sub1 = socket.create_connection((host, int(port)))
    frame.write_message(sub1, "s1", "subscribe", {})
    time.sleep(0.2)  # let the server register sub1

    # Second subscription supersedes it.
    sub2 = socket.create_connection((host, int(port)))
    frame.write_message(sub2, "s2", "subscribe", {})

    sub1.settimeout(5)
    env = frame.read_message(sub1)
    assert env["type"] == "takeover", env

    sub1.close()
    sub2.close()


def test_operator_commands_use_the_application_client(dispatcher, capsys):
    from dispatch_client.cli import main

    def call(*args):
        assert main(["-addr", dispatcher.app_addr, *args]) == 0
        return json.loads(capsys.readouterr().out)

    args = (
        "enqueue",
        "--key",
        "cli-one",
        "--lane",
        "embed",
        "--inv",
        DUMMY_ADDR,
        "--submission",
        "cli-submission",
    )
    first = call(*args)["results"][0]
    assert first["created"]
    assert not call(*args)["results"][0]["created"]
    job_id = first["job_id"]
    view = call("job", job_id)
    assert view == call("jobs", "--lane", "embed", "--prefix", "cli-")["jobs"][0]
    assert view == call("lookup", "cli-submission") == call("trace", job_id)
    assert view["timeline"][0]["outcome"] == "enqueue"
    call("enqueue", "--key", "other", "--lane", "transcribe", "--inv", DUMMY_ADDR)
    assert [job["job_key"] for job in call("jobs", "--lane", "transcribe")["jobs"]] == ["other"]
    assert call("jobs", "--page", "100")["jobs"] == []
    call("cancel", job_id, "--reason", "owner request")
    assert call("wait", job_id) == call("job", job_id)
    assert call("job", job_id)["state"] == "CANCELLED"
    assert "runners" in call("fleet")
    assert call("budget")["cap_usd"] == "100.00"
    stats = call("stats", "--window", "120")
    assert stats["window_s"] == 120 and any(job["state"] == "CANCELLED" for job in stats["jobs"])
    assert any(event["outcome"] == "cancel" for event in stats["attempts"])
    assert stats["oldest_queued_age_s"] >= 0
    assert {"recovered", "expired", "gc_candidates", "pruned"} <= call("sweep").keys()
    assert call("hold", "idle-machine", "--reason", "owner needs it") == {}
    [hold] = call("fleet")["holds"]
    assert (hold["node"], hold["reason"]) == ("idle-machine", "owner needs it")
    assert call("unhold", "idle-machine") == {}
    assert call("fleet")["holds"] == []
    for operation, state in (("approve", "QUEUED"), ("reject", "REJECTED")):
        priced = call(
            "enqueue",
            "--key",
            operation,
            "--lane",
            "embed",
            "--inv",
            DUMMY_ADDR,
            "--cost",
            "1.00",
        )["results"][0]["job_id"]
        assert call("job", priced)["state"] == "AWAITING_APPROVAL"
        call(operation, priced, "--author", "owner", "--reason", "fixture")
        assert call("job", priced)["state"] == state
    assert main(["-addr", dispatcher.app_addr, "cancel", "not-a-job"]) == 1
    assert "invalid" in capsys.readouterr().err


def test_operator_ack_arguments():
    from dispatch_client.cli import request

    assert request(["-addr", "unix:/unused", "ack", "id", "persisted", "--reason", "stored"]) == (
        "unix:/unused",
        "ack",
        {"job_id": "id", "disposition": "persisted", "reason": "stored"},
    )
    assert request(["-addr", "unix:/unused", "hold", "laptop", "--reason", "wsl restart"]) == (
        "unix:/unused",
        "hold",
        {"node": "laptop", "reason": "wsl restart"},
    )
    assert request(["-addr", "unix:/unused", "unhold", "laptop"]) == (
        "unix:/unused",
        "unhold",
        {"node": "laptop"},
    )
    for operation in ("drain", "resume"):
        assert request(["-addr", "unix:/unused", operation, "worker"]) == (
            "unix:/unused",
            operation,
            {"runner_id": "worker"},
        )


@pytest.mark.parametrize(
    "args",
    [
        ["job"],
        ["fleet", "extra"],
        ["jobs", "--page", "NaN"],
        ["approve", "id"],
        ["enqueue", "--key", "only"],
        ["cancel", "id", "--unknown", "x"],
    ],
)
def test_operator_rejects_invalid_arguments(args):
    from dispatch_client.cli import request

    with pytest.raises(SystemExit):
        request(["-addr", "unix:/unused", *args])


def test_client_rejects_reply_from_another_request(dispatcher, monkeypatch):
    monkeypatch.setattr(
        frame,
        "read_message",
        lambda sock: {
            "v": frame.CONTRACT_VERSION,
            "type": "fleet_result",
            "id": "different",
            "body": {"runners": []},
        },
    )
    with (
        DispatchClient(dispatcher.app_addr, retry_requests=False) as client,
        pytest.raises(frame.FrameError, match="reply ID"),
    ):
        client.fleet()


def test_ref_verbs_against_real_dispatcher(dispatcher):
    """End-to-end ref_put/ref_get/ref_ls/ref_rm against the real Go dispatcherd."""
    digest_a = "sha256:" + "1" * 64
    digest_b = "sha256:" + "2" * 64

    with DispatchClient(dispatcher.app_addr, retry_requests=False) as client:
        assert client.ref_ls() == []

        put_a = client.ref_put("datasets/audio/ep1.mp3", digest_a, media_type="audio/mpeg")
        assert put_a["uri"] == "datasets/audio/ep1.mp3"
        assert put_a["digest"] == digest_a
        assert put_a["media_type"] == "audio/mpeg"
        assert isinstance(put_a["updated_ts"], int) and put_a["updated_ts"] > 0

        put_b = client.ref_put("models/whisper/v3", digest_b)
        assert put_b["uri"] == "models/whisper/v3"
        assert put_b["digest"] == digest_b

        assert client.ref_get("datasets/audio/ep1.mp3") == put_a
        assert [r["uri"] for r in client.ref_ls()] == [
            "datasets/audio/ep1.mp3",
            "models/whisper/v3",
        ]
        assert [r["uri"] for r in client.ref_ls(prefix="datasets/")] == ["datasets/audio/ep1.mp3"]

        # Upsert updates digest in place.
        updated = client.ref_put("datasets/audio/ep1.mp3", digest_b)
        assert updated["digest"] == digest_b
        assert client.ref_get("datasets/audio/ep1.mp3")["digest"] == digest_b

        # Delete is idempotent.
        client.ref_rm("datasets/audio/ep1.mp3")
        client.ref_rm("datasets/audio/ep1.mp3")
        assert [r["uri"] for r in client.ref_ls()] == ["models/whisper/v3"]

        with pytest.raises(DispatchError) as missing:
            client.ref_get("datasets/audio/ep1.mp3")
        assert missing.value.code == "gone"

        with pytest.raises(DispatchError) as bad_uri:
            client.ref_put("../escape", digest_a)
        assert bad_uri.value.code == "invalid"
