"""Tests for DispatchPlaneExecutor, RemoteStore, CompletionWorker, and real dispatcherd wiring."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import (
    AckDisposition,
    AckResult,
    ActionRecord,
    ArtifactRef,
    BudgetExceededError,
    BundleLimitError,
    BurstLaneSpec,
    CasMissError,
    CompletionEvent,
    CompletionWorker,
    DirtyConfig,
    DirtyTreeError,
    DispatchPlaneExecutor,
    EnvLock,
    EnvLockEntry,
    EnvSpec,
    File,
    IntegrityError,
    NoQualifiedTargetError,
    PlatformConfig,
    Provenance,
    RemoteStore,
    Resources,
    SubmittedJob,
    TargetSpec,
    pack_dirty_bundle,
    select_target,
    stage,
    stage_code_digest,
    use_executor,
)
from work.hashing import canonical_json, sha256_bytes


class _NotFoundError(RuntimeError):
    status = 404


class CasConflictError(RuntimeError):
    status = 409


class _GoneError(RuntimeError):
    code = "gone"


class FakeCasClient:
    """In-memory Wave-0-compatible CAS + `/ac/` fake."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.ac_clean: dict[str, dict[str, Any]] = {}
        self.ac_dirty: dict[tuple[str, str], dict[str, Any]] = {}
        self.fail_get: bool = False
        self.conflict_on_clean_ac_put: bool = False
        self.events: list[str] = []

    def head(self, address: str) -> int | None:
        raw = self.blobs.get(address)
        return len(raw) if raw is not None else None

    def get(self, address: str) -> bytes:
        if self.fail_get:
            raise ConnectionError("CAS temporarily unreachable")
        if address not in self.blobs:
            raise _NotFoundError(f"404 {address}")
        return self.blobs[address]

    def get_to_file(self, address: str, dest: str | Path) -> int:
        data = self.get(address)
        p = Path(dest)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return len(data)

    def put(self, data: bytes) -> str:
        addr = sha256_bytes(data)
        self.blobs[addr] = data
        return addr

    def put_file(self, src: str | Path, sha256_hex: str | None = None) -> str:
        return self.put(Path(src).read_bytes())

    def get_json(self, address: str) -> Any:
        return json.loads(self.get(address).decode("utf-8"))

    def put_folder(self, src: str | Path) -> str:
        entries: list[dict[str, Any]] = []
        root = Path(src)
        for fp in sorted(root.rglob("*")):
            if fp.is_file():
                data = fp.read_bytes()
                addr = self.put(data)
                entries.append(
                    {"path": fp.relative_to(root).as_posix(), "address": addr, "size": len(data)}
                )
        return self.put(canonical_json({"kind": "manifest/v0", "entries": entries}).encode("utf-8"))

    def get_folder(self, address: str, dest: str | Path) -> int:
        manifest = self.get_json(address)
        root = Path(dest)
        root.mkdir(parents=True, exist_ok=True)
        for entry in manifest["entries"]:
            self.get_to_file(entry["address"], root / entry["path"])
        return len(manifest["entries"])

    def ac_get(
        self, key_hex: str, *, namespace: str = "clean", identity: str | None = None
    ) -> dict[str, Any] | None:
        if namespace == "dirty" and identity is not None:
            return self.ac_dirty.get((identity, key_hex))
        return self.ac_clean.get(key_hex)

    def ac_put(
        self,
        key_hex: str,
        payload: dict[str, Any],
        *,
        namespace: str = "clean",
        identity: str | None = None,
    ) -> None:
        self.events.append(f"ac_put:{namespace}")
        if namespace == "dirty" and identity is not None:
            self.ac_dirty[(identity, key_hex)] = payload
        else:
            if self.conflict_on_clean_ac_put:
                raise CasConflictError("already_exists")
            self.ac_clean[key_hex] = payload


class FakePlaneClient:
    """In-memory Wave-0-compatible dispatcher plane fake matching wire error codes."""

    def __init__(self, cas: FakeCasClient) -> None:
        self.cas = cas
        self.enqueued: list[dict[str, Any]] = []
        self.acks: list[tuple[str, str]] = []
        self.ack_records: list[tuple[str, str, str | None]] = []
        self.refs: dict[str, dict[str, Any]] = {}
        self.completion_queue: list[dict[str, Any]] = []
        self.fleet_runners: list[dict[str, Any]] = []
        self.wait_handler: Any = None
        self.subscribe_calls: int = 0
        self.stop_calls: int = 0
        self.fail_ref_get: bool = False
        self._counter = 0

    def enqueue(self, jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for job in jobs:
            self._counter += 1
            jid = f"j_{self._counter:026d}"
            self.enqueued.append({"job_id": jid, **job})
            out.append({"job_key": job["job_key"], "job_id": jid, "created": True})
        return out

    def wait(self, job_id: str) -> dict[str, Any]:
        if self.wait_handler is not None:
            return dict(self.wait_handler(job_id, self.enqueued[-1]))
        raise NotImplementedError

    def ack(self, job_id: str, disposition: str, reason: str | None = None) -> None:
        self.cas.events.append(f"ack:{disposition}")
        self.acks.append((job_id, disposition))
        self.ack_records.append((job_id, disposition, reason))

    def stop_completions(self) -> None:
        self.stop_calls += 1

    def completions(self) -> Iterator[dict[str, Any]]:
        self.subscribe_calls += 1
        acked_ids = {jid for jid, _ in self.acks}
        for comp in list(self.completion_queue):
            if str(comp.get("job_id")) not in acked_ids:
                yield comp

    def fleet(self) -> list[dict[str, Any]]:
        return list(self.fleet_runners)

    def ref_put(self, uri: str, digest: str, media_type: str = "") -> dict[str, Any]:
        entry = {"uri": uri, "digest": digest, "media_type": media_type, "updated_ts": 1}
        self.refs[uri] = entry
        return entry

    def ref_get(self, uri: str) -> dict[str, Any]:
        if self.fail_ref_get:
            raise ConnectionError("plane unreachable")
        if uri not in self.refs:
            raise _GoneError(f"gone: {uri}")
        return self.refs[uri]

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        return [v for k, v in sorted(self.refs.items()) if k.startswith(prefix)]

    def ref_rm(self, uri: str) -> None:
        self.refs.pop(uri, None)


def _wire_file_result(inv_addr: str, digest: str, size: int, filename: str) -> dict[str, Any]:
    """Realistic wire `action_result/v0` (no `Output.filename`; filename lives in `meta`)."""
    return {
        "kind": "action_result/v0",
        "invocation_address": inv_addr,
        "outputs": {"out": {"address": digest, "size": size, "kind": "blob"}},
        "metrics": {"wall_s": 1},
        "meta": {"result": {"__slot__": "out", "filename": filename, "meta": None}},
        "runner": {"node": "laptop", "version": "0.11"},
    }


def _init_git_repo(repo: Path) -> str:
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / ".gitignore").write_text("*.tmp\ndebug_dumps/\n__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "gpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "data").mkdir()
    (pkg / "data" / "keep.txt").write_text("keep", encoding="utf-8")
    (pkg / "data" / "ignored.tmp").write_text("x" * 2048, encoding="utf-8")
    (pkg / "stage_a.py").write_text(
        "from work import File, stage\n"
        "@stage(gpu='6g', data_files=['gpkg/data'])\n"
        "def run_a(x: File[None]) -> File[None]:\n"
        "    return x\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


@dataclass(frozen=True)
class DualOut:
    first: File[None]
    second: File[None]


@stage(gpu="6g")
def remote_dual_producer(inp: File[None]) -> DualOut:
    return DualOut(first=inp, second=inp)


@stage(gpu="6g")
def remote_downstream(mid: File[None]) -> File[None]:
    return mid


def test_select_target_predicates_and_tie_breaker() -> None:
    targets = [
        TargetSpec(
            node="cloud-bw",
            lane="cr-bw",
            tier="cloud",
            vram_mb=96000,
            ram_mb=65536,
            cost_usd_per_hour=Decimal("4.50"),
        ),
        TargetSpec(
            node="cloud-l4",
            lane="cr-l4",
            tier="cloud",
            vram_mb=24576,
            ram_mb=32768,
            cost_usd_per_hour=Decimal("0.90"),
        ),
        TargetSpec(node="bigboi", lane="lan", tier="lan", vram_mb=8192, ram_mb=65536),
        TargetSpec(node="laptop", lane="local", tier="local", vram_mb=12288, ram_mb=32768),
    ]
    assert select_target(Resources(gpu="required", min_vram_mb=6144), targets).node == "laptop"
    busy_local = [
        TargetSpec(**{**t.__dict__, "idle": False}) if t.node == "laptop" else t for t in targets
    ]
    assert select_target(Resources(gpu="required", min_vram_mb=6144), busy_local).node == "bigboi"
    with pytest.raises(BudgetExceededError):
        select_target(Resources(gpu="required", min_vram_mb=18000), targets)
    assert (
        select_target(
            Resources(gpu="required", min_vram_mb=18000), targets, budget_usd=Decimal("1.00")
        ).node
        == "cloud-l4"
    )
    with pytest.raises(NoQualifiedTargetError):
        select_target(
            Resources(gpu="required", min_vram_mb=200000), targets, budget_usd=Decimal("10.00")
        )


def test_dirty_bundle_gitignore_size_cap_and_clean_fail_closed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head_sha = _init_git_repo(repo)
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="abcd1234", local_staging_dir=tmp_path / "stage")

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg.stage_a")
        bundle = pack_dirty_bundle(
            mod.run_a, repo_root=repo, store=store, respect_gitignore=True, max_dirty_bundle_mb=25
        )
        paths = [e["path"] for e in cas.get_json(bundle.digest)["entries"]]
        assert "gpkg/stage_a.py" in paths
        assert "gpkg/__init__.py" in paths
        assert "gpkg/data/keep.txt" in paths
        assert "gpkg/data/ignored.tmp" not in paths

        (repo / "gpkg" / "data" / "huge.bin").write_bytes(b"0" * (2 * 1024 * 1024))
        with pytest.raises(BundleLimitError):
            pack_dirty_bundle(
                mod.run_a,
                repo_root=repo,
                store=store,
                respect_gitignore=True,
                max_dirty_bundle_mb=1,
            )

        platform = PlatformConfig(
            project_name="demo",
            default_env="pose",
            envs={"pose": EnvSpec(name="pose", image="pose/deps", base_abi="cu130")},
            dirty=DirtyConfig(respect_gitignore=True, max_dirty_bundle_mb=25),
        )
        env_lock = EnvLock(
            envs={
                "pose": EnvLockEntry(
                    env_name="pose",
                    image_digest="sha256:" + "1" * 64,
                    image_revision=head_sha,
                    env_compat_key="sha256:" + "2" * 64,
                    base_abi="cu130",
                    uv_lock_slice_hash="sha256:" + "3" * 64,
                )
            }
        )
        sample_in = tmp_path / "in.bin"
        sample_in.write_bytes(b"abc")

        clean_ex = DispatchPlaneExecutor(
            store, plane, platform, env_lock=env_lock, repo_root=repo, clean=True
        )
        with pytest.raises(DirtyTreeError, match="uncommitted changes"):
            clean_ex.lookup(mod.run_a, (File.from_path(sample_in),), {})

        err_buf = io.StringIO()
        auto_ex = DispatchPlaneExecutor(
            store, plane, platform, env_lock=env_lock, repo_root=repo, clean=False, stderr=err_buf
        )
        auto_ex.lookup(mod.run_a, (File.from_path(sample_in),), {})
        assert "WARNING: Dirty git tree detected" in err_buf.getvalue()
        assert "/ac/dirty/abcd1234/" in err_buf.getvalue()

        (repo / "gpkg" / "data" / "huge.bin").unlink()
        wrong_lock = EnvLock(
            envs={
                "pose": EnvLockEntry(
                    env_name="pose",
                    image_digest="sha256:" + "1" * 64,
                    image_revision="deadbeef" * 5,
                    env_compat_key="sha256:" + "2" * 64,
                    base_abi="cu130",
                    uv_lock_slice_hash="sha256:" + "3" * 64,
                )
            }
        )
        with pytest.raises(DirtyTreeError, match="image revision"):
            DispatchPlaneExecutor(
                store, plane, platform, env_lock=wrong_lock, repo_root=repo, clean=True
            ).lookup(mod.run_a, (File.from_path(sample_in),), {})

        assert (
            DispatchPlaneExecutor(
                store, plane, platform, env_lock=env_lock, repo_root=repo, clean=True
            ).lookup(mod.run_a, (File.from_path(sample_in),), {})
            is None
        )
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg" or name.startswith("gpkg."):
                del sys.modules[name]


def test_dirty_slot_work_code_reserved_params_and_submit_budget_cap(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="reserved parameter"):
        @stage
        def bad_code(work_code: File[None]) -> File[None]:
            return work_code

    with pytest.raises(ValueError, match="reserved parameter"):
        @stage
        def bad_dirty(_work_dirty: bool = False) -> bool:
            return _work_dirty

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="cafe02", local_staging_dir=tmp_path / "st")
    platform = PlatformConfig(
        project_name="demo",
        default_env="pose",
        envs={"pose": EnvSpec(name="pose", image="pose/deps", base_abi="cu130")},
    )
    cloud = TargetSpec(
        node="cr-l4",
        lane="cloud-l4",
        tier="cloud",
        vram_mb=24576,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("60.00"),
        estimated_wall_s=60,
    )
    ex = DispatchPlaneExecutor(
        store,
        plane,
        platform,
        repo_root=repo,
        targets=[cloud],
        dirty=True,
        budget_usd=Decimal("2.00"),
    )

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg.stage_a")
        in_f = tmp_path / "in.bin"
        in_f.write_bytes(b"hello")
        with use_executor(ex):
            # 1. Negative budget rejected.
            with pytest.raises(ValueError, match="budget_usd"):
                mod.run_a.submit(File.from_path(in_f), job_key="neg", budget_usd=Decimal("-1.00"))
            # 2. Explicit $0.00 per-call budget MUST NOT widen to executor's $2.00!
            with pytest.raises(BudgetExceededError):
                mod.run_a.submit(File.from_path(in_f), job_key="zero", budget_usd=Decimal("0.00"))
            # 3. $5.00 per-call budget is capped at min($5.00, $2.00) = $2.00!
            with pytest.raises(BudgetExceededError):
                mod.run_a.submit(
                    File.from_path(in_f),
                    job_key="capped",
                    budget_usd=Decimal("5.00"),
                    cost_estimate_usd=Decimal("3.00"),
                )
            # 4. Omitted budget defaults to executor's $2.00; attaches work_code + _work_dirty!
            sub = mod.run_a.submit(
                File.from_path(in_f), job_key="dirty-1", cost_estimate_usd=Decimal("1.50")
            )
        assert isinstance(sub, SubmittedJob)
        inv = cas.get_json(plane.enqueued[-1]["invocation_address"])
        assert "work_code" in inv["inputs"] and inv["inputs"]["work_code"]["kind"] == "manifest"
        assert "code" not in inv["inputs"]
        assert inv["params"]["_work_dirty"] is True
        assert plane.enqueued[-1]["cost_estimate_usd"] == "1.50"
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg" or name.startswith("gpkg."):
                del sys.modules[name]


def test_fleet_targets_health_all_lanes_and_configurable_egress(tmp_path: Path) -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    plane.fleet_runners = [
        {"node": "off", "lanes": ["gpu"], "online": False, "vram_free_mb": 24000},
        {"node": "q", "lanes": ["gpu"], "online": True, "quarantined": True, "vram_free_mb": 24000},
        {"node": "d", "lanes": ["gpu"], "online": True, "draining": True, "vram_free_mb": 24000},
        {"node": "h", "lanes": ["gpu"], "online": True, "held": True, "vram_free_mb": 24000},
        {
            "node": "busy",
            "lanes": ["gpu"],
            "online": True,
            "vram_free_mb": 12000,
            "running_jobs": 1,
        },
        {
            "node": "ok",
            "lanes": ["cpu", "net-lane"],
            "online": True,
            "vram_free_mb": 8192,
            "running_jobs": 0,
        },
    ]
    store = RemoteStore(cas, plane, identity_hex="aa", local_staging_dir=tmp_path / "st")
    platform = PlatformConfig(
        project_name="demo",
        default_env="net",
        envs={"net": EnvSpec(name="net", image="app:1", base_abi="cu130", egress="allowed")},
    )
    ex = DispatchPlaneExecutor(
        store,
        plane,
        platform,
        repo_root=tmp_path,
        lane_egress={"net-lane": "allowed"},
        dirty=False,
    )
    derived = ex._fleet_targets()
    assert [(t.node, t.lane, t.idle, t.egress) for t in derived] == [
        ("busy", "gpu", False, "none"),
        ("ok", "cpu", True, "none"),
        ("ok", "net-lane", True, "allowed"),
    ]
    chosen = select_target(Resources(egress="allowed"), derived)
    assert chosen.lane == "net-lane"


def test_multi_output_cas_miss_recovery_ac_before_ack_and_clean_409(tmp_path: Path) -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="dev1", local_staging_dir=tmp_path / "st")
    platform = PlatformConfig(
        project_name="demo",
        default_env="pose",
        envs={"pose": EnvSpec(name="pose", image="pose/deps", base_abi="cu130")},
    )
    target = TargetSpec(node="laptop", lane="gpu", tier="local", vram_mb=12288, ram_mb=32768)
    ex = DispatchPlaneExecutor(
        store,
        plane,
        platform,
        repo_root=Path(__file__).resolve().parent,
        targets=[target],
        dirty=False,
    )

    # SUCCEEDED job with historical cas_miss in timeline MUST NOT trigger cas_miss recovery.
    assert not ex._is_cas_miss_view(
        {"state": "SUCCEEDED", "timeline": [{"attempt": 1, "reason": "cas_miss"}]}
    )
    assert ex._is_cas_miss_view({"state": "FAILED", "reason": "input_evicted"})

    in_f = tmp_path / "raw.bin"
    in_f.write_bytes(b"source-video")
    in_handle = File.from_path(in_f)

    # Seed stale /ac/clean/ for multi-output producer pointing to EVICTED first blob!
    evicted_first = sha256_bytes(b"evicted-first")
    evicted_second = sha256_bytes(b"evicted-second")
    prep = ex._prepare(remote_dual_producer, (in_handle,), {})
    stale = ActionRecord(
        action_key=prep.action_key,
        invocation_address=sha256_bytes(b"old-inv"),
        op=remote_dual_producer.op,
        env_compat_key="e",
        stage_code_digest="c",
        semantic_params={},
        inputs={},
        outputs={
            "out__first": {"address": evicted_first, "size": 13, "kind": "blob"},
            "out__second": {"address": evicted_second, "size": 14, "kind": "blob"},
        },
        meta={
            "result": {
                "__dc__": {
                    "first": {"__slot__": "out__first", "filename": "first.bin", "meta": None},
                    "second": {"__slot__": "out__second", "filename": "second.bin", "meta": None},
                }
            }
        },
        provenance=Provenance(
            action_key=prep.action_key,
            op=remote_dual_producer.op,
            env_compat_key="e",
            stage_code_digest="c",
        ),
    )
    store.ac_put(stale, dirty=False)
    fresh_first = cas.put(b"fresh-first-bytes")
    fresh_second = cas.put(b"fresh-second-bytes")
    final_digest = cas.put(b"final-out")
    cas.events.clear()
    cas.conflict_on_clean_ac_put = True  # Clean 409 conflict MUST be treated as idempotent!

    def _wait_sim(job_id: str, job: dict[str, Any]) -> dict[str, Any]:
        inv = cas.get_json(job["invocation_address"])
        if inv["op"] == remote_downstream.op:
            if inv["inputs"]["mid"]["address"] not in cas.blobs:
                return {"job_id": job_id, "state": "FAILED", "reason": "input_evicted"}
            return {
                "job_id": job_id,
                "state": "PERSISTING",
                "action_result": _wire_file_result(
                    job["invocation_address"],
                    final_digest,
                    len(cas.blobs[final_digest]),
                    "final.bin",
                ),
            }
        return {
            "job_id": job_id,
            "state": "PERSISTING",
            "action_result": {
                "kind": "action_result/v0",
                "invocation_address": job["invocation_address"],
                "outputs": {
                    "out__first": {
                        "address": fresh_first,
                        "size": len(cas.blobs[fresh_first]),
                        "kind": "blob",
                    },
                    "out__second": {
                        "address": fresh_second,
                        "size": len(cas.blobs[fresh_second]),
                        "kind": "blob",
                    },
                },
                "metrics": {"wall_s": 1},
                "meta": stale.meta,
                "runner": {"node": "laptop", "version": "0.11"},
            },
        }

    plane.wait_handler = _wait_sim
    with use_executor(ex):
        dual = remote_dual_producer.run(in_handle)
        # Pass ONLY dual.first (NOT whole DualOut) to downstream -> must substitute fresh_first!
        final = remote_downstream.run(dual.first)
    assert final.ref is not None and final.ref.digest == final_digest
    ops_run = [cas.get_json(j["invocation_address"])["op"] for j in plane.enqueued]
    assert ops_run == [remote_downstream.op, remote_dual_producer.op, remote_downstream.op]
    # Verify ac_put ALWAYS runs BEFORE ack("persisted")!
    assert cas.events == ["ac_put:clean", "ack:persisted", "ac_put:clean", "ack:persisted"]

    # RemoteStore.ref_get returns None ONLY on gone, re-raises transport errors; checks blob size.
    assert store.ref_get("ref://missing/item") is None
    plane.fail_ref_get = True
    with pytest.raises(ConnectionError, match="plane unreachable"):
        store.ref_get("ref://missing/item")
    with pytest.raises(IntegrityError, match="Blob size mismatch"):
        store.materialize_blob(
            ArtifactRef(digest=final_digest, size_bytes=999, kind="blob"), tmp_path / "bad.bin"
        )
    # Empty cas_inputs on cas_miss raises CasMissError (no StopIteration).
    @stage(gpu="6g")
    def empty_inputs() -> File[None]:
        return File(ref=ArtifactRef(digest=final_digest, size_bytes=len(b"final-out")))

    plane.wait_handler = lambda jid, _j: {"job_id": jid, "state": "FAILED", "reason": "cas_miss"}
    with use_executor(ex), pytest.raises(CasMissError):
        empty_inputs.run()


def test_shared_collect_stage_files_dot_git_ancestors_and_real_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "repo2"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)

    pkg = repo / "gpkg2"
    nested = pkg / "sub" / "inner"
    nested.mkdir(parents=True)
    (pkg / "__init__.py").write_text("TOP = 1\n", encoding="utf-8")
    (pkg / "sub" / "__init__.py").write_text("SUB = 2\n", encoding="utf-8")
    (nested / "__init__.py").write_text("INNER = 3\n", encoding="utf-8")
    (pkg / "plugin.py").write_text("PLUG = 4\n", encoding="utf-8")
    (nested / "entry.py").write_text(
        "from work import File, stage\n"
        "@stage(data_files=['.'], dynamic_modules=['gpkg2.plugin'])\n"
        "def run_nested(x: File[None]) -> File[None]:\n"
        "    return x\n",
        encoding="utf-8",
    )

    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="cc", local_staging_dir=tmp_path / "st")

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg2.sub.inner.entry")
        # Both stage_code_digest and pack_dirty_bundle share collect_stage_files!
        d1, hashed_files = stage_code_digest(
            mod.run_nested.fn,
            data_files=mod.run_nested.data_files,
            dynamic_modules=mod.run_nested.dynamic_modules,
            project_roots=[repo],
        )
        bundle = pack_dirty_bundle(
            mod.run_nested, repo_root=repo, store=store, respect_gitignore=False
        )
        bundle_paths = [e["path"] for e in cas.get_json(bundle.digest)["entries"]]
        assert sorted(hashed_files.keys()) == sorted(bundle_paths)
        assert not any(p == ".git" or p.startswith(".git/") or "/.git/" in p for p in bundle_paths)
        for expected in (
            "gpkg2/__init__.py",
            "gpkg2/sub/__init__.py",
            "gpkg2/sub/inner/__init__.py",
            "gpkg2/plugin.py",
            "gpkg2/sub/inner/entry.py",
        ):
            assert expected in bundle_paths

        # Editing ancestor __init__.py MUST change stage_code_digest!
        (pkg / "__init__.py").write_text("TOP = 99\n", encoding="utf-8")
        d2, _ = stage_code_digest(
            mod.run_nested.fn,
            data_files=mod.run_nested.data_files,
            dynamic_modules=mod.run_nested.dynamic_modules,
            project_roots=[repo],
        )
        assert d1 != d2
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg2" or name.startswith("gpkg2."):
                del sys.modules[name]


def test_pack_dirty_bundle_rejects_real_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "sym_repo"
    pkg = repo / "sympkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "real.txt").write_text("ok", encoding="utf-8")
    (pkg / "entry.py").write_text(
        "from work import File, stage\n"
        "@stage(data_files=['sympkg'])\n"
        "def run_sym(x: File[None]) -> File[None]:\n"
        "    return x\n",
        encoding="utf-8",
    )
    try:
        os.symlink(pkg / "real.txt", pkg / "link.txt")
    except OSError:
        pytest.skip("OS does not allow creating symlinks in this environment")
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="dd", local_staging_dir=tmp_path / "st")
    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("sympkg.entry")
        with pytest.raises(ValueError, match="Symlink"):
            pack_dirty_bundle(mod.run_sym, repo_root=repo, store=store, respect_gitignore=False)
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "sympkg" or name.startswith("sympkg."):
                del sys.modules[name]


def test_completion_worker_resubscribe_reject_interruptible_close(tmp_path: Path) -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    events: list[str] = []
    fail_once = {"flag": True}

    with CompletionWorker(plane, cas, resubscribe_backoff_s=0.0) as worker:
        staging = worker._staging_root
        # Worker MUST NOT create any SQLite DB file.
        assert list(staging.rglob("*.sqlite3")) == []

        @worker.on_complete(remote_downstream)
        def handle_done(job_key: str, result: File[None], prov: Provenance) -> AckDisposition:
            events.append(f"{job_key}:{result.path.read_text(encoding='utf-8')}:{prov.runner_node}")
            if fail_once["flag"]:
                fail_once["flag"] = False
                raise RuntimeError("transient DB hiccup")
            assert plane.acks == []
            return AckDisposition.PERSISTED

        inv_addr = cas.put(
            canonical_json(
                {
                    "kind": "invocation/v0",
                    "op": remote_downstream.op,
                    "op_version": 1,
                    "params": {},
                    "inputs": {},
                }
            ).encode("utf-8")
        )
        out_addr = cas.put(b"transcript-json")
        comp = {
            "job_id": "j_00000000000000000000000001",
            "job_key": "ep-42",
            "action_result": _wire_file_result(inv_addr, out_addr, 15, "out.json"),
        }
        plane.completion_queue = [comp]
        errors: list[tuple[str, str]] = []
        acked = worker.run(max_events=2, on_error=lambda jid, exc: errors.append((jid, str(exc))))
        assert acked == 1
        assert len(errors) == 1
        assert plane.subscribe_calls == 2
        assert plane.stop_calls >= 1
        assert plane.acks == [("j_00000000000000000000000001", "persisted")]
        assert events == ["ep-42:transcript-json:laptop", "ep-42:transcript-json:laptop"]

    assert not staging.exists()

    # Verify close() immediately interrupts long resubscribe backoff via threading.Event!
    worker2 = CompletionWorker(plane, cas, staging_dir=tmp_path / "w2", resubscribe_backoff_s=30.0)
    plane.acks.clear()
    cas.fail_get = True
    plane.completion_queue = [comp]

    @worker2.on_complete(remote_downstream)
    def never_called(job_key: str, result: File[None], prov: Provenance) -> AckDisposition:
        return AckDisposition.REJECTED

    t0 = time.monotonic()
    stopper = threading.Timer(0.05, worker2.close)
    stopper.start()
    try:
        assert worker2.run(max_events=5) == 0
    finally:
        stopper.cancel()
    assert time.monotonic() - t0 < 2.0


def test_completion_worker_event_action_result_and_ack_reasons(tmp_path: Path) -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    inv_addr = cas.put(
        canonical_json(
            {
                "kind": "invocation/v0",
                "op": remote_downstream.op,
                "op_version": 1,
                "params": {"threshold": "0.5"},
                "inputs": {},
            }
        ).encode("utf-8")
    )
    out_addr = cas.put(b"pdb-structure-bytes")
    raw_ar = _wire_file_result(inv_addr, out_addr, len(b"pdb-structure-bytes"), "model.pdb")

    def _comp(jid: str, key: str) -> dict[str, Any]:
        return {"job_id": jid, "job_key": key, "action_result": raw_ar}

    seen_events: list[CompletionEvent[File[None]]] = []
    returns: list[Any] = [
        None,
        "persisted",
        AckResult(AckDisposition.REJECTED, reason="invalid pdb"),
        ("rejected", "nan coordinates"),
    ]

    with CompletionWorker(plane, cas, staging_dir=tmp_path / "ev_stage") as worker:
        @worker.on_complete(remote_downstream)
        def on_done(
            event: CompletionEvent[File[None]],
        ) -> AckDisposition | AckResult | str | tuple[str, str] | None:
            seen_events.append(event)
            assert event.result.path.read_bytes() == b"pdb-structure-bytes"
            assert event.action_result == raw_ar
            assert event.invocation["params"] == {"threshold": "0.5"}
            val: AckDisposition | AckResult | str | tuple[str, str] | None = returns.pop(0)
            return val

        assert worker.process_one(_comp("j_1", "k1")) is AckDisposition.PERSISTED
        assert worker.process_one(_comp("j_2", "k2")) is AckDisposition.PERSISTED
        assert worker.process_one(_comp("j_3", "k3")) is AckDisposition.REJECTED
        assert worker.process_one(_comp("j_4", "k4")) is AckDisposition.REJECTED

        assert len(seen_events) == 4
        assert seen_events[0].job_id == "j_1" and seen_events[0].job_key == "k1"
        assert seen_events[0].op == remote_downstream.op
        assert plane.ack_records == [
            ("j_1", "persisted", None),
            ("j_2", "persisted", None),
            ("j_3", "rejected", "invalid pdb"),
            ("j_4", "rejected", "nan coordinates"),
        ]

        # Invalid disposition string MUST fail without acking!
        returns.append("bogus_disposition")
        with pytest.raises(ValueError):
            worker.process_one(_comp("j_5", "k5"))
        assert len(plane.ack_records) == 4


def test_burst_lane_scale_to_zero_selection_and_cost_estimate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import cli, load_platform_config

    plat_file = tmp_path / "platform.toml"
    plat_file.write_text(
        '[project]\nname = "pose"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/deps"\nbase_abi = "cu130"\n'
        '[burst.pose-cloudrun]\n'
        'node = "cr-l4"\n'
        'tier = "cloud"\n'
        'vram_mb = 24576\n'
        'ram_mb = 32768\n'
        'cost_usd_per_hour = "0.90"\n'
        'est_wall_s = 300\n'
        'min_cost_estimate_usd = "0.05"\n',
        encoding="utf-8",
    )
    platform = load_platform_config(plat_file)
    assert "pose-cloudrun" in platform.burst_lanes
    assert platform.burst_lanes["pose-cloudrun"] == BurstLaneSpec(
        lane="pose-cloudrun",
        node="cr-l4",
        tier="cloud",
        vram_mb=24576,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("0.90"),
        est_wall_s=300.0,
        min_cost_estimate_usd=Decimal("0.05"),
    )

    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    plane.fleet_runners = []  # Scale-to-zero: ZERO online runners!
    store = RemoteStore(cas, plane, identity_hex="ab" * 16, local_staging_dir=tmp_path / "st")
    in_f = tmp_path / "in.bin"
    in_f.write_bytes(b"burst-in")
    out_digest = cas.put(b"burst-out")
    plane.wait_handler = lambda jid, job: {
        "job_id": jid,
        "state": "PERSISTING",
        "action_result": _wire_file_result(
            job["invocation_address"], out_digest, len(b"burst-out"), "out.bin"
        ),
    }

    # 1. Refused at budget $0.00 when fleet is empty and only metered burst exists!
    zero_ex = DispatchPlaneExecutor(
        store, plane, platform, repo_root=Path(__file__).resolve().parent,
        dirty=False, budget_usd=Decimal("0.00"),
    )
    with use_executor(zero_ex), pytest.raises(BudgetExceededError):
        remote_downstream.run(File.from_path(in_f))

    # 2. Authorized at budget $1.50 -> wakes pose-cloudrun with cost_estimate_usd > 0.00!
    burst_ex = DispatchPlaneExecutor(
        store, plane, platform, repo_root=Path(__file__).resolve().parent,
        dirty=False, budget_usd=Decimal("1.50"),
    )
    with use_executor(burst_ex):
        res = remote_downstream.run(File.from_path(in_f))
    assert res.ref is not None and res.ref.digest == out_digest
    assert plane.enqueued[-1]["lane"] == "pose-cloudrun"
    assert Decimal(plane.enqueued[-1]["cost_estimate_usd"]) == Decimal("0.08")

    # 3. Online free LAN runner beats burst; explicit --lane + --cost-estimate overrides to burst!
    plane.fleet_runners = [
        {
            "node": "bigboi",
            "lanes": ["gpu"],
            "online": True,
            "running_jobs": 0,
            "vram_free_mb": 8192,
        }
    ]
    in_f2 = tmp_path / "in2.bin"
    in_f2.write_bytes(b"burst-in-2")
    with use_executor(burst_ex):
        remote_downstream.run(File.from_path(in_f2))
    assert plane.enqueued[-1]["lane"] == "gpu"
    assert "cost_estimate_usd" not in plane.enqueued[-1]

    # CLI --lane pose-cloudrun --cost-estimate 0.42 threads through cleanly!
    cred = tmp_path / "cred.json"
    cred.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(cli, "_connect_remote_clients", lambda _a, _c, _p: (plane, cas, "ab" * 32))
    in_f3 = tmp_path / "in3.bin"
    in_f3.write_bytes(b"burst-in-3")
    p_out, p_err = io.StringIO(), io.StringIO()
    rc = cli.main(
        [
            "plan",
            f"{remote_downstream.fn.__module__}:remote_downstream",
            "--no-local",
            "--dirty",
            "--addr",
            "127.0.0.1:7700",
            "--cas-url",
            "http://127.0.0.1:8080",
            "--credential",
            str(cred),
            "--platform",
            str(plat_file),
            "--cas-dir",
            str(tmp_path / "st_cli"),
            "--budget",
            "1.50",
            "--lane",
            "pose-cloudrun",
            "--cost-estimate",
            "0.42",
            "--input",
            f"mid={in_f3}",
        ],
        stdout=p_out,
        stderr=p_err,
    )
    assert rc == 0, p_err.getvalue()
    assert "cr-l4" in p_out.getvalue()


def _find_go_binary() -> str | None:
    return shutil.which("go") or (
        r"C:\Users\aryan\go-sdk\go\bin\go.exe"
        if Path(r"C:\Users\aryan\go-sdk\go\bin\go.exe").is_file()
        else None
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_real_dispatcherd_remote_store_and_executor(tmp_path: Path) -> None:
    """End-to-end test against REAL Go `dispatcherd` + REAL `dispatch_client.DispatchClient`."""
    go_bin = _find_go_binary()
    repo_root = Path(__file__).resolve().parents[2]
    client_dir = repo_root / "client"
    if go_bin is None or not (repo_root / "dispatcher" / "cmd" / "dispatcherd").is_dir():
        pytest.skip("Go toolchain or dispatcherd source unavailable")

    bin_path = tmp_path / ("dispatcherd.exe" if os.name == "nt" else "dispatcherd")
    subprocess.run(
        [
            go_bin,
            "-C",
            str(repo_root),
            "build",
            "-o",
            str(bin_path),
            "./dispatcher/cmd/dispatcherd",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    app_port, runner_port = _free_port(), _free_port()
    app_addr, runner_addr = f"127.0.0.1:{app_port}", f"127.0.0.1:{runner_port}"
    cfg = tmp_path / "plane.toml"
    cfg.write_text(
        f'db_path = "{(tmp_path / "dispatch.db").as_posix()}"\n'
        f'runner_listen = "{runner_addr}"\n'
        f'app_listen = "{app_addr}"\n'
        "wait_for_executor = true\n"
        "lease_ttl_s = 60\n"
        "sweep_interval_s = 1\n"
        "[budget]\n"
        'cap_usd = "10.00"\n',
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [str(bin_path), "-config", str(cfg)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    sys.path.insert(0, str(client_dir))
    try:
        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", app_port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)

        dc_mod: Any = importlib.import_module("dispatch_client")
        frame_mod: Any = importlib.import_module("dispatch_client.frame")
        cas = FakeCasClient()

        with dc_mod.DispatchClient(app_addr, timeout=10.0) as real_plane:
            store = RemoteStore(
                cas, real_plane, identity_hex="01", local_staging_dir=tmp_path / "st"
            )
            # 1. Real dispatcherd ref_put / ref_get / ref_ls / ref_rm + gone -> None!
            ref = store.put_bytes(b"real-plane-blob")
            store.ref_put("ref://int/blob.bin", ref.digest, media_type="application/octet-stream")
            got = store.ref_get("ref://int/blob.bin")
            assert got is not None and got["digest"] == ref.digest
            assert [r["uri"] for r in store.ref_ls("ref://int/")] == ["int/blob.bin"]
            assert store.ref_rm("ref://int/blob.bin") is True
            assert store.ref_get("ref://int/blob.bin") is None

            # 2. Connect a real framed runner on runner_addr and run DispatchPlaneExecutor.run()!
            out_digest = cas.put(b"from-real-dispatcherd")
            runner_err: list[Exception] = []

            def _run_framed_runner() -> None:
                try:
                    with socket.create_connection(("127.0.0.1", runner_port), timeout=10.0) as sock:
                        frame_mod.write_message(
                            sock,
                            "r1",
                            "hello",
                            {
                                "contract": frame_mod.CONTRACT_VERSION,
                                "runner": {
                                    "id": "R1",
                                    "version": "0.11",
                                    "node": "real-node",
                                    "lanes": ["gpu"],
                                    "capacity": 1,
                                },
                            },
                        )
                        assert frame_mod.read_message(sock)["type"] == "hello_ok"
                        frame_mod.write_message(
                            sock,
                            "r2",
                            "lease",
                            {
                                "lanes": ["gpu"],
                                "wait_s": 5,
                                "gpus": [
                                    {
                                        "index": 0,
                                        "uuid": "GPU-11111111-1111-1111-1111-111111111111",
                                        "total_mb": 12288,
                                        "free_mb": 12288,
                                        "processes": 0,
                                    }
                                ],
                                "ram_free_mb": 32768,
                            },
                        )
                        grant = frame_mod.read_message(sock)
                        assert grant["type"] == "grant"
                        job = grant["body"]["job"]
                        frame_mod.write_message(
                            sock,
                            "r3",
                            "complete",
                            {
                                "lease_id": grant["body"]["lease"]["lease_id"],
                                "job_id": job["job_id"],
                                "attempt": job["attempt"],
                                "action_result": _wire_file_result(
                                    job["invocation_address"],
                                    out_digest,
                                    len(b"from-real-dispatcherd"),
                                    "out.bin",
                                ),
                            },
                        )
                        assert frame_mod.read_message(sock)["type"] == "ok"
                except Exception as exc:
                    runner_err.append(exc)

            t = threading.Thread(target=_run_framed_runner, daemon=True)
            t.start()
            # Wait briefly until runner registers in fleet().
            for _ in range(40):
                if real_plane.fleet():
                    break
                time.sleep(0.05)

            platform = PlatformConfig(
                project_name="demo",
                default_env="pose",
                envs={"pose": EnvSpec(name="pose", image="pose/deps", base_abi="cu130")},
            )
            ex = DispatchPlaneExecutor(
                store,
                real_plane,
                platform,
                repo_root=Path(__file__).resolve().parent,
                dirty=False,
            )
            in_file = tmp_path / "in.bin"
            in_file.write_bytes(b"real-in")
            with use_executor(ex):
                res = remote_downstream.run(File.from_path(in_file))
            t.join(timeout=10.0)
            assert not runner_err, runner_err
            assert res.ref is not None and res.ref.digest == out_digest
            assert res.filename == "out.bin"
    finally:
        if str(client_dir) in sys.path:
            sys.path.remove(str(client_dir))
        with contextlib.suppress(Exception):
            proc.terminate()
            proc.wait(timeout=5)
