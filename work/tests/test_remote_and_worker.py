"""Tests for DispatchPlaneExecutor (routing, dirty bundles, --clean, cas_miss) and worker."""

from __future__ import annotations

import importlib
import io
import json
import subprocess
import sys
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import (
    AckDisposition,
    ActionRecord,
    BudgetExceededError,
    BundleLimitError,
    CompletionWorker,
    DirtyConfig,
    DirtyTreeError,
    DispatchPlaneExecutor,
    EnvLock,
    EnvLockEntry,
    EnvSpec,
    File,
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
    use_executor,
)
from work.hashing import canonical_json, sha256_bytes


class _NotFoundError(RuntimeError):
    status = 404


class CasConflictError(RuntimeError):
    status = 409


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

    def put_json(self, obj: Any) -> str:
        return self.put(canonical_json(obj).encode("utf-8"))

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
        return self.put_json({"kind": "manifest/v0", "entries": entries})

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

    def ac_head(
        self, key_hex: str, *, namespace: str = "clean", identity: str | None = None
    ) -> bool:
        return self.ac_get(key_hex, namespace=namespace, identity=identity) is not None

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
    """In-memory Wave-0-compatible dispatcher plane fake."""

    def __init__(self, cas: FakeCasClient) -> None:
        self.cas = cas
        self.enqueued: list[dict[str, Any]] = []
        self.acks: list[tuple[str, str]] = []
        self.refs: dict[str, dict[str, Any]] = {}
        self.completion_queue: list[dict[str, Any]] = []
        self.fleet_runners: list[dict[str, Any]] = []
        self.wait_handler: Any = None
        self.subscribe_calls: int = 0
        self.stop_calls: int = 0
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

    def job(self, job_id: str) -> dict[str, Any]:
        return {"job_id": job_id, "state": "QUEUED"}

    def ack(self, job_id: str, disposition: str, reason: str | None = None) -> None:
        self.cas.events.append(f"ack:{disposition}")
        self.acks.append((job_id, disposition))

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
        if uri not in self.refs:
            raise KeyError(uri)
        return self.refs[uri]

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        return [v for k, v in sorted(self.refs.items()) if k.startswith(prefix)]

    def ref_rm(self, uri: str) -> None:
        self.refs.pop(uri, None)


def test_select_target_predicates_and_tie_breaker() -> None:
    targets = [
        TargetSpec(
            node="cloud-blackwell",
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
        TargetSpec(
            node="bigboi",
            lane="lan",
            tier="lan",
            vram_mb=8192,
            ram_mb=65536,
            cost_usd_per_hour=Decimal("0.00"),
            idle=True,
        ),
        TargetSpec(
            node="laptop",
            lane="local",
            tier="local",
            vram_mb=12288,
            ram_mb=32768,
            cost_usd_per_hour=Decimal("0.00"),
            idle=True,
        ),
    ]

    # Idle free local beats idle free LAN and cloud.
    chosen = select_target(Resources(gpu="required", min_vram_mb=6144), targets)
    assert chosen.node == "laptop"

    # When local is busy, idle free LAN wins.
    busy_local = [
        TargetSpec(**{**t.__dict__, "idle": False}) if t.node == "laptop" else t for t in targets
    ]
    assert select_target(Resources(gpu="required", min_vram_mb=6144), busy_local).node == "bigboi"

    # 18 GB VRAM excludes home GPUs; $0.00 budget fails closed with BudgetExceededError.
    with pytest.raises(BudgetExceededError):
        select_target(
            Resources(gpu="required", min_vram_mb=18000), targets, budget_usd=Decimal("0.00")
        )

    # With budget, cheapest qualified cloud (L4) wins over Blackwell!
    cloud = select_target(
        Resources(gpu="required", min_vram_mb=18000), targets, budget_usd=Decimal("1.00")
    )
    assert cloud.node == "cloud-l4"

    # Impossible VRAM fails with NoQualifiedTargetError.
    with pytest.raises(NoQualifiedTargetError):
        select_target(
            Resources(gpu="required", min_vram_mb=200000), targets, budget_usd=Decimal("10.00")
        )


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


def test_dirty_bundle_gitignore_size_cap_and_clean_fail_closed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head_sha = _init_git_repo(repo)
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="abcd1234", local_staging_dir=tmp_path / "stage")

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg.stage_a")
        # 1. pack_dirty_bundle respects .gitignore (ignored.tmp omitted!)
        bundle = pack_dirty_bundle(
            mod.run_a, repo_root=repo, store=store, respect_gitignore=True, max_dirty_bundle_mb=25
        )
        manifest = cas.get_json(bundle.digest)
        paths = [e["path"] for e in manifest["entries"]]
        assert "gpkg/stage_a.py" in paths
        assert "gpkg/data/keep.txt" in paths
        assert "gpkg/data/ignored.tmp" not in paths

        # 2. Exceeding max_dirty_bundle_mb fails closed BEFORE upload!
        (repo / "gpkg" / "data" / "huge.bin").write_bytes(b"0" * (2 * 1024 * 1024))
        with pytest.raises(BundleLimitError):
            pack_dirty_bundle(
                mod.run_a,
                repo_root=repo,
                store=store,
                respect_gitignore=True,
                max_dirty_bundle_mb=1,
            )

        # 3. --clean fails closed when tree is dirty (huge.bin is untracked)!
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

        # 4. Interactive dirty tree auto-routes to /ac/dirty/ with loud yellow warning banner!
        err_buf = io.StringIO()
        auto_ex = DispatchPlaneExecutor(
            store, plane, platform, env_lock=env_lock, repo_root=repo, clean=False, stderr=err_buf
        )
        auto_ex.lookup(mod.run_a, (File.from_path(sample_in),), {})
        assert "WARNING: Dirty git tree detected" in err_buf.getvalue()
        assert "/ac/dirty/abcd1234/" in err_buf.getvalue()

        # 5. Remove untracked file so tree is clean, but mismatched image_revision MUST fail closed!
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
        mismatch_ex = DispatchPlaneExecutor(
            store, plane, platform, env_lock=wrong_lock, repo_root=repo, clean=True
        )
        with pytest.raises(DirtyTreeError, match="image revision"):
            mismatch_ex.lookup(mod.run_a, (File.from_path(sample_in),), {})

        # 6. Clean tree + matching HEAD == image_revision succeeds!
        ok_ex = DispatchPlaneExecutor(
            store, plane, platform, env_lock=env_lock, repo_root=repo, clean=True
        )
        assert ok_ex.lookup(mod.run_a, (File.from_path(sample_in),), {}) is None
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg" or name.startswith("gpkg."):
                del sys.modules[name]


@stage(gpu="6g")
def remote_upstream(inp: File[None]) -> File[None]:
    return inp


@stage(gpu="6g")
def remote_downstream(mid: File[None]) -> File[None]:
    return mid


def test_advisory_ac_cas_miss_auto_recovery(tmp_path: Path) -> None:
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

    in_file = tmp_path / "raw.bin"
    in_file.write_bytes(b"source-video")
    in_handle = File.from_path(in_file)

    # Seed a stale /ac/clean/ entry for remote_upstream pointing to an EVICTED CAS blob!
    evicted_digest = sha256_bytes(b"evicted-intermediate")
    _, _, _, _, _, _, _, _, up_key, _, _ = ex._prepare_remote(remote_upstream, (in_handle,), {})
    stale_record = ActionRecord(
        action_key=up_key,
        invocation_address=sha256_bytes(b"old-inv"),
        op=remote_upstream.op,
        env_compat_key="local",
        stage_code_digest=sha256_bytes(b"code"),
        semantic_params={},
        inputs={},
        outputs={
            "out": {
                "address": evicted_digest,
                "size": 20,
                "kind": "blob",
                "filename": "mid.bin",
            }
        },
        meta={"result": {"__slot__": "out", "filename": "mid.bin", "meta": None}},
        provenance=Provenance(
            action_key=up_key, op=remote_upstream.op, env_compat_key="local", stage_code_digest="x"
        ),
    )
    store.ac_put(stale_record, dirty=False)
    assert evicted_digest not in cas.blobs  # Evicted from CAS!

    fresh_mid_digest = cas.put(b"freshly-recomputed-intermediate")
    final_digest = cas.put(b"final-downstream-output")

    def _wait_sim(job_id: str, job: dict[str, Any]) -> dict[str, Any]:
        inv = cas.get_json(job["invocation_address"])
        if inv["op"] == remote_downstream.op:
            mid_addr = inv["inputs"]["mid"]["address"]
            if mid_addr not in cas.blobs:
                return {"job_id": job_id, "state": "FAILED", "reason": "cas_miss"}
            return {
                "job_id": job_id,
                "state": "PERSISTING",
                "action_result": {
                    "kind": "action_result/v0",
                    "invocation_address": job["invocation_address"],
                    "outputs": {
                        "out": {
                            "address": final_digest,
                            "size": len(cas.blobs[final_digest]),
                            "kind": "blob",
                            "filename": "final.bin",
                        }
                    },
                    "metrics": {"wall_s": 2},
                    "meta": {"result": {"__slot__": "out", "filename": "final.bin", "meta": None}},
                    "runner": {"node": "laptop", "version": "0.11"},
                },
            }
        # Re-executed upstream produces fresh_mid_digest!
        return {
            "job_id": job_id,
            "state": "PERSISTING",
            "action_result": {
                "kind": "action_result/v0",
                "invocation_address": job["invocation_address"],
                "outputs": {
                    "out": {
                        "address": fresh_mid_digest,
                        "size": len(cas.blobs[fresh_mid_digest]),
                        "kind": "blob",
                        "filename": "mid.bin",
                    }
                },
                "metrics": {"wall_s": 1},
                "meta": {"result": {"__slot__": "out", "filename": "mid.bin", "meta": None}},
                "runner": {"node": "laptop", "version": "0.11"},
            },
        }

    plane.wait_handler = _wait_sim

    with use_executor(ex):
        mid = remote_upstream.run(in_handle)
        assert mid.ref is not None and mid.ref.digest == evicted_digest  # Initial advisory hit
        final = remote_downstream.run(mid)
        assert final.ref is not None and final.ref.digest == final_digest

    # Verify sequence: downstream(cas_miss) -> upstream(recompute) -> downstream(retry succeeded)!
    ops_run = [cas.get_json(j["invocation_address"])["op"] for j in plane.enqueued]
    assert ops_run == [remote_downstream.op, remote_upstream.op, remote_downstream.op]


def test_completion_worker_commit_before_ack_and_transient_deferral(tmp_path: Path) -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    worker = CompletionWorker(
        plane, cas, staging_dir=tmp_path / "worker", resubscribe_backoff_s=0.0
    )
    assert worker._store.identity_hex == "00"

    events: list[str] = []
    fail_once = {"flag": True}

    @worker.on_complete(remote_downstream)
    def handle_done(job_key: str, result: File[None], prov: Provenance) -> AckDisposition:
        events.append(f"handler:{job_key}:{result.path.read_text(encoding='utf-8')}:{prov.runner_node}")
        if fail_once["flag"]:
            fail_once["flag"] = False
            raise RuntimeError("transient DB hiccup")
        # At this exact instant, ack MUST NOT have been called yet!
        assert plane.acks == []
        return AckDisposition.PERSISTED

    inv_addr = cas.put_json(
        {
            "kind": "invocation/v0",
            "op": remote_downstream.op,
            "op_version": 1,
            "params": {},
            "inputs": {},
        }
    )
    out_addr = cas.put(b"transcript-json")
    completion = {
        "job_id": "j_00000000000000000000000001",
        "job_key": "ep-42",
        "lane": "gpu",
        "attempt": 1,
        "completed_ts": 1000,
        "action_result": {
            "kind": "action_result/v0",
            "invocation_address": inv_addr,
            "outputs": {
                "out": {"address": out_addr, "size": 15, "kind": "blob", "filename": "out.json"}
            },
            "metrics": {"wall_s": 5},
            "meta": {"result": {"__slot__": "out", "filename": "out.json", "meta": None}},
            "runner": {"node": "bigboi", "version": "0.11"},
        },
    }

    # Deliver once in queue: first fails transiently (MUST NOT ack; re-subscribes so
    # dispatcherd redelivers the un-acked PERSISTING job), second succeeds and acks!
    plane.completion_queue = [completion]
    errors: list[tuple[str, str]] = []
    acked = worker.run(max_events=2, on_error=lambda jid, exc: errors.append((jid, str(exc))))

    assert acked == 1
    assert len(errors) == 1
    assert "transient DB hiccup" in errors[0][1]
    assert plane.subscribe_calls == 2
    assert plane.stop_calls >= 1
    assert plane.acks == [("j_00000000000000000000000001", "persisted")]
    assert events == [
        "handler:ep-42:transcript-json:bigboi",
        "handler:ep-42:transcript-json:bigboi",
    ]


def test_remote_store_dirty_fallback_refs_and_nonblocking_submit(tmp_path: Path) -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="cafe01", local_staging_dir=tmp_path / "st")

    # ref_put/get/ls/rm delegate cleanly to plane_client.
    blob_ref = store.put_bytes(b"audio-bytes")
    store.ref_put("ref://podcasts/ep1.mp3", blob_ref.digest, media_type="audio/mpeg")
    got = store.ref_get("ref://podcasts/ep1.mp3")
    assert got is not None and got["digest"] == blob_ref.digest
    assert len(store.ref_ls("ref://podcasts/")) == 1
    assert store.ref_rm("ref://podcasts/ep1.mp3") is True
    assert store.ref_get("ref://podcasts/ep1.mp3") is None

    # Dirty lookup checks /ac/dirty/<id>/ first and falls back to /ac/clean/.
    clean_key = sha256_bytes(b"k1")
    clean_rec = ActionRecord(
        action_key=clean_key,
        invocation_address=sha256_bytes(b"inv1"),
        op=remote_downstream.op,
        env_compat_key="e1",
        stage_code_digest="c1",
        semantic_params={},
        inputs={},
        outputs={
            "out": {
                "address": blob_ref.digest,
                "size": blob_ref.size_bytes,
                "kind": "blob",
                "filename": "clean.bin",
            }
        },
        meta={"result": {"__slot__": "out", "filename": "clean.bin", "meta": None}},
        provenance=Provenance(
            action_key=clean_key,
            op=remote_downstream.op,
            env_compat_key="e1",
            stage_code_digest="c1",
        ),
    )
    store.ac_put(clean_rec, dirty=False)
    fallback = store.ac_get(clean_key, dirty=True)
    assert fallback is not None and fallback.outputs["out"]["filename"] == "clean.bin"

    # Non-blocking submit returns SubmittedJob on miss and passes cost_estimate_usd.
    platform = PlatformConfig(
        project_name="demo",
        default_env="pose",
        envs={"pose": EnvSpec(name="pose", image="pose/deps", base_abi="cu130")},
    )
    cloud_target = TargetSpec(
        node="cr-l4",
        lane="cloud-l4",
        tier="cloud",
        vram_mb=24576,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("0.90"),
    )
    ex = DispatchPlaneExecutor(
        store,
        plane,
        platform,
        repo_root=Path(__file__).resolve().parent,
        targets=[cloud_target],
        dirty=False,
        budget_usd=Decimal("2.00"),
    )
    in_f = tmp_path / "ep.mp3"
    in_f.write_bytes(b"mp3-bytes")
    with use_executor(ex):
        submitted = remote_downstream.submit(
            File.from_path(in_f),
            job_key="ep-100",
            budget_usd=Decimal("2.00"),
            cost_estimate_usd=Decimal("0.45"),
        )
    assert isinstance(submitted, SubmittedJob)
    assert submitted.job_key == "ep-100"
    assert plane.enqueued[-1]["cost_estimate_usd"] == "0.45"

    # CompletionWorker handles REJECTED and defers ack on CAS unreachable.
    worker = CompletionWorker(plane, cas, staging_dir=tmp_path / "w2", resubscribe_backoff_s=0.0)

    @worker.on_complete(remote_downstream)
    def reject_handler(job_key: str, result: File[None], prov: Provenance) -> AckDisposition:
        return AckDisposition.REJECTED

    inv_addr = cas.put_json(
        {
            "kind": "invocation/v0",
            "op": remote_downstream.op,
            "op_version": 1,
            "params": {},
            "inputs": {},
        }
    )
    comp = {
        "job_id": "j_00000000000000000000000002",
        "job_key": "ep-bad",
        "action_result": {
            "invocation_address": inv_addr,
            "outputs": {
                "out": {
                    "address": blob_ref.digest,
                    "size": blob_ref.size_bytes,
                    "kind": "blob",
                    "filename": "bad.bin",
                }
            },
            "metrics": {},
            "meta": {"result": {"__slot__": "out", "filename": "bad.bin", "meta": None}},
            "runner": {"node": "cr-l4", "version": "0.11"},
        },
    }
    cas.fail_get = True
    plane.completion_queue = [comp]
    assert worker.run(max_events=1) == 0
    assert plane.acks == []

    cas.fail_get = False
    plane.completion_queue = [comp]
    assert worker.run(max_events=1) == 1
    assert plane.acks == [("j_00000000000000000000000002", "rejected")]


def test_dirty_slot_work_code_work_dirty_and_reserved_params(tmp_path: Path) -> None:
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
    target = TargetSpec(node="laptop", lane="gpu", tier="local", vram_mb=12288, ram_mb=32768)
    ex = DispatchPlaneExecutor(
        store, plane, platform, repo_root=repo, targets=[target], dirty=True
    )

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg.stage_a")
        in_f = tmp_path / "in.bin"
        in_f.write_bytes(b"hello")
        with use_executor(ex):
            sub = mod.run_a.submit(File.from_path(in_f), job_key="dirty-1")
        assert isinstance(sub, SubmittedJob)
        inv = cas.get_json(plane.enqueued[-1]["invocation_address"])
        assert "work_code" in inv["inputs"]
        assert inv["inputs"]["work_code"]["kind"] == "manifest"
        assert "code" not in inv["inputs"]
        assert inv["params"]["_work_dirty"] is True
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg" or name.startswith("gpkg."):
                del sys.modules[name]


def test_fleet_targets_filters_health_reads_running_jobs_and_all_lanes(tmp_path: Path) -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    plane.fleet_runners = [
        {
            "node": "offline-node",
            "lanes": ["gpu"],
            "online": False,
            "vram_free_mb": 24000,
            "running_jobs": 0,
        },
        {
            "node": "quar-node",
            "lanes": ["gpu"],
            "online": True,
            "quarantined": True,
            "vram_free_mb": 24000,
            "running_jobs": 0,
        },
        {
            "node": "drain-node",
            "lanes": ["gpu"],
            "online": True,
            "draining": True,
            "vram_free_mb": 24000,
            "running_jobs": 0,
        },
        {
            "node": "held-node",
            "lanes": ["gpu"],
            "online": True,
            "held": True,
            "vram_free_mb": 24000,
            "running_jobs": 0,
        },
        {
            "node": "busy-node",
            "lanes": ["gpu"],
            "online": True,
            "vram_free_mb": 12000,
            "running_jobs": 1,
        },
        {
            "node": "healthy-node",
            "lanes": ["cpu", "gpu-8g"],
            "online": True,
            "vram_free_mb": 8192,
            "running_jobs": 0,
        },
    ]
    store = RemoteStore(cas, plane, identity_hex="aa", local_staging_dir=tmp_path / "st")
    platform = PlatformConfig(
        project_name="demo",
        default_env="pose",
        envs={"pose": EnvSpec(name="pose", image="pose/deps", base_abi="cu130")},
    )
    ex = DispatchPlaneExecutor(store, plane, platform, repo_root=tmp_path, dirty=False)
    derived = ex._fleet_targets()
    assert [(t.node, t.lane, t.idle) for t in derived] == [
        ("busy-node", "gpu", False),
        ("healthy-node", "cpu", True),
        ("healthy-node", "gpu-8g", True),
    ]


def test_cas_miss_only_on_failed_ac_before_ack_and_clean_409(tmp_path: Path) -> None:
    from dataclasses import dataclass

    from work import ArtifactRef, CasMissError, IntegrityError

    @dataclass(frozen=True)
    class BundleArg:
        item: File[None]

    @stage(gpu="6g")
    def consume_bundle(arg: BundleArg) -> File[None]:
        return arg.item

    @stage(gpu="6g")
    def no_inputs_stage() -> File[None]:
        return File(ref=ArtifactRef(digest=sha256_bytes(b"x"), size_bytes=1))

    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    store = RemoteStore(cas, plane, identity_hex="bb", local_staging_dir=tmp_path / "st")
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

    # 1. SUCCEEDED view with old timeline cas_miss is NOT misclassified as cas_miss!
    assert (
        ex._is_cas_miss_view(
            {"state": "SUCCEEDED", "timeline": [{"attempt": 1, "reason": "cas_miss"}]}
        )
        is False
    )
    assert ex._is_cas_miss_view({"state": "FAILED", "reason": "input_evicted"}) is True

    # 2. Frozen dataclass arg replacement works during advisory cas_miss recovery!
    out_digest = cas.put(b"recomputed")
    fresh_file: File[None] = File(
        ref=ArtifactRef(digest=out_digest, size_bytes=len(b"recomputed")), filename="f.bin"
    )
    old_digest = sha256_bytes(b"stale")
    old_file: File[None] = File(ref=ArtifactRef(digest=old_digest, size_bytes=5), filename="f.bin")
    from work.executor import _replace_digest_in_value

    replaced = _replace_digest_in_value(BundleArg(item=old_file), old_digest, fresh_file)
    assert isinstance(replaced, BundleArg) and replaced.item == fresh_file

    # 3. Empty cas_inputs on FAILED cas_miss raises CasMissError cleanly (no StopIteration)!
    plane.wait_handler = lambda jid, _j: {"job_id": jid, "state": "FAILED", "reason": "cas_miss"}
    with use_executor(ex), pytest.raises(CasMissError):
        no_inputs_stage.run()

    # 4. ac_put runs BEFORE ack("persisted"), and HTTP 409 on clean ac_put is idempotent!
    cas.events.clear()
    cas.conflict_on_clean_ac_put = True
    plane.wait_handler = lambda jid, j: {
        "job_id": jid,
        "state": "PERSISTING",
        "action_result": {
            "kind": "action_result/v0",
            "invocation_address": j["invocation_address"],
            "outputs": {
                "out": {
                    "address": out_digest,
                    "size": len(b"recomputed"),
                    "kind": "blob",
                    "filename": "f.bin",
                }
            },
            "metrics": {"wall_s": 1},
            "meta": {"result": {"__slot__": "out", "filename": "f.bin", "meta": None}},
            "runner": {"node": "laptop", "version": "0.11"},
        },
    }
    with use_executor(ex):
        res = consume_bundle.run(BundleArg(item=fresh_file))
    assert res.ref is not None and res.ref.digest == out_digest
    assert cas.events == ["ac_put:clean", "ack:persisted"]

    # 5. RemoteStore.materialize_blob checks ref.size_bytes!
    wrong_size_ref = ArtifactRef(digest=out_digest, size_bytes=999, kind="blob")
    with pytest.raises(IntegrityError, match="Blob size mismatch"):
        store.materialize_blob(wrong_size_ref, tmp_path / "wrong.bin")


def test_pack_dirty_bundle_dot_git_dynamic_modules_ancestors_and_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
        bundle = pack_dirty_bundle(
            mod.run_nested, repo_root=repo, store=store, respect_gitignore=False
        )
        manifest = cas.get_json(bundle.digest)
        paths = [e["path"] for e in manifest["entries"]]
        # .git/ files MUST NEVER leak even when data_files=['.']!
        assert not any(p == ".git" or p.startswith(".git/") or "/.git/" in p for p in paths)
        # Ancestor __init__.py files AND dynamic_modules MUST be included!
        assert "gpkg2/__init__.py" in paths
        assert "gpkg2/sub/__init__.py" in paths
        assert "gpkg2/sub/inner/__init__.py" in paths
        assert "gpkg2/plugin.py" in paths
        assert "gpkg2/sub/inner/entry.py" in paths

        # Symlinked .py source MUST be rejected before .resolve() hides it!
        orig_is_symlink = Path.is_symlink

        def _fake_symlink(self: Path) -> bool:
            if self.name == "plugin.py":
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_symlink)
        with pytest.raises(ValueError, match="Symlink not allowed"):
            pack_dirty_bundle(
                mod.run_nested, repo_root=repo, store=store, respect_gitignore=False
            )
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg2" or name.startswith("gpkg2."):
                del sys.modules[name]


def test_completion_worker_context_manager_cleans_owned_staging() -> None:
    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    with CompletionWorker(plane, cas) as worker:
        staging = worker._staging_root
        assert staging.is_dir()
    assert not staging.exists()
    assert plane.stop_calls >= 1
