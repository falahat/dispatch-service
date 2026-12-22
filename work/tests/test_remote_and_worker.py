"""Tests for target selection, dirty bundling, clean-tree checks, and CompletionWorker."""

from __future__ import annotations

import importlib
import io
import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import (
    AckDisposition,
    AckResult,
    BudgetExceededError,
    BundleLimitError,
    CompletionEvent,
    CompletionWorker,
    DirtyTreeError,
    File,
    LocalStore,
    NoQualifiedTargetError,
    Provenance,
    Resources,
    TargetSpec,
    ensure_clean_or_warn,
    pack_dirty_bundle,
    select_target,
    stage,
    stage_code_digest,
)
from work.hashing import canonical_json, sha256_bytes


class _NotFoundError(RuntimeError):
    status = 404


class _GoneError(RuntimeError):
    code = "gone"


class FakeCasClient:
    """In-memory CAS fake satisfying `CasClientProtocol` for CompletionWorker tests."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.ac_clean: dict[str, dict[str, Any]] = {}
        self.ac_dirty: dict[tuple[str, str], dict[str, Any]] = {}
        self.fail_get: bool = False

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
        if namespace == "dirty" and identity is not None:
            self.ac_dirty[(identity, key_hex)] = payload
        else:
            self.ac_clean[key_hex] = payload


class FakePlaneClient:
    """In-memory dispatcher plane fake for CompletionWorker tests."""

    def __init__(self, cas: FakeCasClient) -> None:
        self.cas = cas
        self.acks: list[tuple[str, str]] = []
        self.ack_records: list[tuple[str, str, str | None]] = []
        self.refs: dict[str, dict[str, Any]] = {}
        self.completion_queue: list[dict[str, Any]] = []
        self.subscribe_calls: int = 0
        self.stop_calls: int = 0

    def enqueue(self, jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return []

    def wait(self, job_id: str) -> dict[str, Any]:
        raise NotImplementedError

    def ack(self, job_id: str, disposition: str, reason: str | None = None) -> None:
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
        return []

    def ref_put(self, uri: str, digest: str, media_type: str = "") -> dict[str, Any]:
        entry = {"uri": uri, "digest": digest, "media_type": media_type, "updated_ts": 1}
        self.refs[uri] = entry
        return entry

    def ref_get(self, uri: str) -> dict[str, Any]:
        if uri not in self.refs:
            raise _GoneError(f"gone: {uri}")
        return self.refs[uri]

    def ref_ls(self, prefix: str = "") -> list[dict[str, Any]]:
        return [v for k, v in sorted(self.refs.items()) if k.startswith(prefix)]

    def ref_rm(self, uri: str) -> None:
        self.refs.pop(uri, None)


def _wire_file_result(inv_addr: str, digest: str, size: int, filename: str) -> dict[str, Any]:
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


def test_reserved_stage_params_rejected() -> None:
    with pytest.raises(ValueError, match="reserved parameter"):
        @stage
        def bad_code(work_code: File[None]) -> File[None]:
            return work_code

    with pytest.raises(ValueError, match="reserved parameter"):
        @stage
        def bad_dirty(_work_dirty: bool = False) -> bool:
            return _work_dirty


def test_dirty_bundle_gitignore_size_cap_and_clean_fail_closed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head_sha = _init_git_repo(repo)
    store = LocalStore(tmp_path / "cas")

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg.stage_a")
        bundle = pack_dirty_bundle(
            mod.run_a, repo_root=repo, store=store, respect_gitignore=True, max_dirty_bundle_mb=25
        )
        manifest = json.loads(store.get_bytes(bundle.digest).decode("utf-8"))
        paths = [e["path"] for e in manifest["entries"]]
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

        with pytest.raises(DirtyTreeError, match="uncommitted changes"):
            ensure_clean_or_warn(
                repo_root=repo, clean_required=True, image_revision=head_sha, interactive=False
            )

        err_buf = io.StringIO()
        is_dirty, sha = ensure_clean_or_warn(
            repo_root=repo,
            clean_required=False,
            image_revision=head_sha,
            interactive=True,
            identity_hex="abcd1234",
            stderr=err_buf,
        )
        assert is_dirty is True and sha == head_sha
        assert "WARNING: Dirty git tree detected" in err_buf.getvalue()
        assert "/ac/dirty/abcd1234/" in err_buf.getvalue()

        (repo / "gpkg" / "data" / "huge.bin").unlink()
        with pytest.raises(DirtyTreeError, match="image revision"):
            ensure_clean_or_warn(
                repo_root=repo, clean_required=True, image_revision="deadbeef" * 5
            )
        is_dirty_clean, sha_clean = ensure_clean_or_warn(
            repo_root=repo, clean_required=True, image_revision=head_sha
        )
        assert is_dirty_clean is False and sha_clean == head_sha
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg" or name.startswith("gpkg."):
                del sys.modules[name]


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

    store = LocalStore(tmp_path / "cas")
    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg2.sub.inner.entry")
        d1, hashed_files = stage_code_digest(
            mod.run_nested.fn,
            data_files=mod.run_nested.data_files,
            dynamic_modules=mod.run_nested.dynamic_modules,
            project_roots=[repo],
        )
        bundle = pack_dirty_bundle(
            mod.run_nested, repo_root=repo, store=store, respect_gitignore=False
        )
        manifest = json.loads(store.get_bytes(bundle.digest).decode("utf-8"))
        bundle_paths = [e["path"] for e in manifest["entries"]]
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
    store = LocalStore(tmp_path / "cas")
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

        returns.append("bogus_disposition")
        with pytest.raises(ValueError):
            worker.process_one(_comp("j_5", "k5"))
        assert len(plane.ack_records) == 4
