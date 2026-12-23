"""Unit & end-to-end tests for Commit 1: size-aware CAS manifests, zero-copy views & `work pull`."""

from __future__ import annotations

import io
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import (
    ActionRecord,
    ArtifactRef,
    CasMissError,
    CloudRunPushExecutor,
    CloudRunTargetSpec,
    ExecutionStatus,
    GcsCasClient,
    LocalStore,
    Provenance,
    StageEstimate,
    cli,
    execute_run_spec,
    format_bytes,
    parse_pull_spec,
    resolve_pull_slots,
)
from work.hashing import sha256_bytes
from work.store import _replace_path_retry


class _FsGcs:
    """Thread-safe filesystem-backed `GcsTransport` recording blob downloads."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.uploads: list[str] = []
        self.downloads: list[str] = []
        self.reads: list[str] = []
        self._lock = threading.Lock()

    def _p(self, bucket: str, object_path: str) -> Path:
        return self.root / bucket / Path(*object_path.strip("/").split("/"))

    def exists(self, bucket: str, object_path: str) -> bool:
        return self._p(bucket, object_path).is_file()

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        p = self._p(bucket, object_path)
        if not p.is_file():
            return None
        with self._lock:
            self.reads.append(object_path)
        return p.read_bytes()

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        p = self._p(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        with self._lock:
            self.uploads.append(object_path)
        return True

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        p = self._p(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, p)
        with self._lock:
            self.uploads.append(object_path)
        return True

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        p = self._p(bucket, object_path)
        if not p.is_file():
            raise CasMissError(f"gs://{bucket}/{object_path}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)
        with self._lock:
            self.downloads.append(object_path)

    def list_objects(self, bucket: str, prefix: str) -> list[str]:
        broot = self.root / bucket
        if not broot.is_dir():
            return []
        norm = prefix.lstrip("/")
        return sorted(
            p.relative_to(broot).as_posix()
            for p in broot.rglob("*")
            if p.is_file() and p.relative_to(broot).as_posix().startswith(norm)
        )


class _SimJobs:
    def __init__(self, gcs: _FsGcs, scratch_root: Path, app_src: Path) -> None:
        self.gcs = gcs
        self.scratch_root = scratch_root
        self.app_src = app_src
        self.starts: list[dict[str, Any]] = []

    def start_execution(
        self, target: CloudRunTargetSpec, *, env_vars: Mapping[str, str], task_timeout_s: int
    ) -> str:
        exec_name = f"{target.job}-exec-{len(self.starts) + 1:03d}"
        self.starts.append({"name": exec_name, "env_vars": dict(env_vars)})
        mount = target.gcs_cas_mount.rstrip("/") + "/"
        rel = env_vars["WORK_RUN_SPEC"][len(mount):]
        backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
        execute_run_spec(
            backing / Path(*rel.split("/")),
            cas_dir=self.scratch_root / f"c_{len(self.starts)}",
            backing_dir=backing,
            app_src=self.app_src,
        )
        return exec_name

    def poll_execution(self, target: CloudRunTargetSpec, execution_name: str) -> ExecutionStatus:
        return ExecutionStatus("succeeded")

    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
        return None


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    rc = cli.main(argv, stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def test_size_aware_artifact_ref_and_stage_estimate(tmp_path: Path) -> None:
    # 1. Blob ArtifactRef auto-populates payload_bytes == size_bytes and file_count == 1.
    d = sha256_bytes(b"abc")
    bref = ArtifactRef(d, 3, "blob")
    assert bref.payload_bytes == 3
    assert bref.file_count == 1
    assert bref.effective_payload_bytes == 3
    assert ArtifactRef.from_dict(bref.to_dict()) == bref

    with pytest.raises(ValueError, match="payload_bytes"):
        ArtifactRef(d, 3, "blob", payload_bytes=99)
    with pytest.raises(ValueError, match="file_count"):
        ArtifactRef(d, 3, "blob", file_count=2)

    # 2. LocalStore.put_dir and GcsCasClient.put_dir compute recursive payload_bytes & file_count!
    folder = tmp_path / "scan_dir"
    (folder / "nested").mkdir(parents=True)
    (folder / "mesh.glb").write_bytes(b"M" * 4096)
    (folder / "nested" / "tex.png").write_bytes(b"T" * 2048)

    store = LocalStore(tmp_path / "cas")
    local_ref = store.put_dir(folder)
    assert local_ref.kind == "manifest"
    assert local_ref.size_bytes < 1024  # Manifest JSON itself is tiny.
    assert local_ref.payload_bytes == 6144
    assert local_ref.file_count == 2
    assert local_ref.effective_payload_bytes == 6144
    assert ArtifactRef.from_dict(local_ref.to_dict()) == local_ref

    gcs = _FsGcs(tmp_path / "gcs")
    cas = GcsCasClient("b", "staging/cas", transport=gcs)
    gcs_ref = cas.put_dir(folder)
    assert gcs_ref == local_ref

    # 3. StageEstimate uses true payload_bytes (NOT the 298-byte manifest JSON size)!
    ak = sha256_bytes(b"ak")
    rec = ActionRecord(
        action_key=ak,
        invocation_address=sha256_bytes(b"inv"),
        op="demo__scan",
        env_compat_key="e",
        stage_code_digest="c",
        semantic_params={},
        inputs={},
        outputs={
            "out": {
                "address": local_ref.digest,
                "kind": "manifest",
                "size": local_ref.size_bytes,
                "payload_bytes": local_ref.payload_bytes,
                "file_count": local_ref.file_count,
            }
        },
        meta={},
        provenance=Provenance(ak, "demo__scan", "e", "c", wall_s=10.0),
    )
    est = StageEstimate.from_action_record(rec)
    assert est.output_bytes == 6144
    assert format_bytes(0) == "0 B"
    assert format_bytes(1024) == "1.00 KiB"
    assert format_bytes(8 * 1024**3) == "8.00 GiB"


def test_zero_copy_cas_views_and_parallel_cas_to_cas_hydration(tmp_path: Path) -> None:
    src_dir = tmp_path / "bundle"
    (src_dir / "sub").mkdir(parents=True)
    for i in range(6):
        (src_dir / "sub" / f"part_{i}.bin").write_bytes(f"chunk-{i}-".encode() * 128)

    gcs = _FsGcs(tmp_path / "gcs")
    cas = GcsCasClient("demo-b", "staging/cas", transport=gcs)
    dir_ref = cas.put_dir(src_dir)
    blob_ref = cas.put_bytes(b"single-audit-report")

    local_store = LocalStore(tmp_path / "local_cas")

    # Pre-seed 2 of the 6 blobs in local_store -> MUST skip downloading those 2 from GCS!
    local_store.put_bytes(b"chunk-0-" * 128)
    local_store.put_bytes(b"chunk-1-" * 128)

    # Parallel CAS-to-CAS hydration downloads ONLY the 4 missing blobs!
    hydrated_ref = cas.download_to_local_store(dir_ref, local_store, max_workers=4)
    assert hydrated_ref.payload_bytes == dir_ref.payload_bytes
    assert hydrated_ref.file_count == 6
    assert len(gcs.downloads) == 4

    # Second hydration hits 100% local CAS -> 0 additional GCS downloads!
    cas.download_to_local_store(dir_ref, local_store, max_workers=4)
    assert len(gcs.downloads) == 4

    # Canonical zero-copy CAS view for manifest lives under `<cas_dir>/views/<digest_hex>`!
    view_dir = local_store.materialize_view(dir_ref)
    assert view_dir == local_store.cas_dir / "views" / dir_ref.digest[7:]
    assert local_store.view_path(dir_ref) == view_dir
    for i in range(6):
        f = view_dir / "sub" / f"part_{i}.bin"
        assert f.read_bytes() == f"chunk-{i}-".encode() * 128
        # Hardlinked directly to CAS blob -> st_nlink >= 2 (0 extra disk bytes!) & readonly!
        assert f.stat().st_nlink >= 2
        assert not (f.stat().st_mode & stat.S_IWRITE)

    # Canonical zero-copy CAS view for blob returns blob_path directly (0 bytes copied)!
    cas.download_to_local_store(blob_ref, local_store)
    blob_view = local_store.materialize_view(blob_ref)
    assert blob_view == local_store.blob_path(blob_ref.digest)
    assert blob_view.read_bytes() == b"single-audit-report"


def test_windows_permission_error_retry_on_replace_and_download_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))

    # 1. Transient PermissionError (3 failures, then succeeds) -> succeeds with exponential backoff.
    src_dir = tmp_path / "src_dir"
    src_dir.mkdir()
    (src_dir / "world.glb").write_bytes(b"GLB_PAYLOAD")
    gcs = _FsGcs(tmp_path / "gcs_retry")
    cas = GcsCasClient("b", "staging/cas", transport=gcs)
    dref = cas.put_dir(src_dir)

    orig_replace = os.replace
    fail_left = {"count": 3}

    def _flaky_replace(s: Any, d: Any) -> None:
        if Path(str(d)).name == "out_ok" and fail_left["count"] > 0:
            fail_left["count"] -= 1
            raise PermissionError(5, "Access is denied")
        orig_replace(s, d)

    monkeypatch.setattr(os, "replace", _flaky_replace)
    dest_ok = tmp_path / "out_ok"
    cas.download_dir(dref, dest_ok)
    assert (dest_ok / "world.glb").read_bytes() == b"GLB_PAYLOAD"
    assert sleeps == [0.05, 0.1, 0.2]

    # 2. Persistent PermissionError exhausts retries -> fails loud & cleans up staging dir!
    sleeps.clear()

    def _always_fail_replace(s: Any, d: Any) -> None:
        if Path(str(d)).name == "out_fail":
            raise PermissionError(5, "Access is denied")
        orig_replace(s, d)

    monkeypatch.setattr(os, "replace", _always_fail_replace)
    dest_fail = tmp_path / "out_fail"
    with pytest.raises(PermissionError):
        cas.download_dir(dref, dest_fail)
    assert len(sleeps) == 4  # 5 attempts -> 4 backoff sleeps
    assert not dest_fail.exists()
    assert list(tmp_path.glob(".gcs_mat_*")) == []

    # 3. Invalid max_attempts fails loud.
    with pytest.raises(ValueError, match="max_attempts"):
        _replace_path_retry(tmp_path / "a", tmp_path / "b", max_attempts=0)


def test_parse_and_resolve_pull_slots_validation() -> None:
    assert parse_pull_spec(None) is None
    assert parse_pull_spec(["all"]) == "all"
    assert parse_pull_spec(["world_scan,audit", "decompose", "audit"]) == (
        "world_scan",
        "audit",
        "decompose",
    )
    with pytest.raises(ValueError, match="Cannot combine 'all'"):
        parse_pull_spec(["all,audit"])
    with pytest.raises(ValueError, match="non-empty"):
        parse_pull_spec([""])
    with pytest.raises(ValueError, match="Empty slot"):
        parse_pull_spec(["world_scan,,audit"])

    items = [("ingest", 1), ("world_scan", 2), ("audit", 3)]
    assert resolve_pull_slots(items, pull_slots=None) == []
    assert resolve_pull_slots(items, pull_slots="all") == items
    assert resolve_pull_slots(items, pull_slots=("audit", "world_scan")) == [
        ("world_scan", 2),
        ("audit", 3),
    ]
    with pytest.raises(ValueError, match="Unknown output slot\\(s\\): bogus"):
        resolve_pull_slots(items, pull_slots=("bogus",))


def test_cli_manifest_only_run_and_pure_cas_pull_and_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "multi_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "scanpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "pipe.py").write_text(
        "from dataclasses import dataclass\n"
        "import work\n"
        "from work import Dir, File, stage, workflow\n"
        "@dataclass(frozen=True)\n"
        "class ScanBundle:\n"
        "    ingest: Dir[None]\n"
        "    geom: Dir[None]\n"
        "    world_scan: Dir[None]\n"
        "    audit: File[None]\n"
        "@stage(gpu='6g')\n"
        "def run_scan(raw: File[None]) -> ScanBundle:\n"
        "    out = work.output_dir()\n"
        "    ing = out / 'ingest'; ing.mkdir()\n"
        "    (ing / 'frames.npz').write_bytes(b'I' * 8192)\n"
        "    geo = out / 'geom'; geo.mkdir()\n"
        "    (geo / 'depth.npz').write_bytes(b'G' * 16384)\n"
        "    ws = out / 'world_scan'; ws.mkdir()\n"
        "    (ws / 'world.glb').write_bytes(b'GLB:' + raw.path.read_bytes())\n"
        "    (ws / 'meta.json').write_text('{\"ok\":true}', encoding='utf-8')\n"
        "    aud = out / 'audit.txt'\n"
        "    aud.write_text('AUDIT_PASS', encoding='utf-8')\n"
        "    return ScanBundle(\n"
        "        ingest=Dir.from_path(ing, filename='ingest'),\n"
        "        geom=Dir.from_path(geo, filename='geom'),\n"
        "        world_scan=Dir.from_path(ws, filename='world_scan'),\n"
        "        audit=File.from_path(aud, filename='audit.txt'),\n"
        "    )\n",
        encoding="utf-8",
    )
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "scan"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["scanpkg"]\n'
        '[targets.cloudrun-bw]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-central1"\n'
        'job = "pose-stage-bw"\nbucket = "demo-bucket"\ncas_prefix = "staging/cas"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    gcs = _FsGcs(tmp_path / "gcs_cli")
    sim_jobs = _SimJobs(gcs, tmp_path / "cont_cas", repo)
    monkeypatch.setattr(
        cli,
        "_make_gcs_cas_client",
        lambda cr_target: GcsCasClient(cr_target.bucket, cr_target.cas_prefix, transport=gcs),
    )
    monkeypatch.setattr(
        cli,
        "_make_cloudrun_executor",
        lambda cr_target, platform, args, *, local_store, stderr: CloudRunPushExecutor(
            cr_target,
            platform,
            repo_root=repo,
            dirty=True if args.dirty else (False if args.clean else None),
            clean=bool(args.clean),
            budget_usd=Decimal(args.budget),
            cas_client=GcsCasClient(cr_target.bucket, cr_target.cas_prefix, transport=gcs),
            job_transport=sim_jobs,
            local_store=local_store,
            poll_interval_s=0.0,
            stderr=stderr,
        ),
    )

    raw_in = tmp_path / "clip.bin"
    raw_in.write_bytes(b"ROOM1")
    local_cas = tmp_path / "local_cas"

    sys.path.insert(0, str(repo))
    try:
        # 1. `--out` is completely removed from `work run`!
        with pytest.raises(SystemExit) as exc_info:
            cli.main(["run", "scanpkg.pipe:run_scan", "--out", str(tmp_path / "bad")])
        assert exc_info.value.code != 0

        # 2. Unknown `--pull bogus` fails at $0.00 BEFORE launching Cloud Run!
        rc, _, err = _run_cli([
            "run", "scanpkg.pipe:run_scan", "--platform", str(plat),
            "--target", "cloudrun-bw", "--budget", "2.00", "--dirty",
            "--cas-dir", str(local_cas), "--input", f"raw={raw_in}",
            "--pull", "bogus",
        ])
        assert rc != 0 and "Unknown output slot(s)" in err
        assert sim_jobs.starts == []

        # 3. Default `work run` downloads 0 payload bytes & prints compact output manifest!
        rc, out, err = _run_cli([
            "run", "scanpkg.pipe:run_scan", "--platform", str(plat),
            "--target", "cloudrun-bw", "--budget", "2.00", "--dirty",
            "--cas-dir", str(local_cas), "--input", f"raw={raw_in}",
        ])
        assert rc == 0, err
        assert len(sim_jobs.starts) == 1
        assert gcs.downloads == []  # ZERO payload blobs downloaded!
        assert "ingest" in out and "8.00 KiB" in out
        assert "geom" in out and "16.00 KiB" in out
        assert "world_scan" in out and "2 files" in out
        assert "audit" in out and "1 file" in out
        run_id = next(
            ln.split("run_id: ", 1)[1].strip()
            for ln in out.splitlines()
            if ln.startswith("run_id: ")
        )

        # 4. `work pull` rejects missing/conflicting flags & unknown slot with 0 downloads!
        rc, _, err = _run_cli(["pull", run_id, "--cas-dir", str(local_cas)])
        assert rc != 0 and "requires --slot" in err
        rc, _, err = _run_cli(
            ["pull", run_id, "--slot", "audit", "--all", "--cas-dir", str(local_cas)]
        )
        assert rc != 0 and "Cannot combine --all with --slot" in err
        rc, _, err = _run_cli([
            "pull", run_id, "--slot", "nonexistent", "--platform", str(plat),
            "--cas-dir", str(local_cas),
        ])
        assert rc != 0 and "Unknown output slot(s): nonexistent" in err
        assert gcs.downloads == []

        # 5. `work pull <run_id> --slot world_scan,audit` (NO --target, NO --export!) pulls ONLY
        #    those 2 slots into local CAS and prints canonical zero-copy hardlinked CAS views!
        rc, out_pull, err = _run_cli([
            "pull", run_id, "--slot", "world_scan,audit", "--platform", str(plat),
            "--cas-dir", str(local_cas),
        ])
        assert rc == 0, err
        assert "Pulling 2 slot(s)" in out_pull
        # Downloaded ONLY world.glb + meta.json + audit.txt (3 blobs); NEVER ingest/geom!
        assert len(gcs.downloads) == 3
        views = dict(
            line.split(" -> ", 1)
            for line in out_pull.splitlines()
            if " -> " in line and not line.startswith("Pulling ")
        )
        ws_view = Path(views["world_scan"])
        aud_view = Path(views["audit"])
        assert ws_view.parent == local_cas / "views"
        assert (ws_view / "world.glb").read_bytes() == b"GLB:ROOM1"
        assert (ws_view / "world.glb").stat().st_nlink >= 2  # Zero-copy hardlink!
        assert aud_view.read_text(encoding="utf-8") == "AUDIT_PASS"

        # 6. Second `work pull --export <dir>` hits local CAS (0 NEW GCS downloads!) & copies!
        export_dir = tmp_path / "exported_copy"
        rc, out_exp, err = _run_cli([
            "pull", run_id, "--slot", "world_scan", "--slot", "audit",
            "--export", str(export_dir), "--platform", str(plat),
            "--cas-dir", str(local_cas),
        ])
        assert rc == 0, err
        assert len(gcs.downloads) == 3  # Still 3 -> ZERO re-downloads!
        assert (export_dir / "world_scan" / "world.glb").read_bytes() == b"GLB:ROOM1"
        assert (export_dir / "world_scan" / "world.glb").stat().st_nlink == 1  # Independent copy!
        assert (export_dir / "audit.txt").read_text(encoding="utf-8") == "AUDIT_PASS"

        # 7. `work pull <run_id> --target cloudrun-bw --slot audit` from a BRAND-NEW empty CAS
        #    fetches ONLY runs/<run_id>/result.json and downloads ONLY audit.txt!
        fresh_cas = tmp_path / "fresh_cas"
        before_dl = len(gcs.downloads)
        rc, out_fresh, err = _run_cli([
            "pull", run_id, "--target", "cloudrun-bw", "--slot", "audit",
            "--platform", str(plat), "--cas-dir", str(fresh_cas),
        ])
        assert rc == 0, err
        assert len(gcs.downloads) == before_dl + 1  # ONLY audit.txt!
        assert "audit -> " in out_fresh

        # 8. `work run --pull world_scan` sugar on cached Cloud Run stage hydrates ONLY world_scan!
        sugar_cas = tmp_path / "sugar_cas"
        before_dl2 = len(gcs.downloads)
        rc, out_sugar, err = _run_cli([
            "run", "scanpkg.pipe:run_scan", "--platform", str(plat),
            "--target", "cloudrun-bw", "--budget", "2.00", "--dirty",
            "--cas-dir", str(sugar_cas), "--input", f"raw={raw_in}",
            "--pull", "world_scan",
        ])
        assert rc == 0, err
        assert len(sim_jobs.starts) == 1  # Cache HIT!
        assert len(gcs.downloads) == before_dl2 + 2  # ONLY world.glb + meta.json!
        assert "world_scan -> " in out_sugar
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "scanpkg" or name.startswith("scanpkg."):
                del sys.modules[name]
