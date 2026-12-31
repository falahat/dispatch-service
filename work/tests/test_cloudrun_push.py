"""Unit, security, and end-to-end tests for push-only `CloudRunPushExecutor` & `work exec-spec`."""

from __future__ import annotations

import importlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from decimal import Decimal
from enum import Enum, IntEnum, StrEnum
from pathlib import Path
from typing import Any, Literal

import pytest

from work import (
    ActionRecord,
    ArtifactRef,
    AutoRoutingExecutor,
    BudgetExceededError,
    BundleLimitError,
    CasMissError,
    CloudRunPushExecutor,
    CloudRunTargetSpec,
    Dir,
    DirtyTreeError,
    DryRunPlanExecutor,
    EnvLock,
    EnvLockEntry,
    EnvSpec,
    ExecutionStatus,
    File,
    GcloudCliTransport,
    GcloudRunJobTransport,
    GcsCasClient,
    IntegrityError,
    LocalInProcExecutor,
    LocalStore,
    ModelRef,
    NoQualifiedTargetError,
    NotMaterializedError,
    OutputArtifact,
    PlatformConfig,
    Provenance,
    Resources,
    RunResult,
    RunSpec,
    StageRouteRecord,
    StageRunRecord,
    TargetSpec,
    cli,
    compute_task_timeout_s,
    execute_run_spec,
    extract_dirty_overlay,
    load_platform_config,
    pack_git_dirty_bundle,
    stage,
    use_executor,
    validate_git_revision,
    validate_target_ref,
    workflow,
)
from work.config import git_revision_matches, write_env_lock
from work.executor import ensure_clean_or_warn
from work.gcs import (
    _win_to_wsl_path,
    default_gcs_transport,
    is_gcs_not_found,
    validate_identity,
    validate_run_id,
)
from work.hashing import canonicalize_param, sha256_bytes
from work.overlay import _assert_no_symlink_inside, _git_dirty_paths, resolve_git_toplevel
from work.planner import (
    has_symbolic_value as _has_symbolic_value,
)
from work.planner import (
    unmaterialized_output as _unmaterialized_output,
)
from work.store import _unlink_force, normalize_ref_uri
from work.types import _GPU_SPEC_RE, validate_digest, validate_filename
from work.wire import (
    _cls_ref,
    _values_equal_strict,
)
from work.wire import (
    decode_spec_value as _decode_spec_value,
)
from work.wire import (
    encode_spec_value as _encode_spec_value,
)


class FsGcsTransport:
    """Filesystem-backed `GcsTransport` sharing real GCS FUSE layout with `execute_run_spec`."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.uploads: list[str] = []
        self.downloads: list[str] = []

    def obj_path(self, bucket: str, object_path: str) -> Path:
        return self.root / bucket / Path(*object_path.strip("/").split("/"))

    def exists(self, bucket: str, object_path: str) -> bool:
        return self.obj_path(bucket, object_path).is_file()

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        p = self.obj_path(bucket, object_path)
        return p.read_bytes() if p.is_file() else None

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        p = self.obj_path(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        self.uploads.append(object_path)
        return True

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        p = self.obj_path(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, p)
        self.uploads.append(object_path)
        return True

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        p = self.obj_path(bucket, object_path)
        if not p.is_file():
            raise CasMissError(f"gs://{bucket}/{object_path}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)
        self.downloads.append(object_path)

    def list_objects(self, bucket: str, prefix: str) -> list[str]:
        broot = self.root / bucket
        if not broot.is_dir():
            return []
        norm = prefix.lstrip("/")
        return sorted(
            rel
            for fp in broot.rglob("*")
            if fp.is_file() and (rel := fp.relative_to(broot).as_posix()).startswith(norm)
        )


class SimulatedCloudRunTransport:
    """In-process Cloud Run Job transport calling real `execute_run_spec` on shared GCS dir."""

    def __init__(
        self,
        gcs: FsGcsTransport,
        *,
        container_cas_dir: Path,
        app_src: Path,
        models_root: Path | None = None,
    ) -> None:
        self.gcs = gcs
        self.container_cas_dir = container_cas_dir
        self.app_src = app_src
        self.models_root = models_root
        self.starts: list[dict[str, Any]] = []
        self.cancels: list[str] = []
        self._outcomes: dict[str, ExecutionStatus] = {}

    def start_execution(
        self,
        target: CloudRunTargetSpec,
        *,
        env_vars: Mapping[str, str],
        task_timeout_s: int,
    ) -> str:
        exec_name = f"{target.job}-exec-{len(self.starts) + 1:03d}"
        self.starts.append(
            {
                "execution_name": exec_name,
                "target": target,
                "env_vars": dict(env_vars),
                "task_timeout_s": task_timeout_s,
            }
        )
        mount_prefix = target.gcs_cas_mount.rstrip("/") + "/"
        spec_env = env_vars["WORK_RUN_SPEC"]
        assert spec_env.startswith(mount_prefix), spec_env
        rel = spec_env[len(mount_prefix):]
        backing_dir = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
        spec_path = backing_dir / Path(*rel.split("/"))
        try:
            execute_run_spec(
                spec_path,
                cas_dir=self.container_cas_dir,
                backing_dir=backing_dir,
                app_src=self.app_src,
                models_root=self.models_root,
            )
            self._outcomes[exec_name] = ExecutionStatus("succeeded")
        except Exception as exc:
            self._outcomes[exec_name] = ExecutionStatus("failed", str(exc))
        return exec_name

    def poll_execution(self, target: CloudRunTargetSpec, execution_name: str) -> ExecutionStatus:
        return self._outcomes[execution_name]

    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
        self.cancels.append(execution_name)
        self._outcomes[execution_name] = ExecutionStatus("cancelled", "cancelled")


def _make_target(
    name: str = "cloudrun-blackwell",
    *,
    vram_mb: int = 91136,
    ram_mb: int = 81920,
    cost: str = "3.19",
    max_timeout_s: int = 10800,
) -> CloudRunTargetSpec:
    return CloudRunTargetSpec(
        name=name,
        kind="cloudrun",
        project="demo-proj",
        region="us-central1",
        job="pose-stage-blackwell",
        bucket="demo-bucket",
        cas_prefix="staging/cas",
        vram_mb=vram_mb,
        ram_mb=ram_mb,
        cost_usd_per_hour=Decimal(cost),
        max_timeout_s=max_timeout_s,
    )


def _init_demo_repo(repo: Path) -> str:
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("*.tmp\n__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "crdemo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "s1.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage(gpu='24g')\n"
        "def ingest(raw: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'ingest.bin'\n"
        "    out.write_bytes(b'INGEST:' + raw.path.read_bytes() + b':BIG_INTERMEDIATE')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "s2.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage(gpu='48g')\n"
        "def transform(mid: File[None], *, tag: str = 'v1') -> File[None]:\n"
        "    out = work.output_dir() / 'transformed.bin'\n"
        "    out.write_bytes(mid.path.read_bytes() + f':T_CLEAN:{tag}'.encode())\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "s3.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage(gpu='6g')\n"
        "def finish(prev: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'deliverable.txt'\n"
        "    out.write_bytes(b'FINAL|' + prev.path.read_bytes())\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "pipe.py").write_text(
        "from work import File, workflow\n"
        "from crdemo.s1 import ingest\n"
        "from crdemo.s2 import transform\n"
        "from crdemo.s3 import finish\n"
        "@workflow\n"
        "def run_pipe(raw: File[None], *, tag: str = 'v1') -> File[None]:\n"
        "    a = ingest.run(raw)\n"
        "    b = transform.run(a, tag=tag)\n"
        "    return finish.run(b)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_platform_targets_parsing_validation_and_legacy_burst_refused(tmp_path: Path) -> None:
    plat = tmp_path / "platform.toml"
    plat.write_text(
        '[project]\nname = "pose-estimation"\ndefault_env = "pose"\ndefault_max_cost_usd = "0.00"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["pose", "config"]\n'
        '[targets.cloudrun-l4]\n'
        'kind = "cloudrun"\n'
        'project = "double-folio-329121"\n'
        'region = "us-east4"\n'
        'job = "pose-stage"\n'
        'bucket = "double-folio-329121-pose-e4"\n'
        'cas_prefix = "staging/cas"\n'
        'vram_mb = 22528\n'
        'ram_mb = 32768\n'
        'cost_usd_per_hour = "1.42"\n'
        'max_timeout_s = 10800\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\n'
        'project = "double-folio-329121"\n'
        'region = "us-central1"\n'
        'job = "pose-stage-blackwell"\n'
        'bucket = "double-folio-329121-pose-bw-c1"\n'
        'vram_mb = 91136\n'
        'ram_mb = 81920\n'
        'cost_usd_per_hour = "3.19"\n'
        'max_timeout_s = 10800\n',
        encoding="utf-8",
    )
    cfg = load_platform_config(plat)
    assert set(cfg.targets) == {"cloudrun-l4", "cloudrun-blackwell"}
    bw = cfg.target_for("cloudrun-blackwell")
    assert bw.cas_prefix == "staging/cas"
    assert bw.cost_usd_per_hour == Decimal("3.19")
    assert TargetSpec.from_cloudrun_target(bw).vram_mb == 91136

    # Legacy [burst.*] pull-lane config MUST fail loud!
    legacy = tmp_path / "legacy.toml"
    legacy.write_text(
        '[project]\nname = "p"\ndefault_env = "e"\n'
        '[envs.e]\nimage = "i"\nbase_abi = "cu130"\n'
        '[burst.pose-cloudrun]\nnode = "cr"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Legacy \\[burst\\.\\*\\]"):
        load_platform_config(legacy)

    # Unsupported target kind, flag injection, reserved names, bad prefix/timeout MUST fail loud!
    bad_kind = tmp_path / "bad_kind.toml"
    bad_kind.write_text(
        '[project]\nname = "p"\ndefault_env = "e"\n'
        '[envs.e]\nimage = "i"\nbase_abi = "cu130"\n'
        '[targets.sshbox]\nkind = "ssh"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported kind"):
        load_platform_config(bad_kind)

    with pytest.raises(ValueError, match="Invalid target name"):
        CloudRunTargetSpec(name="local", project="p", region="r", job="j", bucket="b")
    with pytest.raises(ValueError, match="Invalid target name"):
        CloudRunTargetSpec(name="auto", project="p", region="r", job="j", bucket="b")
    with pytest.raises(ValueError, match="Invalid Cloud Run target project"):
        CloudRunTargetSpec(name="ok", project="--evil", region="r", job="j", bucket="b")
    with pytest.raises(ValueError, match="Invalid Cloud Run cas_prefix"):
        CloudRunTargetSpec(
            name="ok", project="p", region="r", job="j", bucket="b", cas_prefix="a/../b"
        )
    with pytest.raises(ValueError, match="max_timeout_s"):
        CloudRunTargetSpec(
            name="ok", project="p", region="r", job="j", bucket="b", max_timeout_s=30
        )


def test_fail_closed_budget_and_hard_gcp_timeout() -> None:
    bw = _make_target(cost="3.19", max_timeout_s=10800)

    # budget == 0 or negative -> BudgetExceededError!
    with pytest.raises(BudgetExceededError):
        compute_task_timeout_s(bw, Decimal("0.00"))
    with pytest.raises(BudgetExceededError):
        compute_task_timeout_s(bw, Decimal("-5.00"))

    # Budget buying < 60s -> fail closed!
    with pytest.raises(BudgetExceededError, match="below minimum 60s"):
        compute_task_timeout_s(bw, Decimal("0.01"))

    # Zero hourly rate -> ValueError!
    free_bad = _make_target(cost="0.00")
    with pytest.raises(ValueError, match="cost_usd_per_hour > 0"):
        compute_task_timeout_s(free_bad, Decimal("1.00"))

    # Exact budget -> timeout math & max_timeout_s clamping!
    assert compute_task_timeout_s(bw, Decimal("2.00")) == 2257
    assert compute_task_timeout_s(bw, Decimal("100.00")) == 10800


def test_gcs_cas_deduplication_and_sha256_integrity(tmp_path: Path) -> None:
    transport = FsGcsTransport(tmp_path / "gcs")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=transport)

    # 1. Deduplicated file upload by SHA-256!
    f = tmp_path / "clip.bin"
    f.write_bytes(b"video-bytes-12345")
    ref1 = cas.put_file(f)
    assert len(transport.uploads) == 1
    ref2 = cas.put_file(f)
    assert ref2 == ref1
    assert len(transport.uploads) == 1  # Already present -> ZERO re-upload!

    # 2. Directory upload deduplicates already-uploaded child blobs!
    d = tmp_path / "folder"
    d.mkdir()
    (d / "same.bin").write_bytes(b"video-bytes-12345")
    (d / "new.bin").write_bytes(b"extra-frame")
    dref = cas.put_dir(d)
    assert dref.kind == "manifest"
    # Only new.bin + manifest uploaded (same.bin skipped!).
    assert len(transport.uploads) == 3

    # 3. Clean AC write-once; dirty AC overwrites within identity namespace!
    ak = sha256_bytes(b"k1")
    rec1 = ActionRecord(
        ak, sha256_bytes(b"inv1"), "demo__op", "e", "c", {}, {}, {}, {"v": 1},
        Provenance(ak, "demo__op", "e", "c"),
    )
    rec2 = ActionRecord(
        ak, sha256_bytes(b"inv2"), "demo__op", "e", "c", {}, {}, {}, {"v": 2},
        Provenance(ak, "demo__op", "e", "c"),
    )
    cas.ac_put(rec1, dirty=False)
    cas.ac_put(rec2, dirty=False)  # Write-once -> ignored!
    got_clean = cas.ac_get(ak, dirty=False)
    assert got_clean is not None and got_clean.meta == {"v": 1}

    cas.ac_put(rec1, dirty=True, identity_hex="dev1")
    cas.ac_put(rec2, dirty=True, identity_hex="dev1")
    got_dirty = cas.ac_get(ak, dirty=True, identity_hex="dev1")
    assert got_dirty is not None and got_dirty.meta == {"v": 2}

    # 4. Tampered blob in GCS fails SHA-256 verification and leaves no partial file at dest!
    blob_disk = transport.obj_path("demo-bucket", cas.blob_object(ref1.digest))
    blob_disk.write_bytes(b"corrupted-gcs-payload")
    with pytest.raises(IntegrityError, match="corrupted"):
        cas.get_bytes(ref1.digest)
    dest = tmp_path / "exported" / "clip.bin"
    with pytest.raises(IntegrityError, match="checksum mismatch"):
        cas.download_blob(ref1, dest)
    assert not dest.exists()


def test_git_dirty_bundle_code_roots_gitignore_deletions_base_rev(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    base_rev = _init_demo_repo(repo)
    transport = FsGcsTransport(tmp_path / "gcs")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=transport)

    # Clean tree -> no bundle!
    ref0, del0 = pack_git_dirty_bundle(repo, cas_client=cas, code_roots=("crdemo",))
    assert ref0 is None and del0 == ()

    # Commit a change ahead of base_rev, plus uncommitted edit, ignored file, outside-root file,
    # and a deleted tracked file!
    (repo / "crdemo" / "s1.py").write_text("# committed change\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "crdemo/s1.py"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "ahead"], check=True, capture_output=True
    )
    (repo / "crdemo" / "s2.py").write_text("# uncommitted edit\n", encoding="utf-8")
    (repo / "crdemo" / "scratch.tmp").write_text("ignored", encoding="utf-8")
    (repo / "notes.txt").write_text("outside code_roots", encoding="utf-8")
    (repo / "crdemo" / "s3.py").unlink()

    ref1, del1 = pack_git_dirty_bundle(
        repo, cas_client=cas, code_roots=("crdemo",), base_revision=base_rev
    )
    assert ref1 is not None
    assert del1 == ("crdemo/s3.py",)
    with tarfile.open(fileobj=io.BytesIO(cas.get_bytes(ref1.digest)), mode="r:*") as tf:
        names = tf.getnames()
    assert names == ["crdemo/s1.py", "crdemo/s2.py"]

    # Deterministic tarball: packing again produces identical digest and ZERO re-uploads!
    uploads_before = len(transport.uploads)
    ref2, _ = pack_git_dirty_bundle(
        repo, cas_client=cas, code_roots=("crdemo",), base_revision=base_rev
    )
    assert ref2 == ref1
    assert len(transport.uploads) == uploads_before

    # Oversize dirty file exceeds max_dirty_bundle_mb -> BundleLimitError!
    (repo / "crdemo" / "big.dat").write_bytes(b"x" * (2 * 1024 * 1024))
    with pytest.raises(BundleLimitError):
        pack_git_dirty_bundle(
            repo, cas_client=cas, code_roots=("crdemo",), max_dirty_bundle_mb=1
        )
    (repo / "crdemo" / "big.dat").unlink()

    # Symlink rejection is verified deterministically even when OS forbids creating symlinks!
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self.name == "s2.py" else orig_is_symlink(self),
    )
    with pytest.raises(ValueError, match="Symlink"):
        pack_git_dirty_bundle(repo, cas_client=cas, code_roots=("crdemo",))


def test_dirty_overlay_extraction_security_and_isolation(tmp_path: Path) -> None:
    app_src = tmp_path / "app_src"
    (app_src / "pkg").mkdir(parents=True)
    (app_src / "pkg" / "mod.py").write_text("VAL = 'clean'\n", encoding="utf-8")
    (app_src / "pkg" / "obsolete.py").write_text("OLD = 1\n", encoding="utf-8")

    def _tar_bytes(entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for info, data in entries:
                if data is not None:
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
                else:
                    tf.addfile(info)
        return buf.getvalue()

    # 1. Valid overlay modifies file & deletes obsolete file WITHOUT mutating app_src!
    ok_info = tarfile.TarInfo("pkg/mod.py")
    ok_info.type = tarfile.REGTYPE
    overlay = extract_dirty_overlay(
        app_src,
        tmp_path / "overlay_ok",
        bundle_bytes=_tar_bytes([(ok_info, b"VAL = 'dirty'\n")]),
        deleted_paths=("pkg/obsolete.py",),
    )
    assert (overlay / "pkg" / "mod.py").read_text(encoding="utf-8") == "VAL = 'dirty'\n"
    assert not (overlay / "pkg" / "obsolete.py").exists()
    assert (app_src / "pkg" / "mod.py").read_text(encoding="utf-8") == "VAL = 'clean'\n"
    assert (app_src / "pkg" / "obsolete.py").is_file()

    # 2. Path traversal `..`, absolute path, drive prefix, backslash -> IntegrityError!
    for bad_name in ("../escape.py", "pkg/../../escape.py", "/etc/passwd", "C:\\evil.py", "a\\b"):
        ti = tarfile.TarInfo(bad_name)
        ti.type = tarfile.REGTYPE
        with pytest.raises(IntegrityError):
            extract_dirty_overlay(
                app_src, tmp_path / "overlay_bad", bundle_bytes=_tar_bytes([(ti, b"pwn")])
            )

    # 3. Tar symlink, hardlink, and FIFO special files -> IntegrityError!
    sym = tarfile.TarInfo("pkg/link.py")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    with pytest.raises(IntegrityError, match="Link entry"):
        extract_dirty_overlay(app_src, tmp_path / "o_sym", bundle_bytes=_tar_bytes([(sym, None)]))

    lnk = tarfile.TarInfo("pkg/hard.py")
    lnk.type = tarfile.LNKTYPE
    lnk.linkname = "pkg/mod.py"
    with pytest.raises(IntegrityError, match="Link entry"):
        extract_dirty_overlay(app_src, tmp_path / "o_lnk", bundle_bytes=_tar_bytes([(lnk, None)]))

    fifo = tarfile.TarInfo("pkg/pipe")
    fifo.type = tarfile.FIFOTYPE
    with pytest.raises(IntegrityError, match="Special file"):
        extract_dirty_overlay(app_src, tmp_path / "o_fifo", bundle_bytes=_tar_bytes([(fifo, None)]))

    # 4. Extraction size cap (tar-bomb guard) -> BundleLimitError!
    big = tarfile.TarInfo("pkg/huge.bin")
    big.type = tarfile.REGTYPE
    with pytest.raises(BundleLimitError):
        extract_dirty_overlay(
            app_src,
            tmp_path / "o_big",
            bundle_bytes=_tar_bytes([(big, b"A" * 4096)]),
            max_extract_bytes=1024,
        )

    # 5. Path traversal in deleted_paths -> IntegrityError!
    with pytest.raises(IntegrityError):
        extract_dirty_overlay(app_src, tmp_path / "o_del", deleted_paths=("../escape.py",))

    # 6. Clean RunSpec MUST reject dirty_bundle_ref, and validate_target_ref rejects shell input!
    with pytest.raises(ValueError, match="Clean RunSpec"):
        RunSpec(
            run_id="r1",
            target_ref="pkg.mod:fn",
            inputs={},
            params={},
            dirty=False,
            dirty_bundle_ref=ArtifactRef(sha256_bytes(b"x"), 1),
        )
    for bad_ref in ("os:system; rm -rf /", "mod:__import__", "a/b:c", "plain_name"):
        with pytest.raises(ValueError):
            validate_target_ref(bad_ref)


def test_end_to_end_push_workflow_dirty_exec_spec_minimal_download_and_cache_hit(
    tmp_path: Path,
) -> None:
    # Separate repo (client laptop) and app_src (baked container image at clean base_rev).
    client_repo = tmp_path / "laptop_repo"
    base_rev = _init_demo_repo(client_repo)
    container_app_src = tmp_path / "container_app_src"
    shutil.copytree(client_repo, container_app_src, ignore=shutil.ignore_patterns(".git"))

    # Edit transform stage on laptop (dirty!) so container MUST run dirty overlay version!
    (client_repo / "crdemo" / "s2.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage(gpu='48g')\n"
        "def transform(mid: File[None], *, tag: str = 'v1') -> File[None]:\n"
        "    out = work.output_dir() / 'transformed.bin'\n"
        "    out.write_bytes(mid.path.read_bytes() + f':T_DIRTY_FIX:{tag}'.encode())\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    gcs = FsGcsTransport(tmp_path / "gcs_root")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    target = _make_target("cloudrun-blackwell", cost="3.19", max_timeout_s=10800)
    sim_jobs = SimulatedCloudRunTransport(
        gcs, container_cas_dir=tmp_path / "scratch_cas", app_src=container_app_src
    )
    platform = PlatformConfig(
        project_name="demo",
        default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={"cloudrun-blackwell": target},
    )
    env_lock = EnvLock(
        envs={
            "pose": EnvLockEntry(
                env_name="pose",
                image_digest="sha256:" + "1" * 64,
                env_compat_key="sha256:" + "2" * 64,
                base_abi="cu130",
                uv_lock_slice_hash="sha256:" + "3" * 64,
                image_revision=base_rev,
            )
        }
    )

    raw_video = tmp_path / "dec16.mov"
    raw_video.write_bytes(b"RAW_DEC16_VIDEO")

    sys.path.insert(0, str(client_repo))
    try:
        pipe_mod = importlib.import_module("crdemo.pipe")
        s1_mod = importlib.import_module("crdemo.s1")

        # 1. Fail-closed budget == $0.00 -> ZERO uploads, ZERO job launches!
        zero_ex = CloudRunPushExecutor(
            target, platform, env_lock=env_lock, repo_root=client_repo,
            dirty=True, budget_usd=Decimal("0.00"), cas_client=cas,
            job_transport=sim_jobs, poll_interval_s=0.0,
        )
        with pytest.raises(BudgetExceededError):
            zero_ex.execute_target(
                "crdemo.pipe:run_pipe", pipe_mod.run_pipe, {"raw": File.from_path(raw_video)}
            )
        assert gcs.uploads == [] and sim_jobs.starts == []

        # 2. Fail-closed --clean on dirty repo -> DirtyTreeError!
        clean_ex = CloudRunPushExecutor(
            target, platform, env_lock=env_lock, repo_root=client_repo,
            clean=True, budget_usd=Decimal("2.00"), cas_client=cas,
            job_transport=sim_jobs, poll_interval_s=0.0,
        )
        with pytest.raises(DirtyTreeError):
            clean_ex.execute_target(
                "crdemo.pipe:run_pipe", pipe_mod.run_pipe, {"raw": File.from_path(raw_video)}
            )

        # 3. Push full 3-stage workflow with --dirty and --budget 2.00 -> pulls ONLY final out!
        client_store = LocalStore(tmp_path / "client_cas")
        ex = CloudRunPushExecutor(
            target, platform, env_lock=env_lock, repo_root=client_repo,
            identity_hex="dev_bw", dirty=True, budget_usd=Decimal("2.00"),
            cas_client=cas, job_transport=sim_jobs, local_store=client_store,
            poll_interval_s=0.0,
        )
        outcome = ex.execute_target(
            "crdemo.pipe:run_pipe",
            pipe_mod.run_pipe,
            {"raw": File.from_path(raw_video), "tag": "bw1"},
            pull_slots="all",
        )
        assert not outcome.cached
        assert outcome.task_timeout_s == 2257
        assert len(sim_jobs.starts) == 1
        assert sim_jobs.starts[0]["task_timeout_s"] == 2257
        assert sim_jobs.starts[0]["env_vars"]["WORK_RUN_SPEC"] == (
            f"/gcs/cas/runs/{outcome.run_id}/request.json"
        )
        assert sim_jobs.starts[0]["env_vars"]["WORK_BACKING_GCS_BUCKET"] == target.bucket
        assert sim_jobs.starts[0]["env_vars"]["WORK_BACKING_GCS_PREFIX"] == target.cas_prefix

        # Deliverable reflects DIRTY transform code, while container app_src remains CLEAN!
        assert len(outcome.pulled_views) == 1
        deliverable = outcome.pulled_views[0][1]
        expected_bytes = b"FINAL|INGEST:RAW_DEC16_VIDEO:BIG_INTERMEDIATE:T_DIRTY_FIX:bw1"
        assert deliverable.read_bytes() == expected_bytes
        assert "T_CLEAN" in (container_app_src / "crdemo" / "s2.py").read_text(encoding="utf-8")

        # Client downloaded ONLY the 1 final deliverable blob (NEVER intermediates)!
        assert len(gcs.downloads) == 1
        assert outcome.result.outputs[0].ref.digest[7:] in gcs.downloads[0]

        # 4. Pushing single cached stage `ingest` hits GCS AC at $0.00 with ZERO new job launches!
        with use_executor(ex):
            cached_ingest = s1_mod.ingest.run(File.from_path(raw_video))
        assert cached_ingest.ref is not None
        assert len(sim_jobs.starts) == 1  # Still only 1 job ever launched!
        assert ex.last_provenance is not None and ex.last_provenance.cached is True
        assert ex.last_provenance.runner_node == "cloudrun-blackwell"
    finally:
        sys.path.remove(str(client_repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_cli_plan_run_and_exec_spec_with_declared_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _init_demo_repo(repo)
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "demo"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["crdemo"]\n'
        '[targets.cloudrun-l4]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-east4"\n'
        'job = "pose-stage"\nbucket = "demo-bucket"\n'
        'vram_mb = 22528\nram_mb = 32768\ncost_usd_per_hour = "1.42"\nmax_timeout_s = 10800\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "demo-bucket"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    src_in = tmp_path / "in.bin"
    src_in.write_bytes(b"clip")

    gcs = FsGcsTransport(tmp_path / "gcs_cli")
    sim_jobs = SimulatedCloudRunTransport(
        gcs, container_cas_dir=tmp_path / "cont_cas", app_src=repo
    )
    monkeypatch.setattr(
        cli,
        "_probe_local_target",
        lambda: TargetSpec("local", "local", "local", vram_mb=16384, ram_mb=32768),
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

    def _cli(argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(argv, stdout=out, stderr=err)
        return rc, out.getvalue(), err.getvalue()

    sys.path.insert(0, str(repo))
    try:
        # 1. 6g stage fits 16 GB local GPU -> picks `local ($0.00)` at budget $0.00!
        rc, out, err = _cli([
            "plan", "crdemo.s3:finish", "--platform", str(plat),
            "--cas-dir", str(tmp_path / "lcas"), "--input", f"prev={src_in}",
        ])
        assert rc == 0, err
        assert "-> local ($0.00)" in out

        # 2. 48g stage exceeds 16 GB local & 22 GB L4 -> fails closed at --budget 0.00!
        rc, out, err = _cli([
            "plan", "crdemo.s2:transform", "--platform", str(plat),
            "--cas-dir", str(tmp_path / "lcas"), "--input", f"mid={src_in}",
        ])
        assert rc != 0
        assert "BLOCKED" in out and "exceed budget $0.00" in err

        # 3. Same 48g stage at --budget 2.00 -> selects cloudrun-blackwell + reports timeout!
        rc, out, err = _cli([
            "plan", "crdemo.s2:transform", "--platform", str(plat),
            "--budget", "2.00", "--cas-dir", str(tmp_path / "lcas"),
            "--input", f"mid={src_in}",
        ])
        assert rc == 0, err
        assert "cloudrun-blackwell" in out and "timeout<=2257s" in out

        # 4. Workflow plan on --target cloudrun-blackwell: fails at $0.00, passes at $2.00!
        rc, _, err = _cli([
            "plan", "crdemo.pipe:run_pipe", "--platform", str(plat),
            "--target", "cloudrun-blackwell", "--budget", "0.00",
        ])
        assert rc != 0 and "exceeds budget $0.00" in err

        rc, out, err = _cli([
            "plan", "crdemo.pipe:run_pipe", "--platform", str(plat),
            "--target", "cloudrun-blackwell", "--budget", "2.00",
        ])
        assert rc == 0, err
        assert "cloudrun-blackwell" in out and "timeout<=2257s" in out

        # 5. `work run --target cloudrun-blackwell --budget 2.00 --pull all` hydrates local CAS!
        rc, out, err = _cli([
            "run", "crdemo.pipe:run_pipe", "--platform", str(plat),
            "--target", "cloudrun-blackwell", "--budget", "2.00", "--dirty",
            "--cas-dir", str(tmp_path / "lcas"), "--input", f"raw={src_in}",
            "--pull", "all",
        ])
        assert rc == 0, err
        pulled_line = [ln for ln in out.splitlines() if ln.startswith("deliverable.txt -> ")][0]
        pulled_path = Path(pulled_line.split(" -> ", 1)[1].strip())
        assert pulled_path.read_bytes() == b"FINAL|INGEST:clip:BIG_INTERMEDIATE:T_CLEAN:v1"

        # 6. `work exec-spec` CLI works via WORK_RUN_SPEC env var!
        backing = gcs.root / "demo-bucket" / "staging" / "cas"
        spec_files = list((backing / "runs").glob("*/request.json"))
        assert len(spec_files) == 1
        monkeypatch.setenv("WORK_RUN_SPEC", str(spec_files[0]))
        rc, out, err = _cli([
            "exec-spec",
            "--cas-dir", str(tmp_path / "exec_cli_cas"),
            "--backing-cas-dir", str(backing),
            "--app-src", str(repo),
        ])
        assert rc == 0, err
        assert "EXEC-SPEC OK" in out
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_win_to_wsl_path_and_gcloud_cli_transports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _win_to_wsl_path(r"C:\Users\aryan\clip.mov") == "/mnt/c/Users/aryan/clip.mov"
    assert _win_to_wsl_path("D:/data/room/a.bin") == "/mnt/d/data/room/a.bin"
    with pytest.raises(ValueError, match="non-drive"):
        _win_to_wsl_path(r"\\server\share\file.bin")

    # GcloudCliTransport: 404 -> False, auth error -> RuntimeError (NEVER masked as miss!).
    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[Any]:
        calls.append(cmd)
        if "missing" in cmd[-1]:
            return subprocess.CompletedProcess(cmd, 1, "", "One or more URLs matched no objects")
        if "forbidden" in cmd[-1]:
            return subprocess.CompletedProcess(cmd, 1, "", "HTTPError 403: AccessDenied")
        if cmd[1:4] == ["run", "jobs", "execute"]:
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"metadata": {"name": "pose-stage-blackwell-abc12"}}), ""
            )
        if cmd[1:5] == ["run", "jobs", "executions", "describe"]:
            return subprocess.CompletedProcess(
                cmd, 0,
                json.dumps({"status": {"conditions": [{"type": "Completed", "status": "True"}]}}),
                "",
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    gcs_cli = GcloudCliTransport(gcloud_prefix=("gcloud",), uses_wsl=False)
    assert gcs_cli.exists("b", "staging/cas/missing") is False
    with pytest.raises(RuntimeError, match="403"):
        gcs_cli.exists("b", "staging/cas/forbidden")

    job_cli = GcloudRunJobTransport(gcloud_prefix=("gcloud",))
    bw = _make_target()
    exec_name = job_cli.start_execution(
        bw, env_vars={"WORK_RUN_SPEC": "/gcs/cas/runs/abc/request.json"}, task_timeout_s=900
    )
    assert exec_name == "pose-stage-blackwell-abc12"
    assert "--task-timeout=900s" in calls[-1]
    assert "--update-env-vars=WORK_RUN_SPEC=/gcs/cas/runs/abc/request.json" in calls[-1]
    assert job_cli.poll_execution(bw, exec_name).state == "succeeded"
    job_cli.cancel_execution(bw, exec_name)
    assert calls[-1][:5] == ["gcloud", "run", "jobs", "executions", "cancel"]


def test_gcloud_retries_snap_timeout_once_only_for_describe() -> None:
    from unittest.mock import patch

    transport = GcloudRunJobTransport(gcloud_prefix=("gcloud",))
    target = _make_target()
    timeout = subprocess.CompletedProcess(
        [], 46, "", "timeout waiting for snap system profiles to get updated",
    )
    done = subprocess.CompletedProcess(
        [], 0, '{"status":{"completionTime":"now","succeededCount":1}}', "",
    )
    with patch.object(subprocess, "run", side_effect=[timeout, done]) as run:
        assert transport.poll_execution(target, "job-123").state == "succeeded"
        first, retry = run.call_args_list
        assert first == retry
        assert first.args[0][1:6] == ["run", "jobs", "executions", "describe", "job-123"]

    with patch.object(subprocess, "run", return_value=timeout) as run:
        with pytest.raises(RuntimeError, match="timeout waiting for snap"):
            transport.poll_execution(target, "job-123")
        assert run.call_count == 2
        run.reset_mock()
        with pytest.raises(RuntimeError, match="execute failed"):
            transport.start_execution(target, env_vars={}, task_timeout_s=60)
        run.assert_called_once()

    denied = subprocess.CompletedProcess([], 46, "", "Permission denied")
    with patch.object(subprocess, "run", return_value=denied) as run:
        with pytest.raises(RuntimeError, match="Permission denied"):
            transport.poll_execution(target, "job-123")
        run.assert_called_once()


def test_exec_spec_flushes_upstream_stage_cache_on_downstream_failure(tmp_path: Path) -> None:
    repo = tmp_path / "fail_repo"
    _init_demo_repo(repo)
    # Break stage 2 so stage 1 succeeds, stage 2 fails -> stage 1 MUST stay cached in GCS!
    (repo / "crdemo" / "s2.py").write_text(
        "from work import File, stage\n"
        "@stage(gpu='48g')\n"
        "def transform(mid: File[None], *, tag: str = 'v1') -> File[None]:\n"
        "    raise RuntimeError('oom in transform')\n",
        encoding="utf-8",
    )

    gcs = FsGcsTransport(tmp_path / "gcs_fail")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    target = _make_target("cloudrun-blackwell", cost="3.19")
    sim_jobs = SimulatedCloudRunTransport(
        gcs, container_cas_dir=tmp_path / "cont_cas_fail", app_src=repo
    )
    platform = PlatformConfig(
        project_name="demo",
        default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={"cloudrun-blackwell": target},
    )
    raw = tmp_path / "clip.bin"
    raw.write_bytes(b"clip-fail-test")

    sys.path.insert(0, str(repo))
    try:
        pipe_mod = importlib.import_module("crdemo.pipe")
        s1_mod = importlib.import_module("crdemo.s1")
        ex = CloudRunPushExecutor(
            target,
            platform,
            repo_root=repo,
            dirty=True,
            budget_usd=Decimal("1.00"),
            cas_client=cas,
            job_transport=sim_jobs,
            poll_interval_s=0.0,
        )
        with pytest.raises(RuntimeError, match="oom in transform"):
            ex.execute_target(
                "crdemo.pipe:run_pipe", pipe_mod.run_pipe, {"raw": File.from_path(raw)}
            )
        # Upstream stage 1 output and AC record WERE flushed before failure!
        rec, _ = ex.check_stage_cache(s1_mod.ingest, (File.from_path(raw),), {})
        assert rec is not None
        assert rec.op == s1_mod.ingest.op

        # Combining --local with an explicit cloud --target fails loudly!
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            ["run", "crdemo.pipe:run_pipe", "--local", "--target", "cloudrun-blackwell"],
            stdout=out,
            stderr=err,
        )
        assert rc != 0 and "Cannot combine --local" in err.getvalue()
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_review_issue1_git_revision_validation_fail_loud_missing_base_and_copy_not_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "rev_repo"
    base_rev = _init_demo_repo(repo)
    transport = FsGcsTransport(tmp_path / "gcs_rev")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=transport)

    # 1. Strict hex OID validation (blocks flag injection & short/non-hex revisions).
    assert validate_git_revision("") == ""
    assert validate_git_revision(base_rev) == base_rev
    for bad in ("--output=/tmp/pwn", "-n", "abc123", "rev1", "deadbeef;id", "g" * 40):
        with pytest.raises(ValueError, match="Invalid git revision"):
            validate_git_revision(bad)
        with pytest.raises(ValueError, match="Invalid git revision"):
            EnvLockEntry(
                env_name="pose",
                image_digest="sha256:" + "1" * 64,
                env_compat_key="sha256:" + "2" * 64,
                base_abi="cu130",
                uv_lock_slice_hash="sha256:" + "3" * 64,
                image_revision=bad,
            )

    # 2. Missing base_revision commit MUST fail loud (NEVER fall back to `git status`!).
    missing_oid = "deadbeef" * 5
    with pytest.raises(RuntimeError, match="not found in git history"):
        pack_git_dirty_bundle(
            repo, cas_client=cas, code_roots=("crdemo",), base_revision=missing_oid
        )

    # 3. Clean working tree with HEAD != image_revision emits dirty warning!
    (repo / "crdemo" / "s1.py").write_text("# committed v2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "crdemo/s1.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "v2"], check=True, capture_output=True)
    err_buf = io.StringIO()
    target = _make_target()
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={target.name: target},
    )
    env_lock = EnvLock(
        envs={
            "pose": EnvLockEntry(
                "pose", "sha256:" + "1" * 64, "sha256:" + "2" * 64, "cu130", "sha256:" + "3" * 64,
                image_revision=base_rev,
            )
        }
    )
    ex = CloudRunPushExecutor(
        target, platform, env_lock=env_lock, repo_root=repo, interactive=True,
        cas_client=cas, stderr=err_buf,
    )
    _, is_dirty, _, _, _ = ex.resolve_env_and_dirty("pose")
    assert is_dirty is True
    assert "differs from image revision" in err_buf.getvalue()

    # 4. Copy (`C `) in git porcelain MUST NOT mark `old_path` deleted, while Rename (`R `) MUST!
    fake_porcelain = (
        b"C  crdemo/copied.py\x00crdemo/orig.py\x00"
        b"R  crdemo/moved.py\x00crdemo/old.py\x00"
    )

    def _fake_git(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[Any]:
        if "rev-parse" in cmd:
            return subprocess.CompletedProcess(cmd, 0, str(repo) + "\n", "")
        return subprocess.CompletedProcess(cmd, 0, fake_porcelain, b"")

    monkeypatch.setattr(subprocess, "run", _fake_git)
    mod_paths, del_paths = _git_dirty_paths(repo, respect_gitignore=True)
    assert mod_paths == ["crdemo/copied.py", "crdemo/moved.py"]
    assert del_paths == ["crdemo/old.py"]
    assert "crdemo/orig.py" not in del_paths


def test_review_issue2_hex_404_412_digest_substrings_never_masked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    hex_404 = "gs://demo-bucket/staging/cas/blobs/sha256/40/404deadbeef" + "a" * 53
    hex_412 = "gs://demo-bucket/staging/cas/blobs/sha256/41/412deadbeef" + "b" * 53

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[Any]:
        joined = " ".join(cmd)
        if "404deadbeef" in joined:
            err = f"HTTPError 403: AccessDenied reading {hex_404}"
            return subprocess.CompletedProcess(
                cmd, 1, b"" if "cat" in cmd else "", err.encode() if "cat" in cmd else err
            )
        if "412deadbeef" in joined:
            return subprocess.CompletedProcess(
                cmd, 1, "", f"HTTPError 500: Internal error uploading {hex_412}"
            )
        if "real_precond" in joined:
            msg = "PreconditionException: 412 At least one of the pre-conditions did not hold"
            return subprocess.CompletedProcess(cmd, 1, "", msg)
        if "cancel_perm" in cmd:
            return subprocess.CompletedProcess(
                cmd, 1, "", "HTTPError 403: Permission denied on execution-404abc"
            )
        if "cancel_done" in cmd:
            msg = "FAILED_PRECONDITION: Execution already completed and cannot be cancelled"
            return subprocess.CompletedProcess(cmd, 1, "", msg)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    gcs_cli = GcloudCliTransport(gcloud_prefix=("gcloud",), uses_wsl=False)
    # 403 error whose GCS URI contains "404" MUST raise RuntimeError, NEVER return False/None!
    with pytest.raises(RuntimeError, match="403"):
        gcs_cli.exists("demo-bucket", "staging/cas/blobs/sha256/40/404deadbeef" + "a" * 53)
    with pytest.raises(RuntimeError, match="403"):
        gcs_cli.read_bytes("demo-bucket", "staging/cas/blobs/sha256/40/404deadbeef" + "a" * 53)
    with pytest.raises(RuntimeError, match="403"):
        gcs_cli.download_file(
            "demo-bucket", "staging/cas/blobs/sha256/40/404deadbeef" + "a" * 53, tmp_path / "x"
        )

    # 500 error whose GCS URI contains "412" MUST raise RuntimeError, NEVER return False!
    src = tmp_path / "f.bin"
    src.write_bytes(b"data")
    with pytest.raises(RuntimeError, match="500"):
        gcs_cli.upload_file(
            src, "demo-bucket", "staging/cas/blobs/sha256/41/412deadbeef" + "b" * 53,
            if_not_exists=True,
        )
    # Genuine GCS 412 precondition returns False idempotently!
    assert (
        gcs_cli.upload_file(src, "demo-bucket", "staging/cas/real_precond", if_not_exists=True)
        is False
    )

    # cancel_execution: generic 403 with "404" in name MUST fail loud; already-completed is benign!
    job_cli = GcloudRunJobTransport(gcloud_prefix=("gcloud",))
    bw = _make_target()
    with pytest.raises(RuntimeError, match="403"):
        job_cli.cancel_execution(bw, "cancel_perm")
    job_cli.cancel_execution(bw, "cancel_done")


def test_review_issue3_dataclass_handles_meta_optional_and_bad_handle_kind(tmp_path: Path) -> None:
    repo = tmp_path / "dc_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    pkg = repo / "dcdemo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "nested.py").write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass, replace\n"
        "import work\n"
        "from work import File, stage\n"
        "@dataclass(frozen=True)\n"
        "class ClipMeta:\n"
        "    fps: int\n"
        "    label: str\n"
        "@dataclass(frozen=True)\n"
        "class BundleArg:\n"
        "    primary: File[ClipMeta]\n"
        "    extras: list[File[None] | None]\n"
        "    tag: str\n"
        "@stage(gpu='6g')\n"
        "def run_nested(bundle: BundleArg) -> File[None]:\n"
        "    assert isinstance(bundle, BundleArg)\n"
        "    assert isinstance(bundle.primary.meta, ClipMeta)\n"
        "    assert bundle.extras[1] is None\n"
        "    e0 = bundle.extras[0].path.read_text(encoding='utf-8') if bundle.extras[0] else ''\n"
        "    out = work.output_dir() / 'nested.txt'\n"
        "    out.write_text(\n"
        "        f'{bundle.primary.path.read_text(\"utf-8\")}|{bundle.primary.meta.fps}|'\n"
        "        f'{bundle.primary.meta.label}|{e0}|{bundle.extras[1]}|{bundle.tag}',\n"
        "        encoding='utf-8',\n"
        "    )\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    gcs = FsGcsTransport(tmp_path / "gcs_dc")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    target = _make_target("cloudrun-blackwell", cost="3.19")
    sim_jobs = SimulatedCloudRunTransport(gcs, container_cas_dir=tmp_path / "c_cas", app_src=repo)
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("dcdemo",))},
        targets={target.name: target},
    )
    f1, f2 = tmp_path / "a.txt", tmp_path / "b.txt"
    f1.write_text("MAIN", encoding="utf-8")
    f2.write_text("OPT", encoding="utf-8")

    # Non-input param encoder MUST fail loud on unencoded File/Dir!
    with pytest.raises(TypeError, match="Unexpected File handle"):
        _encode_spec_value(File.from_path(f1), cas, allow_handles=False)

    # Malformed handle kind raises IntegrityError (no KeyError('__handle') typo!).
    with pytest.raises(IntegrityError, match="Unknown handle kind in RunSpec: 'bogus'"):
        _decode_spec_value(
            {
                "__work_type__": "handle",
                "kind": "bogus",
                "ref": {"digest": sha256_bytes(b"x"), "size_bytes": 1},
                "filename": "a.txt",
            }
        )

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("dcdemo.nested")
        bundle = mod.BundleArg(
            primary=File.from_path(f1, meta=mod.ClipMeta(fps=60, label="dec16")),
            extras=[File.from_path(f2), None],
            tag="ok",
        )
        ex = CloudRunPushExecutor(
            target, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
            cas_client=cas, job_transport=sim_jobs,
            local_store=LocalStore(tmp_path / "dc_cas"), poll_interval_s=0.0,
        )
        dc_out = ex.execute_target(
            "dcdemo.nested:run_nested", mod.run_nested, {"bundle": bundle}, pull_slots="all"
        )
        assert dc_out.pulled_views[0][1].read_text(encoding="utf-8") == "MAIN|60|dec16|OPT|None|ok"
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "dcdemo" or name.startswith("dcdemo."):
                del sys.modules[name]


def test_review_issue4_resource_egress_validation_and_cumulative_budget_cap(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "cap_repo"
    _init_demo_repo(repo)
    (repo / "crdemo" / "huge.py").write_text(
        "import work\n"
        "from work import File, Resources, stage\n"
        "@stage(resources=Resources(min_ram_mb=1024, gpu='required', min_vram_mb=131072))\n"
        "def need_128g(raw: File[None]) -> File[None]:\n"
        "    return raw\n"
        "@stage(resources=Resources(min_ram_mb=262144, gpu='required', min_vram_mb=8192))\n"
        "def need_256g_ram(raw: File[None]) -> File[None]:\n"
        "    return raw\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "huge"], check=True, capture_output=True
    )

    gcs = FsGcsTransport(tmp_path / "gcs_cap")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    bw = _make_target("cloudrun-blackwell", vram_mb=91136, ram_mb=81920, cost="3.19")
    sim_jobs = SimulatedCloudRunTransport(gcs, container_cas_dir=tmp_path / "cap_cas", app_src=repo)
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={bw.name: bw},
    )
    egress_platform = PlatformConfig(
        "demo", "net",
        envs={"net": EnvSpec("net", "img", "cu130", egress="allowed", code_roots=("crdemo",))},
        targets={bw.name: bw},
    )
    f1, f2, f3 = tmp_path / "1.bin", tmp_path / "2.bin", tmp_path / "3.bin"
    f1.write_bytes(b"one")
    f2.write_bytes(b"two")
    f3.write_bytes(b"three")

    sys.path.insert(0, str(repo))
    try:
        huge_mod = importlib.import_module("crdemo.huge")
        s3_mod = importlib.import_module("crdemo.s3")
        pipe_mod = importlib.import_module("crdemo.pipe")

        # 1. VRAM & RAM capability mismatch fail closed BEFORE uploading or launching!
        ex_cap = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )
        with pytest.raises(NoQualifiedTargetError):
            ex_cap.execute_target(
                "crdemo.huge:need_128g", huge_mod.need_128g, {"raw": File.from_path(f1)}
            )
        with pytest.raises(NoQualifiedTargetError):
            ex_cap.execute_target(
                "crdemo.huge:need_256g_ram", huge_mod.need_256g_ram, {"raw": File.from_path(f1)}
            )

        # 2. Egress mismatch fails closed for BOTH @stage and @workflow!
        ex_eg = CloudRunPushExecutor(
            bw, egress_platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )
        with pytest.raises(NoQualifiedTargetError):
            ex_eg.execute_target("crdemo.s3:finish", s3_mod.finish, {"prev": File.from_path(f1)})
        with pytest.raises(NoQualifiedTargetError):
            ex_eg.execute_target(
                "crdemo.pipe:run_pipe", pipe_mod.run_pipe, {"raw": File.from_path(f1)}
            )
        assert sim_jobs.starts == [] and gcs.uploads == []

        # 3. Budget below minimum 60s ($0.04 on $3.19/hr) or below explicit cost_estimate_usd
        #    fails closed BEFORE launching!
        ex_tiny = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("0.04"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )
        with pytest.raises(BudgetExceededError, match="below minimum 60s"):
            ex_tiny.execute_target("crdemo.s3:finish", s3_mod.finish, {"prev": File.from_path(f1)})
        ex_low = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("0.15"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )
        with pytest.raises(BudgetExceededError):
            ex_low.execute_target(
                "crdemo.s3:finish",
                s3_mod.finish,
                {"prev": File.from_path(f1)},
                cost_estimate_usd=Decimal("0.27"),
            )
        assert sim_jobs.starts == []

        # 4. Cumulative cap & non-widening across sequential submit() calls ($0.60, $0.27/run):
        ex_cum = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("0.60"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )
        with use_executor(ex_cum):
            # Per-call budget=$5.00 MUST NOT widen $0.60 cap (timeout == 677s, not 5642s)!
            s3_mod.finish.submit(
                File.from_path(f1),
                job_key="j1",
                budget_usd=Decimal("5.00"),
                cost_estimate_usd=Decimal("0.27"),
            )
            assert sim_jobs.starts[-1]["task_timeout_s"] == 677
            assert ex_cum.remaining_budget_usd == Decimal("0.33")

            # Cache hit on f1 spends $0.00 of remaining budget!
            s3_mod.finish.submit(
                File.from_path(f1), job_key="j1-hit", cost_estimate_usd=Decimal("0.27")
            )
            assert len(sim_jobs.starts) == 1
            assert ex_cum.remaining_budget_usd == Decimal("0.33")

            # Second uncached run fits remaining $0.33 (timeout == 372s) -> leaves $0.06!
            s3_mod.finish.submit(
                File.from_path(f2), job_key="j2", cost_estimate_usd=Decimal("0.27")
            )
            assert sim_jobs.starts[-1]["task_timeout_s"] == 372
            assert ex_cum.remaining_budget_usd == Decimal("0.06")

            # Third uncached run MUST fail BudgetExceededError ($0.06 < $0.27), ZERO 3rd launch!
            with pytest.raises(BudgetExceededError):
                s3_mod.finish.submit(
                    File.from_path(f3), job_key="j3", cost_estimate_usd=Decimal("0.27")
                )
            assert len(sim_jobs.starts) == 2
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_review_issue5_and_6_dead_code_removed_overlay_aliasing_and_models_lock_parity(
    tmp_path: Path,
) -> None:
    import work
    from work import executor as work_exec
    from work import stage as work_stage

    # Issue 5: retired dead helpers are completely deleted!
    assert not hasattr(work, "pack_dirty_bundle")
    assert not hasattr(work_exec, "pack_dirty_bundle")
    assert not hasattr(work_stage, "RESERVED_STAGE_PARAMS")
    assert not hasattr(work_stage, "replace_digest_in_value")
    assert not hasattr(work_stage, "get_at_path")

    # Issue 6a: extract_dirty_overlay refuses aliasing or overlapping app_src BEFORE wiping!
    app_src = tmp_path / "src_root"
    (app_src / "pkg").mkdir(parents=True)
    sentinel = app_src / "pkg" / "keep.py"
    sentinel.write_text("KEEP = True\n", encoding="utf-8")
    for bad_dst in (app_src, app_src / "pkg", tmp_path):
        with pytest.raises(ValueError, match="must not equal or overlap"):
            extract_dirty_overlay(app_src, bad_dst)
    assert sentinel.read_text(encoding="utf-8") == "KEEP = True\n"

    # Issue 6b: dirty root models.lock.json & platform.toml are included even with code_roots!
    repo = tmp_path / "ml_repo"
    _init_demo_repo(repo)
    (repo / "models.lock.json").write_text('{"tiny": {}}\n', encoding="utf-8")
    (repo / "platform.toml").write_text('[project]\nname="x"\n', encoding="utf-8")
    (repo / "README.md").write_text("ignored outside code_roots\n", encoding="utf-8")
    gcs = FsGcsTransport(tmp_path / "gcs_ml")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    ref, _ = pack_git_dirty_bundle(repo, cas_client=cas, code_roots=("crdemo",))
    assert ref is not None
    with tarfile.open(fileobj=io.BytesIO(cas.get_bytes(ref.digest)), mode="r:*") as tf:
        names = tf.getnames()
    assert names == ["models.lock.json", "platform.toml"]


def test_round2_bug1_exec_spec_chdir_pythonpath_and_pep420_eviction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    app_src = tmp_path / "app_src"
    (app_src / "nspkg").mkdir(parents=True)  # PEP 420 namespace package: NO __init__.py!
    (app_src / "config").mkdir()
    (app_src / "config" / "val.txt").write_text("clean_cfg", encoding="utf-8")
    (app_src / "nspkg" / "step.py").write_text(
        "import work\nfrom work import File, stage\n"
        "@stage\ndef run_ns() -> File[None]:\n"
        "    out = work.output_dir() / 'ns.txt'\n"
        "    out.write_text('clean_code', encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    # Pre-import PEP 420 namespace package from app_src and set PYTHONPATH=app_src!
    monkeypatch.syspath_prepend(str(app_src))
    monkeypatch.setenv("PYTHONPATH", str(app_src))
    ns_mod = importlib.import_module("nspkg")
    assert getattr(ns_mod, "__file__", None) is None
    importlib.import_module("nspkg.step")

    # Build dirty tarball updating BOTH nspkg/step.py AND config/val.txt!
    dirty_step = (
        b"import os\nfrom pathlib import Path\nimport work\nfrom work import File, stage\n"
        b"@stage\ndef run_ns() -> File[None]:\n"
        b"    cfg = Path('config/val.txt').read_text(encoding='utf-8')\n"
        b"    pp = os.environ.get('PYTHONPATH', '')\n"
        b"    out = work.output_dir() / 'ns.txt'\n"
        b"    out.write_text(f'dirty:{cfg}|{Path.cwd().name}|{pp}', encoding='utf-8')\n"
        b"    return File.from_path(out)\n"
    )
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for rel, data in (("nspkg/step.py", dirty_step), ("config/val.txt", b"dirty_cfg")):
            ti = tarfile.TarInfo(rel)
            ti.size, ti.type = len(data), tarfile.REGTYPE
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = buf.getvalue()

    backing = tmp_path / "gcs_backing"
    from work import LocalStore

    with LocalStore(tmp_path / "seed_cas", backing_dir=backing) as st:
        b_ref = st.put_bytes(tar_bytes, media_type="application/x-tar")
    spec = RunSpec(
        run_id="r2ns", target_ref="nspkg.step:run_ns", inputs={}, params={},
        dirty=True, dirty_bundle_ref=b_ref,
    )
    spec_path = backing / "runs" / "r2ns" / "request.json"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec_path.write_text(json.dumps(spec.to_dict()), encoding="utf-8")

    cwd_before = Path.cwd()
    pp_before = os.environ.get("PYTHONPATH")
    try:
        res = execute_run_spec(
            spec_path, cas_dir=tmp_path / "run_cas", backing_dir=backing, app_src=app_src
        )
        assert res.status == "succeeded"
        with LocalStore(tmp_path / "read_cas", backing_dir=backing) as rd:
            payload = rd.get_bytes(res.outputs[0].ref.digest).decode("utf-8")
        assert payload.startswith("dirty:dirty_cfg|src_r2ns|")
        assert str(app_src.resolve()) not in payload
        assert Path.cwd() == cwd_before
        assert os.environ.get("PYTHONPATH") == pp_before
    finally:
        for name in list(sys.modules):
            if name == "nspkg" or name.startswith("nspkg."):
                del sys.modules[name]


def test_round2_bug2_cancel_on_interrupt_and_unconfirmed_budget_charge(tmp_path: Path) -> None:
    repo = tmp_path / "int_repo"
    _init_demo_repo(repo)
    gcs = FsGcsTransport(tmp_path / "gcs_int")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    bw = _make_target("cloudrun-blackwell", cost="3.19")
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={bw.name: bw},
    )
    src = tmp_path / "f.bin"
    src.write_bytes(b"data")

    class _FlakyJobTransport:
        def __init__(self, poll_exc: BaseException, *, fail_cancel: bool = False) -> None:
            self.poll_exc = poll_exc
            self.fail_cancel = fail_cancel
            self.cancelled: list[str] = []

        def start_execution(
            self, target: CloudRunTargetSpec, *, env_vars: Mapping[str, str], task_timeout_s: int
        ) -> str:
            return "exec-int-1"

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            raise self.poll_exc

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            self.cancelled.append(execution_name)
            if self.fail_cancel:
                raise RuntimeError("cancel rpc unreachable")

    sys.path.insert(0, str(repo))
    try:
        s3 = importlib.import_module("crdemo.s3")

        # Case A: KeyboardInterrupt cancels remote execution and refunds unused cap (minus $0.27).
        tr_ok = _FlakyJobTransport(KeyboardInterrupt(), fail_cancel=False)
        ex_a = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
            cas_client=cas, job_transport=tr_ok, poll_interval_s=0.0,
        )
        with pytest.raises(KeyboardInterrupt):
            ex_a.execute_target(
                "crdemo.s3:finish",
                s3.finish,
                {"prev": File.from_path(src)},
                cost_estimate_usd=Decimal("0.27"),
            )
        assert tr_ok.cancelled == ["exec-int-1"]
        assert ex_a.remaining_budget_usd == Decimal("1.73")

        # Case B: poll fails AND cancel fails -> unconfirmed termination charges FULL eff_budget!
        err_buf = io.StringIO()
        tr_bad = _FlakyJobTransport(RuntimeError("poll timeout"), fail_cancel=True)
        ex_b = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
            cas_client=cas, job_transport=tr_bad, poll_interval_s=0.0, stderr=err_buf,
        )
        with pytest.raises(RuntimeError, match="poll timeout"):
            ex_b.execute_target("crdemo.s3:finish", s3.finish, {"prev": File.from_path(src)})
        assert tr_bad.cancelled == ["exec-int-1"]
        assert "failed to cancel Cloud Run execution" in err_buf.getvalue()
        assert ex_b.remaining_budget_usd == Decimal("0.00")
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_round2_bug3_is_gcs_not_found_rejects_infra_errors() -> None:
    # Infrastructure/auth/bucket/CLI failures MUST NEVER be masked as missing GCS objects!
    for infra_err in (
        "ERROR: (gcloud.storage.ls) HTTPError 404: The specified bucket does not exist.",
        "ERROR: (gcloud.storage.ls) Project 'my-proj' not found",
        "ERROR: You do not currently have an active account selected.",
        "ERROR: Could not find default credentials",
        "wsl: There is no distribution with the supplied name.",
        "/bin/bash: gcloud: command not found",
        "/usr/bin/env: 'python3': No such file or directory",
        "ERROR: executable not found",
    ):
        assert is_gcs_not_found(infra_err) is False, infra_err

    # Genuine missing-object GCS errors MUST return True!
    for missing_err in (
        "ERROR: (gcloud.storage.ls) One or more URLs matched no objects.",
        "No URLs matched: gs://demo-bucket/staging/cas/blobs/sha256/ab/" + "a" * 64,
        "NotFoundException: 404",
        "ERROR: (gcloud.storage.cat) HTTPError 404: No such object: demo-bucket/staging/cas/obj",
        "gs://demo-bucket/staging/cas/obj does not exist",
    ):
        assert is_gcs_not_found(missing_err) is True, missing_err


def test_round2_bug4_z_anchors_env_key_regex_and_ntfs_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Trailing newline bypasses MUST be rejected across all security regexes!
    with pytest.raises(ValueError):
        validate_target_ref("pkg.mod:fn\n")
    with pytest.raises(ValueError):
        validate_git_revision("abcdef1\n")
    with pytest.raises(ValueError):
        validate_run_id("run1\n")
    with pytest.raises(ValueError):
        validate_identity("dev1\n")
    with pytest.raises(ValueError):
        CloudRunTargetSpec(name="ok\n", project="p", region="r", job="j", bucket="b")
    with pytest.raises(ValueError):
        CloudRunTargetSpec(name="ok", project="p\n", region="r", job="j", bucket="b")

    job_cli = GcloudRunJobTransport(gcloud_prefix=("gcloud",))
    bw = _make_target()
    for bad_k, bad_v in (
        ("BAD-KEY", "/gcs/cas/a"),
        ("1BAD", "/gcs/cas/a"),
        ("WORK_RUN_SPEC\n", "/gcs/cas/a"),
        ("WORK_RUN_SPEC", "/gcs/cas/a\n"),
    ):
        with pytest.raises(ValueError, match="Unsafe Cloud Run env var"):
            job_cli.start_execution(bw, env_vars={bad_k: bad_v}, task_timeout_s=120)

    # Windows NTFS junction (is_junction=True, is_symlink=False) MUST be rejected!
    root = tmp_path / "repo"
    sub = root / "pkg"
    sub.mkdir(parents=True)
    f = sub / "mod.py"
    f.write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(
        Path,
        "is_junction",
        lambda self: self.name == "pkg",
        raising=False,
    )
    with pytest.raises(ValueError, match="Symlink/junction"):
        _assert_no_symlink_inside(f, root)


def test_round2_bug5_missing_env_lock_clean_requires_image_rev_and_plan_explicit_no_target(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "b5_repo"
    _init_demo_repo(repo)
    (repo / "crdemo" / "huge.py").write_text(
        "from work import File, Resources, stage\n"
        "@stage(resources=Resources(min_ram_mb=1024, gpu='required', min_vram_mb=131072))\n"
        "def need_128g(raw: File[None]) -> File[None]:\n"
        "    return raw\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "huge"], check=True, capture_output=True
    )
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "demo"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["crdemo"]\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "demo-bucket"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    src = tmp_path / "in.bin"
    src.write_bytes(b"clip")

    sys.path.insert(0, str(repo))
    try:
        # 1. Explicit missing --env-lock fails loud with FileNotFoundError!
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "run", "crdemo.s3:finish", "--local", "--clean",
                "--env-lock", str(tmp_path / "missing.lock.json"),
                "--cas-dir", str(tmp_path / "c1"), "--input", f"prev={src}",
            ],
            stdout=out,
            stderr=err,
        )
        assert rc != 0 and "Env lockfile not found" in err.getvalue()

        # 2. CloudRunPushExecutor with clean=True and missing image_revision fails closed!
        bw = _make_target()
        platform = load_platform_config(plat)
        gcs = FsGcsTransport(tmp_path / "gcs_b5")
        cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
        ex_no_lock = CloudRunPushExecutor(
            bw, platform, env_lock=EnvLock(), repo_root=repo, clean=True,
            budget_usd=Decimal("2.00"), cas_client=cas,
        )
        s3 = importlib.import_module("crdemo.s3")
        with pytest.raises(DirtyTreeError, match="non-empty image_revision"):
            ex_no_lock.execute_target("crdemo.s3:finish", s3.finish, {"prev": File.from_path(src)})

        # 3. `work plan` on explicit cloud target lacking VRAM fails closed (NO local fallback)!
        p_out, p_err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "plan", "crdemo.huge:need_128g", "--platform", str(plat),
                "--target", "cloudrun-blackwell", "--budget", "2.00",
                "--cas-dir", str(tmp_path / "c2"), "--input", f"raw={src}",
            ],
            stdout=p_out,
            stderr=p_err,
        )
        assert rc != 0
        assert "BLOCKED" in p_out.getvalue() and "No target satisfies" in p_err.getvalue()
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_round3_bug1_output_artifact_slot_traversal_and_z_anchors(tmp_path: Path) -> None:
    # 1. All regex validators in types/store MUST reject trailing newlines (\Z, not $).
    with pytest.raises(ValueError):
        validate_filename("ok.txt\n")
    with pytest.raises(ValueError):
        validate_digest("sha256:" + "a" * 64 + "\n")
    assert _GPU_SPEC_RE.match("16g\n") is None
    with pytest.raises(ValueError):
        normalize_ref_uri("clips/in.mp4\n")

    # 2. OutputArtifact validates both slot and filename on construction and from_dict.
    ref = ArtifactRef(sha256_bytes(b"out"), 3, "manifest", "application/vnd.dispatch.manifest+json")
    for bad_slot in ("", ".", "..", "../escape", "a/b", "a\\b", "C:foo", "ok\n", "foo..bar"):
        with pytest.raises(ValueError, match="Invalid output slot"):
            OutputArtifact(slot=bad_slot, filename="out.bin", ref=ref)
        with pytest.raises(ValueError, match="Invalid output slot"):
            OutputArtifact.from_dict(
                {"slot": bad_slot, "filename": "out.bin", "ref": ref.to_dict()}
            )
    with pytest.raises(ValueError, match="Invalid logical filename"):
        OutputArtifact(slot="frames", filename="out.bin\n", ref=ref)

    # 3. _hydrate_selected_outputs and _entry_target reject path traversal even if an
    #    OutputArtifact was forcibly mutated post-init!
    from work.store import _entry_target

    gcs = FsGcsTransport(tmp_path / "gcs_r3b1")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    bw = _make_target()
    platform = PlatformConfig("demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130")})
    local_cas = LocalStore(tmp_path / "cas_r3b1")
    ex = CloudRunPushExecutor(
        bw, platform, budget_usd=Decimal("1.00"), cas_client=cas, local_store=local_cas
    )

    out_dir = tmp_path / "exports"
    out_dir.mkdir()
    sentinel = out_dir / "keep_me.txt"
    sentinel.write_text("do not delete", encoding="utf-8")

    # Mutate a valid OutputArtifact to bypass __post_init__ and verify hydration & export reject it.
    for bad_slot in (".", "../escape"):
        malicious = OutputArtifact(slot="frames", filename="out.bin", ref=ref)
        object.__setattr__(malicious, "slot", bad_slot)
        res = RunResult(run_id="run1", status="succeeded", outputs=(malicious,))
        with pytest.raises(ValueError):
            ex._hydrate_selected_outputs(res, pull_slots="all")
        with pytest.raises(ValueError):
            _entry_target(out_dir, bad_slot)
        assert sentinel.read_text(encoding="utf-8") == "do not delete"

    # Legitimate single-segment slots (including leading underscore and numeric index) succeed.
    blob_ref = cas.put_bytes(b"hello")
    good_res = RunResult(
        run_id="run1",
        status="succeeded",
        outputs=(OutputArtifact(slot="_0", filename="result.txt", ref=blob_ref),),
    )
    views = ex._hydrate_selected_outputs(good_res, pull_slots="all")
    assert len(views) == 1 and views[0][0] == "_0"
    assert views[0][1] == local_cas.blob_path(blob_ref.digest)
    assert views[0][1].read_bytes() == b"hello"


def test_round3_bug2_subdir_repo_root_canonicalization_and_missing_mod_fail_loud(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "r3_repo"
    _init_demo_repo(repo)
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "demo"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["crdemo"]\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "demo-bucket"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    # Modify a tracked file inside crdemo/ so working tree is dirty.
    s3_path = repo / "crdemo" / "s3.py"
    s3_path.write_text(s3_path.read_text(encoding="utf-8") + "\n# dirty edit\n", encoding="utf-8")

    subdir = repo / "crdemo"
    assert resolve_git_toplevel(subdir) == repo.resolve()

    gcs = FsGcsTransport(tmp_path / "gcs_r3b2")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    bundle_ref, deleted = pack_git_dirty_bundle(
        subdir, cas_client=cas, code_roots=("crdemo",)
    )
    assert bundle_ref is not None
    assert deleted == ()
    with tarfile.open(fileobj=io.BytesIO(cas.get_bytes(bundle_ref.digest)), mode="r:*") as tf:
        assert "crdemo/s3.py" in tf.getnames()

    # Running from subdirectory MUST canonicalize repo_root and compute identical stage_code_digest.
    bw = _make_target()
    platform = load_platform_config(plat)
    src = tmp_path / "in.bin"
    src.write_bytes(b"clip")
    sys.path.insert(0, str(repo))
    try:
        s3_mod = importlib.import_module("crdemo.s3")
        ex_root = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=True, budget_usd=Decimal("2.00"), cas_client=cas
        )
        ex_sub = CloudRunPushExecutor(
            bw, platform, repo_root=subdir, dirty=True, budget_usd=Decimal("2.00"), cas_client=cas
        )
        assert ex_sub.repo_root == repo.resolve()
        _, comp_root = ex_root.check_stage_cache(s3_mod.finish, (), {"prev": File.from_path(src)})
        _, comp_sub = ex_sub.check_stage_cache(s3_mod.finish, (), {"prev": File.from_path(src)})
        assert comp_root == comp_sub

        # CLI helper `_make_cloudrun_executor` also resolves toplevel from subdir OR --platform.
        monkeypatch.chdir(subdir)
        ns_sub = cli.build_parser().parse_args(
            ["run", "crdemo.s3:finish", "--target", "cloudrun-blackwell", "--budget", "1.00"]
        )
        ex_cli_sub = cli._make_cloudrun_executor(
            bw, platform, ns_sub, local_store=None, stderr=io.StringIO()
        )
        assert ex_cli_sub.repo_root == repo.resolve()

        unrelated = tmp_path / "elsewhere"
        unrelated.mkdir()
        monkeypatch.chdir(unrelated)
        ns_plat = cli.build_parser().parse_args(
            [
                "run", "crdemo.s3:finish", "--platform", str(plat),
                "--target", "cloudrun-blackwell", "--budget", "1.00",
            ]
        )
        ex_cli_plat = cli._make_cloudrun_executor(
            bw, platform, ns_plat, local_store=None, stderr=io.StringIO()
        )
        assert ex_cli_plat.repo_root == repo.resolve()
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]

    # If git reports a modified/untracked path that is missing on disk, fail loud (never silently
    # rewrite it into `deleted`)!
    monkeypatch.setattr(
        "work.overlay._git_dirty_paths",
        lambda *_a, **_kw: (["crdemo/vanished.py"], []),
    )
    with pytest.raises(FileNotFoundError, match="missing on disk"):
        pack_git_dirty_bundle(repo, cas_client=cas, code_roots=("crdemo",))


def test_round3_bug3_gcs_sdk_object_not_found_404_format() -> None:
    # Object-level `gcloud storage` GcsNotFoundError MUST return True (even if bucket name has
    # "bucket" in it).
    for obj_404 in (
        "ERROR: (gcloud.storage.cat) gs://demo-bucket/staging/cas/obj not found: 404.",
        "ERROR: (gcloud.storage.cat) gs://demo-bucket/staging/cas/ab/abc not found: 404",
        "ERROR: (gcloud.storage.cat) gs://my-bucket/obj not found: 404.",
        "ERROR: (gcloud.storage.cat) gs://demo-bucket/obj does not exist.",
    ):
        assert is_gcs_not_found(obj_404) is True, obj_404

    # Bucket-level 404s, trailing-slash bucket URIs, and non-404 errors MUST return False!
    for non_obj_404 in (
        "ERROR: (gcloud.storage.cat) gs://demo-bucket not found: 404.",
        "ERROR: (gcloud.storage.cat) gs://demo-bucket/ not found: 404.",
        "ERROR: (gcloud.storage.cat) Bucket gs://demo-bucket/obj not found: 404.",
        "ERROR: (gcloud.storage.cat) gs://demo-bucket/obj not found: 503.",
    ):
        assert is_gcs_not_found(non_obj_404) is False, non_obj_404


def test_round3_bug4_no_silent_fallbacks_in_exec_spec_and_run_spec_from_dict(
    tmp_path: Path,
) -> None:
    # 1. RunSpec.from_dict rejects malformed dirty / dirty_bundle_ref / dirty_deleted_paths / maps.
    base_spec: dict[str, Any] = {
        "kind": "work_run_spec/v0",
        "run_id": "run1",
        "target_ref": "crdemo.s3:finish",
        "inputs": {},
        "params": {},
        "dirty": False,
        "dirty_bundle_ref": None,
        "dirty_deleted_paths": [],
    }
    assert RunSpec.from_dict(base_spec).dirty is False

    for bad_patch in (
        {"dirty": "false"},
        {"dirty": 1},
        {"dirty": None},
        {"dirty": True, "dirty_bundle_ref": "not-a-mapping"},
        {"dirty": True, "dirty_bundle_ref": 123},
        {"dirty": True, "dirty_deleted_paths": "crdemo/s3.py"},
        {"dirty": True, "dirty_deleted_paths": [123]},
        {"inputs": ["bad"]},
        {"params": "bad"},
    ):
        with pytest.raises(IntegrityError):
            RunSpec.from_dict({**base_spec, **bad_patch})

    # RunResult.from_dict rejects invalid status or malformed containers.
    with pytest.raises(IntegrityError, match="Invalid RunResult.status"):
        RunResult.from_dict({"kind": "work_run_result/v0", "run_id": "run1", "status": "unknown"})
    with pytest.raises(IntegrityError, match="outputs must be a sequence"):
        RunResult.from_dict(
            {"kind": "work_run_result/v0", "run_id": "run1", "status": "succeeded", "outputs": "x"}
        )

    # 2. execute_run_spec fails loud when explicit models_lock_path does not exist!
    repo = tmp_path / "r3b4_repo"
    _init_demo_repo(repo)
    backing = tmp_path / "backing"
    spec_path = backing / "runs" / "r3b4" / "request.json"
    spec_path.parent.mkdir(parents=True)
    blob_ref = ArtifactRef(sha256_bytes(b"hello"), 5, "blob")
    spec = RunSpec(
        run_id="r3b4",
        target_ref="crdemo.s3:finish",
        inputs={
            "prev": {
                "__work_type__": "handle",
                "kind": "file",
                "ref": blob_ref.to_dict(),
                "filename": "in.bin",
                "meta": None,
            }
        },
        params={},
        dirty=False,
    )
    spec_path.write_text(json.dumps(spec.to_dict()), encoding="utf-8")
    try:
        with pytest.raises(FileNotFoundError, match="Models lockfile not found"):
            execute_run_spec(
                spec_path,
                cas_dir=tmp_path / "cas",
                backing_dir=backing,
                app_src=repo,
                models_lock_path=tmp_path / "missing_models.lock.json",
                stderr=io.StringIO(),
            )
    finally:
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


@dataclass(frozen=True)
class _MetaA:
    fps: int


@dataclass(frozen=True)
class _MetaB:
    tag: str


class _StdMode(Enum):
    FAST = "fast"
    SLOW = "slow"


class _AltMode(Enum):
    FAST = "fast"


class _MyStrMode(StrEnum):
    HIGH = "high"


class _MyIntLevel(IntEnum):
    ONE = 1
    TWO = 2


@dataclass
class _DerivedRect:
    width: int
    height: int
    area: int = field(init=False)

    def __post_init__(self) -> None:
        self.area = self.width * self.height


@dataclass(frozen=True)
class _PerspectiveCam:
    fov_deg: float


@dataclass(frozen=True)
class _FisheyeCam:
    fov_deg: float


@dataclass(frozen=True)
class _FullCfg:
    steps: int = 100
    damping: float = 0.01


@dataclass(frozen=True)
class _SimpleCfg:
    steps: int = 100


def test_round4_bug1_strict_decode_spec_value_and_union_dispatch() -> None:
    f_ref = ArtifactRef(sha256_bytes(b"f"), 1, "blob").to_dict()
    d_ref = ArtifactRef(
        sha256_bytes(b"d"), 1, "manifest", "application/vnd.dispatch.manifest+json"
    ).to_dict()
    file_node = {
        "__work_type__": "handle",
        "kind": "file",
        "ref": f_ref,
        "filename": "a.bin",
        "meta": {"__work_type__": "dataclass", "cls": _cls_ref(_MetaA), "fields": {"fps": 60}},
    }
    dir_node = {
        "__work_type__": "handle",
        "kind": "dir",
        "ref": d_ref,
        "filename": "frames",
        "meta": {"__work_type__": "dataclass", "cls": _cls_ref(_MetaB), "fields": {"tag": "ok"}},
    }
    tuple_node = {"__work_type__": "tuple", "items": [1, 2]}
    map_node = {"__work_type__": "mapping", "entries": [["unknown", 1]]}

    # 1. Union dispatch runs FIRST for handles, tuples/lists, mappings, scalars, and None.
    dec_f = _decode_spec_value(file_node, File[_MetaA] | Dir[_MetaB])
    assert isinstance(dec_f, File) and dec_f.meta == _MetaA(fps=60)
    dec_d = _decode_spec_value(dir_node, File[_MetaA] | Dir[_MetaB])
    assert isinstance(dec_d, Dir) and dec_d.meta == _MetaB(tag="ok")
    dec_f2 = _decode_spec_value(
        {
            "__work_type__": "handle",
            "kind": "file",
            "ref": f_ref,
            "filename": "a.bin",
            "meta": {
                "__work_type__": "dataclass",
                "cls": _cls_ref(_MetaB),
                "fields": {"tag": "b"},
            },
        },
        File[_MetaA] | File[_MetaB],
    )
    assert isinstance(dec_f2, File) and dec_f2.meta == _MetaB(tag="b")
    assert _decode_spec_value("42", int | str) == "42"
    assert _decode_spec_value(42, int | str) == 42
    assert _decode_spec_value(None, int | None) is None
    with pytest.raises(TypeError):
        _decode_spec_value(None, int | str)
    with pytest.raises(TypeError):
        _decode_spec_value(True, int | str)
    assert _decode_spec_value(tuple_node, tuple[int, int] | list[str]) == (1, 2)
    assert _decode_spec_value(["x"], tuple[int, int] | list[str]) == ["x"]
    with pytest.raises(TypeError):
        _decode_spec_value([1, 2], tuple[int, int] | list[str])

    # 2. _decode_handle_node rejects mismatched handle kind, non-handle types, and bad meta.
    with pytest.raises(TypeError):
        _decode_spec_value(file_node, Dir[_MetaA])
    with pytest.raises(TypeError):
        _decode_spec_value(dir_node, File[_MetaB])
    for bad_t in (int, str, _MetaA, Path, _StdMode):
        with pytest.raises(TypeError):
            _decode_spec_value(file_node, bad_t)
    with pytest.raises(TypeError):
        _decode_spec_value(file_node, File[None])
    for handle_t in (File[None], Dir[None], File, ModelRef):
        with pytest.raises(TypeError):
            _decode_spec_value(map_node, handle_t)
        with pytest.raises(IntegrityError):
            _decode_spec_value({"filename": "x"}, handle_t)

    # 3. No silent untyped mapping/list/tuple fallback for concrete non-matching types.
    concrete_types: tuple[Any, ...] = (int, str, Path, _StdMode, _MyIntLevel, File[None], _MetaA)
    for concrete_t in concrete_types:
        with pytest.raises((TypeError, ValueError)):
            _decode_spec_value(map_node, concrete_t)
        with pytest.raises(TypeError):
            _decode_spec_value([1, 2], concrete_t)
        with pytest.raises(TypeError):
            _decode_spec_value(tuple_node, concrete_t)
    with pytest.raises(TypeError):
        _decode_spec_value(tuple_node, list[int])
    with pytest.raises(TypeError):
        _decode_spec_value([1, 2], tuple[int, int])
    assert _decode_spec_value({"__work_type__": "mapping", "entries": [["k", 1]]}, Any) == {"k": 1}
    assert _decode_spec_value([1, 2], Any) == [1, 2]
    assert _decode_spec_value(tuple_node, Any) == (1, 2)

    # 4. Strict primitive scalar validation (bool != int/float/Decimal/Literal[1]/IntEnum).
    for bad_val, target_t in (
        (True, int),
        (False, float),
        (True, Decimal),
        ("1.25", Decimal),
        ("a/b", Path),
        ("fast", _StdMode),
        (1, _MyIntLevel),
        (True, Literal[1]),
        (True, _MyIntLevel),
        ("42", int),
        (1, bool),
        (123, str),
        (123, Path),
        (None, int),
        ("x", type(None)),
    ):
        with pytest.raises((TypeError, ValueError)):
            _decode_spec_value(bad_val, target_t)

    assert _decode_spec_value(True, bool) is True
    assert _decode_spec_value(7, int) == 7
    dec_int_for_float = _decode_spec_value(7, float)
    assert type(dec_int_for_float) is int and dec_int_for_float == 7
    dec_float = _decode_spec_value(7.5, float)
    assert type(dec_float) is float and dec_float == 7.5
    assert _decode_spec_value(
        {"__work_type__": "decimal", "value": "1.25"}, Decimal
    ) == Decimal("1.25")
    assert _decode_spec_value({"__work_type__": "path", "value": "a/b"}, Path) == Path("a/b")
    assert (
        _decode_spec_value(
            {"__work_type__": "enum", "cls": _cls_ref(_StdMode), "name": "FAST", "value": "fast"},
            _StdMode,
        )
        is _StdMode.FAST
    )
    assert (
        _decode_spec_value(
            {"__work_type__": "enum", "cls": _cls_ref(_MyIntLevel), "name": "ONE", "value": 1},
            _MyIntLevel,
        )
        is _MyIntLevel.ONE
    )
    assert _decode_spec_value("fast", Literal["fast", "slow"]) == "fast"
    assert _decode_spec_value(
        {"__work_type__": "mapping", "entries": [["a", 1]]}, dict[str, int]
    ) == {"a": 1}


def test_round4_bug2_abbreviated_and_uppercase_image_revision_matching(tmp_path: Path) -> None:
    repo = tmp_path / "r4b2_repo"
    full_rev = _init_demo_repo(repo)
    short_upper = full_rev[:8].upper()
    assert validate_git_revision(short_upper) == full_rev[:8].lower()
    assert git_revision_matches(full_rev, short_upper) is True
    assert git_revision_matches(full_rev, full_rev.upper()) is True
    assert git_revision_matches(full_rev, "0" * 7) is False
    assert git_revision_matches(full_rev, full_rev + "0" * 24) is False

    # EnvLockEntry normalizes image_revision to lowercase and passes --clean matching!
    entry = EnvLockEntry(
        "pose", "sha256:" + "1" * 64, "sha256:" + "2" * 64, "cu130", "sha256:" + "3" * 64,
        image_revision=short_upper,
    )
    assert entry.image_revision == full_rev[:8].lower()
    is_dirty, head = ensure_clean_or_warn(
        repo_root=repo, clean_required=True, image_revision=short_upper, interactive=False
    )
    assert is_dirty is False and head == full_rev.lower()

    bw = _make_target()
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={bw.name: bw},
    )
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=FsGcsTransport(tmp_path / "g"))
    ex = CloudRunPushExecutor(
        bw, platform, env_lock=EnvLock(envs={"pose": entry}), repo_root=repo,
        clean=True, budget_usd=Decimal("1.00"), cas_client=cas,
    )
    _, eff_dirty, _, _, rev = ex.resolve_env_and_dirty("pose")
    assert eff_dirty is False and rev == full_rev[:8].lower()


def test_round4_bug3_gcs_client_threads_target_project(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_projects: list[str | None] = []

    class _FakeStorageMod:
        class Client:
            def __init__(self, *, project: str | None = None) -> None:
                seen_projects.append(project)

    class _FakeExcMod:
        class NotFound(Exception):
            pass

        class PreconditionFailed(Exception):
            pass

    real_import = importlib.import_module

    def _fake_import(name: str, package: str | None = None) -> Any:
        if name == "google.cloud.storage":
            return _FakeStorageMod
        if name == "google.api_core.exceptions":
            return _FakeExcMod
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _fake_import)
    bw = _make_target("cloudrun-blackwell")
    platform = PlatformConfig("demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130")})

    # 1. Default env (no GOOGLE_APPLICATION_CREDENTIALS) selects GcsHttpTransport with project.
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    ex_http = CloudRunPushExecutor(bw, platform, budget_usd=Decimal("1.00"))
    try:
        assert ex_http.cas_client.project == bw.project
        from work.gcs_http import GcsHttpTransport

        assert isinstance(ex_http.cas_client.transport, GcsHttpTransport)
        assert ex_http.cas_client.transport.project == bw.project
        assert ex_http.cas_client.transport._base_headers == {"X-Goog-User-Project": bw.project}
    finally:
        if isinstance(ex_http.cas_client.transport, GcsHttpTransport):
            ex_http.cas_client.transport.close()

    # 2. Explicit GOOGLE_APPLICATION_CREDENTIALS selects GoogleCloudStorageTransport with project.
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/fake-sa.json")
    ex_sdk = CloudRunPushExecutor(bw, platform, budget_usd=Decimal("1.00"))
    assert ex_sdk.cas_client.project == bw.project
    assert seen_projects == [bw.project]


def test_round4_bug4_exec_spec_evicts_overlay_modules_before_rmtree(tmp_path: Path) -> None:
    repo = tmp_path / "r4b4_repo"
    _init_demo_repo(repo)
    gcs = FsGcsTransport(tmp_path / "gcs_r4b4")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    backing = gcs.root / "demo-bucket" / "staging" / "cas"

    # Modify crdemo/s3.py to create a dirty bundle, then revert repo back to clean base_src!
    s3_file = repo / "crdemo" / "s3.py"
    orig_src = s3_file.read_text(encoding="utf-8")
    assert "FINAL|" in orig_src
    s3_file.write_text(orig_src.replace("FINAL|", "DIRTY_FINAL|"), encoding="utf-8")
    bundle_ref, deleted = pack_git_dirty_bundle(repo, cas_client=cas, code_roots=("crdemo",))
    assert bundle_ref is not None
    s3_file.write_text(orig_src, encoding="utf-8")

    in_ref = cas.put_bytes(b"hello")
    in_node = {
        "__work_type__": "handle",
        "kind": "file",
        "ref": in_ref.to_dict(),
        "filename": "in.bin",
        "meta": None,
    }
    dirty_spec = RunSpec(
        run_id="r4b4dirty", target_ref="crdemo.s3:finish", inputs={"prev": in_node}, params={},
        dirty=True, dirty_bundle_ref=bundle_ref, dirty_deleted_paths=deleted,
    )
    dirty_p = backing / "runs" / "r4b4dirty" / "request.json"
    dirty_p.parent.mkdir(parents=True, exist_ok=True)
    dirty_p.write_text(json.dumps(dirty_spec.to_dict()), encoding="utf-8")

    cas_dir = tmp_path / "container_cas"
    expected_overlay = (cas_dir.resolve().parent / "src_r4b4dirty").resolve()
    try:
        res1 = execute_run_spec(
            dirty_p, cas_dir=cas_dir, backing_dir=backing, app_src=repo, stderr=io.StringIO()
        )
        assert res1.status == "succeeded"
        assert cas.get_bytes(res1.outputs[0].ref.digest) == b"DIRTY_FINAL|hello"
        assert not expected_overlay.exists()
        # No sys.modules entry may still point into the deleted overlay directory!
        for mod in sys.modules.values():
            mf = getattr(mod, "__file__", None)
            if isinstance(mf, str):
                assert not Path(mf).resolve().is_relative_to(expected_overlay)
            mp = getattr(mod, "__path__", None)
            if mp is not None:
                for entry in mp:
                    if isinstance(entry, str):
                        assert not Path(entry).resolve().is_relative_to(expected_overlay)

        # Follow-up clean execution in the SAME process must cleanly load base_src (`FINAL|`).
        clean_spec = RunSpec(
            run_id="r4b4clean", target_ref="crdemo.s3:finish", inputs={"prev": in_node}, params={},
            dirty=False,
        )
        clean_p = backing / "runs" / "r4b4clean" / "request.json"
        clean_p.parent.mkdir(parents=True, exist_ok=True)
        clean_p.write_text(json.dumps(clean_spec.to_dict()), encoding="utf-8")
        res2 = execute_run_spec(
            clean_p, cas_dir=cas_dir, backing_dir=backing, app_src=repo, stderr=io.StringIO()
        )
        assert res2.status == "succeeded"
        assert cas.get_bytes(res2.outputs[0].ref.digest) == b"FINAL|hello"
    finally:
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_round4_bug5_execute_target_uses_cas_client_run_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "r4b5_repo"
    _init_demo_repo(repo)
    gcs = FsGcsTransport(tmp_path / "gcs_r4b5")
    cas = GcsCasClient("demo-bucket", "custom/prefix", transport=gcs)
    run_obj_calls: list[tuple[str, str]] = []
    orig_run_obj = cas.run_object

    def _spy_run_object(run_id: str, relname: str) -> str:
        run_obj_calls.append((run_id, relname))
        return orig_run_obj(run_id, relname)

    monkeypatch.setattr(cas, "run_object", _spy_run_object)
    bw = replace(_make_target("cloudrun-blackwell"), cas_prefix="custom/prefix")
    sim_jobs = SimulatedCloudRunTransport(gcs, container_cas_dir=tmp_path / "c5", app_src=repo)
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={bw.name: bw},
    )
    src = tmp_path / "in.bin"
    src.write_bytes(b"abc")

    sys.path.insert(0, str(repo))
    try:
        s3 = importlib.import_module("crdemo.s3")
        ex = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )
        outcome = ex.execute_target("crdemo.s3:finish", s3.finish, {"prev": File.from_path(src)})
        assert (outcome.run_id, "request.json") in run_obj_calls
        assert (outcome.run_id, "result.json") in run_obj_calls
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_round5_self_describing_codec_exact_types_unions_mappings_and_init_false(
    tmp_path: Path,
) -> None:
    gcs = FsGcsTransport(tmp_path / "gcs_r5u")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    f_path = tmp_path / "sample.bin"
    f_path.write_bytes(b"payload")

    def _roundtrip(val: Any, tp: Any) -> Any:
        wire = json.loads(json.dumps(_encode_spec_value(val, cas, allow_handles=True)))
        return _decode_spec_value(wire, tp)

    # 1. Exact runtime type + canonicalize_param parity across Unions, floats/ints, Decimals,
    #    Paths, Enums, tuples/lists, typed mappings, spoof-key dicts, and init=False dataclasses!
    cases: list[tuple[Any, Any]] = [
        (2, float),
        (2, float | int),
        (2, int | float),
        (2.0, float),
        (2.0, float | int),
        (2.0, int | float),
        (Decimal("0.00"), Decimal),
        (Decimal("0.00"), str | Decimal),
        (Decimal("0.00"), Decimal | str),
        ("0.00", str | Decimal),
        ("0.00", Decimal | str),
        (Path("clips/dec16.mp4"), Path),
        (Path("clips/dec16.mp4"), str | Path),
        (Path("clips/dec16.mp4"), Path | str),
        ("clips/dec16.mp4", str | Path),
        ("clips/dec16.mp4", Path | str),
        (_StdMode.FAST, _StdMode),
        (_StdMode.FAST, str | _StdMode),
        (_StdMode.FAST, _StdMode | str),
        (_StdMode.FAST, Literal[_StdMode.FAST]),
        (_MyStrMode.HIGH, str | _MyStrMode),
        (_MyStrMode.HIGH, _MyStrMode | str),
        ("high", str | _MyStrMode),
        ("high", _MyStrMode | str),
        (_MyIntLevel.ONE, int | _MyIntLevel),
        (_MyIntLevel.ONE, _MyIntLevel | int),
        (1, int | _MyIntLevel),
        (1, _MyIntLevel | int),
        ([1, 2], list[int] | tuple[int, ...]),
        ([1, 2], tuple[int, ...] | list[int]),
        ((1, 2), list[int] | tuple[int, ...]),
        ((1, 2), tuple[int, ...] | list[int]),
        ({_StdMode.FAST: 10, _StdMode.SLOW: 20}, dict[_StdMode, int]),
        ({_MyStrMode.HIGH: 99}, dict[_MyStrMode, int]),
        ({_MyIntLevel.ONE: "one", _MyIntLevel.TWO: "two"}, dict[_MyIntLevel, str]),
        ({1: "one", 2: "two"}, dict[Literal[1, 2], str]),
        ({(1, 2): "pt"}, dict[tuple[int, int], str]),
        ({1: "num", "1": "text"}, dict[int | str, str]),
        (
            {"__work_type__": "handle", "kind": "file", "filename": "spoof.txt"},
            dict[str, Any] | File[None],
        ),
        (
            {"__work_type__": "handle", "kind": "file", "filename": "spoof.txt"},
            File[None] | dict[str, Any],
        ),
        (_DerivedRect(width=3, height=4), _DerivedRect),
        (_DerivedRect(width=3, height=4), dict[str, int] | _DerivedRect),
    ]
    for orig, tp in cases:
        dec = _roundtrip(orig, tp)
        assert type(dec) is type(orig), (orig, tp, dec)
        assert _values_equal_strict(dec, orig), (orig, tp, dec)
        assert canonicalize_param(dec) == canonicalize_param(orig), (orig, tp, dec)

    # Decimal("0.00") preserves exact string representation as well as canonicalize_param("0.0").
    dec_zero = _roundtrip(Decimal("0.00"), str | Decimal)
    assert str(dec_zero) == "0.00" and canonicalize_param(dec_zero) == "0.0"

    # File[_DerivedRect] round-trips .meta with init=False field recomputed!
    fh = File.from_path(f_path, meta=_DerivedRect(width=5, height=6))
    dec_fh = _roundtrip(fh, dict[str, Any] | File[_DerivedRect])
    assert isinstance(dec_fh, File)
    assert isinstance(dec_fh.meta, _DerivedRect) and dec_fh.meta.area == 30

    # Mutated init=False field MUST fail loud at encode time (preventing silent ActionKey drift)!
    mutated = _DerivedRect(width=3, height=4)
    mutated.area = 999
    with pytest.raises(ValueError, match="init=False field 'area'"):
        _encode_spec_value(mutated, cas, allow_handles=False)

    # Duplicate decoded mapping keys MUST fail closed!
    with pytest.raises(ValueError, match="Duplicate decoded mapping key"):
        _decode_spec_value(
            {"__work_type__": "mapping", "entries": [[1, "a"], [1, "b"]]},
            dict[int, str],
        )

    # Untagged JSON dict on wire MUST raise IntegrityError even inside a Union!
    with pytest.raises(IntegrityError, match="__work_type__"):
        _decode_spec_value({"a": 1}, dict[str, int] | int)


def test_round5_end_to_end_action_key_cache_hit_parity(tmp_path: Path) -> None:
    repo = tmp_path / "r5_e2e"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    pkg = repo / "r5demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass, field\n"
        "from decimal import Decimal\n"
        "from enum import Enum\n"
        "import work\n"
        "from work import File, stage\n"
        "class Mode(Enum):\n"
        "    FAST = 'fast'\n"
        "@dataclass\n"
        "class DerivedCfg:\n"
        "    width: int\n"
        "    height: int\n"
        "    area: int = field(init=False)\n"
        "    def __post_init__(self) -> None:\n"
        "        self.area = self.width * self.height\n"
        "@stage(gpu='6g')\n"
        "def scale_float(raw: File[None], scale: float = 1.0) -> File[None]:\n"
        "    out = work.output_dir() / 'out.txt'\n"
        "    out.write_text(f'{type(scale).__name__}:{scale}', encoding='utf-8')\n"
        "    return File.from_path(out)\n"
        "@stage(gpu='6g')\n"
        "def scale_union(raw: File[None], scale: float | int = 1.0) -> File[None]:\n"
        "    out = work.output_dir() / 'out.txt'\n"
        "    out.write_text(f'{type(scale).__name__}:{scale}', encoding='utf-8')\n"
        "    return File.from_path(out)\n"
        "@stage(gpu='6g')\n"
        "def rich_stage(\n"
        "    raw: File[DerivedCfg],\n"
        "    amount: str | Decimal,\n"
        "    cfg: DerivedCfg,\n"
        "    weights: dict[Mode, int],\n"
        ") -> File[None]:\n"
        "    assert type(amount) is Decimal\n"
        "    assert isinstance(cfg, DerivedCfg) and cfg.area == cfg.width * cfg.height\n"
        "    assert isinstance(raw.meta, DerivedCfg) and raw.meta.area == 12\n"
        "    assert weights[Mode.FAST] == 7\n"
        "    out = work.output_dir() / 'rich.txt'\n"
        "    out.write_text(f'{amount}|{cfg.area}|{weights[Mode.FAST]}', encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    gcs = FsGcsTransport(tmp_path / "gcs_r5")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    bw = _make_target("cloudrun-blackwell")
    sim_jobs = SimulatedCloudRunTransport(gcs, container_cas_dir=tmp_path / "r5_cas", app_src=repo)
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("r5demo",))},
        targets={bw.name: bw},
    )
    src = tmp_path / "in.bin"
    src.write_bytes(b"clip")

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("r5demo.stages")
        ex = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("10.00"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )

        # 1. int `scale=2` passed to `scale: float` -> container writes exact matching ActionKey!
        o1 = ex.execute_target(
            "r5demo.stages:scale_float", mod.scale_float, {"raw": File.from_path(src), "scale": 2}
        )
        assert o1.cached is False and len(sim_jobs.starts) == 1
        assert cas.get_bytes(o1.result.outputs[0].ref.digest) == b"int:2"
        hit1, _ = ex.check_stage_cache(
            mod.scale_float, (), {"raw": File.from_path(src), "scale": 2}
        )
        assert hit1 is not None
        o1_again = ex.execute_target(
            "r5demo.stages:scale_float", mod.scale_float, {"raw": File.from_path(src), "scale": 2}
        )
        assert o1_again.cached is True and len(sim_jobs.starts) == 1

        # 2. CLI `--param scale=2` for `scale: float | int` -> exact ActionKey HIT on second run!
        ns = cli.build_parser().parse_args(
            [
                "run", "r5demo.stages:scale_union", "--target", "cloudrun-blackwell",
                "--budget", "2.00", "--input", f"raw={src}", "--param", "scale=2",
            ]
        )
        with cli._open_local_store(str(tmp_path / "local_cas")) as lstore:
            cli_kw = cli._parse_call_kwargs(ns, lstore, mod.scale_union, stage_local_paths=False)
        assert type(cli_kw["scale"]) is int and cli_kw["scale"] == 2
        o2 = ex.execute_target("r5demo.stages:scale_union", mod.scale_union, cli_kw)
        assert o2.cached is False and len(sim_jobs.starts) == 2
        assert cas.get_bytes(o2.result.outputs[0].ref.digest) == b"int:2"
        hit2, _ = ex.check_stage_cache(mod.scale_union, (), cli_kw)
        assert hit2 is not None
        o2_again = ex.execute_target("r5demo.stages:scale_union", mod.scale_union, cli_kw)
        assert o2_again.cached is True and len(sim_jobs.starts) == 2

        # 3. `Decimal("0.00")` in `str | Decimal` + init=False dataclass + Enum mapping keys!
        rich_kw = {
            "raw": File.from_path(src, meta=mod.DerivedCfg(width=3, height=4)),
            "amount": Decimal("0.00"),
            "cfg": mod.DerivedCfg(width=5, height=6),
            "weights": {mod.Mode.FAST: 7},
        }
        o3 = ex.execute_target("r5demo.stages:rich_stage", mod.rich_stage, rich_kw)
        assert o3.cached is False and len(sim_jobs.starts) == 3
        assert cas.get_bytes(o3.result.outputs[0].ref.digest) == b"0.00|30|7"
        hit3, _ = ex.check_stage_cache(mod.rich_stage, (), rich_kw)
        assert hit3 is not None
        o3_again = ex.execute_target("r5demo.stages:rich_stage", mod.rich_stage, rich_kw)
        assert o3_again.cached is True and len(sim_jobs.starts) == 3
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "r5demo" or name.startswith("r5demo."):
                del sys.modules[name]


def test_round6_bug1_dataclass_enum_cls_identity_unions_any_and_security(tmp_path: Path) -> None:
    gcs = FsGcsTransport(tmp_path / "gcs_r6b1")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    f_path = tmp_path / "clip.bin"
    f_path.write_bytes(b"clip")

    def _rt(val: Any, tp: Any) -> Any:
        wire = json.loads(json.dumps(_encode_spec_value(val, cas, allow_handles=True)))
        return _decode_spec_value(wire, tp)

    # 1. Ambiguous dataclass Unions (identical fields & defaulted superset fields) preserve exact
    #    runtime class!
    c1 = _rt(_FisheyeCam(90.0), _PerspectiveCam | _FisheyeCam)
    assert type(c1) is _FisheyeCam and c1 == _FisheyeCam(90.0)
    c2 = _rt(_PerspectiveCam(60.0), _FisheyeCam | _PerspectiveCam)
    assert type(c2) is _PerspectiveCam and c2 == _PerspectiveCam(60.0)
    cfg = _rt(_SimpleCfg(steps=50), _FullCfg | _SimpleCfg)
    assert type(cfg) is _SimpleCfg and cfg == _SimpleCfg(steps=50)
    assert canonicalize_param(cfg) == canonicalize_param(_SimpleCfg(steps=50))

    # 2. Ambiguous Enum Unions sharing identical (name, value) preserve exact runtime Enum!
    e1 = _rt(_AltMode.FAST, _StdMode | _AltMode)
    assert e1 is _AltMode.FAST
    e2 = _rt(_StdMode.FAST, _AltMode | _StdMode)
    assert e2 is _StdMode.FAST

    # 3. `Any` / `dict[str, Any]` / unparameterized `File` `.meta` decode dataclass & Enum cleanly!
    any_map = _rt(
        {"cam": _FisheyeCam(110.0), "rect": _DerivedRect(3, 4), "mode": _AltMode.FAST},
        dict[str, Any],
    )
    assert type(any_map["cam"]) is _FisheyeCam and any_map["cam"].fov_deg == 110.0
    assert type(any_map["rect"]) is _DerivedRect and any_map["rect"].area == 12
    assert any_map["mode"] is _AltMode.FAST

    bare_file = _rt(File.from_path(f_path, meta=_DerivedRect(4, 5)), File)
    assert isinstance(bare_file, File)
    assert type(bare_file.meta) is _DerivedRect and bare_file.meta.area == 20
    bare_file_enum = _rt(File.from_path(f_path, meta=_AltMode.FAST), File)
    assert isinstance(bare_file_enum, File) and bare_file_enum.meta is _AltMode.FAST

    # 4. Function-local (`<locals>`) dataclass and Enum fail loud at encode time!
    @dataclass
    class _LocalOnly:
        x: int

    class _LocalEnum(Enum):
        A = "a"

    with pytest.raises(TypeError, match="function-local type"):
        _encode_spec_value(_LocalOnly(1), cas, allow_handles=False)
    with pytest.raises(TypeError, match="function-local type"):
        _encode_spec_value(_LocalEnum.A, cas, allow_handles=False)

    # 5. Malicious non-dataclass / non-Enum `cls` refs fail closed with IntegrityError BEFORE call!
    for evil_cls in ("os:system", "subprocess:Popen", "builtins:eval", "work.types:File"):
        with pytest.raises(IntegrityError):
            _decode_spec_value(
                {"__work_type__": "dataclass", "cls": evil_cls, "fields": {"command": "id"}},
                Any,
            )
        with pytest.raises(IntegrityError):
            _decode_spec_value(
                {"__work_type__": "enum", "cls": evil_cls, "name": "A", "value": "a"},
                Any,
            )

    # 6. End-to-end ActionKey cache HIT parity for `FullCfg | SimpleCfg` & `Perspective | Fisheye`!
    repo = tmp_path / "r6_e2e"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    pkg = repo / "r6demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ambig.py").write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "import work\n"
        "from work import File, stage\n"
        "@dataclass(frozen=True)\n"
        "class FullCfg:\n"
        "    steps: int = 100\n"
        "    damping: float = 0.01\n"
        "@dataclass(frozen=True)\n"
        "class SimpleCfg:\n"
        "    steps: int = 100\n"
        "@stage(gpu='6g')\n"
        "def solve(raw: File[None], cfg: FullCfg | SimpleCfg) -> File[None]:\n"
        "    assert type(cfg) is SimpleCfg\n"
        "    out = work.output_dir() / 'res.txt'\n"
        "    out.write_text(f'{type(cfg).__name__}:{cfg.steps}', encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )
    bw = _make_target("cloudrun-blackwell")
    sim_jobs = SimulatedCloudRunTransport(gcs, container_cas_dir=tmp_path / "r6_cas", app_src=repo)
    platform = PlatformConfig(
        "demo", "pose", envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("r6demo",))},
        targets={bw.name: bw},
    )
    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("r6demo.ambig")
        ex = CloudRunPushExecutor(
            bw, platform, repo_root=repo, dirty=False, budget_usd=Decimal("5.00"),
            cas_client=cas, job_transport=sim_jobs, poll_interval_s=0.0,
        )
        kw = {"raw": File.from_path(f_path), "cfg": mod.SimpleCfg(steps=50)}
        o1 = ex.execute_target("r6demo.ambig:solve", mod.solve, kw)
        assert o1.cached is False and len(sim_jobs.starts) == 1
        assert cas.get_bytes(o1.result.outputs[0].ref.digest) == b"SimpleCfg:50"
        hit, _ = ex.check_stage_cache(mod.solve, (), kw)
        assert hit is not None
        o2 = ex.execute_target("r6demo.ambig:solve", mod.solve, kw)
        assert o2.cached is True and len(sim_jobs.starts) == 1
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "r6demo" or name.startswith("r6demo."):
                del sys.modules[name]


def test_round6_bug2_gcloud_cli_transport_threads_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[Any]:
        seen_cmds.append(list(cmd))
        if "cat" in cmd:
            return subprocess.CompletedProcess(cmd, 0, b"payload", b"")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    tr = GcloudCliTransport(gcloud_prefix=("gcloud",), uses_wsl=False, project="my-proj-1")
    assert tr.exists("demo-bucket", "staging/cas/a") is True
    assert tr.read_bytes("demo-bucket", "staging/cas/a") == b"payload"
    src = tmp_path / "f.bin"
    src.write_bytes(b"abc")
    assert tr.upload_file(src, "demo-bucket", "staging/cas/a", if_not_exists=True) is True
    tr.download_file("demo-bucket", "staging/cas/a", tmp_path / "out.bin")
    assert len(seen_cmds) == 4
    for cmd in seen_cmds:
        idx = cmd.index("--project")
        assert cmd[idx + 1] == "my-proj-1"

    # Invalid GCP project identifiers fail loud!
    for bad_proj in ("", "--evil", "BAD_UPPER"):
        with pytest.raises(ValueError, match="Invalid Cloud Run target project"):
            GcloudCliTransport(gcloud_prefix=("gcloud",), uses_wsl=False, project=bad_proj)

    # default_gcs_transport(project=...) defaults to zero-dep GcsHttpTransport and fails loud on
    # explicit GOOGLE_APPLICATION_CREDENTIALS when google-cloud-storage is absent (no CLI fallback).
    real_import = importlib.import_module

    def _no_gcs_sdk(name: str, package: str | None = None) -> Any:
        if name == "google.cloud.storage":
            raise ImportError("no google-cloud-storage")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _no_gcs_sdk)
    from work.gcs_http import GcsHttpTransport

    default_tr = default_gcs_transport(project="my-proj-1", env={})
    try:
        assert isinstance(default_tr, GcsHttpTransport)
        assert default_tr.project == "my-proj-1"
    finally:
        if isinstance(default_tr, GcsHttpTransport):
            default_tr.close()

    with pytest.raises(ImportError, match="no google-cloud-storage"):
        default_gcs_transport(
            project="my-proj-1",
            env={"GOOGLE_APPLICATION_CREDENTIALS": "/tmp/service-account.json"},
        )


def test_round6_bug3_multi_env_local_clean_and_workflow_plan_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "r6b3_repo"
    rev1 = _init_demo_repo(repo)
    (repo / "crdemo" / "multi.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage(env='upscale')\n"
        "def up_stage(prev: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'up.txt'\n"
        "    out.write_bytes(b'UP|' + prev.path.read_bytes())\n"
        "    return File.from_path(out)\n"
        "@stage(env='pose')\n"
        "def pose_stage(prev: File[None]) -> File[None]:\n"
        "    return prev\n"
        "@stage(env='unlisted')\n"
        "def unlisted_stage(prev: File[None]) -> File[None]:\n"
        "    return prev\n",
        encoding="utf-8",
    )
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "demo"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["crdemo"]\n'
        '[envs.upscale]\nimage = "pose/up"\nbase_abi = "cu130"\ncode_roots = ["crdemo"]\n'
        '[envs.unlisted]\nimage = "pose/un"\nbase_abi = "cu130"\ncode_roots = ["crdemo"]\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "demo-bucket"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "v2"], check=True, capture_output=True
    )
    rev2 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    assert rev1 != rev2

    # Multi-env lockfile (outside repo so working tree stays clean): `pose` (FIRST entry!) is
    # locked to old `rev1`; `upscale` is locked to `rev2`.
    lock_p = tmp_path / "env.lock.json"
    write_env_lock(
        lock_p, "pose", image_digest="sha256:" + "1" * 64, base_abi="cu130",
        uv_lock_slice_hash="sha256:" + "2" * 64, image_revision=rev1,
    )
    write_env_lock(
        lock_p, "upscale", image_digest="sha256:" + "3" * 64, base_abi="cu130",
        uv_lock_slice_hash="sha256:" + "4" * 64, image_revision=rev2,
    )
    src = tmp_path / "in.bin"
    src.write_bytes(b"clip")

    sys.path.insert(0, str(repo))
    monkeypatch.chdir(repo)
    try:
        # 1. `@stage(env="upscale") --local --clean` succeeds using `upscale`'s rev2 (not `pose`)!
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "run", "crdemo.multi:up_stage", "--local", "--clean", "--platform", str(plat),
                "--env-lock", str(lock_p), "--cas-dir", str(tmp_path / "c1"),
                "--input", f"prev={src}",
            ],
            stdout=out, stderr=err,
        )
        assert rc == 0, err.getvalue()

        # 2. `@stage(env="pose") --local --clean` fails closed because HEAD (rev2) != pose (rev1)!
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "run", "crdemo.multi:pose_stage", "--local", "--clean", "--platform", str(plat),
                "--env-lock", str(lock_p), "--cas-dir", str(tmp_path / "c1"),
                "--input", f"prev={src}",
            ],
            stdout=out, stderr=err,
        )
        assert rc != 0 and "image revision" in err.getvalue()

        # 3. `@stage(env="unlisted") --local --clean` fails closed because env not in env.lock.json!
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "run", "crdemo.multi:unlisted_stage", "--local", "--clean", "--platform", str(plat),
                "--env-lock", str(lock_p), "--cas-dir", str(tmp_path / "c1"),
                "--input", f"prev={src}",
            ],
            stdout=out, stderr=err,
        )
        assert rc != 0 and "not found in env.lock.json" in err.getvalue()

        # 4. `@workflow` `work plan --clean` on Cloud Run AND --local fails closed on rev mismatch!
        for extra in (["--target", "cloudrun-blackwell", "--budget", "2.00"], ["--local"]):
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                [
                    "plan", "crdemo.pipe:run_pipe", "--clean", "--platform", str(plat),
                    "--env-lock", str(lock_p), *extra,
                ],
                stdout=out, stderr=err,
            )
            assert rc != 0 and "image revision" in err.getvalue()

        # Update `pose` lock to rev2 -> clean workflow plan succeeds on Cloud Run & --local!
        write_env_lock(
            lock_p, "pose", image_digest="sha256:" + "1" * 64, base_abi="cu130",
            uv_lock_slice_hash="sha256:" + "2" * 64, image_revision=rev2,
        )
        for extra in (["--target", "cloudrun-blackwell", "--budget", "2.00"], ["--local"]):
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                [
                    "plan", "crdemo.pipe:run_pipe", "--clean", "--platform", str(plat),
                    "--env-lock", str(lock_p), *extra,
                ],
                stdout=out, stderr=err,
            )
            assert rc == 0, err.getvalue()

        # Make working tree dirty -> `work plan --clean` fails closed for BOTH workflow AND stage!
        (repo / "crdemo" / "dirty_note.py").write_text("# dirty\n", encoding="utf-8")
        for extra in (["--target", "cloudrun-blackwell", "--budget", "2.00"], ["--local"]):
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(
                [
                    "plan", "crdemo.pipe:run_pipe", "--clean", "--platform", str(plat),
                    "--env-lock", str(lock_p), *extra,
                ],
                stdout=out, stderr=err,
            )
            assert rc != 0 and "uncommitted changes" in err.getvalue()

        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "plan", "crdemo.multi:up_stage", "--local", "--clean", "--platform", str(plat),
                "--env-lock", str(lock_p), "--cas-dir", str(tmp_path / "c1"),
                "--input", f"prev={src}",
            ],
            stdout=out, stderr=err,
        )
        assert rc != 0 and "uncommitted changes" in err.getvalue()
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


class EphemeralContainerCloudRunTransport:
    """Stateless Cloud Run simulator giving EVERY job execution an empty scratch `cas_dir`."""

    def __init__(self, gcs: FsGcsTransport, *, scratch_root: Path, app_src: Path) -> None:
        self.gcs = gcs
        self.scratch_root = Path(scratch_root)
        self.app_src = Path(app_src)
        self.starts: list[dict[str, Any]] = []
        self._outcomes: dict[str, ExecutionStatus] = {}

    def start_execution(
        self,
        target: CloudRunTargetSpec,
        *,
        env_vars: Mapping[str, str],
        task_timeout_s: int,
    ) -> str:
        idx = len(self.starts) + 1
        exec_name = f"{target.job}-exec-{idx:03d}"
        self.starts.append(
            {
                "execution_name": exec_name,
                "target": target,
                "env_vars": dict(env_vars),
                "task_timeout_s": task_timeout_s,
            }
        )
        mount_prefix = target.gcs_cas_mount.rstrip("/") + "/"
        spec_env = env_vars["WORK_RUN_SPEC"]
        assert spec_env.startswith(mount_prefix), spec_env
        rel = spec_env[len(mount_prefix):]
        backing_dir = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
        spec_path = backing_dir / Path(*rel.split("/"))
        isolated_cas = self.scratch_root / f"exec_{idx:03d}_{target.name}"
        try:
            execute_run_spec(
                spec_path,
                cas_dir=isolated_cas,
                backing_dir=backing_dir,
                app_src=self.app_src,
            )
            self._outcomes[exec_name] = ExecutionStatus("succeeded")
        except Exception as exc:
            self._outcomes[exec_name] = ExecutionStatus("failed", str(exc))
        return exec_name

    def poll_execution(self, target: CloudRunTargetSpec, execution_name: str) -> ExecutionStatus:
        return self._outcomes[execution_name]

    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
        self._outcomes[execution_name] = ExecutionStatus("cancelled", "cancelled")


def _init_heterogeneous_4stage_repo(repo: Path) -> str:
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "hetdemo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "contracts.py").write_text(
        "from dataclasses import dataclass\n"
        "@dataclass(frozen=True)\n"
        "class StageMeta:\n"
        "    frame_count: int\n"
        "    producer: str\n",
        encoding="utf-8",
    )
    (pkg / "s_a.py").write_text(
        "import work\n"
        "from work import Dir, File, Resources, stage\n"
        "from hetdemo.contracts import StageMeta\n"
        "@stage(resources=Resources(min_ram_mb=1024, gpu='none'))\n"
        "def stage_a_decode(raw: File[None]) -> Dir[StageMeta]:\n"
        "    out = work.output_dir() / 'decoded'\n"
        "    (out / 'frames').mkdir(parents=True)\n"
        "    payload = raw.path.read_bytes()\n"
        "    (out / 'frames' / 'f0.bin').write_bytes(b'A0:' + payload)\n"
        "    (out / 'frames' / 'f1.bin').write_bytes(b'A1:' + payload)\n"
        "    return Dir.from_path(\n"
        "        out, meta=StageMeta(frame_count=2, producer='local_a'), filename='a_dir'\n"
        "    )\n",
        encoding="utf-8",
    )
    (pkg / "s_b.py").write_text(
        "import work\n"
        "from work import Dir, Resources, stage\n"
        "from hetdemo.contracts import StageMeta\n"
        "@stage(resources=Resources(min_ram_mb=4096, gpu='required', min_vram_mb=16384))\n"
        "def stage_b_l4(decoded: Dir[StageMeta]) -> Dir[StageMeta]:\n"
        "    assert decoded.meta == StageMeta(frame_count=2, producer='local_a')\n"
        "    out = work.output_dir() / 'geom'\n"
        "    out.mkdir(parents=True)\n"
        "    f0 = (decoded / 'frames' / 'f0.bin').read_bytes()\n"
        "    f1 = (decoded / 'frames' / 'f1.bin').read_bytes()\n"
        "    (out / 'tracks.bin').write_bytes(b'B_L4[' + f0 + b'|' + f1 + b']')\n"
        "    (out / 'shared.bin').write_bytes(f0)\n"
        "    return Dir.from_path(\n"
        "        out, meta=StageMeta(frame_count=2, producer='l4_b'), filename='b_dir'\n"
        "    )\n",
        encoding="utf-8",
    )
    (pkg / "s_c.py").write_text(
        "import work\n"
        "from work import Dir, Resources, stage\n"
        "from hetdemo.contracts import StageMeta\n"
        "@stage(resources=Resources(min_ram_mb=8192, gpu='required', min_vram_mb=48000))\n"
        "def stage_c_blackwell(geom: Dir[StageMeta], *, steps: int = 100) -> Dir[StageMeta]:\n"
        "    assert geom.meta == StageMeta(frame_count=2, producer='l4_b')\n"
        "    out = work.output_dir() / 'splats'\n"
        "    out.mkdir(parents=True)\n"
        "    tracks = (geom / 'tracks.bin').read_bytes()\n"
        "    shared = (geom / 'shared.bin').read_bytes()\n"
        "    (out / 'model.bin').write_bytes(tracks + f':C_BW:{steps}'.encode())\n"
        "    (out / 'shared.bin').write_bytes(shared)\n"
        "    return Dir.from_path(\n"
        "        out, meta=StageMeta(frame_count=2, producer='bw_c'), filename='c_dir'\n"
        "    )\n",
        encoding="utf-8",
    )
    (pkg / "s_d.py").write_text(
        "import work\n"
        "from work import Dir, File, Resources, stage\n"
        "from hetdemo.contracts import StageMeta\n"
        "@stage(resources=Resources(min_ram_mb=1024, gpu='none'))\n"
        "def stage_d_export(splats: Dir[StageMeta]) -> File[None]:\n"
        "    assert splats.meta == StageMeta(frame_count=2, producer='bw_c')\n"
        "    out = work.output_dir() / 'final_room.txt'\n"
        "    model = (splats / 'model.bin').read_bytes()\n"
        "    shared = (splats / 'shared.bin').read_bytes()\n"
        "    out.write_bytes(b'D_LOCAL{' + model + b'#' + shared + b'}')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "pipe.py").write_text(
        "from dataclasses import dataclass\n"
        "from work import Dir, File, workflow\n"
        "from hetdemo.contracts import StageMeta\n"
        "from hetdemo.s_a import stage_a_decode\n"
        "from hetdemo.s_b import stage_b_l4\n"
        "from hetdemo.s_c import stage_c_blackwell\n"
        "from hetdemo.s_d import stage_d_export\n"
        "@dataclass(frozen=True)\n"
        "class AllOutputs:\n"
        "    a: Dir[StageMeta]\n"
        "    b: Dir[StageMeta]\n"
        "    c: Dir[StageMeta]\n"
        "    d: File[None]\n"
        "@workflow\n"
        "def run_het_scan(raw: File[None], *, steps: int = 100) -> AllOutputs:\n"
        "    a = stage_a_decode.run(raw)\n"
        "    b = stage_b_l4.run(a)\n"
        "    c = stage_c_blackwell.run(b, steps=steps)\n"
        "    d = stage_d_export.run(c)\n"
        "    return AllOutputs(a=a, b=b, c=c, d=d)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init het"], check=True, capture_output=True
    )
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_auto_routing_heterogeneous_4stage_workflow_dir_cas_bridge_and_repeat_cache_hit(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "het_repo"
    _init_heterogeneous_4stage_repo(repo)
    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4",
        kind="cloudrun",
        project="demo-proj",
        region="us-east4",
        job="pose-stage",
        bucket="demo-bucket-e4",
        cas_prefix="staging/cas",
        vram_mb=22528,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
        max_timeout_s=10800,
    )
    bw_target = CloudRunTargetSpec(
        name="cloudrun-blackwell",
        kind="cloudrun",
        project="demo-proj",
        region="us-central1",
        job="pose-stage-blackwell",
        bucket="demo-bucket-bw-c1",
        cas_prefix="staging/cas",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
        max_timeout_s=10800,
    )
    platform = PlatformConfig(
        project_name="het",
        default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("hetdemo",))},
        targets={"cloudrun-l4": l4_target, "cloudrun-blackwell": bw_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_het")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "ephemeral_containers", app_src=repo
    )
    raw_clip = tmp_path / "room.mov"
    raw_clip.write_bytes(b"CLIP7")

    def _make_router(store: LocalStore, budget: str) -> AutoRoutingExecutor:
        return AutoRoutingExecutor(
            store,
            platform,
            local_target=local_hw,
            repo_root=repo,
            dirty=False,
            budget_usd=Decimal(budget),
            cloudrun_executor_factory=lambda cr_t: CloudRunPushExecutor(
                cr_t,
                platform,
                repo_root=repo,
                dirty=False,
                budget_usd=Decimal(budget),
                cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
                job_transport=sim_jobs,
                local_store=store,
                poll_interval_s=0.0,
            ),
            poll_interval_s=0.0,
        )

    sys.path.insert(0, str(repo))
    try:
        pipe_mod = importlib.import_module("hetdemo.pipe")
        s_a = importlib.import_module("hetdemo.s_a")
        s_b = importlib.import_module("hetdemo.s_b")
        s_c = importlib.import_module("hetdemo.s_c")
        s_d = importlib.import_module("hetdemo.s_d")

        with LocalStore(tmp_path / "local_cas") as store:
            router1 = _make_router(store, "5.00")
            with use_executor(router1):
                out1 = pipe_mod.run_het_scan(File.from_path(raw_clip), steps=250)

            # 1. Exact per-stage routing: A -> local ($0), B -> L4 ($1.42/hr),
            #    C -> Blackwell ($3.19/hr), D -> local ($0)!
            assert router1.routed_stages == [
                StageRouteRecord(s_a.stage_a_decode.op, "local", "local", False),
                StageRouteRecord(s_b.stage_b_l4.op, "cloudrun-l4", "cloud", False),
                StageRouteRecord(s_c.stage_c_blackwell.op, "cloudrun-blackwell", "cloud", False),
                StageRouteRecord(s_d.stage_d_export.op, "local", "local", False),
            ]
            assert len(sim_jobs.starts) == 2
            assert sim_jobs.starts[0]["target"].name == "cloudrun-l4"
            assert sim_jobs.starts[0]["target"].job == "pose-stage"
            assert sim_jobs.starts[1]["target"].name == "cloudrun-blackwell"
            assert sim_jobs.starts[1]["target"].job == "pose-stage-blackwell"
            assert router1.local_executor.run_count_by_op == {
                s_a.stage_a_decode.op: 1,
                s_d.stage_d_export.op: 1,
            }
            # Without prior telemetry, no fake static charge is invented (only actual wall time).
            assert Decimal("4.95") <= router1.remaining_budget_usd <= Decimal("5.00")

            # Verify Stage D materialized Stage C's GCS Dir and produced exact expected bytes!
            mat_d = out1.d.materialize(store, tmp_path / "verify_d")
            assert mat_d.path.read_bytes() == (
                b"D_LOCAL{B_L4[A0:CLIP7|A1:CLIP7]:C_BW:250#A0:CLIP7}"
            )
            # Notice `shared.bin` (`b'A0:CLIP7'`) was already in LocalStore from Stage A, so
            # hydrating Stage C's Dir downloaded ONLY `model.bin`, deduplicating `shared.bin`!

            # 2. Repeat run in a BRAND-NEW AutoRoutingExecutor hits local + GCS Action Caches
            #    with ZERO Cloud Run job launches, ZERO local stage re-runs, ZERO GCS downloads,
            #    and $0.00 spent!
            downloads_before_repeat = len(gcs.downloads)
            uploads_before_repeat = len(gcs.uploads)
            router2 = _make_router(store, "5.00")
            with use_executor(router2):
                out2 = pipe_mod.run_het_scan(File.from_path(raw_clip), steps=250)
                assert router2.routed_stages == [
                    StageRouteRecord(s_a.stage_a_decode.op, "local", "local", True),
                    StageRouteRecord(s_b.stage_b_l4.op, "cloudrun-l4", "cloud", True),
                    StageRouteRecord(
                        s_c.stage_c_blackwell.op, "cloudrun-blackwell", "cloud", True
                    ),
                    StageRouteRecord(s_d.stage_d_export.op, "local", "local", True),
                ]
                # Also verify `.lookup()` and `.submit()` hit seamlessly across targets!
                b_hit = s_b.stage_b_l4.lookup(out2.a)
                assert b_hit is not None and b_hit.ref == out1.b.ref
                c_sub = s_c.stage_c_blackwell.submit(out2.b, steps=250, job_key="c-hit")
                assert c_sub.provenance.cached is True

            assert out2.d.ref == out1.d.ref
            assert len(sim_jobs.starts) == 2  # ZERO new Cloud Run job launches!
            assert router2.local_executor.run_count_by_op == {}  # ZERO local stage executions!
            assert len(gcs.downloads) == downloads_before_repeat  # ZERO blob downloads!
            assert len(gcs.uploads) == uploads_before_repeat  # ZERO blob uploads!
            assert router2.remaining_budget_usd == Decimal("5.00")  # $0.00 spent!

        # 3. Same-bucket L4 -> Blackwell transfers ZERO intermediate downloads to laptop!
        shared_bw = replace(bw_target, bucket=l4_target.bucket)
        shared_plat = replace(
            platform, targets={"cloudrun-l4": l4_target, "cloudrun-blackwell": shared_bw}
        )
        gcs_shared = FsGcsTransport(tmp_path / "gcs_shared")
        sim_shared = EphemeralContainerCloudRunTransport(
            gcs_shared, scratch_root=tmp_path / "ephemeral_shared", app_src=repo
        )
        with LocalStore(tmp_path / "local_shared") as st_sh:
            r_sh = AutoRoutingExecutor(
                st_sh,
                shared_plat,
                local_target=local_hw,
                repo_root=repo,
                dirty=False,
                budget_usd=Decimal("5.00"),
                cloudrun_executor_factory=lambda cr_t: CloudRunPushExecutor(
                    cr_t,
                    shared_plat,
                    repo_root=repo,
                    dirty=False,
                    budget_usd=Decimal("5.00"),
                    cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs_shared),
                    job_transport=sim_shared,
                    local_store=st_sh,
                    poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            with use_executor(r_sh):
                a_out = s_a.stage_a_decode.run(File.from_path(raw_clip))
                b_out = s_b.stage_b_l4.run(a_out)
                assert gcs_shared.downloads == []
                c_out = s_c.stage_c_blackwell.run(b_out, steps=77)
                # Stage B -> Stage C stayed 100% in GCS (0 client downloads)!
                assert gcs_shared.downloads == []
                d_out = s_d.stage_d_export.run(c_out)
                # Only `model.bin` (1 blob!) downloaded for local Stage D (`shared.bin` was local)!
                assert len(gcs_shared.downloads) == 1
                mat_sh = d_out.materialize(st_sh, tmp_path / "verify_sh")
                assert b":C_BW:77#" in mat_sh.path.read_bytes()
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "hetdemo" or name.startswith("hetdemo."):
                del sys.modules[name]


def test_auto_routing_cumulative_budget_cap_and_multi_env_clean_enforcement(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "het_budget_repo"
    rev1 = _init_heterogeneous_4stage_repo(repo)
    # Add a multi-env workflow referencing `upscale` (cloud) and `unlisted` (local) envs.
    (repo / "hetdemo" / "multi_env.py").write_text(
        "import work\n"
        "from work import Dir, File, Resources, stage, workflow\n"
        "from hetdemo.contracts import StageMeta\n"
        "from hetdemo.s_a import stage_a_decode\n"
        "@stage(\n"
        "    env='upscale',\n"
        "    resources=Resources(min_ram_mb=2048, gpu='required', min_vram_mb=16384),\n"
        ")\n"
        "def upscale_l4(decoded: Dir[StageMeta]) -> File[None]:\n"
        "    out = work.output_dir() / 'up.bin'\n"
        "    out.write_bytes((decoded / 'frames' / 'f0.bin').read_bytes() + b':UP')\n"
        "    return File.from_path(out)\n"
        "@stage(env='unlisted', resources=Resources(min_ram_mb=1024, gpu='none'))\n"
        "def local_unlisted(raw: File[None]) -> File[None]:\n"
        "    return raw\n"
        "@workflow\n"
        "def run_multi_env(raw: File[None]) -> File[None]:\n"
        "    a = stage_a_decode.run(raw)\n"
        "    return upscale_l4.run(a)\n"
        "@workflow\n"
        "def run_unlisted_local(raw: File[None]) -> File[None]:\n"
        "    return local_unlisted.run(raw)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "multi env"], check=True, capture_output=True
    )
    rev2 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    assert rev1 != rev2

    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4",
        kind="cloudrun",
        project="demo-proj",
        region="us-east4",
        job="pose-stage",
        bucket="demo-bucket",
        vram_mb=22528,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    bw_target = CloudRunTargetSpec(
        name="cloudrun-blackwell",
        kind="cloudrun",
        project="demo-proj",
        region="us-central1",
        job="pose-stage-blackwell",
        bucket="demo-bucket",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
    )
    platform = PlatformConfig(
        project_name="het",
        default_env="pose",
        envs={
            "pose": EnvSpec("pose", "img", "cu130", code_roots=("hetdemo",)),
            "upscale": EnvSpec("upscale", "img-up", "cu130", code_roots=("hetdemo",)),
            "unlisted": EnvSpec("unlisted", "img-un", "cu130", code_roots=("hetdemo",)),
        },
        targets={"cloudrun-l4": l4_target, "cloudrun-blackwell": bw_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_bud")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_bud", app_src=repo
    )
    raw = tmp_path / "clip.mov"
    raw.write_bytes(b"BUDGET_CLIP")

    def _router(
        store: LocalStore,
        budget: str,
        *,
        clean: bool = False,
        env_lock: EnvLock | None = None,
    ) -> AutoRoutingExecutor:
        return AutoRoutingExecutor(
            store,
            platform,
            local_target=local_hw,
            env_lock=env_lock,
            repo_root=repo,
            clean=clean,
            dirty=False if clean else None,
            budget_usd=Decimal(budget),
            cloudrun_executor_factory=lambda cr_t: CloudRunPushExecutor(
                cr_t,
                platform,
                env_lock=env_lock,
                repo_root=repo,
                clean=clean,
                dirty=False if clean else None,
                budget_usd=Decimal(budget),
                cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
                job_transport=sim_jobs,
                local_store=store,
                poll_interval_s=0.0,
            ),
            poll_interval_s=0.0,
        )

    sys.path.insert(0, str(repo))
    try:
        pipe_mod = importlib.import_module("hetdemo.pipe")
        me_mod = importlib.import_module("hetdemo.multi_env")
        s_b = importlib.import_module("hetdemo.s_b")
        s_c = importlib.import_module("hetdemo.s_c")

        def _seed_300s_history(st: LocalStore, tag: str) -> None:
            for i in range(3):
                st.record_stage_run(
                    StageRunRecord(
                        run_id=f"seed_{tag}_b_{i}",
                        seq=0,
                        ts_ms=1700000000000 + i,
                        action_key=f"sha256:{i + 1:064x}",
                        op=s_b.stage_b_l4.op,
                        status="ok",
                        runner_node="cloudrun-l4",
                        wall_s=300.0,
                    )
                )
                st.record_stage_run(
                    StageRunRecord(
                        run_id=f"seed_{tag}_c_{i}",
                        seq=0,
                        ts_ms=1700000001000 + i,
                        action_key=f"sha256:{i + 101:064x}",
                        op=s_c.stage_c_blackwell.op,
                        status="ok",
                        runner_node="cloudrun-blackwell",
                        wall_s=300.0,
                    )
                )

        with LocalStore(tmp_path / "cas_bud") as store:
            _seed_300s_history(store, "tight")
            # 1. Budget $0.20 allows Stage A ($0) + Stage B on L4 (pred $0.12 -> $0.08 left),
            #    then FAILS CLOSED on Stage C (Blackwell pred $0.27 > $0.08) with ZERO BW launch!
            r_tight = _router(store, "0.20")
            with pytest.raises(BudgetExceededError, match="exceed budget \\$0\\.08"):
                with use_executor(r_tight):
                    pipe_mod.run_het_scan(File.from_path(raw), steps=10)
            assert len(sim_jobs.starts) == 1
            assert sim_jobs.starts[0]["target"].name == "cloudrun-l4"
            assert r_tight.remaining_budget_usd == Decimal("0.08")

            # 2. Re-running with $0.30 hits cache on Stage A ($0) & Stage B ($0), keeping full
            #    $0.30 available so Stage C (Blackwell pred $0.27 <= $0.30, timeout=338s) succeeds!
            r_resume = _router(store, "0.30")
            with use_executor(r_resume):
                res_ok = pipe_mod.run_het_scan(File.from_path(raw), steps=10)
            assert len(sim_jobs.starts) == 2
            assert sim_jobs.starts[1]["target"].name == "cloudrun-blackwell"
            assert sim_jobs.starts[1]["task_timeout_s"] == compute_task_timeout_s(
                bw_target, Decimal("0.30")
            )
            assert r_resume.remaining_budget_usd == Decimal("0.03")
            assert res_ok.d.ref is not None

            # 3. Fresh input at $0.50 uncached (with clean 300s telemetry): Stage B spends $0.12 ->
            #    Stage C timeout is tightened to remaining $0.38 (428s, NOT $0.50's 564s)!
            raw2 = tmp_path / "clip2.mov"
            raw2.write_bytes(b"FRESH_CLIP")
            with LocalStore(tmp_path / "cas_bud_full") as store_full:
                _seed_300s_history(store_full, "full")
                r_full = _router(store_full, "0.50")
                with use_executor(r_full):
                    pipe_mod.run_het_scan(File.from_path(raw2), steps=20)
                assert len(sim_jobs.starts) == 4
                assert sim_jobs.starts[3]["target"].name == "cloudrun-blackwell"
                assert sim_jobs.starts[3]["task_timeout_s"] == compute_task_timeout_s(
                    bw_target, Decimal("0.38")
                )
                assert r_full.remaining_budget_usd == Decimal("0.11")

            # 4. Multi-env --clean enforcement across dispatched stages:
            #    `pose` locked to HEAD (rev2), `upscale` stale at rev1 -> DirtyTreeError!
            stale_lock = EnvLock(
                envs={
                    "pose": EnvLockEntry(
                        "pose", "sha256:" + "1" * 64, "sha256:" + "2" * 64,
                        "cu130", "sha256:" + "3" * 64, image_revision=rev2,
                    ),
                    "upscale": EnvLockEntry(
                        "upscale", "sha256:" + "4" * 64, "sha256:" + "5" * 64,
                        "cu130", "sha256:" + "6" * 64, image_revision=rev1,
                    ),
                }
            )
            r_stale = _router(store, "1.00", clean=True, env_lock=stale_lock)
            with pytest.raises(DirtyTreeError, match="image revision"):
                with use_executor(r_stale):
                    me_mod.run_multi_env(File.from_path(raw))
            assert len(sim_jobs.starts) == 4  # Zero job launched on --clean violation!

            #    Local stage in `unlisted` env missing from env.lock.json -> DirtyTreeError!
            r_unlist = _router(store, "1.00", clean=True, env_lock=stale_lock)
            with pytest.raises(DirtyTreeError, match="not found in env\\.lock\\.json"):
                with use_executor(r_unlist):
                    me_mod.run_unlisted_local(File.from_path(raw))

            #    Both `pose` and `upscale` locked to rev2 -> --clean succeeds!
            valid_lock = EnvLock(
                envs={
                    **stale_lock.envs,
                    "upscale": replace(stale_lock.envs["upscale"], image_revision=rev2),
                }
            )
            r_clean_ok = _router(store, "1.00", clean=True, env_lock=valid_lock)
            with use_executor(r_clean_ok):
                up_out = me_mod.run_multi_env(File.from_path(raw))
            assert up_out.ref is not None
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "hetdemo" or name.startswith("hetdemo."):
                del sys.modules[name]


def test_gcs_download_to_local_store_deduplication_and_corruption_guard(tmp_path: Path) -> None:
    gcs = FsGcsTransport(tmp_path / "gcs_dl")
    cas = GcsCasClient("demo-bucket", "staging/cas", transport=gcs)
    src_dir = tmp_path / "remote_dir"
    src_dir.mkdir()
    (src_dir / "dup1.bin").write_bytes(b"IDENTICAL_BYTES")
    (src_dir / "dup2.bin").write_bytes(b"IDENTICAL_BYTES")
    (src_dir / "already_local.bin").write_bytes(b"ALREADY_IN_LOCAL_STORE")
    dir_ref = cas.put_dir(src_dir)

    with LocalStore(tmp_path / "lstore") as lstore:
        lstore.put_bytes(b"ALREADY_IN_LOCAL_STORE")
        gcs.downloads.clear()
        cas.download_to_local_store(dir_ref, lstore)
        # `already_local.bin` skipped AND `dup1.bin`/`dup2.bin` downloaded ONCE (not twice)!
        assert len(gcs.downloads) == 1
        mat = lstore.materialize_dir(dir_ref, tmp_path / "mat_dir")
        assert (mat / "dup1.bin").read_bytes() == b"IDENTICAL_BYTES"
        assert (mat / "dup2.bin").read_bytes() == b"IDENTICAL_BYTES"
        assert (mat / "already_local.bin").read_bytes() == b"ALREADY_IN_LOCAL_STORE"

        # Tampered GCS blob fails closed with IntegrityError without polluting LocalStore!
        bad_ref = cas.put_bytes(b"GOOD_PAYLOAD")
        blob_disk = gcs.obj_path("demo-bucket", cas.blob_object(bad_ref.digest))
        blob_disk.write_bytes(b"TAMPERED_PAYLOAD")
        with pytest.raises(IntegrityError):
            cas.download_to_local_store(bad_ref, lstore)
        assert not lstore.has_blob(bad_ref.digest)


def test_reviewer_zero_budget_cached_cloud_stages_with_cold_local_downstream(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "rev_zero_repo"
    _init_heterogeneous_4stage_repo(repo)
    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4",
        kind="cloudrun",
        project="demo-proj",
        region="us-east4",
        job="pose-stage",
        bucket="demo-bucket",
        vram_mb=22528,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    bw_target = CloudRunTargetSpec(
        name="cloudrun-blackwell",
        kind="cloudrun",
        project="demo-proj",
        region="us-central1",
        job="pose-stage-blackwell",
        bucket="demo-bucket",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
    )
    platform = PlatformConfig(
        project_name="het",
        default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("hetdemo",))},
        targets={"cloudrun-l4": l4_target, "cloudrun-blackwell": bw_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_zero")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_zero", app_src=repo
    )
    raw_clip = tmp_path / "clip.mov"
    raw_clip.write_bytes(b"ZERO_BUDGET_PROOF")

    def _router(store: LocalStore, budget: str) -> AutoRoutingExecutor:
        return AutoRoutingExecutor(
            store,
            platform,
            local_target=local_hw,
            repo_root=repo,
            dirty=False,
            budget_usd=Decimal(budget),
            cloudrun_executor_factory=lambda cr_t: CloudRunPushExecutor(
                cr_t,
                platform,
                repo_root=repo,
                dirty=False,
                budget_usd=Decimal(budget),
                cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
                job_transport=sim_jobs,
                local_store=store,
                poll_interval_s=0.0,
            ),
            poll_interval_s=0.0,
        )

    sys.path.insert(0, str(repo))
    try:
        pipe_mod = importlib.import_module("hetdemo.pipe")
        s_a = importlib.import_module("hetdemo.s_a")
        s_b = importlib.import_module("hetdemo.s_b")
        s_c = importlib.import_module("hetdemo.s_c")
        s_d = importlib.import_module("hetdemo.s_d")

        # 1. Warm GCS Action Cache for Stage B (L4) and Stage C (Blackwell) in cas_warm.
        with LocalStore(tmp_path / "cas_warm") as store_warm:
            r_warm = _router(store_warm, "2.00")
            with use_executor(r_warm):
                pipe_mod.run_het_scan(File.from_path(raw_clip), steps=120)
        assert len(sim_jobs.starts) == 2

        # 2. Brand-new cold LocalStore (so local Stage A & local Stage D are COLD cache misses!)
        #    with `--budget 0.00`: Stage A runs cold locally ($0), Stage B & Stage C hit GCS AC
        #    at $0.00 (NEVER blocked by $0.00 budget!), and Stage D runs cold locally ($0)!
        with LocalStore(tmp_path / "cas_cold_local") as store_zero:
            r_zero = _router(store_zero, "0.00")
            with use_executor(r_zero):
                out_zero = pipe_mod.run_het_scan(File.from_path(raw_clip), steps=120)
            assert len(sim_jobs.starts) == 2  # ZERO new Cloud Run launches!
            assert r_zero.remaining_budget_usd == Decimal("0.00")
            assert r_zero.routed_stages == [
                StageRouteRecord(s_a.stage_a_decode.op, "local", "local", False),
                StageRouteRecord(s_b.stage_b_l4.op, "cloudrun-l4", "cloud", True),
                StageRouteRecord(s_c.stage_c_blackwell.op, "cloudrun-blackwell", "cloud", True),
                StageRouteRecord(s_d.stage_d_export.op, "local", "local", False),
            ]
            assert r_zero.local_executor.run_count_by_op == {
                s_a.stage_a_decode.op: 1,
                s_d.stage_d_export.op: 1,
            }
            mat = out_zero.d.materialize(store_zero, tmp_path / "verify_zero")
            assert b"ZERO_BUDGET_PROOF" in mat.path.read_bytes()

        # 3. Partial budget exhaustion mid-workflow: Stage B runs cold on new input, spending $0.12
        #    of $0.20 (leaving $0.08 < $0.27), while Stage C (steps=120 on a pre-cached B output)
        #    is already cached -> Stage C takes its $0.00 hit even when remaining < $0.27!
        raw_alt = tmp_path / "clip_alt.mov"
        raw_alt.write_bytes(b"ALT_CLIP")
        with LocalStore(tmp_path / "cas_preseed_c") as store_pre:
            r_pre = _router(store_pre, "2.00")
            with use_executor(r_pre):
                a_alt = s_a.stage_a_decode.run(File.from_path(raw_alt))
                b_alt = s_b.stage_b_l4.run(a_alt)
                s_c.stage_c_blackwell.run(b_alt, steps=999)
        assert len(sim_jobs.starts) == 4
        # Delete ONLY Stage B's GCS AC entry so Stage B must re-run ($0.12) while Stage C is HIT!
        for ac_json in (gcs.root / "demo-bucket" / "staging" / "cas" / "ac").rglob("*.json"):
            data = json.loads(ac_json.read_text(encoding="utf-8"))
            if data.get("op") == s_b.stage_b_l4.op:
                _unlink_force(ac_json)

        with LocalStore(tmp_path / "cas_partial") as store_part:
            for i in range(3):
                store_part.record_stage_run(
                    StageRunRecord(
                        run_id=f"seed_part_b_{i}",
                        seq=0,
                        ts_ms=1700000000000 + i,
                        action_key=f"sha256:{i + 201:064x}",
                        op=s_b.stage_b_l4.op,
                        status="ok",
                        runner_node="cloudrun-l4",
                        wall_s=300.0,
                    )
                )
                store_part.record_stage_run(
                    StageRunRecord(
                        run_id=f"seed_part_c_{i}",
                        seq=0,
                        ts_ms=1700000001000 + i,
                        action_key=f"sha256:{i + 301:064x}",
                        op=s_c.stage_c_blackwell.op,
                        status="ok",
                        runner_node="cloudrun-blackwell",
                        wall_s=300.0,
                    )
                )
            r_part = _router(store_part, "0.20")
            with use_executor(r_part):
                out_part = pipe_mod.run_het_scan(File.from_path(raw_alt), steps=999)
            # Stage B ran on L4 ($0.12 -> $0.08 left); Stage C hit GCS AC at $0.00 despite $0.08!
            assert len(sim_jobs.starts) == 5
            assert sim_jobs.starts[-1]["target"].name == "cloudrun-l4"
            assert r_part.remaining_budget_usd == Decimal("0.08")
            assert out_part.d.ref is not None
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "hetdemo" or name.startswith("hetdemo."):
                del sys.modules[name]


def test_r2_unmaterialized_proxy_and_empty_workflow_clean_locked_rev(tmp_path: Path) -> None:
    @dataclass(frozen=True)
    class _StrictDc:
        n: int

        def __post_init__(self) -> None:
            if self.n <= 0:
                raise ValueError("n must be > 0")

    f_sym: Any = _unmaterialized_output(File[_StrictDc])
    assert isinstance(f_sym, File) and f_sym.ref is None
    with pytest.raises(NotMaterializedError):
        _ = f_sym.path
    f_meta: Any = f_sym.meta
    with pytest.raises(NotMaterializedError, match="not materialized during dry-run plan"):
        _ = f_meta.n

    d_sym: Any = _unmaterialized_output(Dir[_StrictDc])
    assert isinstance(d_sym, Dir) and d_sym.ref is None
    d_meta: Any = d_sym.meta
    with pytest.raises(NotMaterializedError):
        _ = d_meta.n

    for tp in (_StrictDc, list[File[None]], int, tuple[File[None], int]):
        proxy: Any = _unmaterialized_output(tp)
        with pytest.raises(NotMaterializedError):
            _ = proxy.some_attr
        with pytest.raises(NotMaterializedError):
            _ = proxy[0]
        with pytest.raises(NotMaterializedError):
            list(proxy)
        with pytest.raises(NotMaterializedError):
            len(proxy)
        with pytest.raises(NotMaterializedError):
            bool(proxy)
        with pytest.raises(NotMaterializedError):
            _ = proxy + 1
        with pytest.raises(NotMaterializedError):
            _ = proxy > 0

    # Empty 0-stage workflow on pinned Cloud Run target with `clean=True, env_lock=None`
    # MUST enforce `require_locked_revision=True` (no always-False boolean!).
    repo = tmp_path / "emp_repo"
    _init_demo_repo(repo)
    cr_target = CloudRunTargetSpec(
        name="cloudrun-l4", kind="cloudrun", project="demo-proj", region="us-east4",
        job="pose-stage", bucket="demo-bucket", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    platform = PlatformConfig(
        project_name="emp", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={"cloudrun-l4": cr_target},
    )

    @workflow
    def _empty_wf() -> int:
        return 42

    with LocalStore(tmp_path / "cas_emp") as store:
        planner = DryRunPlanExecutor(
            store, platform, exec_target="cloudrun-l4",
            local_target=TargetSpec("local", "local", "local"),
            budget_usd=Decimal("2.00"), env_lock=None, repo_root=repo, clean=True,
        )
        with pytest.raises(DirtyTreeError, match="non-empty image_revision"):
            planner.trace(_empty_wf, {})


def test_r2_executor_clean_dirty_constructor_validation(tmp_path: Path) -> None:
    repo = tmp_path / "ctor_repo"
    _init_demo_repo(repo)
    cr_target = CloudRunTargetSpec(
        name="cloudrun-l4", kind="cloudrun", project="demo-proj", region="us-east4",
        job="pose-stage", bucket="demo-bucket", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    platform = PlatformConfig(
        project_name="ctor", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130")},
        targets={"cloudrun-l4": cr_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)

    with LocalStore(tmp_path / "cas_ctor") as store:
        ex_default = LocalInProcExecutor(store)
        assert ex_default.dirty is True and ex_default.clean is False

        # Ergonomic `clean=True` without explicit `dirty=False` succeeds & sets `dirty=False`!
        ex_clean = LocalInProcExecutor(store, clean=True, platform=platform, repo_root=repo)
        assert ex_clean.clean is True and ex_clean.dirty is False

        # Fail-loud when `clean=True` omits `platform` or `repo_root`!
        with pytest.raises(ValueError, match="requires both platform and repo_root"):
            LocalInProcExecutor(store, clean=True)
        with pytest.raises(ValueError, match="requires both platform and repo_root"):
            LocalInProcExecutor(store, clean=True, platform=platform)
        with pytest.raises(ValueError, match="requires both platform and repo_root"):
            LocalInProcExecutor(store, clean=True, repo_root=repo)

        # Reject contradictory `clean=True, dirty=True` across all 3 executors!
        with pytest.raises(ValueError, match="clean=True and dirty=True"):
            LocalInProcExecutor(
                store, dirty=True, clean=True, platform=platform, repo_root=repo
            )
        with pytest.raises(ValueError, match="clean=True and dirty=True"):
            CloudRunPushExecutor(cr_target, platform, repo_root=repo, clean=True, dirty=True)
        with pytest.raises(ValueError, match="clean=True and dirty=True"):
            AutoRoutingExecutor(
                store, platform, local_target=local_hw, repo_root=repo, clean=True, dirty=True
            )


def test_r2_single_dirty_warning_and_single_action_key_probe_per_stage(tmp_path: Path) -> None:
    repo = tmp_path / "dirty_warn_repo"
    _init_heterogeneous_4stage_repo(repo)
    # Make working tree dirty so interactive CloudRunPushExecutor emits a dirty warning!
    (repo / "hetdemo" / "uncommitted.py").write_text("# dirty\n", encoding="utf-8")

    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4", kind="cloudrun", project="demo-proj", region="us-east4",
        job="pose-stage", bucket="demo-bucket", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    platform = PlatformConfig(
        project_name="dw", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("hetdemo",))},
        targets={"cloudrun-l4": l4_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_dw")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_dw", app_src=repo
    )
    raw = tmp_path / "clip.mov"
    raw.write_bytes(b"DIRTY_ONCE")

    sys.path.insert(0, str(repo))
    try:
        s_a = importlib.import_module("hetdemo.s_a")
        s_b = importlib.import_module("hetdemo.s_b")

        with LocalStore(tmp_path / "cas_dw") as store:
            with use_executor(LocalInProcExecutor(store, dirty=True)):
                a_out = s_a.stage_a_decode.run(File.from_path(raw))

            def _make_spied_cr(
                cr_t: CloudRunTargetSpec, err_buf: io.StringIO, calls: list[str]
            ) -> CloudRunPushExecutor:
                cr = CloudRunPushExecutor(
                    cr_t, platform, repo_root=repo, interactive=True,
                    budget_usd=Decimal("2.00"),
                    cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
                    job_transport=sim_jobs, local_store=store,
                    poll_interval_s=0.0, stderr=err_buf,
                )
                orig = cr.compute_stage_action_key

                def _wrapped(*a: Any, **kw: Any) -> tuple[str, bool, dict[str, Any]]:
                    calls.append(a[0].op)
                    return orig(*a, **kw)

                cr.compute_stage_action_key = _wrapped  # type: ignore[method-assign]
                return cr

            # 1. DryRunPlanExecutor.trace on cold cloud stage -> 1 hash, 1 dirty warning!
            err_plan = io.StringIO()
            plan_calls: list[str] = []
            planner = DryRunPlanExecutor(
                store, platform, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("2.00"), repo_root=repo,
                cloudrun_executor_factory=lambda t: _make_spied_cr(t, err_plan, plan_calls),
                stderr=err_plan,
            )
            planner.trace(s_b.stage_b_l4, {"decoded": a_out})
            assert plan_calls == [s_b.stage_b_l4.op]
            assert err_plan.getvalue().count("Dirty git tree detected") == 1

            # 2. AutoRoutingExecutor._dispatch on cold cloud stage -> 1 hash, 1 dirty warning,
            #    and dead `_raw_env_lock` attribute removed!
            err_auto = io.StringIO()
            auto_calls: list[str] = []
            router = AutoRoutingExecutor(
                store, platform, local_target=local_hw, repo_root=repo,
                interactive=True, budget_usd=Decimal("2.00"),
                cloudrun_executor_factory=lambda t: _make_spied_cr(t, err_auto, auto_calls),
                poll_interval_s=0.0, stderr=err_auto,
            )
            assert not hasattr(router, "_raw_env_lock")
            with use_executor(router):
                s_b.stage_b_l4.run(a_out)
            assert auto_calls == [s_b.stage_b_l4.op]
            assert err_auto.getvalue().count("Dirty git tree detected") == 1

            # 3. Direct CloudRunPushExecutor.execute_target -> 1 hash, 1 dirty warning!
            err_direct = io.StringIO()
            direct_calls: list[str] = []
            direct_cr = _make_spied_cr(l4_target, err_direct, direct_calls)
            direct_cr.execute_target(
                f"{s_b.stage_b_l4.fn.__module__}:{s_b.stage_b_l4.fn.__qualname__}",
                s_b.stage_b_l4,
                {"decoded": a_out},
            )
            assert direct_calls == [s_b.stage_b_l4.op]
            assert err_direct.getvalue().count("Dirty git tree detected") == 1
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "hetdemo" or name.startswith("hetdemo."):
                del sys.modules[name]


def test_r2_dry_run_plan_submit_forwards_budget_and_cost_estimate(tmp_path: Path) -> None:
    repo = tmp_path / "sub_plan_repo"
    _init_heterogeneous_4stage_repo(repo)
    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4", kind="cloudrun", project="demo-proj", region="us-east4",
        job="pose-stage", bucket="demo-bucket", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    platform = PlatformConfig(
        project_name="subp", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("hetdemo",))},
        targets={"cloudrun-l4": l4_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_subp")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_subp", app_src=repo
    )
    raw = tmp_path / "clip.mov"
    raw.write_bytes(b"SUBMIT_BUDGET")

    sys.path.insert(0, str(repo))
    try:
        s_a = importlib.import_module("hetdemo.s_a")
        s_b = importlib.import_module("hetdemo.s_b")

        with LocalStore(tmp_path / "cas_subp") as store:
            with use_executor(LocalInProcExecutor(store, dirty=False)):
                a_out = s_a.stage_a_decode.run(File.from_path(raw))

            def _planner(budget: str) -> DryRunPlanExecutor:
                return DryRunPlanExecutor(
                    store, platform, exec_target="auto", local_target=local_hw,
                    budget_usd=Decimal(budget), repo_root=repo,
                    cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                        t, platform, repo_root=repo, dirty=False,
                        budget_usd=Decimal(budget),
                        cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                        job_transport=sim_jobs, local_store=store, poll_interval_s=0.0,
                    ),
                )

            # 1. Per-call `budget_usd=Decimal("0.02")` buys < 60s on L4 -> blocks even with $5 cap!
            p1 = _planner("5.00")
            with use_executor(p1):
                s_b.stage_b_l4.submit(a_out, job_key="k1", budget_usd=Decimal("0.02"))
            assert len(p1.entries) == 1
            assert isinstance(p1.entries[0].blocked_error, BudgetExceededError)

            # 2. Per-call `cost_estimate_usd=Decimal("6.00")` > $5.00 cap blocks!
            p2 = _planner("5.00")
            with use_executor(p2):
                s_b.stage_b_l4.submit(a_out, job_key="k2", cost_estimate_usd=Decimal("6.00"))
            assert len(p2.entries) == 1
            assert isinstance(p2.entries[0].blocked_error, BudgetExceededError)

            # 3. Qualifying `budget_usd=Decimal("1.00")` & `cost_estimate_usd=Decimal("0.40")`:
            #    computes timeout against $1.00 and deducts max($0.12, $0.40) = $0.40!
            p3 = _planner("5.00")
            with use_executor(p3):
                res3 = s_b.stage_b_l4.submit(
                    a_out, job_key="k3",
                    budget_usd=Decimal("1.00"), cost_estimate_usd=Decimal("0.40"),
                )
            assert res3.provenance.cached is False
            assert p3.entries[0].blocked_error is None
            assert p3.entries[0].estimated_cost_usd == Decimal("0.40")
            assert p3.entries[0].task_timeout_s == compute_task_timeout_s(
                l4_target, Decimal("1.00")
            )
            assert p3.remaining_budget_usd == Decimal("4.60")

            # 4. Warm cache hit takes $0.00 even with `budget_usd=Decimal("0.00")`!
            router = AutoRoutingExecutor(
                store, platform, local_target=local_hw, repo_root=repo, dirty=False,
                budget_usd=Decimal("2.00"),
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim_jobs, local_store=store, poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            with use_executor(router):
                s_b.stage_b_l4.run(a_out)
            p4 = _planner("0.00")
            with use_executor(p4):
                res4 = s_b.stage_b_l4.submit(a_out, job_key="k4", budget_usd=Decimal("0.00"))
            assert res4.provenance.cached is True
            assert p4.entries[0].cached is True
            assert p4.entries[0].blocked_error is None
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "hetdemo" or name.startswith("hetdemo."):
                del sys.modules[name]


def test_local_inproc_cross_process_gpu_lock_serialization_exception_and_cpu_concurrency(
    tmp_path: Path,
) -> None:
    import os
    import threading
    import time

    lock_file = tmp_path / "shared_gpu.lock"
    events_log = tmp_path / "gpu_events.log"
    worker_mod = tmp_path / "gpu_lock_worker.py"
    worker_mod.write_text(
        "import json, sys, time\n"
        "from pathlib import Path\n"
        "from work import LocalInProcExecutor, LocalStore, Resources, stage, use_executor\n"
        "@stage(resources=Resources(min_ram_mb=512, gpu='required', min_vram_mb=4096))\n"
        "def gpu_work(tag: str, log_path: str, hold_s: float) -> str:\n"
        "    p = Path(log_path)\n"
        "    with p.open('a', encoding='utf-8') as fh:\n"
        "        fh.write(f'ENTER:{tag}\\n')\n"
        "        fh.flush()\n"
        "    time.sleep(hold_s)\n"
        "    with p.open('a', encoding='utf-8') as fh:\n"
        "        fh.write(f'EXIT:{tag}\\n')\n"
        "        fh.flush()\n"
        "    return tag\n"
        "if __name__ == '__main__':\n"
        "    tag, cas_dir, lock_p, log_p, out_json, hold_s = sys.argv[1:7]\n"
        "    with LocalStore(Path(cas_dir)) as st:\n"
        "        ex = LocalInProcExecutor(st, dirty=True, gpu_lock_path=Path(lock_p))\n"
        "        with use_executor(ex):\n"
        "            res = gpu_work.run(tag, log_p, float(hold_s))\n"
        "        wall_s = ex.last_provenance.wall_s if ex.last_provenance else -1.0\n"
        "    payload = json.dumps({'res': res, 'wall_s': wall_s})\n"
        "    Path(out_json).write_text(payload, encoding='utf-8')\n",
        encoding="utf-8",
    )

    env = dict(os.environ)
    work_root = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = (
        f"{work_root}{os.pathsep}{tmp_path}"
        + (f"{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else "")
    )
    out_a = tmp_path / "res_a.json"
    out_b = tmp_path / "res_b.json"

    # 1. Two separate OS processes with DIFFERENT `--cas-dir`s serialize cleanly on `gpu_lock_path`!
    proc_a = subprocess.Popen(
        [
            sys.executable, str(worker_mod), "A", str(tmp_path / "cas_a"),
            str(lock_file), str(events_log), str(out_a), "0.35",
        ],
        env=env,
    )
    proc_b = subprocess.Popen(
        [
            sys.executable, str(worker_mod), "B", str(tmp_path / "cas_b"),
            str(lock_file), str(events_log), str(out_b), "0.35",
        ],
        env=env,
    )
    assert proc_a.wait(timeout=30) == 0
    assert proc_b.wait(timeout=30) == 0

    lines = events_log.read_text(encoding="utf-8").splitlines()
    assert lines in (
        ["ENTER:A", "EXIT:A", "ENTER:B", "EXIT:B"],
        ["ENTER:B", "EXIT:B", "ENTER:A", "EXIT:A"],
    ), f"GPU stages overlapped across processes: {lines}"
    # Neither process's Provenance.wall_s includes the other's ~0.35s wait time!
    wall_a = json.loads(out_a.read_text(encoding="utf-8"))["wall_s"]
    wall_b = json.loads(out_b.read_text(encoding="utf-8"))["wall_s"]
    assert 0.25 <= wall_a < 0.65 and 0.25 <= wall_b < 0.65, (wall_a, wall_b)

    # 2. Automatic release on exception + CPU (`gpu="none"`) stages run concurrently unblocked!
    gpu_entered = threading.Event()
    release_gpu = threading.Event()
    cpu_finished_while_gpu_held = False

    @stage(resources=Resources(min_ram_mb=256, gpu="required", min_vram_mb=2048))
    def _gpu_stage(should_fail: bool, wait_ev: bool) -> str:
        if should_fail:
            raise RuntimeError("boom on gpu")
        if wait_ev:
            gpu_entered.set()
            assert release_gpu.wait(timeout=10.0)
        return "gpu_ok"

    @stage(resources=Resources(min_ram_mb=256, gpu="none"))
    def _cpu_stage(val: str) -> str:
        return f"cpu:{val}"

    with LocalStore(tmp_path / "cas_exc") as st_exc, LocalStore(tmp_path / "cas_cpu") as st_cpu:
        ex_gpu = LocalInProcExecutor(st_exc, dirty=True, gpu_lock_path=lock_file)
        ex_cpu = LocalInProcExecutor(st_cpu, dirty=True, gpu_lock_path=lock_file)

        # Exception releases GPU lock immediately so next GPU call succeeds!
        with pytest.raises(RuntimeError, match="boom on gpu"):
            with use_executor(ex_gpu):
                _gpu_stage.run(True, False)
        with use_executor(ex_gpu):
            assert _gpu_stage.run(False, False) == "gpu_ok"

        # Hold GPU lock in background thread; CPU stage completes immediately without blocking!
        gpu_err: list[BaseException] = []

        def _hold_gpu() -> None:
            try:
                ex_hold = LocalInProcExecutor(st_exc, dirty=True, gpu_lock_path=lock_file)
                ex_hold.bust_ops.add(_gpu_stage.op)
                with use_executor(ex_hold):
                    _gpu_stage.run(False, True)
            except BaseException as exc:
                gpu_err.append(exc)

        t = threading.Thread(target=_hold_gpu)
        t.start()
        try:
            assert gpu_entered.wait(timeout=5.0)
            t0 = time.monotonic()
            with use_executor(ex_cpu):
                assert _cpu_stage.run("concurrent") == "cpu:concurrent"
            cpu_elapsed = time.monotonic() - t0
            cpu_finished_while_gpu_held = not release_gpu.is_set() and cpu_elapsed < 2.0
        finally:
            release_gpu.set()
            t.join(timeout=10.0)
        assert not gpu_err
        assert cpu_finished_while_gpu_held is True


def test_r3_custom_platform_toml_in_execute_run_spec_pinned_env(tmp_path: Path) -> None:
    repo = tmp_path / "r3_custom_plat_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "r3plat"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "wf.py").write_text(
        "import work\n"
        "from work import File, stage, workflow\n"
        "@stage\n"
        "def s_default(raw: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'd.bin'\n"
        "    out.write_bytes(b'DEF:' + raw.path.read_bytes())\n"
        "    return File.from_path(out)\n"
        "@stage(env='custom_env')\n"
        "def s_custom_explicit(x: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'c.bin'\n"
        "    out.write_bytes(x.path.read_bytes() + b':CUST')\n"
        "    return File.from_path(out)\n"
        "@stage(env='other_env')\n"
        "def s_other(x: File[None]) -> File[None]:\n"
        "    return x\n"
        "@workflow\n"
        "def wf_same_custom_env(raw: File[None]) -> File[None]:\n"
        "    return s_custom_explicit.run(s_default.run(raw))\n"
        "@workflow\n"
        "def wf_cross_env(raw: File[None]) -> File[None]:\n"
        "    return s_other.run(s_default.run(raw))\n",
        encoding="utf-8",
    )
    # Deliberately put a CONFLICTING root `platform.toml` inside `repo` (`default_env = "wrong"`
    # + even legacy `[burst]` or different env names) to prove `execute_run_spec` NEVER reads it!
    (repo / "platform.toml").write_text(
        '[project]\nname = "wrong_root"\ndefault_env = "wrong_root_env"\n'
        '[envs.wrong_root_env]\nimage = "bad"\nbase_abi = "cu120"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    # Client uses an external `--platform custom.toml` with `default_env = "custom_env"`!
    custom_plat_path = tmp_path / "custom.toml"
    custom_plat_path.write_text(
        '[project]\nname = "cust"\ndefault_env = "custom_env"\n'
        '[envs.custom_env]\nimage = "cust/img"\nbase_abi = "cu130"\ncode_roots = ["r3plat"]\n'
        '[envs.other_env]\nimage = "cust/other"\nbase_abi = "cu130"\ncode_roots = ["r3plat"]\n'
        '[targets.cloudrun-l4]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-east4"\n'
        'job = "pose-stage"\nbucket = "demo-bucket"\n'
        'vram_mb = 22528\nram_mb = 32768\ncost_usd_per_hour = "1.42"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    custom_plat = load_platform_config(custom_plat_path)
    l4_target = custom_plat.target_for("cloudrun-l4")
    gcs = FsGcsTransport(tmp_path / "gcs_r3p")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_r3p", app_src=repo
    )
    src = tmp_path / "in.bin"
    src.write_bytes(b"DATA")

    sys.path.insert(0, str(repo))
    try:
        wf_mod = importlib.import_module("r3plat.wf")
        cr_ex = CloudRunPushExecutor(
            l4_target, custom_plat, repo_root=repo, dirty=False,
            budget_usd=Decimal("5.00"),
            cas_client=GcsCasClient(l4_target.bucket, l4_target.cas_prefix, transport=gcs),
            job_transport=sim_jobs, local_store=LocalStore(tmp_path / "cust_cas"),
            poll_interval_s=0.0,
        )
        # 1. `s_default` (env=None -> custom_env) + `s_custom_explicit` (env='custom_env') SUCCEEDS
        #    even though `repo/platform.toml` has `default_env = "wrong_root_env"`!
        outcome = cr_ex.execute_target(
            "r3plat.wf:wf_same_custom_env", wf_mod.wf_same_custom_env,
            {"raw": File.from_path(src)}, pull_slots="all",
        )
        assert outcome.result.status == "succeeded"
        assert outcome.pulled_views[0][1].read_bytes() == b"DEF:DATA:CUST"

        # 2. `wf_cross_env` calling `s_other` (env='other_env' != 'custom_env') FAILS CLOSED
        #    both client-side (pre-launch with local_store) AND container-side (`execute_run_spec`)!
        with pytest.raises(NoQualifiedTargetError, match="use --target auto"):
            cr_ex.execute_target(
                "r3plat.wf:wf_cross_env", wf_mod.wf_cross_env,
                {"raw": File.from_path(src)},
            )
        cr_ex_container = CloudRunPushExecutor(
            l4_target, custom_plat, repo_root=repo, dirty=False,
            budget_usd=Decimal("5.00"),
            cas_client=GcsCasClient(l4_target.bucket, l4_target.cas_prefix, transport=gcs),
            job_transport=sim_jobs, local_store=None,
            poll_interval_s=0.0,
        )
        with pytest.raises(RuntimeError, match="NoQualifiedTargetError.*use --target auto"):
            cr_ex_container.execute_target(
                "r3plat.wf:wf_cross_env", wf_mod.wf_cross_env,
                {"raw": File.from_path(src)},
            )

        # 3. Single-stage `s_other` (env='other_env', default_env='custom_env') succeeds, while
        #    a direct `LocalInProcExecutor(pinned_env='other_env', pinned_default_env='custom_env')`
        #    rejects `s_default` (env=None -> 'custom_env' != 'other_env')!
        res_other = cr_ex.execute_target(
            "r3plat.wf:s_other", wf_mod.s_other, {"x": File.from_path(src)}
        )
        assert res_other.result.status == "succeeded"
        with LocalStore(tmp_path / "cas_pdef") as st:
            ex_pin = LocalInProcExecutor(
                st, dirty=False, pinned_env="other_env", pinned_default_env="custom_env"
            )
            with pytest.raises(NoQualifiedTargetError, match="use --target auto"):
                with use_executor(ex_pin):
                    wf_mod.s_default.run(File.from_path(src))
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "r3plat" or name.startswith("r3plat."):
                del sys.modules[name]


def test_r3_dry_run_plan_strict_errors_validation_and_partial_clean_isolation(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "r3_plan_repo"
    rev1 = _init_demo_repo(repo)
    (repo / "crdemo" / "r3_ops.py").write_text(
        "from work import File, Resources, stage, workflow\n"
        "def _buggy_res(x: File[None]) -> Resources:\n"
        "    return Resources(min_ram_mb=getattr(x, 'nonexistent_bug_attr'))\n"
        "@stage(resources=_buggy_res)\n"
        "def buggy_res_stage(x: File[None]) -> File[None]:\n"
        "    return x\n"
        "@stage(resources=Resources(min_ram_mb=1024, gpu='required', min_vram_mb=131072))\n"
        "def huge_128g_stage(x: File[None]) -> File[None]:\n"
        "    return x\n"
        "def _dyn_meta_res(x: File[None]) -> Resources:\n"
        "    return Resources(min_ram_mb=int(x.meta.fps) * 100)\n"
        "@stage(resources=_dyn_meta_res)\n"
        "def dyn_meta_stage(x: File[None]) -> File[None]:\n"
        "    return x\n"
        "@stage(resources=Resources(min_ram_mb=512, gpu='none'))\n"
        "def produce_list(x: File[None]) -> list[File[None]]:\n"
        "    return [x]\n"
        "@workflow\n"
        "def wf_pose_dynamic(raw: File[None]) -> File[None]:\n"
        "    items = produce_list.run(raw)\n"
        "    return items[0]\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "v2"], check=True, capture_output=True
    )
    rev2 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4", kind="cloudrun", project="demo-proj", region="us-east4",
        job="pose-stage", bucket="demo-bucket", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    platform = PlatformConfig(
        project_name="r3p", default_env="pose",
        envs={
            "pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",)),
            "upscale": EnvSpec("upscale", "img-up", "cu130", code_roots=("crdemo",)),
        },
        targets={"cloudrun-l4": l4_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    src = tmp_path / "in.bin"
    src.write_bytes(b"R3")

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("crdemo.r3_ops")
        with LocalStore(tmp_path / "cas_r3p") as store:
            # 1. Invalid `budget_usd` and contradictory `clean=True, dirty=True` rejected in init!
            for bad_budget in (Decimal("-0.01"), Decimal("NaN"), Decimal("Infinity")):
                with pytest.raises(ValueError, match="budget_usd"):
                    DryRunPlanExecutor(
                        store, platform, exec_target="auto", local_target=local_hw,
                        budget_usd=bad_budget, repo_root=repo,
                    )
            with pytest.raises(ValueError, match="clean=True and dirty=True"):
                DryRunPlanExecutor(
                    store, platform, exec_target="auto", local_target=local_hw,
                    budget_usd=Decimal("1.00"), repo_root=repo, clean=True, dirty=True,
                )

            planner = DryRunPlanExecutor(
                store, platform, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("2.00"), repo_root=repo,
            )
            sym_file = _unmaterialized_output(File[None])

            # 2. Real `AttributeError` in `resolve_resources` fails loud in BOTH `run` & `lookup`
            #    (for BOTH concrete and symbolic handles)!
            with use_executor(planner):
                for arg in (File.from_path(src), sym_file):
                    with pytest.raises(AttributeError, match="nonexistent_bug_attr"):
                        mod.buggy_res_stage.run(arg)
                    with pytest.raises(AttributeError, match="nonexistent_bug_attr"):
                        mod.buggy_res_stage.lookup(arg)

                # 3. `NoQualifiedTargetError` fails loud in `lookup` under strict `auto` mode!
                with pytest.raises(NoQualifiedTargetError):
                    mod.huge_128g_stage.lookup(File.from_path(src))

            # 4. Unresolved dynamic-resource stage under `--target auto --clean` with Cloud Run
            #    targets configured enforces `require_locked_revision=True`!
            planner_unlocked = DryRunPlanExecutor(
                store, platform, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("2.00"), env_lock=None, repo_root=repo, clean=True,
            )
            with pytest.raises(DirtyTreeError, match="non-empty image_revision"):
                with use_executor(planner_unlocked):
                    mod.dyn_meta_stage.run(sym_file)

            # 5. Valid single-env (`pose`) dynamic workflow hitting `NotMaterializedError` early
            #    under `--clean` SUCCEEDS even when UNRELATED `upscale` env in `platform.toml`
            #    is stale at `rev1`!
            partial_lock = EnvLock(
                envs={
                    "pose": EnvLockEntry(
                        "pose", "sha256:" + "1" * 64, "sha256:" + "2" * 64,
                        "cu130", "sha256:" + "3" * 64, image_revision=rev2,
                    ),
                    "upscale": EnvLockEntry(
                        "upscale", "sha256:" + "4" * 64, "sha256:" + "5" * 64,
                        "cu130", "sha256:" + "6" * 64, image_revision=rev1,
                    ),
                }
            )
            planner_partial = DryRunPlanExecutor(
                store, platform, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("2.00"), env_lock=partial_lock, repo_root=repo, clean=True,
            )
            planner_partial.trace(mod.wf_pose_dynamic, {"raw": File.from_path(src)})
            assert planner_partial.traced_complete is False
            assert len(planner_partial.entries) == 1
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                del sys.modules[name]


def test_r3_auto_routing_cost_estimate_validation_and_pre_hydration_budget_gate(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "r3_cost_repo"
    _init_heterogeneous_4stage_repo(repo)
    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4", kind="cloudrun", project="demo-proj", region="us-east4",
        job="pose-stage", bucket="bucket-l4", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    bw_target = CloudRunTargetSpec(
        name="cloudrun-blackwell", kind="cloudrun", project="demo-proj", region="us-central1",
        job="pose-stage-blackwell", bucket="bucket-bw", vram_mb=91136, ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
    )
    platform = PlatformConfig(
        project_name="r3c", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("hetdemo",))},
        targets={"cloudrun-l4": l4_target, "cloudrun-blackwell": bw_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_r3c")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_r3c", app_src=repo
    )
    raw = tmp_path / "clip.mov"
    raw.write_bytes(b"COST_GATE")

    sys.path.insert(0, str(repo))
    try:
        s_a = importlib.import_module("hetdemo.s_a")
        s_b = importlib.import_module("hetdemo.s_b")
        s_c = importlib.import_module("hetdemo.s_c")

        with LocalStore(tmp_path / "cas_r3c") as store:
            router = AutoRoutingExecutor(
                store, platform, local_target=local_hw, repo_root=repo, dirty=False,
                budget_usd=Decimal("2.00"),
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim_jobs, local_store=store, poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            with use_executor(router):
                # 1. Invalid `cost_estimate_usd` rejected UP FRONT even on local $0.00 stage!
                for bad_est in (Decimal("-0.01"), Decimal("NaN"), Decimal("Infinity")):
                    with pytest.raises(ValueError, match="cost_estimate_usd"):
                        s_a.stage_a_decode.submit(
                            File.from_path(raw), job_key="bad", cost_estimate_usd=bad_est
                        )

                # Produce Stage B output in `bucket-l4` (NOT in `local_store` or `bucket-bw`!).
                a_out = s_a.stage_a_decode.run(File.from_path(raw))
                b_out = s_b.stage_b_l4.run(a_out)
                assert len(sim_jobs.starts) == 1
                downloads_before = len(gcs.downloads)

                # 2. Stage C (`bucket-bw`) with `cost_estimate_usd=$5.00 > remaining` MUST fail
                #    closed with `BudgetExceededError` BEFORE cross-bucket GCS hydration!
                with pytest.raises(BudgetExceededError, match="cost_estimate_usd"):
                    s_c.stage_c_blackwell.submit(
                        b_out, steps=50, job_key="over-est",
                        cost_estimate_usd=Decimal("5.00"),
                    )
                assert len(gcs.downloads) == downloads_before  # ZERO wasted GCS downloads!
                assert len(sim_jobs.starts) == 1  # ZERO Blackwell launch!
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "hetdemo" or name.startswith("hetdemo."):
                del sys.modules[name]


def test_r4_cached_none_stage_and_empty_string_env_pinned_parity(tmp_path: Path) -> None:
    repo = tmp_path / "r4_none_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "r4none"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ops.py").write_text(
        "from work import File, Resources, stage\n"
        "@stage(resources=Resources(min_ram_mb=2048, gpu='required', min_vram_mb=16384))\n"
        "def verify_none(raw: File[None]) -> None:\n"
        "    assert len(raw.path.read_bytes()) > 0\n"
        "    return None\n"
        "@stage(env='')\n"
        "def empty_env_stage(raw: File[None]) -> File[None]:\n"
        "    return raw\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    l4_target = CloudRunTargetSpec(
        name="cloudrun-l4", kind="cloudrun", project="demo-proj", region="us-east4",
        job="pose-stage", bucket="demo-bucket", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    platform = PlatformConfig(
        project_name="r4n", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("r4none",))},
        targets={"cloudrun-l4": l4_target},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_r4n")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_r4n", app_src=repo
    )
    src = tmp_path / "in.bin"
    src.write_bytes(b"NONE_STAGE")

    def _cr_factory(
        store: LocalStore, budget: str
    ) -> Any:
        return lambda t: CloudRunPushExecutor(
            t, platform, repo_root=repo, dirty=False, budget_usd=Decimal(budget),
            cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
            job_transport=sim_jobs, local_store=store, poll_interval_s=0.0,
        )

    sys.path.insert(0, str(repo))
    try:
        ops = importlib.import_module("r4none.ops")
        # 1. Warm GCS AC for a `None`-returning Cloud Run stage.
        with LocalStore(tmp_path / "cas_warm_none") as st_warm:
            r1 = AutoRoutingExecutor(
                st_warm, platform, local_target=local_hw, repo_root=repo, dirty=False,
                budget_usd=Decimal("2.00"), cloudrun_executor_factory=_cr_factory(st_warm, "2.00"),
                poll_interval_s=0.0,
            )
            with use_executor(r1):
                assert ops.verify_none.run(File.from_path(src)) is None
        assert len(sim_jobs.starts) == 1

        # 2. Cold `local_store` + `--budget 0.00`: BOTH `AutoRoutingExecutor` and
        #    `DryRunPlanExecutor` hit the cached `None` result at `$0.00`!
        with LocalStore(tmp_path / "cas_cold_none") as st_cold:
            r0 = AutoRoutingExecutor(
                st_cold, platform, local_target=local_hw, repo_root=repo, dirty=False,
                budget_usd=Decimal("0.00"), cloudrun_executor_factory=_cr_factory(st_cold, "0.00"),
                poll_interval_s=0.0,
            )
            with use_executor(r0):
                assert ops.verify_none.run(File.from_path(src)) is None
            assert len(sim_jobs.starts) == 1
            assert r0.routed_stages == [
                StageRouteRecord(ops.verify_none.op, "cloudrun-l4", "cloud", True)
            ]

            p0 = DryRunPlanExecutor(
                st_cold, platform, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("0.00"), repo_root=repo, dirty=False,
                cloudrun_executor_factory=_cr_factory(st_cold, "0.00"),
            )
            p0.trace(ops.verify_none, {"raw": File.from_path(src)})
            assert len(p0.entries) == 1
            assert p0.entries[0].cached is True
            assert p0.entries[0].blocked_error is None

            # 3. `stage.env == ""` matches `PlatformConfig.env_for` (`name or default_env`):
            ex_ok = LocalInProcExecutor(
                st_cold, dirty=False, pinned_env="pose", pinned_default_env="pose"
            )
            with use_executor(ex_ok):
                assert ops.empty_env_stage.run(File.from_path(src)).ref is not None

            ex_bad = LocalInProcExecutor(
                st_cold, dirty=False, pinned_env="upscale", pinned_default_env="pose"
            )
            with pytest.raises(NoQualifiedTargetError, match="use --target auto"):
                with use_executor(ex_bad):
                    ops.empty_env_stage.run(File.from_path(src))
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "r4none" or name.startswith("r4none."):
                del sys.modules[name]


def test_r4_symbolic_vs_concrete_not_materialized_str_format_and_symbolic_meta(
    tmp_path: Path,
) -> None:
    # 1. `str(proxy)` and `f"{proxy}"` raise `NotMaterializedError` (never leak repr)!
    proxy: Any = _unmaterialized_output(int)
    with pytest.raises(NotMaterializedError, match="not materialized during dry-run plan"):
        str(proxy)
    with pytest.raises(NotMaterializedError, match="not materialized during dry-run plan"):
        _ = f"{proxy}"

    # 2. Concrete handle with symbolic `meta` is detected by `_has_symbolic_value`!
    src = tmp_path / "in.bin"
    src.write_bytes(b"SYM_META")
    concrete_with_sym_meta = File.from_path(src, meta=proxy)
    assert _has_symbolic_value(concrete_with_sym_meta) is True
    assert _has_symbolic_value(File.from_path(src)) is False

    # 3. Genuine `NotMaterializedError` on a concrete `ref://` handle PROPAGATES out of
    #    `DryRunPlanExecutor.trace`, `_plan_call`, and `lookup` (never swallowed as truncation)!
    repo = tmp_path / "r4_sym_repo"
    _init_demo_repo(repo)
    platform = PlatformConfig(
        project_name="r4s", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)

    @stage(resources=lambda raw: Resources(min_ram_mb=max(1, len(raw.path.read_bytes()))))
    def _res_reads_path(raw: File[None]) -> File[None]:
        return raw

    @workflow
    def _wf_reads_concrete_path(raw: File[None]) -> File[None]:
        _ = raw.path
        return raw

    with LocalStore(tmp_path / "cas_r4s") as store:
        ref = store.put_file(src)
        concrete_ref_handle: File[None] = File(ref=ref, filename="in.bin")
        planner = DryRunPlanExecutor(
            store, platform, exec_target="local", local_target=local_hw,
            budget_usd=Decimal("0.00"), repo_root=repo,
        )
        # Concrete `ref://` handle `.path` propagates out of `trace`, `run`, and `lookup`!
        with pytest.raises(NotMaterializedError):
            planner.trace(_wf_reads_concrete_path, {"raw": concrete_ref_handle})
        with use_executor(planner):
            with pytest.raises(NotMaterializedError):
                _res_reads_path.run(concrete_ref_handle)
            with pytest.raises(NotMaterializedError):
                _res_reads_path.lookup(concrete_ref_handle)
            # Symbolic handle with symbolic `meta` is handled cleanly without crashing!
            sym_out = _res_reads_path.run(concrete_with_sym_meta)
            assert _has_symbolic_value(sym_out) is True

        # Meanwhile symbolic workflow input `.path` IS caught as partial trace!
        planner_sym = DryRunPlanExecutor(
            store, platform, exec_target="local", local_target=local_hw,
            budget_usd=Decimal("0.00"), repo_root=repo,
        )
        planner_sym.trace(_wf_reads_concrete_path, {"raw": _unmaterialized_output(File[None])})
        assert planner_sym.traced_complete is False


def test_r4_pre_hydration_timeout_check_and_alt_target_parity_without_spurious_miss(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "r4_alt_repo"
    _init_heterogeneous_4stage_repo(repo)
    # Target A: cheaper $/hr ($1.42/hr), seeded telemetry 3600s (est=$1.42) -> hw_chosen prefers A!
    # Target B: $2.00/hr, seeded telemetry 300s (est=$0.17) -> under budget=$0.50, select_target
    #           picks B (and B's bucket ALREADY holds the cached ActionRecord!).
    # Target C: $3.60/hr -> under budget=$0.02, budget buys only 20s < 60s minimum timeout!
    target_a = CloudRunTargetSpec(
        name="cloudrun-a", kind="cloudrun", project="demo-proj", region="us-east4",
        job="job-a", bucket="bucket-a", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    target_b = CloudRunTargetSpec(
        name="cloudrun-b", kind="cloudrun", project="demo-proj", region="us-central1",
        job="job-b", bucket="bucket-b", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("2.00"),
    )
    target_c = CloudRunTargetSpec(
        name="cloudrun-c", kind="cloudrun", project="demo-proj", region="us-central1",
        job="job-c", bucket="bucket-c", vram_mb=91136, ram_mb=81920,
        cost_usd_per_hour=Decimal("3.60"),
    )
    platform = PlatformConfig(
        project_name="r4alt", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("hetdemo",))},
        targets={
            "cloudrun-a": target_a,
            "cloudrun-b": target_b,
            "cloudrun-c": target_c,
        },
    )
    local_hw = TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768)
    gcs = FsGcsTransport(tmp_path / "gcs_r4alt")
    sim_jobs = EphemeralContainerCloudRunTransport(
        gcs, scratch_root=tmp_path / "eph_r4alt", app_src=repo
    )
    raw = tmp_path / "clip.mov"
    raw.write_bytes(b"ALT_PARITY")

    sys.path.insert(0, str(repo))
    try:
        s_a = importlib.import_module("hetdemo.s_a")
        s_b = importlib.import_module("hetdemo.s_b")
        s_c = importlib.import_module("hetdemo.s_c")

        with LocalStore(tmp_path / "cas_r4alt_seed") as st_seed:
            with use_executor(LocalInProcExecutor(st_seed, dirty=False)):
                a_out = s_a.stage_a_decode.run(File.from_path(raw))
            # Populate ONLY `bucket-b` (via direct CloudRunPushExecutor on `target_b`)!
            cr_b = CloudRunPushExecutor(
                target_b, platform, repo_root=repo, dirty=False, budget_usd=Decimal("2.00"),
                cas_client=GcsCasClient(target_b.bucket, target_b.cas_prefix, transport=gcs),
                job_transport=sim_jobs, local_store=st_seed, poll_interval_s=0.0,
            )
            with use_executor(cr_b):
                b_out = s_b.stage_b_l4.run(a_out)
            assert len(sim_jobs.starts) == 1

            # Seed an OLDER ActionKey history entry for `s_b` in a fresh `st_test` so
            # `explain_miss=True` WOULD print `[miss ...]` if emitted before `alt_rec` check!
            with LocalStore(tmp_path / "cas_r4alt_test") as st_test:
                old_rec = ActionRecord(
                    "sha256:" + "a" * 64, "sha256:" + "b" * 64, s_b.stage_b_l4.op,
                    "old_env", "sha256:" + "c" * 64, {}, {}, {}, {},
                    Provenance(
                        "sha256:" + "a" * 64, s_b.stage_b_l4.op,
                        "old_env", "sha256:" + "c" * 64,
                    ),
                )
                st_test.ac_put(old_rec, dirty=False, components={"stage_code_digest": "old"})
                for idx in range(3):
                    st_test.record_stage_run(
                        StageRunRecord(
                            run_id=f"r4_seed_a_{idx}",
                            seq=0,
                            ts_ms=1700000000000 + idx,
                            action_key=f"sha256:{idx + 401:064x}",
                            op=s_b.stage_b_l4.op,
                            status="ok",
                            runner_node="cloudrun-a",
                            wall_s=3600.0,
                        )
                    )
                    st_test.record_stage_run(
                        StageRunRecord(
                            run_id=f"r4_seed_b_{idx}",
                            seq=0,
                            ts_ms=1700000001000 + idx,
                            action_key=f"sha256:{idx + 501:064x}",
                            op=s_b.stage_b_l4.op,
                            status="ok",
                            runner_node="cloudrun-b",
                            wall_s=300.0,
                        )
                    )
                # Also put `a_out`'s manifest & blobs into `st_test`? No, keep `a_out` via
                # `st_seed`'s local path? `a_out` has `ref` in `st_seed`, so pass a fresh
                # local `a_out_test` with identical content!
                with use_executor(LocalInProcExecutor(st_test, dirty=False)):
                    a_out_test = s_a.stage_a_decode.run(File.from_path(raw))

                def _factory(err_buf: io.StringIO, bud: str) -> Any:
                    return lambda t: CloudRunPushExecutor(
                        t, platform, repo_root=repo, dirty=False, budget_usd=Decimal(bud),
                        cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                        job_transport=sim_jobs, local_store=st_test,
                        poll_interval_s=0.0, stderr=err_buf,
                    )

                # 1. `DryRunPlanExecutor` hits `alt_rec` in `bucket-b` at `$0.00`!
                plan_err = io.StringIO()
                planner = DryRunPlanExecutor(
                    st_test, platform, exec_target="auto", local_target=local_hw,
                    budget_usd=Decimal("0.50"), repo_root=repo, dirty=False,
                    explain_miss=True, cloudrun_executor_factory=_factory(plan_err, "0.50"),
                    stderr=plan_err,
                )
                planner.trace(s_b.stage_b_l4, {"decoded": a_out_test})
                assert len(planner.entries) == 1
                assert planner.entries[0].cached is True
                assert planner.entries[0].target_node == "cloudrun-b"
                assert planner.entries[0].estimated_cost_usd == Decimal("0.00")
                assert planner.remaining_budget_usd == Decimal("0.50")

                # 2. `AutoRoutingExecutor` ALSO hits `alt_rec` in `bucket-b` at `$0.00` with
                #    ZERO Cloud Run launches AND ZERO spurious `[miss ...]` output!
                run_err = io.StringIO()
                router = AutoRoutingExecutor(
                    st_test, platform, local_target=local_hw, repo_root=repo, dirty=False,
                    explain_miss=True, budget_usd=Decimal("0.50"),
                    cloudrun_executor_factory=_factory(run_err, "0.50"),
                    poll_interval_s=0.0, stderr=run_err,
                )
                with use_executor(router):
                    b_hit = s_b.stage_b_l4.run(a_out_test)
                assert b_hit.ref == b_out.ref
                assert len(sim_jobs.starts) == 1
                assert router.remaining_budget_usd == Decimal("0.50")
                assert router.routed_stages == [
                    StageRouteRecord(s_b.stage_b_l4.op, "cloudrun-b", "cloud", True)
                ]
                assert "[miss " not in run_err.getvalue()

                # 3. `compute_task_timeout_s` failure (<60s) on `target_c` ($3.60/hr, est=$0.01)
                #    under `budget_usd=$0.02` fails closed BEFORE cross-bucket GCS hydration!
                downloads_before = len(gcs.downloads)
                with pytest.raises(BudgetExceededError, match="below minimum 60s"):
                    with use_executor(router):
                        s_c.stage_c_blackwell.submit(
                            b_hit, steps=10, job_key="min-timeout",
                            budget_usd=Decimal("0.02"),
                        )
                assert len(gcs.downloads) == downloads_before
                assert len(sim_jobs.starts) == 1
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "hetdemo" or name.startswith("hetdemo."):
                del sys.modules[name]


def test_committed_overlay_push_replay_clean_hits_and_gc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work.config import compute_env_compat_key, hash_uv_lock_slice
    from work.gc import _extract_gcs_json_refs

    repo = tmp_path / "repo"
    base = _init_demo_repo(repo)
    monkeypatch.setenv("WORK_IMAGE_REVISION", base)
    baked = tmp_path / "app"
    shutil.copytree(repo, baked, ignore=shutil.ignore_patterns(".git"))
    baked_platform = baked / "platform.toml"
    baked_platform.write_text(
        '[envs.pose]\nimage="img"\nbase_abi="cu130"\ncode_roots=["crdemo"]\n',
        encoding="utf-8",
    )
    src = repo / "crdemo/s2.py"
    src.write_text(src.read_text().replace("T_CLEAN", "T_NEW"), encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "commit", "-am", "new"], check=True)
    gcs = FsGcsTransport(tmp_path / "gcs")
    target = _make_target()
    cas = GcsCasClient(target.bucket, target.cas_prefix, transport=gcs)
    jobs = SimulatedCloudRunTransport(gcs, container_cas_dir=tmp_path / "cas", app_src=baked)
    platform = PlatformConfig(
        project_name="demo", default_env="pose",
        envs={"pose": EnvSpec("pose", "img", "cu130", code_roots=("crdemo",))},
        targets={target.name: target},
    )
    deps = hash_uv_lock_slice(None)
    lock = EnvLock(envs={"pose": EnvLockEntry(
        "pose", "sha256:" + "1" * 64, compute_env_compat_key("cu130", deps),
        "cu130", deps, image_revision=base,
    )})
    raw = tmp_path / "in.bin"
    raw.write_bytes(b"test")
    sys.path.insert(0, str(repo))
    try:
        stage_obj = importlib.import_module("crdemo.s2").transform
        with LocalStore(tmp_path / "client") as local:
            ex = CloudRunPushExecutor(
                target, platform, env_lock=lock, repo_root=repo, clean=True,
                budget_usd=Decimal("2.00"), cas_client=cas,
                job_transport=jobs, local_store=local, poll_interval_s=0.0,
            )
            args = {"mid": File.from_path(raw)}
            result = ex.execute_target("crdemo.s2:transform", stage_obj, args, pull_slots="all")
            assert result.pulled_views[0][1].read_bytes() == b"test:T_NEW:v1"
            assert "T_CLEAN" in (baked / "crdemo/s2.py").read_text()
            backing = gcs.root / target.bucket / target.cas_prefix
            request = backing / "runs" / result.run_id / "request.json"
            data = json.loads(request.read_bytes())
            spec = RunSpec.from_dict(data)
            assert spec.to_dict() == data and data["kind"] == "work_run_spec/v1"
            assert not spec.dirty and spec.committed_bundle_ref and not spec.dirty_bundle_ref
            assert list((backing / "ac/clean").glob("*.json"))
            assert not (backing / "ac/dirty").exists()
            for grace in (True, False):
                digests, _, valid = _extract_gcs_json_refs(
                    "run", request.as_posix(), request.read_bytes(), include_inputs=grace
                )
                assert valid and (spec.committed_bundle_ref.digest in digests) == grace
            assert ex.execute_target("crdemo.s2:transform", stage_obj, args).cached
            assert len(jobs.starts) == 1
            # A newer, uncommitted edit must neither affect replay nor enter clean AC.
            src.write_text(src.read_text().replace("T_NEW", "DIRTY"))
            with pytest.raises(DirtyTreeError):
                ex.execute_target("crdemo.s2:transform", stage_obj, args)
            replay = replace(spec, run_id="replay", result_relpath="")
            replay_path = tmp_path / "replay.json"
            replay_path.write_text(json.dumps(replay.to_dict()))
            replayed = execute_run_spec(
                replay_path, cas_dir=tmp_path / "cold-cas", backing_dir=backing, app_src=baked
            )
            assert replayed.status == "succeeded"
            assert replayed.outputs[0].ref.digest == sha256_bytes(b"test:T_NEW:v1")

            def reject(malformed: RunSpec, message: str) -> None:
                replay_path.write_text(json.dumps(malformed.to_dict()))
                with pytest.raises(IntegrityError, match=message):
                    execute_run_spec(
                        replay_path, cas_dir=tmp_path / "cold-cas",
                        backing_dir=backing, app_src=baked,
                    )

            for revision in ("", "0" * 40):
                monkeypatch.setenv("WORK_IMAGE_REVISION", revision)
                reject(replay, "WORK_IMAGE_REVISION")
            monkeypatch.setenv("WORK_IMAGE_REVISION", base)
            reject(replace(replay, env_name="missing"), "baked platform")
            reject(replace(replay, env_compat_key="sha256:" + "0" * 64), "baked lock")
            (baked / "uv.lock").write_text('[[package]]\nname="changed"\nversion="1"\n')
            reject(replay, "baked lock")
            (baked / "uv.lock").unlink()
            with monkeypatch.context() as env:
                env.syspath_prepend(str(baked / "crdemo"))
                reject(replay, "Nested import path")
            with monkeypatch.context() as env:
                env.setenv("PYTHONPATH", str(baked / "crdemo"))
                reject(replay, "Nested import path")
            reject(
                replace(replay, committed_bundle_ref=None, committed_deleted_paths=("other.py",)),
                "code roots",
            )
            baked_platform.write_text('[envs.pose]\nbase_abi="cu130"\ncode_roots=["elsewhere"]\n')
            reject(replay, "code roots")
            baked_platform.unlink()
            reject(replay, "baked platform")
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "crdemo" or name.startswith("crdemo."):
                sys.modules.pop(name)


def test_committed_wire_fails_closed_and_supports_deletions() -> None:
    spec = RunSpec(
        "del", "pkg.mod:fn", {}, {}, False, git_sha="1" * 40,
        overlay_base_revision="2" * 40, committed_deleted_paths=("pkg/old.py",),
    )
    assert RunSpec.from_dict(spec.to_dict()) == spec
    invalid: tuple[dict[str, Any], ...] = (
        {"kind": "work_run_spec/v0"}, {"dirty": True}, {"git_sha": "1111111"},
        {"committed_deleted_paths": ["native.so"]}, {"dirty_deleted_paths": ["pkg/mod.py"]},
        {"committed_deleted_paths": ["../oops.py"]}, {"committed_deleted_paths": []},
        {"committed_deleted_paths": ["pkg/old.py", "pkg/OLD.py"]},
    )
    for overrides in invalid:
        with pytest.raises((ValueError, IntegrityError)):
            RunSpec.from_dict({**spec.to_dict(), **overrides})
    with pytest.raises((ValueError, IntegrityError)):
        replace(spec, committed_bundle_ref=ArtifactRef(sha256_bytes(b"x"), 1))


def test_parallel_targets_share_a_single_upload_per_blob(tmp_path: Path) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    source = tmp_path / "shared.mov"
    source.write_bytes(b"one input")
    gate = threading.Barrier(3, timeout=10)
    release = threading.Event()
    started = threading.Event()

    class DelayedUpload(FsGcsTransport):
        def upload_file(
            self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
        ) -> bool:
            started.set()
            assert release.wait(10)
            return super().upload_file(src, bucket, object_path, if_not_exists=if_not_exists)

    gcs = DelayedUpload(tmp_path / "gcs")

    def upload() -> ArtifactRef:
        client = GcsCasClient("same-bucket", "prefix", transport=gcs)
        gate.wait()
        return client.put_file(source)

    with ThreadPoolExecutor(max_workers=3) as pool:
        tasks = [pool.submit(upload) for _ in range(3)]
        assert started.wait(10)
        release.set()
        assert len({t.result().digest for t in tasks}) == 1
    assert len(gcs.uploads) == 1
