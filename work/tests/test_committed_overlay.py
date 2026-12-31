"""Admission and reproducibility of Git overlays, independent of Cloud Run."""

from __future__ import annotations

import io
import subprocess
import tarfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from work import (
    BundleLimitError,
    CloudRunPushExecutor,
    CloudRunTargetSpec,
    DirtyTreeError,
    EnvLock,
    EnvLockEntry,
    GcsCasClient,
    IntegrityError,
    LocalInProcExecutor,
    LocalStore,
    PlatformConfig,
    cli,
    extract_dirty_overlay,
    hash_lockfiles,
    load_env_lock,
    load_platform_config,
    pack_git_dirty_bundle,
    stage,
    validate_clean_env,
)
from work.overlay import pack_git_committed_bundle


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, check=True, text=True,
    ).stdout.strip()


def _commit(root: Path) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "fixture")
    return _git(root, "rev-parse", "HEAD")


def _bake(root: Path, *, pip: bool = False) -> tuple[PlatformConfig, EnvLockEntry]:
    root.mkdir()
    _git(root, "init")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "user.email", "test@example.org")
    _git(root, "config", "core.autocrlf", "false")
    (root / "pkg").mkdir()
    (root / "pkg/old.py").write_bytes(b"value = 1\n")
    (root / "uv.lock").write_bytes(b'[[package]]\nname = "example"\nversion = "1"\n')
    platform = root / "platform.toml"
    platform.write_text(
        '[project]\nname="demo"\ndefault_env="e"\n'
        '[envs.e]\nimage="demo"\nbase_abi="abi"\nuv_lock_group="deps"\n'
        'code_roots=["pkg"]\n' + ('lockfiles=["deps.lock"]\n' if pip else ""),
        encoding="utf-8",
    )
    if pip:
        (root / "deps.lock").write_bytes(b"example==1\n")
    base = _commit(root)
    lock = root / "env.lock.json"
    assert cli.main([
        "env", "lock", "e", "--platform", str(platform), "--lock", str(lock),
        "--revision", base[:10], "--digest", "sha256:" + "1" * 64,
    ]) == 0
    return load_platform_config(platform), load_env_lock(lock).envs["e"]


def _cloud(
    root: Path, platform: PlatformConfig, entry: EnvLockEntry, *, dirty: bool | None = None,
) -> CloudRunPushExecutor:
    return CloudRunPushExecutor(
        CloudRunTargetSpec("cr", "test", "us-east4", "job", "bucket"), platform,
        env_lock=EnvLock({"e": entry}), repo_root=root, dirty=dirty, interactive=False,
        cas_client=Mock(spec=GcsCasClient),
    )


def test_commit_reuses_clean_ac_and_uncommitted_edits_are_isolated(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    platform, entry = _bake(repo)
    source = repo / "pkg/new.py"
    source.write_bytes(b"value = 2\n")
    head = _commit(repo)
    env = EnvLock({"e": entry})
    cloud = _cloud(repo, platform, entry)
    assert validate_clean_env(platform, None, env_lock=env, repo_root=repo) == head
    assert not cloud.resolve_env_and_dirty(None).is_dirty
    assert _cloud(repo, platform, entry, dirty=True).resolve_env_and_dirty(None).is_dirty

    @stage
    def echo(value: int) -> int:
        return value

    with LocalStore(tmp_path / "cas") as store:
        local = LocalInProcExecutor(store, platform=platform, env_lock=env, repo_root=repo)
        clean = local._prepare(echo, (3,), {})
        assert not clean.is_dirty and clean.head_sha == head
        source.write_bytes(b"value = 3\n")
        edited = local._prepare(echo, (3,), {})
        assert edited.is_dirty and edited.action_key == clean.action_key
        assert cloud.resolve_env_and_dirty(None).is_dirty
        assert _cloud(repo, platform, entry, dirty=False).resolve_env_and_dirty(None).is_dirty
        with pytest.raises(DirtyTreeError, match="uncommitted"):
            validate_clean_env(platform, None, env_lock=env, repo_root=repo)
        _git(repo, "update-index", "--assume-unchanged", "pkg/new.py")
        assert cloud.resolve_env_and_dirty(None).is_dirty
        (repo / "untracked.py").write_bytes(b"")
        _git(repo, "config", "status.showUntrackedFiles", "no")
        _git(repo, "update-index", "--no-assume-unchanged", "pkg/new.py")
        source.write_bytes(b"value = 2\n")
        assert cloud.resolve_env_and_dirty(None).is_dirty


def test_nested_import_path_cannot_publish_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    platform, entry = _bake(repo)
    (repo / "pkg/new.py").write_bytes(b"value = 2\n")
    _commit(repo)
    monkeypatch.syspath_prepend(str(repo / "pkg"))
    with pytest.raises(DirtyTreeError, match="Nested import path"):
        validate_clean_env(platform, None, env_lock=EnvLock({"e": entry}), repo_root=repo)


def test_lock_parity_and_ancestry_are_mandatory(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    platform, entry = _bake(repo, pip=True)
    assert entry.uv_lock_slice_hash == hash_lockfiles([repo / "deps.lock"], "deps")
    branch = _git(repo, "branch", "--show-current")
    _commit(repo)
    assert not _cloud(repo, platform, entry).resolve_env_and_dirty(None).is_dirty
    _git(repo, "switch", "-c", "other")
    (repo / "pkg/other.py").write_bytes(b"x = 1\n")
    other = _commit(repo)
    _git(repo, "switch", branch)
    for bad in (
        replace(entry, base_abi="other"),
        replace(entry, uv_lock_slice_hash="sha256:" + "2" * 64),
        replace(entry, cache_epoch=2),
        replace(entry, env_compat_key="sha256:" + "3" * 64),
        replace(entry, image_revision=other),
        replace(entry, image_revision="deadbeef" * 5),
    ):
        assert _cloud(repo, platform, bad).resolve_env_and_dirty(None).is_dirty
        with pytest.raises(DirtyTreeError, match="image revision"):
            validate_clean_env(platform, None, env_lock=EnvLock({"e": bad}), repo_root=repo)


def test_local_cache_tracks_compatible_environment_across_bakes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    platform, first = _bake(repo)
    _commit(repo)

    @stage
    def echo(value: int) -> int:
        return value

    with LocalStore(tmp_path / "cas") as store:
        local = LocalInProcExecutor(
            store, platform=platform, env_lock=EnvLock({"e": first}), repo_root=repo,
        )
        _, old = local._run_with_prov(echo, (3,), {})
        assert not old.dirty and not old.cached
        assert old.env_compat_key != first.env_compat_key
        record = store.ac_get(old.action_key)
        assert record is not None and record.env_compat_key == old.env_compat_key
        assert local._run_with_prov(echo, (3,), {})[1].cached

        config = repo / "platform.toml"
        config.write_bytes(config.read_bytes() + b"cache_epoch=2\n")
        base = _commit(repo)
        lock = repo / "env.lock.json"
        assert cli.main([
            "env", "lock", "e", "--platform", str(config), "--lock", str(lock),
            "--revision", base, "--digest", "sha256:" + "2" * 64,
        ]) == 0
        _commit(repo)
        env = load_env_lock(lock)
        platform = load_platform_config(config)
        updated = LocalInProcExecutor(
            store, platform=platform, env_lock=env, repo_root=repo, clean=True,
        )
        _, new = updated._run_with_prov(echo, (3,), {})
        assert not new.dirty and not new.cached
        assert old.action_key != new.action_key and old.env_compat_key != new.env_compat_key
        assert updated._prepare(echo, (3,), {}, digest_only=True).action_key == new.action_key
        explicit = LocalInProcExecutor(
            store, platform=platform, env_lock=env, repo_root=repo,
            env_compat_key=env.envs["e"].env_compat_key,
        )
        assert explicit._prepare(echo, (3,), {}).env_compat_key == env.envs["e"].env_compat_key


@pytest.mark.parametrize("flag", ["assume-unchanged", "skip-worktree"])
def test_dirty_pack_rejects_hidden_edits(tmp_path: Path, flag: str) -> None:
    repo = tmp_path / "repo"
    platform, entry = _bake(repo)
    _commit(repo)
    _git(repo, "update-index", f"--{flag}", "pkg/old.py")
    (repo / "pkg/old.py").write_bytes(b"value = 99\n")
    assert _cloud(repo, platform, entry).resolve_env_and_dirty(None).is_dirty
    cas = Mock(spec=GcsCasClient)
    for base in ("", entry.image_revision):
        with pytest.raises(DirtyTreeError, match="pkg/old.py"):
            pack_git_dirty_bundle(
                repo, cas_client=cas, code_roots=("pkg",), base_revision=base,
            )
    cas.put_bytes.assert_not_called()


def test_rejects_non_python_outside_root_and_git_links(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    platform, entry = _bake(repo)
    pin = _commit(repo)
    cloud = _cloud(repo, platform, entry)
    for path in ("pkg/native.so", "other.py", "pkg/asset.json", "pkg/bad.pyc", "pkg/fake.py"):
        (repo / path).write_bytes(b"\x7fELF\x00" if path.endswith("fake.py") else b"changed")
        _commit(repo)
        assert cloud.resolve_env_and_dirty(None).is_dirty
        (repo / path).unlink()
    # Synthetic Git symlink, independent of OS symlink privileges.
    _git(repo, "add", "-A")
    blob = _git(repo, "rev-parse", f"{pin}:pkg/old.py")
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},pkg/link.py")
    _git(repo, "commit", "-m", "link")
    with pytest.raises(ValueError, match="mode"):
        pack_git_committed_bundle(
            repo, cas_client=Mock(spec=GcsCasClient), base_revision=entry.image_revision,
            head_sha=_git(repo, "rev-parse", "HEAD"), code_roots=("pkg",),
        )


def test_pack_uses_only_immutable_git_bytes_and_stable_deletions(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    platform, entry = _bake(repo)
    (repo / "pkg/old.py").unlink()
    src = repo / "pkg/new.py"
    src.write_bytes(b"x = 1\n")
    head = _commit(repo)
    assert not _cloud(repo, platform, entry).resolve_env_and_dirty(None).is_dirty
    transport = Mock()
    transport.exists.return_value = False
    cas = GcsCasClient("bucket", "prefix", transport=transport)

    def pack(limit: int = 25) -> tuple[str, bytes]:
        ref, deleted = pack_git_committed_bundle(
            repo, cas_client=cas, base_revision=entry.image_revision, head_sha=head,
            code_roots=("pkg",), max_dirty_bundle_mb=limit,
        )
        assert ref is not None and deleted == ("pkg/old.py",)
        return ref.digest, transport.write_bytes.call_args.args[2]

    first = pack()
    src.write_bytes(b"uncommitted")
    assert first == pack()
    with tarfile.open(fileobj=io.BytesIO(first[1])) as bundle:
        assert bundle.getnames() == ["pkg/new.py"]
        f = bundle.extractfile("pkg/new.py")
        assert f is not None and f.read() == b"x = 1\n"
    with pytest.raises(BundleLimitError):
        pack(limit=0)


def test_committed_replay_rejects_ambiguous_or_non_source_entries(tmp_path: Path) -> None:
    app = tmp_path / "app"
    app.mkdir()
    (app / "old.py").write_bytes(b"value = 1\n")
    for entries in (
        ("native.so",), ("old.py",), ("new.py", "new.py"), ("A.py", "a.py"), ("dir/",),
    ):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            for name in entries:
                info = tarfile.TarInfo(name)
                if name.endswith("/"):
                    info.type = tarfile.DIRTYPE
                archive.addfile(info)
        with pytest.raises(IntegrityError):
            extract_dirty_overlay(
                app, tmp_path / "overlay", bundle_bytes=buf.getvalue(),
                deleted_paths=("old.py",), committed=True,
            )
        assert (app / "old.py").read_bytes() == b"value = 1\n"


@pytest.mark.parametrize("data", [b"\xff\xfe", b"\x7fELF\x00", b"return 3\n"])
def test_committed_replay_validates_python_source(tmp_path: Path, data: bytes) -> None:
    app = tmp_path / "app"
    app.mkdir()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        info = tarfile.TarInfo("pkg/new.py")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    with pytest.raises(IntegrityError, match="UTF-8 Python source"):
        extract_dirty_overlay(
            app, tmp_path / "overlay", bundle_bytes=buf.getvalue(),
            committed=True, code_roots=("pkg",),
        )
