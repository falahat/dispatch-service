"""Tests for LocalStore NTFS safety, export copy invariant, config/env.lock, and model sync."""

from __future__ import annotations

import errno
import json
import os
import stat
from decimal import Decimal
from pathlib import Path

import pytest

from work import (
    IntegrityError,
    LocalStore,
    ModelLockEntry,
    compute_env_compat_key,
    hash_uv_lock_slice,
    load_client_config,
    load_env_lock,
    load_platform_config,
    safe_link_or_copy,
    safe_rmtree,
    sync_models,
    write_env_lock,
)
from work.hashing import sha256_bytes


def test_ntfs_readonly_rmtree_and_exdev_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ro_dir = tmp_path / "readonly_tree"
    sub = ro_dir / "nested"
    sub.mkdir(parents=True)
    ro_file = sub / "blob.bin"
    ro_file.write_bytes(b"immutable")
    os.chmod(ro_file, 0o444)

    safe_rmtree(ro_dir)
    assert not ro_dir.exists()

    # Simulate EXDEV on os.link -> must fall back cleanly to shutil.copy2.
    src = tmp_path / "src.bin"
    dst = tmp_path / "dst.bin"
    src.write_bytes(b"payload")

    def _fail_exdev(_s: object, _d: object) -> None:
        raise OSError(errno.EXDEV, "Cross-device link")

    monkeypatch.setattr(os, "link", _fail_exdev)
    linked = safe_link_or_copy(src, dst)
    assert linked is False
    assert dst.read_bytes() == b"payload"


def test_local_store_verify_on_read_and_never_hardlink_export(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "cas")
    ref = store.put_bytes(b"original-content")

    # Export to user --out directory MUST copy, NEVER hardlink into CAS!
    exported = store.export_output(ref, tmp_path / "out" / "result.txt")
    assert exported.read_bytes() == b"original-content"
    assert exported.stat().st_nlink == 1

    # Editing user's exported file MUST NOT corrupt immutable CAS blob!
    exported.write_bytes(b"user-edited-in-blender")
    assert store.get_bytes(ref.digest) == b"original-content"

    # Corrupting CAS blob directly MUST fail verify-on-read with IntegrityError!
    blob_path = store.blob_path(ref.digest)
    os.chmod(blob_path, stat.S_IWRITE | stat.S_IREAD)
    blob_path.write_bytes(b"corrupted-disk-bytes")
    with pytest.raises(IntegrityError):
        store.get_bytes(ref.digest)


def test_platform_config_and_env_lock_never_mutates_platform_toml(tmp_path: Path) -> None:
    client_toml = tmp_path / "client.toml"
    client_toml.write_text(
        'control_plane = "https://bigboi.ts.net:7443"\n'
        'cas_url = "https://bigboi.ts.net:8443"\n'
        'registry = "us-east4-docker.pkg.dev/demo/work"\n'
        f'local_cas_dir = "{(tmp_path / "cas").as_posix()}"\n',
        encoding="utf-8",
    )
    cc = load_client_config(client_toml)
    assert cc.control_plane == "https://bigboi.ts.net:7443"
    assert cc.local_cas_dir == tmp_path / "cas"

    platform_toml = tmp_path / "platform.toml"
    original_toml = (
        '[project]\n'
        'name = "pose-estimation"\n'
        'default_env = "pose"\n'
        'default_max_cost_usd = "0.00"\n'
        '\n'
        '[envs.pose]\n'
        'image = "pose/deps"\n'
        'base_abi = "ml-base-cu130-v2"\n'
        'uv_lock_group = "pose"\n'
        'cache_epoch = 2\n'
        'egress = "none"\n'
        'code_roots = ["pose", "config"]\n'
        '\n'
        '[dirty]\n'
        'respect_gitignore = true\n'
        'max_dirty_bundle_mb = 25\n'
    )
    platform_toml.write_text(original_toml, encoding="utf-8")

    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        '[[package]]\n'
        'name = "xatlas"\n'
        'version = "0.0.12"\n'
        'wheels = [\n'
        '  { url = "https://ex/xatlas-0.0.12-cp311-manylinux_x86_64.whl", hash = "sha256:aaa" },\n'
        '  { url = "https://ex/xatlas-0.0.12-cp311-win_amd64.whl", hash = "sha256:bbb" },\n'
        ']\n',
        encoding="utf-8",
    )

    cfg = load_platform_config(platform_toml)
    assert cfg.project_name == "pose-estimation"
    assert cfg.default_max_cost_usd == Decimal("0.00")
    assert cfg.dirty.max_dirty_bundle_mb == 25
    env_spec = cfg.env_for()

    uv_hash = hash_uv_lock_slice(uv_lock, env_spec.uv_lock_group)
    compat = compute_env_compat_key(env_spec.base_abi, uv_hash, env_spec.cache_epoch)
    lock_path = tmp_path / "env.lock.json"
    write_env_lock(
        lock_path,
        "pose",
        image_digest="sha256:" + "7" * 64,
        image_revision="abc1234",
        base_abi=env_spec.base_abi,
        uv_lock_slice_hash=uv_hash,
        cache_epoch=env_spec.cache_epoch,
    )

    # platform.toml MUST remain byte-for-byte untouched!
    assert platform_toml.read_text(encoding="utf-8") == original_toml
    loaded = load_env_lock(lock_path)
    assert loaded.envs["pose"].env_compat_key == compat
    assert loaded.envs["pose"].image_revision == "abc1234"


def test_sync_models_verifies_existing_fetches_missing_and_rejects_corrupt(tmp_path: Path) -> None:
    good_bytes = b"model-weights-v1"
    good_digest = sha256_bytes(good_bytes)
    lock_path = tmp_path / "models.lock.json"
    lock_path.write_text(
        json.dumps(
            {
                "moge2": {
                    "digest": good_digest,
                    "size_bytes": len(good_bytes),
                    "kind": "blob",
                    "mount_path": "moge2/weights.pt",
                    "source": "hf://example/moge2@main",
                }
            }
        ),
        encoding="utf-8",
    )

    calls: list[str] = []

    def _fetch_ok(entry: ModelLockEntry, dest: Path) -> None:
        calls.append(entry.name)
        dest.write_bytes(good_bytes)

    dest_dir = tmp_path / "weights"
    synced = sync_models(lock_path, dest_dir, fetcher=_fetch_ok)
    assert calls == ["moge2"]
    assert synced["moge2"].read_bytes() == good_bytes

    # Second sync verifies SHA-256 and skips download!
    sync_models(lock_path, dest_dir, fetcher=_fetch_ok)
    assert calls == ["moge2"]

    # Corrupt download fails with IntegrityError and never leaves partial target!
    def _fetch_bad(_entry: ModelLockEntry, dest: Path) -> None:
        dest.write_bytes(b"tampered-weights")

    bad_dir = tmp_path / "bad_weights"
    with pytest.raises(IntegrityError):
        sync_models(lock_path, bad_dir, fetcher=_fetch_bad)
    assert not (bad_dir / "moge2" / "weights.pt").exists()
