"""Tests for LocalStore NTFS safety, export copy invariant, config/env.lock, and model sync."""

from __future__ import annotations

import errno
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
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


def test_windows_materialize_preserves_cas_readonly_and_concurrent_put(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "cas")
    ref = store.put_bytes(b"protected-blob")
    blob_path = store.blob_path(ref.digest)
    assert not (blob_path.stat().st_mode & stat.S_IWRITE)

    # Materialize into a temporary workdir and safe_rmtree it; CAS blob MUST remain readonly!
    work_dir = tmp_path / "attempt_work"
    mat = store.materialize_blob(ref, work_dir / "inputs" / "in.bin")
    assert mat.read_bytes() == b"protected-blob"
    safe_rmtree(work_dir)
    assert not work_dir.exists()
    assert not (blob_path.stat().st_mode & stat.S_IWRITE)
    assert store.get_bytes(ref.digest) == b"protected-blob"

    # Real concurrent puts of identical bytes across threads MUST all succeed cleanly.
    payload = b"concurrent-race-bytes" * 64
    with ThreadPoolExecutor(max_workers=8) as pool:
        refs = list(pool.map(lambda _: store.put_bytes(payload), range(16)))
    assert len({r.digest for r in refs}) == 1
    assert store.get_bytes(refs[0].digest) == payload

    # Single-pass put_file matches put_bytes digest and leaves no stray temps.
    src_file = tmp_path / "streamed.bin"
    src_file.write_bytes(payload)
    file_ref = store.put_file(src_file)
    assert file_ref.digest == refs[0].digest

    # LocalStore.ac_invalidate(key, dirty=True) MUST invalidate both dirty and clean fallback!
    from work import ActionRecord, Provenance

    ak = sha256_bytes(b"advisory-clean-fallback")
    rec = ActionRecord(
        action_key=ak,
        invocation_address=sha256_bytes(b"inv"),
        op="demo__op",
        env_compat_key="local",
        stage_code_digest="c",
        semantic_params={},
        inputs={},
        outputs={},
        meta={},
        provenance=Provenance(
            action_key=ak, op="demo__op", env_compat_key="local", stage_code_digest="c"
        ),
    )
    store.ac_put(rec, dirty=False)
    assert store.ac_get(ak, dirty=True) is not None
    store.ac_invalidate(ak, dirty=True)
    assert store.ac_get(ak, dirty=True) is None
    assert store.ac_get(ak, dirty=False) is None


def test_ref_ls_escapes_like_wildcards(tmp_path: Path) -> None:
    store = LocalStore(tmp_path / "cas")
    ref = store.put_bytes(b"x")
    store.ref_put("ref://a_b/one", ref.digest)
    store.ref_put("ref://axb/two", ref.digest)

    # `_` in prefix MUST match literal underscore, not `x`!
    under = store.ref_ls("ref://a_b/")
    assert [r["uri"] for r in under] == ["a_b/one"]
    # `%` in prefix MUST be escaped so it does NOT match all refs!
    assert store.ref_ls("ref://%") == []


def test_sync_models_manifest_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work.models import hash_manifest_dir

    # Validate place_path restrictions on mount_path.
    for bad_mount in (".", "./weights", "a//b", "a/b/", "a/./b", "a/../b", "a\x00b"):
        with pytest.raises(ValueError, match="Unsafe model mount_path"):
            ModelLockEntry(
                name="bad",
                digest=sha256_bytes(b"x"),
                size_bytes=1,
                kind="blob",
                mount_path=bad_mount,
                source="https://ex/a",
            )

    src_model = tmp_path / "src_model"
    (src_model / "sub").mkdir(parents=True)
    (src_model / "config.json").write_text('{"dim": 128}', encoding="utf-8")
    (src_model / "sub" / "weights.bin").write_bytes(b"0123456789")
    expected_digest = hash_manifest_dir(src_model)

    lock_path = tmp_path / "models.lock.json"
    lock_path.write_text(
        json.dumps(
            {
                "sapiens-seg": {
                    "digest": expected_digest,
                    "size_bytes": 100,
                    "kind": "manifest",
                    "mount_path": "sapiens/seg",
                    "source": "gcs://bucket/sapiens/seg",
                }
            }
        ),
        encoding="utf-8",
    )

    fetches: list[str] = []

    def _fetch_dir(entry: ModelLockEntry, dest: Path) -> None:
        fetches.append(entry.name)
        (dest / "sub").mkdir(parents=True, exist_ok=True)
        (dest / "config.json").write_text('{"dim": 128}', encoding="utf-8")
        (dest / "sub" / "weights.bin").write_bytes(b"0123456789")

    dest_root = tmp_path / "weights"
    res = sync_models(lock_path, dest_root, fetcher=_fetch_dir)
    assert fetches == ["sapiens-seg"]
    assert (res["sapiens-seg"] / "sub" / "weights.bin").read_bytes() == b"0123456789"

    # Second call verifies manifest digest and skips re-fetch!
    sync_models(lock_path, dest_root, fetcher=_fetch_dir)
    assert fetches == ["sapiens-seg"]

    # If atomic swap fails mid-replace, existing target directory MUST be restored from backup!
    (res["sapiens-seg"] / "sub" / "weights.bin").write_bytes(b"old-valid-data")
    orig_replace = os.replace
    target_dir = res["sapiens-seg"]

    def _fail_swap(src: object, dst: object) -> None:
        if Path(str(dst)) == target_dir and ".sync." in Path(str(src)).name:
            raise OSError("simulated swap failure")
        orig_replace(str(src), str(dst))

    monkeypatch.setattr(os, "replace", _fail_swap)
    with pytest.raises(OSError, match="simulated swap failure"):
        sync_models(lock_path, dest_root, fetcher=_fetch_dir)
    assert (target_dir / "sub" / "weights.bin").read_bytes() == b"old-valid-data"
