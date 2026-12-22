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


def test_local_store_tiered_backing_dir_blobs_and_ac(tmp_path: Path) -> None:
    from work import ActionRecord, Dir, File, LocalInProcExecutor, Provenance, stage, use_executor

    @stage
    def make_bundle(inp: File[None]) -> Dir[None]:
        from work import output_dir

        out = output_dir()
        (out / "summary.txt").write_text(inp.path.read_text(encoding="utf-8") + ":done", "utf-8")
        return Dir.from_path(out, filename="bundle")

    shared = tmp_path / "gcs_shared"
    scratch1 = tmp_path / "nvme_1"
    scratch2 = tmp_path / "nvme_2"

    store1 = LocalStore(scratch1, backing_dir=shared, identity_hex="dev1")
    src = tmp_path / "raw.txt"
    src.write_text("frame-data", encoding="utf-8")

    # 1. Populate scratch1 with clean run -> mirrors blobs, manifest, and /ac/clean/<key>.json.
    ex1 = LocalInProcExecutor(store1, dirty=False)
    with use_executor(ex1):
        out1 = make_bundle.run(File.from_path(src))
    assert ex1.run_count_by_op[make_bundle.op] == 1
    assert out1.ref is not None
    assert list(shared.rglob("*.sqlite*")) == []  # ZERO SQLite files on backing_dir!
    clean_ac_files = list((shared / "ac" / "clean").glob("*.json"))
    assert len(clean_ac_files) == 1

    # 2. Fresh scratch2 backed by shared -> full /ac/clean/ HIT, hydrates blobs with SHA-256 check!
    store2 = LocalStore(scratch2, backing_dir=shared, identity_hex="dev2")
    assert store2.has_blob(out1.ref.digest)
    assert not store2.blob_path(out1.ref.digest).exists()  # Not hydrated locally yet.
    assert store2.blob_size(out1.ref.digest) > 0
    assert not store2.blob_path(out1.ref.digest).exists()  # blob_size does not force copy.

    ex2 = LocalInProcExecutor(store2, dirty=False)
    with use_executor(ex2):
        out2 = make_bundle.run(File.from_path(src))
    assert ex2.run_count_by_op.get(make_bundle.op, 0) == 0  # Full /ac/clean/ HIT!
    assert out2.ref == out1.ref

    # Materializing hydrates manifest + child blobs locally into scratch2!
    mat = out2.materialize(store2, tmp_path / "mat")
    assert (mat / "summary.txt").read_text(encoding="utf-8") == "frame-data:done"
    assert store2.blob_path(out1.ref.digest).is_file()

    # 3. Clean AC on backing_dir is write-once (never overwritten) and never deleted by invalidate!
    ak = sha256_bytes(b"write-once-clean-key")
    rec_a = ActionRecord(
        action_key=ak,
        invocation_address=sha256_bytes(b"inv-a"),
        op="demo__clean",
        env_compat_key="e",
        stage_code_digest="c",
        semantic_params={"v": 1},
        inputs={},
        outputs={},
        meta={"tag": "first"},
        provenance=Provenance(ak, "demo__clean", "e", "c"),
    )
    rec_b = ActionRecord(
        action_key=ak,
        invocation_address=sha256_bytes(b"inv-b"),
        op="demo__clean",
        env_compat_key="e",
        stage_code_digest="c",
        semantic_params={"v": 2},
        inputs={},
        outputs={},
        meta={"tag": "second"},
        provenance=Provenance(ak, "demo__clean", "e", "c"),
    )
    store1.ac_put(rec_a, dirty=False)
    store2.ac_put(rec_b, dirty=False)  # Write-once on shared: MUST NOT overwrite rec_a!
    store3 = LocalStore(tmp_path / "nvme_3", backing_dir=shared, identity_hex="dev3")
    got_clean = store3.ac_get(ak, dirty=False)
    assert got_clean is not None and got_clean.meta == {"tag": "first"}

    store3.ac_invalidate(ak, dirty=False)
    assert (shared / "ac" / "clean" / f"{ak[7:]}.json").is_file()

    # 4. Dirty AC on backing_dir DOES overwrite atomically and IS removed by dirty invalidate!
    dk = sha256_bytes(b"dirty-overwrite-key")
    drec_1 = ActionRecord(
        dk, sha256_bytes(b"d1"), "demo__dirty", "e", "c", {}, {}, {}, {"n": 1},
        Provenance(dk, "demo__dirty", "e", "c", dirty=True),
    )
    drec_2 = ActionRecord(
        dk, sha256_bytes(b"d2"), "demo__dirty", "e", "c", {}, {}, {}, {"n": 2},
        Provenance(dk, "demo__dirty", "e", "c", dirty=True),
    )
    store1.ac_put(drec_1, dirty=True)
    store1.ac_put(drec_2, dirty=True)
    fresh_dev1 = LocalStore(tmp_path / "nvme_dev1_b", backing_dir=shared, identity_hex="dev1")
    got_dirty = fresh_dev1.ac_get(dk, dirty=True)
    assert got_dirty is not None and got_dirty.meta == {"n": 2}
    fresh_dev1.ac_invalidate(dk, dirty=True)
    assert not (shared / "ac" / "dirty" / "dev1" / f"{dk[7:]}.json").exists()

    # 5. Corrupt blob on backing_dir MUST fail SHA-256 verification on hydration!
    bad_ref = store1.put_bytes(b"good-data")
    backing_blob = shared / "blobs" / "sha256" / bad_ref.digest[7:9] / bad_ref.digest[7:]
    assert not (backing_blob.stat().st_mode & stat.S_IWRITE)
    os.chmod(backing_blob, stat.S_IWRITE | stat.S_IREAD)
    backing_blob.write_bytes(b"corrupted-gcs-bytes")
    store4 = LocalStore(tmp_path / "nvme_4", backing_dir=shared)
    with pytest.raises(IntegrityError, match="Backing CAS blob corrupted"):
        store4.get_bytes(bad_ref.digest)
    assert not store4.blob_path(bad_ref.digest).exists()

    # 6. Strictly lazy hydration across 3 stages: Stage 1 & 2 HIT -> Stage 3 MISS hydrates ONLY
    #    Stage 2's output, NEVER copying Stage 1's large blob onto scratch!
    @stage
    def s1_ingest(inp: File[None]) -> File[None]:
        from work import output_dir

        p = output_dir() / "ingest.bin"
        p.write_bytes(inp.path.read_bytes() + b"\nINGEST-6GB")
        return File.from_path(p)

    @stage
    def s2_geom(ing: File[None]) -> File[None]:
        from work import output_dir

        p = output_dir() / "geom.bin"
        p.write_bytes(ing.path.read_bytes() + b"\nGEOM-50MB")
        return File.from_path(p)

    @stage
    def s3_bake(geom: File[None], *, quality: str = "fast") -> File[None]:
        from work import output_dir

        p = output_dir() / "baked.bin"
        p.write_bytes(geom.path.read_bytes() + f"\nBAKE:{quality}".encode())
        return File.from_path(p)

    lazy_shared = tmp_path / "lazy_gcs"
    st_a = LocalStore(tmp_path / "lazy_s1", backing_dir=lazy_shared)
    raw_in = tmp_path / "raw_video.bin"
    raw_in.write_bytes(b"raw\nbytes\x00\xff")
    with use_executor(LocalInProcExecutor(st_a, dirty=False)):
        o1 = s1_ingest.run(File.from_path(raw_in))
        o2 = s2_geom.run(o1)
        _ = s3_bake.run(o2, quality="fast")
    assert o1.ref is not None and o2.ref is not None
    # Verify binary fidelity (\n preserved without CRLF translation under O_BINARY!).
    backing_o1 = lazy_shared / "blobs" / "sha256" / o1.ref.digest[7:9] / o1.ref.digest[7:]
    assert backing_o1.read_bytes() == b"raw\nbytes\x00\xff\nINGEST-6GB"

    st_b = LocalStore(tmp_path / "lazy_s2", backing_dir=lazy_shared)
    ex_b = LocalInProcExecutor(st_b, dirty=False)
    with use_executor(ex_b):
        h1 = s1_ingest.run(File.from_path(raw_in))
        h2 = s2_geom.run(h1)
        h3 = s3_bake.run(h2, quality="ultra")
    assert ex_b.run_count_by_op.get(s1_ingest.op, 0) == 0
    assert ex_b.run_count_by_op.get(s2_geom.op, 0) == 0
    assert ex_b.run_count_by_op[s3_bake.op] == 1
    assert not st_b.blob_path(o1.ref.digest).exists()  # Stage 1 blob NEVER copied to scratch!
    assert st_b.blob_path(o2.ref.digest).is_file()  # Only Stage 2 blob hydrated for Stage 3!
    assert h3.ref is not None and st_b.get_bytes(h3.ref.digest).endswith(b"\nBAKE:ultra")

    # 7. Failed direct write-once cleans up partial file on backing_dir.
    from work.store import _mirror_file_write_once

    missing_target = lazy_shared / "blobs" / "sha256" / "ff" / ("f" * 64)
    with pytest.raises(FileNotFoundError):
        _mirror_file_write_once(tmp_path / "does_not_exist.bin", missing_target)
    assert not missing_target.exists()

    # 8. Async FIFO write-behind overlaps backing upload and guarantees durability on __exit__.
    async_shared = tmp_path / "async_gcs"
    with LocalStore(tmp_path / "async_s1", backing_dir=async_shared, async_backing=True) as st_bg:
        bg_ref = st_bg.put_bytes(b"async-payload-bytes")
        ak_bg = sha256_bytes(b"async-ak")
        st_bg.ac_put(
            ActionRecord(
                ak_bg, sha256_bytes(b"bg-inv"), "demo__bg", "e", "c", {}, {},
                {"out": {"address": bg_ref.digest, "size": bg_ref.size_bytes, "kind": "blob"}},
                {"ok": True}, Provenance(ak_bg, "demo__bg", "e", "c", wall_s=12.5),
            ),
            dirty=False,
        )
    st_check = LocalStore(tmp_path / "async_s2", backing_dir=async_shared)
    got_bg = st_check.ac_get(ak_bg, dirty=False)
    assert got_bg is not None and got_bg.provenance.wall_s == 12.5
    assert st_check.get_bytes(bg_ref.digest) == b"async-payload-bytes"


def test_ancestor_init_layout_warning(tmp_path: Path) -> None:
    from work import check_ancestor_inits, check_stage_layout

    # 1. Clean package with docstring + minimal re-exports -> ZERO warnings.
    clean_pkg = tmp_path / "clean_pkg"
    clean_pkg.mkdir()
    (clean_pkg / "__init__.py").write_text(
        '"""Package docstring."""\nfrom .step import run_step\n__all__ = ["run_step"]\n',
        encoding="utf-8",
    )
    clean_stage = clean_pkg / "step.py"
    clean_stage.write_text("def run_step() -> int:\n    return 1\n", encoding="utf-8")
    assert check_stage_layout({str(clean_stage): ["run_step"]}, {}) == []

    # 2. Ancestor __init__.py defining a helper function -> flags cache-leak warning!
    fn_pkg = tmp_path / "fn_pkg"
    sub = fn_pkg / "sub"
    sub.mkdir(parents=True)
    (fn_pkg / "__init__.py").write_text("def heavy_helper() -> int:\n    return 42\n", "utf-8")
    (sub / "__init__.py").write_text("", encoding="utf-8")
    fn_stage = sub / "worker_stage.py"
    fn_stage.write_text("def my_stage() -> int:\n    return 1\n", encoding="utf-8")
    warnings_fn = check_stage_layout({str(fn_stage): ["my_stage"]}, {})
    assert len(warnings_fn) == 1
    assert "fn_pkg/__init__.py" in warnings_fn[0] and "heavy_helper" in warnings_fn[0]

    # 3. Ancestor __init__.py with >15 executable lines -> flags cache-leak warning!
    big_pkg = tmp_path / "big_pkg"
    big_pkg.mkdir()
    (big_pkg / "__init__.py").write_text(
        "\n".join(f"CONST_{i} = {i}" for i in range(20)) + "\n", encoding="utf-8"
    )
    big_stage = big_pkg / "s.py"
    big_stage.write_text("def s() -> int:\n    return 1\n", encoding="utf-8")
    warnings_big = check_ancestor_inits({str(big_stage): ["s"]})
    assert len(warnings_big) == 1
    assert "20 executable lines" in warnings_big[0]


def test_sync_models_gcs_manifest_nesting_and_default_fetch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from work.models import hash_manifest_dir

    src_model = tmp_path / "src_da3"
    (src_model / "nested").mkdir(parents=True)
    (src_model / "config.json").write_text('{"arch": "da3"}', encoding="utf-8")
    (src_model / "nested" / "weights.safetensors").write_bytes(b"da3-weights")
    expected_digest = hash_manifest_dir(src_model)

    lock_path = tmp_path / "models.lock.json"
    lock_path.write_text(
        json.dumps(
            {
                "da3": {
                    "digest": expected_digest,
                    "size_bytes": 42,
                    "kind": "manifest",
                    "mount_path": "weights/da3",
                    "source": "gs://pose-bucket/weights/da3",
                }
            }
        ),
        encoding="utf-8",
    )

    # 1. Simulate real `gcloud storage cp -r` semantics: if `dest` already exists as a dir,
    #    gcloud nests `<dest>/da3/...`; if `dest` does NOT exist, gcloud creates `<dest>/...`.
    def _fake_gcloud(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        assert cmd[:4] == ["gcloud", "storage", "cp", "-r"]
        src_uri, dst = cmd[-2], Path(cmd[-1])
        assert not dst.exists(), "empty staging dir must be removed before gcloud storage cp -r"
        base = Path(src_uri.rstrip("/")).name
        out_root = (dst / base) if dst.exists() else dst
        (out_root / "nested").mkdir(parents=True, exist_ok=True)
        (out_root / "config.json").write_text('{"arch": "da3"}', encoding="utf-8")
        (out_root / "nested" / "weights.safetensors").write_bytes(b"da3-weights")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", _fake_gcloud)
    res1 = sync_models(lock_path, tmp_path / "dest_gcloud")
    assert (res1["da3"] / "nested" / "weights.safetensors").read_bytes() == b"da3-weights"
    assert not (res1["da3"] / "da3").exists()

    # 2. Defense-in-depth: even if a fetcher nests `<tmp>/da3/...` inside existing `tmp`,
    #    sync_models hoists `<tmp>/da3` cleanly and verifies its manifest digest!
    def _nesting_fetcher(entry: ModelLockEntry, dest: Path) -> None:
        base = Path(entry.source.rstrip("/")).name
        nested = dest / base
        (nested / "nested").mkdir(parents=True, exist_ok=True)
        (nested / "config.json").write_text('{"arch": "da3"}', encoding="utf-8")
        (nested / "nested" / "weights.safetensors").write_bytes(b"da3-weights")

    res2 = sync_models(lock_path, tmp_path / "dest_nested", fetcher=_nesting_fetcher)
    assert (res2["da3"] / "config.json").read_text(encoding="utf-8") == '{"arch": "da3"}'
    assert not (res2["da3"] / "da3").exists()

    # 3. Corrupt nested directory MUST still fail with IntegrityError!
    def _bad_nesting_fetcher(entry: ModelLockEntry, dest: Path) -> None:
        nested = dest / "da3"
        nested.mkdir(parents=True, exist_ok=True)
        (nested / "config.json").write_text('{"arch": "tampered"}', encoding="utf-8")

    with pytest.raises(IntegrityError):
        sync_models(lock_path, tmp_path / "dest_bad", fetcher=_bad_nesting_fetcher)
