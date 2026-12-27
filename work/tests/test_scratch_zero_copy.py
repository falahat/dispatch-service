"""Tests for zero-copy same-FS CAS commit and `/scratch` input-staging release."""

from __future__ import annotations

import errno
import functools
import json
import os
import shutil
import stat
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from work import (
    Dir,
    File,
    GcsCasClient,
    IntegrityError,
    LocalInProcExecutor,
    LocalStore,
    RunResult,
    RunSpec,
    execute_run_spec,
    output_dir,
    run_parallel,
    safe_rmtree,
    stage,
    use_executor,
)
from work.hashing import sha256_bytes, sha256_file


@dataclass(frozen=True)
class _DupOut:
    first: File[None]
    second: File[None]


def _dir_tree_bytes(root: Path) -> int:
    """Return total unique-inode regular-file bytes under `root`."""
    if not root.exists():
        return 0
    seen_inodes: set[tuple[int, int]] = set()
    total = 0
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            st = p.lstat()
        except FileNotFoundError:
            continue
        key = (st.st_dev, st.st_ino)
        if key not in seen_inodes:
            seen_inodes.add(key)
            total += st.st_size
    return total


def test_put_file_and_put_dir_zero_copy_same_fs_invariants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for max_bytes in (None, 1024 * 1024):
        tag = "capped" if max_bytes is not None else "uncapped"
        backing = tmp_path / f"back_{tag}" if max_bytes is not None else None
        with LocalStore(
            tmp_path / f"cas_{tag}", backing_dir=backing, max_local_bytes=max_bytes
        ) as store:
            copy_calls = 0
            orig_copy = store._copy_file_to_blob

            def _spy_copy(
                src_p: Path,
                _orig: Callable[[Path], tuple[str, int, Path]] = orig_copy,
            ) -> tuple[str, int, Path]:
                nonlocal copy_calls
                copy_calls += 1
                return _orig(src_p)

            monkeypatch.setattr(store, "_copy_file_to_blob", _spy_copy)

            # 1. Single-link regular file on same FS -> zero-copy rename, same inode, 0o444!
            payload = b"zero-copy-payload-" * 2048
            src = tmp_path / f"src_{tag}.bin"
            src.write_bytes(payload)
            orig_ino = src.lstat().st_ino

            ref = store.put_file(src, consume_src=True)
            assert copy_calls == 0
            assert not src.exists()
            assert ref.digest == sha256_bytes(payload)
            assert ref.size_bytes == len(payload)
            blob_p = store.blob_path(ref.digest)
            st_blob = blob_p.lstat()
            assert st_blob.st_ino == orig_ino
            assert st_blob.st_nlink == 1
            assert not (st_blob.st_mode & stat.S_IWRITE)
            assert store.get_bytes(ref.digest) == payload

            # 2. Duplicate commit with consume_src=True -> unlinks src, 0 copies, CAS intact!
            dup_src = tmp_path / f"dup_{tag}.bin"
            dup_src.write_bytes(payload)
            ref_dup = store.put_file(dup_src, consume_src=True)
            assert copy_calls == 0
            assert ref_dup == ref
            assert not dup_src.exists()
            assert blob_p.is_file() and not (blob_p.stat().st_mode & stat.S_IWRITE)

            # 3. Passing the CAS blob itself with consume_src=True MUST NEVER delete CAS blob!
            ref_self = store.put_file(blob_p, consume_src=True)
            assert ref_self == ref
            assert blob_p.is_file() and store.get_bytes(ref.digest) == payload

            # 4. Multi-hardlink file (st_nlink > 1) MUST fall back to copy & keep external intact!
            hl_a = tmp_path / f"hl_a_{tag}.bin"
            hl_b = tmp_path / f"hl_b_{tag}.bin"
            hl_payload = b"external-hardlinked-data-" * 64
            hl_a.write_bytes(hl_payload)
            os.link(hl_a, hl_b)
            assert hl_a.lstat().st_nlink == 2
            ref_hl = store.put_file(hl_a, consume_src=True)
            assert copy_calls == 1
            assert ref_hl.digest == sha256_bytes(hl_payload)
            assert hl_a.is_file() and hl_b.is_file()
            assert bool(hl_b.stat().st_mode & stat.S_IWRITE)
            # Mutating external hardlink MUST NOT corrupt immutable CAS blob!
            hl_b.write_bytes(b"mutated-after-commit")
            assert store.get_bytes(ref_hl.digest) == hl_payload

            # 5. Default consume_src=False preserves user file untouched!
            keep_src = tmp_path / f"keep_{tag}.bin"
            keep_src.write_bytes(b"keep-me-intact")
            ref_keep = store.put_file(keep_src)
            assert ref_keep.digest == sha256_bytes(b"keep-me-intact")
            assert keep_src.is_file() and bool(keep_src.stat().st_mode & stat.S_IWRITE)

            # 6. put_dir(..., consume_src=True) commits every child file zero-copy!
            copy_before_dir = copy_calls
            src_dir = tmp_path / f"dir_{tag}"
            (src_dir / "nested").mkdir(parents=True)
            f1 = src_dir / "a.bin"
            f2 = src_dir / "nested" / "b.bin"
            f1.write_bytes(b"dir-child-a-" * 128)
            f2.write_bytes(b"dir-child-b-" * 128)
            ino1, ino2 = f1.lstat().st_ino, f2.lstat().st_ino
            d_ref = store.put_dir(src_dir, consume_src=True)
            assert copy_calls == copy_before_dir
            assert d_ref.kind == "manifest" and d_ref.file_count == 2
            assert not f1.exists() and not f2.exists()
            b1 = store.blob_path(sha256_bytes(b"dir-child-a-" * 128))
            b2 = store.blob_path(sha256_bytes(b"dir-child-b-" * 128))
            assert b1.lstat().st_ino == ino1 and b2.lstat().st_ino == ino2
            assert not (b1.stat().st_mode & stat.S_IWRITE)
            assert not (b2.stat().st_mode & stat.S_IWRITE)


def test_put_file_zero_copy_exdev_fallback_and_cross_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rename_attr = "rename" if os.name == "nt" else "replace"
    orig_rename = getattr(os, rename_attr)

    for max_bytes in (None, 1024 * 1024):
        tag = "capped" if max_bytes is not None else "uncapped"
        backing = tmp_path / f"exdev_back_{tag}" if max_bytes is not None else None
        with LocalStore(
            tmp_path / f"exdev_cas_{tag}", backing_dir=backing, max_local_bytes=max_bytes
        ) as store:
            src = tmp_path / f"exdev_src_{tag}.bin"
            payload = b"exdev-fallback-bytes-" * 512
            src.write_bytes(payload)

            def _fail_exdev_on_src(s: Any, d: Any, _src: Path = src) -> None:
                if Path(str(s)) == _src:
                    raise OSError(errno.EXDEV, "Cross-device link")
                orig_rename(s, d)

            monkeypatch.setattr(os, rename_attr, _fail_exdev_on_src)
            ref = store.put_file(src, consume_src=True)
            monkeypatch.undo()

            assert ref.digest == sha256_bytes(payload)
            assert ref.size_bytes == len(payload)
            assert not src.exists()
            blob_p = store.blob_path(ref.digest)
            assert blob_p.is_file() and not (blob_p.stat().st_mode & stat.S_IWRITE)
            assert store.get_bytes(ref.digest) == payload
            assert not list(store.blobs_dir.glob(".put.*"))

    # Symlink guard: _owned_local_path & _can_consume_same_fs reject symlinks unconditionally!
    from work.stage import _owned_local_path

    owned_dir = tmp_path / "owned_sym"
    owned_dir.mkdir()
    sym_file = owned_dir / "link.bin"
    sym_file.write_bytes(b"sym-target-bytes")
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self == sym_file else orig_is_symlink(self),
    )
    assert _owned_local_path(sym_file, owned_dir.resolve(), allow_equal=False) is None
    monkeypatch.undo()

    with LocalStore(tmp_path / "sym_cas") as sym_store:
        orig_lstat = Path.lstat

        def _fake_symlink_lstat(self: Path) -> os.stat_result:
            st = orig_lstat(self)
            if self == sym_file:
                return os.stat_result(
                    (
                        stat.S_IFLNK | 0o777,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        monkeypatch.setattr(Path, "lstat", _fake_symlink_lstat)
        assert sym_store._can_consume_same_fs(sym_file) is False
        monkeypatch.undo()
        # Direct consume_src=True on a simulated symlink falls back to copy without unlinking!
        monkeypatch.setattr(Path, "lstat", _fake_symlink_lstat)
        sym_ref = sym_store.put_file(sym_file, consume_src=True)
        monkeypatch.undo()
        assert sym_ref.digest == sha256_bytes(b"sym-target-bytes")
        assert sym_file.is_file() and bool(sym_file.stat().st_mode & stat.S_IWRITE)


def test_executor_zero_copy_duplicates_overlaps_passthrough_and_external(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    written_inos: list[int] = []

    @stage(register=False)
    def single_out(inp: File[None]) -> File[None]:
        p = output_dir() / "result.bin"
        p.write_bytes(inp.path.read_bytes() + b":single")
        written_inos.append(p.lstat().st_ino)
        return File.from_path(p)

    @stage(register=False)
    def dup_out(inp: File[None]) -> _DupOut:
        p = output_dir() / "shared.bin"
        p.write_bytes(inp.path.read_bytes() + b":dup")
        written_inos.append(p.lstat().st_ino)
        return _DupOut(first=File.from_path(p), second=File.from_path(p))

    @stage(register=False)
    def dup_tuple_out(inp: File[None]) -> tuple[File[None], File[None]]:
        p = output_dir() / "shared_tup.bin"
        p.write_bytes(inp.path.read_bytes() + b":tup")
        written_inos.append(p.lstat().st_ino)
        return File.from_path(p), File.from_path(p)

    @stage(register=False)
    def overlap_out(inp: File[None]) -> tuple[File[None], Dir[None]]:
        out = output_dir()
        f = out / "child.bin"
        f.write_bytes(inp.path.read_bytes() + b":child")
        (out / "other.bin").write_bytes(b"other")
        return File.from_path(f), Dir.from_path(out, filename="bundle")

    @stage(register=False)
    def passthrough_handle(inp: File[None]) -> File[None]:
        return inp

    @stage(register=False)
    def passthrough_unpersisted_path(inp: File[None]) -> File[None]:
        return File.from_path(inp.path)

    @stage(register=False)
    def passthrough_dir_subfile(d: Dir[None]) -> File[None]:
        return File.from_path(d / "item.bin")

    ext_file = tmp_path / "external_user_file.bin"
    ext_file.write_bytes(b"do-not-move-user-file")

    @stage(register=False)
    def return_external() -> File[None]:
        return File.from_path(ext_file)

    raw_in = tmp_path / "raw_in.bin"
    raw_in.write_bytes(b"seed-input")
    raw_dir = tmp_path / "raw_dir"
    raw_dir.mkdir()
    (raw_dir / "item.bin").write_bytes(b"dir-item-bytes")

    with LocalStore(tmp_path / "cas") as store:
        copy_calls = 0
        orig_copy = store._copy_file_to_blob

        def _spy_copy(src_p: Path) -> tuple[str, int, Path]:
            nonlocal copy_calls
            copy_calls += 1
            return orig_copy(src_p)

        monkeypatch.setattr(store, "_copy_file_to_blob", _spy_copy)
        ex = LocalInProcExecutor(store, dirty=True)

        in_handle: File[None] = File(store.put_file(raw_in), raw_in.name)
        dir_handle: Dir[None] = Dir(store.put_dir(raw_dir), raw_dir.name)
        copy_calls = 0

        with use_executor(ex):
            # 1. Single output stage -> zero-copy rename (0 copies, same inode, read-only!).
            r_single = single_out.run(in_handle)
            assert copy_calls == 0
            assert r_single.ref is not None
            b_single = store.blob_path(r_single.ref.digest)
            assert b_single.lstat().st_ino == written_inos[-1]
            assert b_single.lstat().st_nlink == 1
            assert not (b_single.stat().st_mode & stat.S_IWRITE)
            assert store.get_bytes(r_single.ref.digest) == b"seed-input:single"

            # 2. Same output path returned twice (dataclass & tuple) -> 0 copies, identical refs!
            r_dup = dup_out.run(in_handle)
            assert copy_calls == 0
            assert r_dup.first.ref is not None and r_dup.first.ref == r_dup.second.ref
            b_dup = store.blob_path(r_dup.first.ref.digest)
            assert b_dup.lstat().st_ino == written_inos[-1]
            assert not (b_dup.stat().st_mode & stat.S_IWRITE)
            assert store.get_bytes(r_dup.first.ref.digest) == b"seed-input:dup"

            r_tup0, r_tup1 = dup_tuple_out.run(in_handle)
            assert copy_calls == 0
            assert r_tup0.ref is not None and r_tup0.ref == r_tup1.ref
            b_tup = store.blob_path(r_tup0.ref.digest)
            assert b_tup.lstat().st_ino == written_inos[-1]
            assert not (b_tup.stat().st_mode & stat.S_IWRITE)
            assert store.get_bytes(r_tup0.ref.digest) == b"seed-input:tup"

            # 3. Overlapping (File(out/child.bin), Dir(out)) -> safe fallback, manifest intact!
            r_file, r_dir = overlap_out.run(in_handle)
            assert r_file.ref is not None and r_dir.ref is not None
            assert store.get_bytes(r_file.ref.digest) == b"seed-input:child"
            mat_dir = r_dir.materialize(store, tmp_path / "mat_overlap")
            assert (mat_dir / "child.bin").read_bytes() == b"seed-input:child"
            assert (mat_dir / "other.bin").read_bytes() == b"other"

            # 4. Pass-through stages (persisted ref AND unpersisted work_dir/inputs paths)!
            r_pt1 = passthrough_handle.run(in_handle)
            assert r_pt1.ref == in_handle.ref

            assert in_handle.ref is not None
            r_pt2 = passthrough_unpersisted_path.run(in_handle)
            assert r_pt2.ref is not None and r_pt2.ref.digest == in_handle.ref.digest

            r_pt3 = passthrough_dir_subfile.run(dir_handle)
            assert r_pt3.ref is not None
            assert store.get_bytes(r_pt3.ref.digest) == b"dir-item-bytes"

            # 5. External file outside work_dir/outputs MUST remain untouched & writable!
            r_ext = return_external.run()
            assert r_ext.ref is not None
            assert store.get_bytes(r_ext.ref.digest) == b"do-not-move-user-file"
            assert ext_file.is_file() and bool(ext_file.stat().st_mode & stat.S_IWRITE)


def test_release_mirrored_blobs_safety_and_reader_pin_without_max_local_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import store as store_mod

    # 1. backing_dir=None -> never deletes local blobs!
    with LocalStore(tmp_path / "local_only") as st_local:
        ref_loc = st_local.put_bytes(b"local-only-bytes")
        assert st_local.release_mirrored_blobs([ref_loc.digest]) == 0
        assert st_local.blob_path(ref_loc.digest).is_file()

    # 2. Un-mirrored local blob (not on backing_dir) -> never deleted!
    cas_dir = tmp_path / "cas_safety"
    back_dir = tmp_path / "back_safety"
    with LocalStore(cas_dir) as seed_unmirrored:
        ref_unm = seed_unmirrored.put_bytes(b"U" * 128)

    with LocalStore(cas_dir, backing_dir=back_dir, async_backing=False) as st:
        ref_mir = st.put_bytes(b"M" * 256)
        assert st.release_mirrored_blobs([ref_unm.digest]) == 0
        assert st.blob_path(ref_unm.digest).is_file()

        # 3. Reader-pinned blob is PROTECTED even when max_local_bytes=None!
        with st.pin_blob(ref_mir.digest) as pinned_p:
            assert st.release_mirrored_blobs([ref_mir.digest]) == 0
            assert pinned_p.is_file() and pinned_p.read_bytes() == b"M" * 256

        # Once unpinned, verified-mirrored blob IS released and transparently re-hydrates!
        assert st.release_mirrored_blobs([ref_mir.digest]) == 256
        assert not st.blob_path(ref_mir.digest).exists()
        assert st.has_blob(ref_mir.digest)
        assert st.get_bytes(ref_mir.digest) == b"M" * 256
        assert st.blob_path(ref_mir.digest).is_file()

    # 4. Pending async mirror is NEVER evicted before mirror completes!
    mirror_started = threading.Event()
    allow_finish = threading.Event()
    orig_mirror = store_mod._mirror_file_write_once

    def _slow_mirror(src: Path, target: Path) -> bool:
        mirror_started.set()
        assert allow_finish.wait(timeout=5.0)
        return orig_mirror(src, target)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _slow_mirror)
    with LocalStore(
        tmp_path / "cas_async_rel", backing_dir=tmp_path / "back_async_rel", async_backing=True
    ) as st_async:
        ref_pend = st_async.put_bytes(b"P" * 128)
        assert mirror_started.wait(timeout=5.0)
        assert st_async.release_mirrored_blobs([ref_pend.digest]) == 0
        assert st_async.blob_path(ref_pend.digest).is_file()
        allow_finish.set()
        st_async.flush()
        assert st_async.release_mirrored_blobs([ref_pend.digest]) == 128
        assert not st_async.blob_path(ref_pend.digest).exists()
        assert st_async.get_bytes(ref_pend.digest) == b"P" * 128


def test_executor_frees_inputs_and_cloudrun_exec_spec_releases_backed_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_src = tmp_path / "app_src"
    pkg = app_src / "scratchpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ops.py").write_text(
        "from work import Dir, File, output_dir, stage\n"
        "@stage(register=False)\n"
        "def combine(blob_in: File[None], dir_in: Dir[None]) -> File[None]:\n"
        "    out = output_dir() / 'combined.bin'\n"
        "    data = blob_in.path.read_bytes() + (dir_in / 'part.bin').read_bytes()\n"
        "    out.write_bytes(data + b':combined')\n"
        "    return File.from_path(out)\n"
        "@stage(register=False)\n"
        "def passthrough(blob_in: File[None]) -> File[None]:\n"
        "    return blob_in\n",
        encoding="utf-8",
    )

    backing = tmp_path / "gcs_cas"
    scratch = tmp_path / "scratch"
    cas_dir = scratch / "cas"
    tmp_dir = scratch / "tmp"
    tmp_dir.mkdir(parents=True)

    # Seed large-ish File + Dir inputs on backing_dir ONLY (simulating hydrated Cloud Run inputs).
    blob_payload = b"I" * (256 * 1024)
    part_payload = b"G" * (256 * 1024)
    with LocalStore(tmp_path / "seed_cas", backing_dir=backing) as seed_store:
        blob_ref = seed_store.put_bytes(blob_payload)
        seed_dir = tmp_path / "seed_dir"
        seed_dir.mkdir()
        (seed_dir / "part.bin").write_bytes(part_payload)
        dir_ref = seed_store.put_dir(seed_dir)
    part_digest = sha256_bytes(part_payload)

    # Observe scratch state RIGHT WHEN put_file is entered during serialize_stage_output!
    observed: dict[str, Any] = {}
    orig_put_file = LocalStore.put_file
    copy_calls = 0
    orig_copy_fn = LocalStore._copy_file_to_blob

    def _spy_put_file(
        self: LocalStore, src: Path, *, media_type: str = "application/octet-stream",
        consume_src: bool = False,
    ) -> Any:
        if Path(src).name == "combined.bin":
            work_dir = Path(src).parent.parent
            observed["consume_src"] = consume_src
            observed["inputs_dir_exists"] = (work_dir / "inputs").exists()
            observed["blob_in_local"] = self.blob_path(blob_ref.digest).exists()
            observed["dir_manifest_local"] = self.blob_path(dir_ref.digest).exists()
            observed["dir_part_local"] = self.blob_path(part_digest).exists()
            observed["scratch_bytes_at_commit"] = _dir_tree_bytes(scratch)
        return orig_put_file(self, src, media_type=media_type, consume_src=consume_src)

    def _spy_copy(self: LocalStore, src_p: Path) -> tuple[str, int, Path]:
        nonlocal copy_calls
        if src_p.name == "combined.bin":
            copy_calls += 1
        return orig_copy_fn(self, src_p)

    monkeypatch.setattr(LocalStore, "put_file", _spy_put_file)
    monkeypatch.setattr(LocalStore, "_copy_file_to_blob", _spy_copy)
    monkeypatch.setenv("TMPDIR", str(tmp_dir))
    monkeypatch.setenv("TEMP", str(tmp_dir))
    monkeypatch.setenv("TMP", str(tmp_dir))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_dir))

    spec_path = backing / "runs" / "run001" / "request.json"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec = RunSpec(
        run_id="run001",
        target_ref="scratchpkg.ops:combine",
        inputs={
            "blob_in": {
                "__work_type__": "handle",
                "kind": "file",
                "ref": blob_ref.to_dict(),
                "filename": "blob_in.bin",
                "meta": None,
            },
            "dir_in": {
                "__work_type__": "handle",
                "kind": "dir",
                "ref": dir_ref.to_dict(),
                "filename": "dir_in",
                "meta": None,
            },
        },
        params={},
        dirty=False,
    )
    spec_path.write_text(json.dumps(spec.to_dict()), encoding="utf-8")

    res = execute_run_spec(spec_path, cas_dir=cas_dir, backing_dir=backing, app_src=app_src)
    assert res.status == "succeeded"
    assert len(res.outputs) == 1
    expected_out = blob_payload + part_payload + b":combined"
    assert res.outputs[0].ref.digest == sha256_bytes(expected_out)

    # Verify ALL staging optimizations fired BEFORE put_file committed combined.bin!
    assert observed["consume_src"] is True
    assert observed["inputs_dir_exists"] is False
    assert observed["blob_in_local"] is False
    assert observed["dir_manifest_local"] is False
    assert observed["dir_part_local"] is False
    # Only the output file (~512 KiB) + tiny SQLite/invocation metadata remain on /scratch at commit
    # (NOT the 512 KiB of backed inputs and NOT a second 512 KiB .put.* copy)!
    assert observed["scratch_bytes_at_commit"] < len(expected_out) + 128 * 1024
    assert copy_calls == 0

    # Backing store still holds inputs AND newly mirrored output with bit-exact integrity!
    with LocalStore(tmp_path / "verify_cas", backing_dir=backing) as verify_store:
        assert verify_store.get_bytes(blob_ref.digest) == blob_payload
        assert verify_store.get_bytes(part_digest) == part_payload
        assert verify_store.get_bytes(res.outputs[0].ref.digest) == expected_out

    # Pass-through stage in execute_run_spec keeps its returned output valid!
    spec_pt = backing / "runs" / "run002" / "request.json"
    spec_pt.parent.mkdir(parents=True, exist_ok=True)
    spec_pt.write_text(
        json.dumps(
            RunSpec(
                run_id="run002",
                target_ref="scratchpkg.ops:passthrough",
                inputs={
                    "blob_in": {
                        "__work_type__": "handle",
                        "kind": "file",
                        "ref": blob_ref.to_dict(),
                        "filename": "blob_in.bin",
                        "meta": None,
                    }
                },
                params={},
                dirty=False,
            ).to_dict()
        ),
        encoding="utf-8",
    )
    res_pt = execute_run_spec(spec_pt, cas_dir=cas_dir, backing_dir=backing, app_src=app_src)
    assert res_pt.status == "succeeded"
    assert res_pt.outputs[0].ref.digest == blob_ref.digest
    res_json = RunResult.from_dict(
        json.loads((backing / "runs" / "run002" / "result.json").read_text(encoding="utf-8"))
    )
    assert res_json.status == "succeeded"


def test_executor_with_tight_max_local_bytes_lru_evicts_inputs_and_zero_copies_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    @stage(register=False)
    def grow(inp: File[None]) -> File[None]:
        p = output_dir() / "grown.bin"
        p.write_bytes(inp.path.read_bytes() + b"X" * 1024)
        return File.from_path(p)

    backing = tmp_path / "tight_back"
    in_bytes = b"A" * (64 * 1024)
    with LocalStore(tmp_path / "seed_tight", backing_dir=backing) as seed_st:
        in_ref = seed_st.put_bytes(in_bytes)

    # Cap fits ONE blob (~65 KiB + tiny invocation/meta) but NOT both input + output (~130 KiB)!
    cap_bytes = 80 * 1024
    with LocalStore(
        tmp_path / "tight_cas", backing_dir=backing, async_backing=True, max_local_bytes=cap_bytes
    ) as st:
        copy_calls = 0
        orig_copy = st._copy_file_to_blob

        def _spy_copy(src_p: Path) -> tuple[str, int, Path]:
            nonlocal copy_calls
            copy_calls += 1
            return orig_copy(src_p)

        monkeypatch.setattr(st, "_copy_file_to_blob", _spy_copy)
        ex = LocalInProcExecutor(st, dirty=False)
        with use_executor(ex):
            out = grow.run(File(in_ref, "in.bin"))
        st.flush()
        assert copy_calls == 0
        assert out.ref is not None
        assert st.get_bytes(out.ref.digest) == in_bytes + b"X" * 1024
        assert sum(e.size_bytes for e in st._iter_local_blobs()) <= cap_bytes


def test_gcs_download_to_local_store_zero_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _FsTransport:
        def __init__(self, root: Path) -> None:
            self.root = root

        def _p(self, bucket: str, obj: str) -> Path:
            return self.root / bucket / Path(*obj.strip("/").split("/"))

        def exists(self, bucket: str, obj: str) -> bool:
            return self._p(bucket, obj).is_file()

        def read_bytes(self, bucket: str, obj: str) -> bytes | None:
            p = self._p(bucket, obj)
            return p.read_bytes() if p.is_file() else None

        def write_bytes(
            self, bucket: str, obj: str, data: bytes, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, obj)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return True

        def upload_file(
            self, src: Path, bucket: str, obj: str, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, obj)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, p)
            return True

        def download_file(self, bucket: str, obj: str, dest: Path) -> None:
            p = self._p(bucket, obj)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)

        def list_objects(self, bucket: str, prefix: str) -> list[str]:
            return []

    cas = GcsCasClient("bkt", "staging/cas", transport=_FsTransport(tmp_path / "gcs"))
    blob_ref = cas.put_bytes(b"gcs-blob-" * 1024)
    src_d = tmp_path / "gcs_dir_src"
    src_d.mkdir()
    (src_d / "one.bin").write_bytes(b"child-one-" * 512)
    (src_d / "two.bin").write_bytes(b"child-two-" * 512)
    dir_ref = cas.put_dir(src_d)

    with LocalStore(tmp_path / "pull_cas") as lstore:
        copy_calls = 0
        orig_copy = lstore._copy_file_to_blob

        def _spy_copy(src_p: Path) -> tuple[str, int, Path]:
            nonlocal copy_calls
            copy_calls += 1
            return orig_copy(src_p)

        monkeypatch.setattr(lstore, "_copy_file_to_blob", _spy_copy)
        cas.download_to_local_store(blob_ref, lstore)
        cas.download_to_local_store(dir_ref, lstore)
        assert copy_calls == 0
        assert lstore.get_bytes(blob_ref.digest) == b"gcs-blob-" * 1024
        b_p = lstore.blob_path(blob_ref.digest)
        assert not (b_p.stat().st_mode & stat.S_IWRITE)
        mat = lstore.materialize_dir(dir_ref, tmp_path / "pull_mat")
        assert (mat / "one.bin").read_bytes() == b"child-one-" * 512
        assert (mat / "two.bin").read_bytes() == b"child-two-" * 512
        safe_rmtree(mat)


def test_parallel_put_file_consume_src_same_digest_and_chmod_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"parallel-same-digest-" * 4096
    expected_digest = sha256_bytes(payload)

    # 1. Parallel threads calling put_file(..., consume_src=True) with identical content digest
    #    (both uncapped and capped + async_backing) -> bit-exact 0o444 blob, zero races/crashes!
    for idx, (max_b, async_b) in enumerate(((None, False), (512 * 1024, True))):
        backing = tmp_path / f"par_back_{idx}" if max_b is not None else None
        with LocalStore(
            tmp_path / f"par_cas_{idx}",
            backing_dir=backing,
            async_backing=async_b,
            max_local_bytes=max_b,
        ) as st:
            n_threads = 8
            srcs: list[Path] = []
            for t_i in range(n_threads):
                p = tmp_path / f"par_{idx}_{t_i}.bin"
                p.write_bytes(payload)
                srcs.append(p)
            barrier = threading.Barrier(n_threads, timeout=5.0)

            def _put_one(
                src_p: Path,
                _st: LocalStore = st,
                _bar: threading.Barrier = barrier,
            ) -> str:
                _bar.wait()
                return _st.put_file(src_p, consume_src=True).digest

            digests = run_parallel(
                *[functools.partial(_put_one, p) for p in srcs],
                max_workers=n_threads,
            )
            st.flush()
            assert digests == (expected_digest,) * n_threads
            for p in srcs:
                assert not p.exists()
            blob_p = st.blob_path(expected_digest)
            assert blob_p.is_file()
            assert blob_p.lstat().st_nlink == 1
            assert not (blob_p.stat().st_mode & stat.S_IWRITE)
            assert st.get_bytes(expected_digest) == payload

    # 2. os.chmod failure (PermissionError / ENOTSUP) inside _try_commit_consumed falls back
    #    cleanly to copy; re-raise on corrupt existing target restores orig_mode on src_p!
    orig_chmod = os.chmod
    with LocalStore(tmp_path / "chmod_fb_cas") as st_fb:
        for err_idx, chmod_exc in enumerate(
            (PermissionError(errno.EACCES, "denied"), OSError(errno.ENOTSUP, "unsupported"))
        ):
            src_c = tmp_path / f"chmod_src_{err_idx}.bin"
            data_c = f"chmod-fallback-{err_idx}".encode() * 64
            src_c.write_bytes(data_c)

            def _fail_chmod_on_src(
                path: Any,
                mode: int,
                _src: Path = src_c,
                _exc: OSError = chmod_exc,
            ) -> None:
                if Path(str(path)) == _src and mode == 0o444:
                    raise _exc
                orig_chmod(path, mode)

            monkeypatch.setattr(os, "chmod", _fail_chmod_on_src)
            ref_c = st_fb.put_file(src_c, consume_src=True)
            monkeypatch.undo()
            assert ref_c.digest == sha256_bytes(data_c)
            assert not src_c.exists()
            assert st_fb.get_bytes(ref_c.digest) == data_c

        # Corrupt existing target + rename failure -> re-raises AND restores writable mode on src!
        bad_payload = b"corrupt-target-race-bytes"
        bad_digest = sha256_bytes(bad_payload)
        corrupt_target = st_fb.blob_path(bad_digest)
        corrupt_target.parent.mkdir(parents=True, exist_ok=True)
        corrupt_target.write_bytes(b"TAMPERED-EXISTING-TARGET!")
        os.chmod(corrupt_target, 0o444)
        src_corrupt = tmp_path / "src_corrupt_race.bin"
        src_corrupt.write_bytes(bad_payload)
        rename_attr = "rename" if os.name == "nt" else "replace"
        orig_ren = getattr(os, rename_attr)

        def _force_exists(s: Any, d: Any) -> None:
            if Path(str(s)) == src_corrupt:
                raise FileExistsError(errno.EEXIST, "target exists")
            orig_ren(s, d)

        monkeypatch.setattr(os, rename_attr, _force_exists)
        with pytest.raises(FileExistsError):
            st_fb._try_commit_consumed(src_corrupt, corrupt_target, bad_digest, len(bad_payload))
        monkeypatch.undo()
        assert src_corrupt.is_file()
        assert bool(src_corrupt.stat().st_mode & stat.S_IWRITE)


def test_run_parallel_release_backed_inputs_and_unlink_force_preserves_readonly_hardlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import store as store_mod

    # 1. _unlink_force tries direct unlink BEFORE chmod, so when direct unlink succeeds (POSIX
    #    and writable Windows files), os.chmod is NEVER called (preserving 0o444 on hardlinks)!
    probe_a = tmp_path / "hl_probe_a.bin"
    probe_b = tmp_path / "hl_probe_b.bin"
    probe_a.write_bytes(b"readonly-hardlink-invariant")
    os.link(probe_a, probe_b)

    chmod_calls: list[Path] = []
    orig_chmod = os.chmod

    def _spy_chmod(path: Any, mode: int) -> None:
        chmod_calls.append(Path(str(path)))
        orig_chmod(path, mode)

    monkeypatch.setattr(os, "chmod", _spy_chmod)
    if os.name != "nt":
        orig_chmod(probe_a, 0o444)
        store_mod._unlink_force(probe_a)
        assert chmod_calls == []
        assert not probe_a.exists()
        assert probe_b.is_file() and not (probe_b.stat().st_mode & stat.S_IWRITE)
    else:
        # On Windows, writable direct unlink succeeds with 0 chmod calls; read-only falls back
        # to chmod ONLY after PermissionError on unlink!
        store_mod._unlink_force(probe_a)
        assert chmod_calls == []
        assert not probe_a.exists()
        orig_chmod(probe_b, 0o444)
        store_mod._unlink_force(probe_b)
        assert chmod_calls == [probe_b]
        assert not probe_b.exists()
    monkeypatch.undo()

    # 2. run_parallel with release_backed_inputs=True sharing File + Dir inputs across threads:
    #    zero PermissionError / FileNotFoundError races across repeated concurrent rounds!
    @stage(register=False)
    def par_worker(blob_in: File[None], dir_in: Dir[None], tag: int) -> File[None]:
        out = output_dir() / f"out_{tag}.bin"
        body = blob_in.path.read_bytes() + (dir_in / "chunk.bin").read_bytes()
        out.write_bytes(body + f":{tag}".encode())
        return File.from_path(out)

    backing = tmp_path / "par_exec_back"
    blob_data = b"F" * (64 * 1024)
    dir_data = b"D" * (64 * 1024)
    with LocalStore(tmp_path / "par_exec_seed", backing_dir=backing) as seed_st:
        b_ref = seed_st.put_bytes(blob_data)
        d_src = tmp_path / "par_dir_src"
        d_src.mkdir()
        (d_src / "chunk.bin").write_bytes(dir_data)
        d_ref = seed_st.put_dir(d_src)

    b_handle: File[None] = File(b_ref, "shared.bin")
    d_handle: Dir[None] = Dir(d_ref, "shared_dir")

    with LocalStore(
        tmp_path / "par_exec_cas", backing_dir=backing, async_backing=True
    ) as st_par:
        ex = LocalInProcExecutor(
            st_par,
            dirty=False,
            project_roots=[tmp_path],
            release_backed_inputs=True,
        )
        with use_executor(ex):
            for round_idx in range(3):
                base = round_idx * 4
                outs = run_parallel(
                    functools.partial(par_worker.run, b_handle, d_handle, base),
                    functools.partial(par_worker.run, b_handle, d_handle, base + 1),
                    functools.partial(par_worker.run, b_handle, d_handle, base + 2),
                    functools.partial(par_worker.run, b_handle, d_handle, base + 3),
                )
                for offset, out_h in enumerate(outs):
                    assert out_h.ref is not None
                    expected = blob_data + dir_data + f":{base + offset}".encode()
                    assert out_h.ref.digest == sha256_bytes(expected)
        st_par.flush()
        # Verify read_local_bytes_if_present pins cleanly & never hydrates missing blobs!
        st_par.release_mirrored_blobs([b_ref.digest])
        assert st_par.read_local_bytes_if_present(b_ref.digest) is None
        assert not st_par.blob_path(b_ref.digest).exists()
        assert st_par.get_bytes(b_ref.digest) == blob_data
        assert st_par.read_local_bytes_if_present(b_ref.digest) == blob_data


def test_zero_byte_blob_concurrent_release_and_async_mirror_no_data_loss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import store as store_mod

    zero_digest = sha256_bytes(b"")
    bp_created = threading.Event()
    allow_read_src = threading.Event()
    orig_mirror = store_mod._mirror_file_write_once

    # Deterministic race hook: create 0-byte `bp` via O_CREAT|O_EXCL BEFORE opening `src`,
    # pause there so concurrent `release_mirrored_blobs([zero_digest])` sees `bp.st_size == 0`!
    def _gated_zero_mirror(src: Path, target: Path) -> bool:
        if src.name == zero_digest.split(":", 1)[1]:
            if target.is_file():
                return False
            target.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(target), store_mod._O_WRITE_ONCE, 0o444)
            try:
                bp_created.set()
                assert allow_read_src.wait(timeout=5.0)
                with os.fdopen(fd, "wb") as wfh, src.open("rb") as rfh:
                    for chunk in iter(lambda: rfh.read(1 << 20), b""):
                        wfh.write(chunk)
                return True
            except BaseException:
                store_mod._unlink_force(target)
                raise
        return orig_mirror(src, target)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _gated_zero_mirror)
    backing = tmp_path / "zero_back"
    with LocalStore(tmp_path / "zero_cas", backing_dir=backing, async_backing=True) as st:
        zero_src = tmp_path / "empty.bin"
        zero_src.write_bytes(b"")
        ref = st.put_file(zero_src, consume_src=True)
        assert ref.digest == zero_digest and ref.size_bytes == 0

        # Wait until 0-byte `bp` exists on backing_dir while async mirror hasn't opened `src` yet!
        assert bp_created.wait(timeout=5.0)
        bp = st._backing_blob_path(zero_digest)
        assert bp is not None and bp.is_file() and bp.stat().st_size == 0

        # Concurrent release_mirrored_blobs MUST see pending mirror and NOT unlink local blob!
        assert st.release_mirrored_blobs([zero_digest]) == 0
        assert st.blob_path(zero_digest).is_file()

        allow_read_src.set()
        st.flush()

        # Both backing_dir and local copy survived; release now unlinks local cleanly!
        assert bp.is_file() and bp.stat().st_size == 0
        assert st.release_mirrored_blobs([zero_digest]) == 0
        assert not st.blob_path(zero_digest).exists()
        assert st.has_blob(zero_digest)
        assert st.get_bytes(zero_digest) == b""
    monkeypatch.undo()

    # Stress concurrent put_file(0-byte, consume_src=True) + release_mirrored_blobs loops!
    backing_stress = tmp_path / "zero_stress_back"
    with LocalStore(
        tmp_path / "zero_stress_cas", backing_dir=backing_stress, async_backing=True
    ) as st_s:
        stop = threading.Event()
        rel_errs: list[BaseException] = []

        def _releaser() -> None:
            try:
                while not stop.is_set():
                    st_s.release_mirrored_blobs([zero_digest])
            except BaseException as exc:
                rel_errs.append(exc)

        rt = threading.Thread(target=_releaser)
        rt.start()
        try:
            for i in range(40):
                p = tmp_path / f"z_{i}.bin"
                p.write_bytes(b"")
                r = st_s.put_file(p, consume_src=True)
                assert r.digest == zero_digest
            st_s.flush()
        finally:
            stop.set()
            rt.join(timeout=5.0)
        assert rel_errs == []
        bp_s = st_s._backing_blob_path(zero_digest)
        assert bp_s is not None and bp_s.is_file() and bp_s.stat().st_size == 0
        assert st_s.get_bytes(zero_digest) == b""


def test_same_digest_commit_collision_pins_against_concurrent_release_and_ancestor_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import store as store_mod
    from work.stage import has_unpersisted_handle_under

    payload = b"collision-pin-payload-" * 2048
    digest = sha256_bytes(payload)
    backing = tmp_path / "coll_back"
    rename_attr = "rename" if os.name == "nt" else "replace"
    orig_ren = getattr(os, rename_attr)
    orig_sha = sha256_file

    # 1. Deterministic gate inside _verify_local_blob_digest (both _try_commit_consumed and
    #    _commit_blob): concurrent release_mirrored_blobs sees the pin, returns 0, & keeps 0o444!
    with LocalStore(tmp_path / "coll_cas", backing_dir=backing, async_backing=False) as st:
        seed_ref = st.put_bytes(payload)
        assert seed_ref.digest == digest
        target = st.blob_path(digest)
        assert target.is_file() and not (target.stat().st_mode & stat.S_IWRITE)

        for mode in ("consumed", "commit_blob"):
            hash_entered = threading.Event()
            allow_finish = threading.Event()
            writer_err: list[BaseException] = []
            src_w = tmp_path / f"coll_src_{mode}.bin"
            src_w.write_bytes(payload)

            def _force_collision(s: Any, d: Any, _src: Path = src_w) -> None:
                if Path(str(s)) == _src or Path(str(d)) == target:
                    raise FileExistsError(errno.EEXIST, "simulated collision")
                orig_ren(s, d)

            def _gated_sha(
                p: Path,
                _ent: threading.Event = hash_entered,
                _go: threading.Event = allow_finish,
            ) -> str:
                if p == target:
                    _ent.set()
                    assert _go.wait(timeout=5.0)
                return orig_sha(p)

            monkeypatch.setattr(os, rename_attr, _force_collision)
            monkeypatch.setattr(store_mod, "sha256_file", _gated_sha)

            def _run_writer(
                _mode: str = mode,
                _src: Path = src_w,
                _errs: list[BaseException] = writer_err,
            ) -> None:
                try:
                    if _mode == "consumed":
                        ok = st._try_commit_consumed(_src, target, digest, len(payload))
                        assert ok is True
                    else:
                        st._commit_blob(_src, target, digest)
                except BaseException as exc:
                    _errs.append(exc)

            wt = threading.Thread(target=_run_writer)
            wt.start()
            assert hash_entered.wait(timeout=5.0)
            # While writer is verifying `target`, release_mirrored_blobs MUST observe the pin!
            assert st.release_mirrored_blobs([digest]) == 0
            assert target.is_file() and not (target.stat().st_mode & stat.S_IWRITE)
            allow_finish.set()
            wt.join(timeout=5.0)
            monkeypatch.undo()
            assert writer_err == []
            assert target.is_file() and not (target.stat().st_mode & stat.S_IWRITE)

        # 2. Target vanishes between rename collision and _verify_local_blob_digest ->
        #    _try_commit_consumed returns False (copy fallback); _commit_blob retries & succeeds!
        src_vanish_c = tmp_path / "vanish_consumed.bin"
        src_vanish_c.write_bytes(payload)

        def _collide_and_evict_c(s: Any, d: Any) -> None:
            if Path(str(s)) == src_vanish_c:
                assert st.release_mirrored_blobs([digest]) == len(payload)
                raise FileExistsError(errno.EEXIST, "evicted right after collision")
            orig_ren(s, d)

        monkeypatch.setattr(os, rename_attr, _collide_and_evict_c)
        assert st._try_commit_consumed(src_vanish_c, target, digest, len(payload)) is False
        monkeypatch.undo()
        assert src_vanish_c.is_file() and bool(src_vanish_c.stat().st_mode & stat.S_IWRITE)

        # Now test _commit_blob retry when target vanishes on first collision!
        st.put_bytes(payload)  # Re-hydrate locally
        src_vanish_b = tmp_path / "vanish_blob.bin"
        src_vanish_b.write_bytes(payload)
        first_fail = [True]

        def _collide_and_evict_b(s: Any, d: Any) -> None:
            if Path(str(s)) == src_vanish_b and first_fail[0]:
                first_fail[0] = False
                assert st.release_mirrored_blobs([digest]) == len(payload)
                raise FileExistsError(errno.EEXIST, "evicted before retry")
            orig_ren(s, d)

        monkeypatch.setattr(os, rename_attr, _collide_and_evict_b)
        st._commit_blob(src_vanish_b, target, digest)
        monkeypatch.undo()
        assert target.is_file() and not (target.stat().st_mode & stat.S_IWRITE)

    # 3. Multi-writer same-digest put_file(consume_src=True) on already-backed digest racing
    #    with concurrent release_mirrored_blobs -> zero errors, 0o444 preserved!
    backing_race = tmp_path / "coll_race_back"
    with LocalStore(
        tmp_path / "coll_race_cas", backing_dir=backing_race, async_backing=False
    ) as st_r:
        st_r.put_bytes(payload)
        stop_ev = threading.Event()
        rel_errs: list[BaseException] = []

        def _race_releaser() -> None:
            try:
                while not stop_ev.is_set():
                    st_r.release_mirrored_blobs([digest])
            except BaseException as exc:
                rel_errs.append(exc)

        rt = threading.Thread(target=_race_releaser)
        rt.start()
        try:
            def _writer_loop(w_idx: int) -> None:
                for step in range(8):
                    fp = tmp_path / f"rw_{w_idx}_{step}.bin"
                    fp.write_bytes(payload)
                    ref_w = st_r.put_file(fp, consume_src=True)
                    assert ref_w.digest == digest
                    assert not fp.exists()

            run_parallel(
                *[functools.partial(_writer_loop, i) for i in range(6)],
                max_workers=6,
            )
        finally:
            stop_ev.set()
            rt.join(timeout=5.0)
        assert rel_errs == []
        tgt_r = st_r.blob_path(digest)
        if tgt_r.is_file():
            assert not (tgt_r.stat().st_mode & stat.S_IWRITE)
        assert st_r.get_bytes(digest) == payload

    # 4. Ancestor Dir overlapping work_dir/inputs prevents early safe_rmtree(work_dir/inputs)!
    fake_work = tmp_path / "ancestor_work"
    fake_inputs = fake_work / "inputs"
    fake_inputs.mkdir(parents=True)
    (fake_inputs / "keep.bin").write_bytes(b"still-needed")
    assert has_unpersisted_handle_under(Dir.from_path(fake_work), fake_inputs) is True
    assert has_unpersisted_handle_under(File.from_path(fake_inputs / "keep.bin"), fake_inputs)
    assert not has_unpersisted_handle_under(Dir.from_path(tmp_path / "unrelated"), fake_inputs)

    @stage(register=False)
    def return_work_ancestor(inp: File[None]) -> Dir[None]:
        # Ancestor directory containing `work_dir/inputs`: inputs must survive serialization!
        return Dir.from_path(inp.path.parent.parent.parent, filename="whole_work")

    with LocalStore(tmp_path / "anc_cas") as st_anc:
        raw_anc = tmp_path / "anc_in.bin"
        raw_anc.write_bytes(b"ancestor-input-bytes")
        anc_in: File[None] = File(st_anc.put_file(raw_anc), raw_anc.name)
        ex_anc = LocalInProcExecutor(st_anc, dirty=True, project_roots=[tmp_path])
        with use_executor(ex_anc):
            out_anc = return_work_ancestor.run(anc_in)
        assert out_anc.ref is not None
        mat_anc = out_anc.materialize(st_anc, tmp_path / "mat_anc")
        found_inputs = list(mat_anc.path.rglob("anc_in.bin"))
        assert len(found_inputs) == 1 and found_inputs[0].read_bytes() == b"ancestor-input-bytes"


def test_read_local_bytes_verifies_sha256_and_blobs_dir_view_passthrough_safe(
    tmp_path: Path,
) -> None:
    # 1. LocalStore.read_local_bytes_if_present MUST fail loud with IntegrityError on local CAS
    #    corruption (both backing_dir=None and backing_dir!=None) and release its reader pin!
    for has_back in (False, True):
        tag = "backed" if has_back else "local"
        back = tmp_path / f"corrupt_back_{tag}" if has_back else None
        with LocalStore(tmp_path / f"corrupt_cas_{tag}", backing_dir=back) as st:
            ref = st.put_bytes(b"valid-local-manifest-bytes")
            blob_p = st.blob_path(ref.digest)
            assert st.read_local_bytes_if_present(ref.digest) == b"valid-local-manifest-bytes"
            os.chmod(blob_p, stat.S_IWRITE | stat.S_IREAD)
            blob_p.write_bytes(b"CORRUPTED-DISK-BYTES")
            with pytest.raises(IntegrityError, match="Local CAS blob corrupted"):
                st.read_local_bytes_if_present(ref.digest)
            # Reader pin MUST have been released cleanly even after IntegrityError!
            assert ref.digest not in st._reader_pins

    # 2. Unpersisted handle pointing into store.blobs_dir (e.g. from materialize_view(ref) /
    #    view_path(ref)) MUST NOT be unlinked by release_mirrored_blobs before serialization!
    @stage(register=False)
    def view_passthrough(inp: File[None]) -> File[None]:
        return File.from_path(inp.path)

    backing_vp = tmp_path / "vp_back"
    vp_payload = b"view-passthrough-bytes-" * 1024
    with LocalStore(tmp_path / "vp_cas", backing_dir=backing_vp, async_backing=False) as st_vp:
        vp_ref = st_vp.put_bytes(vp_payload)
        view_p = st_vp.materialize_view(vp_ref)
        assert view_p == st_vp.blob_path(vp_ref.digest)
        view_handle: File[None] = File(vp_ref, "view.bin", None, view_p)

        ex_vp = LocalInProcExecutor(
            st_vp,
            dirty=False,
            project_roots=[tmp_path],
            release_backed_inputs=True,
        )
        with use_executor(ex_vp):
            out_vp = view_passthrough.run(view_handle)
        assert out_vp.ref is not None and out_vp.ref.digest == vp_ref.digest
        assert st_vp.get_bytes(out_vp.ref.digest) == vp_payload
        assert st_vp.blob_path(vp_ref.digest).is_file()
        assert not (st_vp.blob_path(vp_ref.digest).stat().st_mode & stat.S_IWRITE)


def test_try_commit_consumed_backed_corrupt_target_verifies_once_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import store as store_mod

    payload = b"corrupt-backed-collision-payload-" * 256
    digest = sha256_bytes(payload)
    rename_attr = "rename" if os.name == "nt" else "replace"
    orig_ren = getattr(os, rename_attr)
    orig_sha = sha256_file

    with LocalStore(
        tmp_path / "corrupt_coll_cas",
        backing_dir=tmp_path / "corrupt_coll_back",
        async_backing=False,
    ) as st:
        src = tmp_path / "src_corrupt_backed.bin"
        src.write_bytes(payload)
        target = st.blob_path(digest)
        sha_calls: list[Path] = []

        def _inject_corrupt_on_rename(s: Any, d: Any) -> None:
            if Path(str(s)) == src:
                # Simulate racing writer landing a corrupt target right before rename!
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"TAMPERED-CORRUPT-BYTES")
                os.chmod(target, 0o444)
                raise FileExistsError(errno.EEXIST, "target exists")
            orig_ren(s, d)

        def _spy_sha(p: Path) -> str:
            sha_calls.append(p)
            return orig_sha(p)

        monkeypatch.setattr(os, rename_attr, _inject_corrupt_on_rename)
        monkeypatch.setattr(store_mod, "sha256_file", _spy_sha)
        with pytest.raises(FileExistsError):
            st.put_file(src, consume_src=True)
        monkeypatch.undo()

        # Verified EXACTLY ONCE (no double-verify), orig_mode restored, and zero leaked pins!
        assert sha_calls == [target]
        assert src.is_file() and bool(src.stat().st_mode & stat.S_IWRITE)
        assert st._reader_pins == {}
