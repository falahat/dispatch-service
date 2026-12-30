"""Tests for parallel backing hydration, verified-local fast path, and parallel mirror barrier."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import threading
import time
from pathlib import Path

import pytest

from work import (
    ActionRecord,
    File,
    IntegrityError,
    LocalInProcExecutor,
    LocalStore,
    Provenance,
    RunSpec,
    execute_run_spec,
    output_dir,
    run_parallel,
    stage,
    use_executor,
)
from work import store as store_mod
from work.hashing import sha256_bytes, sha256_file


def _deterministic_bytes(size: int, seed: int = 0) -> bytes:
    """Generate non-repeating deterministic bytes so out-of-order chunk writes fail SHA-256."""
    if size == 0:
        return b""
    block = bytearray()
    i = seed
    while len(block) < size:
        block.extend(f"{i:08x}".encode("ascii"))
        i += 1
    return bytes(block[:size])


def _seed_backing_blob(backing: Path, data: bytes) -> str:
    digest = sha256_bytes(data)
    h = digest.split(":", 1)[1]
    bp = backing / "blobs" / "sha256" / h[:2] / h
    bp.parent.mkdir(parents=True, exist_ok=True)
    bp.write_bytes(data)
    os.chmod(bp, 0o444)
    return digest


def test_parallel_chunked_require_blob_sizes_parity_and_window_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chunk_sz = 64 * 1024  # 64 KiB test chunk for fast deterministic multi-chunk coverage.
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 4)
    monkeypatch.setattr(store_mod, "_HYDRATE_MAX_INFLIGHT", 5)

    backing = tmp_path / "backing"
    cases = [
        ("empty", 0),
        ("small_under_chunk", chunk_sz // 2 + 13),
        ("exact_one_chunk", chunk_sz),
        ("exact_multiple", chunk_sz * 6),
        ("non_multiple_large", chunk_sz * 9 + 137),
    ]
    digests = {
        name: (_seed_backing_blob(backing, payload), payload)
        for idx, (name, sz) in enumerate(cases)
        for payload in [_deterministic_bytes(sz, seed=idx * 100000)]
    }

    # Spy on _read_file_chunk to prove multi-chunk files use parallel chunk reads & stay bounded!
    orig_read_chunk = store_mod._read_file_chunk
    active_chunks = 0
    peak_active_chunks = 0
    chunk_calls: list[tuple[int, int, bool]] = []
    lock = threading.Lock()
    parallel_barrier = threading.Barrier(2, timeout=5.0)
    barrier_tripped = False

    def _spy_read_chunk(
        path: Path, offset: int, length: int, *, check_eof: bool = False
    ) -> bytes:
        nonlocal active_chunks, peak_active_chunks, barrier_tripped
        with lock:
            active_chunks += 1
            peak_active_chunks = max(peak_active_chunks, active_chunks)
            chunk_calls.append((offset, length, check_eof))
            should_sync = not barrier_tripped and len(chunk_calls) <= 2
        if should_sync:
            try:
                parallel_barrier.wait()
                with lock:
                    barrier_tripped = True
            except threading.BrokenBarrierError:
                pass
        try:
            return orig_read_chunk(path, offset, length, check_eof=check_eof)
        finally:
            with lock:
                active_chunks -= 1

    monkeypatch.setattr(store_mod, "_read_file_chunk", _spy_read_chunk)

    with LocalStore(tmp_path / "cas", backing_dir=backing) as st:
        for name, (digest, payload) in digests.items():
            calls_before = len(chunk_calls)
            local_p = st._require_blob(digest)
            assert local_p.is_file()
            assert not (local_p.stat().st_mode & stat.S_IWRITE)
            assert local_p.read_bytes() == payload
            assert sha256_file(local_p) == digest
            if len(payload) <= chunk_sz:
                assert len(chunk_calls) == calls_before, f"{name} should stay single-stream"
            else:
                expected_chunks = (len(payload) + chunk_sz - 1) // chunk_sz
                batch = chunk_calls[calls_before:]
                assert len(batch) == expected_chunks
                eof_chunks = [c for c in batch if c[2]]
                assert len(eof_chunks) == 1
                assert eof_chunks[0][0] == (expected_chunks - 1) * chunk_sz
        assert barrier_tripped, "Multi-chunk hydration did not execute chunk reads concurrently"
        assert peak_active_chunks <= 4
        assert not list(st.blobs_dir.glob(".hyd.*"))
        stats = st.backing_stats()
        assert stats.hydrated_blobs == len(cases)
        assert stats.hydrated_bytes == sum(len(p) for _, p in digests.values())


def test_parallel_hydrate_corrupt_middle_chunk_truncation_and_concurrent_readers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chunk_sz = 32 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 4)
    monkeypatch.setattr(store_mod, "_HYDRATE_MAX_INFLIGHT", 5)

    backing = tmp_path / "backing"

    # 1. Corrupted middle chunk -> IntegrityError, no local blob, no stray .hyd.* temp file!
    good_data = _deterministic_bytes(chunk_sz * 5 + 99, seed=7)
    expected_digest = sha256_bytes(good_data)
    corrupt_buf = bytearray(good_data)
    corrupt_buf[chunk_sz * 2 + 123] ^= 0xFF
    h_hex = expected_digest.split(":", 1)[1]
    bad_bp = backing / "blobs" / "sha256" / h_hex[:2] / h_hex
    bad_bp.parent.mkdir(parents=True, exist_ok=True)
    bad_bp.write_bytes(bytes(corrupt_buf))
    os.chmod(bad_bp, 0o444)

    with LocalStore(tmp_path / "cas_bad", backing_dir=backing) as st_bad:
        with pytest.raises(IntegrityError, match="Backing CAS blob corrupted"):
            st_bad._require_blob(expected_digest)
        assert not st_bad.blob_path(expected_digest).exists()
        assert not list(st_bad.blobs_dir.glob(".hyd.*"))

    # 2. Truncated chunk read mid-hydration -> IntegrityError + cleanup!
    trunc_data = _deterministic_bytes(chunk_sz * 4 + 17, seed=42)
    trunc_digest = _seed_backing_blob(backing, trunc_data)
    orig_read_chunk = store_mod._read_file_chunk

    def _short_read_chunk(
        path: Path, offset: int, length: int, *, check_eof: bool = False
    ) -> bytes:
        if offset == chunk_sz * 2:
            raise IntegrityError("simulated short read")
        return orig_read_chunk(path, offset, length, check_eof=check_eof)

    monkeypatch.setattr(store_mod, "_read_file_chunk", _short_read_chunk)
    with LocalStore(tmp_path / "cas_trunc", backing_dir=backing) as st_trunc:
        with pytest.raises(IntegrityError, match="simulated short read"):
            st_trunc._require_blob(trunc_digest)
        assert not st_trunc.blob_path(trunc_digest).exists()
        assert not list(st_trunc.blobs_dir.glob(".hyd.*"))
    monkeypatch.setattr(store_mod, "_read_file_chunk", orig_read_chunk)

    # 3. Direct EOF/size-change guard on _read_file_chunk (both truncation and trailing growth).
    probe = tmp_path / "eof_probe.bin"
    probe.write_bytes(b"0123456789")
    assert orig_read_chunk(probe, 5, 5, check_eof=True) == b"56789"
    with pytest.raises(IntegrityError, match="size changed"):
        orig_read_chunk(probe, 5, 4, check_eof=True)  # Extra trailing byte detected!
    with pytest.raises(IntegrityError, match="size changed"):
        orig_read_chunk(probe, 5, 6, check_eof=False)  # Truncated file detected!

    # 4. Concurrent readers requesting the SAME large backing digest -> single-flight dedup!
    shared_data = _deterministic_bytes(chunk_sz * 6 + 55, seed=99)
    shared_digest = _seed_backing_blob(backing, shared_data)
    hydrate_calls = 0
    hyd_lock = threading.Lock()
    orig_hyd = store_mod._hydrate_backing_blob

    def _spy_hyd(
        bp: Path,
        tmp: Path,
        size: int,
        *,
        max_workers: int | None = None,
        cancel_event: threading.Event | None = None,
        mem_sem: threading.BoundedSemaphore | None = None,
        ready_budget: store_mod._ReadyMemBudget | None = None,
    ) -> str:
        nonlocal hydrate_calls
        with hyd_lock:
            hydrate_calls += 1
        time.sleep(0.05)  # Hold window open so all 8 concurrent readers coalesce onto 1 flight!
        return orig_hyd(
            bp,
            tmp,
            size,
            max_workers=max_workers,
            cancel_event=cancel_event,
            mem_sem=mem_sem,
            ready_budget=ready_budget,
        )

    monkeypatch.setattr(store_mod, "_hydrate_backing_blob", _spy_hyd)
    with LocalStore(tmp_path / "cas_conc", backing_dir=backing) as st_conc:
        n_readers = 8
        start_bar = threading.Barrier(n_readers, timeout=5.0)

        def _read_once() -> bytes:
            start_bar.wait()
            return st_conc.get_bytes(shared_digest)

        results = run_parallel(*[_read_once for _ in range(n_readers)], max_workers=n_readers)
        assert all(r == shared_data for r in results)
        assert hydrate_calls == 1, f"Expected single-flight dedup (1), got {hydrate_calls}"
        assert st_conc.backing_stats().hydrated_blobs == 1
        assert not list(st_conc.blobs_dir.glob(".hyd.*"))


def test_verified_local_fast_path_skips_double_sha256_and_catches_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backing = tmp_path / "backing"
    cas_dir = tmp_path / "cas"

    # Seed backing store with a blob and a 2-file directory manifest.
    with LocalStore(tmp_path / "seed_cas", backing_dir=backing) as seed_st:
        b_payload = b"freshly-hydrated-blob-" * 256
        b_ref = seed_st.put_bytes(b_payload)
        src_d = tmp_path / "seed_dir"
        src_d.mkdir()
        (src_d / "alpha.bin").write_bytes(b"alpha-content-" * 128)
        (src_d / "beta.bin").write_bytes(b"beta-content-" * 128)
        d_ref = seed_st.put_dir(src_d)

    sha_calls: list[Path] = []
    orig_sha = sha256_file

    def _spy_sha(p: Path) -> str:
        sha_calls.append(p)
        return orig_sha(p)

    monkeypatch.setattr(store_mod, "sha256_file", _spy_sha)

    with LocalStore(cas_dir, backing_dir=backing) as st:
        # 1. Hydrating from backing + materialize_view (blob & dir) MUST call sha256_file 0 times!
        view_b = st.materialize_view(b_ref)
        assert view_b.read_bytes() == b_payload
        view_d = st.materialize_view(d_ref)
        assert (view_d / "alpha.bin").read_bytes() == b"alpha-content-" * 128
        assert (view_d / "beta.bin").read_bytes() == b"beta-content-" * 128
        assert sha_calls == [], f"Redundant double-SHA256 detected: {sha_calls}"

        # 2. Freshly committed local blobs (put_bytes, put_file consume & copy) skip re-hash too!
        p_copy = tmp_path / "copy_src.bin"
        p_copy.write_bytes(b"copy-commit-bytes")
        r_copy = st.put_file(p_copy, consume_src=False)
        p_cons = tmp_path / "cons_src.bin"
        p_cons.write_bytes(b"consume-commit-bytes")
        r_cons = st.put_file(p_cons, consume_src=True)
        r_mem = st.put_bytes(b"mem-commit-bytes")
        assert st.materialize_view(r_copy).read_bytes() == b"copy-commit-bytes"
        assert st.materialize_view(r_cons).read_bytes() == b"consume-commit-bytes"
        assert st.materialize_view(r_mem).read_bytes() == b"mem-commit-bytes"
        assert sha_calls == []

        # 3. POSIX materialize_blob path also skips redundant sha256_file on freshly verified blob!
        monkeypatch.setattr(sys, "platform", "linux")
        mat_dst = tmp_path / "posix_mat" / "b.bin"
        try:
            st.materialize_blob(b_ref, mat_dst)
            assert mat_dst.read_bytes() == b_payload
            assert sha_calls == []
        finally:
            monkeypatch.undo()
            monkeypatch.setattr(store_mod, "sha256_file", _spy_sha)
            # Unlink hardlink directly so readonly CAS blob stays 0o444 on Windows!
            if mat_dst.exists():
                os.chmod(mat_dst, stat.S_IWRITE | stat.S_IREAD)
                mat_dst.unlink()
                os.chmod(st.blob_path(b_ref.digest), 0o444)

        # 4. Releasing/evicting local blob invalidates verified cache entry cleanly!
        assert b_ref.digest in st._verified_local
        assert st.release_mirrored_blobs([b_ref.digest]) == len(b_payload)
        assert b_ref.digest not in st._verified_local
        # Re-hydrating re-verifies during hydration and re-populates cache (0 sha256_file calls!).
        assert st.materialize_view(b_ref).read_bytes() == b_payload
        assert sha_calls == []

        # 5. Tampering in-session (same-length overwrite OR mtime/size change) MUST catch & fail!
        target_p = st.blob_path(r_mem.digest)
        os.chmod(target_p, stat.S_IWRITE | stat.S_IREAD)
        target_p.write_bytes(b"TAMPERED-BYTES!!")  # Same length (16 bytes)!
        with pytest.raises(IntegrityError, match="Local CAS blob corrupted"):
            st.materialize_view(r_mem)
        assert len(sha_calls) == 1
        assert r_mem.digest not in st._verified_local

        # Even if attacker restores 0o444 after mutating size or mtime, MUST still catch!
        target_p2 = st.blob_path(r_copy.digest)
        os.chmod(target_p2, stat.S_IWRITE | stat.S_IREAD)
        target_p2.write_bytes(b"CORRUPTED-LONGER-CONTENT")
        os.chmod(target_p2, 0o444)
        with pytest.raises(IntegrityError, match="Local CAS blob corrupted"):
            st.materialize_view(r_copy)
        assert len(sha_calls) == 2

        # Also test same-size + 0o444 restored + bumped mtime_ns (exact mtime change detection).
        target_p3 = st.blob_path(r_cons.digest)
        old_st = target_p3.stat()
        os.chmod(target_p3, stat.S_IWRITE | stat.S_IREAD)
        target_p3.write_bytes(b"X" * len(b"consume-commit-bytes"))
        os.utime(target_p3, ns=(old_st.st_atime_ns, old_st.st_mtime_ns + 1_000_000_000))
        os.chmod(target_p3, 0o444)
        with pytest.raises(IntegrityError, match="Local CAS blob corrupted"):
            st.materialize_view(r_cons)
        assert len(sha_calls) == 3

    # 6. Fresh LocalStore instance MUST verify pre-existing disk blob on first access!
    sha_calls.clear()
    with LocalStore(cas_dir, backing_dir=backing) as st_fresh:
        assert st_fresh.materialize_view(b_ref).read_bytes() == b_payload
        assert sha_calls == [st_fresh.blob_path(b_ref.digest)]
        # Second access in the same fresh session now hits verified cache!
        assert st_fresh.materialize_view(b_ref).read_bytes() == b_payload
        assert len(sha_calls) == 1


def test_parallel_backing_mirror_preserves_blobs_before_ac_and_aborts_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orig_mirror = store_mod._mirror_file_write_once
    orig_write_once = store_mod._write_once_bytes

    # 1. Prove 3 blobs mirror genuinely in parallel (Barrier(3) would deadlock on max_workers=1!)
    #    AND subsequent ac_put waits until ALL 3 blobs exist on backing_dir!
    backing = tmp_path / "par_mirror_back"
    mirror_bar = threading.Barrier(3, timeout=5.0)
    mirrored_digests: set[str] = set()
    m_lock = threading.Lock()
    ac_saw_all_blobs: list[bool] = []

    p1, p2, p3 = b"M1-" * 4096, b"M2-" * 4096, b"M3-" * 4096
    d1, d2, d3 = sha256_bytes(p1), sha256_bytes(p2), sha256_bytes(p3)
    target_hexes = {d.split(":", 1)[1] for d in (d1, d2, d3)}

    def _barrier_mirror(src: Path, target: Path) -> bool:
        if target.name in target_hexes:
            mirror_bar.wait()
        ok = orig_mirror(src, target)
        with m_lock:
            mirrored_digests.add(target.name)
        return ok

    def _spy_ac_write(target: Path, data: bytes) -> bool:
        if target.suffix == ".json":
            with m_lock:
                ac_saw_all_blobs.append(target_hexes.issubset(mirrored_digests))
        return orig_write_once(target, data)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _barrier_mirror)
    monkeypatch.setattr(store_mod, "_write_once_bytes", _spy_ac_write)

    with LocalStore(tmp_path / "par_mirror_cas", backing_dir=backing, async_backing=True) as st:
        r1 = st.put_bytes(p1)
        r2 = st.put_bytes(p2)
        r3 = st.put_bytes(p3)
        ak = sha256_bytes(b"parallel-ac-key")
        st.ac_put(
            ActionRecord(
                action_key=ak,
                invocation_address=ak,
                op="test.parallel_mirror",
                env_compat_key="env",
                stage_code_digest="c",
                semantic_params={},
                inputs={},
                outputs={
                    "o1": {"address": r1.digest, "size": r1.size_bytes, "kind": "blob"},
                    "o2": {"address": r2.digest, "size": r2.size_bytes, "kind": "blob"},
                    "o3": {"address": r3.digest, "size": r3.size_bytes, "kind": "blob"},
                },
                meta={},
                provenance=Provenance(ak, "test.parallel_mirror", "env", "c"),
            ),
            dirty=False,
        )
        st.flush()
        stats = st.backing_stats()
        assert stats.mirrored_blobs == 3
        assert stats.mirrored_bytes == len(p1) + len(p2) + len(p3)
    assert ac_saw_all_blobs == [True]
    monkeypatch.undo()

    # 2. Failed blob mirror MUST abort subsequent ac_put (ZERO dangling AC on backing_dir!)
    #    even if a later blob succeeds before ac_put / flush!
    backing_err = tmp_path / "err_mirror_back"
    bad_payload = b"FAIL-THIS-BLOB"
    ok_payload = b"OK-AFTER-FAIL"
    bad_hex = sha256_bytes(bad_payload).split(":", 1)[1]

    def _failing_mirror(src: Path, target: Path) -> bool:
        if target.name == bad_hex:
            raise OSError("simulated GCS write failure")
        return orig_mirror(src, target)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _failing_mirror)
    ak_fail = sha256_bytes(b"must-not-publish-ac")
    st_err = LocalStore(tmp_path / "err_mirror_cas", backing_dir=backing_err, async_backing=True)
    try:
        r_bad = st_err.put_bytes(bad_payload)
        time.sleep(0.05)  # Allow bad future to finish BEFORE next blob & ac_put!
        st_err.put_bytes(ok_payload)
        st_err.ac_put(
            ActionRecord(
                action_key=ak_fail,
                invocation_address=ak_fail,
                op="test.abort_ac",
                env_compat_key="env",
                stage_code_digest="c",
                semantic_params={},
                inputs={},
                outputs={
                    "out": {"address": r_bad.digest, "size": r_bad.size_bytes, "kind": "blob"}
                },
                meta={},
                provenance=Provenance(ak_fail, "test.abort_ac", "env", "c"),
            ),
            dirty=False,
        )
        with pytest.raises(OSError, match="simulated GCS write failure"):
            st_err.flush()
    finally:
        # Pool cleanup without re-failing on already-drained error.
        st_err.close()
    monkeypatch.undo()
    assert not (backing_err / "ac" / "clean" / f"{ak_fail[7:]}.json").exists()

    # 3. Dirty AC operations (put v1 -> put v2 -> invalidate) remain strictly FIFO!
    backing_fifo = tmp_path / "fifo_ac_back"
    dk = sha256_bytes(b"fifo-dirty-key")
    with LocalStore(
        tmp_path / "fifo_ac_cas", backing_dir=backing_fifo, identity_hex="dev1", async_backing=True
    ) as st_fifo:
        for step in (1, 2):
            st_fifo.ac_put(
                ActionRecord(
                    dk, dk, "test.fifo", "env", "c", {}, {}, {}, {"step": step},
                    Provenance(dk, "test.fifo", "env", "c", dirty=True),
                ),
                dirty=True,
            )
        st_fifo.flush()
        fresh_check = LocalStore(
            tmp_path / "fifo_check1", backing_dir=backing_fifo, identity_hex="dev1"
        )
        got = fresh_check.ac_get(dk, dirty=True)
        assert got is not None and got.meta == {"step": 2}
        st_fifo.ac_invalidate(dk, dirty=True)
        st_fifo.flush()
    fresh_check2 = LocalStore(
        tmp_path / "fifo_check2", backing_dir=backing_fifo, identity_hex="dev1"
    )
    assert fresh_check2.ac_get(dk, dirty=True) is None


def test_multi_slot_prefetch_and_exec_spec_throughput_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chunk_sz = 32 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 4)

    app_src = tmp_path / "app_src"
    pkg = app_src / "telpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ops.py").write_text(
        "from work import Dir, File, output_dir, stage\n"
        "@stage(register=False)\n"
        "def merge_three(d1: Dir[None], d2: Dir[None], f3: File[None]) -> Dir[None]:\n"
        "    out = output_dir()\n"
        "    b1 = (d1 / 'a.bin').read_bytes() + (d1 / 'b.bin').read_bytes()\n"
        "    b2 = (d2 / 'big.bin').read_bytes()\n"
        "    b3 = f3.path.read_bytes()\n"
        "    (out / 'part1.bin').write_bytes(b1 + b3)\n"
        "    (out / 'part2.bin').write_bytes(b2)\n"
        "    return Dir.from_path(out, filename='merged')\n",
        encoding="utf-8",
    )

    backing = tmp_path / "tel_backing"
    with LocalStore(tmp_path / "tel_seed", backing_dir=backing) as seed_st:
        d1_src = tmp_path / "d1_src"
        d1_src.mkdir()
        (d1_src / "a.bin").write_bytes(_deterministic_bytes(16 * 1024, seed=1))
        (d1_src / "b.bin").write_bytes(_deterministic_bytes(20 * 1024, seed=2))
        d1_ref = seed_st.put_dir(d1_src)

        d2_src = tmp_path / "d2_src"
        d2_src.mkdir()
        (d2_src / "big.bin").write_bytes(_deterministic_bytes(chunk_sz * 3 + 77, seed=3))
        d2_ref = seed_st.put_dir(d2_src)

        f3_ref = seed_st.put_bytes(_deterministic_bytes(12 * 1024, seed=4))

    spec_path = backing / "runs" / "telrun01" / "request.json"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec = RunSpec(
        run_id="telrun01",
        target_ref="telpkg.ops:merge_three",
        inputs={
            "d1": {
                "__work_type__": "handle",
                "kind": "dir",
                "ref": d1_ref.to_dict(),
                "filename": "d1",
                "meta": None,
            },
            "d2": {
                "__work_type__": "handle",
                "kind": "dir",
                "ref": d2_ref.to_dict(),
                "filename": "d2",
                "meta": None,
            },
            "f3": {
                "__work_type__": "handle",
                "kind": "file",
                "ref": f3_ref.to_dict(),
                "filename": "f3.bin",
                "meta": None,
            },
        },
        params={},
        dirty=False,
    )
    spec_path.write_text(json.dumps(spec.to_dict()), encoding="utf-8")

    err_buf = io.StringIO()
    res = execute_run_spec(
        spec_path,
        cas_dir=tmp_path / "tel_cas",
        backing_dir=backing,
        app_src=app_src,
        stderr=err_buf,
    )
    assert res.status == "succeeded"
    err_text = err_buf.getvalue()
    assert "[work] hydrate " in err_text and "MiB/s" in err_text and "via=fuse)" in err_text
    assert (
        "[work] mirror: " in err_text
        and "flush " in err_text
        and "MiB/s" in err_text
        and "via=fuse)" in err_text
    )

    # Tight max_local_bytes > single blob but < sum of manifest blobs MUST still succeed cleanly!
    tight_back = tmp_path / "tight_pref_back"
    with LocalStore(tmp_path / "tight_pref_seed", backing_dir=tight_back) as ts:
        td = tmp_path / "tight_dir"
        td.mkdir()
        (td / "x.bin").write_bytes(b"X" * 300)
        (td / "y.bin").write_bytes(b"Y" * 300)
        td_ref = ts.put_dir(td)
    x_digest, y_digest = sha256_bytes(b"X" * 300), sha256_bytes(b"Y" * 300)
    with LocalStore(
        tmp_path / "tight_pref_cas", backing_dir=tight_back, max_local_bytes=450
    ) as tight_st:
        # Manifest (~240B <= 450) hydrates, but child blobs (600B > 450) skip bulk prefetch!
        tight_st.prefetch_refs([td_ref])
        assert not tight_st.blob_path(x_digest).exists()
        assert not tight_st.blob_path(y_digest).exists()
        # Serial materialize_dir still succeeds with LRU eviction between entries!
        mat_d = tight_st.materialize_dir(td_ref, tmp_path / "tight_mat")
        assert (mat_d / "x.bin").read_bytes() == b"X" * 300
        assert (mat_d / "y.bin").read_bytes() == b"Y" * 300

    # Verify already-materialized local handles are NOT redundantly prefetched!
    @stage(register=False)
    def echo_local(inp: File[None]) -> File[None]:
        p = output_dir() / "out.bin"
        p.write_bytes(inp.path.read_bytes())
        return File.from_path(p)

    local_f = tmp_path / "already_here.bin"
    local_f.write_bytes(b"already-on-local-disk")
    err_local = io.StringIO()
    with LocalStore(tmp_path / "noop_cas", backing_dir=backing) as st_noop:
        ex = LocalInProcExecutor(st_noop, dirty=False, stderr=err_local)
        h_local: File[None] = File(f3_ref, "already_here.bin", None, local_f)
        with use_executor(ex):
            _ = echo_local.run(h_local)
        assert not st_noop.blob_path(f3_ref.digest).exists()
        assert "[work] hydrate " not in err_local.getvalue()


def test_r1_persistent_blob_error_latch_blocks_ac_after_concurrent_flush(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a concurrent flush() drains a failed blob future, subsequent ac_put MUST fail."""
    orig_mirror = store_mod._mirror_file_write_once
    backing = tmp_path / "latch_back"
    bad_payload = b"LATCH-FAIL-BLOB"
    bad_hex = sha256_bytes(bad_payload).split(":", 1)[1]

    def _fail_bad(src: Path, target: Path) -> bool:
        if target.name == bad_hex:
            raise OSError("simulated transient backing failure")
        return orig_mirror(src, target)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _fail_bad)
    ak = sha256_bytes(b"post-flush-clean-ac-key")
    st = LocalStore(tmp_path / "latch_cas", backing_dir=backing, async_backing=True)
    try:
        r_bad = st.put_bytes(bad_payload)
        # First flush() observes and drains the failed blob future from _backing_blob_futures.
        with pytest.raises(OSError, match="simulated transient backing failure"):
            st.flush()
        # A subsequent ac_put(..., dirty=False) MUST still fail closed & NEVER write clean AC!
        st.ac_put(
            ActionRecord(
                action_key=ak,
                invocation_address=ak,
                op="test.post_flush_latch",
                env_compat_key="env",
                stage_code_digest="c",
                semantic_params={},
                inputs={},
                outputs={
                    "out": {"address": r_bad.digest, "size": r_bad.size_bytes, "kind": "blob"}
                },
                meta={},
                provenance=Provenance(ak, "test.post_flush_latch", "env", "c"),
            ),
            dirty=False,
        )
        with pytest.raises(OSError, match="simulated transient backing failure"):
            st.flush()
    finally:
        st.close()
    assert not (backing / "ac" / "clean" / f"{ak[7:]}.json").exists()


def test_r1_duplicate_async_mirror_coalesces_single_writer_and_gates_ac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent duplicate puts coalesce onto 1 mirror future; ac_put waits & aborts on fail."""
    orig_mirror = store_mod._mirror_file_write_once
    orig_write_once = store_mod._write_once_bytes

    # 1. Success path: writer creates 0-byte bp mid-stream; second caller coalesces onto writer
    #    (only 1 mirror invocation) and ac_put waits until full payload is written!
    backing_ok = tmp_path / "coal_ok_back"
    payload = b"COALESCE-PAYLOAD-" * 512
    digest = sha256_bytes(payload)
    target_hex = digest.split(":", 1)[1]
    bp_started = threading.Event()
    allow_finish = threading.Event()
    mirror_calls = 0
    call_lock = threading.Lock()
    ac_saw_full_size: list[int] = []

    def _gated_mirror(src: Path, target: Path) -> bool:
        nonlocal mirror_calls
        if target.name == target_hex:
            with call_lock:
                mirror_calls += 1
            target.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(target), store_mod._O_WRITE_ONCE, 0o444)
            try:
                bp_started.set()
                assert allow_finish.wait(timeout=5.0)
                with os.fdopen(fd, "wb") as wfh, src.open("rb") as rfh:
                    wfh.write(rfh.read())
                return True
            except BaseException:
                store_mod._unlink_force(target)
                raise
        return orig_mirror(src, target)

    def _spy_ac_ok(target: Path, data: bytes) -> bool:
        if target.suffix == ".json":
            bp = backing_ok / "blobs" / "sha256" / target_hex[:2] / target_hex
            ac_saw_full_size.append(bp.stat().st_size if bp.is_file() else -1)
        return orig_write_once(target, data)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _gated_mirror)
    monkeypatch.setattr(store_mod, "_write_once_bytes", _spy_ac_ok)

    ak_ok = sha256_bytes(b"coalesce-ok-ac")
    with LocalStore(tmp_path / "coal_ok_cas", backing_dir=backing_ok, async_backing=True) as st:
        r1 = st.put_bytes(payload)
        assert bp_started.wait(timeout=5.0)
        # bp now exists at 0 bytes mid-stream; duplicate put_bytes AND direct
        # _mirror_blob_to_backing MUST both coalesce onto the single writer future!
        r2 = st.put_bytes(payload)
        assert r2 == r1
        st._mirror_blob_to_backing(st.blob_path(digest), digest)
        st.ac_put(
            ActionRecord(
                ak_ok, ak_ok, "test.coalesce_ok", "env", "c", {}, {},
                {"out": {"address": r2.digest, "size": r2.size_bytes, "kind": "blob"}},
                {}, Provenance(ak_ok, "test.coalesce_ok", "env", "c"),
            ),
            dirty=False,
        )
        time.sleep(0.05)
        # AC MUST NOT have been written yet while writer is still mid-stream!
        assert ac_saw_full_size == []
        allow_finish.set()
        st.flush()
    assert mirror_calls == 1
    assert ac_saw_full_size == [len(payload)]
    monkeypatch.undo()

    # 2. Failure path: coalesced second caller's ac_put MUST abort when real writer fails!
    backing_fail = tmp_path / "coal_fail_back"
    bp_started_f = threading.Event()
    allow_fail = threading.Event()
    fail_calls = 0

    def _failing_gated_mirror(src: Path, target: Path) -> bool:
        nonlocal fail_calls
        if target.name == target_hex:
            with call_lock:
                fail_calls += 1
            target.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(target), store_mod._O_WRITE_ONCE, 0o444)
            try:
                bp_started_f.set()
                assert allow_fail.wait(timeout=5.0)
                os.close(fd)
                raise OSError("writer failed mid-stream")
            except BaseException:
                store_mod._unlink_force(target)
                raise
        return orig_mirror(src, target)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _failing_gated_mirror)
    ak_fail = sha256_bytes(b"coalesce-fail-ac")
    st_f = LocalStore(tmp_path / "coal_fail_cas", backing_dir=backing_fail, async_backing=True)
    try:
        st_f.put_bytes(payload)
        assert bp_started_f.wait(timeout=5.0)
        r_dup = st_f.put_bytes(payload)
        st_f.ac_put(
            ActionRecord(
                ak_fail, ak_fail, "test.coalesce_fail", "env", "c", {}, {},
                {"out": {"address": r_dup.digest, "size": r_dup.size_bytes, "kind": "blob"}},
                {}, Provenance(ak_fail, "test.coalesce_fail", "env", "c"),
            ),
            dirty=False,
        )
        allow_fail.set()
        with pytest.raises(OSError, match="writer failed mid-stream"):
            st_f.flush()
    finally:
        st_f.close()
    assert fail_calls == 1
    assert not (backing_fail / "ac" / "clean" / f"{ak_fail[7:]}.json").exists()


def test_r1_verified_local_rejects_group_and_other_write_bits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Group-writable (0o464) and other-writable (0o446) modes MUST never be trusted/cached."""
    assert store_mod._WRITE_BITS == 0o222
    orig_sig = store_mod._blob_stat_sig
    orig_sha = sha256_file

    with LocalStore(tmp_path / "wb_cas") as st:
        ref = st.put_bytes(b"write-bits-guard-payload")
        blob_p = st.blob_path(ref.digest)

        for bad_mode in (0o464, 0o446, 0o466):
            st._invalidate_verified_local(ref.digest)
            sha_calls: list[Path] = []

            def _fake_sig(p: Path, _mode: int = bad_mode) -> tuple[int, int, int, int, int]:
                sz, mt, ct, ino, _ = orig_sig(p)
                return (sz, mt, ct, ino, _mode)

            def _spy_sha(p: Path, _calls: list[Path] = sha_calls) -> str:
                _calls.append(p)
                return orig_sha(p)

            monkeypatch.setattr(store_mod, "_blob_stat_sig", _fake_sig)
            monkeypatch.setattr(store_mod, "sha256_file", _spy_sha)

            # _mark_verified_local MUST refuse to cache group/other-writable modes!
            st._mark_verified_local(ref.digest, blob_p)
            assert ref.digest not in st._verified_local

            # _verify_or_trust_local_blob MUST hash EVERY time and NEVER cache!
            st._verify_or_trust_local_blob(ref.digest, blob_p)
            st._verify_or_trust_local_blob(ref.digest, blob_p)
            assert len(sha_calls) == 2
            assert ref.digest not in st._verified_local
            monkeypatch.undo()


def test_prefetch_non_evicting_touch_refs_and_cancel_coalescing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from work import ArtifactRef

    backing = tmp_path / "backing_ne"
    b1 = _deterministic_bytes(4096, seed=1)
    b2 = _deterministic_bytes(4096, seed=2)
    b3 = _deterministic_bytes(4096, seed=3)
    d1 = _seed_backing_blob(backing, b1)
    d2 = _seed_backing_blob(backing, b2)
    d3 = _seed_backing_blob(backing, b3)

    # 1. non_evicting=True fits only prefix within free headroom, NEVER evicts live blobs!
    with LocalStore(
        tmp_path / "cas_ne", backing_dir=backing, max_local_bytes=9000
    ) as st:
        assert st.get_bytes(d1) == b1  # 4096 bytes used -> 4904 bytes free headroom
        hb, hn = st.prefetch_blobs(
            [d2, d3], size_hints={d2: len(b2), d3: len(b3)}, non_evicting=True
        )
        assert (hb, hn) == (len(b2), 1)
        assert st.blob_path(d1).is_file()  # Live blob untouched!
        assert st.blob_path(d2).is_file()  # Fitting blob prefetched!
        assert not st.blob_path(d3).exists()  # Overflow blob skipped cleanly (zero ENOSPC)!

        # 1b. Atomic non_evicting check inside _reserve_local_capacity NEVER evicts or blocks!
        flush_calls = 0
        orig_flush = st.flush

        def _spy_flush() -> None:
            nonlocal flush_calls
            flush_calls += 1
            orig_flush()

        monkeypatch.setattr(st, "flush", _spy_flush)
        t0 = time.monotonic()
        with pytest.raises(store_mod._PrefetchSkippedNoSpace):
            st._require_blob(d3, expected_size=len(b3), non_evicting=True)
        assert time.monotonic() - t0 < 0.5
        assert flush_calls == 0
        assert st.blob_path(d1).is_file() and st.blob_path(d2).is_file()
        assert not st.blob_path(d3).exists()

        # Even if free headroom vanishes concurrently AFTER prefetch_blobs pre-check (TOCTOU),
        # _reserve_local_capacity(non_evicting=True) skips cleanly without evicting live blobs!
        st.release_mirrored_blobs([d2])
        orig_iter = st._iter_local_blobs
        injected_race = False

        def _racy_iter() -> list[store_mod._LocalBlobEntry]:
            nonlocal injected_race
            res = orig_iter()
            if not injected_race:
                injected_race = True
                # After pre-filter sees d1 only (4096 bytes), reserve 4500 bytes concurrently!
                st._reserved_bytes += 4500
            return res

        monkeypatch.setattr(st, "_iter_local_blobs", _racy_iter)
        try:
            assert st.prefetch_blobs([d2], size_hints={d2: len(b2)}, non_evicting=True) == (0, 0)
            assert st.blob_path(d1).is_file()  # Live blob d1 NOT evicted!
            assert not st.blob_path(d2).exists()
        finally:
            monkeypatch.setattr(st, "_iter_local_blobs", orig_iter)
            with st._evict_cond:
                st._reserved_bytes -= 4500
                st._evict_cond.notify_all()
        assert st.get_bytes(d2) == b2

        # 1c. _reserve_local_capacity respects cancel_event and never stalls 5s!
        cancel_res = threading.Event()
        with st._evict_cond:
            st._reserved_bytes += 5000
        try:
            threading.Timer(0.05, cancel_res.set).start()
            t_c = time.monotonic()
            with pytest.raises(store_mod._HydrationCancelled):
                with st._reserve_local_capacity(4096, cancel_event=cancel_res):
                    pass
            assert time.monotonic() - t_c < 1.0
        finally:
            with st._evict_cond:
                st._reserved_bytes -= 5000
                st._evict_cond.notify_all()

        # 2. touch_refs refreshes LRU WITHOUT reading/hashing data blobs (zero OOM/re-hash bomb)!
        # Re-hydrate d2 and d1 so both are on disk (d1 newer than d2), then touch_refs([d2])!
        assert st.get_bytes(d2) == b2
        assert st.get_bytes(d1) == b1
        assert st.blob_path(d1).is_file() and st.blob_path(d2).is_file()
        read_local_calls: list[str] = []
        orig_read_local = st.read_local_bytes_if_present

        def _spy_read_local(digest: str) -> bytes | None:
            read_local_calls.append(digest)
            return orig_read_local(digest)

        monkeypatch.setattr(st, "read_local_bytes_if_present", _spy_read_local)
        st.touch_refs([ArtifactRef(d2, len(b2), "blob")])
        assert read_local_calls == [], f"touch_refs must NEVER read blob bytes: {read_local_calls}"
        assert st.get_bytes(d3) == b3  # Forces 1 eviction -> MUST evict d1, NOT protected d2!
        assert not st.blob_path(d1).exists()
        assert st.blob_path(d2).is_file()
        assert st.blob_path(d3).is_file()

        # Manifest ref in touch_refs reads ONLY the tiny manifest JSON, NEVER its child blobs!
        manifest_bytes = json.dumps(
            {
                "kind": "manifest/v0",
                "entries": [{"path": "part.bin", "address": d2, "size": len(b2)}],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        m_ref = st.put_bytes(manifest_bytes, media_type=store_mod._MANIFEST_MT)
        m_ref = ArtifactRef(m_ref.digest, len(manifest_bytes), "manifest")
        read_local_calls.clear()
        st.touch_refs([m_ref])
        assert read_local_calls == [m_ref.digest]
        assert d2 not in read_local_calls
        monkeypatch.setattr(st, "read_local_bytes_if_present", orig_read_local)

    # 3. Cancelled background hydration yields cleanly to a coalesced foreground reader!
    chunk_sz = 16 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 2)
    big_data = _deterministic_bytes(chunk_sz * 4 + 99, seed=77)
    big_d = _seed_backing_blob(backing, big_data)
    orig_read = store_mod._read_file_chunk
    cancel_ev = threading.Event()
    first_chunk_entered = threading.Event()
    fg_waiting = threading.Event()

    def _gated_read(
        path: Path, offset: int, length: int, *, check_eof: bool = False
    ) -> bytes:
        if offset == 0 and not first_chunk_entered.is_set():
            first_chunk_entered.set()
            assert fg_waiting.wait(timeout=5.0)
            cancel_ev.set()
        return orig_read(path, offset, length, check_eof=check_eof)

    monkeypatch.setattr(store_mod, "_read_file_chunk", _gated_read)
    with LocalStore(tmp_path / "cas_cancel", backing_dir=backing) as st_c:
        bg_res: list[tuple[int, int]] = []
        fg_res: list[bytes] = []

        def _bg() -> None:
            bg_res.append(
                st_c.prefetch_blobs(
                    [big_d], size_hints={big_d: len(big_data)}, cancel_event=cancel_ev
                )
            )

        def _fg() -> None:
            assert first_chunk_entered.wait(timeout=5.0)
            # Small sleep ensures _fg enters _in_flight_hydrations wait before cancel fires.
            def _notify_soon() -> None:
                time.sleep(0.05)
                fg_waiting.set()

            threading.Thread(target=_notify_soon, daemon=True).start()
            fg_res.append(st_c.get_bytes(big_d))

        t_bg = threading.Thread(target=_bg)
        t_fg = threading.Thread(target=_fg)
        t_bg.start()
        t_fg.start()
        t_bg.join(timeout=10.0)
        t_fg.join(timeout=10.0)
        assert not t_bg.is_alive() and not t_fg.is_alive()
        assert fg_res == [big_data]
        assert not list(st_c.blobs_dir.glob(".hyd.*"))


def test_single_chunk_fuse_hydration_size_hint_mismatch_raises_integrity_error(
    tmp_path: Path,
) -> None:
    """Single-chunk FUSE hydration MUST verify exact `bytes_read == size` and raise IntegrityError."""
    backing = tmp_path / "backing_sz"
    payload = _deterministic_bytes(4096, seed=55)
    digest = _seed_backing_blob(backing, payload)
    h_hex = digest.split(":", 1)[1]
    bp = backing / "blobs" / "sha256" / h_hex[:2] / h_hex

    # Direct _hydrate_backing_blob checks: undersize, oversize, and zero hints all fail loud!
    for bad_size in (0, len(payload) - 1, len(payload) - 500, len(payload) + 1, len(payload) + 500):
        tmp_f = tmp_path / f"tmp_{bad_size}.bin"
        with pytest.raises(IntegrityError, match="size mismatch"):
            store_mod._hydrate_backing_blob(bp, tmp_f, bad_size)

    # Exact size succeeds cleanly!
    ok_tmp = tmp_path / "tmp_ok.bin"
    assert store_mod._hydrate_backing_blob(bp, ok_tmp, len(payload)) == digest
    assert ok_tmp.read_bytes() == payload

    # End-to-end via LocalStore.prefetch_blobs / _require_blob with wrong size_hints:
    with LocalStore(tmp_path / "cas_sz", backing_dir=backing) as st:
        with pytest.raises(IntegrityError, match="size mismatch"):
            st.prefetch_blobs([digest], size_hints={digest: len(payload) - 16})
        assert not st.blob_path(digest).exists()
        assert not list(st.blobs_dir.glob(".hyd.*"))
        assert digest not in st._confirmed_mirrored

        with pytest.raises(IntegrityError, match="size mismatch"):
            st._require_blob(digest, expected_size=len(payload) + 16)
        assert not st.blob_path(digest).exists()
        assert not list(st.blobs_dir.glob(".hyd.*"))
        assert digest not in st._confirmed_mirrored

        # Correct hint commits cleanly!
        assert st.prefetch_blobs([digest], size_hints={digest: len(payload)}) == (len(payload), 1)
        assert st.blob_path(digest).read_bytes() == payload


def test_posix_decoupled_pwrite_eliminates_hol_stall_and_joins_before_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSIX `_hydrate_chunks_to_temp` never stalls on HOL chunk 0 and safely closes FD."""
    from concurrent.futures import ThreadPoolExecutor

    chunk_sz = 16 * 1024
    n_chunks = 10
    payload = _deterministic_bytes(chunk_sz * (n_chunks - 1) + 777, seed=314)
    expected_digest = sha256_bytes(payload)

    # Thread-safe simulated POSIX FD table so this exact code path is verified on Windows too!
    fd_lock = threading.Lock()
    next_fd = 5000
    open_fds: dict[int, tuple[Path, bytearray]] = {}
    closed_fds: set[int] = set()
    pwrite_offsets: list[int] = []
    pread_offsets: list[int] = []
    use_after_close: list[int] = []

    def _fake_open(path_str: str, flags: int, mode: int = 0o600) -> int:
        nonlocal next_fd
        assert flags & os.O_RDWR
        p = Path(path_str)
        if p.exists():
            raise FileExistsError(path_str)
        p.write_bytes(b"")
        with fd_lock:
            fd = next_fd
            next_fd += 1
            open_fds[fd] = (p, bytearray())
            return fd

    def _fake_ftruncate(fd: int, length: int) -> None:
        with fd_lock:
            p, buf = open_fds[fd]
            buf[:] = bytearray(length)
            open_fds[fd] = (p, buf)

    def _fake_pwrite_all(wfd: int, data: bytes, offset: int) -> None:
        with fd_lock:
            if wfd not in open_fds:
                use_after_close.append(wfd)
                raise OSError("EBADF: pwrite after close")
            _, buf = open_fds[wfd]
            buf[offset : offset + len(data)] = data
            pwrite_offsets.append(offset)

    def _fake_pread_all(rfd: int, length: int, offset: int) -> bytes:
        with fd_lock:
            if rfd not in open_fds:
                use_after_close.append(rfd)
                raise OSError("EBADF: pread after close")
            _, buf = open_fds[rfd]
            pread_offsets.append(offset)
            return bytes(buf[offset : offset + length])

    def _fake_close(fd: int) -> None:
        with fd_lock:
            p, buf = open_fds.pop(fd)
            closed_fds.add(fd)
        p.write_bytes(bytes(buf))

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "open", _fake_open)
    monkeypatch.setattr(os, "ftruncate", _fake_ftruncate)
    monkeypatch.setattr(os, "close", _fake_close)
    monkeypatch.setattr(store_mod, "_pwrite_all", _fake_pwrite_all)
    monkeypatch.setattr(store_mod, "_pread_all", _fake_pread_all)

    # 1. Chunk 0 waits until chunk 8 (past max_inflight_cap=4!) has been read & written!
    #    A strict in-order window would deadlock here; decoupled pwrite completes cleanly!
    chunk8_done = threading.Event()

    def _hol_read(offset: int, length: int, _is_last: bool) -> bytes:
        idx = offset // chunk_sz
        if idx == 0:
            assert chunk8_done.wait(timeout=5.0), (
                "HOL stall: chunk 8 never ran while chunk 0 waited"
            )
        data = payload[offset : offset + length]
        if idx == 8:
            chunk8_done.set()
        return data

    out_tmp = tmp_path / "decoupled.tmp"
    actual = store_mod._hydrate_chunks_to_temp(
        out_tmp,
        len(payload),
        chunk_bytes=chunk_sz,
        max_workers=3,
        max_inflight_cap=4,
        read_chunk=_hol_read,
    )
    assert actual == expected_digest
    assert out_tmp.read_bytes() == payload
    # Chunks >= mem_cap (4) spilled to disk and were hashed via _pread_all!
    assert any(off >= 4 * chunk_sz for off in pread_offsets)
    assert len(pwrite_offsets) == n_chunks
    assert not open_fds and use_after_close == []

    # 2. Error on chunk 1 with a SHARED chunk_pool joins running chunk 0 BEFORE closing wfd!
    chunk0_in_flight = threading.Event()
    allow_chunk0_finish = threading.Event()

    def _err_read(offset: int, length: int, _is_last: bool) -> bytes:
        idx = offset // chunk_sz
        if idx == 0:
            chunk0_in_flight.set()
            assert allow_chunk0_finish.wait(timeout=5.0)
            return payload[offset : offset + length]
        if idx == 1:
            assert chunk0_in_flight.wait(timeout=5.0)
            threading.Timer(0.05, allow_chunk0_finish.set).start()
            raise IntegrityError("simulated chunk 1 failure")
        return payload[offset : offset + length]

    err_tmp = tmp_path / "err_shared.tmp"
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="test-shared-hyd") as shared_pool:
        with pytest.raises(IntegrityError, match="simulated chunk 1 failure"):
            store_mod._hydrate_chunks_to_temp(
                err_tmp,
                len(payload),
                chunk_bytes=chunk_sz,
                max_workers=3,
                max_inflight_cap=4,
                read_chunk=_err_read,
                chunk_pool=shared_pool,
            )
    assert not open_fds
    assert use_after_close == []

    # 3. Cancellation mid-flight on POSIX path raises _HydrationCancelled with 0 leaked FDs!
    cancel_ev = threading.Event()
    c_started = threading.Event()

    def _cancel_read(offset: int, length: int, _is_last: bool) -> bytes:
        if offset == 0:
            c_started.set()
            cancel_ev.set()
        else:
            c_started.wait(timeout=5.0)
        return payload[offset : offset + length]

    with pytest.raises(store_mod._HydrationCancelled):
        store_mod._hydrate_chunks_to_temp(
            tmp_path / "cancel_posix.tmp",
            len(payload),
            chunk_bytes=chunk_sz,
            max_workers=3,
            max_inflight_cap=4,
            read_chunk=_cancel_read,
            cancel_event=cancel_ev,
        )
    assert not open_fds
    assert use_after_close == []


def test_windows_shared_pool_prompt_cancel_and_zero_orphan_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-POSIX `_hydrate_chunks_to_temp` cancels promptly & drains running shared-pool tasks."""
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setattr(sys, "platform", "win32")
    chunk_sz = 16 * 1024
    n_chunks = 6
    payload = _deterministic_bytes(chunk_sz * (n_chunks - 1) + 333, seed=414)

    # 1. Prompt cancellation with a 1-worker shared pool:
    #    Chunk 0 runs while chunks 1..3 are queued; setting cancel_ev causes the main loop to
    #    wake within ~50ms, cancel queued chunks BEFORE chunk 0 exits, and join chunk 0 before
    #    returning so active_tasks == 0 and queued chunks NEVER execute!
    cancel_ev = threading.Event()
    chunk0_entered = threading.Event()
    state_lock = threading.Lock()
    active_tasks = 0
    started_chunks: set[int] = set()

    def _cancel_read(offset: int, length: int, _is_last: bool) -> bytes:
        nonlocal active_tasks
        idx = offset // chunk_sz
        with state_lock:
            active_tasks += 1
            started_chunks.add(idx)
        try:
            if idx == 0:
                chunk0_entered.set()
                # Wait for cancel_ev, then stay busy 0.15s (> 50ms poll) so main loop MUST wake
                # from wait_futures(..., timeout=0.05) and cancel queued chunks while chunk 0 runs!
                assert cancel_ev.wait(timeout=5.0)
                time.sleep(0.15)
            return payload[offset : offset + length]
        finally:
            with state_lock:
                active_tasks -= 1

    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="test-win-cancel") as shared_1:
        def _fire_cancel() -> None:
            assert chunk0_entered.wait(timeout=5.0)
            cancel_ev.set()

        t_trig = threading.Thread(target=_fire_cancel, daemon=True)
        t_trig.start()
        t0 = time.monotonic()
        with pytest.raises(store_mod._HydrationCancelled):
            store_mod._hydrate_chunks_to_temp(
                tmp_path / "win_cancel.tmp",
                len(payload),
                chunk_bytes=chunk_sz,
                max_workers=3,
                max_inflight_cap=4,
                read_chunk=_cancel_read,
                chunk_pool=shared_1,
                cancel_event=cancel_ev,
            )
        elapsed = time.monotonic() - t0
        t_trig.join(timeout=5.0)
        with state_lock:
            assert active_tasks == 0, "Orphan task still running in shared pool after cancel!"
            assert started_chunks == {0}, (
                f"Queued chunks were not cancelled promptly while chunk 0 ran: {started_chunks}"
            )
        assert elapsed < 2.0

    # 2. Chunk error with a 2-worker shared pool joins already-running sibling task before exit!
    err_lock = threading.Lock()
    err_active = 0
    chunk1_entered = threading.Event()
    chunk1_finished = threading.Event()

    def _err_read(offset: int, length: int, _is_last: bool) -> bytes:
        nonlocal err_active
        idx = offset // chunk_sz
        with err_lock:
            err_active += 1
        try:
            if idx == 1:
                chunk1_entered.set()
                time.sleep(0.12)
                chunk1_finished.set()
                return payload[offset : offset + length]
            if idx == 0:
                assert chunk1_entered.wait(timeout=5.0)
                raise IntegrityError("win chunk 0 boom")
            return payload[offset : offset + length]
        finally:
            with err_lock:
                err_active -= 1

    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="test-win-err") as shared_2:
        with pytest.raises(IntegrityError, match="win chunk 0 boom"):
            store_mod._hydrate_chunks_to_temp(
                tmp_path / "win_err.tmp",
                len(payload),
                chunk_bytes=chunk_sz,
                max_workers=2,
                max_inflight_cap=3,
                read_chunk=_err_read,
                chunk_pool=shared_2,
            )
        assert chunk1_finished.is_set(), "Returned before running chunk 1 finished!"
        with err_lock:
            assert err_active == 0


def test_posix_concurrent_prefetch_bounds_peak_ready_mem_with_shared_semaphore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Store-wide `mem_sem` caps active downloads + `ready_mem` + rereads on POSIX & Windows."""
    chunk_sz = 16 * 1024
    max_cap = 6
    n_blobs = 4
    n_chunks = 8
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 12)
    monkeypatch.setattr(store_mod, "_HYDRATE_MAX_INFLIGHT", max_cap)

    fd_lock = threading.Lock()
    next_fd = 7000
    open_fds: dict[int, tuple[Path, bytearray]] = {}

    def _fake_open(path_str: str, flags: int, mode: int = 0o600) -> int:
        nonlocal next_fd
        p = Path(path_str)
        if p.exists():
            raise FileExistsError(path_str)
        p.write_bytes(b"")
        with fd_lock:
            fd = next_fd
            next_fd += 1
            open_fds[fd] = (p, bytearray())
            return fd

    def _fake_ftruncate(fd: int, length: int) -> None:
        with fd_lock:
            p, buf = open_fds[fd]
            buf[:] = bytearray(length)
            open_fds[fd] = (p, buf)

    def _fake_pwrite_all(wfd: int, data: bytes, offset: int) -> None:
        with fd_lock:
            _, buf = open_fds[wfd]
            buf[offset : offset + len(data)] = data

    def _fake_pread_all(rfd: int, length: int, offset: int) -> bytes:
        with fd_lock:
            _, buf = open_fds[rfd]
            return bytes(buf[offset : offset + length])

    def _fake_close(fd: int) -> None:
        with fd_lock:
            p, buf = open_fds.pop(fd)
        p.write_bytes(bytes(buf))

    spilled_ev = threading.Event()

    class _TrackedSem(threading.BoundedSemaphore):
        def __init__(self, value: int) -> None:
            super().__init__(value)
            self._tlock = threading.Lock()
            self.in_use = 0
            self.peak = 0

        def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
            ok = super().acquire(blocking=blocking, timeout=timeout)
            with self._tlock:
                if ok:
                    self.in_use += 1
                    self.peak = max(self.peak, self.in_use)
            return ok

        def release(self, n: int = 1) -> None:
            with self._tlock:
                self.in_use -= n
            super().release(n)

    class _TrackedReadyBudget(store_mod._ReadyMemBudget):
        def __init__(self, cap: int) -> None:
            super().__init__(cap)
            self._track_lock = threading.Lock()
            self.peak_held = 0
            self.spills = 0

        def try_acquire(self) -> bool:
            ok = super().try_acquire()
            with self._track_lock:
                if ok:
                    self.peak_held = max(self.peak_held, self.held)
                else:
                    self.spills += 1
                    if self.spills >= 2:
                        spilled_ev.set()
            return ok

    created_sems: list[_TrackedSem] = []
    created_budgets: list[_TrackedReadyBudget] = []
    orig_bsem = threading.BoundedSemaphore
    orig_budget_cls = store_mod._ReadyMemBudget

    def _make_sem(val: int = 1) -> _TrackedSem:
        s = _TrackedSem(val)
        created_sems.append(s)
        return s

    def _make_budget(cap: int) -> _TrackedReadyBudget:
        b = _TrackedReadyBudget(cap)
        created_budgets.append(b)
        return b

    backing = tmp_path / "backing_ram"
    blobs = [_deterministic_bytes(chunk_sz * (n_chunks - 1) + 512 + i, seed=500 + i) for i in range(n_blobs)]
    digests = [_seed_backing_blob(backing, b) for b in blobs]
    hints = {d: len(b) for d, b in zip(digests, blobs, strict=True)}

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "open", _fake_open)
    monkeypatch.setattr(os, "ftruncate", _fake_ftruncate)
    monkeypatch.setattr(os, "close", _fake_close)
    monkeypatch.setattr(store_mod, "_pwrite_all", _fake_pwrite_all)
    monkeypatch.setattr(store_mod, "_pread_all", _fake_pread_all)

    # Stall chunk 0 of 2 blobs (< max_cap - ready_cap) so chunks 1..N fill ready_budget & spill!
    orig_read_chunk = store_mod._read_file_chunk
    blobs_by_hex = {d.split(":", 1)[1]: b for d, b in zip(digests, blobs, strict=True)}
    stalled_hexes = {digests[0].split(":", 1)[1], digests[2].split(":", 1)[1]}

    def _staggered_read(path: Path, offset: int, length: int, *, check_eof: bool = False) -> bytes:
        if offset == 0 and path.name in stalled_hexes:
            assert spilled_ev.wait(timeout=5.0), (
                "Expected concurrent blobs to hit shared ready_budget cap and spill"
            )
        raw = blobs_by_hex[path.name]
        return raw[offset : offset + length]

    monkeypatch.setattr(store_mod, "_read_file_chunk", _staggered_read)
    monkeypatch.setattr(threading, "BoundedSemaphore", _make_sem)
    monkeypatch.setattr(store_mod, "_ReadyMemBudget", _make_budget)
    try:
        with LocalStore(tmp_path / "cas_ram", backing_dir=backing) as st:
            # Two CONCURRENT prefetch_blobs calls share ONE store-wide semaphore & ready_budget!
            res_a: list[tuple[int, int]] = []
            res_b: list[tuple[int, int]] = []
            ta = threading.Thread(
                target=lambda: res_a.append(
                    st.prefetch_blobs(digests[:2], size_hints=hints)
                )
            )
            tb = threading.Thread(
                target=lambda: res_b.append(
                    st.prefetch_blobs(digests[2:], size_hints=hints)
                )
            )
            ta.start()
            tb.start()
            ta.join(timeout=10.0)
            tb.join(timeout=10.0)
            assert not ta.is_alive() and not tb.is_alive()
            stats_ram = st.backing_stats()
            assert stats_ram.hydrated_blobs == n_blobs
            assert stats_ram.hydrated_bytes == sum(len(b) for b in blobs)
            for d, b in zip(digests, blobs, strict=True):
                assert st.blob_path(d).read_bytes() == b
        assert len(created_sems) == 1, "Expected 1 store-wide mem_sem across concurrent calls"
        assert len(created_budgets) == 1, "Expected 1 store-wide ready_budget across calls"
        shared = created_sems[0]
        shared_budget = created_budgets[0]
        assert 0 < shared.peak <= max_cap
        assert shared_budget.cap == max_cap // 2 < max_cap
        assert shared_budget.peak_held <= shared_budget.cap
        assert shared_budget.spills > 0, "Expected over-budget chunks to spill cleanly to disk"
        assert shared_budget.held == 0, f"Leaked ready_budget slots: {shared_budget.held}"
        assert shared.in_use == 0, f"Leaked semaphore permits: {shared.in_use}"

        # Windows path ALSO enforces the exact same store-wide RAM cap + disk spill + 0 HOL stall!
        win_sem = _TrackedSem(4)
        win_budget = _TrackedReadyBudget(2)
        win_chunk7_done = threading.Event()
        monkeypatch.setattr(sys, "platform", "win32")

        def _win_staggered_read(
            offset: int, length: int, _is_last: bool
        ) -> bytes:
            idx = offset // chunk_sz
            if idx == 0:
                assert win_chunk7_done.wait(timeout=5.0), (
                    "Expected Windows path to advance past chunk 0 and spill under cap"
                )
            data = blobs[0][offset : offset + length]
            if idx == n_chunks - 1:
                win_chunk7_done.set()
            return data

        win_out = tmp_path / "win_ram_cap.tmp"
        assert (
            store_mod._hydrate_chunks_to_temp(
                win_out,
                len(blobs[0]),
                chunk_bytes=chunk_sz,
                max_workers=6,
                max_inflight_cap=4,
                read_chunk=_win_staggered_read,
                mem_sem=win_sem,
                ready_budget=win_budget,
            )
            == digests[0]
        )
        assert win_out.read_bytes() == blobs[0]
        assert 0 < win_sem.peak <= 4
        assert win_budget.peak_held <= 2
        assert win_budget.spills >= 1
        assert win_budget.held == 0
        assert win_sem.in_use == 0
        monkeypatch.setattr(sys, "platform", "linux")

        # Also verify zero permit leaks on mid-flight cancellation!
        cancel_sem = _TrackedSem(max_cap)
        cancel_budget = _TrackedReadyBudget(max_cap // 2)
        cancel_ev = threading.Event()
        got_permit = threading.Event()

        def _read_then_cancel(offset: int, length: int, _is_last: bool) -> bytes:
            idx = offset // chunk_sz
            if idx == 0:
                assert got_permit.wait(timeout=5.0)
                cancel_ev.set()
            elif idx == 1:
                threading.Timer(0.02, got_permit.set).start()
            return blobs[0][offset : offset + length]

        with pytest.raises(store_mod._HydrationCancelled):
            store_mod._hydrate_chunks_to_temp(
                tmp_path / "cancel_sem.tmp",
                len(blobs[0]),
                chunk_bytes=chunk_sz,
                max_workers=3,
                max_inflight_cap=max_cap,
                read_chunk=_read_then_cancel,
                cancel_event=cancel_ev,
                mem_sem=cancel_sem,
                ready_budget=cancel_budget,
            )
        assert cancel_sem.in_use == 0, f"Leaked semaphore permits on cancel: {cancel_sem.in_use}"
        assert cancel_budget.held == 0, f"Leaked ready_budget on cancel: {cancel_budget.held}"
        assert not open_fds
    finally:
        monkeypatch.setattr(threading, "BoundedSemaphore", orig_bsem)
        monkeypatch.setattr(store_mod, "_ReadyMemBudget", orig_budget_cls)
        monkeypatch.setattr(store_mod, "_read_file_chunk", orig_read_chunk)


def test_touch_refs_corrupt_manifest_guard_and_cancelled_hydrate_wall_s_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`touch_refs(ignore_corrupt_manifests=True)` guards bad manifests; aborted bg adds 0.0s."""
    from work import ArtifactRef

    backing = tmp_path / "backing_b13"
    good_bytes = _deterministic_bytes(2048, seed=601)
    bad_utf8 = b"\xff\xfe not utf8"
    bad_json = b"{truncated"
    bad_schema = json.dumps({"kind": "wrong/v99", "entries": []}).encode("utf-8")

    with LocalStore(
        tmp_path / "cas_touch_corrupt",
        backing_dir=backing,
        max_local_bytes=1024 * 1024,
    ) as st:
        good_ref = st.put_bytes(good_bytes)
        bad_refs = [
            ArtifactRef(st.put_bytes(bad_utf8).digest, len(bad_utf8), "manifest"),
            ArtifactRef(st.put_bytes(bad_json).digest, len(bad_json), "manifest"),
            ArtifactRef(st.put_bytes(bad_schema).digest, len(bad_schema), "manifest"),
        ]
        # Default ignore_corrupt_manifests=False stays fail-loud.
        for bad_ref in bad_refs:
            with pytest.raises((UnicodeDecodeError, ValueError)):
                st.touch_refs([bad_ref])

        # With ignore_corrupt_manifests=True, bad manifests never crash and sibling refs update LRU.
        lru_before = st._lru_access.get(good_ref.digest, 0)
        st.touch_refs([*bad_refs, good_ref], ignore_corrupt_manifests=True)
        assert st._lru_access[good_ref.digest] > lru_before

    # Cancelled background hydration MUST add strictly 0.0s to backing_stats().hydrate_wall_s!
    chunk_sz = 16 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 2)
    bg_blob = _deterministic_bytes(chunk_sz * 3 + 77, seed=602)
    fg_blob = _deterministic_bytes(4096, seed=603)
    bg_digest = _seed_backing_blob(backing, bg_blob)
    fg_digest = _seed_backing_blob(backing, fg_blob)

    orig_read_chunk = store_mod._read_file_chunk
    bg_entered = threading.Event()
    cancel_ev = threading.Event()

    def _slow_bg_read(
        path: Path, offset: int, length: int, *, check_eof: bool = False
    ) -> bytes:
        if offset == 0 and not bg_entered.is_set():
            bg_entered.set()
            time.sleep(0.22)
            cancel_ev.set()
        return orig_read_chunk(path, offset, length, check_eof=check_eof)

    monkeypatch.setattr(store_mod, "_read_file_chunk", _slow_bg_read)
    with LocalStore(tmp_path / "cas_tel1", backing_dir=backing) as st_t1:
        hb, hn = st_t1.prefetch_blobs(
            [bg_digest],
            size_hints={bg_digest: len(bg_blob)},
            cancel_event=cancel_ev,
            background=True,
        )
        assert (hb, hn) == (0, 0)
        stats1 = st_t1.backing_stats()
        assert stats1.hydrated_bytes == 0
        assert stats1.hydrate_wall_s == 0.0, (
            f"Cancelled background prefetch leaked {stats1.hydrate_wall_s}s into hydrate_wall_s"
        )

    # Overlapping aborted BG [0, ~0.25s] + completed FG [~0.16s, ~0.18s]:
    # ONLY FG's completed span is counted (NOT the aborted BG prefix)!
    bg_entered2 = threading.Event()
    release_bg2 = threading.Event()
    cancel_ev2 = threading.Event()

    def _overlap_bg_read(
        path: Path, offset: int, length: int, *, check_eof: bool = False
    ) -> bytes:
        if offset == 0 and not bg_entered2.is_set():
            bg_entered2.set()
            assert release_bg2.wait(timeout=5.0)
        return orig_read_chunk(path, offset, length, check_eof=check_eof)

    monkeypatch.setattr(store_mod, "_read_file_chunk", _overlap_bg_read)
    with LocalStore(tmp_path / "cas_tel2", backing_dir=backing) as st_t2:
        t_bg = threading.Thread(
            target=lambda: st_t2.prefetch_blobs(
                [bg_digest],
                size_hints={bg_digest: len(bg_blob)},
                cancel_event=cancel_ev2,
                background=True,
            )
        )
        t_bg.start()
        assert bg_entered2.wait(timeout=5.0)
        # Let aborted BG run for 0.18s BEFORE FG even starts!
        time.sleep(0.18)
        fg_t0 = time.monotonic()
        assert st_t2.get_bytes(fg_digest) == fg_blob
        fg_dt = time.monotonic() - fg_t0
        # Now cancel & release BG after FG finishes.
        cancel_ev2.set()
        release_bg2.set()
        t_bg.join(timeout=5.0)
        assert not t_bg.is_alive()
        stats2 = st_t2.backing_stats()
        assert stats2.hydrated_bytes == len(fg_blob)
        assert stats2.hydrated_blobs == 1
        assert 0.0 <= stats2.hydrate_wall_s <= fg_dt + 0.05
        assert stats2.hydrate_wall_s < 0.15, (
            f"Aborted BG prefix leaked into hydrate_wall_s: {stats2.hydrate_wall_s:.4f}s "
            f"(fg_dt={fg_dt:.4f}s)"
        )


def test_background_hydration_failure_never_poisons_coalesced_foreground_demand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P0 regression: speculative bg failure (wrong size_hint / OSError) never poisons fg."""
    backing = tmp_path / "backing_bg_poison"
    payload = b"abcde"
    digest = _seed_backing_blob(backing, payload)

    orig_hyd = store_mod._hydrate_backing_blob
    bg_entered = threading.Event()
    fg_joined = threading.Event()
    first_call = [True]

    def _gated_hyd(
        bp: Path,
        tmp: Path,
        size: int,
        *,
        max_workers: int | None = None,
        cancel_event: threading.Event | None = None,
        mem_sem: threading.BoundedSemaphore | None = None,
        ready_budget: store_mod._ReadyMemBudget | None = None,
    ) -> str:
        if first_call[0]:
            first_call[0] = False
            bg_entered.set()
            assert fg_joined.wait(timeout=5.0)
        return orig_hyd(
            bp,
            tmp,
            size,
            max_workers=max_workers,
            cancel_event=cancel_event,
            mem_sem=mem_sem,
            ready_budget=ready_budget,
        )

    monkeypatch.setattr(store_mod, "_hydrate_backing_blob", _gated_hyd)
    with LocalStore(tmp_path / "cas_bg_poison", backing_dir=backing) as st:
        bg_err: list[BaseException] = []
        fg_res: list[bytes] = []

        def _bg() -> None:
            try:
                # Wrong speculative size_hint=4 for 5-byte backing blob!
                st.prefetch_blobs([digest], size_hints={digest: 4}, background=True)
            except BaseException as exc:
                bg_err.append(exc)

        def _fg() -> None:
            assert bg_entered.wait(timeout=5.0)
            threading.Timer(0.05, fg_joined.set).start()
            fg_res.append(st.get_bytes(digest))

        t_bg = threading.Thread(target=_bg)
        t_fg = threading.Thread(target=_fg)
        t_bg.start()
        t_fg.start()
        t_bg.join(timeout=5.0)
        t_fg.join(timeout=5.0)
        assert not t_bg.is_alive() and not t_fg.is_alive()
        assert len(bg_err) == 1 and isinstance(bg_err[0], IntegrityError)
        assert fg_res == [b"abcde"]
        assert st.blob_path(digest).read_bytes() == b"abcde"

    # Foreground-owned failure on a genuinely corrupt backing blob STILL propagates to fg waiters!
    corrupt_d = "sha256:" + "1" * 64
    corrupt_p = backing / "blobs" / "sha256" / "11" / ("1" * 64)
    corrupt_p.parent.mkdir(parents=True, exist_ok=True)
    corrupt_p.write_bytes(b"corrupted-content")
    fg_hyd_calls = 0
    fg1_entered = threading.Event()
    fg2_joined = threading.Event()

    def _fg_corrupt_hyd(
        bp: Path,
        tmp: Path,
        size: int,
        *,
        max_workers: int | None = None,
        cancel_event: threading.Event | None = None,
        mem_sem: threading.BoundedSemaphore | None = None,
        ready_budget: store_mod._ReadyMemBudget | None = None,
    ) -> str:
        nonlocal fg_hyd_calls
        fg_hyd_calls += 1
        fg1_entered.set()
        assert fg2_joined.wait(timeout=5.0)
        return orig_hyd(
            bp,
            tmp,
            size,
            max_workers=max_workers,
            cancel_event=cancel_event,
            mem_sem=mem_sem,
            ready_budget=ready_budget,
        )

    monkeypatch.setattr(store_mod, "_hydrate_backing_blob", _fg_corrupt_hyd)
    with LocalStore(tmp_path / "cas_fg_err", backing_dir=backing) as st_fg:
        errs: list[BaseException] = []

        def _fg1() -> None:
            try:
                st_fg.get_bytes(corrupt_d)
            except BaseException as exc:
                errs.append(exc)

        def _fg2() -> None:
            assert fg1_entered.wait(timeout=5.0)
            threading.Timer(0.05, fg2_joined.set).start()
            try:
                st_fg.get_bytes(corrupt_d)
            except BaseException as exc:
                errs.append(exc)

        t1 = threading.Thread(target=_fg1)
        t2 = threading.Thread(target=_fg2)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        assert len(errs) == 2 and all(isinstance(e, IntegrityError) for e in errs)
        assert fg_hyd_calls == 1


def test_mixed_size_prefetch_avoids_small_blob_starvation_and_drops_conflicting_hints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Small blobs progress immediately alongside large blobs; conflicting size_hints stat."""
    from work import ArtifactRef

    chunk_sz = 16 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 4)

    backing = tmp_path / "backing_mix"
    large_blobs = [_deterministic_bytes(chunk_sz * 2 + 17 + i, seed=800 + i) for i in range(6)]
    small_blobs = [_deterministic_bytes(512 + i, seed=900 + i) for i in range(4)]
    large_digests = [_seed_backing_blob(backing, b) for b in large_blobs]
    small_digests = [_seed_backing_blob(backing, b) for b in small_blobs]
    large_hexes = {d.split(":", 1)[1] for d in large_digests}
    small_hexes = {d.split(":", 1)[1] for d in small_digests}

    small_done_count = 0
    small_lock = threading.Lock()
    all_small_done = threading.Event()
    orig_hyd = store_mod._hydrate_backing_blob

    def _gate_large_until_small_finish(
        bp: Path,
        tmp: Path,
        size: int,
        *,
        max_workers: int | None = None,
        cancel_event: threading.Event | None = None,
        mem_sem: threading.BoundedSemaphore | None = None,
        ready_budget: store_mod._ReadyMemBudget | None = None,
    ) -> str:
        nonlocal small_done_count
        if bp.name in large_hexes:
            assert all_small_done.wait(timeout=5.0), (
                "Small single-chunk blobs starved behind multi-chunk blobs!"
            )
        res = orig_hyd(
            bp,
            tmp,
            size,
            max_workers=max_workers,
            cancel_event=cancel_event,
            mem_sem=mem_sem,
            ready_budget=ready_budget,
        )
        if bp.name in small_hexes:
            with small_lock:
                small_done_count += 1
                if small_done_count == len(small_digests):
                    all_small_done.set()
        return res

    monkeypatch.setattr(store_mod, "_hydrate_backing_blob", _gate_large_until_small_finish)
    all_digests = [*large_digests, *small_digests]
    hints = {
        **{d: len(b) for d, b in zip(large_digests, large_blobs, strict=True)},
        **{d: len(b) for d, b in zip(small_digests, small_blobs, strict=True)},
    }
    with LocalStore(tmp_path / "cas_mix", backing_dir=backing) as st_mix:
        hb, hn = st_mix.prefetch_blobs(all_digests, size_hints=hints)
        assert hn == len(all_digests)
        assert hb == sum(hints.values())
        assert all_small_done.is_set()

    # Conflicting size_hints across refs / manifest entries fall back to authoritative stat!
    monkeypatch.setattr(store_mod, "_hydrate_backing_blob", orig_hyd)
    b5 = b"abcde"
    d5 = _seed_backing_blob(backing, b5)
    m1_bytes = json.dumps(
        {"kind": "manifest/v0", "entries": [{"path": "x", "address": d5, "size": 4}]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    m2_bytes = json.dumps(
        {"kind": "manifest/v0", "entries": [{"path": "x", "address": d5, "size": 5}]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    m1_d = _seed_backing_blob(backing, m1_bytes)
    m2_d = _seed_backing_blob(backing, m2_bytes)

    with LocalStore(tmp_path / "cas_conflict_blob", backing_dir=backing) as st_c1:
        hb1, hn1 = st_c1.prefetch_refs(
            [ArtifactRef(d5, 4, "blob"), ArtifactRef(d5, 5, "blob")]
        )
        assert (hb1, hn1) == (5, 1)
        assert st_c1.blob_path(d5).read_bytes() == b5

    with LocalStore(tmp_path / "cas_conflict_man", backing_dir=backing) as st_c2:
        hb2, hn2 = st_c2.prefetch_refs(
            [
                ArtifactRef(m1_d, len(m1_bytes), "manifest"),
                ArtifactRef(m2_d, len(m2_bytes), "manifest"),
            ]
        )
        assert hn2 == 3
        assert hb2 == len(m1_bytes) + len(m2_bytes) + 5
        assert st_c2.blob_path(d5).read_bytes() == b5


def test_hydrate_chunks_deadlock_free_single_and_multi_blob_stress(
    tmp_path: Path,
) -> None:
    """R4 P0 regression: single-blob (M=3, W=3, N=6) & multi-blob shared-sem stress never deadlock."""
    from concurrent.futures import ThreadPoolExecutor

    chunk_sz = 16 * 1024
    n_chunks = 6

    class _StrictTrackedSem(threading.BoundedSemaphore):
        def __init__(self, value: int) -> None:
            super().__init__(value)
            self._lock = threading.Lock()
            self.in_use = 0
            self.peak = 0

        def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
            ok = super().acquire(blocking=blocking, timeout=timeout)
            if ok:
                with self._lock:
                    self.in_use += 1
                    self.peak = max(self.peak, self.in_use)
            return ok

        def release(self, n: int = 1) -> None:
            with self._lock:
                self.in_use -= n
            super().release(n)

    # 1. Exact R4 single-blob repro (M=3, eff_workers=3, n_chunks=6) plus extreme M=2 and M=1:
    #    - For M=3 (ready_cap=1): hold chunk 0 until chunk 5 finishes (filling ready_mem AND
    #      spilling chunks 2..5 to ready_disk while 1 permit still drives downloads).
    #    - For M=2 (ready_cap=1): hold chunk 0 until chunk 1 finishes (saturating ready_mem with
    #      1/2 permits while chunk 0 holds the remaining active permit), then chunk 0 spills to
    #      ready_disk and main thread hashes ready_disk chunk 0 without acquiring mem_sem.
    #    - For M=1 (ready_cap=0): every chunk spills cleanly with 0 deadlock.
    for sem_cap in (3, 2, 1):
        payload = _deterministic_bytes(chunk_sz * (n_chunks - 1) + 555 + sem_cap, seed=700 + sem_cap)
        expected = sha256_bytes(payload)
        sem = _StrictTrackedSem(sem_cap)
        budget = store_mod._ReadyMemBudget(sem_cap // 2)
        target_idx = n_chunks - 1 if sem_cap >= 3 else 1
        target_done = threading.Event()
        chunk0_released = threading.Event()

        def _adv_read(
            offset: int,
            length: int,
            _is_last: bool,
            _payload: bytes = payload,
            _td: threading.Event = target_done,
            _c0: threading.Event = chunk0_released,
            _cap: int = sem_cap,
            _tidx: int = target_idx,
        ) -> bytes:
            idx = offset // chunk_sz
            if idx == 0 and _cap >= 2:
                assert _td.wait(timeout=5.0), (
                    f"Deadlock waiting for chunk {_tidx} with M={_cap}"
                )
                _c0.set()
            elif idx == 2:
                time.sleep(0.01)
            data = _payload[offset : offset + length]
            if idx == _tidx:
                _td.set()
            return data

        out_p = tmp_path / f"r4_single_m{sem_cap}.tmp"
        got_digest = store_mod._hydrate_chunks_to_temp(
            out_p,
            len(payload),
            chunk_bytes=chunk_sz,
            max_workers=sem_cap,
            max_inflight_cap=sem_cap,
            read_chunk=_adv_read,
            mem_sem=sem,
            ready_budget=budget,
        )
        assert got_digest == expected
        assert out_p.read_bytes() == payload
        assert 0 < sem.peak <= sem_cap
        assert sem.in_use == 0
        assert budget.held == 0
        if sem_cap >= 2:
            assert chunk0_released.is_set()

    # Unpaired mem_sem / ready_budget must fail loud before creating tmp!
    unpaired_tmp = tmp_path / "r5_unpaired.tmp"
    with pytest.raises(ValueError, match="mem_sem and ready_budget"):
        store_mod._hydrate_chunks_to_temp(
            unpaired_tmp,
            len(payload),
            chunk_bytes=chunk_sz,
            max_workers=2,
            max_inflight_cap=2,
            read_chunk=lambda off, length, _last: payload[off : off + length],
            mem_sem=threading.BoundedSemaphore(2),
        )
    with pytest.raises(ValueError, match="mem_sem and ready_budget"):
        store_mod._hydrate_chunks_to_temp(
            unpaired_tmp,
            len(payload),
            chunk_bytes=chunk_sz,
            max_workers=2,
            max_inflight_cap=2,
            read_chunk=lambda off, length, _last: payload[off : off + length],
            ready_budget=store_mod._ReadyMemBudget(1),
        )
    assert not unpaired_tmp.exists()

    # 2. Multi-blob deadlock stress: 4 concurrent blobs sharing ONE semaphore (M=3 and M=2),
    #    ONE ready_budget (cap = M // 2), and ONE shared 6-worker chunk pool with staggered delays.
    n_blobs = 4
    blobs = [
        _deterministic_bytes(chunk_sz * (n_chunks - 1) + 321 + i, seed=850 + i)
        for i in range(n_blobs)
    ]
    expected_digests = [sha256_bytes(b) for b in blobs]
    for m_shared in (3, 2):
        shared_sem = _StrictTrackedSem(m_shared)
        shared_budget = store_mod._ReadyMemBudget(m_shared // 2)
        results: list[str | None] = [None] * n_blobs
        errors: list[BaseException] = []
        err_lock = threading.Lock()
        start_bar = threading.Barrier(n_blobs, timeout=5.0)

        with ThreadPoolExecutor(
            max_workers=6, thread_name_prefix=f"test-r4-shared-m{m_shared}"
        ) as shared_pool:
            def _run_blob(blob_i: int, _m: int = m_shared) -> None:
                data_i = blobs[blob_i]
                out_i = tmp_path / f"r4_multi_m{_m}_{blob_i}.tmp"

                def _read_i(offset: int, length: int, _is_last: bool) -> bytes:
                    idx = offset // chunk_sz
                    if idx == 0:
                        time.sleep(0.03 + 0.01 * blob_i)
                    elif idx == 1:
                        time.sleep(0.015)
                    return data_i[offset : offset + length]

                try:
                    start_bar.wait()
                    results[blob_i] = store_mod._hydrate_chunks_to_temp(
                        out_i,
                        len(data_i),
                        chunk_bytes=chunk_sz,
                        max_workers=_m,
                        max_inflight_cap=_m,
                        read_chunk=_read_i,
                        chunk_pool=shared_pool,
                        mem_sem=shared_sem,
                        ready_budget=shared_budget,
                    )
                except BaseException as exc:
                    with err_lock:
                        errors.append(exc)

            threads = [threading.Thread(target=_run_blob, args=(i,)) for i in range(n_blobs)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
                assert not t.is_alive(), (
                    f"Deadlock detected in multi-blob shared-sem hydration (M={m_shared})!"
                )
        assert errors == []
        assert results == expected_digests
        for i, b in enumerate(blobs):
            assert (tmp_path / f"r4_multi_m{m_shared}_{i}.tmp").read_bytes() == b
        assert 0 < shared_sem.peak <= m_shared
        assert shared_sem.in_use == 0
        assert shared_budget.held == 0


def test_fuse_single_stream_uses_full_chunk_read_without_cancel_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Blocker 3: cancel_event=None reads full chunk_bytes in one read; cancelable polls chunks."""
    chunk_sz = 1 << 20  # 1 MiB
    poll_sz = 64 << 10  # 64 KiB
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_STREAM_READ_CHUNK", poll_sz)

    payload = _deterministic_bytes(512 << 10, seed=911)
    expected = sha256_bytes(payload)
    src = tmp_path / "src.bin"
    src.write_bytes(payload)

    read_sizes: list[int] = []
    orig_open = Path.open

    class _SpyReader:
        def __init__(self, inner: object, cancel_on_first: threading.Event | None) -> None:
            self._inner = inner
            self._cancel_on_first = cancel_on_first

        def read(self, n: int = -1) -> bytes:
            read_sizes.append(n)
            data: bytes = self._inner.read(n)  # type: ignore[attr-defined]
            if self._cancel_on_first is not None and data:
                self._cancel_on_first.set()
            return data

        def __enter__(self) -> _SpyReader:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.close()  # type: ignore[attr-defined]

    cancel_trigger: list[threading.Event | None] = [None]

    def _spy_open(self: Path, mode: str = "r", *a: object, **kw: object) -> object:
        fh = orig_open(self, mode, *a, **kw)  # type: ignore[call-overload]
        if self == src and mode == "rb":
            return _SpyReader(fh, cancel_trigger[0])
        return fh

    monkeypatch.setattr(Path, "open", _spy_open)

    # 1. Foreground (cancel_event=None): reads full len(payload) (<= chunk_bytes), NOT poll_sz!
    out_fg = tmp_path / "fg.tmp"
    assert store_mod._hydrate_backing_blob(src, out_fg, len(payload)) == expected
    assert out_fg.read_bytes() == payload
    assert read_sizes == [len(payload), len(payload)]  # 1 full read + 1 EOF read!

    # 2. Cancelable background (cancel_event != None): reads poll_sz chunks and aborts promptly!
    read_sizes.clear()
    ev = threading.Event()
    cancel_trigger[0] = ev
    with pytest.raises(store_mod._HydrationCancelled):
        store_mod._hydrate_backing_blob(
            src, tmp_path / "bg_cancel.tmp", len(payload), cancel_event=ev
        )
    assert read_sizes == [poll_sz]


def test_fuse_preserves_small_medium_large_scheduler_and_direct_gcs_bounds_threads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Blocker 4: FUSE keeps small/medium/large batching (zero 1-worker downgrade or 48 threads)."""
    chunk_sz = 16 * 1024
    monkeypatch.setattr(store_mod, "_HYDRATE_CHUNK_BYTES", chunk_sz)
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 16)

    backing = tmp_path / "backing_sched"
    small_blobs = [_deterministic_bytes(1024 + i, seed=1000 + i) for i in range(4)]
    medium_blobs = [_deterministic_bytes(chunk_sz * 2 + 13 + i, seed=1100 + i) for i in range(16)]
    large_blobs = [_deterministic_bytes(chunk_sz * 16 + 7 + i, seed=1200 + i) for i in range(2)]

    small_d = [_seed_backing_blob(backing, b) for b in small_blobs]
    medium_d = [_seed_backing_blob(backing, b) for b in medium_blobs]
    large_d = [_seed_backing_blob(backing, b) for b in large_blobs]
    small_hex = {d.split(":", 1)[1] for d in small_d}
    medium_hex = {d.split(":", 1)[1] for d in medium_d}
    large_hex = {d.split(":", 1)[1] for d in large_d}

    orig_hyd = store_mod._hydrate_backing_blob
    rec_lock = threading.Lock()
    order_events: list[str] = []
    medium_workers_seen: list[int | None] = []
    large_workers_seen: list[int | None] = []
    active_medium = 0
    peak_medium_outer = 0
    peak_medium_total_workers = 0
    active_large = 0
    peak_large_outer = 0

    def _spy_fuse_hyd(
        bp: Path,
        tmp: Path,
        size: int,
        *,
        max_workers: int | None = None,
        cancel_event: threading.Event | None = None,
        mem_sem: threading.BoundedSemaphore | None = None,
        ready_budget: store_mod._ReadyMemBudget | None = None,
    ) -> str:
        nonlocal active_medium, peak_medium_outer, peak_medium_total_workers
        nonlocal active_large, peak_large_outer
        is_med = bp.name in medium_hex
        is_lg = bp.name in large_hex
        with rec_lock:
            if bp.name in small_hex:
                order_events.append("small")
            elif is_med:
                order_events.append("medium")
                medium_workers_seen.append(max_workers)
                active_medium += 1
                peak_medium_outer = max(peak_medium_outer, active_medium)
                peak_medium_total_workers = max(
                    peak_medium_total_workers, active_medium * (max_workers or 1)
                )
            elif is_lg:
                order_events.append("large")
                large_workers_seen.append(max_workers)
                active_large += 1
                peak_large_outer = max(peak_large_outer, active_large)
        try:
            if is_med:
                time.sleep(0.01)
            return orig_hyd(
                bp,
                tmp,
                size,
                max_workers=max_workers,
                cancel_event=cancel_event,
                mem_sem=mem_sem,
                ready_budget=ready_budget,
            )
        finally:
            with rec_lock:
                if is_med:
                    active_medium -= 1
                elif is_lg:
                    active_large -= 1

    monkeypatch.setattr(store_mod, "_hydrate_backing_blob", _spy_fuse_hyd)
    all_d = [*large_d, *medium_d, *small_d]
    hints = {
        **{d: len(b) for d, b in zip(small_d, small_blobs, strict=True)},
        **{d: len(b) for d, b in zip(medium_d, medium_blobs, strict=True)},
        **{d: len(b) for d, b in zip(large_d, large_blobs, strict=True)},
    }
    with LocalStore(tmp_path / "cas_fuse_sched", backing_dir=backing) as st_fuse:
        hb, hn = st_fuse.prefetch_blobs(all_d, size_hints=hints)
        assert hn == len(all_d)
        assert hb == sum(hints.values())

    # 1. Exact small -> medium -> large phase ordering!
    assert order_events[:4] == ["small"] * 4
    assert order_events[4:20] == ["medium"] * 16
    assert order_events[20:] == ["large"] * 2
    # 2. Medium blobs keep per_w=4 (NEVER downgraded to 1!) and outer*per_w <= 16 (zero 48-thread)!
    assert medium_workers_seen == [4] * 16
    assert peak_medium_outer <= 4
    assert peak_medium_total_workers <= 16
    # 3. Large blobs run sequentially with full 16 workers!
    assert large_workers_seen == [16, 16]
    assert peak_large_outer == 1

    # 4. Direct GCS backend uses interleaved small-blob priority with bounded outer pool!
    monkeypatch.setattr(store_mod, "_HYDRATE_WORKERS", 4)
    gcs_large = [_deterministic_bytes(chunk_sz * 2 + i, seed=1300 + i) for i in range(6)]
    gcs_small = [_deterministic_bytes(512 + i, seed=1400 + i) for i in range(4)]
    gcs_map: dict[str, bytes] = {sha256_bytes(b): b for b in [*gcs_large, *gcs_small]}
    gcs_large_d = [sha256_bytes(b) for b in gcs_large]
    gcs_small_d = [sha256_bytes(b) for b in gcs_small]
    gcs_small_done = 0
    gcs_all_small_done = threading.Event()
    gcs_lock = threading.Lock()
    gcs_active_outer = 0
    gcs_peak_outer = 0
    gcs_multi_workers: list[int | None] = []

    class _FakeGcsBackend:
        @property
        def transport_label(self) -> str:
            return "gcs-http"

        def blob_size(
            self, digest: str, *, cancel_event: threading.Event | None = None
        ) -> int | None:
            raw = gcs_map.get(digest)
            return None if raw is None else len(raw)

        def hydrate_blob_to_temp(
            self,
            digest: str,
            tmp: Path,
            size: int,
            *,
            max_workers: int | None = None,
            cancel_event: threading.Event | None = None,
            mem_sem: threading.BoundedSemaphore | None = None,
            ready_budget: store_mod._ReadyMemBudget | None = None,
        ) -> str:
            nonlocal gcs_small_done, gcs_active_outer, gcs_peak_outer
            is_lg = digest in gcs_large_d
            with gcs_lock:
                gcs_active_outer += 1
                gcs_peak_outer = max(gcs_peak_outer, gcs_active_outer)
                if is_lg:
                    gcs_multi_workers.append(max_workers)
            try:
                if is_lg:
                    assert gcs_all_small_done.wait(timeout=5.0), (
                        "Direct GCS small blobs starved behind large blobs!"
                    )
                raw = gcs_map[digest]
                tmp.write_bytes(raw)
                if not is_lg:
                    with gcs_lock:
                        gcs_small_done += 1
                        if gcs_small_done == len(gcs_small_d):
                            gcs_all_small_done.set()
                return digest
            finally:
                with gcs_lock:
                    gcs_active_outer -= 1

        def upload_blob_write_once(self, local_blob: Path, digest: str, size: int) -> bool:
            return False

        def close(self) -> None:
            return None

    with LocalStore(
        tmp_path / "cas_gcs_sched",
        backing_dir=backing,
        backing_gcs=_FakeGcsBackend(),
    ) as st_gcs:
        gcs_all = [*gcs_large_d, *gcs_small_d]
        gcs_hints = {d: len(gcs_map[d]) for d in gcs_all}
        hb_g, hn_g = st_gcs.prefetch_blobs(gcs_all, size_hints=gcs_hints)
        assert hn_g == len(gcs_all)
        assert hb_g == sum(gcs_hints.values())
    assert gcs_all_small_done.is_set()
    assert gcs_peak_outer <= 4
    assert gcs_multi_workers == [4] * len(gcs_large_d)

