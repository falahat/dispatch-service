"""Tests for `work.gc` (`cache_stat`, `plan_gc`, `apply_gc`), `accessed_ts`, and CLI commands."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest

import work
from work import (
    ActionRecord,
    ContainerIoStats,
    Dir,
    LocalInProcExecutor,
    LocalStore,
    Provenance,
    StageRunRecord,
    apply_gc,
    cache_stat,
    cli,
    parse_duration_ms,
    parse_size_bytes,
    plan_gc,
    stage,
    use_executor,
)
from work.types import IntegrityError
from work.wire import OutputArtifact, build_run_manifest_record


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = cli.main(argv, stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def _set_blob_mtime_ms(path: Path, ts_ms: int) -> None:
    ts_s = ts_ms / 1000.0
    os.chmod(path, 0o644)
    os.utime(path, (ts_s, ts_s))
    os.chmod(path, 0o444)


def _set_db_timestamps(
    store: LocalStore,
    *,
    ac_updated: dict[str, int] | None = None,
    ac_accessed: dict[str, int | None] | None = None,
    run_created: dict[str, int] | None = None,
    run_accessed: dict[str, int | None] | None = None,
    inv_created: dict[str, int] | None = None,
) -> None:
    conn = sqlite3.connect(str(store.cas_dir / "ac.sqlite3"))
    try:
        for ak, ts in (ac_updated or {}).items():
            conn.execute("UPDATE action_cache SET updated_ts=? WHERE action_key=?", (ts, ak))
        for ak, opt_ts in (ac_accessed or {}).items():
            conn.execute("UPDATE action_cache SET accessed_ts=? WHERE action_key=?", (opt_ts, ak))
        for rid, ts in (run_created or {}).items():
            conn.execute("UPDATE runs SET created_ts=? WHERE run_id=?", (ts, rid))
        for rid, opt_ts in (run_accessed or {}).items():
            conn.execute("UPDATE runs SET accessed_ts=? WHERE run_id=?", (opt_ts, rid))
        for jid, ts in (inv_created or {}).items():
            conn.execute("UPDATE invocations SET created_ts=? WHERE job_id=?", (ts, jid))
        conn.commit()
    finally:
        conn.close()


def _make_ac_record(action_key: str, op: str, outputs: dict[str, dict[str, Any]]) -> ActionRecord:
    return ActionRecord(
        action_key=action_key,
        invocation_address="sha256:" + "0" * 64,
        op=op,
        env_compat_key="local",
        stage_code_digest="sha256:" + "1" * 64,
        semantic_params={},
        inputs={},
        outputs=outputs,
        meta={},
        provenance=Provenance(
            action_key=action_key,
            op=op,
            env_compat_key="local",
            stage_code_digest="sha256:" + "1" * 64,
        ),
    )


def test_parse_duration_and_size_validation() -> None:
    assert parse_duration_ms("30m") == 30 * 60 * 1000
    assert parse_duration_ms("48h") == 48 * 3600 * 1000
    assert parse_duration_ms("7d") == 7 * 86400 * 1000
    assert parse_duration_ms("1d12h") == 36 * 3600 * 1000
    assert parse_duration_ms("0.5h") == 1800 * 1000
    assert parse_duration_ms("2w") == 14 * 86400 * 1000
    for bad_dur in ("", "0d", "-1h", "7x", "abc", "1d-2h"):
        with pytest.raises(ValueError):
            parse_duration_ms(bad_dur)

    assert parse_size_bytes("1024") == 1024
    assert parse_size_bytes("500M") == 500 * (1024**2)
    assert parse_size_bytes("20G") == 20 * (1024**3)
    assert parse_size_bytes("20GiB") == 20 * (1024**3)
    assert parse_size_bytes("1.5K") == 1536
    for bad_sz in ("", "0", "0G", "-5G", "20PB", "abc"):
        with pytest.raises(ValueError):
            parse_size_bytes(bad_sz)


def test_legacy_sqlite_migration_adds_accessed_ts_and_preserves_data(tmp_path: Path) -> None:
    cas_dir = tmp_path / "cas"
    cas_dir.mkdir()
    db_path = cas_dir / "ac.sqlite3"
    # Create legacy schema without `accessed_ts` columns.
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        "CREATE TABLE action_cache (action_key TEXT NOT NULL, namespace TEXT NOT NULL, "
        "op TEXT NOT NULL, record_json TEXT NOT NULL, components_json TEXT, "
        "updated_ts INTEGER NOT NULL, PRIMARY KEY (action_key, namespace));"
        "CREATE TABLE refs (uri TEXT PRIMARY KEY, digest TEXT NOT NULL, "
        "media_type TEXT NOT NULL DEFAULT '', updated_ts INTEGER NOT NULL);"
        "CREATE TABLE runs (run_id TEXT PRIMARY KEY, manifest_json TEXT NOT NULL, "
        "created_ts INTEGER NOT NULL);"
    )
    digest = "sha256:" + "a" * 64
    conn.execute(
        "INSERT INTO refs (uri, digest, media_type, updated_ts) VALUES (?,?,?,?)",
        ("legacy/item", digest, "application/octet-stream", 1000),
    )
    conn.commit()
    conn.close()

    with LocalStore(cas_dir) as store:
        got = store.ref_get("ref://legacy/item")
        assert got is not None
        assert set(got.keys()) == {"uri", "digest", "media_type", "updated_ts"}
        assert got["digest"] == digest
        snap = store.gc_snapshot()
        assert len(snap.ref_rows) == 1
        assert snap.ref_rows[0][4] is not None and snap.ref_rows[0][4] > 1000


def test_gc_protects_refs_telemetry_and_grace_while_evicting_unused(tmp_path: Path) -> None:
    cas_dir = tmp_path / "cas"
    now_ms = 2_000_000_000_000
    old_ms = now_ms - 10 * 86400 * 1000  # 10 days old
    recent_ms = now_ms - 2 * 3600 * 1000  # 2 hours old
    fresh_ms = now_ms - 2 * 60 * 1000  # 2 minutes old (within 10m grace)

    with LocalStore(cas_dir) as store:
        # 1. Pinned ref:// Dir (10 days old) -> MUST NEVER be deleted.
        ref_dir = tmp_path / "ref_src"
        ref_dir.mkdir()
        (ref_dir / "pinned.bin").write_bytes(b"P" * 4096)
        (ref_dir / "shared.bin").write_bytes(b"S" * 2048)
        ref_manifest = store.put_dir(ref_dir)
        store.ref_put(
            "ref://baselines/golden",
            ref_manifest.digest,
            media_type=ref_manifest.media_type,
        )
        ref_view = store.materialize_view(ref_manifest)

        # 2. Old unpinned Dir sharing `shared.bin` + having exclusive `old.bin` -> MUST be deleted.
        old_dir = tmp_path / "old_src"
        old_dir.mkdir()
        (old_dir / "shared.bin").write_bytes(b"S" * 2048)
        (old_dir / "old.bin").write_bytes(b"O" * 8192)
        old_manifest = store.put_dir(old_dir)
        old_view = store.materialize_view(old_manifest)
        old_ak = "sha256:" + "b" * 64
        store.ac_put(
            _make_ac_record(
                old_ak,
                "demo:old",
                {
                    "out": {
                        "address": old_manifest.digest,
                        "kind": "manifest",
                        "size": old_manifest.size_bytes,
                    }
                },
            ),
            dirty=True,
        )
        store.record_run(
            "run_old_local",
            build_run_manifest_record(
                run_id="run_old_local",
                target_name="local",
                outputs=[OutputArtifact("out", "dir", old_manifest)],
            ),
        )

        # 3. Old AC entry recently hit (accessed_ts = 2h ago) -> MUST survive 7d GC!
        hit_blob = store.put_bytes(b"H" * 4096)
        hit_ak = "sha256:" + "c" * 64
        store.ac_put(
            _make_ac_record(
                hit_ak,
                "demo:hit",
                {"out": {"address": hit_blob.digest, "kind": "blob", "size": hit_blob.size_bytes}},
            ),
            dirty=True,
        )

        # 4. Old Cloud Run run manifest -> local blob evicted, remote run row KEPT!
        gcs_blob = store.put_bytes(b"G" * 4096)
        store.record_run(
            "run_old_cloud",
            build_run_manifest_record(
                run_id="run_old_cloud",
                target_name="cloudrun-l4",
                outputs=[OutputArtifact("out", "out.bin", gcs_blob)],
                bucket="my-bucket",
                cas_prefix="staging/cas",
                project="my-proj",
            ),
        )

        # 5. Fresh orphan blob within 10m grace window -> MUST survive!
        grace_blob = store.put_bytes(b"F" * 1024)

        # 6. Stale temp file older than grace window -> MUST be cleaned!
        stale_tmp = store.blobs_dir / ".put.99999.deadbeef"
        stale_tmp.write_bytes(b"T" * 512)
        os.utime(stale_tmp, (old_ms / 1000.0, old_ms / 1000.0))

        # 7. Telemetry rows -> MUST NEVER be deleted!
        store.record_stage_run(
            StageRunRecord(
                run_id="run_old_local",
                seq=0,
                ts_ms=old_ms,
                action_key=old_ak,
                op="demo:old",
                status="ok",
            )
        )
        store.record_container_io(
            ContainerIoStats(run_id="run_old_cloud", ts_ms=old_ms, runner_node="cloudrun-l4")
        )

        # Age all blobs to 10d except grace_blob (2m).
        for fanout in store.blobs_dir.iterdir():
            if not fanout.is_dir() or fanout.name.startswith("."):
                continue
            for fp in fanout.iterdir():
                ts = fresh_ms if f"sha256:{fp.name}" == grace_blob.digest else old_ms
                _set_blob_mtime_ms(fp, ts)

        _set_db_timestamps(
            store,
            ac_updated={old_ak: old_ms, hit_ak: old_ms},
            ac_accessed={old_ak: old_ms, hit_ak: recent_ms},
            run_created={"run_old_local": old_ms, "run_old_cloud": old_ms},
            run_accessed={"run_old_local": old_ms, "run_old_cloud": old_ms},
        )

        # Plan with --unused-for 7d: read-only preview must not change anything.
        plan = plan_gc(store, unused_for_ms=parse_duration_ms("7d"), now_ms=now_ms)
        assert old_manifest.digest in plan.delete_blobs
        assert gcs_blob.digest in plan.delete_blobs
        assert ref_manifest.digest not in plan.delete_blobs
        assert hit_blob.digest not in plan.delete_blobs
        assert grace_blob.digest not in plan.delete_blobs
        assert old_view in plan.delete_views
        assert ref_view not in plan.delete_views
        assert (old_ak, "dirty:local") in plan.delete_ac_keys
        assert (hit_ak, "dirty:local") not in plan.delete_ac_keys
        assert "run_old_local" in plan.delete_run_ids
        assert "run_old_cloud" not in plan.delete_run_ids  # Remote run row preserved!
        assert stale_tmp in plan.delete_temps

        # Apply GC.
        res = apply_gc(store, plan)
        assert res.applied is True
        assert res.deleted_blobs == len(plan.delete_blobs)
        assert res.deleted_views == 1
        assert res.deleted_temps == 1
        assert not old_view.exists()
        assert not stale_tmp.exists()
        assert not store.has_blob(old_manifest.digest)
        assert not store.has_blob(gcs_blob.digest)

        # Verify ref:// closure, shared blob perms, hit_blob, grace_blob, remote run, telemetry!
        assert ref_view.is_dir()
        assert store.has_blob(ref_manifest.digest)
        shared_digest = store.put_bytes(b"S" * 2048).digest
        shared_path = store.blob_path(shared_digest)
        assert shared_path.is_file()
        assert not (stat.S_IMODE(shared_path.stat().st_mode) & stat.S_IWUSR)
        assert store.get_bytes(shared_digest) == b"S" * 2048
        assert store.has_blob(hit_blob.digest)
        assert store.has_blob(grace_blob.digest)
        assert store.ac_get(old_ak, dirty=True, touch=False) is None
        assert store.ac_get(hit_ak, dirty=True, touch=False) is not None
        assert store.get_run("run_old_local", touch=False) is None
        assert store.get_run("run_old_cloud", touch=False) is not None
        assert len(store.query_stage_runs(limit=10)) == 1
        assert len(store.query_container_io(limit=10)) == 1

        # Explicit `ref_rm` unpins the asset, and a subsequent GC reclaims it!
        assert store.ref_rm("ref://baselines/golden") is True
        plan2 = plan_gc(store, unused_for_ms=parse_duration_ms("7d"), now_ms=now_ms)
        assert ref_manifest.digest in plan2.delete_blobs
        assert shared_digest in plan2.delete_blobs
        apply_gc(store, plan2)
        assert not ref_view.exists()
        assert not store.has_blob(ref_manifest.digest)
        assert not store.has_blob(shared_digest)


def test_gc_max_size_lru_order_and_ref_cap_warning(tmp_path: Path) -> None:
    cas_dir = tmp_path / "cas"
    now_ms = 2_000_000_000_000
    t_oldest = now_ms - 5 * 86400 * 1000
    t_middle = now_ms - 3 * 86400 * 1000
    t_newest = now_ms - 1 * 86400 * 1000

    with LocalStore(cas_dir) as store:
        ref_b = store.put_bytes(b"R" * 4000)
        store.ref_put("ref://keep/me", ref_b.digest)

        b1 = store.put_bytes(b"1" * 4000)
        b2 = store.put_bytes(b"2" * 4000)
        b3 = store.put_bytes(b"3" * 4000)
        for digest, ts in (
            (ref_b.digest, t_oldest),
            (b1.digest, t_oldest),
            (b2.digest, t_middle),
            (b3.digest, t_newest),
        ):
            _set_blob_mtime_ms(store.blob_path(digest), ts)
        for idx, (b, ts) in enumerate(((b1, t_oldest), (b2, t_middle), (b3, t_newest)), start=1):
            ak = f"sha256:{idx:064x}"
            store.ac_put(
                _make_ac_record(
                    ak,
                    f"op:{idx}",
                    {"out": {"address": b.digest, "kind": "blob", "size": b.size_bytes}},
                ),
                dirty=True,
            )
            _set_db_timestamps(store, ac_updated={ak: ts}, ac_accessed={ak: ts})

        # Total = 16000 B (4000 pinned + 12000 evictable). Cap 9000 -> evicts b1+b2, keeps ref+b3!
        plan = plan_gc(store, max_size_bytes=9000, now_ms=now_ms)
        assert set(plan.delete_blobs) == {b1.digest, b2.digest}
        assert plan.remaining_bytes == 8000
        assert not plan.pinned_exceeds_max_size

        # Cap 2000 (< 4000 pinned) -> evicts all 3 unpinned, keeps ref_b, flags pinned_exceeds!
        plan_tight = plan_gc(store, max_size_bytes=2000, now_ms=now_ms)
        assert set(plan_tight.delete_blobs) == {b1.digest, b2.digest, b3.digest}
        assert ref_b.digest not in plan_tight.delete_blobs
        assert plan_tight.remaining_bytes == 4000
        assert plan_tight.pinned_exceeds_max_size is True


def test_gc_fails_closed_on_corrupt_pinned_manifest(tmp_path: Path) -> None:
    cas_dir = tmp_path / "cas"
    with LocalStore(cas_dir) as store:
        mt = "application/vnd.dispatch.manifest+json"
        bad = store.put_bytes(b"not-valid-manifest-json", media_type=mt)
        store.ref_put("ref://broken/dir", bad.digest, media_type=mt)
        with pytest.raises(IntegrityError, match="Pinned ref manifest"):
            plan_gc(store, unused_for_ms=parse_duration_ms("1h"))


def test_executor_check_hit_rejects_incomplete_manifest_and_recomputes(tmp_path: Path) -> None:
    cas_dir = tmp_path / "cas"
    runs = 0

    @stage(register=False)
    def make_dir(tag: str) -> Dir[None]:
        nonlocal runs
        runs += 1
        out = work.output_dir() / "bundle"
        out.mkdir(parents=True, exist_ok=True)
        (out / "a.txt").write_text(f"a:{tag}", encoding="utf-8")
        (out / "b.txt").write_text(f"b:{tag}", encoding="utf-8")
        return Dir.from_path(out)

    with LocalStore(cas_dir) as store:
        ex = LocalInProcExecutor(store, dirty=True)
        with use_executor(ex):
            d1 = make_dir.run("v1")
            assert runs == 1
            # Second call is a cache hit.
            d2 = make_dir.run("v1")
            assert runs == 1
            assert d1.ref is not None and d2.ref is not None
            # Externally delete one child blob while leaving the manifest blob intact!
            entries = json.loads(store.get_bytes(d1.ref.digest).decode("utf-8"))["entries"]
            child_path = store.blob_path(entries[0]["address"])
            os.chmod(child_path, 0o644)
            child_path.unlink()
            # Must detect missing child, invalidate stale AC entry, and cleanly recompute!
            d3 = make_dir.run("v1")
            assert runs == 2
            assert d3.ref is not None and store.has_blob(entries[0]["address"])


def test_cli_cache_stat_and_gc_dry_run_default(tmp_path: Path) -> None:
    cas_dir = tmp_path / "cas"
    with LocalStore(cas_dir) as store:
        ref_b = store.put_bytes(b"R" * 2048)
        store.ref_put("ref://demo/keep", ref_b.digest)
        old_b = store.put_bytes(b"X" * 4096)
        old_ts = 1_000_000_000_000
        _set_blob_mtime_ms(store.blob_path(ref_b.digest), old_ts)
        _set_blob_mtime_ms(store.blob_path(old_b.digest), old_ts)

    # Bare `work cache gc` fails closed.
    rc, _, err = _run_cli(["cache", "gc", "--cas-dir", str(cas_dir)])
    assert rc == 1
    assert "--unused-for" in err and "--max-size" in err

    # `work cache stat` (text + JSON).
    rc, out, err = _run_cli(["cache", "stat", "--cas-dir", str(cas_dir)])
    assert rc == 0, err
    assert "Pinned ref:// assets (protected):" in out
    assert "Evictable cache (unpinned):" in out

    rc, out_j, err = _run_cli(["cache", "stat", "--json", "--cas-dir", str(cas_dir)])
    assert rc == 0, err
    parsed = json.loads(out_j)
    assert parsed["total_blobs"] == 2
    assert parsed["pinned_ref_blobs"] == 1
    assert parsed["evictable_blobs"] == 1

    # Dry-run by default: deletes NOTHING.
    rc, out, err = _run_cli(["cache", "gc", "--unused-for", "7d", "--cas-dir", str(cas_dir)])
    assert rc == 0, err
    assert "Dry-run preview (pass --apply to delete):" in out
    assert "1 blobs" in out
    with LocalStore(cas_dir) as store:
        assert store.has_blob(old_b.digest)
        assert store.has_blob(ref_b.digest)

    # With `--apply`: deletes old unpinned blob, keeps pinned ref.
    rc, out, err = _run_cli(
        ["cache", "gc", "--unused-for", "7d", "--apply", "--cas-dir", str(cas_dir)]
    )
    assert rc == 0, err
    assert "GC complete:" in out
    with LocalStore(cas_dir) as store:
        assert not store.has_blob(old_b.digest)
        assert store.has_blob(ref_b.digest)
        stat_after = cache_stat(store)
        assert stat_after.total_blobs == 1
        assert stat_after.evictable_blobs == 0
