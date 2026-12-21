"""Tests for the general measured cost estimator and `work plan` cost decision preview."""

from __future__ import annotations

import io
import sys
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from work import (
    DEFAULT_LINK_PROFILES,
    ActionRecord,
    LinkProfile,
    LocalStore,
    Provenance,
    StageEstimate,
    cli,
    decide_fetch_vs_recompute,
    decide_stay_vs_move,
    decide_upload_vs_skip,
)
from work.hashing import sha256_bytes


def test_fetch_vs_recompute_pose_room_scenarios() -> None:
    wan = DEFAULT_LINK_PROFILES["wan"]
    gcs = DEFAULT_LINK_PROFILES["cloud_same_region"]

    # 1. 6 GB ingest.npz over home WAN ($0.12/GB, 4 MB/s) vs 50s/$0.04 recompute -> RECOMPUTE!
    ingest = StageEstimate(compute_s=50.0, compute_usd=Decimal("0.04"), output_bytes=6_000_000_000)
    d_wan = decide_fetch_vs_recompute(ingest, wan)
    assert d_wan.action == "recompute"
    assert d_wan.chosen_s == 50.0
    assert d_wan.alt_s == pytest.approx(1500.0)
    assert d_wan.alt_usd == Decimal("0.72")
    assert "fetch 1500.0s/$0.72 vs recompute 50.0s/$0.04" in d_wan.reason

    # 2. Same 6 GB ingest.npz over same-region GCS ($0.00/GB, 300 MB/s) -> FETCH (20s vs 50s)!
    d_gcs = decide_fetch_vs_recompute(ingest, gcs)
    assert d_gcs.action == "fetch"
    assert d_gcs.chosen_s == pytest.approx(20.0)
    assert d_gcs.chosen_usd == Decimal("0.00")

    # 3. 50 MB sfm_ba over WAN (12.5s / $0.006) vs 180s / $0.05 recompute -> FETCH!
    sfm_ba = StageEstimate(compute_s=180.0, compute_usd=Decimal("0.05"), output_bytes=50_000_000)
    d_ba = decide_fetch_vs_recompute(sfm_ba, wan)
    assert d_ba.action == "fetch"
    assert d_ba.chosen_s == pytest.approx(12.5)
    assert d_ba.chosen_usd == Decimal("0.006")


def test_upload_vs_skip_pose_room_scenarios() -> None:
    gcs = DEFAULT_LINK_PROFILES["cloud_same_region"]
    lan = DEFAULT_LINK_PROFILES["lan"]

    # 1. 1.5 GB 2DGS (300s / $0.25) to same-region GCS ($0.03 storage) -> UPLOAD!
    gs2d = StageEstimate(compute_s=300.0, compute_usd=Decimal("0.25"), output_bytes=1_500_000_000)
    d_up = decide_upload_vs_skip(gs2d, gcs, async_write=True)
    assert d_up.action == "upload"
    assert d_up.chosen_usd == Decimal("0.03")

    # 2. 5s cheap 500 MB blob ($0.001 compute vs $0.01/mo storage) -> SKIP!
    cheap = StageEstimate(compute_s=5.0, compute_usd=Decimal("0.001"), output_bytes=500_000_000)
    assert decide_upload_vs_skip(cheap, gcs, async_write=True).action == "skip"

    # 3. Free local/LAN ($0 storage, $0 compute): upload iff fetch_s < compute_s (and payback).
    lan_fast = StageEstimate(compute_s=20.0, compute_usd=Decimal("0.00"), output_bytes=100_000_000)
    assert decide_upload_vs_skip(lan_fast, lan, async_write=True).action == "upload"
    lan_slow = StageEstimate(compute_s=5.0, compute_usd=Decimal("0.00"), output_bytes=1_000_000_000)
    assert decide_upload_vs_skip(lan_slow, lan, async_write=True).action == "skip"

    # 4. Synchronous blocking upload rejects low-reuse blobs whose upload time exceeds savings.
    low_reuse = StageEstimate(
        compute_s=20.0, compute_usd=Decimal("0.10"), output_bytes=1_500_000_000, reuse_prob=0.1
    )
    assert decide_upload_vs_skip(low_reuse, gcs, async_write=False).action == "skip"


def test_stay_vs_move_and_ewma_bandwidth() -> None:
    gcs = DEFAULT_LINK_PROFILES["cloud_same_region"]
    lan = DEFAULT_LINK_PROFILES["lan"]

    # 1. Infeasible locally (VRAM insufficient) -> ALWAYS move!
    d_oom = decide_stay_vs_move(
        0.0, Decimal("0.00"), 120.0, Decimal("0.15"), 25.0, 500_000_000, gcs, feasible_here=False
    )
    assert d_oom.action == "move"
    assert "infeasible" in d_oom.reason

    # 2. Stay in-container when cold start + transfer makes remote slower!
    d_stay = decide_stay_vs_move(
        18.0, Decimal("0.03"), 8.0, Decimal("0.02"), 20.0, 300_000_000, gcs, feasible_here=True
    )
    assert d_stay.action == "stay"

    # 3. Move to faster free LAN GPU when transfer + compute beats local!
    d_move = decide_stay_vs_move(
        90.0, Decimal("0.00"), 15.0, Decimal("0.00"), 0.0, 100_000_000, lan, feasible_here=True
    )
    assert d_move.action == "move"
    assert d_move.chosen_s == pytest.approx(16.0)

    # 4. Passive EWMA throughput update smoothly adapts without mutating defaults!
    orig = DEFAULT_LINK_PROFILES["wan"]
    updated = orig.observe_transfer(bytes_transferred=20_000_000, elapsed_s=2.0, alpha=0.3)
    assert orig.bandwidth_mb_s == 4.0
    assert updated.bandwidth_mb_s == pytest.approx(0.7 * 4.0 + 0.3 * 10.0)
    assert updated.observe_transfer(0, 1.0) == updated


def test_stage_estimate_from_record_and_cli_plan_cost_output(tmp_path: Path) -> None:
    pkg = tmp_path / "cost_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "heavy.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage(gpu='6g')\n"
        "def make_big(inp: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'big.bin'\n"
        "    out.write_bytes(inp.path.read_bytes())\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    cas_dir = tmp_path / "cas"
    backing_dir = tmp_path / "gcs_cas"
    src = tmp_path / "in.bin"
    src.write_bytes(b"seed")

    sys.path.insert(0, str(tmp_path))
    try:
        # Run once to populate cache, then inspect ActionRecord and overwrite metadata sizes/wall_s
        # to verify both `HIT (... -> fetch)` and `RECOMPUTE (...)` in `work plan`!
        out_buf, err_buf = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "run",
                "cost_demo.heavy:make_big",
                "--cas-dir",
                str(cas_dir),
                "--backing-cas-dir",
                str(backing_dir),
                "--input",
                f"inp={src}",
            ],
            stdout=out_buf,
            stderr=err_buf,
        )
        assert rc == 0, err_buf.getvalue()

        store = LocalStore(cas_dir, backing_dir=backing_dir)
        hist = store.ac_get_history("cost_demo__heavy__make_big", limit=1)
        assert len(hist) == 1
        ak = hist[0][0]
        rec = store.ac_get(ak, dirty=True)
        assert rec is not None

        # 1. 60 MB output, 192.40s wall on cloud_same_region (0.2s fetch) -> HIT (... -> fetch)!
        fast_fetch_rec = ActionRecord(
            rec.action_key,
            rec.invocation_address,
            rec.op,
            rec.env_compat_key,
            rec.stage_code_digest,
            rec.semantic_params,
            rec.inputs,
            {k: {**v, "size": 60_000_000} for k, v in rec.outputs.items()},
            rec.meta,
            Provenance(
                rec.action_key,
                rec.op,
                rec.env_compat_key,
                rec.stage_code_digest,
                dirty=True,
                runner_node="bigboi",
                wall_s=192.4,
            ),
            rec.code_files,
        )
        est = StageEstimate.from_action_record(fast_fetch_rec, cost_usd_per_hour=Decimal("0.90"))
        assert est.output_bytes == 60_000_000
        assert est.compute_s == 192.4
        store.ac_put(fast_fetch_rec, dirty=True)

        p_out, p_err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "plan",
                "cost_demo.heavy:make_big",
                "--cas-dir",
                str(cas_dir),
                "--backing-cas-dir",
                str(backing_dir),
                "--input",
                f"inp={src}",
            ],
            stdout=p_out,
            stderr=p_err,
        )
        assert rc == 0, p_err.getvalue()
        expected_hit = (
            "HIT (saved 192.40s from bigboi; "
            "fetch 0.2s/$0.00 vs recompute 192.4s/$0.00 -> fetch)"
        )
        assert expected_hit in p_out.getvalue()

        # 2. 60 GB output, 50s wall on cloud_same_region (200s fetch vs 50s) -> RECOMPUTE!
        slow_fetch_rec = ActionRecord(
            rec.action_key,
            rec.invocation_address,
            rec.op,
            rec.env_compat_key,
            rec.stage_code_digest,
            rec.semantic_params,
            rec.inputs,
            {k: {**v, "size": 60_000_000_000} for k, v in rec.outputs.items()},
            rec.meta,
            Provenance(
                rec.action_key,
                rec.op,
                rec.env_compat_key,
                rec.stage_code_digest,
                dirty=True,
                runner_node="bigboi",
                wall_s=50.0,
            ),
            rec.code_files,
        )
        store.ac_put(slow_fetch_rec, dirty=True)

        r_out, r_err = io.StringIO(), io.StringIO()
        rc = cli.main(
            [
                "plan",
                "cost_demo.heavy:make_big",
                "--cas-dir",
                str(cas_dir),
                "--backing-cas-dir",
                str(backing_dir),
                "--input",
                f"inp={src}",
            ],
            stdout=r_out,
            stderr=r_err,
        )
        assert rc == 0, r_err.getvalue()
        assert "RECOMPUTE (fetch 200.0s/$0.00 vs recompute 50.0s/$0.00)" in r_out.getvalue()
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "cost_demo" or name.startswith("cost_demo."):
                del sys.modules[name]


def test_cost_input_validation() -> None:
    with pytest.raises(ValueError):
        LinkProfile(0.0, Decimal("0.00"))
    with pytest.raises(ValueError):
        StageEstimate(-1.0, Decimal("0.00"), 10)
    with pytest.raises(ValueError):
        StageEstimate(1.0, Decimal("0.00"), 10, reuse_prob=1.5)
    assert sha256_bytes(b"ok").startswith("sha256:")
    _: Any = DEFAULT_LINK_PROFILES
