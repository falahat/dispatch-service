"""Focused unit tests for routing policies, empirical VRAM gating, cross-region transfer,
`run_parallel` fan-out, and `LocalStore` `max_local_bytes` LRU eviction."""

from __future__ import annotations

import errno
import io
import os
import shutil
import sys
import threading
from collections.abc import Callable, Mapping
from decimal import Decimal
from pathlib import Path

import pytest

import work
from work import (
    DEFAULT_LINK_PROFILES,
    ArtifactRef,
    AutoRoutingExecutor,
    BudgetExceededError,
    CloudRunPushExecutor,
    CloudRunTargetSpec,
    Dir,
    DryRunPlanExecutor,
    EnvLock,
    EnvSpec,
    ExecutionStatus,
    File,
    GcsCasClient,
    InputTransferSource,
    LocalInProcExecutor,
    LocalStore,
    NoQualifiedTargetError,
    PlatformConfig,
    Resources,
    StageRunRecord,
    TargetSpec,
    cli,
    describe_memory_disqualifications,
    estimate_stage_candidates,
    estimate_transfer_cost,
    execute_run_spec,
    load_platform_config,
    output_dir,
    parse_max_local_cas_bytes,
    predict_stage_memory,
    run_parallel,
    select_target,
    stage,
    use_executor,
)
from work.hashing import canonical_json, sha256_bytes
from work.planner import (
    annotate_candidates_with_input_transfers,
    resolve_handle_transfer_bytes,
)
from work.types import CasMissError


class _MemGcsTransport:
    """Fast filesystem-backed GCS transport for unit tests (zero network/subprocess)."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.uploads: list[tuple[str, str]] = []

    def _p(self, bucket: str, object_path: str) -> Path:
        return self.root / bucket / Path(*object_path.lstrip("/").split("/"))

    def exists(self, bucket: str, object_path: str) -> bool:
        return self._p(bucket, object_path).is_file()

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        p = self._p(bucket, object_path)
        return p.read_bytes() if p.is_file() else None

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        p = self._p(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        self.uploads.append((bucket, object_path))
        return True

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        p = self._p(bucket, object_path)
        if if_not_exists and p.is_file():
            return False
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, p)
        self.uploads.append((bucket, object_path))
        return True

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        p = self._p(bucket, object_path)
        if not p.is_file():
            raise CasMissError(f"gs://{bucket}/{object_path}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)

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


class _FastSimJobTransport:
    """In-process Cloud Run Job transport calling `execute_run_spec` (thread-safe)."""

    def __init__(
        self,
        gcs: _MemGcsTransport,
        *,
        scratch_root: Path,
        app_src: Path,
        barrier: threading.Barrier | None = None,
    ) -> None:
        self.gcs = gcs
        self.scratch_root = scratch_root
        self.app_src = app_src
        self.barrier = barrier
        self._lock = threading.Lock()
        self.launches: list[tuple[str, int]] = []
        self._statuses: dict[str, ExecutionStatus] = {}

    def start_execution(
        self,
        target: CloudRunTargetSpec,
        *,
        env_vars: Mapping[str, str],
        task_timeout_s: int,
    ) -> str:
        if self.barrier is not None:
            self.barrier.wait()
        with self._lock:
            idx = len(self.launches) + 1
            name = f"{target.job}-exec-{idx:03d}"
            self.launches.append((target.name, task_timeout_s))
        mount = target.gcs_cas_mount.rstrip("/") + "/"
        rel = env_vars["WORK_RUN_SPEC"][len(mount):]
        backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
        spec_p = backing / Path(*rel.split("/"))
        try:
            execute_run_spec(
                spec_p,
                cas_dir=self.scratch_root / f"cas_{idx:03d}",
                backing_dir=backing,
                app_src=self.app_src,
            )
            st = ExecutionStatus("succeeded", "ok")
        except Exception as exc:
            st = ExecutionStatus("failed", str(exc))
        with self._lock:
            self._statuses[name] = st
        return name

    def poll_execution(self, target: CloudRunTargetSpec, execution_name: str) -> ExecutionStatus:
        with self._lock:
            return self._statuses[execution_name]

    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
        with self._lock:
            self._statuses[execution_name] = ExecutionStatus("cancelled", "cancelled")


def _fleet_targets() -> tuple[
    TargetSpec, CloudRunTargetSpec, CloudRunTargetSpec, CloudRunTargetSpec
]:
    local_hw = TargetSpec("local", "local", "local", vram_mb=12288, ram_mb=32768)
    cr_l4 = CloudRunTargetSpec(
        name="cloudrun-l4",
        project="demo-proj",
        region="us-east4",
        job="job-l4",
        bucket="pose-e4",
        vram_mb=22528,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"),
    )
    cr_bw = CloudRunTargetSpec(
        name="cloudrun-blackwell",
        project="demo-proj",
        region="us-central1",
        job="job-bw",
        bucket="pose-bw-c1",
        vram_mb=91136,
        ram_mb=81920,
        cost_usd_per_hour=Decimal("3.19"),
    )
    cr_cpu = CloudRunTargetSpec(
        name="cloudrun-cpu",
        project="demo-proj",
        region="us-central1",
        job="job-cpu",
        bucket="pose-bw-c1",
        vram_mb=0,
        ram_mb=32768,
        cost_usd_per_hour=Decimal("0.30"),
    )
    return local_hw, cr_l4, cr_bw, cr_cpu


def test_routing_policy_config_cli_and_select_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Feature 1: `default_policy`, `--policy cheapest|fastest`, budget=$0 vs $5, cloudrun-cpu."""
    # 1. Config parsing & fail-loud validation of [project].default_policy
    plat_fast = tmp_path / "plat_fast.toml"
    plat_fast.write_text(
        '[project]\nname = "demo"\ndefault_env = "default"\ndefault_policy = "fastest"\n'
        '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n'
        '[targets.cloudrun-cpu]\nkind = "cloudrun"\nproject = "demo-proj"\n'
        'region = "us-central1"\njob = "job-cpu"\nbucket = "pose-bw-c1"\n'
        'vram_mb = 0\nram_mb = 32768\ncost_usd_per_hour = "0.30"\n'
        '[targets.cloudrun-blackwell]\nkind = "cloudrun"\nproject = "demo-proj"\n'
        'region = "us-central1"\njob = "job-bw"\nbucket = "pose-bw-c1"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\n',
        encoding="utf-8",
    )
    cfg = load_platform_config(plat_fast)
    assert cfg.default_policy == "fastest"
    assert cfg.targets["cloudrun-cpu"].vram_mb == 0
    assert cfg.targets["cloudrun-cpu"].bucket == cfg.targets["cloudrun-blackwell"].bucket

    for idx, bad_val in enumerate(('"turbo"', "123")):
        bad_toml = tmp_path / f"bad_{idx}.toml"
        bad_toml.write_text(
            f'[project]\nname = "demo"\ndefault_env = "default"\ndefault_policy = {bad_val}\n'
            '[envs.default]\nimage = "img:v1"\nbase_abi = "py311"\n',
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="default_policy"):
            load_platform_config(bad_toml)

    # 2. select_target under cheapest vs fastest (warm & cold)
    local_s = TargetSpec(
        "local", "local", "local", vram_mb=12288, ram_mb=32768, estimated_wall_s=300.0
    )
    l4_s = TargetSpec(
        "cloudrun-l4", "cloudrun-l4", "cloud",
        vram_mb=22528, ram_mb=32768, cost_usd_per_hour=Decimal("1.42"),
        bucket="pose-e4", estimated_wall_s=150.0,
    )
    bw_s = TargetSpec(
        "cloudrun-blackwell", "cloudrun-blackwell", "cloud",
        vram_mb=91136, ram_mb=81920, cost_usd_per_hour=Decimal("3.19"),
        bucket="pose-bw-c1", estimated_wall_s=40.0,
    )
    cpu_s = TargetSpec(
        "cloudrun-cpu", "cloudrun-cpu", "cloud",
        vram_mb=0, ram_mb=32768, cost_usd_per_hour=Decimal("0.30"),
        bucket="pose-bw-c1", estimated_wall_s=20.0,
    )
    gpu_res = Resources(gpu="required", min_vram_mb=8192)
    cpu_res = Resources(gpu="none", min_ram_mb=4096)

    # Cheapest always prefers local ($0.00) when qualified.
    assert (
        select_target(
            gpu_res, [local_s, l4_s, bw_s, cpu_s], budget_usd=Decimal("5.00"), policy="cheapest"
        ).node
        == "local"
    )
    # Fastest at budget=$0.00 excludes paid targets -> stays 100% local ($0.00)!
    assert (
        select_target(
            gpu_res, [local_s, l4_s, bw_s, cpu_s], budget_usd=Decimal("0.00"), policy="fastest"
        ).node
        == "local"
    )
    # Fastest at budget=$5.00 picks minimum predicted wall_s (Blackwell 40s < L4 150s < local 300s).
    assert (
        select_target(
            gpu_res, [local_s, l4_s, bw_s, cpu_s], budget_usd=Decimal("5.00"), policy="fastest"
        ).node
        == "cloudrun-blackwell"
    )
    # Fastest for CPU stage picks cloudrun-cpu (20s < 40s BW < 150s L4 < 300s local)!
    assert (
        select_target(
            cpu_res, [local_s, l4_s, bw_s, cpu_s], budget_usd=Decimal("5.00"), policy="fastest"
        ).node
        == "cloudrun-cpu"
    )
    # Cold stage (estimated_wall_s=None) under fastest: highest VRAM for GPU, never fabricates!
    cold_cands = [
        TargetSpec("local", "local", "local", vram_mb=12288, ram_mb=32768),
        TargetSpec(
            "cloudrun-l4", "cloudrun-l4", "cloud",
            vram_mb=22528, ram_mb=32768, cost_usd_per_hour=Decimal("1.42"),
        ),
        TargetSpec(
            "cloudrun-blackwell", "cloudrun-blackwell", "cloud",
            vram_mb=91136, ram_mb=81920, cost_usd_per_hour=Decimal("3.19"),
        ),
        TargetSpec(
            "cloudrun-cpu", "cloudrun-cpu", "cloud",
            vram_mb=0, ram_mb=65536, cost_usd_per_hour=Decimal("0.30"),
        ),
    ]
    assert (
        select_target(gpu_res, cold_cands, budget_usd=Decimal("5.00"), policy="fastest").node
        == "cloudrun-blackwell"
    )
    assert (
        select_target(gpu_res, cold_cands, budget_usd=Decimal("0.00"), policy="fastest").node
        == "local"
    )
    # Cold CPU stage: prefers highest ram_mb (BW 81920 > cpu 65536 > local/l4 32768).
    assert (
        select_target(cpu_res, cold_cands, budget_usd=Decimal("5.00"), policy="fastest").node
        == "cloudrun-blackwell"
    )
    # When ram_mb is tied on cold CPU targets, lowest $/hr wins (cloudrun-cpu $0.30 < L4 $1.42).
    tied_cpu = [
        TargetSpec(
            "cloudrun-l4", "cloudrun-l4", "cloud",
            vram_mb=22528, ram_mb=32768, cost_usd_per_hour=Decimal("1.42"),
        ),
        TargetSpec(
            "cloudrun-cpu", "cloudrun-cpu", "cloud",
            vram_mb=0, ram_mb=32768, cost_usd_per_hour=Decimal("0.30"),
        ),
    ]
    assert (
        select_target(cpu_res, tied_cpu, budget_usd=Decimal("5.00"), policy="fastest").node
        == "cloudrun-cpu"
    )

    # 3. End-to-end CLI `work plan` & `work run` respecting `--policy` & `default_policy`
    pkg_root = tmp_path / "polpkg_root"
    pkg = pkg_root / "polpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ops.py").write_text(
        "from work import File, Resources, output_dir, stage\n"
        "@stage(op='pol.gpu_step', resources=Resources(gpu='required', min_vram_mb=8192))\n"
        "def gpu_step(tag: str) -> File[None]:\n"
        "    p = output_dir() / 'g.txt'\n"
        "    p.write_text(f'gpu:{tag}', encoding='utf-8')\n"
        "    return File.from_path(p)\n",
        encoding="utf-8",
    )
    cas_dir = tmp_path / "pol_cas"
    with LocalStore(cas_dir) as st:
        for i in range(3):
            st.record_stage_run(
                StageRunRecord(
                    run_id=f"p_loc_{i}", seq=0, ts_ms=1700000000000 + i,
                    action_key=f"sha256:{i + 1:064x}", op="pol.gpu_step", status="ok",
                    runner_node="local", wall_s=300.0, peak_vram_mb=6000,
                )
            )
            st.record_stage_run(
                StageRunRecord(
                    run_id=f"p_bw_{i}", seq=0, ts_ms=1700000001000 + i,
                    action_key=f"sha256:{i + 10:064x}", op="pol.gpu_step", status="ok",
                    runner_node="cloudrun-blackwell", wall_s=40.0, peak_vram_mb=6000,
                )
            )

    gcs = _MemGcsTransport(tmp_path / "pol_gcs")
    sim = _FastSimJobTransport(gcs, scratch_root=tmp_path / "pol_sim", app_src=pkg_root)
    monkeypatch.setattr(
        cli,
        "_probe_local_target",
        lambda: TargetSpec("local", "local", "local", vram_mb=12288, ram_mb=32768),
    )
    monkeypatch.setattr(
        cli,
        "_make_cloudrun_executor",
        lambda cr_t, p_cfg, _a, *, local_store, stderr: CloudRunPushExecutor(
            cr_t, p_cfg, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
            budget_usd=Decimal("5.00"),
            cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
            job_transport=sim, local_store=local_store, poll_interval_s=0.0,
        ),
    )
    sys.path.insert(0, str(pkg_root))
    try:
        # default_policy = "fastest" at --budget 0.00 -> stays local ($0.00)!
        out0, err0 = io.StringIO(), io.StringIO()
        rc0 = cli.main(
            [
                "plan", "polpkg.ops:gpu_step", "--platform", str(plat_fast),
                "--cas-dir", str(cas_dir), "--budget", "0.00", "--param", "tag=a",
            ],
            stdout=out0, stderr=err0,
        )
        assert rc0 == 0, err0.getvalue()
        assert "policy: fastest within budget" in out0.getvalue()
        assert "-> local ($0.00)" in out0.getvalue()

        # default_policy = "fastest" at --budget 5.00 -> routes to cloudrun-blackwell (40s < 300s)!
        out5, err5 = io.StringIO(), io.StringIO()
        rc5 = cli.main(
            [
                "plan", "polpkg.ops:gpu_step", "--platform", str(plat_fast),
                "--cas-dir", str(cas_dir), "--budget", "5.00", "--param", "tag=a",
            ],
            stdout=out5, stderr=err5,
        )
        assert rc5 == 0, err5.getvalue()
        assert "-> cloudrun-blackwell (" in out5.getvalue()

        # Explicit CLI override `--policy cheapest` at --budget 5.00 -> back to local ($0.00)!
        out_c, err_c = io.StringIO(), io.StringIO()
        rc_c = cli.main(
            [
                "plan", "polpkg.ops:gpu_step", "--platform", str(plat_fast),
                "--cas-dir", str(cas_dir), "--budget", "5.00",
                "--policy", "cheapest", "--param", "tag=a",
            ],
            stdout=out_c, stderr=err_c,
        )
        assert rc_c == 0, err_c.getvalue()
        assert "-> local ($0.00)" in out_c.getvalue()

        # `work run --policy fastest --budget 5.00` actually dispatches to cloudrun-blackwell!
        out_r, err_r = io.StringIO(), io.StringIO()
        rc_r = cli.main(
            [
                "run", "polpkg.ops:gpu_step", "--platform", str(plat_fast),
                "--cas-dir", str(cas_dir), "--budget", "5.00",
                "--policy", "fastest", "--param", "tag=run1",
            ],
            stdout=out_r, stderr=err_r,
        )
        assert rc_r == 0, err_r.getvalue()
        assert [t for t, _ in sim.launches] == ["cloudrun-blackwell"]
    finally:
        sys.path.remove(str(pkg_root))
        for k in list(sys.modules):
            if k == "polpkg" or k.startswith("polpkg."):
                del sys.modules[k]


def test_empirical_peak_vram_and_rss_qualification_and_plan_reporting(
    tmp_path: Path,
) -> None:
    """Feature 2: predicted 24 GiB VRAM disqualifies 12 GB laptop & 22 GB L4 -> Blackwell."""
    local_hw, cr_l4, cr_bw, _ = _fleet_targets()
    plat = PlatformConfig(
        project_name="vram_demo",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloudrun-l4": cr_l4, "cloudrun-blackwell": cr_bw},
    )

    @stage(op="room.da3", resources=Resources(gpu="required", min_vram_mb=8192, min_ram_mb=4096))
    def room_da3(num_views: int) -> File[None]:
        p = output_dir() / "da3.bin"
        p.write_bytes(b"da3")
        return File.from_path(p)

    # Seed 3 small runs ONLY on 12 GB laptop (`local`) — Hardware Invariance extrapolates
    # `num_views=642` -> ~24,247 MB VRAM across ALL candidates!
    with LocalStore(tmp_path / "cas_vram") as store:
        for idx, (nv, vram, rss, wall) in enumerate(
            [(100, 3777, 4000, 30.0), (200, 7554, 8000, 60.0), (300, 11330, 12000, 90.0)]
        ):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"da3_loc_{idx}", seq=0, ts_ms=1700000000000 + idx,
                    action_key=f"sha256:{idx + 200:064x}", op="room.da3", status="ok",
                    runner_node="local", wall_s=wall, peak_vram_mb=vram, peak_rss_mb=rss,
                    semantic_params={"num_views": nv},
                )
            )
        pred_vram, pred_rss = predict_stage_memory(
            store, op="room.da3", semantic_params={"num_views": 642}
        )
        assert pred_vram is not None and 24000 <= pred_vram <= 24500
        assert pred_rss is not None and 25000 <= pred_rss <= 26000

        cands = (
            local_hw,
            TargetSpec.from_cloudrun_target(cr_l4),
            TargetSpec.from_cloudrun_target(cr_bw),
        )
        est_cands, _ = estimate_stage_candidates(
            store, room_da3, cands, semantic_params={"num_views": 642}
        )
        res = room_da3.resolve_resources({"num_views": 642})

        # At budget=$5.00: disqualifies 12 GB laptop & 22 GB L4 -> routes cleanly to Blackwell!
        chosen = select_target(res, est_cands, budget_usd=Decimal("5.00"))
        assert chosen.node == "cloudrun-blackwell"

        dq = describe_memory_disqualifications(res, est_cands)
        assert len(dq) == 1
        assert "predicted peak VRAM" in dq[0]
        assert "local (12288MB)" in dq[0] and "cloudrun-l4 (22528MB)" in dq[0]

        # Without Blackwell (only laptop & L4): raises NoQualifiedTargetError with exact reason!
        with pytest.raises(NoQualifiedTargetError, match="predicted peak VRAM.*local.*cloudrun-l4"):
            select_target(res, est_cands[:2], budget_usd=Decimal("5.00"))

        # At budget=$0.00 (Blackwell blocked by budget): BudgetExceededError surfaces VRAM reason!
        with pytest.raises(BudgetExceededError, match="predicted peak VRAM.*local.*cloudrun-l4"):
            select_target(res, est_cands, budget_usd=Decimal("0.00"))

        # DryRunPlanExecutor surfaces exact disqualified_reasons in plan & routes to Blackwell!
        gcs = _MemGcsTransport(tmp_path / "gcs_vram")
        planner = DryRunPlanExecutor(
            store, plat, exec_target="auto", local_target=local_hw,
            budget_usd=Decimal("5.00"), repo_root=tmp_path, dirty=True,
            cloudrun_executor_factory=lambda cr_t: CloudRunPushExecutor(
                cr_t, plat, env_lock=EnvLock(), repo_root=tmp_path, dirty=True,
                budget_usd=Decimal("5.00"),
                cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
                poll_interval_s=0.0,
            ),
        )
        planner.trace(room_da3, {"num_views": 642})
        assert len(planner.entries) == 1
        entry = planner.entries[0]
        assert entry.blocked_error is None
        assert entry.target_node == "cloudrun-blackwell"
        assert any("predicted peak VRAM" in r for r in entry.disqualified_reasons)

        # CLI formatting prints `disqualified: ...` line cleanly!
        buf = io.StringIO()
        cli._emit_planned_entry(entry, indent="  ", local_has_backing=False, stdout=buf)
        assert "disqualified: predicted peak VRAM" in buf.getvalue()

        # Pinned CloudRunPushExecutor targeting undersized L4 fails BEFORE launch!
        sim = _FastSimJobTransport(gcs, scratch_root=tmp_path / "sim_vram", app_src=tmp_path)
        l4_ex = CloudRunPushExecutor(
            cr_l4, plat, env_lock=EnvLock(), repo_root=tmp_path, dirty=True,
            budget_usd=Decimal("5.00"),
            cas_client=GcsCasClient(cr_l4.bucket, cr_l4.cas_prefix, transport=gcs),
            job_transport=sim, local_store=store, poll_interval_s=0.0,
        )
        with pytest.raises(NoQualifiedTargetError, match="predicted peak VRAM"):
            l4_ex.execute_target("mod:room_da3", room_da3, {"num_views": 642})
        assert sim.launches == []

    # Peak RSS qualification rejects under-RAM candidate cleanly.
    small_ram = TargetSpec("small", "small", "local", vram_mb=0, ram_mb=8192)
    big_ram = TargetSpec(
        "big", "big", "cloud", vram_mb=0, ram_mb=32768, cost_usd_per_hour=Decimal("0.30")
    )
    assert (
        select_target(
            Resources(gpu="none", min_ram_mb=1024),
            [small_ram, big_ram],
            budget_usd=Decimal("5.00"),
            predicted_peak_rss_mb=16000,
        ).node
        == "big"
    )
    with pytest.raises(NoQualifiedTargetError, match="predicted peak RSS 16000MB"):
        select_target(
            Resources(gpu="none", min_ram_mb=1024),
            [small_ram],
            budget_usd=Decimal("5.00"),
            predicted_peak_rss_mb=16000,
        )


def test_transfer_aware_cross_region_cost_latency_and_manifest_payload_sizing(
    tmp_path: Path,
) -> None:
    """Feature 3: honest WAN-bridged cross-bucket penalty vs same-bucket handoff & Dir sizing."""
    local_hw, cr_l4, cr_bw, cr_cpu = _fleet_targets()
    assert "cloud_cross_region" not in DEFAULT_LINK_PROFILES
    wan_link = DEFAULT_LINK_PROFILES["wan"]

    # 1. Pure transfer cost math: 10 GB in pose-bw-c1
    ten_gb_src = [
        InputTransferSource(
            size_bytes=10_000_000_000, tier="cloud",
            bucket="pose-bw-c1", cas_prefix="staging/cas",
        )
    ]
    # Same bucket & normalized prefix -> 0s / $0.00!
    assert estimate_transfer_cost(
        ten_gb_src, dst_tier="cloud",
        dst_bucket="pose-bw-c1", dst_cas_prefix="/staging/cas/",
    ) == (0.0, Decimal("0.00"))
    # Empty prefix NEVER matches non-empty prefix like "staging/cas"!
    diff_pref_s, diff_pref_usd = estimate_transfer_cost(
        ten_gb_src, dst_tier="cloud",
        dst_bucket="pose-bw-c1", dst_cas_prefix="",
    )
    assert diff_pref_s == pytest.approx(2.0 * wan_link.transfer_s(10_000_000_000))
    assert diff_pref_usd == wan_link.egress_usd(10_000_000_000)
    # Cross-bucket bridges via local WAN: download + upload!
    sr_s, sr_usd = estimate_transfer_cost(
        ten_gb_src, dst_tier="cloud",
        dst_bucket="other-c1", dst_cas_prefix="staging/cas",
    )
    assert sr_s == pytest.approx(2.0 * wan_link.transfer_s(10_000_000_000))
    assert sr_usd == wan_link.egress_usd(10_000_000_000)
    xr_s, xr_usd = estimate_transfer_cost(
        ten_gb_src, dst_tier="cloud",
        dst_bucket="pose-e4", dst_cas_prefix="staging/cas",
    )
    assert xr_s == pytest.approx(2.0 * wan_link.transfer_s(10_000_000_000))
    assert xr_usd == wan_link.egress_usd(10_000_000_000) and xr_usd is not None and xr_usd > 0
    # lan <-> cloud uses WAN upload ($0 egress) / WAN download ($0.12/GB), NEVER LAN profile!
    lan_up_s, lan_up_usd = estimate_transfer_cost(
        [InputTransferSource(size_bytes=10_000_000_000, tier="lan")],
        dst_tier="cloud", dst_bucket="pose-bw-c1", dst_cas_prefix="staging/cas",
    )
    assert lan_up_s == pytest.approx(wan_link.transfer_s(10_000_000_000))
    assert lan_up_usd == Decimal("0.00")
    lan_dn_s, lan_dn_usd = estimate_transfer_cost(ten_gb_src, dst_tier="lan")
    assert lan_dn_s == pytest.approx(wan_link.transfer_s(10_000_000_000))
    assert lan_dn_usd == wan_link.egress_usd(10_000_000_000)

    # 2. Manifest payload sizing invariant: NEVER use ArtifactRef.size_bytes (e.g. 298 B)!
    manifest_payload = canonical_json(
        {
            "kind": "manifest/v0",
            "entries": [
                {"path": "a.bin", "address": "sha256:" + "1" * 64, "size": 4_000_000_000},
                {"path": "b.bin", "address": "sha256:" + "2" * 64, "size": 4_000_000_000},
            ],
        }
    ).encode("utf-8")
    m_digest = sha256_bytes(manifest_payload)
    m_ref = ArtifactRef(m_digest, len(manifest_payload), kind="manifest")
    assert len(manifest_payload) < 500  # Tiny manifest JSON (~200 B) for an 8 GB directory!
    dir_handle: Dir[None] = Dir(ref=m_ref, filename="views")

    with LocalStore(tmp_path / "cas_manifest") as st:
        st.put_bytes(manifest_payload)
        # 2a. Summing manifest entries -> exact 8,000,000,000 B (NEVER 298 B!).
        assert resolve_handle_transfer_bytes(dir_handle, st) == 8_000_000_000

    # 2b. Unreadable manifest -> returns None (`UNKNOWN`) cross-bucket, NEVER bogus 298 B,
    #     while same-bucket target is STILL known (0.0s, $0.00)!
    assert resolve_handle_transfer_bytes(dir_handle, None) is None
    cands_raw = (
        TargetSpec.from_cloudrun_target(cr_cpu),
        TargetSpec.from_cloudrun_target(cr_l4),
    )
    annotated_unknown = annotate_candidates_with_input_transfers(
        cands_raw,
        {"views": dir_handle},
        local_store=None,
        blob_reader=None,
        ref_target_specs={m_digest: cr_bw},
    )
    cpu_ann, l4_ann = annotated_unknown
    assert cpu_ann.transfer_wall_s == 0.0 and cpu_ann.transfer_cost_usd == Decimal("0.00")
    assert l4_ann.transfer_wall_s is None and l4_ann.transfer_cost_usd is None
    assert (
        TargetSpec(
            "cloudrun-l4", "cloudrun-l4", "cloud",
            vram_mb=22528, ram_mb=32768, cost_usd_per_hour=Decimal("1.42"),
            estimated_wall_s=100.0, transfer_wall_s=None, transfer_cost_usd=None,
        ).estimated_cost_usd()
        is None
    )

    # 3. Cross-region transfer flips routing decision in BOTH cheapest and fastest!
    # 20 GB in pose-bw-c1 (us-central1):
    # - L4 (us-east4): 100s compute ($0.04) + 400s xfer ($0.40) = 500s / $0.44
    # - Blackwell (us-central1): 120s compute ($0.11) + 0s xfer ($0.00) = 120s / $0.11 -> BW wins!
    twenty_gb = [
        InputTransferSource(
            size_bytes=20_000_000_000, tier="cloud",
            bucket="pose-bw-c1", cas_prefix="staging/cas",
        )
    ]

    @stage(op="xfer.gpu", resources=Resources(gpu="required", min_vram_mb=16000))
    def xfer_gpu(views: Dir[None]) -> File[None]:
        p = output_dir() / "out.bin"
        p.write_bytes(b"ok")
        return File.from_path(p)

    with LocalStore(tmp_path / "cas_xfer") as store:
        for i in range(3):
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"x_l4_{i}", seq=0, ts_ms=1700000000000 + i,
                    action_key=f"sha256:{i + 300:064x}", op="xfer.gpu", status="ok",
                    runner_node="cloudrun-l4", wall_s=100.0, peak_vram_mb=18000,
                )
            )
            store.record_stage_run(
                StageRunRecord(
                    run_id=f"x_bw_{i}", seq=0, ts_ms=1700000001000 + i,
                    action_key=f"sha256:{i + 310:064x}", op="xfer.gpu", status="ok",
                    runner_node="cloudrun-blackwell", wall_s=120.0, peak_vram_mb=18000,
                )
            )
        gpu_cands = (
            TargetSpec.from_cloudrun_target(cr_l4),
            TargetSpec.from_cloudrun_target(cr_bw),
        )
        est_cands, _ = estimate_stage_candidates(
            store, xfer_gpu, gpu_cands, input_sources=twenty_gb
        )
        res_gpu = Resources(gpu="required", min_vram_mb=16000)
        # Without transfer penalty, L4 ($0.04, 100s) would beat Blackwell ($0.11, 120s).
        # WITH cross-region transfer penalty, Blackwell wins BOTH cheapest AND fastest!
        assert (
            select_target(res_gpu, est_cands, budget_usd=Decimal("5.00"), policy="cheapest").node
            == "cloudrun-blackwell"
        )
        assert (
            select_target(res_gpu, est_cands, budget_usd=Decimal("5.00"), policy="fastest").node
            == "cloudrun-blackwell"
        )

        # 4. AutoRoutingExecutor end-to-end: Blackwell -> CPU stage stays in pose-bw-c1 on
        #    cloudrun-cpu (0s/$0.00 transfer) instead of moving cross-region or pulling over WAN!
        pkg_root = tmp_path / "xfer_pkg_root"
        pkg = pkg_root / "xferpkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "pipe.py").write_text(
            "from work import Dir, File, Resources, output_dir, stage, workflow\n"
            "@stage(op='xferpkg.gpu_a', resources=Resources(gpu='required', min_vram_mb=48000))\n"
            "def gpu_a(tag: str) -> Dir[None]:\n"
            "    d = output_dir() / 'views'\n"
            "    d.mkdir()\n"
            "    (d / 'v.bin').write_bytes(b'data:' + tag.encode())\n"
            "    return Dir.from_path(d, filename='views')\n"
            "@stage(op='xferpkg.cpu_b', resources=Resources(gpu='none', min_ram_mb=4096))\n"
            "def cpu_b(views: Dir[None]) -> File[None]:\n"
            "    p = output_dir() / 'ba.txt'\n"
            "    p.write_bytes((views / 'v.bin').read_bytes() + b':ba')\n"
            "    return File.from_path(p)\n"
            "@workflow\n"
            "def wf(tag: str) -> File[None]:\n"
            "    return cpu_b.run(gpu_a.run(tag))\n",
            encoding="utf-8",
        )
        # Seed CPU stage telemetry on local (200s), cloudrun-l4 (25s), cloudrun-cpu (20s),
        # cloudrun-blackwell (25s) so under policy='fastest' cloudrun-cpu wins!
        for i in range(3):
            for node, ws in (
                ("local", 200.0),
                ("cloudrun-l4", 25.0),
                ("cloudrun-cpu", 20.0),
                ("cloudrun-blackwell", 25.0),
            ):
                store.record_stage_run(
                    StageRunRecord(
                        run_id=f"cpub_{node}_{i}", seq=0, ts_ms=1700000002000 + i,
                        action_key=f"sha256:{hash((node, i)) & ((1 << 64) - 1):064x}",
                        op="xferpkg.cpu_b", status="ok", runner_node=node, wall_s=ws,
                    )
                )

        plat = PlatformConfig(
            project_name="xferpkg",
            default_env="default",
            default_policy="fastest",
            envs={"default": EnvSpec("default", "img:v1", "py311")},
            targets={
                "cloudrun-l4": cr_l4,
                "cloudrun-blackwell": cr_bw,
                "cloudrun-cpu": cr_cpu,
            },
        )
        gcs = _MemGcsTransport(tmp_path / "gcs_xfer_e2e")
        sim = _FastSimJobTransport(gcs, scratch_root=tmp_path / "sim_xfer_e2e", app_src=pkg_root)

        sys.path.insert(0, str(pkg_root))
        try:
            mod = __import__("xferpkg.pipe", fromlist=["wf"])
            router = AutoRoutingExecutor(
                store, plat, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("5.00"), policy="fastest",
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("5.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=store, poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            with use_executor(router):
                res_file = mod.wf("scan1")
            assert [r.target for r in router.routed_stages] == [
                "cloudrun-blackwell", "cloudrun-cpu"
            ]
            assert [t for t, _ in sim.launches] == ["cloudrun-blackwell", "cloudrun-cpu"]
            router.ensure_handles_in_local_store(res_file)
            assert res_file.ref is not None
            assert store.get_bytes(res_file.ref.digest) == b"data:scan1:ba"
        finally:
            sys.path.remove(str(pkg_root))
            for k in list(sys.modules):
                if k == "xferpkg" or k.startswith("xferpkg."):
                    del sys.modules[k]


def test_run_parallel_contextvar_gpu_lock_budget_and_deterministic_errors(
    tmp_path: Path,
) -> None:
    """Feature 4: `run_parallel` concurrency, contextvars, GPU lock, budget, error order."""
    assert run_parallel() == ()
    assert run_parallel(lambda: 42) == (42,)
    with pytest.raises(ValueError, match="max_workers"):
        run_parallel(lambda: 1, max_workers=0)

    # 1. Contextvar propagation + isolated output_dir() + true concurrent execution via Barrier!
    barrier = threading.Barrier(2, timeout=5.0)

    @stage(op="par.cpu_str")
    def cpu_str(label: str) -> File[str]:
        barrier.wait()
        p = output_dir() / f"{label}.txt"
        p.write_text(f"val:{label}", encoding="utf-8")
        return File.from_path(p, meta=label)

    @stage(op="par.cpu_int")
    def cpu_int(n: int) -> int:
        barrier.wait()
        return n * 10

    with LocalStore(tmp_path / "cas_par") as store:
        ex = LocalInProcExecutor(store, dirty=True, run_id_prefix="par_run")
        with use_executor(ex):
            f_out, i_out = run_parallel(
                lambda: cpu_str.run("alpha"),
                lambda: cpu_int.run(7),
            )
        assert isinstance(f_out, File) and f_out.meta == "alpha"
        assert i_out == 70
        assert f_out.ref is not None and store.get_bytes(f_out.ref.digest) == b"val:alpha"
        # Unique run sequence IDs recorded without race!
        seqs = sorted(r.seq for r in ex.recorded_stage_runs)
        assert seqs == [0, 1]

        # 2. Local GPU lock serializes concurrent GPU stages (max_in_flight == 1)!
        gpu_guard = threading.Lock()
        in_flight = 0
        max_in_flight = 0

        @stage(op="par.gpu_work", resources=Resources(gpu="required", min_vram_mb=4096))
        def gpu_work(idx: int) -> int:
            nonlocal in_flight, max_in_flight
            with gpu_guard:
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
            try:
                # Yield thread briefly without long sleeps so overlapping execution would be caught.
                for _ in range(50):
                    threading.Event().wait(0.0005)
                return idx + 100
            finally:
                with gpu_guard:
                    in_flight -= 1

        with use_executor(ex):
            g_outs = run_parallel(*(lambda i=i: gpu_work.run(i) for i in range(4)))
        assert g_outs == (100, 101, 102, 103)
        assert max_in_flight == 1

    # 3. Deterministic submission-order error propagation even when branch 1 fails first!
    second_failed = threading.Event()

    def _fail_first_later() -> int:
        assert second_failed.wait(timeout=5.0)
        raise ValueError("branch-0-error")

    def _fail_second_immediately() -> int:
        second_failed.set()
        raise RuntimeError("branch-1-error")

    with pytest.raises(ValueError, match="branch-0-error"):
        run_parallel(_fail_first_later, _fail_second_immediately)

    # 4. Thread-safe budget ledger & concurrent Cloud Run fan-out + DryRunPlanExecutor safety!
    pkg_root = tmp_path / "par_cr_root"
    pkg = pkg_root / "parcr"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ops.py").write_text(
        "from decimal import Decimal\n"
        "from work import Resources, run_parallel, stage, workflow\n"
        "@stage(op='parcr.leaf', resources=Resources(gpu='required', min_vram_mb=48000))\n"
        "def leaf(k: int) -> int:\n"
        "    return k * 2\n"
        "@workflow\n"
        "def fanout() -> tuple[int, int]:\n"
        "    a, b = run_parallel(\n"
        "        lambda: leaf.submit(3, job_key='k1', budget_usd=Decimal('1.00')).value,\n"
        "        lambda: leaf.submit(4, job_key='k2', budget_usd=Decimal('1.00')).value,\n"
        "    )\n"
        "    return a, b\n",
        encoding="utf-8",
    )
    local_hw, _, cr_bw, _ = _fleet_targets()
    plat = PlatformConfig(
        project_name="parcr",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloudrun-blackwell": cr_bw},
    )
    gcs = _MemGcsTransport(tmp_path / "gcs_parcr")
    cr_barrier = threading.Barrier(2, timeout=5.0)
    sim = _FastSimJobTransport(
        gcs, scratch_root=tmp_path / "sim_parcr", app_src=pkg_root, barrier=cr_barrier
    )

    sys.path.insert(0, str(pkg_root))
    try:
        mod = __import__("parcr.ops", fromlist=["fanout"])
        with LocalStore(tmp_path / "cas_parcr") as store:
            # 4a. DryRunPlanExecutor handles run_parallel deterministically without races!
            planner = DryRunPlanExecutor(
                store, plat, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("2.00"), repo_root=pkg_root, dirty=False,
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("2.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=store, poll_interval_s=0.0,
                ),
            )
            planner.trace(mod.fanout, {})
            assert len(planner.entries) == 2
            assert all(e.blocked_error is None for e in planner.entries)

            # 4b. AutoRoutingExecutor runs both $1.00 cloud branches truly concurrently!
            router = AutoRoutingExecutor(
                store, plat, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("2.00"),
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("2.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=store, poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            with use_executor(router):
                out_a, out_b = mod.fanout()
            assert (out_a, out_b) == (6, 8)
            assert len(sim.launches) == 2
            assert router.remaining_budget_usd <= Decimal("2.00")
    finally:
        sys.path.remove(str(pkg_root))
        for k in list(sys.modules):
            if k == "parcr" or k.startswith("parcr."):
                del sys.modules[k]


def test_local_store_max_local_bytes_lru_eviction_and_unmirrored_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Feature 5: opt-in LRU eviction of verified-mirrored blobs; un-mirrored blobs stay safe."""
    # 1. WORK_MAX_LOCAL_CAS_GB parser validation
    assert parse_max_local_cas_bytes(None) is None
    assert parse_max_local_cas_bytes("  ") is None
    assert parse_max_local_cas_bytes("1") == 1024 * 1024 * 1024
    assert parse_max_local_cas_bytes("0.5") == 512 * 1024 * 1024
    for bad in ("0", "-1", "abc", "nan", "inf"):
        with pytest.raises(ValueError, match="WORK_MAX_LOCAL_CAS_GB"):
            parse_max_local_cas_bytes(bad)
    with pytest.raises(ValueError, match="max_local_bytes"):
        LocalStore(tmp_path / "bad_cap", max_local_bytes=0)

    # 2. Fail loud if max_local_bytes is provided without backing_dir!
    with pytest.raises(ValueError, match="backing_dir"):
        LocalStore(tmp_path / "cas_noback", max_local_bytes=50)

    # 3. Active LRU eviction with backing_dir: refreshes recency on read, re-hydrates cleanly!
    backing = tmp_path / "backing_lru"
    store = LocalStore(tmp_path / "cas_lru", backing_dir=backing, max_local_bytes=100)
    ref_a = store.put_bytes(b"A" * 40)
    ref_b = store.put_bytes(b"B" * 40)
    assert store.blob_path(ref_a.digest).is_file() and store.blob_path(ref_b.digest).is_file()

    # Touch A so B becomes least-recently-used!
    assert store.get_bytes(ref_a.digest) == b"A" * 40
    # Put C (40 bytes) -> 80 + 40 = 120 > 100 -> evicts B (LRU), keeps A & C!
    ref_c = store.put_bytes(b"C" * 40)
    assert not store.blob_path(ref_b.digest).exists()
    assert store.blob_path(ref_a.digest).is_file() and store.blob_path(ref_c.digest).is_file()
    # B is still transparently accessible & re-hydratable from backing_dir (evicting A, now LRU)!
    assert store.has_blob(ref_b.digest)
    assert store.blob_size(ref_b.digest) == 40
    assert store.get_bytes(ref_b.digest) == b"B" * 40
    assert store.blob_path(ref_b.digest).is_file()
    assert not store.blob_path(ref_a.digest).exists()

    # put_file also triggers LRU eviction & duplicate put_file does not falsely fail!
    src_d = tmp_path / "d.bin"
    src_d.write_bytes(b"D" * 40)
    ref_d = store.put_file(src_d)
    assert store.blob_path(ref_d.digest).is_file()
    assert not store.blob_path(ref_c.digest).exists()
    assert store.put_file(src_d).digest == ref_d.digest

    # 4. NEVER evict un-mirrored blobs; fail loud with ENOSPC if disk still cannot fit!
    unmirrored_cas = tmp_path / "cas_unmirrored"
    unmirrored_back = tmp_path / "back_unmirrored"
    # Seed a 70-byte local blob with backing_dir=None so it is NOT present on backing_dir!
    seed_local = LocalStore(unmirrored_cas)
    ref_u = seed_local.put_bytes(b"U" * 70)

    capped = LocalStore(unmirrored_cas, backing_dir=unmirrored_back, max_local_bytes=100)
    # 70 + 25 = 95 <= 100 -> fits and mirrors M to backing_dir.
    ref_m = capped.put_bytes(b"M" * 25)
    assert capped.blob_path(ref_u.digest).is_file() and capped.blob_path(ref_m.digest).is_file()
    # Incoming 50 bytes -> evicts mirrored M (25 B), leaving 70 B un-mirrored U; 70 + 50 > 100
    # -> MUST NOT evict U, and MUST fail loud with ENOSPC!
    with pytest.raises(OSError) as exc_info:
        capped.put_bytes(b"X" * 50)
    assert exc_info.value.errno == errno.ENOSPC
    assert capped.blob_path(ref_u.digest).is_file()  # Un-mirrored blob untouched!
    assert capped.get_bytes(ref_u.digest) == b"U" * 70
    assert not capped.blob_path(ref_m.digest).exists()  # Mirrored blob was evicted.

    # Single blob larger than max_local_bytes fails loud immediately!
    with pytest.raises(OSError) as big_exc:
        capped.put_bytes(b"Z" * 101)
    assert big_exc.value.errno == errno.ENOSPC

    # 5. async_backing=True flushes pending mirrors before evicting -> zero data loss!
    async_back = tmp_path / "back_async"
    with LocalStore(
        tmp_path / "cas_async", backing_dir=async_back, async_backing=True, max_local_bytes=100
    ) as astore:
        ra = astore.put_bytes(b"1" * 60)
        rb = astore.put_bytes(b"2" * 60)
        rc = astore.put_bytes(b"3" * 60)
        astore.flush()
        # All 3 blobs safely mirrored on backing_dir, while local disk holds <= 100 bytes!
        for ref, exp in ((ra, b"1" * 60), (rb, b"2" * 60), (rc, b"3" * 60)):
            assert astore.has_blob(ref.digest)
            assert astore.get_bytes(ref.digest) == exp
        local_bytes = sum(e.size_bytes for e in astore._iter_local_blobs())
        assert local_bytes <= 100

    # 6. WORK_MAX_LOCAL_CAS_GB wires cleanly into cli._open_local_store!
    monkeypatch.setenv("WORK_ALLOW_EPHEMERAL_CAS", "1")
    monkeypatch.setenv("WORK_MAX_LOCAL_CAS_GB", "0.25")
    opened = cli._open_local_store(str(tmp_path / "cas_env"), str(backing))
    assert opened.max_local_bytes == 256 * 1024 * 1024
    assert work.run_parallel is run_parallel
    assert os.environ["WORK_MAX_LOCAL_CAS_GB"] == "0.25"


def test_r1_cheapest_wan_egress_budget_pinned_plan_and_cli_unknown_xfer(
    tmp_path: Path,
) -> None:
    """R1 #2 & #3: cheapest + budget honor local WAN egress; pinned_env & CLI surface xfer."""
    from work import PlannedStageEntry

    local_hw, cr_l4, cr_bw, cr_cpu = _fleet_targets()
    cpu_res = Resources(gpu="none", min_ram_mb=4096)

    # 1. Under cheapest: 20 GB cloud input ($2.40 WAN egress on local) vs same-bucket
    #    cloudrun-cpu ($0.002 compute + $0.00 transfer) -> cloudrun-cpu wins!
    loc_wan = TargetSpec(
        "local", "local", "local", vram_mb=12288, ram_mb=32768,
        estimated_wall_s=30.0, transfer_wall_s=5000.0, transfer_cost_usd=Decimal("2.40"),
    )
    cpu_same = TargetSpec(
        "cloudrun-cpu", "cloudrun-cpu", "cloud", vram_mb=0, ram_mb=32768,
        cost_usd_per_hour=Decimal("0.30"), bucket="pose-bw-c1",
        estimated_wall_s=24.0, transfer_wall_s=0.0, transfer_cost_usd=Decimal("0.00"),
    )
    assert (
        select_target(
            cpu_res, [loc_wan, cpu_same], budget_usd=Decimal("5.00"), policy="cheapest"
        ).node
        == "cloudrun-cpu"
    )
    # Local inputs ($0.00 transfer) STILL strictly prefer local ($0.00 < $0.002)!
    loc_free = TargetSpec(
        "local", "local", "local", vram_mb=12288, ram_mb=32768,
        estimated_wall_s=30.0, transfer_wall_s=0.0, transfer_cost_usd=Decimal("0.00"),
    )
    assert (
        select_target(
            cpu_res, [loc_free, cpu_same], budget_usd=Decimal("5.00"), policy="cheapest"
        ).node
        == "local"
    )
    # Budget gate blocks local when WAN egress ($2.40) exceeds budget ($0.00 or $1.00),
    # while tiny egress quantizing to $0.00 still succeeds at budget=$0.00!
    with pytest.raises(BudgetExceededError):
        select_target(cpu_res, [loc_wan], budget_usd=Decimal("0.00"), policy="cheapest")
    with pytest.raises(BudgetExceededError):
        select_target(cpu_res, [loc_wan], budget_usd=Decimal("1.00"), policy="cheapest")
    loc_tiny = TargetSpec(
        "local", "local", "local", vram_mb=12288, ram_mb=32768,
        transfer_wall_s=0.0001, transfer_cost_usd=Decimal("0.0000000024"),
    )
    assert (
        select_target(cpu_res, [loc_tiny], budget_usd=Decimal("0.00"), policy="cheapest").node
        == "local"
    )

    # 2. DryRunPlanExecutor records real local WAN egress cost (not $0.00) AND propagates
    #    transfer_wall_s / transfer_cost_usd on pinned_env branch!
    @stage(op="r1.cpu_consume", resources=cpu_res)
    def cpu_consume(views: Dir[None]) -> File[None]:
        p = output_dir() / "out.txt"
        p.write_bytes(b"ok")
        return File.from_path(p)

    manifest_20gb = canonical_json(
        {
            "kind": "manifest/v0",
            "entries": [
                {"path": "a.bin", "address": "sha256:" + "a" * 64, "size": 20_000_000_000}
            ],
        }
    ).encode("utf-8")
    m_digest = sha256_bytes(manifest_20gb)
    m_ref = ArtifactRef(m_digest, len(manifest_20gb), kind="manifest")
    remote_dir: Dir[None] = Dir(ref=m_ref, filename="views")

    gcs = _MemGcsTransport(tmp_path / "gcs_r1_plan")
    cas_bw = GcsCasClient(cr_bw.bucket, cr_bw.cas_prefix, transport=gcs)
    cas_bw.put_bytes(manifest_20gb)
    plat_local_only = PlatformConfig(
        project_name="r1plan",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloudrun-l4": cr_l4},
    )
    with LocalStore(tmp_path / "cas_r1_plan") as st:
        # 2a. Local stage pulling 20 GB from cr_bw ($2.40 WAN egress) at budget=$5.00:
        #     records estimated_cost_usd == $2.40 (not $0.00) and deducts from remaining_budget!
        planner_loc = DryRunPlanExecutor(
            st, plat_local_only, exec_target="local", local_target=local_hw,
            budget_usd=Decimal("5.00"), repo_root=tmp_path, dirty=True,
        )
        planner_loc._ref_readers[m_digest] = cas_bw
        planner_loc._ref_target_specs[m_digest] = cr_bw
        planner_loc.trace(cpu_consume, {"views": remote_dir})
        assert len(planner_loc.entries) == 1
        loc_entry = planner_loc.entries[0]
        assert loc_entry.target_node == "local"
        assert loc_entry.estimated_cost_usd == Decimal("2.40")
        assert loc_entry.transfer_cost_usd == Decimal("2.40")
        assert planner_loc.remaining_budget_usd == Decimal("2.60")

        # 2b. Pinned Cloud Run (cr_l4 in us-east4) consuming 20 GB from cr_bw (us-central1):
        #     honest WAN-bridged transfer: 10000.0s & $2.40 on PlannedStageEntry!
        for i in range(3):
            st.record_stage_run(
                StageRunRecord(
                    run_id=f"pin_l4_{i}", seq=0, ts_ms=1700000000000 + i,
                    action_key=f"sha256:{i + 800:064x}", op="r1.cpu_consume", status="ok",
                    runner_node="cloudrun-l4", wall_s=100.0,
                )
            )
        planner_pin = DryRunPlanExecutor(
            st, plat_local_only, exec_target="cloudrun-l4", local_target=local_hw,
            budget_usd=Decimal("5.00"), repo_root=tmp_path, dirty=True,
            pinned_env="default",
            cloudrun_executor_factory=lambda cr_t: CloudRunPushExecutor(
                cr_t, plat_local_only, env_lock=EnvLock(), repo_root=tmp_path, dirty=True,
                budget_usd=Decimal("5.00"),
                cas_client=GcsCasClient(cr_t.bucket, cr_t.cas_prefix, transport=gcs),
                poll_interval_s=0.0,
            ),
        )
        planner_pin._ref_readers[m_digest] = cas_bw
        planner_pin._ref_target_specs[m_digest] = cr_bw
        planner_pin.trace(cpu_consume, {"views": remote_dir})
        assert len(planner_pin.entries) == 1
        pin_entry = planner_pin.entries[0]
        assert pin_entry.transfer_wall_s == pytest.approx(10000.0)
        assert pin_entry.transfer_cost_usd == Decimal("2.40")
        # Compute ($0.04) + WAN-bridged cross-bucket transfer ($2.40) = $2.44!
        assert pin_entry.estimated_cost_usd == Decimal("2.44")

    # 3. CLI _emit_planned_entry renders [xfer: UNKNOWN/...] whenever transfer is None!
    unk_entry = PlannedStageEntry(
        op="demo.stage", env_name="default", resources=cpu_res,
        target_node="cloudrun-l4", target_tier="cloud", cache_record=None, cached=False,
        estimated_cost_usd=None, cost_usd_per_hour=Decimal("1.42"), task_timeout_s=3600,
        max_cost_usd=Decimal("1.42"), transfer_wall_s=None, transfer_cost_usd=None,
    )
    buf_unk = io.StringIO()
    cli._emit_planned_entry(unk_entry, indent="  ", local_has_backing=False, stdout=buf_unk)
    assert "[xfer: UNKNOWN/UNKNOWN]" in buf_unk.getvalue()

    half_unk = PlannedStageEntry(
        op="demo.stage", env_name="default", resources=cpu_res,
        target_node="cloudrun-l4", target_tier="cloud", cache_record=None, cached=False,
        estimated_cost_usd=None, cost_usd_per_hour=Decimal("1.42"), task_timeout_s=3600,
        max_cost_usd=Decimal("1.42"), transfer_wall_s=None, transfer_cost_usd=Decimal("0.00"),
    )
    buf_half = io.StringIO()
    cli._emit_planned_entry(half_unk, indent="  ", local_has_backing=False, stdout=buf_half)
    assert "[xfer: UNKNOWN/$0.00]" in buf_half.getvalue()


def test_r1_local_store_concurrent_flush_mirror_gap_and_reader_pinning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1 #4a-d: concurrent flush(), reservation->mirror gap, reader pinning, _LocalBlobEntry."""
    from work import store as store_mod

    # 4a. Concurrent flush() from 2 threads both wait until in-flight mirror completes!
    mirror_started = threading.Event()
    allow_mirror_finish = threading.Event()
    orig_mirror = store_mod._mirror_file_write_once

    def _gated_mirror(src: Path, target: Path) -> bool:
        mirror_started.set()
        assert allow_mirror_finish.wait(timeout=5.0)
        return orig_mirror(src, target)

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", _gated_mirror)
    with LocalStore(
        tmp_path / "cas_flush", backing_dir=tmp_path / "back_flush",
        async_backing=True, max_local_bytes=200,
    ) as st:
        ref = st.put_bytes(b"F" * 40)
        assert mirror_started.wait(timeout=5.0)
        bp = st._backing_blob_path(ref.digest)
        assert bp is not None

        flush_done = [threading.Event(), threading.Event()]
        seen_present: list[bool] = []

        def _do_flush(idx: int) -> None:
            st.flush()
            seen_present.append(bp.is_file())
            flush_done[idx].set()

        t1 = threading.Thread(target=_do_flush, args=(0,))
        t2 = threading.Thread(target=_do_flush, args=(1,))
        t1.start()
        t2.start()
        # Neither flush() may return while mirror is still running!
        assert not flush_done[0].wait(timeout=0.05)
        assert not flush_done[1].wait(timeout=0.05)
        allow_mirror_finish.set()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        assert seen_present == [True, True]

    monkeypatch.setattr(store_mod, "_mirror_file_write_once", orig_mirror)

    # 4b & 4d. Concurrent writers under tight cap + async_backing never hit spurious ENOSPC,
    #          and _iter_local_blobs() yields typed _LocalBlobEntry records!
    with LocalStore(
        tmp_path / "cas_conc_w", backing_dir=tmp_path / "back_conc_w",
        async_backing=True, max_local_bytes=100,
    ) as st_w:
        write_barrier = threading.Barrier(2, timeout=5.0)

        def _write_blob(ch: bytes) -> ArtifactRef:
            write_barrier.wait()
            return st_w.put_bytes(ch * 60)

        ref1, ref2 = run_parallel(lambda: _write_blob(b"1"), lambda: _write_blob(b"2"))
        st_w.flush()
        entries = st_w._iter_local_blobs()
        assert entries and all(
            isinstance(e.digest, str) and isinstance(e.path, Path) and e.size_bytes == 60
            for e in entries
        )
        assert st_w.get_bytes(ref1.digest) == b"1" * 60
        assert st_w.get_bytes(ref2.digest) == b"2" * 60

    # 4c. Reader pinning prevents eviction of an actively-read LRU blob mid-read!
    with LocalStore(
        tmp_path / "cas_pin", backing_dir=tmp_path / "back_pin", max_local_bytes=100
    ) as st_p:
        ra = st_p.put_bytes(b"A" * 40)  # oldest (LRU)
        rb = st_p.put_bytes(b"B" * 40)  # newer

        # While Thread 1 pins A (LRU!), Thread 2 writes C (40 B) -> MUST evict B, NOT pinned A!
        pin_acquired = threading.Event()
        writer_done = threading.Event()

        def _pin_reader() -> None:
            with st_p.pin_blob(ra.digest) as p_a:
                pin_acquired.set()
                assert writer_done.wait(timeout=5.0)
                assert p_a.is_file() and p_a.read_bytes() == b"A" * 40

        rt = threading.Thread(target=_pin_reader)
        rt.start()
        assert pin_acquired.wait(timeout=5.0)
        rc = st_p.put_bytes(b"C" * 40)
        assert st_p.blob_path(ra.digest).is_file()  # Pinned LRU blob A was NOT evicted!
        assert not st_p.blob_path(rb.digest).exists()  # Unpinned B was evicted instead!
        assert st_p.blob_path(rc.digest).is_file()
        writer_done.set()
        rt.join(timeout=5.0)

        # Same-thread pin exceeding capacity fails immediately with ENOSPC (no self-deadlock!).
        with st_p.pin_blob(ra.digest), st_p.pin_blob(rc.digest):
            with pytest.raises(OSError) as same_t_exc:
                st_p.put_bytes(b"D" * 40)
            assert same_t_exc.value.errno == errno.ENOSPC


def test_r1_autorouting_parallel_xfer_budget_reservation_and_isolated_provenance(
    tmp_path: Path,
) -> None:
    """R1 #5a-b: atomic transfer budget pre-reservation & per-outcome provenance under parallel."""
    local_hw, cr_l4, cr_bw, _ = _fleet_targets()
    pkg_root = tmp_path / "r1_par_root"
    pkg = pkg_root / "r1par"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ops.py").write_text(
        "from work import Dir, Resources, stage\n"
        "@stage(op='r1par.alpha', resources=Resources(gpu='required', min_vram_mb=16000))\n"
        "def alpha(views: Dir[None]) -> int:\n"
        "    return 11\n"
        "@stage(op='r1par.beta', resources=Resources(gpu='required', min_vram_mb=16000))\n"
        "def beta(views: Dir[None]) -> int:\n"
        "    return 22\n",
        encoding="utf-8",
    )

    # Seed a 5 GB manifest in cr_bw (us-central1) -> WAN-bridged to cr_l4 (us-east4) costs $0.60.
    manifest_5gb = canonical_json(
        {
            "kind": "manifest/v0",
            "entries": [
                {"path": "big.bin", "address": "sha256:" + "9" * 64, "size": 5_000_000_000}
            ],
        }
    ).encode("utf-8")
    m_digest = sha256_bytes(manifest_5gb)
    m_ref = ArtifactRef(m_digest, len(manifest_5gb), kind="manifest")
    remote_dir: Dir[None] = Dir(ref=m_ref, filename="views")

    plat_l4 = PlatformConfig(
        project_name="r1par",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloudrun-l4": cr_l4},
    )
    gcs = _MemGcsTransport(tmp_path / "gcs_r1par")
    cas_bw = GcsCasClient(cr_bw.bucket, cr_bw.cas_prefix, transport=gcs)
    cas_bw.put_bytes(manifest_5gb)

    sys.path.insert(0, str(pkg_root))
    try:
        mod = __import__("r1par.ops", fromlist=["alpha", "beta"])
        with LocalStore(tmp_path / "cas_r1par") as store:
            # 5a. Pre-reservation refunds xfer_charge if transfer/launch aborts before any bytes
            #     move, AND reserves xfer_charge atomically before cross-bucket download!
            observed_rem_during_bridge: list[Decimal] = []

            class _AbortingRouter(AutoRoutingExecutor):
                def _ensure_handles_available_for_cloudrun(
                    self,
                    value: object,
                    dest_cas: GcsCasClient,
                    *,
                    on_transfer_start: Callable[[], None] | None = None,
                ) -> bool:
                    observed_rem_during_bridge.append(self.remaining_budget_usd)
                    raise RuntimeError("abort before transfer")

            abort_router = _AbortingRouter(
                store, plat_l4, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("1.00"),
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_l4, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("1.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            abort_router._ref_sources[m_digest] = cas_bw
            abort_router._ref_target_specs[m_digest] = cr_bw

            with pytest.raises(RuntimeError, match="abort before transfer"):
                with use_executor(abort_router):
                    mod.alpha.run(remote_dir)
            # During bridge, $0.60 was ALREADY atomically reserved ($1.00 - $0.60 = $0.40)!
            assert observed_rem_during_bridge == [Decimal("0.40")]
            # After abort with zero transfer/launch incurred, $0.60 was cleanly refunded!
            assert abort_router.remaining_budget_usd == Decimal("1.00")

            # 5b. Concurrent run_parallel submit() sharing ONE CloudRunPushExecutor returns
            #     isolated per-outcome Provenance (matching each branch's own op)!
            tiny_dir_path = tmp_path / "tiny_views"
            tiny_dir_path.mkdir()
            (tiny_dir_path / "f.bin").write_bytes(b"tiny")
            tiny_dir = Dir.from_path(tiny_dir_path, filename="views")

            par_barrier = threading.Barrier(2, timeout=5.0)
            sim = _FastSimJobTransport(
                gcs, scratch_root=tmp_path / "sim_r1par", app_src=pkg_root, barrier=par_barrier
            )
            router = AutoRoutingExecutor(
                store, plat_l4, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("2.00"),
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_l4, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("2.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=store, poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            with use_executor(router):
                hit_a, hit_b = run_parallel(
                    lambda: mod.alpha.submit(tiny_dir, job_key="a", budget_usd=Decimal("1.00")),
                    lambda: mod.beta.submit(tiny_dir, job_key="b", budget_usd=Decimal("1.00")),
                )
            assert hit_a.value == 11 and hit_b.value == 22
            assert hit_a.provenance.op == "r1par.alpha"
            assert hit_b.provenance.op == "r1par.beta"
            assert hit_a.provenance.action_key != hit_b.provenance.action_key
    finally:
        sys.path.remove(str(pkg_root))
        for k in list(sys.modules):
            if k == "r1par" or k.startswith("r1par."):
                del sys.modules[k]


def test_r2_unknown_xfer_fail_closed_cloud_cache_before_budget_and_symbolic_gc(
    tmp_path: Path,
) -> None:
    """R2 #1, #2, #3, #4, #6, #7: UNKNOWN transfer fail-closed, $0 cloud cache before budget,
    local fallback reservation, pre-transfer compute+estimate check, strong symbolic refs."""
    import argparse
    import gc

    from work import PlannedStageEntry
    from work.stage import _SymbolicDir

    local_hw, cr_l4, cr_bw, cr_cpu = _fleet_targets()
    cpu_res = Resources(gpu="none", min_ram_mb=4096)

    # 1. R2 #1: select_target fails closed on UNKNOWN transfer_cost_usd=None under finite budgets!
    unk_local = TargetSpec(
        "local", "local", "local", vram_mb=12288, ram_mb=32768,
        transfer_wall_s=None, transfer_cost_usd=None,
    )
    unk_cloud = TargetSpec(
        "cloudrun-l4", "cloudrun-l4", "cloud", vram_mb=22528, ram_mb=32768,
        cost_usd_per_hour=Decimal("1.42"), transfer_wall_s=None, transfer_cost_usd=None,
    )
    with pytest.raises(BudgetExceededError, match="UNKNOWN transfer cost"):
        select_target(cpu_res, [unk_local], budget_usd=Decimal("0.00"))
    with pytest.raises(BudgetExceededError, match="UNKNOWN transfer cost"):
        select_target(cpu_res, [unk_local, unk_cloud], budget_usd=Decimal("5.00"))
    # Unlimited (budget_usd=None) still qualifies hardware cleanly.
    assert select_target(cpu_res, [unk_local], budget_usd=None).node == "local"
    # Known $0.00 transfer alongside UNKNOWN target selects the known-cost target cleanly!
    known_cpu = TargetSpec(
        "cloudrun-cpu", "cloudrun-cpu", "cloud", vram_mb=0, ram_mb=32768,
        cost_usd_per_hour=Decimal("0.30"), transfer_wall_s=0.0, transfer_cost_usd=Decimal("0.00"),
    )
    assert (
        select_target(cpu_res, [unk_local, known_cpu], budget_usd=Decimal("5.00")).node
        == "cloudrun-cpu"
    )

    # 1b. R2 #1: CLI _emit_planned_entry renders local (UNKNOWN), NEVER local ($0.00)!
    unk_loc_entry = PlannedStageEntry(
        op="demo.loc", env_name="default", resources=cpu_res,
        target_node="local", target_tier="local", cache_record=None, cached=False,
        estimated_cost_usd=None, cost_usd_per_hour=Decimal("0.00"), task_timeout_s=None,
        transfer_wall_s=None, transfer_cost_usd=None,
    )
    buf_loc = io.StringIO()
    cli._emit_planned_entry(unk_loc_entry, indent="  ", local_has_backing=False, stdout=buf_loc)
    assert "local (UNKNOWN)" in buf_loc.getvalue()
    assert "local ($0.00)" not in buf_loc.getvalue()
    assert "[xfer: UNKNOWN/UNKNOWN]" in buf_loc.getvalue()

    # 1c. R2 #1: _resolve_policy_arg reads args.policy directly (no silent getattr fallback)!
    plat_min = PlatformConfig(
        project_name="pol", default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
    )
    with pytest.raises(AttributeError):
        cli._resolve_policy_arg(argparse.Namespace(), plat_min)

    # 2. R2 #7: Untracked remote handle (h.ref != None, not local, not in ref_target_specs)
    #    MUST report UNKNOWN (None, None), NEVER (0.0, $0.00)!
    untracked_ref = ArtifactRef("sha256:" + "e" * 64, 1_000_000, kind="blob")
    untracked_file: File[None] = File(ref=untracked_ref, filename="remote.bin")
    cands_u = annotate_candidates_with_input_transfers(
        (local_hw, TargetSpec.from_cloudrun_target(cr_l4)),
        {"x": untracked_file},
        local_store=None,
        blob_reader=None,
        ref_target_specs={},
    )
    for c in cands_u:
        assert c.transfer_wall_s is None and c.transfer_cost_usd is None
    # DryRunPlanExecutor STILL fails closed on a concrete untracked remote handle even at $5.00!
    with LocalStore(tmp_path / "cas_untracked_plan") as st_u:
        @stage(op="r2.untracked_in", resources=cpu_res)
        def untracked_in(x: File[None]) -> int:
            return 1

        plat_u = PlatformConfig(
            project_name="r2u", default_env="default",
            envs={"default": EnvSpec("default", "img:v1", "py311")},
            targets={"cloudrun-l4": cr_l4},
        )
        planner_u = DryRunPlanExecutor(
            st_u, plat_u, exec_target="auto", local_target=local_hw,
            budget_usd=Decimal("5.00"), repo_root=tmp_path, dirty=True,
            cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                t, plat_u, env_lock=EnvLock(), repo_root=tmp_path, dirty=True,
                budget_usd=Decimal("5.00"),
                cas_client=GcsCasClient(
                    t.bucket, t.cas_prefix, transport=_MemGcsTransport(tmp_path / "gcs_u")
                ),
                poll_interval_s=0.0,
            ),
        )
        planner_u.trace(untracked_in, {"x": untracked_file})
        assert len(planner_u.entries) == 1
        assert isinstance(planner_u.entries[0].blocked_error, BudgetExceededError)
        assert "UNKNOWN transfer cost" in str(planner_u.entries[0].blocked_error)

    # 3. R2 #6: DryRunPlanExecutor._symbolic_locations holds strong refs & checks identity!
    plat_two = PlatformConfig(
        project_name="r2plat",
        default_env="default",
        envs={"default": EnvSpec("default", "img:v1", "py311")},
        targets={"cloudrun-l4": cr_l4, "cloudrun-blackwell": cr_bw},
    )
    with LocalStore(tmp_path / "cas_symgc") as st_sym:
        planner_gc = DryRunPlanExecutor(
            st_sym, plat_two, exec_target="auto", local_target=local_hw,
            budget_usd=Decimal("5.00"), repo_root=tmp_path, dirty=True,
        )
        sym_a = _SymbolicDir(filename="a", predicted_stats={"total_bytes": 1_000_000_000})
        sym_a_id = id(sym_a)
        planner_gc._register_symbolic_location(sym_a, cr_bw)
        del sym_a
        gc.collect()
        # Strong ref kept alive inside _symbolic_locations -> original object not freed!
        assert sym_a_id in planner_gc._symbolic_locations
        stored_obj, stored_spec = planner_gc._symbolic_locations[sym_a_id]
        assert stored_spec is cr_bw
        # A distinct fresh symbolic handle never falsely matches even if looked up against a
        # spoofed id entry!
        sym_b = _SymbolicDir(filename="b", predicted_stats={"total_bytes": 1_000_000_000})
        spoofed_map = {id(sym_b): (stored_obj, cr_bw)}
        ann_b = annotate_candidates_with_input_transfers(
            (local_hw, TargetSpec.from_cloudrun_target(cr_bw)),
            {"d": sym_b},
            local_store=st_sym,
            blob_reader=None,
            ref_target_specs={},
            symbolic_locations=spoofed_map,
        )
        # Identity mismatch rejects spoofed cloud location -> treated as local ($0.00 on local).
        assert ann_b[0].transfer_cost_usd == Decimal("0.00")

    # 4. R2 #2: $0.00 cloud-cache-before-budget when hw_chosen.tier == "local" and local WAN
    #    egress ($2.40) exceeds --budget 0.00! Both AutoRoutingExecutor & DryRunPlanExecutor
    #    MUST probe GCS AC and return the $0.00 remote hit (and still block on cache miss)!
    pkg_root = tmp_path / "r2_cache_root"
    pkg = pkg_root / "r2cache"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "ops.py").write_text(
        "from work import Dir, Resources, stage\n"
        "@stage(op='r2cache.consume', resources=Resources(gpu='none', min_ram_mb=4096))\n"
        "def consume(views: Dir[None], tag: str) -> int:\n"
        "    return len(tag)\n",
        encoding="utf-8",
    )
    manifest_20gb = canonical_json(
        {
            "kind": "manifest/v0",
            "entries": [
                {"path": "v.bin", "address": "sha256:" + "c" * 64, "size": 20_000_000_000}
            ],
        }
    ).encode("utf-8")
    m_digest = sha256_bytes(manifest_20gb)
    m_ref = ArtifactRef(m_digest, len(manifest_20gb), kind="manifest")
    remote_dir: Dir[None] = Dir(ref=m_ref, filename="views")

    gcs = _MemGcsTransport(tmp_path / "gcs_r2cache")
    cas_bw = GcsCasClient(cr_bw.bucket, cr_bw.cas_prefix, transport=gcs)
    cas_bw.put_bytes(manifest_20gb)
    sim = _FastSimJobTransport(gcs, scratch_root=tmp_path / "sim_r2cache", app_src=pkg_root)

    sys.path.insert(0, str(pkg_root))
    try:
        mod = __import__("r2cache.ops", fromlist=["consume"])
        with LocalStore(tmp_path / "cas_r2cache") as st_c:
            # Seed a clean GCS Action Cache hit on cr_bw for tag="hit_me"!
            bw_ex = CloudRunPushExecutor(
                cr_bw, plat_two, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("5.00"), cas_client=cas_bw, job_transport=sim,
                local_store=st_c, poll_interval_s=0.0,
            )
            env_compat, is_dirty, head_sha, _, _ = bw_ex.resolve_env_and_dirty(None)
            ak_hit, eff_dirty, _ = bw_ex.compute_stage_action_key(
                mod.consume, (), {"views": remote_dir, "tag": "hit_me"},
                env_compat=env_compat, is_dirty=is_dirty,
            )
            from work.stage import serialize_stage_output
            from work.types import ActionRecord, Provenance

            hit_outputs, hit_meta = serialize_stage_output(6, st_c)
            hit_rec = ActionRecord(
                action_key=ak_hit,
                invocation_address=ak_hit,
                op=mod.consume.op,
                env_compat_key=env_compat,
                stage_code_digest="sha256:" + "0" * 64,
                semantic_params={"tag": "hit_me"},
                inputs={},
                outputs=hit_outputs,
                meta=hit_meta,
                provenance=Provenance(
                    "seed_run", mod.consume.op, ak_hit, head_sha,
                    dirty=eff_dirty, runner_node=cr_bw.name, wall_s=1.0,
                ),
            )
            cas_bw.ac_put(hit_rec, dirty=eff_dirty, identity_hex=bw_ex.identity_hex)

            def _make_cr_factory(
                cap: Decimal,
            ) -> Callable[[CloudRunTargetSpec], CloudRunPushExecutor]:
                def _factory(t: CloudRunTargetSpec) -> CloudRunPushExecutor:
                    return CloudRunPushExecutor(
                        t, plat_two, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                        budget_usd=cap,
                        cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                        job_transport=sim, local_store=st_c, poll_interval_s=0.0,
                    )

                return _factory

            # 4a. AutoRoutingExecutor at BOTH budget=$0.00 AND budget=$5.00 (budget monotonicity!):
            #     hw_chosen=local with 20 GB remote GCS inputs ($2.40 WAN egress) MUST probe GCS AC
            #     and return cached 6 ($0.00) with ZERO launches & $0.00 budget spent!
            for test_budget in (Decimal("0.00"), Decimal("5.00")):
                router_c = AutoRoutingExecutor(
                    st_c, plat_two, local_target=local_hw, repo_root=pkg_root, dirty=False,
                    budget_usd=test_budget, policy="cheapest",
                    cloudrun_executor_factory=_make_cr_factory(test_budget),
                    poll_interval_s=0.0,
                )
                router_c._ref_sources[m_digest] = cas_bw
                router_c._ref_target_specs[m_digest] = cr_bw
                with use_executor(router_c):
                    # lookup() also hits $0.00 GCS AC when local has remote inputs!
                    assert mod.consume.lookup(remote_dir, tag="hit_me") == 6
                    assert mod.consume.run(remote_dir, tag="hit_me") == 6
                assert sim.launches == []
                assert router_c.routed_stages[-1].cached is True
                assert router_c.remaining_budget_usd == test_budget

            # On cache MISS at budget=$0.00 -> still fails closed with BudgetExceededError!
            router_zero = AutoRoutingExecutor(
                st_c, plat_two, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("0.00"), policy="cheapest",
                cloudrun_executor_factory=_make_cr_factory(Decimal("0.00")),
                poll_interval_s=0.0,
            )
            router_zero._ref_sources[m_digest] = cas_bw
            router_zero._ref_target_specs[m_digest] = cr_bw
            with pytest.raises(BudgetExceededError):
                with use_executor(router_zero):
                    mod.consume.run(remote_dir, tag="miss_me")

            # 4b. DryRunPlanExecutor at BOTH budget=$0.00 AND budget=$5.00:
            #     lookup() & trace() HIT ($0.00) on "hit_me"; BLOCKED at $0.00 / local MISS at $5!
            for test_budget in (Decimal("0.00"), Decimal("5.00")):
                planner_c = DryRunPlanExecutor(
                    st_c, plat_two, exec_target="auto", local_target=local_hw,
                    budget_usd=test_budget, repo_root=pkg_root, dirty=False,
                    policy="cheapest",
                    cloudrun_executor_factory=_make_cr_factory(test_budget),
                )
                planner_c._ref_readers[m_digest] = cas_bw
                planner_c._ref_target_specs[m_digest] = cr_bw
                with use_executor(planner_c):
                    assert mod.consume.lookup(remote_dir, tag="hit_me") == 6
                planner_c.trace(mod.consume, {"views": remote_dir, "tag": "hit_me"})
                assert len(planner_c.entries) == 1
                assert planner_c.entries[0].cached is True
                assert planner_c.entries[0].blocked_error is None
                assert planner_c.remaining_budget_usd == test_budget

            # On cache MISS at $5.00 with policy="cheapest", DryRunPlanExecutor falls back cleanly
            # to local MISS ($2.40 WAN egress deducted) instead of crashing on target_for("local")!
            planner_m5 = DryRunPlanExecutor(
                st_c, plat_two, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("5.00"), repo_root=pkg_root, dirty=False,
                policy="cheapest",
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_two, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("5.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=st_c, poll_interval_s=0.0,
                ),
            )
            planner_m5._ref_readers[m_digest] = cas_bw
            planner_m5._ref_target_specs[m_digest] = cr_bw
            planner_m5.trace(mod.consume, {"views": remote_dir, "tag": "miss_me"})
            assert len(planner_m5.entries) == 1
            assert planner_m5.entries[0].target_node == "local"
            assert planner_m5.entries[0].estimated_cost_usd == Decimal("2.40")
            assert planner_m5.remaining_budget_usd == Decimal("2.60")

            # Also verify tier="lan" prefers local copy ($0.00 LAN) when both local & cloud exist!
            lan_cand = TargetSpec("lan-box", "lan-box", "lan", vram_mb=12288, ram_mb=32768)
            local_blob_ref = st_c.put_bytes(b"Z" * 1000)
            both_file: File[None] = File(ref=local_blob_ref, filename="both.bin")
            lan_ann = annotate_candidates_with_input_transfers(
                (lan_cand,),
                {"f": both_file},
                local_store=st_c,
                blob_reader=st_c,
                ref_target_specs={local_blob_ref.digest: cr_bw},
            )[0]
            assert lan_ann.transfer_cost_usd == Decimal("0.00")
            assert lan_ann.transfer_wall_s == pytest.approx(
                DEFAULT_LINK_PROFILES["lan"].transfer_s(1000)
            )

            planner_miss = DryRunPlanExecutor(
                st_c, plat_two, exec_target="auto", local_target=local_hw,
                budget_usd=Decimal("0.00"), repo_root=pkg_root, dirty=False,
                policy="cheapest",
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_two, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("0.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    job_transport=sim, local_store=st_c, poll_interval_s=0.0,
                ),
            )
            planner_miss._ref_readers[m_digest] = cas_bw
            planner_miss._ref_target_specs[m_digest] = cr_bw
            planner_miss.trace(mod.consume, {"views": remote_dir, "tag": "miss_me"})
            assert len(planner_miss.entries) == 1
            assert isinstance(planner_miss.entries[0].blocked_error, BudgetExceededError)

            # 5. R2 #3: Local fallback AFTER cloud cache miss MUST atomically reserve local
            #    transfer cost before calling ensure_handles_in_local_store and refund on abort!
            manifest_5gb = canonical_json(
                {
                    "kind": "manifest/v0",
                    "entries": [
                        {"path": "v5.bin", "address": "sha256:" + "d" * 64, "size": 5_000_000_000}
                    ],
                }
            ).encode("utf-8")
            m5_digest = sha256_bytes(manifest_5gb)
            m5_ref = ArtifactRef(m5_digest, len(manifest_5gb), kind="manifest")
            remote_5gb: Dir[None] = Dir(ref=m5_ref, filename="views5")
            cas_bw.put_bytes(manifest_5gb)

            observed_local_fallback_rem: list[Decimal] = []

            class _FallbackRouter(AutoRoutingExecutor):
                def ensure_handles_in_local_store(
                    self,
                    value: object,
                    *,
                    on_transfer_start: Callable[[], None] | None = None,
                ) -> bool:
                    observed_local_fallback_rem.append(self.remaining_budget_usd)
                    raise RuntimeError("abort local hydrate")

            # Give cr_l4 higher RAM (65536 > 32768) so cold CPU `fastest` selects cr_l4 first
            # (entering cloud cache probe!), then drain budget to $0.60 inside _lookup_gcs_ac so
            # post-miss select_target falls back to local ($0.60 WAN <= $0.60; cr_l4 needs >$0.60)!
            cr_l4_big_ram = CloudRunTargetSpec(
                name=cr_l4.name, project=cr_l4.project, region=cr_l4.region, job=cr_l4.job,
                bucket=cr_l4.bucket, vram_mb=cr_l4.vram_mb, ram_mb=65536,
                cost_usd_per_hour=cr_l4.cost_usd_per_hour,
            )
            plat_l4_only = PlatformConfig(
                project_name="r2fb",
                default_env="default",
                envs={"default": EnvSpec("default", "img:v1", "py311")},
                targets={"cloudrun-l4": cr_l4_big_ram},
            )
            cloud_probe_ran = False

            class _DrainingCloudRunExecutor(CloudRunPushExecutor):
                def lookup_gcs_ac(
                    self, action_key: str, *, is_dirty: bool
                ) -> ActionRecord | None:
                    nonlocal cloud_probe_ran
                    cloud_probe_ran = True
                    with fb_router._budget_ledger._lock:
                        fb_router._budget_ledger._remaining_usd = Decimal("0.60")
                    return super().lookup_gcs_ac(action_key, is_dirty=is_dirty)

            fb_router = _FallbackRouter(
                st_c, plat_l4_only, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("1.00"), policy="fastest",
                cloudrun_executor_factory=lambda t: _DrainingCloudRunExecutor(
                    t, plat_l4_only, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("1.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            fb_router._ref_sources[m5_digest] = cas_bw
            fb_router._ref_target_specs[m5_digest] = cr_bw

            with pytest.raises(RuntimeError, match="abort local hydrate"):
                with use_executor(fb_router):
                    mod.consume.run(remote_5gb, tag="fb")
            # Proves cloud cache probe ran AND post-miss local fallback atomically reserved $0.60
            # ($0.60 - $0.60 = $0.00) BEFORE hydration, then refunded $0.60 cleanly on abort!
            assert cloud_probe_ran is True
            assert observed_local_fallback_rem == [Decimal("0.00")]
            assert fb_router.remaining_budget_usd == Decimal("0.60")

            # 6. R2 #4: AutoRoutingExecutor validates cost_estimate_usd + xfer_charge <= budget
            #    BEFORE deducting xfer_charge and BEFORE bridging cross-bucket handles!
            bridge_called = False

            class _NoBridgeRouter(AutoRoutingExecutor):
                def _ensure_handles_available_for_cloudrun(
                    self,
                    value: object,
                    dest_cas: GcsCasClient,
                    *,
                    on_transfer_start: Callable[[], None] | None = None,
                ) -> bool:
                    nonlocal bridge_called
                    bridge_called = True
                    return True

            nb_router = _NoBridgeRouter(
                st_c, plat_l4_only, local_target=TargetSpec("local", "local", "local", vram_mb=0),
                repo_root=pkg_root, dirty=False, budget_usd=Decimal("1.00"),
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_l4_only, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("1.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            nb_router._ref_sources[m5_digest] = cas_bw
            nb_router._ref_target_specs[m5_digest] = cr_bw

            # Need GPU stage so local (vram=0) is disqualified and cr_l4 ($0.60 xfer) is chosen.
            @stage(op="r2cache.gpu_est", resources=Resources(gpu="required", min_vram_mb=16000))
            def gpu_est(views: Dir[None]) -> int:
                return 1

            # Budget=$1.00, xfer=$0.60 -> compute_budget=$0.40; cost_estimate_usd=$0.70 <= $1.00
            # but $0.70 > $0.40 -> MUST reject BEFORE bridging and forfeit $0.00!
            with pytest.raises(BudgetExceededError, match="plus transfer"):
                with use_executor(nb_router):
                    gpu_est.submit(
                        remote_5gb, job_key="k_est",
                        budget_usd=Decimal("1.00"), cost_estimate_usd=Decimal("0.70"),
                    )
            assert bridge_called is False
            assert nb_router.remaining_budget_usd == Decimal("1.00")

            # 7. R4 #3: Partial multi-handle download failure fails closed (keeps xfer deducted),
            #    while a no-op transfer (already local) refunds cleanly!
            @stage(op="r2cache.two_inputs", resources=Resources(gpu="none", min_ram_mb=4096))
            def two_inputs(a: Dir[None], b: Dir[None]) -> int:
                return 2

            # Manifest 1 has a real downloadable child blob; Manifest 2 has a missing child blob
            # so downloading handle 2 raises CasMissError AFTER handle 1 already downloaded!
            b1_ref = cas_bw.put_bytes(b"first_blob")
            m_part1 = canonical_json(
                {
                    "kind": "manifest/v0",
                    "entries": [
                        {"path": "p1.bin", "address": b1_ref.digest, "size": b1_ref.size_bytes}
                    ],
                }
            ).encode("utf-8")
            mp1_digest = sha256_bytes(m_part1)
            cas_bw.put_bytes(m_part1)
            m_part2 = canonical_json(
                {
                    "kind": "manifest/v0",
                    "entries": [
                        {
                            "path": "p2.bin",
                            "address": "sha256:" + "f" * 64,
                            "size": 5_000_000_000,
                        }
                    ],
                }
            ).encode("utf-8")
            mp2_digest = sha256_bytes(m_part2)
            cas_bw.put_bytes(m_part2)
            dir_p1: Dir[None] = Dir(
                ref=ArtifactRef(mp1_digest, len(m_part1), kind="manifest"), filename="d1"
            )
            dir_p2: Dir[None] = Dir(
                ref=ArtifactRef(mp2_digest, len(m_part2), kind="manifest"), filename="d2"
            )

            # 7a. Partial local hydration failure -> fails closed ($0.60 stays deducted)!
            part_router = AutoRoutingExecutor(
                st_c, plat_l4_only, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("1.00"), policy="cheapest",
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_l4_only, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("1.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            part_router._ref_sources[mp1_digest] = cas_bw
            part_router._ref_target_specs[mp1_digest] = cr_bw
            part_router._ref_sources[mp2_digest] = cas_bw
            part_router._ref_target_specs[mp2_digest] = cr_bw
            with pytest.raises(CasMissError):
                with use_executor(part_router):
                    two_inputs.run(dir_p1, dir_p2)
            # Handle 1 already started downloading -> $0.60 MUST stay deducted (fail closed)!
            assert part_router.remaining_budget_usd == Decimal("0.40")

            # 7b. No-op transfer (handles already hydrated by concurrent thread before download)
            #     -> on_transfer_start never fires -> reserved transfer budget is refunded cleanly!
            noop_child = st_c.put_bytes(b"already_here")
            m_noop = canonical_json(
                {
                    "kind": "manifest/v0",
                    "entries": [
                        {
                            "path": "n.bin",
                            "address": noop_child.digest,
                            "size": 5_000_000_000,
                        }
                    ],
                }
            ).encode("utf-8")
            m_noop_digest = sha256_bytes(m_noop)
            cas_bw.put_bytes(m_noop)
            remote_noop: Dir[None] = Dir(
                ref=ArtifactRef(m_noop_digest, len(m_noop), kind="manifest"), filename="noop_dir"
            )

            class _NoOpTransferRouter(AutoRoutingExecutor):
                def ensure_handles_in_local_store(
                    self,
                    value: object,
                    *,
                    on_transfer_start: Callable[[], None] | None = None,
                ) -> bool:
                    # Simulate concurrent thread having hydrated manifest into local_store before
                    # our transfer started -> zero GCS download needed, returns False!
                    self.local_store.put_bytes(m_noop)
                    return super().ensure_handles_in_local_store(
                        value, on_transfer_start=on_transfer_start
                    )

            noop_router = _NoOpTransferRouter(
                st_c, plat_l4_only, local_target=local_hw, repo_root=pkg_root, dirty=False,
                budget_usd=Decimal("1.00"), policy="cheapest",
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_l4_only, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("1.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    poll_interval_s=0.0,
                ),
                poll_interval_s=0.0,
            )
            noop_router._ref_sources[m_noop_digest] = cas_bw
            noop_router._ref_target_specs[m_noop_digest] = cr_bw
            with use_executor(noop_router):
                assert mod.consume.run(remote_noop, tag="noop_ok") == 7
            # No remote download occurred -> $0.60 was cleanly refunded!
            assert noop_router.remaining_budget_usd == Decimal("1.00")

            # 8. R6 #2: Multi-stage cold work plan deducts known non-zero xfer_charge ($1.20)
            #    even when a paid cloud stage is cold (estimated_cost_usd=None), so subsequent
            #    stages see the reduced remaining_budget_usd!
            manifest_10gb = canonical_json(
                {
                    "kind": "manifest/v0",
                    "entries": [
                        {"path": "ten.bin", "address": "sha256:" + "8" * 64, "size": 10_000_000_000}
                    ],
                }
            ).encode("utf-8")
            m10_digest = sha256_bytes(manifest_10gb)
            cas_bw.put_bytes(manifest_10gb)
            remote_10gb: Dir[None] = Dir(
                ref=ArtifactRef(m10_digest, len(manifest_10gb), kind="manifest"), filename="ten"
            )

            @stage(op="r6.cold_gpu_1", resources=Resources(gpu="required", min_vram_mb=16000))
            def cold_gpu_1(views: Dir[None]) -> int:
                return 1

            @stage(op="r6.cold_gpu_2", resources=Resources(gpu="required", min_vram_mb=16000))
            def cold_gpu_2(views: Dir[None]) -> int:
                return 2

            def _cold_two_stage(views: Dir[None]) -> int:
                return cold_gpu_1.run(views) + cold_gpu_2.run(views)

            # Budget=$2.00; Stage 1 (cold L4, 10 GB from cr_bw -> $1.20 xfer) leaves $0.80;
            # Stage 2 also needs $1.20 xfer > $0.80 remaining -> MUST be BLOCKED by budget!
            planner_cold_xfer = DryRunPlanExecutor(
                st_c, plat_l4_only, exec_target="auto",
                local_target=TargetSpec("local", "local", "local", vram_mb=0),
                budget_usd=Decimal("2.00"), repo_root=pkg_root, dirty=False,
                cloudrun_executor_factory=lambda t: CloudRunPushExecutor(
                    t, plat_l4_only, env_lock=EnvLock(), repo_root=pkg_root, dirty=False,
                    budget_usd=Decimal("2.00"),
                    cas_client=GcsCasClient(t.bucket, t.cas_prefix, transport=gcs),
                    poll_interval_s=0.0,
                ),
            )
            planner_cold_xfer._ref_readers[m10_digest] = cas_bw
            planner_cold_xfer._ref_target_specs[m10_digest] = cr_bw
            planner_cold_xfer.trace(_cold_two_stage, {"views": remote_10gb})
            assert len(planner_cold_xfer.entries) == 2
            e1, e2 = planner_cold_xfer.entries
            assert e1.blocked_error is None
            assert e1.estimated_cost_usd is None
            assert e1.transfer_cost_usd == Decimal("1.20")
            assert planner_cold_xfer.remaining_budget_usd == Decimal("0.80")
            assert isinstance(e2.blocked_error, BudgetExceededError)
    finally:
        sys.path.remove(str(pkg_root))
        for k in list(sys.modules):
            if k == "r2cache" or k.startswith("r2cache."):
                del sys.modules[k]


def test_r2_local_store_gcs_upload_pin_eviction_errors_and_sync_no_double_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R2 #5: GcsCasClient pins local blobs mid-upload; fail-loud eviction errors;
    multi-flush async capacity loop; no double-counting _reserved_bytes on sync backing."""
    from work import store as store_mod

    # 1. GcsCasClient.upload_from_local_store pins blob so concurrent LRU eviction cannot unlink it!
    upload_started = threading.Event()
    allow_upload_finish = threading.Event()
    eviction_done = threading.Event()

    class _SlowUploadTransport(_MemGcsTransport):
        def upload_file(
            self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
        ) -> bool:
            upload_started.set()
            assert allow_upload_finish.wait(timeout=5.0)
            assert src.is_file()
            return super().upload_file(src, bucket, object_path, if_not_exists=if_not_exists)

    gcs = _SlowUploadTransport(tmp_path / "gcs_pin_up")
    cas = GcsCasClient("bkt-up", "staging/cas", transport=gcs)
    with LocalStore(
        tmp_path / "cas_pin_up", backing_dir=tmp_path / "back_pin_up", max_local_bytes=100
    ) as st:
        ra = st.put_bytes(b"A" * 40)  # oldest (LRU)
        rb = st.put_bytes(b"B" * 40)  # newer

        up_exc: list[BaseException] = []

        def _do_upload() -> None:
            try:
                cas.upload_from_local_store(ra, st)
            except BaseException as exc:
                up_exc.append(exc)

        t_up = threading.Thread(target=_do_upload)
        t_up.start()
        assert upload_started.wait(timeout=5.0)
        # Concurrent write of 40 B under 100 B cap MUST evict B, NEVER pinned A mid-upload!
        rc = st.put_bytes(b"C" * 40)
        assert st.blob_path(ra.digest).is_file()
        assert not st.blob_path(rb.digest).exists()
        assert st.blob_path(rc.digest).is_file()
        eviction_done.set()
        allow_upload_finish.set()
        t_up.join(timeout=5.0)
        assert up_exc == []
        assert cas.has_blob(ra.digest)

    # 2. LRU eviction fails loud on non-FileNotFoundError OSError (never silently swallows)!
    with LocalStore(
        tmp_path / "cas_perm", backing_dir=tmp_path / "back_perm", max_local_bytes=100
    ) as st_perm:
        st_perm.put_bytes(b"P" * 60)

        def _raise_perm(_p: Path) -> None:
            raise PermissionError("file locked")

        monkeypatch.setattr(store_mod, "_unlink_force", _raise_perm)
        with pytest.raises(PermissionError, match="file locked"):
            st_perm.put_bytes(b"Q" * 60)
    monkeypatch.undo()

    # 3. Sync backing copy (async_backing=False) releases _reserved_bytes BEFORE mirroring
    #    so concurrent writers do NOT see double-counted capacity!
    mirror_entered = threading.Event()
    allow_mirror_done = threading.Event()
    observed_reserved_during_sync_mirror: list[int] = []
    orig_mirror = store_mod._mirror_file_write_once

    with LocalStore(
        tmp_path / "cas_sync_nodbl",
        backing_dir=tmp_path / "back_sync_nodbl",
        async_backing=False,
        max_local_bytes=100,
    ) as st_sync:
        def _spy_mirror(src: Path, target: Path) -> bool:
            observed_reserved_during_sync_mirror.append(st_sync._reserved_bytes)
            mirror_entered.set()
            assert allow_mirror_done.wait(timeout=5.0)
            return orig_mirror(src, target)

        monkeypatch.setattr(store_mod, "_mirror_file_write_once", _spy_mirror)
        t1 = threading.Thread(target=lambda: st_sync.put_bytes(b"S" * 60))
        t1.start()
        assert mirror_entered.wait(timeout=5.0)
        # During synchronous mirror of 60 B blob, _reserved_bytes MUST already be 0 (not 60!),
        # so another 40 B write fits immediately (60 + 0 + 40 == 100 <= 100)!
        assert observed_reserved_during_sync_mirror == [0]
        allow_mirror_done.set()
        t1.join(timeout=5.0)
    monkeypatch.undo()

    # 4. R3 #1: Concurrent overflowing writes with default async_backing=False while a slow
    #    synchronous _mirror_file_write_once is in progress MUST wait & evict cleanly (no ENOSPC)!
    sync_mirror_started = threading.Event()
    allow_sync_mirror = threading.Event()
    first_call = True
    first_lock = threading.Lock()

    with LocalStore(
        tmp_path / "cas_sync_overflow",
        backing_dir=tmp_path / "back_sync_overflow",
        async_backing=False,
        max_local_bytes=100,
    ) as st_so:
        def _slow_first_mirror(src: Path, target: Path) -> bool:
            nonlocal first_call
            slow = False
            with first_lock:
                if first_call:
                    first_call = False
                    slow = True
            if slow:
                sync_mirror_started.set()
                assert allow_sync_mirror.wait(timeout=5.0)
            return orig_mirror(src, target)

        monkeypatch.setattr(store_mod, "_mirror_file_write_once", _slow_first_mirror)
        res_refs: list[ArtifactRef] = []
        res_errs: list[BaseException] = []

        def _w1() -> None:
            try:
                res_refs.append(st_so.put_bytes(b"X" * 60))
            except BaseException as exc:
                res_errs.append(exc)

        def _w2() -> None:
            try:
                assert sync_mirror_started.wait(timeout=5.0)
                # 60 + 60 = 120 > 100 while w1's sync mirror is still running!
                # MUST wait for w1's sync mirror to finish & notify, NOT raise spurious ENOSPC!
                res_refs.append(st_so.put_bytes(b"Y" * 60))
            except BaseException as exc:
                res_errs.append(exc)

        tw1 = threading.Thread(target=_w1)
        tw2 = threading.Thread(target=_w2)
        tw1.start()
        tw2.start()
        assert sync_mirror_started.wait(timeout=5.0)
        # Give w2 a moment to enter _reserve_local_capacity & block on _evict_cond.
        threading.Event().wait(0.05)
        allow_sync_mirror.set()
        tw1.join(timeout=5.0)
        tw2.join(timeout=5.0)
        assert res_errs == []
        assert len(res_refs) == 2
        assert st_so.get_bytes(res_refs[0].digest) in (b"X" * 60, b"Y" * 60)
        assert st_so.get_bytes(res_refs[1].digest) in (b"X" * 60, b"Y" * 60)
        assert res_refs[0].digest != res_refs[1].digest
    monkeypatch.undo()

    # 5. R4 #1: Two concurrent threads hydrating OR writing the SAME blob with
    #    size > max_local_bytes / 2 succeed cleanly with zero spurious ENOSPC!
    back_same = tmp_path / "back_same_blob"
    seed_same = LocalStore(tmp_path / "cas_seed_same", backing_dir=back_same)
    same_payload = b"K" * 60
    same_ref = seed_same.put_bytes(same_payload)
    seed_same.close()

    with LocalStore(
        tmp_path / "cas_same_hyd", backing_dir=back_same, max_local_bytes=100
    ) as st_same:
        hyd_barrier = threading.Barrier(2, timeout=5.0)

        def _hyd_same() -> bytes:
            hyd_barrier.wait()
            return st_same.get_bytes(same_ref.digest)

        h1, h2 = run_parallel(_hyd_same, _hyd_same)
        assert h1 == same_payload and h2 == same_payload

    with LocalStore(
        tmp_path / "cas_same_put", backing_dir=tmp_path / "back_same_put", max_local_bytes=100
    ) as st_put_same:
        put_barrier = threading.Barrier(2, timeout=5.0)
        new_payload = b"W" * 60

        def _put_same() -> ArtifactRef:
            put_barrier.wait()
            return st_put_same.put_bytes(new_payload)

        p1, p2 = run_parallel(_put_same, _put_same)
        assert p1.digest == p2.digest
        assert st_put_same.get_bytes(p1.digest) == new_payload

    # 5b. R5 #1: Deterministic TOCTOU guard — if `D` is evicted right after
    #     `_reserve_local_capacity` yields `already_present=True`, `put_bytes` and `put_file`
    #     NEVER write `D` unreservedly past `max_local_bytes`, while `get_bytes(D)` still works!
    from collections.abc import Iterator
    from contextlib import contextmanager

    toctou_payload = b"T" * 60
    toctou_digest = sha256_bytes(toctou_payload)
    toctou_file = tmp_path / "toctou.bin"
    toctou_file.write_bytes(toctou_payload)
    toctou_back = tmp_path / "back_toctou"
    with LocalStore(tmp_path / "cas_toctou_seed", backing_dir=toctou_back) as seed_t:
        seed_t.put_bytes(toctou_payload)

    class _EvictOnAlreadyPresentStore(LocalStore):
        def __init__(self, cas_dir: Path, backing_dir: Path, max_local_bytes: int) -> None:
            super().__init__(
                cas_dir, backing_dir=backing_dir, max_local_bytes=max_local_bytes
            )
            self.intercept = False
            self.saw_already_present = False
            self._evict_seq = 0

        @contextmanager
        def _reserve_local_capacity(
            self,
            incoming_bytes: int,
            *,
            protect_digests: frozenset[str] = frozenset(),
            target_digest: str | None = None,
            non_evicting: bool = False,
            cancel_event: threading.Event | None = None,
        ) -> Iterator[bool]:
            if self.intercept and target_digest == toctou_digest:
                self.intercept = False
                # Simulate concurrent Thread 1 committing `D` just before we enter the lock,
                # so super() sees `D` on disk and yields `already_present=True` (reserved_here=0).
                self.get_bytes(toctou_digest)
                with super()._reserve_local_capacity(
                    incoming_bytes,
                    protect_digests=protect_digests,
                    target_digest=target_digest,
                    non_evicting=non_evicting,
                    cancel_event=cancel_event,
                ) as already_present:
                    self.saw_already_present = already_present
                    # Now evict `D` from local disk by writing a 60 B sibling BEFORE yielding!
                    self._evict_seq += 1
                    self.put_bytes(bytes([ord("E") + self._evict_seq]) * 60)
                    assert not self.blob_path(toctou_digest).exists()
                    yield already_present
                return
            with super()._reserve_local_capacity(
                incoming_bytes,
                protect_digests=protect_digests,
                target_digest=target_digest,
                non_evicting=non_evicting,
                cancel_event=cancel_event,
            ) as already_present:
                yield already_present

    st_t = _EvictOnAlreadyPresentStore(
        tmp_path / "cas_toctou", backing_dir=toctou_back, max_local_bytes=100
    )
    with st_t:
        # Test put_bytes TOCTOU
        st_t.put_bytes(b"0" * 60)
        st_t.intercept = True
        r_tb = st_t.put_bytes(toctou_payload)
        assert r_tb.digest == toctou_digest
        assert st_t.saw_already_present is True
        assert not st_t.blob_path(toctou_digest).exists()
        assert sum(e.size_bytes for e in st_t._iter_local_blobs()) <= 100
        assert st_t.get_bytes(toctou_digest) == toctou_payload

        # Evict D again and test put_file TOCTOU
        st_t.put_bytes(b"9" * 60)
        assert not st_t.blob_path(toctou_digest).exists()
        st_t.saw_already_present = False
        st_t.intercept = True
        r_tf = st_t.put_file(toctou_file)
        assert r_tf.digest == toctou_digest
        assert st_t.saw_already_present is True
        assert not st_t.blob_path(toctou_digest).exists()
        assert sum(e.size_bytes for e in st_t._iter_local_blobs()) <= 100
        assert st_t.get_bytes(toctou_digest) == toctou_payload

    # 5c. R6/R7 #1: Atomic per-digest sync mirror gate (zero mid-stream 0-byte `bp.is_file()`
    #     race) for BOTH `_eviction_active=True` AND `_eviction_active=False`, plus async FIFO!
    dup_payload = b"D" * 60
    dup_digest = sha256_bytes(dup_payload)

    def _check_midstream_sync_gate(idx_m: int, cap_val: int | None) -> None:
        sync_m_started = threading.Event()
        allow_sync_m = threading.Event()
        with LocalStore(
            tmp_path / f"cas_r7_sync_{idx_m}",
            backing_dir=tmp_path / f"back_r7_sync_{idx_m}",
            async_backing=False,
            max_local_bytes=cap_val,
        ) as st_r6s:
            bp_r6s = st_r6s._backing_blob_path(dup_digest)
            assert bp_r6s is not None
            t2_saw_size: list[int] = []
            t2_done = threading.Event()
            sync_gate_used = False
            sync_gate_lock = threading.Lock()

            def _midstream_sync_mirror(src: Path, target: Path) -> bool:
                nonlocal sync_gate_used
                gate = False
                with sync_gate_lock:
                    if not sync_gate_used:
                        sync_gate_used = True
                        gate = True
                if gate:
                    # Simulate mid-stream O_CREAT|O_EXCL: create 0-byte `bp` BEFORE streaming!
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(b"")
                    sync_m_started.set()
                    assert allow_sync_m.wait(timeout=5.0)
                    target.write_bytes(src.read_bytes())
                    return True
                return orig_mirror(src, target)

            monkeypatch.setattr(store_mod, "_mirror_file_write_once", _midstream_sync_mirror)
            ts1 = threading.Thread(target=lambda: st_r6s.put_bytes(dup_payload))
            ts1.start()
            assert sync_m_started.wait(timeout=5.0)
            assert bp_r6s.is_file() and bp_r6s.stat().st_size == 0

            def _ts2_fn() -> None:
                st_r6s.put_bytes(dup_payload)
                t2_saw_size.append(bp_r6s.stat().st_size)
                t2_done.set()

            ts2 = threading.Thread(target=_ts2_fn)
            ts2.start()
            # Thread 2 MUST NOT return early while `bp` is 0 bytes mid-stream!
            assert not t2_done.wait(timeout=0.05)
            allow_sync_m.set()
            ts1.join(timeout=5.0)
            ts2.join(timeout=5.0)
            assert t2_saw_size == [60]
        monkeypatch.undo()

    _check_midstream_sync_gate(0, 100)
    _check_midstream_sync_gate(1, None)

    # 5d. R7 #3: `blob_size(digest)` tolerates concurrent local eviction without FileNotFoundError!
    with LocalStore(
        tmp_path / "cas_r7_bsize",
        backing_dir=tmp_path / "back_r7_bsize",
        max_local_bytes=100,
    ) as st_bs:
        bs_ref = st_bs.put_bytes(b"S" * 45)
        orig_blob_path = st_bs.blob_path

        def _evicting_blob_path(digest: str) -> Path:
            p = orig_blob_path(digest)
            if p.is_file():
                store_mod._unlink_force(p)
            return p

        monkeypatch.setattr(st_bs, "blob_path", _evicting_blob_path)
        assert st_bs.blob_size(bs_ref.digest) == 45
    monkeypatch.undo()

    # 5c-ii. Async (`async_backing=True`): `put_file` taking `already_present=True` when local
    #        blob is NOT yet on backing_dir MUST enqueue mirror on FIFO `_backing_pool` strictly
    #        BEFORE a subsequent `ac_put` writes the backing AC JSON!
    from work.types import ActionRecord, Provenance

    async_dup_payload = b"A" * 60
    async_dup_digest = sha256_bytes(async_dup_payload)
    async_dup_file = tmp_path / "async_dup.bin"
    async_dup_file.write_bytes(async_dup_payload)
    r6_async_cas = tmp_path / "cas_r6_async"
    r6_async_back = tmp_path / "back_r6_async"
    # Pre-seed local blob ONLY (not on backing_dir yet) so `already_present=True` hits!
    with LocalStore(r6_async_cas) as local_seed_r6:
        local_seed_r6.put_bytes(async_dup_payload)

    with LocalStore(
        r6_async_cas, backing_dir=r6_async_back, async_backing=True, max_local_bytes=100
    ) as st_r6a:
        bp_r6a = st_r6a._backing_blob_path(async_dup_digest)
        assert bp_r6a is not None and not bp_r6a.is_file()
        blob_existed_before_ac_write: list[bool] = []
        orig_write_once = store_mod._write_once_bytes

        def _spy_write_once(target: Path, data: bytes) -> bool:
            if target.suffix == ".json":
                blob_existed_before_ac_write.append(bp_r6a.is_file())
            return orig_write_once(target, data)

        monkeypatch.setattr(store_mod, "_write_once_bytes", _spy_write_once)
        ref_a = st_r6a.put_file(async_dup_file)
        assert ref_a.digest == async_dup_digest
        ak_r6 = "sha256:" + "7" * 64
        st_r6a.ac_put(
            ActionRecord(
                action_key=ak_r6,
                invocation_address=ak_r6,
                op="r6.dup_async",
                env_compat_key="env1",
                stage_code_digest="sha256:" + "0" * 64,
                semantic_params={},
                inputs={},
                outputs={"out": {"address": async_dup_digest, "size": 60, "kind": "blob"}},
                meta={},
                provenance=Provenance("r6", "r6.dup_async", ak_r6, "", dirty=False),
            ),
            dirty=False,
        )
        st_r6a.flush()
        assert bp_r6a.is_file()
        assert blob_existed_before_ac_write == [True]
    monkeypatch.undo()

    # 6. Multi-flush async capacity loop: even when a second pending mirror arrives while the
    #    first flush is running, _reserve_local_capacity loops cleanly instead of false ENOSPC!
    with LocalStore(
        tmp_path / "cas_multiflush",
        backing_dir=tmp_path / "back_multiflush",
        async_backing=True,
        max_local_bytes=100,
    ) as st_mf:
        refs = run_parallel(
            lambda: st_mf.put_bytes(b"1" * 60),
            lambda: st_mf.put_bytes(b"2" * 60),
            lambda: st_mf.put_bytes(b"3" * 60),
            lambda: st_mf.put_bytes(b"4" * 60),
        )
        st_mf.flush()
        for idx, r in enumerate(refs, start=1):
            assert st_mf.get_bytes(r.digest) == str(idx).encode() * 60

    # 7. Integration with c44b36d materialize_view: concurrent winner race + LRU eviction of
    #    linked source blob after unpinning must NOT crash os.chmod with FileNotFoundError!
    src_dir_mv = tmp_path / "mv_src"
    src_dir_mv.mkdir()
    (src_dir_mv / "a.bin").write_bytes(b"M" * 60)
    with LocalStore(
        tmp_path / "cas_mv_lru",
        backing_dir=tmp_path / "back_mv_lru",
        max_local_bytes=300,
    ) as st_mv:
        dir_ref = st_mv.put_dir(src_dir_mv)
        orig_link_or_copy = store_mod.safe_link_or_copy
        winner_created = False

        def _racing_link_or_copy(src: Path, dst: Path) -> bool:
            nonlocal winner_created
            res = orig_link_or_copy(src, dst)
            assert res is True
            if not winner_created:
                winner_created = True
                # Simulate another thread publishing target_dir AND LRU-evicting src_blob!
                target_view = st_mv.cas_dir / "views" / dir_ref.digest.split(":", 1)[1]
                target_view.mkdir(parents=True, exist_ok=True)
                (target_view / "a.bin").write_bytes(b"M" * 60)
                store_mod._unlink_force(src)
            return res

        monkeypatch.setattr(store_mod, "safe_link_or_copy", _racing_link_or_copy)
        view_dir = st_mv.materialize_view(dir_ref)
        assert view_dir.is_dir() and (view_dir / "a.bin").read_bytes() == b"M" * 60
        assert not any(p.name.startswith(".view_") for p in (st_mv.cas_dir / "views").iterdir())
        monkeypatch.undo()

        # Verify non-FileNotFoundError OSError still fails loud when ignore_oserror=False!
        src_dir_mv2 = tmp_path / "mv_src2"
        src_dir_mv2.mkdir()
        (src_dir_mv2 / "b.bin").write_bytes(b"N" * 60)
        dir_ref2 = st_mv.put_dir(src_dir_mv2)
        orig_chmod = os.chmod
        raised_winner = False

        def _racing_link_perm(src: Path, dst: Path) -> bool:
            nonlocal raised_winner
            res = orig_link_or_copy(src, dst)
            assert res is True
            if not raised_winner:
                raised_winner = True
                target_view2 = st_mv.cas_dir / "views" / dir_ref2.digest.split(":", 1)[1]
                target_view2.mkdir(parents=True, exist_ok=True)
                (target_view2 / "b.bin").write_bytes(b"N" * 60)
            return res

        def _failing_chmod(path: Path | str, mode: int) -> None:
            if st_mv.blobs_dir in Path(path).parents and mode == 0o444:
                raise PermissionError("simulated chmod denied")
            orig_chmod(path, mode)

        monkeypatch.setattr(store_mod, "safe_link_or_copy", _racing_link_perm)
        monkeypatch.setattr(os, "chmod", _failing_chmod)
        with pytest.raises(PermissionError, match="simulated chmod denied"):
            st_mv.materialize_view(dir_ref2)
        assert not any(p.name.startswith(".view_") for p in (st_mv.cas_dir / "views").iterdir())
    monkeypatch.undo()
