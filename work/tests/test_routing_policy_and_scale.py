"""Focused unit tests for routing policies, empirical VRAM gating, cross-region transfer,
`run_parallel` fan-out, and `LocalStore` `max_local_bytes` LRU eviction."""

from __future__ import annotations

import io
import shutil
import sys
import threading
from collections.abc import Callable, Mapping
from decimal import Decimal
from pathlib import Path

import pytest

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
    predict_stage_memory,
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


