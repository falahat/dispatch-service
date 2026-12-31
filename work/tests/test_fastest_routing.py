"""Local/L4/Blackwell routing regressions, without network or GPU execution."""

from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest

from work import CloudRunTargetSpec, EnvSpec, PlatformConfig, Resources, TargetSpec, stage
from work.cost import ContainerIoProfile, estimate_container_overhead
from work.executor import _acquire_local_gpu_lock, probe_gpu_availability, select_target
from work.graph_plan import OptimizedWorkflowPlan, optimize_workflow_plan, parallel_batch_caps
from work.planner import (
    PlannedStageEntry,
    TracedExternalInput,
    TracedStageCall,
    annotate_candidates_with_input_transfers,
    compute_task_timeout_s,
)
from work.types import BudgetExceededError

GPU = Resources(gpu="required")
LOCAL = TargetSpec("local", "local", "local", vram_mb=12288, ram_mb=32768)
L4 = CloudRunTargetSpec(
    name="cloudrun-l4", project="demo", region="us-central1", job="stage",
    bucket="pose-test", vram_mb=22528, ram_mb=32768, cost_usd_per_hour=Decimal("1.42"),
)
BW = replace(
    L4, name="cloudrun-blackwell", job="stage-bw", vram_mb=91136, ram_mb=81920,
    cost_usd_per_hour=Decimal("3.19"),
)
PLATFORM = PlatformConfig(
    project_name="test", default_env="pose",
    envs={"pose": EnvSpec("pose", "img:v1", "cu130")},
    targets={t.name: t for t in (L4, BW)},
)
FLEET = (LOCAL, TargetSpec.from_cloudrun_target(L4), TargetSpec.from_cloudrun_target(BW))


@stage(resources=GPU)
def _observe() -> int:
    raise AssertionError("Planning may not invoke stage code")


def _node(
    index: int, durations: tuple[float | None, ...], *, min_mb: int = 0,
) -> TracedStageCall:
    return TracedStageCall(
        index, _observe, {}, "pose", replace(GPU, min_vram_mb=min_mb), False,
        candidates=tuple(
            replace(t, estimated_wall_s=wall) for t, wall in zip(FLEET, durations, strict=True)
        ),
    )


def _plan(
    *nodes: TracedStageCall, budget: str = "10", platform: PlatformConfig = PLATFORM,
) -> OptimizedWorkflowPlan:
    entries = [
        PlannedStageEntry(
            n.stage.op, n.env_name, n.resources, "auto", None, None, False, None, Decimal(0), None
        )
        for n in nodes
    ]
    return optimize_workflow_plan(
        nodes, entries, platform=platform, candidates=FLEET, policy="fastest",
        budget_usd=Decimal(budget),
    )


def test_busy_gpu_is_never_ranked_by_its_idle_timings(tmp_path: Path) -> None:
    lock = tmp_path / "gpu.lock"
    node = _node(0, (2, 30, 20))
    with _acquire_local_gpu_lock(lock):
        busy = probe_gpu_availability(node.candidates, lock)
        assert not busy[0].idle
        assert select_target(GPU, busy, budget_usd=Decimal(1), policy="fastest").node == BW.name
        assert select_target(GPU, busy, budget_usd=Decimal(0), policy="fastest").node == "local"
        assert _plan(replace(node, candidates=busy)).batches[0].target_node == BW.name
    assert probe_gpu_availability(node.candidates, lock)[0].idle
    assert _plan(node).batches[0].target_node == "local"


def test_parallel_gpu_wave_uses_one_local_slot_and_counts_critical_path() -> None:
    nodes = [
        replace(_node(i, (10, 30, 20)), parallel_branch=((0, i),)) for i in range(3)
    ]
    plan = _plan(*nodes)
    assert [b.target_node for b in plan.batches] == ["local", BW.name, BW.name]
    assert plan.total_wall_s == 20
    assert _plan(*nodes, budget="0").total_wall_s == 30


def test_parallel_gpu_queue_can_finish_before_a_slow_cloud_job() -> None:
    first = replace(_node(0, (10, 30, 20)), parallel_branch=((0, 0),))
    second = replace(_node(1, (1, 300, 200)), parallel_branch=((0, 1),))
    plan = _plan(first, second)
    assert [b.target_node for b in plan.batches] == ["local", "local"]
    assert plan.total_wall_s == 11 and plan.total_cost_usd == 0


def test_local_gpu_cannot_start_before_parallel_cpu_preparation() -> None:
    nodes = []
    for i in range(2):
        branch = ((0, i),)
        nodes.append(replace(
            _node(2 * i, (100, 300, 300)), resources=Resources(gpu="none"), parallel_branch=branch,
        ))
        nodes.append(replace(_node(2 * i + 1, (10, 30, 15)), parallel_branch=branch))
    assert _plan(*nodes, budget="0").total_wall_s == 120
    split = _plan(*nodes)
    assert split.total_wall_s == 115
    assert sum(b.target_node == BW.name for b in split.batches) == 1


def test_wave_launch_floor_is_released_before_the_next_stage() -> None:
    nodes = [
        replace(_node(i, (None, None, 10), min_mb=48000), parallel_branch=((0, i),))
        for i in range(2)
    ]
    last = _node(2, (None, None, 10), min_mb=48000)
    assert _plan(*nodes, last, budget="0.11").blocked_error is None
    assert isinstance(_plan(*nodes, last, budget="0.10").blocked_error, BudgetExceededError)


def test_parallel_wave_keeps_budget_for_blackwell_only_sibling() -> None:
    first = replace(_node(0, (None, 100, 70), min_mb=16000), parallel_branch=((0, 0),))
    last = replace(_node(1, (None, None, 60), min_mb=48000), parallel_branch=((0, 1),))
    plan = _plan(first, last, budget="0.10")
    assert plan.blocked_error is None
    assert [b.target_node for b in plan.batches] == [L4.name, BW.name]
    assert plan.total_wall_s == 100
    assert isinstance(_plan(first, last, budget="0.09").blocked_error, BudgetExceededError)


def test_parallel_preview_reports_the_timeouts_reserved_at_dispatch() -> None:
    nodes = [
        replace(_node(i, (None, None, 30), min_mb=48000), parallel_branch=((0, i),))
        for i in range(2)
    ]
    plan = _plan(*nodes, budget="0.15")
    assert plan.blocked_error is None
    caps = parallel_batch_caps(
        ((b.node_indices[0], b.kind == "cloud_batch", b.minimum_budget_usd) for b in plan.batches),
        Decimal("0.15"),
    )
    assert caps == {0: Decimal("0.075"), 1: Decimal("0.075")}
    for i, batch in enumerate(plan.batches):
        assert batch.task_timeout_s == compute_task_timeout_s(BW, caps[i]) == 84
        assert plan.entries[i].task_timeout_s == batch.task_timeout_s
        assert batch.max_cost_usd == caps[i]
    tight = _plan(*nodes, budget="0.11")
    for batch in tight.batches:
        assert batch.task_timeout_s == 62
        assert batch.max_cost_usd == Decimal("0.055")
        assert batch.max_cost_usd >= batch.minimum_budget_usd


def test_serial_ledger_rounding_cannot_strand_a_blackwell_only_job() -> None:
    first = _node(0, (None, 92, 200), min_mb=16000)
    last = _node(1, (None, None, 20), min_mb=48000)
    # The first job settles at $0.04. Blackwell needs over $0.053 to launch.
    assert isinstance(_plan(first, last, budget="0.09").blocked_error, BudgetExceededError)
    assert _plan(first, last, budget="0.10").blocked_error is None


def test_unaffordable_cold_candidate_does_not_suppress_measured_boot_time() -> None:
    node = _node(0, (20, 10, None))
    platform = replace(PLATFORM, targets={L4.name: replace(L4, cold_start_s=30), BW.name: BW})
    plan = _plan(node, platform=platform, budget="0.04")
    assert plan.batches[0].target_node == "local"
    assert plan.total_wall_s == 20


def test_busy_cold_laptop_does_not_hide_known_cloud_timings() -> None:
    node = _node(0, (None, 20, 10))
    node = replace(node, candidates=(replace(LOCAL, idle=False), *node.candidates[1:]))
    # Blackwell's compute is faster, but its 20s boot makes the L4 the faster lane.
    platform = replace(PLATFORM, targets={L4.name: L4, BW.name: replace(BW, cold_start_s=20)})
    plan = _plan(node, platform=platform)
    assert plan.total_wall_s == 20 and plan.batches[0].target_node == L4.name


def test_cold_history_falls_back_when_boot_or_hydration_exhausts_budget() -> None:
    cold = _node(0, (None, None, None))
    assert _plan(cold).batches[0].target_node == BW.name
    assert _plan(cold).total_wall_s is None
    # In-bucket bytes skip the WAN but still need a local GCS read (120s at 60 MB/s).
    ref = TracedExternalInput("raw", 7_200_000_000, False, BW)
    plan = _plan(replace(cold, external_inputs=(ref,)), budget="0.08")
    assert plan.batches[0].target_node == L4.name
    assert plan.batches[0].wan_transfer_s == 0.0
    assert plan.batches[0].container_overhead.hydrate_s == 120


def test_same_bucket_cheaper_prefix_and_single_stage_caps_are_retained() -> None:
    first = _node(0, (None, 100, 70), min_mb=16000)
    last = _node(1, (None, None, 60), min_mb=48000)
    # Only L4 leaves enough for a Blackwell-only suffix in a shared CAS bucket.
    plan = _plan(first, last, budget="0.10")
    assert plan.blocked_error is None
    assert [b.target_node for b in plan.batches] == [L4.name, BW.name]
    capped = _plan(replace(first, per_stage_budget_usd=Decimal("0.05")))
    assert capped.batches[0].target_node == L4.name
    assert capped.batches[0].max_cost_usd == Decimal("0.05")


def test_coalescing_cannot_hide_known_compute_or_buy_extra_seconds_by_rounding() -> None:
    warm = _node(0, (None, None, 70), min_mb=48000)
    cold = _node(1, (None, None, None), min_mb=48000)
    assert isinstance(_plan(warm, cold, budget="0.06").blocked_error, BudgetExceededError)
    with pytest.raises(BudgetExceededError):
        select_target(
            warm.resources or GPU, warm.candidates, budget_usd=Decimal("0.06"), policy="fastest"
        )
    plan = _plan(warm, cold)
    assert len(plan.batches) == 1
    assert plan.batches[0].minimum_budget_usd >= Decimal("0.06")
    assert plan.total_wall_s is None and plan.total_cost_usd is None


def test_single_stage_accounts_for_container_boot_and_output_mirror() -> None:
    node = _node(0, (30, 15, 10))
    platform = replace(PLATFORM, targets={L4.name: L4, BW.name: replace(BW, cold_start_s=20)})
    choices = annotate_candidates_with_input_transfers(
        node.candidates, {}, local_store=None, blob_reader=None, ref_target_specs={},
        platform=platform, output_bytes=1_200_000_000,
    )
    assert [c.total_wall_s() for c in choices] == [30, 35, 50]
    assert select_target(GPU, choices, policy="fastest", budget_usd=Decimal(1)).node == "local"


def test_decimal_ties_prefer_one_container_without_measured_cold_start() -> None:
    plan = _plan(*(_node(i, (1000, 200, 100)) for i in range(10)))
    assert len(plan.batches) == 1
    assert plan.batches[0].target_node == BW.name
    assert plan.total_wall_s == 1000


def test_prefetch_and_mirror_charge_only_uncovered_io() -> None:
    mb = 1_000_000
    costs = estimate_container_overhead(
        hydrate_bytes=90 * mb, stage_hydrate_bytes=[10 * mb, 80 * mb],
        stage_compute_s=[3, 1], stage_output_bytes=[70 * mb, 10 * mb],
        cost_usd_per_hour=Decimal("3.60"),
        profile=ContainerIoProfile(read_mb_s=10, write_mb_s=10, cold_start_s=5),
    )
    assert costs.hydrate_s == 6  # 1s upfront, then 8s minus 3s of prefetch.
    assert costs.unoverlapped_mirror_s == 2  # 7s minus 5s stall and 1s compute, plus 1s.
    assert costs.total_overhead_s == 13
    assert costs.overhead_usd == Decimal("0.013")
