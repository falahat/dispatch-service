"""Exact transfer- & container-aware workflow DAG optimizer and container coalescer."""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from .config import CloudRunTargetSpec, PlatformConfig, RoutingPolicy
from .cost import (
    DEFAULT_LINK_PROFILES,
    ContainerIoProfile,
    ContainerIoReader,
    ContainerOverheadEstimate,
    InputTransferSource,
    LinkProfile,
    estimate_container_overhead,
    estimate_transfer_cost,
    resolve_container_io_profile,
)
from .executor import TargetSpec, quantize_usd, select_target
from .planner import (
    PlannedStageEntry,
    TracedStageCall,
    compute_max_cost_usd,
    compute_task_timeout_s,
    is_target_hw_qualified,
)
from .types import BudgetExceededError, NoQualifiedTargetError

__all__ = [
    "OptimizedWorkflowPlan",
    "PlannedExecutionBatch",
    "optimize_workflow_plan",
]

_ZERO = Decimal("0.00")
_GIB_BYTES = 1024 * 1024 * 1024
_MAX_DP_STATES_PER_STEP = 64
_ZERO_OVERHEAD = ContainerOverheadEstimate(0.0, 0, 0.0, 0, 0.0, 0.0, _ZERO)


@dataclass(frozen=True)
class PlannedExecutionBatch:
    """One atomic execution unit (cached hit, local stage, or coalesced Cloud Run container)."""

    batch_id: int
    kind: Literal["cached", "local", "cloud_batch", "blocked", "dynamic"]
    node_indices: tuple[int, ...]
    target_node: str
    target_tier: Literal["local", "lan", "cloud"] | None
    env_name: str
    compute_s: float | None = None
    compute_usd: Decimal | None = None
    wan_transfer_s: float | None = 0.0
    wan_transfer_usd: Decimal | None = _ZERO
    container_overhead: ContainerOverheadEstimate = _ZERO_OVERHEAD
    total_wall_s: float | None = None
    total_cost_usd: Decimal | None = None
    max_cost_usd: Decimal | None = None
    task_timeout_s: int | None = None
    blocked_error: BudgetExceededError | NoQualifiedTargetError | None = None
    coalesced_saved_s: float = 0.0
    coalesced_saved_usd: Decimal = _ZERO
    parallel_branch: tuple[tuple[int, int], ...] | None = None


@dataclass(frozen=True)
class OptimizedWorkflowPlan:
    """Globally optimized execution plan shared identically by `work plan` and `work run`."""

    batches: tuple[PlannedExecutionBatch, ...]
    entries: tuple[PlannedStageEntry, ...]
    total_wall_s: float | None
    total_cost_usd: Decimal | None
    traced_complete: bool
    blocked_error: BudgetExceededError | NoQualifiedTargetError | None = None


@dataclass(frozen=True)
class _BatchEval:
    target: TargetSpec
    cr_target: CloudRunTargetSpec | None
    compute_s: float | None
    compute_usd: Decimal | None
    wan_s: float | None
    wan_usd: Decimal | None
    overhead: ContainerOverheadEstimate
    total_wall_s: float | None
    total_cost_usd: Decimal | None
    all_compute_known: bool
    n_containers: int


@dataclass(frozen=True)
class _DpState:
    wall_s: float
    cost_usd: Decimal
    overhead_s: float
    overhead_usd: Decimal
    n_containers: int
    unknown_cost_nodes: int
    tie_key: tuple[Any, ...]
    batches: tuple[tuple[int, int, _BatchEval], ...]
    assignments: Mapping[int, CloudRunTargetSpec | None]


def _bucket_sig(
    assignments: Mapping[int, CloudRunTargetSpec | None], live_producers: Sequence[int]
) -> tuple[tuple[int, str, str], ...]:
    sig: list[tuple[int, str, str]] = []
    for p_idx in live_producers:
        cr_t = assignments.get(p_idx)
        if cr_t is None:
            sig.append((p_idx, "local", ""))
        else:
            sig.append((p_idx, cr_t.bucket, cr_t.cas_prefix.strip("/")))
    return tuple(sig)


def _node_cand_for_target(node: TracedStageCall, target_node: str) -> TargetSpec | None:
    for c in node.candidates:
        if c.node == target_node:
            return c
    return None


def _all_qualified_have_wall(node: TracedStageCall) -> bool:
    if node.resources is None:
        return False
    qual = [
        c for c in node.candidates if is_target_hw_qualified(node.resources, c, node.candidates)
    ]
    return bool(qual) and all(c.estimated_wall_s is not None for c in qual)


def _compute_entering_inputs(
    nodes: Sequence[TracedStageCall],
    batch_indices: Sequence[int],
    assignments: Mapping[int, CloudRunTargetSpec | None],
) -> tuple[list[tuple[int | None, bool, CloudRunTargetSpec | None]], int]:
    """Return `(entering_inputs, known_entering_bytes)` deduplicated across `batch_indices`."""
    batch_set = set(batch_indices)
    seen_ext: set[str] = set()
    seen_dep: set[tuple[int, tuple[str | int, ...]]] = set()
    entering: list[tuple[int | None, bool, CloudRunTargetSpec | None]] = []
    known_bytes = 0

    for idx in batch_indices:
        node = nodes[idx]
        for ext in node.external_inputs:
            if ext.key in seen_ext:
                continue
            seen_ext.add(ext.key)
            if ext.size_bytes is not None and ext.size_bytes <= 0:
                continue
            entering.append((ext.size_bytes, ext.present_local, ext.cloud_spec))
            if ext.size_bytes is not None:
                known_bytes += ext.size_bytes
        for dep in node.internal_deps:
            if dep.producer_index in batch_set:
                continue
            dep_key = (dep.producer_index, dep.path)
            if dep_key in seen_dep:
                continue
            seen_dep.add(dep_key)
            if dep.size_bytes is not None and dep.size_bytes <= 0:
                continue
            src_cr = assignments.get(dep.producer_index)
            entering.append((dep.size_bytes, src_cr is None, src_cr))
            if dep.size_bytes is not None:
                known_bytes += dep.size_bytes
    return entering, known_bytes


def _wan_transfer_for_target(
    entering: Sequence[tuple[int | None, bool, CloudRunTargetSpec | None]],
    cand: TargetSpec,
    *,
    link_profiles: Mapping[str, LinkProfile],
) -> tuple[float | None, Decimal | None]:
    sources: list[InputTransferSource] = []
    for size_bytes, present_local, cloud_spec in entering:
        if cand.tier == "local" and present_local:
            continue
        if not present_local and cloud_spec is None:
            return None, None
        if cloud_spec is not None:
            same_bucket = bool(
                cand.tier == "cloud"
                and cloud_spec.bucket
                and cand.bucket
                and cloud_spec.bucket == cand.bucket
            )
            same_prefix = cloud_spec.cas_prefix.strip("/") == cand.cas_prefix.strip("/")
            if same_bucket and same_prefix:
                continue
            if cand.tier != "local" and present_local:
                sources.append(InputTransferSource(size_bytes=size_bytes, tier="local"))
            else:
                sources.append(
                    InputTransferSource(
                        size_bytes=size_bytes,
                        tier="cloud",
                        bucket=cloud_spec.bucket,
                        cas_prefix=cloud_spec.cas_prefix,
                    )
                )
        elif cand.tier != "local" and present_local:
            sources.append(InputTransferSource(size_bytes=size_bytes, tier="local"))
    return estimate_transfer_cost(
        sources,
        dst_tier=cand.tier,
        dst_bucket=cand.bucket,
        dst_cas_prefix=cand.cas_prefix,
        link_profiles=link_profiles,
    )


def _estimate_lru_overflow_rehydrate_bytes(
    nodes: Sequence[TracedStageCall],
    batch_indices: Sequence[int],
    *,
    cas_cap_bytes: int,
) -> int:
    """Conservatively account for LRU re-hydration if a multi-stage working set exceeds CAS cap."""
    if len(batch_indices) <= 1 or cas_cap_bytes <= 0:
        return 0
    seen_ext_sizes: dict[str, int] = {}
    ext_uses: dict[str, int] = {}
    for idx in batch_indices:
        for ext in nodes[idx].external_inputs:
            if ext.size_bytes is not None and ext.size_bytes > 0:
                seen_ext_sizes[ext.key] = ext.size_bytes
                ext_uses[ext.key] = ext_uses.get(ext.key, 0) + 1
    total_working = sum(seen_ext_sizes.values()) + sum(
        nodes[idx].predicted_output_bytes or 0 for idx in batch_indices[:-1]
    )
    if total_working <= cas_cap_bytes:
        return 0
    reused_bytes = sum(sz for k, sz in seen_ext_sizes.items() if ext_uses.get(k, 0) > 1)
    return min(reused_bytes, total_working - cas_cap_bytes)


def _evaluate_batch(
    nodes: Sequence[TracedStageCall],
    batch_indices: Sequence[int],
    target_node: str,
    *,
    platform: PlatformConfig,
    assignments: Mapping[int, CloudRunTargetSpec | None],
    io_profiles: Mapping[str, ContainerIoProfile],
    link_profiles: Mapping[str, LinkProfile],
) -> _BatchEval | None:
    """Validate hardware/env/timeout feasibility and compute exact wall/USD for `batch_indices`."""
    if not batch_indices:
        return None
    first_node = nodes[batch_indices[0]]
    first_cand = _node_cand_for_target(first_node, target_node)
    if first_cand is None:
        return None
    is_cloud = first_cand.tier == "cloud"
    cr_target = platform.target_for(target_node) if is_cloud else None

    if len(batch_indices) > 1:
        if not is_cloud or cr_target is None:
            return None
        for idx in batch_indices:
            n = nodes[idx]
            if n.env_name != first_node.env_name:
                return None
            if n.per_stage_budget_usd is not None or n.cost_estimate_usd is not None:
                return None

    stage_walls: list[float | None] = []
    stage_out_bytes: list[int] = []
    for idx in batch_indices:
        n = nodes[idx]
        if n.resources is None:
            return None
        cand_k = _node_cand_for_target(n, target_node)
        if cand_k is None or not is_target_hw_qualified(n.resources, cand_k, n.candidates):
            return None
        stage_walls.append(cand_k.estimated_wall_s)
        stage_out_bytes.append(max(0, n.predicted_output_bytes or 0))

    entering, entering_known_bytes = _compute_entering_inputs(nodes, batch_indices, assignments)
    wan_s, wan_usd = _wan_transfer_for_target(entering, first_cand, link_profiles=link_profiles)

    all_compute_known = all(w is not None for w in stage_walls)
    compute_s: float | None = (
        sum(float(w) for w in stage_walls if w is not None) if all_compute_known else None
    )
    compute_usd: Decimal | None
    if not is_cloud or first_cand.cost_usd_per_hour <= _ZERO:
        compute_usd = _ZERO
    elif compute_s is not None:
        compute_usd = (
            first_cand.cost_usd_per_hour * Decimal(str(compute_s)) / Decimal(3600)
        )
    else:
        compute_usd = None

    if is_cloud and cr_target is not None:
        cas_cap_bytes = max(1, (cr_target.scratch_gb * 3) // 4) * _GIB_BYTES
        lru_extra = _estimate_lru_overflow_rehydrate_bytes(
            nodes, batch_indices, cas_cap_bytes=cas_cap_bytes
        )
        profile = io_profiles[cr_target.name]
        overhead = estimate_container_overhead(
            hydrate_bytes=entering_known_bytes + lru_extra,
            stage_compute_s=[float(w) if w is not None else 0.0 for w in stage_walls],
            stage_output_bytes=stage_out_bytes,
            cost_usd_per_hour=cr_target.cost_usd_per_hour,
            profile=profile,
        )
        if (
            len(batch_indices) > 1
            and compute_s is not None
            and (compute_s + overhead.total_overhead_s) > float(cr_target.max_timeout_s)
        ):
            return None
    else:
        overhead = _ZERO_OVERHEAD

    total_wall_s = (
        (wan_s + compute_s + overhead.total_overhead_s)
        if (wan_s is not None and compute_s is not None)
        else None
    )
    total_cost_usd = (
        (wan_usd + compute_usd + overhead.overhead_usd)
        if (wan_usd is not None and compute_usd is not None)
        else None
    )
    return _BatchEval(
        target=first_cand,
        cr_target=cr_target,
        compute_s=compute_s,
        compute_usd=compute_usd,
        wan_s=wan_s,
        wan_usd=wan_usd,
        overhead=overhead,
        total_wall_s=total_wall_s,
        total_cost_usd=total_cost_usd,
        all_compute_known=all_compute_known,
        n_containers=1 if is_cloud else 0,
    )


def _cold_preferred_target(
    node: TracedStageCall,
    nodes: Sequence[TracedStageCall],
    assignments: Mapping[int, CloudRunTargetSpec | None],
    *,
    policy: RoutingPolicy,
    remaining_budget: Decimal,
    link_profiles: Mapping[str, LinkProfile],
) -> TargetSpec | None:
    """Resolve cold-stage target via existing `select_target` rules (zero fake durations)."""
    if node.resources is None:
        return None
    entering, _ = _compute_entering_inputs(nodes, [node.index], assignments)
    annotated: list[TargetSpec] = []
    for c in node.candidates:
        ws, wu = _wan_transfer_for_target(entering, c, link_profiles=link_profiles)
        annotated.append(dataclasses.replace(c, transfer_wall_s=ws, transfer_cost_usd=wu))
    allow_unk = (
        node.has_unpredicted_symbolic
        and remaining_budget > _ZERO
        and not node.has_concrete_unknown_xfer
    )
    try:
        return select_target(
            node.resources,
            annotated,
            budget_usd=remaining_budget,
            policy=policy,
            allow_unknown_transfer=allow_unk,
        )
    except (BudgetExceededError, NoQualifiedTargetError):
        return None


def _state_rank_key(st: _DpState, *, policy: RoutingPolicy) -> tuple[Any, ...]:
    if policy == "fastest":
        return (
            round(st.wall_s + st.overhead_s, 6),
            st.cost_usd + st.overhead_usd,
            st.n_containers,
            st.tie_key,
        )
    return (
        st.cost_usd + st.overhead_usd,
        round(st.wall_s + st.overhead_s, 6),
        st.n_containers,
        st.tie_key,
    )


def _batch_fits_budget(
    ev: _BatchEval,
    nodes: Sequence[TracedStageCall],
    batch_indices: Sequence[int],
    *,
    remaining_budget: Decimal,
) -> bool:
    allow_cold_unk = all(
        nodes[i].has_unpredicted_symbolic and not nodes[i].has_concrete_unknown_xfer
        for i in batch_indices
    )
    if ev.wan_usd is None:
        if not allow_cold_unk or remaining_budget <= _ZERO:
            return False
        wan_q = _ZERO
    else:
        wan_q = quantize_usd(ev.wan_usd)

    if ev.cr_target is None:
        return wan_q <= remaining_budget

    if remaining_budget <= _ZERO:
        return False
    compute_budget = remaining_budget - wan_q
    if compute_budget <= _ZERO:
        return False
    if ev.total_cost_usd is not None and quantize_usd(ev.total_cost_usd) > remaining_budget:
        return False
    if ev.cr_target.cost_usd_per_hour > _ZERO:
        if ev.compute_usd is not None:
            paid_need = quantize_usd(ev.compute_usd + ev.overhead.overhead_usd)
            if paid_need > compute_budget:
                return False
        elif ev.overhead.overhead_usd > _ZERO:
            if quantize_usd(ev.overhead.overhead_usd) > compute_budget:
                return False
        if compute_budget * Decimal(3600) < Decimal(60) * ev.cr_target.cost_usd_per_hour:
            return False
    for idx in batch_indices:
        ce = nodes[idx].cost_estimate_usd
        if ce is not None and ce > compute_budget:
            return False
    return True


def _optimize_segment(
    nodes: Sequence[TracedStageCall],
    seg_indices: Sequence[int],
    *,
    platform: PlatformConfig,
    candidates: Sequence[TargetSpec],
    io_profiles: Mapping[str, ContainerIoProfile],
    link_profiles: Mapping[str, LinkProfile],
    policy: RoutingPolicy,
    budget_usd: Decimal,
    initial_assignments: Mapping[int, CloudRunTargetSpec | None],
    live_after_pos: Sequence[tuple[int, ...]],
) -> list[tuple[tuple[int, ...], _BatchEval]] | None:
    """Exact DAG DP over one contiguous uncached segment `seg_indices`."""
    n_seg = len(seg_indices)
    if n_seg == 0:
        return []

    target_names = [c.node for c in candidates]
    layers: list[dict[tuple[tuple[int, str, str], ...], _DpState]] = [
        {} for _ in range(n_seg + 1)
    ]
    init_sig = _bucket_sig(initial_assignments, live_after_pos[0])
    layers[0][init_sig] = _DpState(
        wall_s=0.0,
        cost_usd=_ZERO,
        overhead_s=0.0,
        overhead_usd=_ZERO,
        n_containers=0,
        unknown_cost_nodes=0,
        tie_key=(),
        batches=(),
        assignments=dict(initial_assignments),
    )

    for a in range(n_seg):
        states = list(layers[a].values())
        if not states:
            continue
        if len(states) > _MAX_DP_STATES_PER_STEP:
            states.sort(key=lambda s: _state_rank_key(s, policy=policy))
            states = states[:_MAX_DP_STATES_PER_STEP]

        for st in states:
            rem_budget = max(_ZERO, budget_usd - (st.cost_usd + st.overhead_usd))
            # Determine allowed targets at position `a` (cold stages respect `select_target`!).
            cold_allowed: dict[int, str] = {}
            for pos in range(a, n_seg):
                node_k = nodes[seg_indices[pos]]
                if not _all_qualified_have_wall(node_k):
                    pref = _cold_preferred_target(
                        node_k,
                        nodes,
                        st.assignments,
                        policy=policy,
                        remaining_budget=rem_budget,
                        link_profiles=link_profiles,
                    )
                    if pref is not None:
                        cold_allowed[pos] = pref.node
                    else:
                        cold_allowed[pos] = ""

            for t_name in target_names:
                for b in range(a, n_seg):
                    # If any node in [a..b] is cold, only allow its policy-preferred target!
                    if any(
                        pos in cold_allowed and cold_allowed[pos] != t_name
                        for pos in range(a, b + 1)
                    ):
                        break
                    batch_idxs = [seg_indices[pos] for pos in range(a, b + 1)]
                    ev = _evaluate_batch(
                        nodes,
                        batch_idxs,
                        t_name,
                        platform=platform,
                        assignments=st.assignments,
                        io_profiles=io_profiles,
                        link_profiles=link_profiles,
                    )
                    if ev is None:
                        break
                    if not _batch_fits_budget(
                        ev, nodes, batch_idxs, remaining_budget=rem_budget
                    ):
                        continue

                    new_assign = dict(st.assignments)
                    for idx in batch_idxs:
                        new_assign[idx] = ev.cr_target

                    add_wall = (
                        (ev.compute_s or 0.0)
                        + (ev.wan_s or 0.0)
                    )
                    add_cost = (ev.compute_usd or _ZERO) + (ev.wan_usd or _ZERO)
                    add_ov_s = ev.overhead.total_overhead_s
                    add_ov_usd = ev.overhead.overhead_usd
                    tier_rank = 0 if ev.cr_target is None else 1
                    new_st = _DpState(
                        wall_s=st.wall_s + add_wall,
                        cost_usd=st.cost_usd + add_cost,
                        overhead_s=st.overhead_s + add_ov_s,
                        overhead_usd=st.overhead_usd + add_ov_usd,
                        n_containers=st.n_containers + ev.n_containers,
                        unknown_cost_nodes=(
                            st.unknown_cost_nodes
                            + (0 if ev.total_cost_usd is not None else len(batch_idxs))
                        ),
                        tie_key=(*st.tie_key, (tier_rank, ev.target.cost_usd_per_hour, t_name)),
                        batches=(*st.batches, (a, b, ev)),
                        assignments=new_assign,
                    )
                    next_sig = _bucket_sig(new_assign, live_after_pos[b + 1])
                    prev_best = layers[b + 1].get(next_sig)
                    if prev_best is None or _state_rank_key(
                        new_st, policy=policy
                    ) < _state_rank_key(prev_best, policy=policy):
                        layers[b + 1][next_sig] = new_st

    if not layers[n_seg]:
        return None
    best = min(layers[n_seg].values(), key=lambda s: _state_rank_key(s, policy=policy))
    return [
        (tuple(seg_indices[pos] for pos in range(a, b + 1)), ev) for a, b, ev in best.batches
    ]


def _compute_split_savings(
    nodes: Sequence[TracedStageCall],
    batch_idxs: Sequence[int],
    ev: _BatchEval,
    *,
    platform: PlatformConfig,
    upstream_assignments: Mapping[int, CloudRunTargetSpec | None],
    io_profiles: Mapping[str, ContainerIoProfile],
    link_profiles: Mapping[str, LinkProfile],
) -> tuple[float, Decimal]:
    """Return `(saved_s, saved_usd)` compared to running `batch_idxs` as separate containers."""
    if len(batch_idxs) <= 1 or ev.cr_target is None:
        return 0.0, _ZERO
    sim_assign = dict(upstream_assignments)
    split_ov_s = 0.0
    split_ov_usd = _ZERO
    for idx in batch_idxs:
        single_ev = _evaluate_batch(
            nodes,
            [idx],
            ev.cr_target.name,
            platform=platform,
            assignments=sim_assign,
            io_profiles=io_profiles,
            link_profiles=link_profiles,
        )
        if single_ev is None:
            return 0.0, _ZERO
        split_ov_s += single_ev.overhead.total_overhead_s
        split_ov_usd += single_ev.overhead.overhead_usd
        sim_assign[idx] = ev.cr_target
    saved_s = max(0.0, split_ov_s - ev.overhead.total_overhead_s)
    saved_usd = max(_ZERO, split_ov_usd - ev.overhead.overhead_usd)
    return saved_s, saved_usd


def optimize_workflow_plan(
    nodes: Sequence[TracedStageCall],
    entries: Sequence[PlannedStageEntry],
    *,
    platform: PlatformConfig,
    candidates: Sequence[TargetSpec],
    policy: RoutingPolicy,
    budget_usd: Decimal,
    traced_complete: bool = True,
    io_reader: ContainerIoReader | None = None,
    link_profiles: Mapping[str, LinkProfile] = DEFAULT_LINK_PROFILES,
) -> OptimizedWorkflowPlan:
    """Compute globally optimal target assignments and Cloud Run container coalescing."""
    if len(nodes) != len(entries):
        raise ValueError(
            f"Traced node count ({len(nodes)}) != PlannedStageEntry count ({len(entries)})"
        )
    if not nodes:
        return OptimizedWorkflowPlan(
            batches=(),
            entries=(),
            total_wall_s=0.0,
            total_cost_usd=_ZERO,
            traced_complete=traced_complete,
        )

    io_profiles: dict[str, ContainerIoProfile] = {}
    for cr_name, cr_t in platform.targets.items():
        io_profiles[cr_name] = resolve_container_io_profile(
            io_reader,
            runner_node=cr_name,
            configured_bandwidth_mb_s=cr_t.gcs_bandwidth_mb_s,
            configured_cold_start_s=cr_t.cold_start_s,
        )

    # Group interleaved nodes from the same `run_parallel` wave by exact branch path so each
    # independent sibling branch can coalesce its own multi-stage chain cleanly.
    ordered_indices: list[int] = []
    scan_i = 0
    while scan_i < len(nodes):
        pb = nodes[scan_i].parallel_branch
        if pb is None:
            ordered_indices.append(scan_i)
            scan_i += 1
            continue
        wave_id = pb[0][0]
        wave_end = scan_i + 1
        while (
            wave_end < len(nodes)
            and (npb := nodes[wave_end].parallel_branch) is not None
            and npb[0][0] == wave_id
        ):
            wave_end += 1
        by_branch: dict[tuple[tuple[int, int], ...], list[int]] = {}
        for k in range(scan_i, wave_end):
            k_pb = nodes[k].parallel_branch
            assert k_pb is not None
            by_branch.setdefault(k_pb, []).append(k)
        for k_pb in sorted(by_branch):
            ordered_indices.extend(by_branch[k_pb])
        scan_i = wave_end

    pos_in_order: dict[int, int] = {
        n_idx: pos for pos, n_idx in enumerate(ordered_indices)
    }
    # Precompute which producers are still referenced by downstream consumers after each position.
    last_consumer_pos: dict[int, int] = {}
    for n in nodes:
        n_pos = pos_in_order[n.index]
        for dep in n.internal_deps:
            last_consumer_pos[dep.producer_index] = max(
                last_consumer_pos.get(dep.producer_index, -1), n_pos
            )

    # Split traced nodes into:
    # - passthrough items (cached / dynamic resources=None / already hardware-blocked)
    # - maximal optimizable uncached segments (never coalescing across parallel_branch changes!)
    batches: list[PlannedExecutionBatch] = []
    out_entries: list[PlannedStageEntry] = list(entries)
    assignments: dict[int, CloudRunTargetSpec | None] = {}
    rem_budget = budget_usd
    first_blocked: BudgetExceededError | NoQualifiedTargetError | None = None

    idx = 0
    while idx < len(ordered_indices):
        n_i = ordered_indices[idx]
        node = nodes[n_i]
        if node.cached:
            cr_spec = (
                platform.targets.get(node.cache_target_node)
                if node.cache_target_node is not None and node.cache_source == "gcs"
                else None
            )
            assignments[node.index] = cr_spec
            batches.append(
                PlannedExecutionBatch(
                    batch_id=len(batches),
                    kind="cached",
                    node_indices=(node.index,),
                    target_node=entries[n_i].target_node,
                    target_tier=entries[n_i].target_tier,
                    env_name=node.env_name,
                    compute_s=0.0,
                    compute_usd=_ZERO,
                    total_wall_s=0.0,
                    total_cost_usd=_ZERO,
                    parallel_branch=node.parallel_branch,
                )
            )
            idx += 1
            continue

        if node.resources is None:
            batches.append(
                PlannedExecutionBatch(
                    batch_id=len(batches),
                    kind="dynamic",
                    node_indices=(node.index,),
                    target_node="auto",
                    target_tier=None,
                    env_name=node.env_name,
                    parallel_branch=node.parallel_branch,
                )
            )
            idx += 1
            continue

        if node.suppressed_prediction:
            hw_qual = [
                c
                for c in node.candidates
                if is_target_hw_qualified(node.resources, c, node.candidates)
            ]
            if len(hw_qual) > 1:
                batches.append(
                    PlannedExecutionBatch(
                        batch_id=len(batches),
                        kind="dynamic",
                        node_indices=(node.index,),
                        target_node=entries[n_i].target_node,
                        target_tier=entries[n_i].target_tier,
                        env_name=node.env_name,
                        parallel_branch=node.parallel_branch,
                    )
                )
                idx += 1
                continue

        # Collect maximal segment of uncached hardware-resolvable nodes in same parallel context.
        seg_branch = node.parallel_branch
        seg: list[int] = []
        cached_in_seg: list[int] = []
        j = idx
        while j < len(ordered_indices):
            n_j = ordered_indices[j]
            nj = nodes[n_j]
            if nj.cached:
                cached_in_seg.append(n_j)
                cr_spec = (
                    platform.targets.get(nj.cache_target_node)
                    if nj.cache_target_node is not None and nj.cache_source == "gcs"
                    else None
                )
                assignments[nj.index] = cr_spec
                j += 1
                continue
            if nj.resources is None or nj.parallel_branch != seg_branch:
                break
            if nj.suppressed_prediction and (
                sum(
                    1
                    for c in nj.candidates
                    if is_target_hw_qualified(nj.resources, c, nj.candidates)
                )
                > 1
            ):
                break
            # Hardware-only disqualification cannot be cured by coalescing; break segment cleanly.
            if not any(
                is_target_hw_qualified(nj.resources, c, nj.candidates) for c in nj.candidates
            ):
                break
            seg.append(n_j)
            j += 1

        if not seg:
            # Node was hardware-disqualified everywhere (NoQualifiedTargetError).
            err = node.blocked_error or NoQualifiedTargetError(
                f"No target satisfies {node.resources} for stage {node.stage.op!r}"
            )
            if first_blocked is None:
                first_blocked = err
            batches.append(
                PlannedExecutionBatch(
                    batch_id=len(batches),
                    kind="blocked",
                    node_indices=(node.index,),
                    target_node="UNAVAILABLE",
                    target_tier=None,
                    env_name=node.env_name,
                    blocked_error=err,
                    parallel_branch=seg_branch,
                )
            )
            idx += 1
            continue

        # Emit any cached nodes interspersed inside the window first (order-safe, $0.00).
        for c_idx in cached_in_seg:
            batches.append(
                PlannedExecutionBatch(
                    batch_id=len(batches),
                    kind="cached",
                    node_indices=(c_idx,),
                    target_node=entries[c_idx].target_node,
                    target_tier=entries[c_idx].target_tier,
                    env_name=nodes[c_idx].env_name,
                    compute_s=0.0,
                    compute_usd=_ZERO,
                    total_wall_s=0.0,
                    total_cost_usd=_ZERO,
                    parallel_branch=seg_branch,
                )
            )

        # Build live producer lists after each step in `seg`.
        live_after: list[tuple[int, ...]] = []
        end_pos = pos_in_order[seg[-1]] + 1
        for pos in range(len(seg) + 1):
            cur_pos = pos_in_order[seg[pos]] if pos < len(seg) else end_pos
            live_here = tuple(
                sorted(
                    p
                    for p, last_p in last_consumer_pos.items()
                    if pos_in_order[p] < cur_pos and last_p >= cur_pos
                )
            )
            live_after.append(live_here)

        seg_plan = _optimize_segment(
            nodes,
            seg,
            platform=platform,
            candidates=candidates,
            io_profiles=io_profiles,
            link_profiles=link_profiles,
            policy=policy,
            budget_usd=rem_budget,
            initial_assignments=assignments,
            live_after_pos=live_after,
        )

        if seg_plan is None:
            # No feasible partition fits within remaining budget -> fail closed while preserving
            # per-stage blocked/unblocked status for honest `work plan` diagnostics.
            blk_err = (
                next(
                    (nodes[k].blocked_error for k in seg if nodes[k].blocked_error is not None),
                    None,
                )
                or BudgetExceededError(
                    f"Workflow segment ({', '.join(nodes[k].stage.op for k in seg)}) "
                    f"exceeds remaining budget ${rem_budget:.2f}; pass --budget to authorize"
                )
            )
            if first_blocked is None:
                first_blocked = blk_err
            for k in seg:
                ek = out_entries[k]
                if ek.blocked_error is not None:
                    b_kind: Literal["local", "cloud_batch", "blocked"] = "blocked"
                    b_err: BudgetExceededError | NoQualifiedTargetError | None = ek.blocked_error
                elif ek.target_tier == "local":
                    b_kind = "local"
                    b_err = None
                elif ek.target_tier == "cloud":
                    b_kind = "cloud_batch"
                    b_err = None
                else:
                    b_kind = "blocked"
                    b_err = blk_err
                    out_entries[k] = dataclasses.replace(
                        ek,
                        target_node="UNAVAILABLE",
                        target_tier=None,
                        blocked_error=blk_err,
                    )
                batches.append(
                    PlannedExecutionBatch(
                        batch_id=len(batches),
                        kind=b_kind,
                        node_indices=(k,),
                        target_node=out_entries[k].target_node,
                        target_tier=out_entries[k].target_tier,
                        env_name=nodes[k].env_name,
                        wan_transfer_s=out_entries[k].transfer_wall_s,
                        wan_transfer_usd=out_entries[k].transfer_cost_usd,
                        total_cost_usd=out_entries[k].estimated_cost_usd,
                        blocked_error=b_err,
                        parallel_branch=seg_branch,
                    )
                )
            idx = j
            continue

        for b_idxs, ev in seg_plan:
            saved_s, saved_usd = _compute_split_savings(
                nodes,
                b_idxs,
                ev,
                platform=platform,
                upstream_assignments=assignments,
                io_profiles=io_profiles,
                link_profiles=link_profiles,
            )
            for k in b_idxs:
                assignments[k] = ev.cr_target

            wan_q = quantize_usd(ev.wan_usd) if ev.wan_usd is not None else _ZERO
            b_timeout: int | None = None
            b_max_cost: Decimal | None = None
            if ev.cr_target is not None:
                comp_budget = max(_ZERO, rem_budget - wan_q)
                try:
                    b_timeout = compute_task_timeout_s(ev.cr_target, comp_budget)
                    b_max_cost = min(
                        quantize_usd(rem_budget),
                        quantize_usd(
                            compute_max_cost_usd(ev.cr_target, comp_budget, b_timeout) + wan_q
                        ),
                    )
                except BudgetExceededError:
                    b_timeout = None
                    b_max_cost = None

            b_est_q = quantize_usd(ev.total_cost_usd) if ev.total_cost_usd is not None else None
            deduct: Decimal | None = None
            if ev.total_cost_usd is not None:
                deduct = ev.total_cost_usd
            elif ev.wan_usd is not None and ev.wan_usd > _ZERO:
                deduct = ev.wan_usd
            if deduct is not None:
                rem_budget = max(_ZERO, rem_budget - deduct)

            batch_id = len(batches)
            batches.append(
                PlannedExecutionBatch(
                    batch_id=batch_id,
                    kind="cloud_batch" if ev.cr_target is not None else "local",
                    node_indices=b_idxs,
                    target_node=ev.target.node,
                    target_tier=ev.target.tier,
                    env_name=nodes[b_idxs[0]].env_name,
                    compute_s=ev.compute_s,
                    compute_usd=ev.compute_usd,
                    wan_transfer_s=ev.wan_s,
                    wan_transfer_usd=ev.wan_usd,
                    container_overhead=ev.overhead,
                    total_wall_s=ev.total_wall_s,
                    total_cost_usd=b_est_q,
                    max_cost_usd=b_max_cost,
                    task_timeout_s=b_timeout,
                    coalesced_saved_s=saved_s,
                    coalesced_saved_usd=saved_usd,
                    parallel_branch=seg_branch,
                )
            )

            # Synchronize each `PlannedStageEntry` with the globally optimal batch assignment.
            for k in b_idxs:
                nk = nodes[k]
                pred_k = nk.predictions.get(ev.target.node)
                cand_k = _node_cand_for_target(nk, ev.target.node)
                if len(b_idxs) == 1:
                    k_est = b_est_q
                    k_xfer_s = (
                        (ev.wan_s + ev.overhead.total_overhead_s)
                        if ev.wan_s is not None
                        else None
                    )
                    k_xfer_usd = (
                        quantize_usd(ev.wan_usd + ev.overhead.overhead_usd)
                        if ev.wan_usd is not None
                        else None
                    )
                else:
                    k_est = (
                        quantize_usd(
                            ev.target.cost_usd_per_hour
                            * Decimal(str(cand_k.estimated_wall_s))
                            / Decimal(3600)
                        )
                        if (
                            cand_k is not None
                            and cand_k.estimated_wall_s is not None
                            and ev.target.cost_usd_per_hour > _ZERO
                        )
                        else (_ZERO if ev.target.cost_usd_per_hour <= _ZERO else None)
                    )
                    k_xfer_s = 0.0
                    k_xfer_usd = _ZERO
                out_entries[k] = dataclasses.replace(
                    out_entries[k],
                    target_node=ev.target.node,
                    target_tier=ev.target.tier,
                    estimated_cost_usd=k_est,
                    cost_usd_per_hour=ev.target.cost_usd_per_hour,
                    task_timeout_s=b_timeout,
                    max_cost_usd=b_max_cost,
                    prediction=pred_k,
                    blocked_error=None,
                    transfer_wall_s=k_xfer_s,
                    transfer_cost_usd=k_xfer_usd,
                )
        idx = j

    # Aggregate total wall & cost across all batches when every uncached batch has finite totals.
    active_batches = [b for b in batches if b.kind in ("local", "cloud_batch")]
    if active_batches and all(b.total_wall_s is not None for b in active_batches):
        tot_w_raw = sum(float(b.total_wall_s) for b in active_batches if b.total_wall_s is not None)
        total_wall_s: float | None = tot_w_raw if math.isfinite(tot_w_raw) else None
    elif not active_batches:
        total_wall_s = 0.0
    else:
        total_wall_s = None

    if active_batches and all(b.total_cost_usd is not None for b in active_batches):
        total_cost_usd: Decimal | None = quantize_usd(
            sum((b.total_cost_usd for b in active_batches if b.total_cost_usd is not None), _ZERO)
        )
    elif not active_batches:
        total_cost_usd = _ZERO
    else:
        total_cost_usd = None

    return OptimizedWorkflowPlan(
        batches=tuple(batches),
        entries=tuple(out_entries),
        total_wall_s=total_wall_s,
        total_cost_usd=total_cost_usd,
        traced_complete=traced_complete,
        blocked_error=first_blocked,
    )
