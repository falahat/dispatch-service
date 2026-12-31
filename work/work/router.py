"""Composite per-stage auto-routing executor supporting `cheapest` and `fastest` policies."""

from __future__ import annotations

import dataclasses
import functools
import os
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_DOWN, Decimal
from pathlib import Path
from typing import Any, Literal, Self, TextIO, TypeVar, cast

from .cloudrun import CloudRunPushExecutor, SubgraphStepInput
from .config import CloudRunTargetSpec, EnvLock, PlatformConfig, RoutingPolicy
from .executor import (
    LocalInProcExecutor,
    TargetSpec,
    probe_local_gpu_info,
    quantize_usd,
    select_target,
)
from .gcs import GcsCasClient, validate_identity
from .graph_plan import PlannedExecutionBatch, optimize_workflow_plan
from .hashing import explain_key_diff
from .models import ModelLockEntry
from .overlay import resolve_git_toplevel
from .planner import (
    BudgetLedger,
    CompositeBlobReader,
    DryRunPlanExecutor,
    StepOutputOrigin,
    TraceCallKey,
    TracedStageCall,
    annotate_candidates_with_input_transfers,
    compute_task_timeout_s,
    estimate_stage_candidates,
    extract_stage_features_stateless,
    has_symbolic_value,
    is_ref_in_local_store,
    is_target_hw_qualified,
    iter_handles,
    probe_alt_cloud_cache,
    probe_ranked_cloud_cache,
    qualified_cloud_targets,
    record_stage_cache_hit,
    stage_has_min_history,
    target_has_remote_transfer,
)
from .stage import Stage, Workflow, reconstruct_stage_output, run_parallel
from .store import LocalStore
from .types import (
    BudgetExceededError,
    CacheHit,
    CasMissError,
    Dir,
    File,
    ModelRef,
    Provenance,
    SubmittedJob,
)
from .wire import GcsReadMaterializer, _traverse_step_output

__all__ = [
    "AutoRoutingExecutor",
    "StageRouteRecord",
]

R = TypeVar("R")
_ZERO = Decimal("0.00")


@dataclass(frozen=True)
class StageRouteRecord:
    op: str
    target: str
    tier: Literal["local", "lan", "cloud"]
    cached: bool


class AutoRoutingExecutor:
    """Composite per-stage router supporting `cheapest` and `fastest` policies."""

    def __init__(
        self,
        local_store: LocalStore,
        platform: PlatformConfig,
        *,
        local_target: TargetSpec,
        env_lock: EnvLock | None = None,
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        models_root: Path | None = None,
        repo_root: Path | None = None,
        identity_hex: str = "local",
        clean: bool = False,
        dirty: bool | None = None,
        interactive: bool = True,
        explain_miss: bool = False,
        pdb_on_error: bool = False,
        budget_usd: Decimal | None = None,
        policy: RoutingPolicy | None = None,
        cloudrun_executor_factory: (
            Callable[[CloudRunTargetSpec], CloudRunPushExecutor] | None
        ) = None,
        poll_interval_s: float = 5.0,
        stderr: TextIO | None = None,
    ) -> None:
        if clean and dirty is True:
            raise ValueError("Cannot pass both clean=True and dirty=True")
        if local_target.tier != "local":
            raise ValueError(f"local_target must have tier='local', got {local_target.tier!r}")
        eff_policy: RoutingPolicy = policy if policy is not None else platform.default_policy
        if eff_policy not in ("cheapest", "fastest"):
            raise ValueError(
                f"Invalid routing policy {eff_policy!r}; expected 'cheapest' or 'fastest'"
            )
        eff_budget = budget_usd if budget_usd is not None else platform.default_max_cost_usd
        self._budget_ledger = BudgetLedger(eff_budget)
        self.budget_usd = eff_budget
        self.policy: RoutingPolicy = eff_policy
        self.local_store = local_store
        self.platform = platform
        self.local_target = local_target
        self.candidates: tuple[TargetSpec, ...] = (
            local_target,
            *(TargetSpec.from_cloudrun_target(t) for t in platform.targets.values()),
        )
        self.env_lock = env_lock or EnvLock()
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.models_root = Path(models_root) if models_root is not None else None
        self.repo_root = resolve_git_toplevel(
            Path(repo_root) if repo_root is not None else Path.cwd()
        )
        self.identity_hex = validate_identity(identity_hex)
        self.clean = clean
        self._explicit_dirty = dirty
        self.interactive = interactive
        self.explain_miss = explain_miss
        self.poll_interval_s = max(0.0, float(poll_interval_s))
        self.stderr = stderr or sys.stderr
        local_dirty = False if clean else (dirty if dirty is not None else True)
        self.local_executor = LocalInProcExecutor(
            local_store,
            models_lock=self.models_lock,
            models_root=self.models_root,
            dirty=local_dirty,
            clean=clean,
            platform=platform,
            env_lock=env_lock,
            repo_root=self.repo_root,
            explain_miss=explain_miss,
            pdb_on_error=pdb_on_error,
            runner_node=local_target.node,
            stderr=self.stderr,
        )
        self._state_lock = threading.Lock()
        self._closed = False
        self._cloudrun_factory = cloudrun_executor_factory
        self._cloudrun_executors: dict[str, CloudRunPushExecutor] = {}
        self._ref_sources: dict[str, GcsCasClient] = {}
        self._ref_target_specs: dict[str, CloudRunTargetSpec] = {}
        self._ref_target_names: dict[str, str] = {}
        self.routed_stages: list[StageRouteRecord] = []
        self.checked_stage_count: int = 0
        self.last_provenance: Provenance | None = None

    @property
    def remaining_budget_usd(self) -> Decimal:
        return self._budget_ledger.remaining_usd

    @property
    def cloudrun_executors(self) -> Mapping[str, CloudRunPushExecutor]:
        return self._cloudrun_executors

    def _is_closed_locked(self) -> bool:
        return self._closed

    def _get_cloudrun_executor(self, cr_target: CloudRunTargetSpec) -> CloudRunPushExecutor:
        with self._state_lock:
            if self._is_closed_locked():
                raise RuntimeError("AutoRoutingExecutor is closed")
            if (existing := self._cloudrun_executors.get(cr_target.name)) is not None:
                return existing
        if self._cloudrun_factory is not None:
            cr_ex = self._cloudrun_factory(cr_target)
        else:
            cr_ex = CloudRunPushExecutor(
                cr_target,
                self.platform,
                env_lock=self.env_lock,
                models_lock=self.models_lock,
                repo_root=self.repo_root,
                identity_hex=self.identity_hex,
                clean=self.clean,
                dirty=self._explicit_dirty,
                interactive=self.interactive,
                budget_usd=self.budget_usd,
                local_store=self.local_store,
                poll_interval_s=self.poll_interval_s,
                stderr=self.stderr,
            )
        cr_ex.share_budget_ledger(self._budget_ledger)
        closed_during_init = False
        with self._state_lock:
            if self._is_closed_locked():
                closed_during_init = True
                existing = None
            else:
                existing = self._cloudrun_executors.get(cr_target.name)
                if existing is None:
                    self._cloudrun_executors[cr_target.name] = cr_ex
                    return cr_ex
        cr_ex.close()
        if closed_during_init:
            raise RuntimeError("AutoRoutingExecutor is closed")
        assert existing is not None
        return existing

    def close(self) -> None:
        with self._state_lock:
            self._closed = True
            executors = list(self._cloudrun_executors.values())
            self._cloudrun_executors.clear()
        for ex in executors:
            ex.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _register_output_refs(
        self,
        value: Any,
        cas_client: GcsCasClient,
        target_spec: CloudRunTargetSpec | None = None,
    ) -> None:
        with self._state_lock:
            for handle in iter_handles(value):
                if handle.ref is not None:
                    self._ref_sources[handle.ref.digest] = cas_client
                    if target_spec is not None:
                        self._ref_target_specs[handle.ref.digest] = target_spec
                        self._ref_target_names[handle.ref.digest] = target_spec.name

    def ref_source_target(self, digest: str) -> str | None:
        with self._state_lock:
            return self._ref_target_names.get(digest)

    def _find_remote_source(self, digest: str) -> GcsCasClient:
        with self._state_lock:
            if (src := self._ref_sources.get(digest)) is not None:
                return src
        for t_spec in self.platform.targets.values():
            cas = self._get_cloudrun_executor(t_spec).cas_client
            if cas.has_blob(digest):
                with self._state_lock:
                    self._ref_sources[digest] = cas
                    self._ref_target_specs[digest] = t_spec
                    self._ref_target_names[digest] = t_spec.name
                return cas
        raise CasMissError(digest)

    def ensure_handles_in_local_store(
        self,
        value: Any,
        *,
        on_transfer_start: Callable[[], None] | None = None,
    ) -> bool:
        """Hydrate any GCS-backed `File`/`Dir` handles in `value` into `self.local_store`."""
        downloaded = False
        for handle in iter_handles(value):
            if handle._local_path is not None or handle.ref is None:
                continue
            if is_ref_in_local_store(self.local_store, handle.ref):
                continue
            src_cas = self._find_remote_source(handle.ref.digest)
            if not downloaded and on_transfer_start is not None:
                on_transfer_start()
            src_cas.download_to_local_store(handle.ref, self.local_store)
            downloaded = True
        return downloaded

    def _ensure_handles_available_for_cloudrun(
        self,
        value: Any,
        dest_cas: GcsCasClient,
        *,
        on_transfer_start: Callable[[], None] | None = None,
    ) -> bool:
        """Bridge cross-bucket handles (`GCS_A -> LocalStore`) before `dest_cas` upload."""
        bridged = False
        for handle in iter_handles(value):
            if handle._local_path is not None or handle.ref is None:
                continue
            if dest_cas.has_blob(handle.ref.digest):
                continue
            if is_ref_in_local_store(self.local_store, handle.ref):
                continue
            src_cas = self._find_remote_source(handle.ref.digest)
            if not bridged and on_transfer_start is not None:
                on_transfer_start()
            src_cas.download_to_local_store(handle.ref, self.local_store)
            bridged = True
        return bridged

    def _blob_reader(self) -> CompositeBlobReader:
        with self._state_lock:
            ref_snapshot = dict(self._ref_sources)
        return CompositeBlobReader(
            self.local_store,
            ref_readers=ref_snapshot,
            fallback_readers=lambda: tuple(
                self._get_cloudrun_executor(t).cas_client for t in self.platform.targets.values()
            ),
        )

    def _estimate_candidates_for_bound(
        self, stage: Stage[Any, Any], bound: Mapping[str, Any]
    ) -> tuple[TargetSpec, ...]:
        reader = self._blob_reader()
        with self._state_lock:
            ref_specs = dict(self._ref_target_specs)
        xfer_cands = annotate_candidates_with_input_transfers(
            self.candidates,
            bound,
            local_store=self.local_store,
            blob_reader=reader,
            ref_target_specs=ref_specs,
        )
        if not stage_has_min_history(self.local_store, stage.op):
            return xfer_cands
        params, in_meta, in_stats = extract_stage_features_stateless(
            stage, bound, reader=reader
        )
        return estimate_stage_candidates(
            self.local_store,
            stage,
            xfer_cands,
            semantic_params=params,
            input_meta=in_meta,
            input_stats=in_stats,
        )[0]

    def _emit_miss_diff(self, op: str, comps: dict[str, Any]) -> None:
        if self.explain_miss and (hist := self.local_store.ac_get_history(op, limit=1)):
            if diffs := explain_key_diff(hist[0][1], comps):
                self.stderr.write(f"[miss {op}] " + "; ".join(diffs) + "\n")
                self.stderr.flush()

    def lookup(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> R | None:
        with self._state_lock:
            self.checked_stage_count += 1
        bound = stage.bind_arguments(*args, **kwargs)
        env_spec = self.platform.env_for(stage.env)
        res = dataclasses.replace(stage.resolve_resources(bound), egress=env_spec.egress)
        est_cands = self._estimate_candidates_for_bound(stage, bound)
        hw_chosen = select_target(res, est_cands, budget_usd=None, policy=self.policy)
        local_cand = next((c for c in est_cands if c.tier == "local"), None)
        local_ok = local_cand is not None and is_target_hw_qualified(res, local_cand, est_cands)
        has_cloud = bool(qualified_cloud_targets(res, est_cands))
        if local_ok:
            val = self.local_executor.lookup(stage, args, kwargs)
            if val is not None:
                self.last_provenance = self.local_executor.last_provenance
                return val
            if hw_chosen.tier == "local" and not (
                has_cloud and target_has_remote_transfer(hw_chosen)
            ):
                return None

        probe = probe_ranked_cloud_cache(
            self.local_store,
            self.platform,
            self._get_cloudrun_executor,
            stage,
            bound,
            res=res,
            hw_chosen=hw_chosen,
            candidates=est_cands,
            policy=self.policy,
        )
        if probe.hit is None:
            return None
        prov = dataclasses.replace(probe.hit.record.provenance, cached=True)
        probe.hit.executor.last_provenance = prov
        if probe.hit.source == "gcs":
            self._register_output_refs(
                probe.hit.value,
                probe.hit.executor.cas_client,
                self.platform.target_for(probe.hit.target.node),
            )
        self.last_provenance = prov
        return probe.hit.value

    def _dispatch_local(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        bound: Mapping[str, Any],
        chosen: TargetSpec,
        *,
        budget_usd: Decimal | None,
    ) -> tuple[R, Provenance]:
        if chosen.transfer_cost_usd is None:
            raise BudgetExceededError(
                f"Transfer cost for target {chosen.node!r} is UNKNOWN and cannot be verified "
                "within remaining budget"
            )
        loc_xfer = quantize_usd(chosen.transfer_cost_usd)
        loc_reserved = self._budget_ledger.reserve_transfer(loc_xfer, cap_usd=budget_usd)
        loc_incurred = False

        def _mark_local_incurred() -> None:
            nonlocal loc_incurred
            loc_incurred = True

        try:
            if self.ensure_handles_in_local_store(
                bound, on_transfer_start=_mark_local_incurred
            ):
                loc_incurred = True
            val, prov = self.local_executor._run_with_prov(stage, args, kwargs)
        finally:
            if loc_reserved > _ZERO and not loc_incurred:
                self._budget_ledger.refund_transfer(loc_reserved)
        self.last_provenance = prov
        with self._state_lock:
            self.routed_stages.append(
                StageRouteRecord(stage.op, chosen.node, chosen.tier, prov.cached)
            )
        return val, prov

    def _dispatch(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
    ) -> tuple[R, Provenance]:
        if budget_usd is not None and (
            budget_usd.is_nan() or budget_usd.is_infinite() or budget_usd < _ZERO
        ):
            raise ValueError(f"budget_usd must be finite and >= 0.00, got {budget_usd}")
        if cost_estimate_usd is not None and (
            cost_estimate_usd.is_nan()
            or cost_estimate_usd.is_infinite()
            or cost_estimate_usd < _ZERO
        ):
            raise ValueError(f"cost_estimate_usd must be >= 0.00, got {cost_estimate_usd}")
        with self._state_lock:
            self.checked_stage_count += 1
        bound = stage.bind_arguments(*args, **kwargs)
        env_spec = self.platform.env_for(stage.env)
        res = dataclasses.replace(stage.resolve_resources(bound), egress=env_spec.egress)
        est_cands = self._estimate_candidates_for_bound(stage, bound)
        hw_chosen = select_target(res, est_cands, budget_usd=None, policy=self.policy)
        local_cand = next((c for c in est_cands if c.tier == "local"), None)
        local_ok = local_cand is not None and is_target_hw_qualified(res, local_cand, est_cands)

        if local_ok:
            if stage.op not in self.local_executor.bust_ops:
                prep = self.local_executor._prepare(stage, args, kwargs, digest_only=True)
                if (hit_rec := self.local_executor._check_hit(prep)) is not None:
                    val = cast(
                        R,
                        reconstruct_stage_output(
                            stage.return_type,
                            hit_rec.outputs,
                            hit_rec.meta,
                            store=self.local_store,
                        ),
                    )
                    prov = dataclasses.replace(hit_rec.provenance, cached=True)
                    self.local_executor.last_provenance = prov
                    self.last_provenance = prov
                    gpu_model, _ = probe_local_gpu_info()
                    assert local_cand is not None
                    record_stage_cache_hit(
                        self.local_store,
                        stage,
                        hit_rec,
                        val,
                        runner_node=local_cand.node,
                        is_dirty=self.local_executor.dirty,
                        head_sha=self.local_executor._resolve_git_sha(prep),
                        gpu_model=gpu_model,
                        cpu_count=os.cpu_count() or 0,
                    )
                    with self._state_lock:
                        self.routed_stages.append(
                            StageRouteRecord(stage.op, local_cand.node, local_cand.tier, True)
                        )
                    return val, prov
            rem_local = self.remaining_budget_usd
            eff_local_budget = min(budget_usd, rem_local) if budget_usd is not None else rem_local
            has_cloud = bool(qualified_cloud_targets(res, est_cands))
            try:
                budget_chosen: TargetSpec | None = select_target(
                    res, est_cands, budget_usd=eff_local_budget, policy=self.policy
                )
            except BudgetExceededError:
                budget_chosen = None
                if not has_cloud:
                    raise
            if (
                budget_chosen is not None
                and budget_chosen.tier == "local"
                and not (has_cloud and target_has_remote_transfer(budget_chosen))
            ):
                return self._dispatch_local(
                    stage, args, kwargs, bound, budget_chosen, budget_usd=budget_usd
                )
            if budget_chosen is not None and budget_chosen.tier == "cloud":
                hw_chosen = budget_chosen

        probe = probe_ranked_cloud_cache(
            self.local_store,
            self.platform,
            self._get_cloudrun_executor,
            stage,
            bound,
            res=res,
            hw_chosen=hw_chosen,
            candidates=est_cands,
            policy=self.policy,
        )
        if probe.hit is not None:
            hit = probe.hit
            prov = dataclasses.replace(hit.record.provenance, cached=True)
            hit.executor.last_provenance = prov
            if hit.source == "gcs":
                self._register_output_refs(
                    hit.value,
                    hit.executor.cas_client,
                    self.platform.target_for(hit.target.node),
                )
            self.last_provenance = prov
            record_stage_cache_hit(
                self.local_store,
                stage,
                hit.record,
                hit.value,
                runner_node=hit.target.node,
                is_dirty=probe.is_dirty,
                head_sha=hit.resolved_env.head_sha,
            )
            with self._state_lock:
                self.routed_stages.append(
                    StageRouteRecord(stage.op, hit.target.node, "cloud", True)
                )
            return hit.value, prov

        # Cache missed: enforce remaining budget under active routing policy!
        rem = self.remaining_budget_usd
        eff_budget = min(budget_usd, rem) if budget_usd is not None else rem
        chosen = select_target(res, est_cands, budget_usd=eff_budget, policy=self.policy)
        if chosen.tier == "local":
            return self._dispatch_local(
                stage, args, kwargs, bound, chosen, budget_usd=budget_usd
            )
        cr_ex = (
            probe.primary_executor
            if chosen.node == probe.probe_targets[0].node
            else self._get_cloudrun_executor(self.platform.target_for(chosen.node))
        )
        if chosen.node not in probe.probed_nodes:
            alt_hit = probe_alt_cloud_cache(
                cr_ex,
                stage,
                probe.action_key,
                is_dirty=probe.is_dirty,
                local_store=self.local_store,
            )
            if alt_hit is not None:
                alt_rec, val = alt_hit
                prov = dataclasses.replace(alt_rec.provenance, cached=True)
                cr_ex.last_provenance = prov
                self._register_output_refs(
                    val, cr_ex.cas_client, self.platform.target_for(chosen.node)
                )
                self.last_provenance = prov
                record_stage_cache_hit(
                    self.local_store,
                    stage,
                    alt_rec,
                    val,
                    runner_node=chosen.node,
                    is_dirty=probe.is_dirty,
                    head_sha=probe.resolved_env.head_sha,
                )
                with self._state_lock:
                    self.routed_stages.append(
                        StageRouteRecord(stage.op, chosen.node, chosen.tier, True)
                    )
                return val, prov

        self._emit_miss_diff(stage.op, probe.components)
        if chosen.transfer_cost_usd is None:
            raise BudgetExceededError(
                f"Transfer cost for target {chosen.node!r} is UNKNOWN and cannot be verified "
                "within remaining budget"
            )
        xfer_charge = quantize_usd(chosen.transfer_cost_usd)
        pred_compute_est: Decimal | None = (
            quantize_usd(
                chosen.cost_usd_per_hour
                * Decimal(str(chosen.estimated_wall_s))
                / Decimal(3600)
            )
            if chosen.estimated_wall_s is not None
            else None
        )
        est_total = chosen.estimated_cost_usd()
        xfer_reserved, compute_budget = self._budget_ledger.reserve_cloud_transfer(
            cap_usd=budget_usd,
            xfer_charge=xfer_charge,
            est_total=est_total,
            pred_compute_est=pred_compute_est,
            cost_estimate_usd=cost_estimate_usd,
            validate_timeout=lambda cb: compute_task_timeout_s(cr_ex.target, cb),
        )
        xfer_incurred = False

        def _mark_xfer_incurred() -> None:
            nonlocal xfer_incurred
            xfer_incurred = True

        try:
            if self._ensure_handles_available_for_cloudrun(
                bound, cr_ex.cas_client, on_transfer_start=_mark_xfer_incurred
            ):
                xfer_incurred = True
            target_ref = f"{stage.fn.__module__}:{stage.fn.__qualname__}"
            chosen_env = (
                probe.resolved_env
                if chosen.node == probe.probe_targets[0].node
                else cr_ex.resolve_env_and_dirty(stage.env)
            )
            exec_budget: Decimal | None = (
                compute_budget if xfer_reserved > _ZERO else budget_usd
            )
            outcome = cr_ex.execute_target(
                target_ref,
                stage,
                bound,
                budget_usd=exec_budget,
                cost_estimate_usd=cost_estimate_usd,
                skip_cache_check=True,
                resolved_env=chosen_env,
            )
        finally:
            if xfer_reserved > _ZERO and not xfer_incurred:
                self._budget_ledger.refund_transfer(xfer_reserved)
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type,
                outcome.result.stage_outputs,
                outcome.result.stage_meta,
                store=GcsReadMaterializer(cr_ex.cas_client, local_store=self.local_store),
            ),
        )
        self._register_output_refs(val, cr_ex.cas_client, cr_ex.target)
        prov = (
            Provenance.from_dict(outcome.result.provenance)
            if outcome.result.provenance
            else Provenance(
                outcome.run_id,
                stage.op,
                "cloudrun",
                "",
                cached=outcome.cached,
                runner_node=cr_ex.target.name,
                wall_s=outcome.wall_s,
            )
        )
        self.last_provenance = prov
        with self._state_lock:
            self.routed_stages.append(
                StageRouteRecord(stage.op, chosen.node, chosen.tier, outcome.cached)
            )
        return val, prov

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        return self._dispatch(stage, args, kwargs)[0]

    @staticmethod
    def _substitute_executed_outputs(
        val: Any,
        *,
        symbolic_origins: Mapping[int, tuple[Any, StepOutputOrigin]],
        executed_by_node: Mapping[int, Any],
    ) -> Any:
        if (entry := symbolic_origins.get(id(val))) is not None:
            orig_obj, origin = entry
            if orig_obj is val and origin.node_index in executed_by_node:
                return _traverse_step_output(executed_by_node[origin.node_index], origin.path)
            return val
        if isinstance(val, File | Dir | ModelRef):
            return val
        if isinstance(val, list):
            return [
                AutoRoutingExecutor._substitute_executed_outputs(
                    x, symbolic_origins=symbolic_origins, executed_by_node=executed_by_node
                )
                for x in val
            ]
        if isinstance(val, tuple):
            return tuple(
                AutoRoutingExecutor._substitute_executed_outputs(
                    x, symbolic_origins=symbolic_origins, executed_by_node=executed_by_node
                )
                for x in val
            )
        if isinstance(val, Mapping):
            return {
                k: AutoRoutingExecutor._substitute_executed_outputs(
                    v, symbolic_origins=symbolic_origins, executed_by_node=executed_by_node
                )
                for k, v in val.items()
            }
        if dataclasses.is_dataclass(val) and not isinstance(val, type):
            changes = {
                f.name: AutoRoutingExecutor._substitute_executed_outputs(
                    getattr(val, f.name),
                    symbolic_origins=symbolic_origins,
                    executed_by_node=executed_by_node,
                )
                for f in dataclasses.fields(val)
                if f.init
            }
            if all(changes[k] is getattr(val, k) for k in changes):
                return val
            return dataclasses.replace(val, **changes)
        return val

    @staticmethod
    def _collect_external_handles(
        val: Any,
        is_step_ref: Callable[[Any], bool],
        out: list[File[Any] | Dir[Any]],
    ) -> None:
        if is_step_ref(val):
            return
        if isinstance(val, File | Dir):
            out.append(val)
            return
        if isinstance(val, list | tuple):
            for x in val:
                AutoRoutingExecutor._collect_external_handles(x, is_step_ref, out)
            return
        if isinstance(val, Mapping):
            for v in val.values():
                AutoRoutingExecutor._collect_external_handles(v, is_step_ref, out)
            return
        if dataclasses.is_dataclass(val) and not isinstance(val, type):
            for f in dataclasses.fields(val):
                if f.init:
                    AutoRoutingExecutor._collect_external_handles(
                        getattr(val, f.name), is_step_ref, out
                    )

    def _execute_planned_cached(
        self,
        node: TracedStageCall,
        *,
        executed_by_node: dict[int, Any],
        completed_by_key: dict[TraceCallKey, tuple[Any, Provenance]],
    ) -> None:
        assert node.cache_record is not None
        rec = node.cache_record
        val = node.cached_value
        t_node = node.cache_target_node or self.local_target.node
        tier: Literal["local", "lan", "cloud"] = (
            "local" if t_node == self.local_target.node else "cloud"
        )
        prov = dataclasses.replace(rec.provenance, cached=True)
        if node.cache_source == "gcs" and t_node in self.platform.targets:
            cr_spec = self.platform.target_for(t_node)
            cr_ex = self._get_cloudrun_executor(cr_spec)
            cr_ex.last_provenance = prov
            self._register_output_refs(val, cr_ex.cas_client, cr_spec)
            env_info = cr_ex.resolve_env_and_dirty(node.stage.env)
            record_stage_cache_hit(
                self.local_store,
                node.stage,
                rec,
                val,
                runner_node=t_node,
                is_dirty=env_info.is_dirty,
                head_sha=env_info.head_sha,
            )
        else:
            self.local_executor.last_provenance = prov
            gpu_model, _ = probe_local_gpu_info()
            record_stage_cache_hit(
                self.local_store,
                node.stage,
                rec,
                val,
                runner_node=t_node,
                is_dirty=self.local_executor.dirty,
                head_sha=rec.provenance.git_sha,
                gpu_model=gpu_model,
                cpu_count=os.cpu_count() or 0,
            )
        with self._state_lock:
            self.last_provenance = prov
            self.checked_stage_count += 1
            self.routed_stages.append(StageRouteRecord(node.stage.op, t_node, tier, True))
            executed_by_node[node.index] = val
            completed_by_key[node.call_key] = (val, prov)

    def _execute_planned_local_batch(
        self,
        batch: PlannedExecutionBatch,
        nodes: list[TracedStageCall],
        *,
        symbolic_origins: Mapping[int, tuple[Any, StepOutputOrigin]],
        executed_by_node: dict[int, Any],
        completed_by_key: dict[TraceCallKey, tuple[Any, Provenance]],
    ) -> None:
        node = nodes[batch.node_indices[0]]
        with self._state_lock:
            exec_snap = dict(executed_by_node)
            self.checked_stage_count += 1
        bound = cast(
            dict[str, Any],
            self._substitute_executed_outputs(
                node.bound_args,
                symbolic_origins=symbolic_origins,
                executed_by_node=exec_snap,
            ),
        )
        est_cands = self._estimate_candidates_for_bound(node.stage, bound)
        local_cand = next(c for c in est_cands if c.tier == "local")
        val, prov = self._dispatch_local(
            node.stage,
            (),
            bound,
            bound,
            local_cand,
            budget_usd=node.per_stage_budget_usd,
        )
        with self._state_lock:
            executed_by_node[node.index] = val
            completed_by_key[node.call_key] = (val, prov)

    def _execute_planned_cloud_batch(
        self,
        batch: PlannedExecutionBatch,
        nodes: list[TracedStageCall],
        *,
        symbolic_origins: Mapping[int, tuple[Any, StepOutputOrigin]],
        executed_by_node: dict[int, Any],
        completed_by_key: dict[TraceCallKey, tuple[Any, Provenance]],
        wave_budget_cap: Decimal | None = None,
    ) -> None:
        cr_spec = self.platform.target_for(batch.target_node)
        cr_ex = self._get_cloudrun_executor(cr_spec)
        batch_indices = batch.node_indices

        if len(batch_indices) == 1:
            node = nodes[batch_indices[0]]
            with self._state_lock:
                exec_snap = dict(executed_by_node)
                self.checked_stage_count += 1
            bound = cast(
                dict[str, Any],
                self._substitute_executed_outputs(
                    node.bound_args,
                    symbolic_origins=symbolic_origins,
                    executed_by_node=exec_snap,
                ),
            )
            est_cands = self._estimate_candidates_for_bound(node.stage, bound)
            chosen = next(c for c in est_cands if c.node == batch.target_node)
            env_info = cr_ex.resolve_env_and_dirty(node.stage.env)
            ak, eff_dirty, comps = cr_ex.compute_stage_action_key(
                node.stage,
                (),
                bound,
                env_compat=env_info.env_compat,
                is_dirty=env_info.is_dirty,
            )
            if (
                alt_hit := probe_alt_cloud_cache(
                    cr_ex,
                    node.stage,
                    ak,
                    is_dirty=eff_dirty,
                    local_store=self.local_store,
                )
            ) is not None:
                alt_rec, val = alt_hit
                prov = dataclasses.replace(alt_rec.provenance, cached=True)
                cr_ex.last_provenance = prov
                self._register_output_refs(val, cr_ex.cas_client, cr_spec)
                record_stage_cache_hit(
                    self.local_store,
                    node.stage,
                    alt_rec,
                    val,
                    runner_node=cr_spec.name,
                    is_dirty=eff_dirty,
                    head_sha=env_info.head_sha,
                )
                with self._state_lock:
                    self.last_provenance = prov
                    self.routed_stages.append(
                        StageRouteRecord(node.stage.op, cr_spec.name, "cloud", True)
                    )
                    executed_by_node[node.index] = val
                    completed_by_key[node.call_key] = (val, prov)
                return

            self._emit_miss_diff(node.stage.op, comps)
            eff_cap_single: Decimal | None
            if node.per_stage_budget_usd is not None and wave_budget_cap is not None:
                eff_cap_single = min(node.per_stage_budget_usd, wave_budget_cap)
            elif node.per_stage_budget_usd is not None:
                eff_cap_single = node.per_stage_budget_usd
            else:
                eff_cap_single = wave_budget_cap
            rem_now = self.remaining_budget_usd
            eff_single_budget = (
                min(eff_cap_single, rem_now) if eff_cap_single is not None else rem_now
            )
            if node.resources is not None:
                select_target(
                    node.resources,
                    [chosen],
                    budget_usd=eff_single_budget,
                    policy=self.policy,
                )
            if chosen.transfer_cost_usd is None:
                raise BudgetExceededError(
                    f"Transfer cost for target {chosen.node!r} is UNKNOWN and cannot be verified "
                    "within remaining budget"
                )
            xfer_charge = quantize_usd(chosen.transfer_cost_usd)
            pred_compute_est: Decimal | None = (
                quantize_usd(
                    chosen.cost_usd_per_hour
                    * Decimal(str(chosen.estimated_wall_s))
                    / Decimal(3600)
                )
                if chosen.estimated_wall_s is not None
                else None
            )
            xfer_reserved, compute_budget = self._budget_ledger.reserve_cloud_transfer(
                cap_usd=eff_cap_single,
                xfer_charge=xfer_charge,
                est_total=chosen.estimated_cost_usd(),
                pred_compute_est=pred_compute_est,
                cost_estimate_usd=node.cost_estimate_usd,
                validate_timeout=lambda cb: compute_task_timeout_s(cr_spec, cb),
            )
            xfer_incurred = False

            def _mark_single() -> None:
                nonlocal xfer_incurred
                xfer_incurred = True

            try:
                if self._ensure_handles_available_for_cloudrun(
                    bound, cr_ex.cas_client, on_transfer_start=_mark_single
                ):
                    xfer_incurred = True
                target_ref = f"{node.stage.fn.__module__}:{node.stage.fn.__qualname__}"
                exec_budget: Decimal | None = (
                    compute_budget if xfer_reserved > _ZERO else eff_cap_single
                )
                outcome = cr_ex.execute_target(
                    target_ref,
                    node.stage,
                    bound,
                    budget_usd=exec_budget,
                    cost_estimate_usd=node.cost_estimate_usd,
                    skip_cache_check=True,
                    resolved_env=env_info,
                )
            finally:
                if xfer_reserved > _ZERO and not xfer_incurred:
                    self._budget_ledger.refund_transfer(xfer_reserved)

            val = reconstruct_stage_output(
                node.stage.return_type,
                outcome.result.stage_outputs,
                outcome.result.stage_meta,
                store=GcsReadMaterializer(cr_ex.cas_client, local_store=self.local_store),
            )
            self._register_output_refs(val, cr_ex.cas_client, cr_spec)
            prov = (
                Provenance.from_dict(outcome.result.provenance)
                if outcome.result.provenance
                else Provenance(
                    outcome.run_id,
                    node.stage.op,
                    "cloudrun",
                    "",
                    cached=outcome.cached,
                    runner_node=cr_spec.name,
                    wall_s=outcome.wall_s,
                )
            )
            with self._state_lock:
                self.last_provenance = prov
                self.routed_stages.append(
                    StageRouteRecord(node.stage.op, cr_spec.name, "cloud", outcome.cached)
                )
                executed_by_node[node.index] = val
                completed_by_key[node.call_key] = (val, prov)
            return

        # Coalesced multi-stage Cloud Run container execution (`execute_subgraph`)!
        batch_node_to_step = {n_idx: s_idx for s_idx, n_idx in enumerate(batch_indices)}

        def _step_ref_lookup(val: Any) -> tuple[int, tuple[str | int, ...]] | None:
            entry = symbolic_origins.get(id(val))
            if entry is None:
                return None
            orig_obj, origin = entry
            if orig_obj is not val:
                return None
            if (local_step := batch_node_to_step.get(origin.node_index)) is None:
                return None
            return local_step, origin.path

        with self._state_lock:
            exec_snap = dict(executed_by_node)
        sub_steps: list[SubgraphStepInput] = []
        resolved_bounds: list[dict[str, Any]] = []
        for s_idx, n_idx in enumerate(batch_indices):
            node = nodes[n_idx]
            bound = cast(
                dict[str, Any],
                self._substitute_executed_outputs(
                    node.bound_args,
                    symbolic_origins=symbolic_origins,
                    executed_by_node=exec_snap,
                ),
            )
            resolved_bounds.append(bound)
            sub_steps.append(
                SubgraphStepInput(
                    step_id=f"s{s_idx}",
                    stage=node.stage,
                    bound_args=bound,
                    return_output=True,
                )
            )
            with self._state_lock:
                self.checked_stage_count += 1

        # Recompute concrete deduplicated entering WAN transfer cost after upstream outputs
        # materialize (e.g. cold local Batch 0 -> coalesced cloud Batch 1).
        external_handles: list[File[Any] | Dir[Any]] = []
        for bound in resolved_bounds:
            self._collect_external_handles(
                bound, lambda v: _step_ref_lookup(v) is not None, external_handles
            )
        cr_cand = next(c for c in self.candidates if c.node == batch.target_node)
        reader = self._blob_reader()
        with self._state_lock:
            ref_specs = dict(self._ref_target_specs)
        annotated_cr = annotate_candidates_with_input_transfers(
            (cr_cand,),
            {"_external": tuple(external_handles)},
            local_store=self.local_store,
            blob_reader=reader,
            ref_target_specs=ref_specs,
        )[0]
        if annotated_cr.transfer_cost_usd is None:
            raise BudgetExceededError(
                f"Transfer cost for coalesced batch on {cr_spec.name!r} is UNKNOWN and cannot "
                "be verified within remaining budget"
            )
        wan_charge = quantize_usd(annotated_cr.transfer_cost_usd)
        pred_batch_compute: Decimal | None = (
            quantize_usd(batch.compute_usd + batch.container_overhead.overhead_usd)
            if batch.compute_usd is not None
            else None
        )
        est_batch_total: Decimal | None = (
            quantize_usd(pred_batch_compute + wan_charge)
            if pred_batch_compute is not None
            else None
        )
        xfer_reserved, compute_budget = self._budget_ledger.reserve_cloud_transfer(
            cap_usd=wave_budget_cap,
            xfer_charge=wan_charge,
            est_total=est_batch_total,
            pred_compute_est=pred_batch_compute,
            cost_estimate_usd=None,
            validate_timeout=lambda cb: compute_task_timeout_s(cr_spec, cb),
        )
        xfer_incurred = False

        def _mark_batch() -> None:
            nonlocal xfer_incurred
            xfer_incurred = True

        try:
            for bound in resolved_bounds:
                if self._ensure_handles_available_for_cloudrun(
                    bound, cr_ex.cas_client, on_transfer_start=_mark_batch
                ):
                    xfer_incurred = True
            env_info = cr_ex.resolve_env_and_dirty(batch.env_name)
            exec_budget_b: Decimal | None = (
                compute_budget if xfer_reserved > _ZERO else wave_budget_cap
            )
            outcome = cr_ex.execute_subgraph(
                sub_steps,
                env_name=batch.env_name,
                step_ref_lookup=_step_ref_lookup,
                budget_usd=exec_budget_b,
                estimated_cost_usd=pred_batch_compute,
                resolved_env=env_info,
            )
        finally:
            if xfer_reserved > _ZERO and not xfer_incurred:
                self._budget_ledger.refund_transfer(xfer_reserved)

        res_by_id = {sr.step_id: sr for sr in outcome.result.step_results}
        mat = GcsReadMaterializer(cr_ex.cas_client, local_store=self.local_store)
        for s_idx, n_idx in enumerate(batch_indices):
            node = nodes[n_idx]
            sr = res_by_id[f"s{s_idx}"]
            val = reconstruct_stage_output(
                node.stage.return_type,
                sr.stage_outputs,
                sr.stage_meta,
                store=mat,
            )
            self._register_output_refs(val, cr_ex.cas_client, cr_spec)
            prov = (
                Provenance.from_dict(sr.provenance)
                if sr.provenance
                else Provenance(
                    outcome.run_id,
                    node.stage.op,
                    "cloudrun",
                    "",
                    cached=False,
                    runner_node=cr_spec.name,
                    wall_s=outcome.wall_s,
                )
            )
            with self._state_lock:
                self.last_provenance = prov
                self.routed_stages.append(
                    StageRouteRecord(node.stage.op, cr_spec.name, "cloud", prov.cached)
                )
                executed_by_node[n_idx] = val
                completed_by_key[node.call_key] = (val, prov)

    def _execute_planned_batch(
        self,
        batch: PlannedExecutionBatch,
        nodes: list[TracedStageCall],
        *,
        symbolic_origins: Mapping[int, tuple[Any, StepOutputOrigin]],
        executed_by_node: dict[int, Any],
        completed_by_key: dict[TraceCallKey, tuple[Any, Provenance]],
        wave_budget_cap: Decimal | None = None,
    ) -> None:
        if batch.kind == "cached":
            self._execute_planned_cached(
                nodes[batch.node_indices[0]],
                executed_by_node=executed_by_node,
                completed_by_key=completed_by_key,
            )
        elif batch.kind == "local":
            self._execute_planned_local_batch(
                batch,
                nodes,
                symbolic_origins=symbolic_origins,
                executed_by_node=executed_by_node,
                completed_by_key=completed_by_key,
            )
        elif batch.kind == "cloud_batch":
            self._execute_planned_cloud_batch(
                batch,
                nodes,
                symbolic_origins=symbolic_origins,
                executed_by_node=executed_by_node,
                completed_by_key=completed_by_key,
                wave_budget_cap=wave_budget_cap,
            )

    def _execute_planned_branch_seq(
        self,
        branch_batches: Sequence[PlannedExecutionBatch],
        nodes: list[TracedStageCall],
        *,
        symbolic_origins: Mapping[int, tuple[Any, StepOutputOrigin]],
        executed_by_node: dict[int, Any],
        completed_by_key: dict[TraceCallKey, tuple[Any, Provenance]],
        wave_budget_cap: Decimal | None = None,
    ) -> None:
        for wb in branch_batches:
            self._execute_planned_batch(
                wb,
                nodes,
                symbolic_origins=symbolic_origins,
                executed_by_node=executed_by_node,
                completed_by_key=completed_by_key,
                wave_budget_cap=wave_budget_cap,
            )

    def run_workflow(
        self,
        wf: Workflow[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> R:
        """Trace, globally optimize/coalesce, and execute `wf` with receding-horizon re-planning."""
        completed_by_key: dict[TraceCallKey, tuple[Any, Provenance]] = {}
        max_rounds = 128

        for _ in range(max_rounds):
            replay_vals = {k: v for k, (v, _) in completed_by_key.items()}
            replay_provs = {k: p for k, (_, p) in completed_by_key.items()}
            with self._state_lock:
                pre_refs = {
                    d: (self._ref_sources[d], self._ref_target_specs[d])
                    for d in self._ref_sources
                    if d in self._ref_target_specs
                }
            tracer = DryRunPlanExecutor(
                self.local_store,
                self.platform,
                exec_target="auto",
                local_target=self.local_target,
                budget_usd=self.remaining_budget_usd,
                env_lock=self.env_lock,
                models_lock=self.models_lock,
                models_root=self.models_root,
                repo_root=self.repo_root,
                identity_hex=self.identity_hex,
                clean=self.clean,
                dirty=self._explicit_dirty,
                explain_miss=self.explain_miss,
                policy=self.policy,
                allow_predicted_scalars=False,
                replay_results=replay_vals,
                replay_provs=replay_provs,
                pre_registered_refs=pre_refs,
                cloudrun_executor_factory=self._get_cloudrun_executor,
                owns_cloudrun_executors=False,
                stderr=self.stderr,
            )
            tracer.trace(wf, kwargs, call_args=args)
            if not tracer.traced_nodes:
                if not tracer.traced_complete:
                    raise RuntimeError(
                        f"Workflow {wf.name!r} hit unmaterialized symbolic state with no stages"
                    )
                return cast(R, tracer.last_trace_return)

            plan = optimize_workflow_plan(
                tracer.traced_nodes,
                tracer.entries,
                platform=self.platform,
                candidates=self.candidates,
                policy=self.policy,
                budget_usd=self.remaining_budget_usd,
                traced_complete=tracer.traced_complete,
                io_reader=self.local_store,
            )
            if plan.blocked_error is not None:
                # If a zero-cost prefix (`cached` or `$0.00` local) precedes a blocked stage
                # whose inputs are still symbolic, execute that `$0.00` prefix first so concrete
                # upstream outputs can reveal `$0.00` downstream GCS/local cache hits!
                free_prefix: list[PlannedExecutionBatch] = []
                blocked_is_symbolic = False
                for b in plan.batches:
                    if b.kind == "blocked":
                        blocked_is_symbolic = any(
                            has_symbolic_value(tracer.traced_nodes[ni].bound_args)
                            for ni in b.node_indices
                        )
                        break
                    if b.kind == "cached":
                        free_prefix.append(b)
                        continue
                    if (
                        b.kind == "local"
                        and b.wan_transfer_usd is not None
                        and b.wan_transfer_usd <= _ZERO
                    ):
                        free_prefix.append(b)
                        continue
                    break
                if not (blocked_is_symbolic and free_prefix):
                    raise plan.blocked_error
                exec_batches: Sequence[PlannedExecutionBatch] = free_prefix
            else:
                exec_batches = plan.batches

            executed_by_node: dict[int, Any] = {}
            b_idx = 0
            while b_idx < len(exec_batches):
                batch = exec_batches[b_idx]
                if batch.kind == "dynamic":
                    break
                # Launch sibling `run_parallel` branches in the same wave concurrently!
                if batch.parallel_branch is not None:
                    wave_id = batch.parallel_branch[0][0]
                    wave_batches: list[PlannedExecutionBatch] = [batch]
                    nxt = b_idx + 1
                    while (
                        nxt < len(exec_batches)
                        and exec_batches[nxt].kind != "dynamic"
                        and (nxt_pb := exec_batches[nxt].parallel_branch) is not None
                        and nxt_pb[0][0] == wave_id
                    ):
                        wave_batches.append(exec_batches[nxt])
                        nxt += 1
                    by_branch: dict[
                        tuple[tuple[int, int], ...], list[PlannedExecutionBatch]
                    ] = {}
                    for wb in wave_batches:
                        assert wb.parallel_branch is not None
                        by_branch.setdefault(wb.parallel_branch, []).append(wb)
                    branch_seqs = list(by_branch.values())
                    if len(branch_seqs) > 1:
                        cloud_branch_idxs = [
                            i
                            for i, seq in enumerate(branch_seqs)
                            if any(b.kind == "cloud_batch" for b in seq)
                        ]
                        branch_caps: dict[int, Decimal | None] = {
                            i: None for i in range(len(branch_seqs))
                        }
                        if len(cloud_branch_idxs) > 1:
                            rem_wave = self.remaining_budget_usd
                            known_costs: list[Decimal] = []
                            all_known = True
                            for i in cloud_branch_idxs:
                                seq_cloud = [b for b in branch_seqs[i] if b.kind == "cloud_batch"]
                                if all(b.total_cost_usd is not None for b in seq_cloud):
                                    known_costs.append(
                                        sum(
                                            (
                                                b.total_cost_usd
                                                for b in seq_cloud
                                                if b.total_cost_usd is not None
                                            ),
                                            _ZERO,
                                        )
                                    )
                                else:
                                    all_known = False
                                    break
                            n_cb = Decimal(len(cloud_branch_idxs))
                            if all_known and sum(known_costs, _ZERO) <= rem_wave:
                                surplus = (rem_wave - sum(known_costs, _ZERO)) / n_cb
                                for i, kc in zip(cloud_branch_idxs, known_costs, strict=True):
                                    branch_caps[i] = (kc + surplus).quantize(
                                        Decimal("0.01"), rounding=ROUND_DOWN
                                    )
                            else:
                                slice_usd = (rem_wave / n_cb).quantize(
                                    Decimal("0.01"), rounding=ROUND_DOWN
                                )
                                for i in cloud_branch_idxs:
                                    branch_caps[i] = slice_usd
                        run_parallel(
                            *(
                                functools.partial(
                                    self._execute_planned_branch_seq,
                                    seq,
                                    tracer.traced_nodes,
                                    symbolic_origins=tracer.symbolic_origins,
                                    executed_by_node=executed_by_node,
                                    completed_by_key=completed_by_key,
                                    wave_budget_cap=branch_caps[i],
                                )
                                for i, seq in enumerate(branch_seqs)
                            )
                        )
                    else:
                        self._execute_planned_branch_seq(
                            branch_seqs[0],
                            tracer.traced_nodes,
                            symbolic_origins=tracer.symbolic_origins,
                            executed_by_node=executed_by_node,
                            completed_by_key=completed_by_key,
                        )
                    b_idx = nxt
                    continue

                self._execute_planned_batch(
                    batch,
                    tracer.traced_nodes,
                    symbolic_origins=tracer.symbolic_origins,
                    executed_by_node=executed_by_node,
                    completed_by_key=completed_by_key,
                )
                b_idx += 1

        raise RuntimeError(
            f"Workflow {wf.name!r} exceeded maximum receding-horizon planning rounds ({max_rounds})"
        )

    def submit(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        job_key: str,
        budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        val, prov = self._dispatch(
            stage,
            args,
            kwargs,
            budget_usd=budget_usd,
            cost_estimate_usd=cost_estimate_usd,
        )
        return CacheHit(value=val, provenance=prov)
