"""Composite per-stage auto-routing executor (`local ($0) > cheapest qualified Cloud Run`)."""

from __future__ import annotations

import dataclasses
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, TextIO, TypeVar, cast

from .cloudrun import CloudRunPushExecutor
from .config import CloudRunTargetSpec, EnvLock, PlatformConfig
from .executor import (
    LocalInProcExecutor,
    TargetSpec,
    probe_local_gpu_info,
    select_target,
)
from .gcs import GcsCasClient, validate_identity
from .hashing import explain_key_diff
from .models import ModelLockEntry
from .overlay import resolve_git_toplevel
from .planner import (
    BudgetLedger,
    CompositeBlobReader,
    compute_task_timeout_s,
    estimate_stage_candidates,
    extract_stage_features_stateless,
    is_ref_in_local_store,
    iter_handles,
    probe_alt_cloud_cache,
    probe_ranked_cloud_cache,
    record_stage_cache_hit,
)
from .stage import Stage, reconstruct_stage_output
from .store import LocalStore
from .types import (
    BudgetExceededError,
    CacheHit,
    CasMissError,
    Provenance,
    SubmittedJob,
)
from .wire import GcsReadMaterializer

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
    """Composite per-stage router (`local ($0) > cheapest qualified Cloud Run target`)."""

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
        eff_budget = budget_usd if budget_usd is not None else platform.default_max_cost_usd
        self._budget_ledger = BudgetLedger(eff_budget)
        self.budget_usd = eff_budget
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
        self._cloudrun_factory = cloudrun_executor_factory
        self._cloudrun_executors: dict[str, CloudRunPushExecutor] = {}
        self._ref_sources: dict[str, GcsCasClient] = {}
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

    def _get_cloudrun_executor(self, cr_target: CloudRunTargetSpec) -> CloudRunPushExecutor:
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
        self._cloudrun_executors[cr_target.name] = cr_ex
        return cr_ex

    def _register_output_refs(
        self, value: Any, cas_client: GcsCasClient, target_name: str = ""
    ) -> None:
        for handle in iter_handles(value):
            if handle.ref is not None:
                self._ref_sources[handle.ref.digest] = cas_client
                if target_name:
                    self._ref_target_names[handle.ref.digest] = target_name

    def ref_source_target(self, digest: str) -> str | None:
        return self._ref_target_names.get(digest)

    def _find_remote_source(self, digest: str) -> GcsCasClient:
        if (src := self._ref_sources.get(digest)) is not None:
            return src
        for t_spec in self.platform.targets.values():
            cas = self._get_cloudrun_executor(t_spec).cas_client
            if cas.has_blob(digest):
                self._ref_sources[digest] = cas
                return cas
        raise CasMissError(digest)

    def ensure_handles_in_local_store(self, value: Any) -> None:
        """Hydrate any GCS-backed `File`/`Dir` handles in `value` into `self.local_store`."""
        for handle in iter_handles(value):
            if handle._local_path is not None or handle.ref is None:
                continue
            if is_ref_in_local_store(self.local_store, handle.ref):
                continue
            src_cas = self._find_remote_source(handle.ref.digest)
            src_cas.download_to_local_store(handle.ref, self.local_store)

    def _ensure_handles_available_for_cloudrun(
        self, value: Any, dest_cas: GcsCasClient
    ) -> None:
        """Bridge cross-bucket handles (`GCS_A -> LocalStore`) before `dest_cas` upload."""
        for handle in iter_handles(value):
            if handle._local_path is not None or handle.ref is None:
                continue
            if dest_cas.has_blob(handle.ref.digest):
                continue
            if is_ref_in_local_store(self.local_store, handle.ref):
                continue
            src_cas = self._find_remote_source(handle.ref.digest)
            src_cas.download_to_local_store(handle.ref, self.local_store)

    def _blob_reader(self) -> CompositeBlobReader:
        return CompositeBlobReader(
            self.local_store,
            ref_readers=self._ref_sources,
            fallback_readers=lambda: tuple(
                self._get_cloudrun_executor(t).cas_client for t in self.platform.targets.values()
            ),
        )

    def _emit_miss_diff(self, op: str, comps: dict[str, Any]) -> None:
        if self.explain_miss and (hist := self.local_store.ac_get_history(op, limit=1)):
            if diffs := explain_key_diff(hist[0][1], comps):
                self.stderr.write(f"[miss {op}] " + "; ".join(diffs) + "\n")
                self.stderr.flush()

    def lookup(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> R | None:
        self.checked_stage_count += 1
        bound = stage.bind_arguments(*args, **kwargs)
        env_spec = self.platform.env_for(stage.env)
        res = dataclasses.replace(stage.resolve_resources(bound), egress=env_spec.egress)
        hw_chosen = select_target(res, self.candidates, budget_usd=None)
        if hw_chosen.tier == "local":
            val = self.local_executor.lookup(stage, args, kwargs)
            if val is not None:
                self.last_provenance = self.local_executor.last_provenance
            return val

        def _est() -> tuple[TargetSpec, ...]:
            params, in_meta, in_stats = extract_stage_features_stateless(
                stage, bound, reader=self._blob_reader()
            )
            return estimate_stage_candidates(
                self.local_store,
                stage,
                self.candidates,
                semantic_params=params,
                input_meta=in_meta,
                input_stats=in_stats,
            )[0]

        probe = probe_ranked_cloud_cache(
            self.local_store,
            self.platform,
            self._get_cloudrun_executor,
            stage,
            bound,
            res=res,
            hw_chosen=hw_chosen,
            candidates=self.candidates,
            allow_multi_target_est=True,
            estimate_fn=_est,
        )
        if probe.hit is None:
            return None
        prov = dataclasses.replace(probe.hit.record.provenance, cached=True)
        probe.hit.executor.last_provenance = prov
        if probe.hit.source == "gcs":
            self._register_output_refs(
                probe.hit.value, probe.hit.executor.cas_client, probe.hit.executor.target.name
            )
        self.last_provenance = prov
        return probe.hit.value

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
        self.checked_stage_count += 1
        bound = stage.bind_arguments(*args, **kwargs)
        env_spec = self.platform.env_for(stage.env)
        res = dataclasses.replace(stage.resolve_resources(bound), egress=env_spec.egress)
        hw_chosen = select_target(res, self.candidates, budget_usd=None)

        if hw_chosen.tier == "local":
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
                    record_stage_cache_hit(
                        self.local_store,
                        stage,
                        hit_rec,
                        val,
                        runner_node=hw_chosen.node,
                        is_dirty=self.local_executor.dirty,
                        head_sha=self.local_executor._resolve_git_sha(prep),
                        gpu_model=gpu_model,
                        cpu_count=os.cpu_count() or 0,
                    )
                    self.routed_stages.append(
                        StageRouteRecord(stage.op, hw_chosen.node, hw_chosen.tier, True)
                    )
                    return val, prov
            self.ensure_handles_in_local_store(bound)
            val, prov = self.local_executor._run_with_prov(stage, args, kwargs)
            self.last_provenance = prov
            self.routed_stages.append(
                StageRouteRecord(stage.op, hw_chosen.node, hw_chosen.tier, prov.cached)
            )
            return val, prov

        def _est_cands() -> tuple[TargetSpec, ...]:
            params, in_meta, in_stats = extract_stage_features_stateless(
                stage, bound, reader=self._blob_reader()
            )
            return estimate_stage_candidates(
                self.local_store,
                stage,
                self.candidates,
                semantic_params=params,
                input_meta=in_meta,
                input_stats=in_stats,
            )[0]

        probe = probe_ranked_cloud_cache(
            self.local_store,
            self.platform,
            self._get_cloudrun_executor,
            stage,
            bound,
            res=res,
            hw_chosen=hw_chosen,
            candidates=self.candidates,
            allow_multi_target_est=True,
            estimate_fn=_est_cands,
        )
        if probe.hit is not None:
            hit = probe.hit
            prov = dataclasses.replace(hit.record.provenance, cached=True)
            hit.executor.last_provenance = prov
            if hit.source == "gcs":
                self._register_output_refs(
                    hit.value, hit.executor.cas_client, hit.executor.target.name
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
            self.routed_stages.append(
                StageRouteRecord(stage.op, hit.target.node, "cloud", True)
            )
            return hit.value, prov

        # Cache missed: predict cost (when >= 3 cold runs exist) and enforce remaining budget!
        rem = self.remaining_budget_usd
        eff_budget = min(budget_usd, rem) if budget_usd is not None else rem
        est_cands = probe.est_cands if probe.est_cands is not None else _est_cands()
        chosen = select_target(res, est_cands, budget_usd=eff_budget)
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
                self._register_output_refs(val, cr_ex.cas_client, cr_ex.target.name)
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
                self.routed_stages.append(
                    StageRouteRecord(stage.op, chosen.node, chosen.tier, True)
                )
                return val, prov

        self._emit_miss_diff(stage.op, probe.components)
        if cost_estimate_usd is not None and cost_estimate_usd > eff_budget:
            raise BudgetExceededError(
                f"cost_estimate_usd ${cost_estimate_usd:.2f} exceeds budget ${eff_budget:.2f}"
            )
        compute_task_timeout_s(cr_ex.target, eff_budget)

        self._ensure_handles_available_for_cloudrun(bound, cr_ex.cas_client)
        target_ref = f"{stage.fn.__module__}:{stage.fn.__qualname__}"
        chosen_env = (
            probe.resolved_env
            if chosen.node == probe.probe_targets[0].node
            else cr_ex.resolve_env_and_dirty(stage.env)
        )
        outcome = cr_ex.execute_target(
            target_ref,
            stage,
            bound,
            budget_usd=budget_usd,
            cost_estimate_usd=cost_estimate_usd,
            skip_cache_check=True,
            resolved_env=chosen_env,
        )
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type,
                outcome.result.stage_outputs,
                outcome.result.stage_meta,
                store=GcsReadMaterializer(cr_ex.cas_client, local_store=self.local_store),
            ),
        )
        self._register_output_refs(val, cr_ex.cas_client, cr_ex.target.name)
        prov = cr_ex.last_provenance or Provenance(
            outcome.run_id,
            stage.op,
            "cloudrun",
            "",
            cached=outcome.cached,
            runner_node=cr_ex.target.name,
            wall_s=outcome.wall_s,
        )
        self.last_provenance = prov
        self.routed_stages.append(
            StageRouteRecord(stage.op, chosen.node, chosen.tier, outcome.cached)
        )
        return val, prov

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        return self._dispatch(stage, args, kwargs)[0]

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
