"""Dry-run planning, cost/timeout estimation, symbolic tracing, and cloud cache probing."""

from __future__ import annotations

import dataclasses
import json
import math
import sys
import threading
import time
import types
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import (
    Any,
    Generic,
    Literal,
    NamedTuple,
    Protocol,
    TextIO,
    TypeVar,
    Union,
    cast,
    get_args,
    get_origin,
)

from .config import CloudRunTargetSpec, EnvLock, PlatformConfig
from .executor import (
    LocalInProcExecutor,
    TargetSpec,
    _DigestOnlyStore,
    check_git_state,
    ensure_clean_or_warn,
    probe_local_gpu_info,
    quantize_usd,
    select_target,
    validate_clean_env,
)
from .gcs import GcsCasClient, validate_identity
from .hashing import (
    compute_action_key,
    explain_key_diff,
    sha256_bytes,
    stage_code_digest,
)
from .models import ModelLockEntry, resolve_model_ref
from .overlay import resolve_git_toplevel
from .predictor import MIN_HIST_RUNS, StagePrediction, predict_stage, predict_stage_outputs
from .stage import (
    ManifestBlobReader,
    Stage,
    _coerce_value,
    _safe_hints,
    _slot_key,
    _SymbolicDir,
    _SymbolicFile,
    _SymbolicNotMaterializedError,
    _UnmaterializedProxy,
    _unwrap_opt,
    compute_handle_stats_map,
    extract_input_meta,
    extract_output_meta,
    extract_stage_inputs,
    reconstruct_stage_output,
    transform_models_in_args,
    use_executor,
)
from .store import LocalStore, Store, _validate_manifest
from .types import (
    ActionRecord,
    ArtifactRef,
    BudgetExceededError,
    CacheHit,
    CasMissError,
    Dir,
    File,
    ModelRef,
    NoQualifiedTargetError,
    Provenance,
    Resources,
    StageRunRecord,
    SubmittedJob,
)
from .wire import GcsReadMaterializer

__all__ = [
    "BudgetLedger",
    "CloudCacheClient",
    "CloudCacheHit",
    "CloudCacheProbe",
    "CompositeBlobReader",
    "DryRunPlanExecutor",
    "GcsTargetCacheClient",
    "LocalOrGcsProbe",
    "PinnedWorkflowEstimate",
    "PlannedStageEntry",
    "ResolvedEnv",
    "compute_max_cost_usd",
    "compute_task_timeout_s",
    "estimate_pinned_workflow_cost",
    "estimate_stage_candidates",
    "extract_stage_features_stateless",
    "has_symbolic_value",
    "has_unpredicted_symbolic_handle",
    "is_handle_type",
    "is_ref_in_local_store",
    "iter_handles",
    "probe_alt_cloud_cache",
    "probe_cloud_targets_cache",
    "probe_local_then_gcs_cache",
    "probe_ranked_cloud_cache",
    "record_stage_cache_hit",
    "unmaterialized_output",
]

R = TypeVar("R")
_ZERO = Decimal("0.00")


def compute_task_timeout_s(target: CloudRunTargetSpec, budget_usd: Decimal) -> int:
    """Fail-closed conversion from USD budget cap to hard Cloud Run `--task-timeout` seconds."""
    if target.cost_usd_per_hour <= _ZERO:
        raise ValueError(
            f"Cloud Run target {target.name!r} must declare cost_usd_per_hour > 0 "
            f"(got {target.cost_usd_per_hour})"
        )
    if budget_usd.is_nan() or budget_usd.is_infinite() or budget_usd <= _ZERO:
        raise BudgetExceededError(
            f"Cloud Run target {target.name!r} requires --budget > 0.00 (got ${budget_usd})"
        )
    budget_rate_s = budget_usd * Decimal(3600)
    if budget_rate_s >= Decimal(target.max_timeout_s) * target.cost_usd_per_hour:
        return target.max_timeout_s
    raw_timeout_s = int(budget_rate_s // target.cost_usd_per_hour)
    if raw_timeout_s < 60:
        raise BudgetExceededError(
            f"Budget ${budget_usd:.2f} buys only {raw_timeout_s}s on {target.name!r} "
            f"(${target.cost_usd_per_hour}/hr), below minimum 60s"
        )
    return max(60, raw_timeout_s)


def compute_max_cost_usd(
    target: CloudRunTargetSpec, budget_usd: Decimal, task_timeout_s: int
) -> Decimal:
    """Exact hard worst-case USD cost if Cloud Run kills the task at `task_timeout_s`."""
    if target.cost_usd_per_hour <= _ZERO or task_timeout_s <= 0:
        return _ZERO
    ceiling = quantize_usd(target.cost_usd_per_hour * Decimal(task_timeout_s) / Decimal(3600))
    return min(quantize_usd(budget_usd), ceiling)


class BudgetLedger:
    """Thread-safe cumulative USD budget ledger shared across target dispatches."""

    def __init__(self, initial_usd: Decimal) -> None:
        if initial_usd.is_nan() or initial_usd.is_infinite() or initial_usd < _ZERO:
            raise ValueError(f"budget_usd must be finite and >= 0.00, got {initial_usd}")
        self.initial_usd = initial_usd
        self._remaining_usd = initial_usd
        self._lock = threading.Lock()

    @property
    def remaining_usd(self) -> Decimal:
        with self._lock:
            return self._remaining_usd

    def reserve(
        self,
        cap_usd: Decimal | None,
        validate_locked: Callable[[Decimal], tuple[int, Decimal]],
    ) -> tuple[Decimal, int, Decimal]:
        """Atomically cap, validate under lock, and reserve `eff_budget` before launch."""
        with self._lock:
            eff_budget = (
                min(cap_usd, self._remaining_usd)
                if cap_usd is not None
                else self._remaining_usd
            )
            task_timeout_s, min_charge = validate_locked(eff_budget)
            self._remaining_usd -= eff_budget
            return eff_budget, task_timeout_s, min_charge

    def settle(self, reserved_usd: Decimal, spent_usd: Decimal) -> None:
        """Refund unused portion of `reserved_usd` back into the shared ledger."""
        with self._lock:
            self._remaining_usd = max(
                _ZERO, self._remaining_usd + (reserved_usd - spent_usd)
            )


def record_stage_cache_hit(
    store: Store | None,
    stage: Stage[Any, Any],
    rec: ActionRecord,
    val: Any,
    *,
    runner_node: str,
    is_dirty: bool,
    head_sha: str,
    gpu_model: str | None = None,
    cpu_count: int | None = None,
) -> None:
    """Append a zero-cost `cached` telemetry entry to `store` when available."""
    if store is None:
        return
    store.record_stage_run(
        StageRunRecord(
            run_id=f"cache_{uuid.uuid4().hex[:16]}",
            seq=0,
            ts_ms=int(time.time() * 1000),
            action_key=rec.action_key,
            op=stage.op,
            status="cached",
            runner_node=runner_node,
            gpu_model=(rec.provenance.gpu_model if gpu_model is None else gpu_model),
            cpu_count=(rec.provenance.cpu_count if cpu_count is None else cpu_count),
            wall_s=0.0,
            cost_usd=0.0,
            peak_rss_mb=None,
            peak_vram_mb=None,
            dirty=is_dirty,
            git_sha=head_sha,
            semantic_params=rec.semantic_params,
            input_meta=rec.input_meta,
            output_meta=extract_output_meta(val),
            input_stats=rec.input_stats,
            output_stats=rec.output_stats,
        )
    )


def iter_handles(val: Any) -> Iterator[File[Any] | Dir[Any]]:
    """Yield every `File` / `Dir` handle nested inside containers or dataclasses."""
    if isinstance(val, File | Dir):
        yield val
        return
    if isinstance(val, list | tuple):
        for item in val:
            yield from iter_handles(item)
        return
    if isinstance(val, Mapping):
        for item in val.values():
            yield from iter_handles(item)
        return
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        for f in dataclasses.fields(val):
            yield from iter_handles(getattr(val, f.name))


def is_ref_in_local_store(local_store: LocalStore, ref: ArtifactRef) -> bool:
    """Return True if `ref` (and every manifest entry blob, if a Dir) is present locally."""
    if not local_store.has_blob(ref.digest):
        return False
    if ref.kind != "manifest":
        return True
    entries = _validate_manifest(json.loads(local_store.get_bytes(ref.digest).decode("utf-8")))
    return all(local_store.has_blob(str(item["address"])) for item in entries)


class CompositeBlobReader:
    """Stateless read-only blob lookup checking local CAS, ref-pinned GCS clients, and targets."""

    def __init__(
        self,
        local_store: LocalStore | None,
        *,
        ref_readers: Mapping[str, ManifestBlobReader] | None = None,
        fallback_readers: Callable[[], Sequence[ManifestBlobReader]] | None = None,
    ) -> None:
        self._local = local_store
        self._ref_readers = ref_readers or {}
        self._fallback_fn = fallback_readers
        self._found_readers: dict[str, ManifestBlobReader] = {}

    def _candidates(self, digest: str) -> Iterator[ManifestBlobReader]:
        seen: list[ManifestBlobReader] = []
        if (memo := self._found_readers.get(digest)) is not None:
            seen.append(memo)
            yield memo
        if self._local is not None and self._local not in seen:
            seen.append(self._local)
            yield self._local
        if (pinned := self._ref_readers.get(digest)) is not None and pinned not in seen:
            seen.append(pinned)
            yield pinned
        if self._fallback_fn is not None:
            for reader in self._fallback_fn():
                if reader not in seen:
                    seen.append(reader)
                    yield reader

    def has_blob(self, digest: str) -> bool:
        for reader in self._candidates(digest):
            if reader.has_blob(digest):
                self._found_readers[digest] = reader
                return True
        return False

    def get_bytes(self, digest: str) -> bytes:
        for reader in self._candidates(digest):
            try:
                data = reader.get_bytes(digest)
            except CasMissError:
                continue
            self._found_readers[digest] = reader
            return data
        raise CasMissError(digest)


def extract_stage_features_stateless(
    stage: Stage[Any, Any],
    bound: Mapping[str, Any],
    *,
    reader: ManifestBlobReader | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, int]]]:
    """Extract `(semantic_params, input_meta, input_stats)` in O(metadata) with zero hashing."""
    _, params, _ = extract_stage_inputs(
        bound, stage.batch_size_params(), None, persist_handles=False
    )
    in_meta = extract_input_meta(bound)
    in_stats = compute_handle_stats_map(bound, reader=reader)
    return params, in_meta, in_stats


def estimate_stage_candidates(
    store: Store | None,
    stage: Stage[Any, Any],
    candidates: Sequence[TargetSpec],
    *,
    semantic_params: Mapping[str, Any] | None = None,
    input_meta: Mapping[str, Any] | None = None,
    input_stats: Mapping[str, Mapping[str, int]] | None = None,
    local_gpu_model: str = "",
) -> tuple[tuple[TargetSpec, ...], dict[str, StagePrediction]]:
    """Shared cost estimator (`predict_stage` when >= 3 cold runs exist, else `None` / UNKNOWN)."""
    if store is None:
        return tuple(candidates), {}
    eff_gpu = (
        local_gpu_model
        if local_gpu_model
        else (probe_local_gpu_info()[0] if any(c.tier == "local" for c in candidates) else "")
    )
    updated: list[TargetSpec] = []
    preds: dict[str, StagePrediction] = {}
    for cand in candidates:
        pred = predict_stage(
            store,
            op=stage.op,
            runner_node=cand.node,
            gpu_model=(eff_gpu if cand.tier == "local" else ""),
            cost_usd_per_hour=cand.cost_usd_per_hour,
            semantic_params=semantic_params,
            input_meta=input_meta,
            input_stats=input_stats,
        )
        if pred is not None:
            preds[cand.node] = pred
            updated.append(dataclasses.replace(cand, estimated_wall_s=pred.wall_s))
        else:
            updated.append(cand)
    return tuple(updated), preds


def is_handle_type(tp: Any) -> bool:
    """Return True if annotation `tp` (unwrapping `Optional`) is a `File`, `Dir`, or `ModelRef`."""
    inner = _unwrap_opt(tp)
    origin = get_origin(inner) or inner
    return origin in (File, Dir, ModelRef)


def _is_artifact_handle_type(tp: Any) -> bool:
    inner = _unwrap_opt(tp)
    origin = get_origin(inner) or inner
    return origin in (File, Dir)


def _type_contains_handle(tp: Any, seen: set[Any] | None = None) -> bool:
    inner = _unwrap_opt(tp)
    origin = get_origin(inner) or inner
    if origin in (File, Dir):
        return True
    if origin in (Union, types.UnionType):
        return any(_type_contains_handle(a, seen) for a in get_args(inner) if a is not type(None))
    if origin is tuple:
        t_args = get_args(inner)
        if not t_args or (len(t_args) == 2 and t_args[1] is Ellipsis):
            return False
        return all(_is_artifact_handle_type(a) for a in t_args)
    if isinstance(inner, type) and dataclasses.is_dataclass(inner):
        visited: set[Any] = set() if seen is None else seen
        if inner in visited:
            return False
        visited.add(inner)
        dc_hints = _safe_hints(inner)
        return any(
            _type_contains_handle(dc_hints.get(f.name, Any), visited)
            for f in dataclasses.fields(inner)
            if f.init
        )
    return False


def _is_structured_meta_type(meta_t: Any) -> bool:
    inner = _unwrap_opt(meta_t)
    origin = get_origin(inner) or inner
    if origin in (dict, Mapping):
        return True
    return isinstance(inner, type) and dataclasses.is_dataclass(inner)


def _unwrap_scalar_meta(meta_t: Any, pred_meta: Any) -> Any:
    if pred_meta is None:
        return None
    inner = _unwrap_opt(meta_t)
    if (
        isinstance(pred_meta, Mapping)
        and len(pred_meta) == 1
        and "value" in pred_meta
        and not _is_structured_meta_type(inner)
        and inner not in (Any, object)
    ):
        return pred_meta["value"]
    return pred_meta


def _try_coerce_predicted_meta(meta_t: Any, pred_meta: Any) -> tuple[bool, Any]:
    if pred_meta is None or meta_t in (None, type(None)):
        return False, None
    if isinstance(pred_meta, Mapping) and not pred_meta:
        return False, None
    inner = _unwrap_opt(meta_t)
    raw = _unwrap_scalar_meta(inner, pred_meta)
    if inner in (Any, object):
        return True, (dict(raw) if isinstance(raw, Mapping) else raw)
    if isinstance(inner, type) and dataclasses.is_dataclass(inner):
        if not isinstance(raw, Mapping):
            return False, None
        required = {
            f.name
            for f in dataclasses.fields(inner)
            if f.init
            and f.default is dataclasses.MISSING
            and f.default_factory is dataclasses.MISSING
        }
        if not required.issubset(raw):
            return False, None
    if inner is bool and not isinstance(raw, bool):
        return False, None
    try:
        return True, _coerce_value(meta_t, raw, strict=True)
    except (TypeError, ValueError):
        return False, None


def unmaterialized_output(
    tp: Any,
    *,
    pred_meta: Any = None,
    pred_stats: Mapping[str, Mapping[str, int]] | None = None,
    slot_name: str = "",
) -> Any:
    """Return an unmaterialized handle (with predicted meta/stats) or `_UnmaterializedProxy`."""
    inner = _unwrap_opt(tp)
    origin = get_origin(inner) or inner
    if origin in (File, Dir):
        meta_t = get_args(inner)[0] if get_args(inner) else Any
        unwrapped = _unwrap_scalar_meta(meta_t, pred_meta)
        coerced_ok, typed_meta = _try_coerce_predicted_meta(meta_t, pred_meta)
        eff_meta: Any = typed_meta if coerced_ok else _UnmaterializedProxy()
        eff_slot = _slot_key(slot_name or "out")
        slot_stats: Mapping[str, int] | None = None
        if pred_stats:
            if eff_slot in pred_stats:
                slot_stats = pred_stats[eff_slot]
            elif not slot_name and len(pred_stats) == 1:
                slot_stats = next(iter(pred_stats.values()))
        eff_pred_meta: Any
        if coerced_ok:
            eff_pred_meta = typed_meta
        elif isinstance(unwrapped, Mapping):
            eff_pred_meta = dict(unwrapped) if unwrapped else None
        else:
            eff_pred_meta = unwrapped
        p_stats_copy = dict(slot_stats) if slot_stats else None
        if origin is Dir:
            return _SymbolicDir(
                ref=None,
                filename="plan_dir",
                meta=eff_meta,
                predicted_meta=eff_pred_meta,
                predicted_stats=p_stats_copy,
            )
        return _SymbolicFile(
            ref=None,
            filename="plan_file",
            meta=eff_meta,
            predicted_meta=eff_pred_meta,
            predicted_stats=p_stats_copy,
        )
    if origin is ModelRef:
        return _UnmaterializedProxy()
    if origin in (Union, types.UnionType):
        arms = [a for a in get_args(inner) if a is not type(None)]
        handle_arms = [a for a in arms if _type_contains_handle(a)]
        if len(handle_arms) == 1:
            return unmaterialized_output(
                handle_arms[0],
                pred_meta=pred_meta,
                pred_stats=pred_stats,
                slot_name=slot_name,
            )
        return _UnmaterializedProxy()
    if origin is tuple:
        t_args = get_args(inner)
        if (
            t_args
            and not (len(t_args) == 2 and t_args[1] is Ellipsis)
            and all(_is_artifact_handle_type(a) for a in t_args)
        ):
            tup_prefix = slot_name or "out"
            elems: list[Any] = []
            for idx, arg_t in enumerate(t_args):
                elem_key = f"{tup_prefix}_{idx}"
                elem_raw = pred_meta.get(elem_key) if isinstance(pred_meta, Mapping) else None
                elems.append(
                    unmaterialized_output(
                        arg_t,
                        pred_meta=elem_raw,
                        pred_stats=pred_stats,
                        slot_name=elem_key,
                    )
                )
            return tuple(elems)
        return _UnmaterializedProxy()
    if isinstance(inner, type) and dataclasses.is_dataclass(inner):
        if not _type_contains_handle(inner):
            return _UnmaterializedProxy()
        dc_hints = _safe_hints(inner)
        dc_kw: dict[str, Any] = {}
        pred_map = pred_meta if isinstance(pred_meta, Mapping) else None
        for f in dataclasses.fields(inner):
            if not f.init:
                continue
            f_tp = dc_hints.get(f.name, Any)
            child_slot = f"{slot_name}__{f.name}" if slot_name else f.name
            if _type_contains_handle(f_tp):
                f_pm = pred_map.get(f.name) if pred_map is not None else None
                dc_kw[f.name] = unmaterialized_output(
                    f_tp,
                    pred_meta=f_pm,
                    pred_stats=pred_stats,
                    slot_name=child_slot,
                )
            elif pred_map is not None and f.name in pred_map:
                try:
                    dc_kw[f.name] = _coerce_value(f_tp, pred_map[f.name], strict=True)
                except (TypeError, ValueError):
                    dc_kw[f.name] = _UnmaterializedProxy()
            else:
                dc_kw[f.name] = _UnmaterializedProxy()
        try:
            return inner(**dc_kw)
        except (_SymbolicNotMaterializedError, TypeError, ValueError):
            return _UnmaterializedProxy()
    return _UnmaterializedProxy()


def has_symbolic_value(val: Any) -> bool:
    """Return True if `val` contains any symbolic/unmaterialized dry-run proxy or handle."""
    if isinstance(val, _UnmaterializedProxy | _SymbolicFile | _SymbolicDir):
        return True
    if isinstance(val, File | Dir):
        return (val.ref is None and val._local_path is None) or has_symbolic_value(val.meta)
    if isinstance(val, list | tuple):
        return any(has_symbolic_value(item) for item in val)
    if isinstance(val, Mapping):
        return any(has_symbolic_value(item) for item in val.values())
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return any(has_symbolic_value(getattr(val, f.name)) for f in dataclasses.fields(val))
    return False


def has_unpredicted_symbolic_handle(val: Any) -> bool:
    """Return True if `val` contains an unpredicted symbolic handle or proxy with unknown size."""
    if isinstance(val, _UnmaterializedProxy):
        return True
    if isinstance(val, _SymbolicFile | _SymbolicDir):
        return val.predicted_stats is None and val.predicted_meta is None
    if isinstance(val, File | Dir):
        return val.ref is None and val._local_path is None
    if isinstance(val, list | tuple):
        return any(has_unpredicted_symbolic_handle(item) for item in val)
    if isinstance(val, Mapping):
        return any(has_unpredicted_symbolic_handle(item) for item in val.values())
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return any(
            has_unpredicted_symbolic_handle(getattr(val, f.name))
            for f in dataclasses.fields(val)
        )
    return False


class ResolvedEnv(NamedTuple):
    """Resolved environment compatibility key, git dirty state, and code roots."""

    env_compat: str
    is_dirty: bool
    head_sha: str
    code_roots: tuple[str, ...]
    image_rev: str


class CloudCacheClient(Protocol):
    """Structural GCS cache-probing interface satisfied by push executors and cache clients."""

    cas_client: GcsCasClient

    def resolve_env_and_dirty(self, env_name: str | None) -> ResolvedEnv: ...

    def compute_stage_action_key(
        self,
        stage: Stage[Any, Any],
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        *,
        env_compat: str | None = None,
        is_dirty: bool | None = None,
    ) -> tuple[str, bool, dict[str, Any]]: ...

    def lookup_gcs_ac(self, action_key: str, *, is_dirty: bool) -> ActionRecord | None: ...


class GcsTargetCacheClient:
    """Stateless Cloud Run target environment resolver and GCS Action Cache probe."""

    def __init__(
        self,
        target: CloudRunTargetSpec,
        platform: PlatformConfig,
        *,
        env_lock: EnvLock | None = None,
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        repo_root: Path | None = None,
        identity_hex: str = "local",
        clean: bool = False,
        dirty: bool | None = None,
        interactive: bool = True,
        cas_client: GcsCasClient | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        if clean and dirty is True:
            raise ValueError("Cannot pass both clean=True and dirty=True")
        self.target, self.platform = target, platform
        self.env_lock = env_lock or EnvLock()
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.repo_root = resolve_git_toplevel(
            Path(repo_root) if repo_root is not None else Path.cwd()
        )
        self.identity_hex = validate_identity(identity_hex)
        self.clean, self._explicit_dirty, self.interactive = clean, dirty, interactive
        self.cas_client = (
            cas_client
            if cas_client is not None
            else GcsCasClient(
                target.bucket,
                target.cas_prefix,
                telemetry_prefix=target.telemetry_prefix,
                project=target.project,
            )
        )
        self.stderr = stderr or sys.stderr

    def resolve_env_and_dirty(self, env_name: str | None) -> ResolvedEnv:
        """Resolve `env_compat_key`, git dirty state, HEAD SHA, and code roots for `env_name`."""
        env_spec = self.platform.env_for(env_name)
        lock = self.env_lock.get(env_spec.name)
        image_rev = lock.image_revision if lock is not None else ""
        env_compat = (
            lock.env_compat_key
            if lock is not None
            else sha256_bytes(f"{env_spec.base_abi}:{env_spec.cache_epoch}".encode())
        )
        if self.clean:
            head_sha = validate_clean_env(
                self.platform,
                env_name,
                env_lock=self.env_lock,
                repo_root=self.repo_root,
                require_locked_revision=True,
                identity_hex=self.identity_hex,
                stderr=self.stderr,
            )
            is_dirty = False
        elif self._explicit_dirty is not None:
            _, head_sha = check_git_state(self.repo_root)
            is_dirty = self._explicit_dirty
        else:
            is_dirty, head_sha = ensure_clean_or_warn(
                repo_root=self.repo_root,
                clean_required=False,
                image_revision=image_rev,
                interactive=self.interactive,
                identity_hex=self.identity_hex,
                stderr=self.stderr,
            )
        return ResolvedEnv(env_compat, is_dirty, head_sha, env_spec.code_roots, image_rev)

    def compute_stage_action_key(
        self,
        stage: Stage[Any, Any],
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        *,
        env_compat: str | None = None,
        is_dirty: bool | None = None,
    ) -> tuple[str, bool, dict[str, Any]]:
        """Compute `(action_key, is_dirty, components)` for `stage` without persisting blobs."""
        if env_compat is None or is_dirty is None:
            env_info = self.resolve_env_and_dirty(stage.env)
            env_compat, is_dirty = env_info.env_compat, env_info.is_dirty
        bound = stage.bind_arguments(*args, **kwargs)
        resolved, models = transform_models_in_args(
            bound, lambda ref: resolve_model_ref(ref, self.models_lock, models_root=None)
        )
        cas_in, params, _ = extract_stage_inputs(
            resolved, stage.batch_size_params(), cast(Store, _DigestOnlyStore())
        )
        code_d, code_f = stage_code_digest(
            stage.fn,
            data_files=stage.data_files,
            dynamic_modules=stage.dynamic_modules,
            project_roots=[self.repo_root],
        )
        ak, comps = compute_action_key(
            op=stage.op,
            env_compat_key=env_compat,
            stage_code_digest=code_d,
            semantic_params=params,
            input_digests={s: str(d["address"]) for s, d in cas_in.items()},
            model_digests={m.name: (m.digest or f"unpinned:{m.name}") for m in models},
            code_files=code_f,
        )
        return ak, is_dirty, comps

    def lookup_gcs_ac(self, action_key: str, *, is_dirty: bool) -> ActionRecord | None:
        """Look up `action_key` in GCS AC and verify every referenced output blob exists."""
        rec = self.cas_client.ac_get(
            action_key, dirty=is_dirty, identity_hex=self.identity_hex
        )
        if rec is None or not all(
            self.cas_client.has_blob(str(e["address"])) for e in rec.outputs.values()
        ):
            return None
        return rec

    def check_stage_cache(
        self, stage: Stage[Any, Any], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[ActionRecord | None, dict[str, Any]]:
        """Stateless GCS AC cache probe for `work plan` and zero-spend cache hits."""
        ak, is_dirty, comps = self.compute_stage_action_key(stage, args, kwargs)
        return self.lookup_gcs_ac(ak, is_dirty=is_dirty), comps


C = TypeVar("C", bound=CloudCacheClient)


@dataclass(frozen=True)
class LocalOrGcsProbe(Generic[R]):
    record: ActionRecord | None
    value: R | None
    source: Literal["local", "gcs"] | None
    action_key: str
    is_dirty: bool
    components: dict[str, Any]


@dataclass(frozen=True)
class CloudCacheHit(Generic[R, C]):
    target: TargetSpec
    executor: C
    record: ActionRecord
    value: R
    source: Literal["local", "gcs"]
    resolved_env: ResolvedEnv


@dataclass(frozen=True)
class CloudCacheProbe(Generic[R, C]):
    hit: CloudCacheHit[R, C] | None
    est_cands: tuple[TargetSpec, ...] | None
    probe_targets: tuple[TargetSpec, ...]
    primary_executor: C
    resolved_env: ResolvedEnv
    action_key: str
    is_dirty: bool
    components: dict[str, Any]
    probed_nodes: frozenset[str]


@dataclass(frozen=True)
class _MissPrediction(Generic[R]):
    est_cands: tuple[TargetSpec, ...]
    preds: dict[str, StagePrediction]
    output_meta: dict[str, Any]
    output_stats: dict[str, dict[str, int]]
    symbolic_output: R


def probe_local_then_gcs_cache(
    local_store: LocalStore,
    cr_ex: CloudCacheClient,
    stage: Stage[Any, R],
    bound: Mapping[str, Any],
    *,
    env_compat: str | None = None,
    is_dirty: bool | None = None,
) -> LocalOrGcsProbe[R]:
    """Compute ActionKey ONCE, then probe LocalStore AC before GCS AC."""
    ak, eff_dirty, comps = cr_ex.compute_stage_action_key(
        stage, (), bound, env_compat=env_compat, is_dirty=is_dirty
    )
    local_rec = local_store.ac_get(ak, dirty=eff_dirty)
    if local_rec is not None and all(
        is_ref_in_local_store(
            local_store,
            ArtifactRef(
                str(e["address"]),
                int(e["size"]),
                "manifest" if str(e.get("kind")) == "manifest" else "blob",
            ),
        )
        for e in local_rec.outputs.values()
    ):
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type, local_rec.outputs, local_rec.meta, store=local_store
            ),
        )
        return LocalOrGcsProbe(local_rec, val, "local", ak, eff_dirty, comps)

    gcs_rec = cr_ex.lookup_gcs_ac(ak, is_dirty=eff_dirty)
    if gcs_rec is not None:
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type,
                gcs_rec.outputs,
                gcs_rec.meta,
                store=GcsReadMaterializer(cr_ex.cas_client, local_store=local_store),
            ),
        )
        return LocalOrGcsProbe(gcs_rec, val, "gcs", ak, eff_dirty, comps)

    return LocalOrGcsProbe(None, None, None, ak, eff_dirty, comps)


def _stage_has_min_history(store: Store | None, op: str) -> bool:
    if store is None:
        return False
    return len(store.query_stage_runs(exact_op=op, status="ok", limit=MIN_HIST_RUNS)) >= (
        MIN_HIST_RUNS
    )


def _qualified_cloud_targets(
    res: Resources, candidates: Sequence[TargetSpec]
) -> tuple[TargetSpec, ...]:
    return tuple(
        c
        for c in candidates
        if c.tier == "cloud"
        and (res.gpu != "required" or (c.vram_mb > 0 and c.vram_mb >= res.min_vram_mb))
        and (c.ram_mb <= 0 or c.ram_mb >= res.min_ram_mb)
        and c.egress == res.egress
    )


def _rank_cloud_cache_targets(
    res: Resources, hw_chosen: TargetSpec, est_cands: Sequence[TargetSpec]
) -> tuple[TargetSpec, ...]:
    """Order telemetry-ranked (total-$) target first, then `hw_chosen` ($/hr) if distinct."""
    pref = select_target(res, est_cands, budget_usd=None)
    ordered: list[TargetSpec] = []
    for cand in (pref, hw_chosen):
        if cand.tier == "cloud" and all(c.node != cand.node for c in ordered):
            ordered.append(cand)
    return tuple(ordered)


def _cheapest_predicted_for_blocked(
    res: Resources,
    est_cands: Sequence[TargetSpec],
    preds: Mapping[str, StagePrediction],
) -> StagePrediction | None:
    """Return the cheapest predicted qualified target's `StagePrediction` when budget blocks all."""
    try:
        pref = select_target(res, est_cands, budget_usd=None)
    except NoQualifiedTargetError:
        pref = None
    if pref is not None and pref.node in preds:
        return preds[pref.node]
    qual_preds = [
        preds[c.node] for c in _qualified_cloud_targets(res, est_cands) if c.node in preds
    ]
    if not qual_preds:
        return None
    return min(qual_preds, key=lambda p: (p.cost_usd, p.wall_s))


def probe_cloud_targets_cache(
    local_store: LocalStore,
    platform: PlatformConfig,
    get_cr_ex: Callable[[CloudRunTargetSpec], C],
    stage: Stage[Any, R],
    bound: Mapping[str, Any],
    targets: Sequence[TargetSpec],
    *,
    est_cands: tuple[TargetSpec, ...] | None = None,
) -> CloudCacheProbe[R, C]:
    """Probe ordered cloud targets for $0.00 cache hits (computing ActionKey ONCE) before budget."""
    primary = targets[0]
    cr_ex = get_cr_ex(platform.target_for(primary.node))
    resolved_env = cr_ex.resolve_env_and_dirty(stage.env)
    first_probe = probe_local_then_gcs_cache(
        local_store,
        cr_ex,
        stage,
        bound,
        env_compat=resolved_env.env_compat,
        is_dirty=resolved_env.is_dirty,
    )
    ak = first_probe.action_key
    eff_dirty = first_probe.is_dirty
    comps = first_probe.components
    probed_nodes = {primary.node}
    probed_buckets = {(cr_ex.cas_client.bucket, cr_ex.cas_client.cas_prefix)}
    probe_tuple = tuple(targets)
    if first_probe.record is not None and first_probe.source is not None:
        return CloudCacheProbe(
            hit=CloudCacheHit(
                primary,
                cr_ex,
                first_probe.record,
                cast(R, first_probe.value),
                first_probe.source,
                resolved_env,
            ),
            est_cands=est_cands,
            probe_targets=probe_tuple,
            primary_executor=cr_ex,
            resolved_env=resolved_env,
            action_key=ak,
            is_dirty=eff_dirty,
            components=comps,
            probed_nodes=frozenset(probed_nodes),
        )
    for alt_spec in targets[1:]:
        probed_nodes.add(alt_spec.node)
        alt_ex = get_cr_ex(platform.target_for(alt_spec.node))
        bkt_key = (alt_ex.cas_client.bucket, alt_ex.cas_client.cas_prefix)
        if bkt_key in probed_buckets:
            continue
        probed_buckets.add(bkt_key)
        alt_rec = alt_ex.lookup_gcs_ac(ak, is_dirty=eff_dirty)
        if alt_rec is not None:
            alt_val = cast(
                R,
                reconstruct_stage_output(
                    stage.return_type,
                    alt_rec.outputs,
                    alt_rec.meta,
                    store=GcsReadMaterializer(alt_ex.cas_client, local_store=local_store),
                ),
            )
            return CloudCacheProbe(
                hit=CloudCacheHit(alt_spec, alt_ex, alt_rec, alt_val, "gcs", resolved_env),
                est_cands=est_cands,
                probe_targets=probe_tuple,
                primary_executor=cr_ex,
                resolved_env=resolved_env,
                action_key=ak,
                is_dirty=eff_dirty,
                components=comps,
                probed_nodes=frozenset(probed_nodes),
            )
    return CloudCacheProbe(
        hit=None,
        est_cands=est_cands,
        probe_targets=probe_tuple,
        primary_executor=cr_ex,
        resolved_env=resolved_env,
        action_key=ak,
        is_dirty=eff_dirty,
        components=comps,
        probed_nodes=frozenset(probed_nodes),
    )


def probe_ranked_cloud_cache(
    local_store: LocalStore,
    platform: PlatformConfig,
    get_cr_ex: Callable[[CloudRunTargetSpec], C],
    stage: Stage[Any, R],
    bound: Mapping[str, Any],
    *,
    res: Resources,
    hw_chosen: TargetSpec,
    candidates: Sequence[TargetSpec],
    allow_multi_target_est: bool,
    estimate_fn: Callable[[], tuple[TargetSpec, ...]],
) -> CloudCacheProbe[R, C]:
    """Shared telemetry-ranked cloud cache probe used across lookup, dispatch, and dry-run plan."""
    est_cands: tuple[TargetSpec, ...] | None = None
    if (
        allow_multi_target_est
        and len(_qualified_cloud_targets(res, candidates)) >= 2
        and _stage_has_min_history(local_store, stage.op)
    ):
        est_cands = estimate_fn()
    probe_targets = _rank_cloud_cache_targets(
        res, hw_chosen, est_cands if est_cands is not None else candidates
    )
    return probe_cloud_targets_cache(
        local_store,
        platform,
        get_cr_ex,
        stage,
        bound,
        probe_targets,
        est_cands=est_cands,
    )


def probe_alt_cloud_cache(
    cr_ex: CloudCacheClient,
    stage: Stage[Any, R],
    ak: str,
    *,
    is_dirty: bool,
    local_store: LocalStore | None = None,
) -> tuple[ActionRecord, R] | None:
    """Shared post-selection alternate-target GCS AC probe returning `(rec, reconstructed_val)`."""
    alt_rec = cr_ex.lookup_gcs_ac(ak, is_dirty=is_dirty)
    if alt_rec is None:
        return None
    alt_val = cast(
        R,
        reconstruct_stage_output(
            stage.return_type,
            alt_rec.outputs,
            alt_rec.meta,
            store=GcsReadMaterializer(cr_ex.cas_client, local_store=local_store),
        ),
    )
    return alt_rec, alt_val


@dataclass(frozen=True)
class PlannedStageEntry:
    op: str
    env_name: str
    resources: Resources | None
    target_node: str
    target_tier: Literal["local", "lan", "cloud"] | None
    cache_record: ActionRecord | None
    cached: bool
    estimated_cost_usd: Decimal | None
    cost_usd_per_hour: Decimal
    task_timeout_s: int | None
    miss_reasons: tuple[str, ...] = ()
    blocked_error: BudgetExceededError | NoQualifiedTargetError | None = None
    prediction: StagePrediction | None = None
    predicted_output_meta: dict[str, Any] = field(default_factory=dict)
    predicted_output_stats: dict[str, dict[str, int]] = field(default_factory=dict)
    max_cost_usd: Decimal | None = None


@dataclass(frozen=True)
class PinnedWorkflowEstimate:
    """Empirical cost, duration, and peak-memory summary for a pinned Cloud Run workflow."""

    cost_usd: Decimal | None
    total_wall_s: float | None
    max_vram_mb: int | None
    max_rss_mb: int | None
    is_lower_bound: bool


def estimate_pinned_workflow_cost(
    cr_target: CloudRunTargetSpec,
    entries: Sequence[PlannedStageEntry],
    traced_complete: bool,
) -> PinnedWorkflowEstimate:
    """Sum empirical predictions across traced uncached stages (zero fake static guesses).

    - If zero uncached stages have empirical predictions -> `cost_usd=None` (honest `UNKNOWN`).
    - If all uncached stages have predictions and `traced_complete` -> exact predicted sum
      (`is_lower_bound=False`).
    - If some uncached stages lack predictions or `not traced_complete` -> strict lower bound
      from predicted stages (`is_lower_bound=True`; fails closed if already > budget).
    """
    uncached = [e for e in entries if not e.cached]
    predicted = [e for e in uncached if e.prediction is not None]
    if not predicted:
        return PinnedWorkflowEstimate(None, None, None, None, False)
    total_wall_dec = sum(
        (Decimal(str(e.prediction.wall_s)) for e in predicted if e.prediction is not None),
        Decimal(0),
    )
    total_wall_f = float(total_wall_dec)
    total_wall_s: float | None = total_wall_f if math.isfinite(total_wall_f) else None
    est = (
        _ZERO
        if cr_target.cost_usd_per_hour <= _ZERO
        else quantize_usd(cr_target.cost_usd_per_hour * total_wall_dec / Decimal(3600))
    )
    is_lower_bound = (not traced_complete) or (len(predicted) < len(uncached))
    vrams = [
        e.prediction.peak_vram_mb
        for e in predicted
        if e.prediction is not None and e.prediction.peak_vram_mb is not None
    ]
    rsses = [
        e.prediction.peak_rss_mb
        for e in predicted
        if e.prediction is not None and e.prediction.peak_rss_mb is not None
    ]
    return PinnedWorkflowEstimate(
        cost_usd=est,
        total_wall_s=total_wall_s,
        max_vram_mb=(max(vrams) if vrams else None),
        max_rss_mb=(max(rsses) if rsses else None),
        is_lower_bound=is_lower_bound,
    )


class DryRunPlanExecutor:
    """Stateless dry-run `Executor` tracing `@stage` and `@workflow` calls with bound arguments."""

    def __init__(
        self,
        local_store: LocalStore,
        platform: PlatformConfig,
        *,
        exec_target: str,
        local_target: TargetSpec,
        budget_usd: Decimal,
        env_lock: EnvLock | None = None,
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        models_root: Path | None = None,
        repo_root: Path | None = None,
        identity_hex: str = "local",
        clean: bool = False,
        dirty: bool | None = None,
        explain_miss: bool = False,
        pinned_env: str | None = None,
        cloudrun_executor_factory: (
            Callable[[CloudRunTargetSpec], CloudCacheClient] | None
        ) = None,
        stderr: TextIO | None = None,
    ) -> None:
        if clean and dirty is True:
            raise ValueError("Cannot pass both clean=True and dirty=True")
        if budget_usd.is_nan() or budget_usd.is_infinite() or budget_usd < _ZERO:
            raise ValueError(f"budget_usd must be finite and >= 0.00, got {budget_usd}")
        self.local_store = local_store
        self.platform = platform
        self.exec_target = exec_target
        self.local_target = local_target
        self.budget_usd = budget_usd
        self.remaining_budget_usd = budget_usd
        self.env_lock = env_lock
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.models_root = Path(models_root) if models_root is not None else None
        self.repo_root = resolve_git_toplevel(
            Path(repo_root) if repo_root is not None else Path.cwd()
        )
        self.identity_hex = validate_identity(identity_hex)
        self.clean = clean
        self._explicit_dirty = dirty
        self.explain_miss = explain_miss
        self.pinned_env = pinned_env
        self.stderr = stderr or sys.stderr
        if exec_target == "local":
            self.candidates: tuple[TargetSpec, ...] = (local_target,)
            self._strict_hw = False
        elif exec_target == "auto":
            self.candidates = (
                local_target,
                *(TargetSpec.from_cloudrun_target(t) for t in platform.targets.values()),
            )
            self._strict_hw = bool(platform.targets)
        else:
            self.candidates = (
                TargetSpec.from_cloudrun_target(platform.target_for(exec_target)),
            )
            self._strict_hw = True
        local_dirty = False if clean else (True if dirty is None else dirty)
        self.local_executor = LocalInProcExecutor(
            local_store,
            models_lock=self.models_lock,
            models_root=self.models_root,
            dirty=local_dirty,
            clean=clean,
            platform=platform,
            env_lock=env_lock,
            repo_root=self.repo_root,
            runner_node=local_target.node,
            stderr=self.stderr,
        )
        self._cloudrun_factory = cloudrun_executor_factory
        self._cloudrun_executors: dict[str, CloudCacheClient] = {}
        self._ref_readers: dict[str, ManifestBlobReader] = {}
        self._blob_reader = CompositeBlobReader(
            self.local_store,
            ref_readers=self._ref_readers,
            fallback_readers=lambda: tuple(
                self._get_cloudrun_executor(self.platform.target_for(cand.node)).cas_client
                for cand in self.candidates
                if cand.tier == "cloud"
            ),
        )
        self.entries: list[PlannedStageEntry] = []
        self._checked_stages: int = 0
        self.traced_complete: bool = True

    def _register_plan_readers(self, value: Any, reader: ManifestBlobReader) -> None:
        for handle in iter_handles(value):
            if handle.ref is not None:
                self._ref_readers[handle.ref.digest] = reader

    def _get_cloudrun_executor(self, cr_target: CloudRunTargetSpec) -> CloudCacheClient:
        if (existing := self._cloudrun_executors.get(cr_target.name)) is not None:
            return existing
        if self._cloudrun_factory is not None:
            cr_ex = self._cloudrun_factory(cr_target)
        else:
            cr_ex = GcsTargetCacheClient(
                cr_target,
                self.platform,
                env_lock=self.env_lock or EnvLock(),
                models_lock=self.models_lock,
                repo_root=self.repo_root,
                identity_hex=self.identity_hex,
                clean=self.clean,
                dirty=self._explicit_dirty,
                stderr=self.stderr,
            )
        self._cloudrun_executors[cr_target.name] = cr_ex
        return cr_ex

    def _miss_reasons(self, op: str, comps: dict[str, Any]) -> tuple[str, ...]:
        if not self.explain_miss:
            return ()
        if not (hist := self.local_store.ac_get_history(op, limit=1)):
            return (f"no prior ActionKey history for {op}",)
        diffs = explain_key_diff(hist[0][1], comps)
        return tuple(diffs) if diffs else ("cached output blobs missing/evicted",)

    def _plan_call(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
    ) -> R:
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
        self._checked_stages += 1
        bound = stage.bind_arguments(*args, **kwargs)
        env_spec = self.platform.env_for(stage.env)
        has_sym = has_symbolic_value(bound)
        has_unpred_sym = has_sym and has_unpredicted_symbolic_handle(bound)
        req_locked = (self.exec_target != "local") and bool(self.platform.targets)

        cached_feats: tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, int]]] | None = (
            None
        )
        cached_est: tuple[tuple[TargetSpec, ...], dict[str, StagePrediction]] | None = None

        def _get_feats() -> tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, int]]]:
            nonlocal cached_feats
            if cached_feats is None:
                cached_feats = extract_stage_features_stateless(
                    stage, bound, reader=self._blob_reader
                )
            return cached_feats

        def _predict_candidates() -> tuple[tuple[TargetSpec, ...], dict[str, StagePrediction]]:
            nonlocal cached_est
            if cached_est is None:
                if has_unpred_sym or not _stage_has_min_history(self.local_store, stage.op):
                    cached_est = (self.candidates, {})
                else:
                    params, in_meta, in_stats = _get_feats()
                    cached_est = estimate_stage_candidates(
                        self.local_store,
                        stage,
                        self.candidates,
                        semantic_params=params,
                        input_meta=in_meta,
                        input_stats=in_stats,
                    )
            return cached_est

        def _predict_outputs() -> tuple[dict[str, Any], dict[str, dict[str, int]], R]:
            if has_unpred_sym or not _stage_has_min_history(self.local_store, stage.op):
                return {}, {}, cast(R, unmaterialized_output(stage.return_type))
            params, in_meta, in_stats = _get_feats()
            p_meta, p_stats = predict_stage_outputs(
                self.local_store,
                op=stage.op,
                semantic_params=params,
                input_meta=in_meta,
                input_stats=in_stats,
            )
            sym = cast(
                R,
                unmaterialized_output(
                    stage.return_type,
                    pred_meta=p_meta,
                    pred_stats=p_stats,
                ),
            )
            return p_meta, p_stats, sym

        def _predict_miss() -> _MissPrediction[R]:
            est_cands, preds = _predict_candidates()
            p_meta, p_stats, sym = _predict_outputs()
            return _MissPrediction(est_cands, preds, p_meta, p_stats, sym)

        if self.pinned_env is not None and env_spec.name != self.pinned_env:
            if self.clean:
                validate_clean_env(
                    self.platform,
                    stage.env,
                    env_lock=self.env_lock,
                    repo_root=self.repo_root,
                    require_locked_revision=True,
                    identity_hex=self.identity_hex,
                    stderr=self.stderr,
                )
            raise NoQualifiedTargetError(
                f"Cannot pin multi-env workflow to single-container target "
                f"{self.exec_target!r}: stage {stage.op!r} requires env "
                f"{env_spec.name!r} != default_env {self.pinned_env!r}; use --target auto"
            )

        res: Resources | None = None
        try:
            res = dataclasses.replace(stage.resolve_resources(bound), egress=env_spec.egress)
        except _SymbolicNotMaterializedError:
            if not has_sym:
                raise

        if res is None:
            if self.clean:
                validate_clean_env(
                    self.platform,
                    stage.env,
                    env_lock=self.env_lock,
                    repo_root=self.repo_root,
                    require_locked_revision=req_locked,
                    identity_hex=self.identity_hex,
                    stderr=self.stderr,
                )
            p_meta, p_stats, sym_out = _predict_outputs()
            self.entries.append(
                PlannedStageEntry(
                    stage.op, env_spec.name, None, "auto", None, None, False, _ZERO, _ZERO, None,
                    predicted_output_meta=p_meta, predicted_output_stats=p_stats,
                )
            )
            return sym_out

        hw_chosen: TargetSpec | None = None
        try:
            hw_chosen = select_target(res, self.candidates, budget_usd=None)
        except NoQualifiedTargetError as exc:
            if self._strict_hw:
                if self.clean:
                    validate_clean_env(
                        self.platform,
                        stage.env,
                        env_lock=self.env_lock,
                        repo_root=self.repo_root,
                        require_locked_revision=req_locked,
                        identity_hex=self.identity_hex,
                        stderr=self.stderr,
                    )
                p_meta, p_stats, sym_out = _predict_outputs()
                self.entries.append(
                    PlannedStageEntry(
                        stage.op,
                        env_spec.name,
                        res,
                        "UNAVAILABLE",
                        None,
                        None,
                        False,
                        _ZERO,
                        _ZERO,
                        None,
                        blocked_error=exc,
                        predicted_output_meta=p_meta,
                        predicted_output_stats=p_stats,
                    )
                )
                return sym_out
            advisory_tgt = f"UNAVAILABLE ({exc})"
        else:
            advisory_tgt = ""

        if hw_chosen is None or hw_chosen.tier == "local":
            t_node = hw_chosen.node if hw_chosen is not None else advisory_tgt
            t_tier = hw_chosen.tier if hw_chosen is not None else None
            if not has_sym:
                prep = self.local_executor._prepare(stage, args, kwargs, digest_only=True)
                rec = self.local_executor._check_hit(prep)
                if rec is not None:
                    val = cast(
                        R,
                        reconstruct_stage_output(
                            stage.return_type, rec.outputs, rec.meta, store=self.local_store
                        ),
                    )
                    self.entries.append(
                        PlannedStageEntry(
                            stage.op, env_spec.name, res, t_node, t_tier,
                            rec, True, _ZERO, _ZERO, None,
                        )
                    )
                    return val
                reasons = self._miss_reasons(stage.op, prep.components)
            else:
                self.local_executor._validate_stage_clean(stage)
                reasons = ()
            miss_pred = _predict_miss()
            self.entries.append(
                PlannedStageEntry(
                    stage.op, env_spec.name, res, t_node, t_tier,
                    None, False, _ZERO, _ZERO, None, miss_reasons=reasons,
                    prediction=miss_pred.preds.get(t_node) if t_tier == "local" else None,
                    predicted_output_meta=miss_pred.output_meta,
                    predicted_output_stats=miss_pred.output_stats,
                )
            )
            return miss_pred.symbolic_output

        # Cloud Run target qualified by capability: validate --clean & check cache FIRST ($0.00!).
        reasons = ()
        probed_ak: str | None = None
        probed_dirty = False
        probed_nodes: frozenset[str] = frozenset()
        if not has_sym:
            probe = probe_ranked_cloud_cache(
                self.local_store,
                self.platform,
                self._get_cloudrun_executor,
                stage,
                bound,
                res=res,
                hw_chosen=hw_chosen,
                candidates=self.candidates,
                allow_multi_target_est=(self.pinned_env is None),
                estimate_fn=lambda: _predict_candidates()[0],
            )
            probed_ak = probe.action_key
            probed_dirty = probe.is_dirty
            probed_nodes = probe.probed_nodes
            if probe.hit is not None:
                hit = probe.hit
                if hit.source == "gcs":
                    self._register_plan_readers(hit.value, hit.executor.cas_client)
                self.entries.append(
                    PlannedStageEntry(
                        stage.op,
                        env_spec.name,
                        res,
                        hit.target.node,
                        "cloud",
                        hit.record,
                        True,
                        _ZERO,
                        hit.target.cost_usd_per_hour,
                        None,
                    )
                )
                return hit.value
            reasons = self._miss_reasons(stage.op, probe.components)
        else:
            cr_ex = self._get_cloudrun_executor(self.platform.target_for(hw_chosen.node))
            cr_ex.resolve_env_and_dirty(stage.env)

        if self.pinned_env is not None:
            cr_t = self.platform.target_for(hw_chosen.node)
            miss_pred = _predict_miss()
            pred = miss_pred.preds.get(hw_chosen.node)
            pin_est: Decimal | None = (
                quantize_usd(pred.cost_usd) if pred is not None else None
            )
            pin_timeout: int | None
            if self.budget_usd > _ZERO:
                try:
                    pin_timeout = compute_task_timeout_s(cr_t, self.budget_usd)
                except BudgetExceededError:
                    pin_timeout = None
            else:
                pin_timeout = None
            pin_max = (
                compute_max_cost_usd(cr_t, self.budget_usd, pin_timeout)
                if pin_timeout is not None
                else None
            )
            self.entries.append(
                PlannedStageEntry(
                    stage.op,
                    env_spec.name,
                    res,
                    hw_chosen.node,
                    "cloud",
                    None,
                    False,
                    pin_est,
                    cr_t.cost_usd_per_hour,
                    pin_timeout,
                    miss_reasons=reasons,
                    prediction=pred,
                    predicted_output_meta=miss_pred.output_meta,
                    predicted_output_stats=miss_pred.output_stats,
                    max_cost_usd=pin_max,
                )
            )
            return miss_pred.symbolic_output

        # Cache missed: predict cost/dims and enforce remaining budget fail-closed.
        eff_budget = (
            min(budget_usd, self.remaining_budget_usd)
            if budget_usd is not None
            else self.remaining_budget_usd
        )
        miss_pred = _predict_miss()
        est_cands = miss_pred.est_cands
        preds = miss_pred.preds
        p_meta = miss_pred.output_meta
        p_stats = miss_pred.output_stats
        sym_out = miss_pred.symbolic_output
        try:
            chosen = select_target(res, est_cands, budget_usd=eff_budget)
            if not has_sym and probed_ak is not None and chosen.node not in probed_nodes:
                alt_cr_ex = self._get_cloudrun_executor(self.platform.target_for(chosen.node))
                if (
                    alt_hit := probe_alt_cloud_cache(
                        alt_cr_ex,
                        stage,
                        probed_ak,
                        is_dirty=probed_dirty,
                        local_store=self.local_store,
                    )
                ) is not None:
                    alt_rec, alt_val = alt_hit
                    self._register_plan_readers(alt_val, alt_cr_ex.cas_client)
                    self.entries.append(
                        PlannedStageEntry(
                            stage.op,
                            env_spec.name,
                            res,
                            chosen.node,
                            "cloud",
                            alt_rec,
                            True,
                            _ZERO,
                            chosen.cost_usd_per_hour,
                            None,
                        )
                    )
                    return alt_val
            if cost_estimate_usd is not None and cost_estimate_usd > eff_budget:
                raise BudgetExceededError(
                    f"cost_estimate_usd ${cost_estimate_usd:.2f} exceeds budget ${eff_budget:.2f}"
                )
            cr_t = self.platform.target_for(chosen.node)
            timeout_s = compute_task_timeout_s(cr_t, eff_budget)
        except (BudgetExceededError, NoQualifiedTargetError) as exc:
            self.entries.append(
                PlannedStageEntry(
                    stage.op,
                    env_spec.name,
                    res,
                    "UNAVAILABLE",
                    None,
                    None,
                    False,
                    _ZERO,
                    _ZERO,
                    None,
                    miss_reasons=reasons,
                    blocked_error=exc,
                    prediction=_cheapest_predicted_for_blocked(res, est_cands, preds),
                    predicted_output_meta=p_meta,
                    predicted_output_stats=p_stats,
                )
            )
            return sym_out

        pred_est = chosen.estimated_cost_usd()
        if cost_estimate_usd is not None:
            eff_est: Decimal | None = (
                max(pred_est, cost_estimate_usd) if pred_est is not None else cost_estimate_usd
            )
        else:
            eff_est = pred_est
        max_cost = compute_max_cost_usd(cr_t, eff_budget, timeout_s)
        if eff_est is not None:
            self.remaining_budget_usd = max(_ZERO, self.remaining_budget_usd - eff_est)
        self.entries.append(
            PlannedStageEntry(
                stage.op,
                env_spec.name,
                res,
                chosen.node,
                "cloud",
                None,
                False,
                eff_est,
                cr_t.cost_usd_per_hour,
                timeout_s,
                miss_reasons=reasons,
                prediction=preds.get(chosen.node),
                predicted_output_meta=p_meta,
                predicted_output_stats=p_stats,
                max_cost_usd=max_cost,
            )
        )
        return sym_out

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        return self._plan_call(stage, args, kwargs)

    def lookup(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> R | None:
        self._checked_stages += 1
        bound = stage.bind_arguments(*args, **kwargs)
        env_spec = self.platform.env_for(stage.env)
        has_sym = has_symbolic_value(bound)
        req_locked = (self.exec_target != "local") and bool(self.platform.targets)
        if self.pinned_env is not None and env_spec.name != self.pinned_env:
            if self.clean:
                validate_clean_env(
                    self.platform,
                    stage.env,
                    env_lock=self.env_lock,
                    repo_root=self.repo_root,
                    require_locked_revision=True,
                    identity_hex=self.identity_hex,
                    stderr=self.stderr,
                )
            raise NoQualifiedTargetError(
                f"Cannot pin multi-env workflow to single-container target "
                f"{self.exec_target!r}: stage {stage.op!r} requires env "
                f"{env_spec.name!r} != default_env {self.pinned_env!r}; use --target auto"
            )
        try:
            res = dataclasses.replace(stage.resolve_resources(bound), egress=env_spec.egress)
        except _SymbolicNotMaterializedError:
            if not has_sym:
                raise
            if self.clean:
                validate_clean_env(
                    self.platform,
                    stage.env,
                    env_lock=self.env_lock,
                    repo_root=self.repo_root,
                    require_locked_revision=req_locked,
                    identity_hex=self.identity_hex,
                    stderr=self.stderr,
                )
            return None
        hw_chosen: TargetSpec | None = None
        try:
            hw_chosen = select_target(res, self.candidates, budget_usd=None)
        except NoQualifiedTargetError:
            if self._strict_hw:
                raise
        if hw_chosen is None or hw_chosen.tier == "local":
            if has_sym:
                self.local_executor._validate_stage_clean(stage)
                return None
            prep = self.local_executor._prepare(stage, args, kwargs, digest_only=True)
            rec = self.local_executor._check_hit(prep)
            if rec is None:
                return None
            return cast(
                R,
                reconstruct_stage_output(
                    stage.return_type, rec.outputs, rec.meta, store=self.local_store
                ),
            )
        if has_sym:
            cr_ex = self._get_cloudrun_executor(self.platform.target_for(hw_chosen.node))
            cr_ex.resolve_env_and_dirty(stage.env)
            return None

        def _est_lu() -> tuple[TargetSpec, ...]:
            params, in_meta, in_stats = extract_stage_features_stateless(
                stage, bound, reader=self._blob_reader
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
            allow_multi_target_est=(self.pinned_env is None),
            estimate_fn=_est_lu,
        )
        if probe.hit is None:
            return None
        if probe.hit.source == "gcs":
            self._register_plan_readers(probe.hit.value, probe.hit.executor.cas_client)
        return probe.hit.value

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
        val = self._plan_call(
            stage,
            args,
            kwargs,
            budget_usd=budget_usd,
            cost_estimate_usd=cost_estimate_usd,
        )
        cached = bool(self.entries and self.entries[-1].cached)
        prov = Provenance("plan", stage.op, "plan", "", cached=cached)
        return CacheHit(value=val, provenance=prov)

    def trace(self, target: Any, call_kwargs: Mapping[str, Any]) -> None:
        start_checked = self._checked_stages
        req_locked = self.exec_target not in ("local", "auto")
        try:
            with use_executor(self):
                if isinstance(target, Stage):
                    target.run(**dict(call_kwargs))
                else:
                    target(**dict(call_kwargs))
        except _SymbolicNotMaterializedError:
            if isinstance(target, Stage):
                raise
            self.traced_complete = False
            if self.clean:
                if self.pinned_env is not None:
                    validate_clean_env(
                        self.platform,
                        self.pinned_env,
                        env_lock=self.env_lock,
                        repo_root=self.repo_root,
                        require_locked_revision=True,
                        identity_hex=self.identity_hex,
                        stderr=self.stderr,
                    )
                elif self._checked_stages == start_checked:
                    validate_clean_env(
                        self.platform,
                        None,
                        env_lock=self.env_lock,
                        repo_root=self.repo_root,
                        require_locked_revision=req_locked,
                        identity_hex=self.identity_hex,
                        stderr=self.stderr,
                    )
            return
        if self.clean and self._checked_stages == start_checked:
            validate_clean_env(
                self.platform,
                target.env if isinstance(target, Stage) else None,
                env_lock=self.env_lock,
                repo_root=self.repo_root,
                require_locked_revision=req_locked,
                identity_hex=self.identity_hex,
                stderr=self.stderr,
            )
