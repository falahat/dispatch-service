"""Direct push-only Cloud Run Jobs executor, transport, and durable telemetry sync."""

from __future__ import annotations

import copy
import dataclasses
import json
import re
import subprocess
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, Protocol, TextIO, TypeVar, cast

from .cloudrun_deploy import (
    CLOUDRUN_SMOKE_TARGET_REF,
    CloudRunDeployTransport,
    GcloudRunDeployTransport,
    reconcile_cloudrun_job,
)
from .config import (
    CloudRunTargetSpec,
    EnvLock,
    EnvSpec,
    PlatformConfig,
    git_revision_matches,
    load_client_config,
)
from .executor import (
    TargetSpec,
    check_git_state,
    compute_cost_usd,
    ensure_clean_or_warn,
    quantize_usd,
    select_target,
)
from .gcs import GcsCasClient, resolve_gcloud_command, validate_run_id
from .models import ModelLockEntry
from .overlay import committed_files, pack_git_dirty_bundle, verify_committed_data
from .planner import (
    BudgetLedger,
    CompositeBlobReader,
    DryRunPlanExecutor,
    GcsTargetCacheClient,
    ResolvedEnv,
    compute_task_timeout_s,
    estimate_pinned_workflow_cost,
    estimate_stage_candidates,
    extract_stage_features_stateless,
    record_stage_cache_hit,
)
from .stage import Stage, Workflow, collect_output_handles, reconstruct_stage_output
from .store import LocalStore, Store
from .types import (
    BudgetExceededError,
    CacheHit,
    ContainerIoStats,
    IntegrityError,
    NoQualifiedTargetError,
    Provenance,
    Resources,
    StageRunRecord,
    SubmittedJob,
    validate_filename,
)
from .wire import (
    SUBGRAPH_TARGET_REF,
    GcsReadMaterializer,
    OutputArtifact,
    PullSpec,
    RunResult,
    RunSpec,
    StepRefLookup,
    SubgraphStepSpec,
    build_run_manifest_record,
    encode_call_kwargs,
    enrich_output_artifact,
    resolve_pull_slots,
    target_digest,
    validate_slot,
    validate_static_pull_spec,
    validate_target_ref,
)

__all__ = [
    "CloudRunJobTransport",
    "CloudRunPushExecutor",
    "CloudRunRunOutcome",
    "ExecutionStatus",
    "GcloudRunJobTransport",
    "SubgraphStepInput",
    "parse_telemetry_container_io",
    "parse_telemetry_run",
    "sync_telemetry_from_target",
]

R = TypeVar("R")
_ZERO = Decimal("0.00")
_ENV_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_ENV_SAFE_RE = re.compile(r"\A[A-Za-z0-9_./:-]+\Z")
_EXEC_TERMINAL_RE = re.compile(
    r"(already (?:completed|finished|cancelled|succeeded|failed)"
    r"|cannot be cancelled"
    r"|execution\b[^\n]*\bnot found"
    r"|\bnot_found\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ExecutionStatus:
    state: Literal["running", "succeeded", "failed", "cancelled"]
    message: str = ""


class CloudRunJobTransport(Protocol):
    """Injectable transport boundary for executing and monitoring Cloud Run Jobs."""

    def start_execution(
        self, target: CloudRunTargetSpec, *, env_vars: Mapping[str, str], task_timeout_s: int
    ) -> str: ...
    def poll_execution(
        self, target: CloudRunTargetSpec, execution_name: str
    ) -> ExecutionStatus: ...
    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None: ...


class GcloudRunJobTransport:
    """Direct `gcloud run jobs execute` transport (zero Bigboi, zero pull-runners)."""

    def __init__(
        self,
        *,
        gcloud_prefix: Sequence[str] | None = None,
        uses_wsl: bool | None = None,
    ) -> None:
        self._prefix = tuple(gcloud_prefix) if gcloud_prefix is not None else None
        self._uses_wsl: bool | None = (
            (False if gcloud_prefix is not None else None) if uses_wsl is None else uses_wsl
        )

    def _cmd_base(self) -> tuple[str, ...]:
        if self._prefix is None:
            resolved_prefix, resolved_wsl = resolve_gcloud_command()
            self._prefix = resolved_prefix
            if self._uses_wsl is None:
                self._uses_wsl = resolved_wsl
        return self._prefix

    def start_execution(
        self, target: CloudRunTargetSpec, *, env_vars: Mapping[str, str], task_timeout_s: int
    ) -> str:
        if task_timeout_s < 60:
            raise ValueError(f"task_timeout_s must be >= 60, got {task_timeout_s}")
        env_pairs: list[str] = []
        for k, v in sorted(env_vars.items()):
            if not _ENV_KEY_RE.match(k) or not _ENV_SAFE_RE.match(v):
                raise ValueError(f"Unsafe Cloud Run env var: {k!r}={v!r}")
            env_pairs.append(f"{k}={v}")
        cmd = [
            *self._cmd_base(), "run", "jobs", "execute", target.job,
            "--project", target.project, "--region", target.region,
            f"--task-timeout={task_timeout_s}s", "--async", "--format=json",
        ]
        if env_pairs:
            cmd.append(f"--update-env-vars={','.join(env_pairs)}")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"gcloud run jobs execute failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        payload = json.loads(proc.stdout)
        raw_name = str(
            (payload.get("metadata") or {}).get("name") or payload.get("name") or ""
        ).strip()
        return validate_run_id(raw_name.rsplit("/", 1)[-1])

    def poll_execution(self, target: CloudRunTargetSpec, execution_name: str) -> ExecutionStatus:
        validate_run_id(execution_name)
        proc = subprocess.run(
            [
                *self._cmd_base(), "run", "jobs", "executions", "describe", execution_name,
                "--project", target.project, "--region", target.region, "--format=json",
            ],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"gcloud run jobs executions describe failed ({proc.returncode}): "
                f"{proc.stderr.strip()}"
            )
        status = (json.loads(proc.stdout) or {}).get("status") or {}
        if int(status.get("cancelledCount") or 0) > 0:
            return ExecutionStatus("cancelled", "cancelled")
        for cond in status.get("conditions") or ():
            if isinstance(cond, Mapping) and str(cond.get("type", "")) == "Completed":
                c_stat, msg = str(cond.get("status", "")), str(cond.get("message", ""))
                if c_stat == "True":
                    return ExecutionStatus("succeeded", msg)
                if c_stat == "False":
                    if "cancel" in msg.lower():
                        return ExecutionStatus("cancelled", msg)
                    return ExecutionStatus("failed", msg or "Cloud Run execution failed")
        if status.get("completionTime"):
            ok = (
                int(status.get("succeededCount") or 0) > 0
                and int(status.get("failedCount") or 0) == 0
            )
            return ExecutionStatus("succeeded") if ok else ExecutionStatus("failed", "incomplete")
        return ExecutionStatus("running")

    def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
        validate_run_id(execution_name)
        proc = subprocess.run(
            [
                *self._cmd_base(), "run", "jobs", "executions", "cancel", execution_name,
                "--project", target.project, "--region", target.region, "--quiet",
            ],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0 and not _EXEC_TERMINAL_RE.search(proc.stderr):
            raise RuntimeError(
                f"gcloud run jobs executions cancel failed ({proc.returncode}): "
                f"{proc.stderr.strip()}"
            )


@dataclass(frozen=True)
class SubgraphStepInput:
    """Client-side descriptor of one stage inside a coalesced Cloud Run subgraph batch."""

    step_id: str
    stage: Stage[Any, Any]
    bound_args: Mapping[str, Any]
    return_output: bool = True


@dataclass(frozen=True)
class CloudRunRunOutcome:
    run_id: str
    target_name: str
    execution_name: str
    cached: bool
    task_timeout_s: int
    result: RunResult
    wall_s: float = 0.0
    pulled_views: tuple[tuple[str, Path], ...] = ()


def parse_telemetry_run(
    raw: Any, *, expected_run_id: str | None = None
) -> tuple[StageRunRecord, ...]:
    """Strictly validate a durable `work_telemetry_run/v0` payload, raising `IntegrityError`."""
    if not isinstance(raw, Mapping) or raw.get("kind") != "work_telemetry_run/v0":
        kind = raw.get("kind") if isinstance(raw, Mapping) else type(raw).__name__
        raise IntegrityError(f"Invalid telemetry run payload kind: {kind!r}")
    rid = raw.get("run_id")
    if not isinstance(rid, str) or not rid:
        raise IntegrityError("Telemetry payload missing non-empty string 'run_id'")
    try:
        validate_run_id(rid)
    except ValueError as exc:
        raise IntegrityError(f"Invalid telemetry run_id: {exc}") from exc
    if expected_run_id is not None and rid != expected_run_id:
        raise IntegrityError(
            f"Telemetry run_id mismatch: expected {expected_run_id!r}, got {rid!r}"
        )
    status_raw = raw.get("status")
    if status_raw not in ("succeeded", "failed", "cancelled"):
        raise IntegrityError(f"Invalid telemetry run status: {status_raw!r}")
    sr_raw = raw.get("stage_runs")
    if isinstance(sr_raw, str | bytes) or not isinstance(sr_raw, Sequence):
        raise IntegrityError("Telemetry payload requires a sequence 'stage_runs'")
    records: list[StageRunRecord] = []
    seen_seqs: set[int] = set()
    for item in sr_raw:
        rec = StageRunRecord.from_dict(item)
        if rec.run_id != rid:
            raise IntegrityError(
                f"StageRunRecord.run_id {rec.run_id!r} != telemetry run_id {rid!r}"
            )
        if rec.seq in seen_seqs:
            raise IntegrityError(
                f"Duplicate stage_runs seq {rec.seq} in telemetry run {rid!r}"
            )
        seen_seqs.add(rec.seq)
        records.append(rec)
    if status_raw in ("failed", "cancelled") and not any(r.status == "error" for r in records):
        op_raw = raw.get("op")
        if op_raw is None or op_raw == "":
            op_raw = raw.get("target_ref")
        if not isinstance(op_raw, str) or not op_raw.strip():
            raise IntegrityError(
                "Telemetry failure payload requires non-empty string 'op' or 'target_ref'"
            )
        t_name = raw.get("target_name", "cloudrun")
        if not isinstance(t_name, str) or not t_name.strip():
            raise IntegrityError("Telemetry failure payload requires non-empty 'target_name'")
        next_seq = max((r.seq for r in records), default=-1) + 1
        records.append(
            StageRunRecord.from_dict(
                {
                    "run_id": rid,
                    "seq": next_seq,
                    "ts_ms": raw.get("ts_ms", 0),
                    "action_key": "",
                    "op": op_raw.strip(),
                    "status": "error",
                    "runner_node": t_name.strip(),
                    "wall_s": raw.get("wall_s", 0.0),
                    "peak_rss_mb": None,
                    "peak_vram_mb": None,
                    "error_type": (
                        "CloudRunCancelledError"
                        if status_raw == "cancelled"
                        else "CloudRunExecutionError"
                    ),
                    "error_message": raw.get("error", ""),
                }
            )
        )
    elif not records:
        raise IntegrityError(f"Succeeded telemetry payload for {rid!r} has empty stage_runs")
    return tuple(records)


def parse_telemetry_container_io(
    raw: Any, *, expected_run_id: str | None = None
) -> ContainerIoStats | None:
    """Parse optional `container_io` from a durable `work_telemetry_run/v0` payload."""
    if not isinstance(raw, Mapping) or "container_io" not in raw or raw["container_io"] is None:
        return None
    stats = ContainerIoStats.from_dict(raw["container_io"])
    if expected_run_id is not None and stats.run_id != expected_run_id:
        raise IntegrityError(
            f"ContainerIoStats.run_id {stats.run_id!r} != telemetry run_id {expected_run_id!r}"
        )
    return stats


def sync_telemetry_from_target(cas_client: GcsCasClient, store: Store) -> int:
    """Download & ingest unseen durable GCS telemetry runs into `store` (fail-loud on corrupt)."""
    known = store.known_stage_run_ids()
    inserted = 0
    for rid in cas_client.list_telemetry_run_ids():
        if rid in known:
            continue
        raw = cas_client.read_telemetry(rid)
        if raw is None:
            continue
        records = parse_telemetry_run(raw, expected_run_id=rid)
        inserted += store.record_stage_runs(records)
        if (c_io := parse_telemetry_container_io(raw, expected_run_id=rid)) is not None:
            store.record_container_io(c_io)
    return inserted


def _committed_head(env: ResolvedEnv) -> str:
    return "" if env.is_dirty or git_revision_matches(env.head_sha, env.image_rev) else env.head_sha


def _stage_ref(stage: Stage[Any, Any]) -> str:
    return f"{stage.fn.__module__}:{stage.fn.__qualname__}"


class CloudRunPushExecutor(GcsTargetCacheClient):
    """Pure push-only Cloud Run Jobs executor (zero Bigboi, zero pull-runners)."""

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
        budget_usd: Decimal | None = None,
        cas_client: GcsCasClient | None = None,
        job_transport: CloudRunJobTransport | None = None,
        deploy_transport: CloudRunDeployTransport | None = None,
        auto_reconcile: bool = True,
        apply_lifecycle: bool = False,
        local_store: LocalStore | None = None,
        poll_interval_s: float = 5.0,
        stderr: TextIO | None = None,
    ) -> None:
        if clean and dirty is True:
            raise ValueError("Cannot pass both clean=True and dirty=True")
        eff_budget = budget_usd if budget_usd is not None else platform.default_max_cost_usd
        self._budget_ledger = BudgetLedger(eff_budget)
        super().__init__(
            target,
            platform,
            env_lock=env_lock,
            models_lock=models_lock,
            repo_root=repo_root,
            identity_hex=identity_hex,
            clean=clean,
            dirty=dirty,
            interactive=interactive,
            cas_client=cas_client,
            stderr=stderr,
        )
        self.budget_usd = eff_budget
        self.job_transport: CloudRunJobTransport = (
            job_transport if job_transport is not None else GcloudRunJobTransport()
        )
        self.auto_reconcile = auto_reconcile
        self.apply_lifecycle = apply_lifecycle
        if deploy_transport is not None:
            self.deploy_transport: CloudRunDeployTransport | None = deploy_transport
        elif (
            hasattr(self.job_transport, "describe_job_spec_hash")
            and hasattr(self.job_transport, "upsert_job")
            and hasattr(self.job_transport, "apply_bucket_lifecycle")
        ):
            self.deploy_transport = cast(CloudRunDeployTransport, self.job_transport)
        elif isinstance(self.job_transport, GcloudRunJobTransport):
            self.deploy_transport = GcloudRunDeployTransport(
                gcloud_prefix=self.job_transport._prefix,
                uses_wsl=self.job_transport._uses_wsl,
            )
        else:
            self.deploy_transport = None
        self.local_store = local_store
        self.poll_interval_s = max(0.0, float(poll_interval_s))
        self.last_provenance: Provenance | None = None

    def resolve_env_and_dirty(self, env_name: str | None) -> ResolvedEnv:
        resolved = super().resolve_env_and_dirty(env_name)
        env = self.platform.env_for(env_name)
        if not resolved.image_rev or self.clean or resolved.is_dirty:
            return resolved
        sources = self.platform.config_sources(self.env_lock)
        if self._explicit_dirty is False or (_committed_head(resolved) and (env.lockfiles or sources)):
            dirty, head = ensure_clean_or_warn(
                repo_root=self.repo_root, clean_required=False, image_revision=resolved.image_rev,
                lockfiles=env.lockfiles, config_sources=sources, interactive=self.interactive,
                identity_hex=self.identity_hex, stderr=self.stderr,
            )
            return resolved._replace(is_dirty=dirty, head_sha=head)
        return resolved

    def _submission_env(self, env: EnvSpec, resolved: ResolvedEnv | None) -> ResolvedEnv:
        if resolved is None:
            return self.resolve_env_and_dirty(env.name)
        if not resolved.is_dirty and self.resolve_env_and_dirty(env.name) != resolved:
            raise IntegrityError("Clean environment changed before submission")
        return resolved

    @property
    def remaining_budget_usd(self) -> Decimal:
        return self._budget_ledger.remaining_usd

    def share_budget_ledger(self, ledger: BudgetLedger) -> None:
        """Bind this executor to a shared cumulative `BudgetLedger` (used by auto-routing)."""
        self._budget_ledger = ledger

    def lookup(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> R | None:
        rec, _ = self.check_stage_cache(stage, args, kwargs)
        if rec is None:
            return None
        self.last_provenance = dataclasses.replace(rec.provenance, cached=True)
        return cast(
            R,
            reconstruct_stage_output(
                stage.return_type,
                rec.outputs,
                rec.meta,
                store=GcsReadMaterializer(self.cas_client, local_store=self.local_store),
            ),
        )

    def _hydrate_selected_outputs(
        self,
        result: RunResult,
        *,
        pull_slots: PullSpec,
    ) -> tuple[tuple[str, Path], ...]:
        """Hydrate selected outputs strictly CAS-to-CAS and materialize zero-copy CAS views."""
        selected = resolve_pull_slots(
            [(item.slot, item) for item in result.outputs],
            pull_slots=pull_slots,
        )
        if not selected:
            return ()
        if self.local_store is None:
            raise ValueError("pull_slots requires CloudRunPushExecutor(local_store=...)")
        views: list[tuple[str, Path]] = []
        for slot, item in selected:
            validate_slot(slot)
            validate_filename(item.filename)
            self.cas_client.download_to_local_store(item.ref, self.local_store)
            views.append((slot, self.local_store.materialize_view(item.ref)))
        return tuple(views)

    def _record_local_run(
        self, result: RunResult, *, result_object: str, cached: bool
    ) -> None:
        if self.local_store is None:
            return
        self.local_store.record_run(
            result.run_id,
            build_run_manifest_record(
                run_id=result.run_id,
                target_name=self.target.name,
                outputs=result.outputs,
                bucket=self.target.bucket,
                cas_prefix=self.target.cas_prefix,
                project=self.target.project,
                result_object=result_object,
                cached=cached,
            ),
        )

    def _publish_telemetry(
        self,
        *,
        run_id: str,
        exec_name: str,
        status: Literal["succeeded", "failed", "cancelled"],
        target_obj: Stage[Any, Any] | Workflow[Any, Any] | str,
        wall_s: float,
        is_dirty: bool,
        head_sha: str,
        error: str = "",
        stage_runs: Sequence[StageRunRecord] = (),
        container_io: ContainerIoStats | None = None,
        container_wall_s: float = 0.0,
    ) -> None:
        ts_ms = int(time.time() * 1000)
        eff_wall = max(0.0, float(wall_s))
        if isinstance(target_obj, Stage):
            op_label = target_obj.op
        elif isinstance(target_obj, Workflow):
            op_label = target_obj.name
        else:
            op_label = str(target_obj)
        records = list(stage_runs)
        if status != "succeeded" and not any(r.status == "error" for r in records):
            err_cost = float(compute_cost_usd(self.target.cost_usd_per_hour, eff_wall))
            next_seq = max((r.seq for r in records), default=-1) + 1
            records.append(
                StageRunRecord(
                    run_id=run_id,
                    seq=next_seq,
                    ts_ms=ts_ms,
                    action_key="",
                    op=op_label,
                    status="error",
                    runner_node=self.target.name,
                    gpu_model="",
                    cpu_count=0,
                    wall_s=eff_wall,
                    cost_usd=err_cost,
                    peak_rss_mb=None,
                    peak_vram_mb=None,
                    dirty=is_dirty,
                    git_sha=head_sha,
                    error_type=(
                        "CloudRunCancelledError"
                        if status == "cancelled"
                        else "CloudRunExecutionError"
                    ),
                    error_message=error,
                )
            )
        elif not records:
            ok_cost = float(compute_cost_usd(self.target.cost_usd_per_hour, eff_wall))
            records = [
                StageRunRecord(
                    run_id=run_id,
                    seq=0,
                    ts_ms=ts_ms,
                    action_key="",
                    op=op_label,
                    status="ok",
                    runner_node=self.target.name,
                    gpu_model="",
                    cpu_count=0,
                    wall_s=eff_wall,
                    cost_usd=ok_cost,
                    peak_rss_mb=None,
                    peak_vram_mb=None,
                    dirty=is_dirty,
                    git_sha=head_sha,
                )
            ]
        eff_cio: ContainerIoStats | None = None
        if container_io is not None:
            cold_s = (
                max(0.0, round(eff_wall - container_wall_s, 4))
                if container_wall_s > 0.0 and eff_wall > container_wall_s
                else container_io.cold_start_s
            )
            eff_cio = dataclasses.replace(container_io, cold_start_s=cold_s)
        payload: dict[str, Any] = {
            "kind": "work_telemetry_run/v0",
            "run_id": run_id,
            "target_name": self.target.name,
            "execution_name": exec_name,
            "op": op_label,
            "status": status,
            "ts_ms": ts_ms,
            "wall_s": eff_wall,
            "error": error,
            "stage_runs": [r.to_dict() for r in records],
        }
        if eff_cio is not None:
            payload["container_io"] = eff_cio.to_dict()
        validated = parse_telemetry_run(payload, expected_run_id=run_id)
        self.cas_client.write_telemetry(run_id, payload)
        if self.local_store is not None:
            self.local_store.record_stage_runs(validated)
            if eff_cio is not None:
                self.local_store.record_container_io(eff_cio)

    def _silent_plan_clone(self, *, is_dirty: bool) -> CloudRunPushExecutor:
        """Non-interactive view reusing resolved dirty state to avoid duplicate stderr warnings."""
        clone = copy.copy(self)
        clone.interactive = False
        clone._explicit_dirty = is_dirty
        clone.clean = False
        return clone

    def _stage_digests(self, stages: Iterable[Stage[Any, Any]]) -> dict[str, str]:
        digests: dict[str, str] = {}
        for stage in stages:
            ref = _stage_ref(stage)
            if ref not in digests:
                digests[ref] = target_digest(stage, self.repo_root)
        return digests

    def _prepare_target_validation(
        self,
        target_obj: Stage[Any, Any] | Workflow[Any, Any],
        call_kwargs: Mapping[str, Any],
        env_name: str | None,
        plan_budget: Decimal,
        cost_estimate_usd: Decimal | None,
        *,
        env_info: ResolvedEnv,
    ) -> tuple[Resources | None, tuple[TargetSpec, ...], Decimal | None, Iterable[Stage[Any, Any]]]:
        """Validate target capabilities and compute cost estimate OUTSIDE `_budget_ledger._lock`."""
        if cost_estimate_usd is not None and (
            cost_estimate_usd.is_nan()
            or cost_estimate_usd.is_infinite()
            or cost_estimate_usd < _ZERO
        ):
            raise ValueError(f"cost_estimate_usd must be >= 0.00, got {cost_estimate_usd}")
        env_spec = self.platform.env_for(env_name)
        t_spec = TargetSpec.from_cloudrun_target(self.target)
        if isinstance(target_obj, Stage):
            bound = target_obj.bind_arguments(**call_kwargs)
            res = dataclasses.replace(target_obj.resolve_resources(bound), egress=env_spec.egress)
            select_target(res, [t_spec], budget_usd=None)
            reader = CompositeBlobReader(
                self.local_store, fallback_readers=lambda: (self.cas_client,)
            )
            params, in_meta, in_stats = extract_stage_features_stateless(
                target_obj, bound, reader=reader
            )
            est_cands, _ = estimate_stage_candidates(
                self.local_store,
                target_obj,
                [t_spec],
                semantic_params=params,
                input_meta=in_meta,
                input_stats=in_stats,
            )
            select_target(res, est_cands, budget_usd=None)
            return res, est_cands, est_cands[0].estimated_cost_usd(), ()
        if self.target.egress != env_spec.egress:
            raise NoQualifiedTargetError(
                f"Target {self.target.name!r} egress={self.target.egress!r} "
                f"does not match env {env_spec.name!r} egress={env_spec.egress!r}"
            )
        committed = _committed_head(env_info)
        if self.local_store is None and not committed:
            return None, (t_spec,), None, ()
        # Only committed overlays require a complete workflow trace before dispatch.
        with (
            nullcontext(self.local_store) if self.local_store is not None
            else LocalStore(load_client_config().local_cas_dir)
        ) as store:
            silent_self = self._silent_plan_clone(is_dirty=env_info.is_dirty)
            planner = DryRunPlanExecutor(
                store,
                self.platform,
                exec_target=self.target.name,
                local_target=TargetSpec("local", "local", "local"),
                budget_usd=plan_budget,
                env_lock=self.env_lock,
                models_lock=self.models_lock,
                repo_root=self.repo_root,
                identity_hex=self.identity_hex,
                clean=False,
                dirty=env_info.is_dirty,
                pinned_env=env_spec.name,
                cloudrun_executor_factory=lambda _t: silent_self,
                owns_cloudrun_executors=False,
                stderr=self.stderr,
            )
            planner.trace(target_obj, call_kwargs)
            for entry in planner.entries:
                if entry.blocked_error is not None:
                    raise entry.blocked_error
            wf_est = estimate_pinned_workflow_cost(
                self.target, planner.entries, planner.traced_complete
            )
            if committed and not planner.traced_complete:
                raise IntegrityError("Cannot verify all stages in a partial workflow trace")
        stages = (n.stage for n in planner.traced_nodes) if committed else ()
        return None, (t_spec,), wf_est.cost_usd, stages

    def _check_budget_locked(
        self,
        res: Resources | None,
        est_cands: Sequence[TargetSpec],
        est_cost: Decimal | None,
        eff_budget: Decimal,
        cost_estimate_usd: Decimal | None,
    ) -> tuple[int, Decimal]:
        """Pure in-memory budget & timeout check executed while holding `_budget_ledger._lock`."""
        if res is not None:
            select_target(res, est_cands, budget_usd=eff_budget)
        elif eff_budget <= _ZERO or (est_cost is not None and est_cost > eff_budget):
            cost_s = f"${est_cost:.2f}" if est_cost is not None else "UNKNOWN"
            raise BudgetExceededError(
                f"Target {self.target.name!r} estimated cost {cost_s} "
                f"exceeds remaining budget ${eff_budget:.2f}"
            )
        if cost_estimate_usd is not None and cost_estimate_usd > eff_budget:
            raise BudgetExceededError(
                f"cost_estimate_usd ${cost_estimate_usd:.2f} exceeds budget ${eff_budget:.2f}"
            )
        timeout_s = compute_task_timeout_s(self.target, eff_budget)
        min_charge = max(est_cost or _ZERO, cost_estimate_usd or _ZERO)
        return timeout_s, min_charge

    def _run_remote_spec(
        self,
        *,
        env_info: ResolvedEnv,
        resolved_env_spec: EnvSpec,
        target_ref: str,
        target_obj_or_op: Stage[Any, Any] | Workflow[Any, Any] | str,
        stages: Iterable[Stage[Any, Any]],
        probed_digest: str | None = None,
        build_payload: Callable[
            [], tuple[dict[str, Any], dict[str, Any], tuple[SubgraphStepSpec, ...]]
        ],
        eff_budget: Decimal,
        task_timeout_s: int,
        min_charge: Decimal,
        pull_slots: PullSpec = None,
        cancel_event: threading.Event | None = None,
        on_execution_started: Callable[[str], None] | None = None,
    ) -> CloudRunRunOutcome:
        """Shared reconcile -> RunSpec upload -> execute -> poll -> telemetry -> settle loop."""
        ledger = self._budget_ledger
        is_dirty = env_info.is_dirty
        head_sha = env_info.head_sha
        started = False
        confirmed_terminal = False
        telemetry_published = False
        run_id = ""
        exec_name = ""
        t0 = time.monotonic()
        try:
            committed_head = _committed_head(env_info)
            if committed_head:
                stages = tuple(stages)
                verify_committed_data(
                    self.repo_root, committed_head, {p for s in stages for p in s.data_files},
                    env_info.code_roots,
                )
            if self.auto_reconcile and self.target.cpu is not None:
                if self.deploy_transport is None:
                    raise RuntimeError(
                        f"Cloud Run target {self.target.name!r} declares cpu={self.target.cpu} "
                        "with auto_reconcile=True, but deploy_transport is None; pass "
                        "deploy_transport or set auto_reconcile=False"
                    )
                reconcile_cloudrun_job(
                    self.target,
                    self.platform,
                    self.env_lock,
                    env_name=resolved_env_spec.name,
                    transport=self.deploy_transport,
                    apply_lifecycle=self.apply_lifecycle,
                    use_cache=True,
                    stderr=self.stderr,
                )

            spec_inputs, spec_params, wire_steps = build_payload()

            # The SDK's built-in smoke test never runs project code.
            application = target_ref != CLOUDRUN_SMOKE_TARGET_REF
            if not is_dirty and env_info.image_rev:
                if check_git_state(self.repo_root) != (False, head_sha):
                    raise IntegrityError("Git state changed during clean submission")
            dirty_bundle_ref, dirty_deleted = (
                pack_git_dirty_bundle(
                    self.repo_root,
                    cas_client=self.cas_client,
                    code_roots=env_info.code_roots,
                    respect_gitignore=self.platform.dirty.respect_gitignore,
                    max_dirty_bundle_mb=self.platform.dirty.max_dirty_bundle_mb,
                    base_revision=env_info.image_rev,
                    committed_head=committed_head,
                    lockfiles=resolved_env_spec.lockfiles,
                    config_sources=self.platform.config_sources(self.env_lock),
                )
                if application and (is_dirty or committed_head)
                else (None, ())
            )

            expected = None
            if application and (
                isinstance(target_obj_or_op, Stage)
                or (committed_head and isinstance(target_obj_or_op, Workflow))
            ):
                expected = probed_digest
                if expected is None:
                    expected = target_digest(target_obj_or_op, self.repo_root)

            run_id = uuid.uuid4().hex
            spec_relpath = f"runs/{run_id}/request.json"
            result_relpath = f"runs/{run_id}/result.json"
            spec_obj = self.cas_client.run_object(run_id, "request.json")
            result_obj = self.cas_client.run_object(run_id, "result.json")
            spec = RunSpec(
                run_id=run_id,
                target_ref=target_ref,
                inputs=spec_inputs,
                params=spec_params,
                dirty=is_dirty,
                dirty_bundle_ref=dirty_bundle_ref,
                dirty_deleted_paths=dirty_deleted,
                env_compat_key=env_info.env_compat,
                identity_hex=self.identity_hex,
                result_relpath=result_relpath,
                target_name=self.target.name,
                env_name=resolved_env_spec.name,
                default_env_name=self.platform.default_env,
                cost_usd_per_hour=str(self.target.cost_usd_per_hour),
                git_sha=head_sha,
                steps=wire_steps,
                expected_stage_code_digest=expected,
                stage_digests=self._stage_digests(stages),
            )
            self.cas_client.write_json(spec_obj, spec.to_dict())

            container_spec = f"{self.target.gcs_cas_mount.rstrip('/')}/{spec_relpath}"
            env_vars = {
                "WORK_RUN_SPEC": container_spec,
                "WORK_BACKING_GCS_BUCKET": self.target.bucket,
                "WORK_BACKING_GCS_PREFIX": self.target.cas_prefix,
            }
            if self.target.egress == "none":
                # ONNX Runtime waits at exit for its telemetry connections to time out.
                env_vars["ORT_DISABLE_TELEMETRY"] = "1"
            t0 = time.monotonic()
            exec_name = self.job_transport.start_execution(
                self.target,
                env_vars=env_vars,
                task_timeout_s=task_timeout_s,
            )
            started = True
            if on_execution_started is not None:
                on_execution_started(exec_name)

            while True:
                if cancel_event is not None and cancel_event.is_set():
                    self.job_transport.cancel_execution(self.target, exec_name)
                    confirmed_terminal = True
                    self._publish_telemetry(
                        run_id=run_id,
                        exec_name=exec_name,
                        status="cancelled",
                        target_obj=target_obj_or_op,
                        wall_s=round(time.monotonic() - t0, 4),
                        is_dirty=is_dirty,
                        head_sha=head_sha,
                        error="cancelled",
                    )
                    telemetry_published = True
                    raise RuntimeError(f"Cloud Run execution {exec_name} cancelled")
                status = self.job_transport.poll_execution(self.target, exec_name)
                if status.state == "succeeded":
                    confirmed_terminal = True
                    break
                if status.state == "cancelled":
                    confirmed_terminal = True
                    self._publish_telemetry(
                        run_id=run_id,
                        exec_name=exec_name,
                        status="cancelled",
                        target_obj=target_obj_or_op,
                        wall_s=round(time.monotonic() - t0, 4),
                        is_dirty=is_dirty,
                        head_sha=head_sha,
                        error=status.message or "cancelled",
                    )
                    telemetry_published = True
                    raise RuntimeError(
                        f"Cloud Run execution {exec_name} cancelled: {status.message}"
                    )
                if status.state == "failed":
                    confirmed_terminal = True
                    err_detail = status.message
                    parsed_fail: RunResult | None = None
                    if (raw_r := self.cas_client.read_json(result_obj)) is not None:
                        parsed_fail = RunResult.from_dict(raw_r)
                        if parsed_fail.run_id != run_id:
                            raise IntegrityError(
                                f"Result run_id mismatch: expected {run_id}, "
                                f"got {parsed_fail.run_id}"
                            )
                        if parsed_fail.error:
                            err_detail = parsed_fail.error
                    self._publish_telemetry(
                        run_id=run_id,
                        exec_name=exec_name,
                        status="failed",
                        target_obj=target_obj_or_op,
                        wall_s=round(time.monotonic() - t0, 4),
                        is_dirty=is_dirty,
                        head_sha=head_sha,
                        error=err_detail,
                        stage_runs=(parsed_fail.stage_runs if parsed_fail is not None else ()),
                    )
                    telemetry_published = True
                    raise RuntimeError(f"Cloud Run execution {exec_name} failed: {err_detail}")
                if self.poll_interval_s > 0.0:
                    if cancel_event is not None:
                        cancel_event.wait(self.poll_interval_s)
                    else:
                        time.sleep(self.poll_interval_s)

            wall_s = round(time.monotonic() - t0, 4)
            raw_result = self.cas_client.read_json(result_obj)
            if raw_result is None:
                err_missing = (
                    f"Cloud Run execution {exec_name} succeeded but missing result "
                    f"at {result_relpath}"
                )
                self._publish_telemetry(
                    run_id=run_id,
                    exec_name=exec_name,
                    status="failed",
                    target_obj=target_obj_or_op,
                    wall_s=wall_s,
                    is_dirty=is_dirty,
                    head_sha=head_sha,
                    error=err_missing,
                )
                telemetry_published = True
                raise RuntimeError(err_missing)
            run_res = RunResult.from_dict(raw_result)
            if run_res.run_id != run_id:
                raise IntegrityError(
                    f"Result run_id mismatch: expected {run_id}, got {run_res.run_id}"
                )
            if run_res.status != "succeeded":
                self._publish_telemetry(
                    run_id=run_id,
                    exec_name=exec_name,
                    status="failed",
                    target_obj=target_obj_or_op,
                    wall_s=wall_s,
                    is_dirty=is_dirty,
                    head_sha=head_sha,
                    error=run_res.error,
                    stage_runs=run_res.stage_runs,
                )
                telemetry_published = True
                raise RuntimeError(
                    f"Cloud Run execution {exec_name} reported failure: {run_res.error}"
                )
            self._publish_telemetry(
                run_id=run_id,
                exec_name=exec_name,
                status="succeeded",
                target_obj=target_obj_or_op,
                wall_s=wall_s,
                is_dirty=is_dirty,
                head_sha=head_sha,
                stage_runs=run_res.stage_runs,
                container_io=run_res.container_io,
                container_wall_s=run_res.container_wall_s,
            )
            telemetry_published = True
            if run_res.provenance:
                self.last_provenance = Provenance.from_dict(run_res.provenance)
            self._record_local_run(run_res, result_object=result_obj, cached=False)
            views = self._hydrate_selected_outputs(run_res, pull_slots=pull_slots)
            return CloudRunRunOutcome(
                run_id,
                self.target.name,
                exec_name,
                False,
                task_timeout_s,
                run_res,
                wall_s,
                views,
            )
        finally:
            if started and not confirmed_terminal:
                cancel_msg = "cancelled during client interruption"
                try:
                    self.job_transport.cancel_execution(self.target, exec_name)
                    confirmed_terminal = True
                except Exception as cancel_exc:
                    cancel_msg = f"cancel failed: {cancel_exc}"
                    self.stderr.write(
                        f"WARNING: failed to cancel Cloud Run execution {exec_name}: "
                        f"{cancel_exc}\n"
                    )
                    self.stderr.flush()
                if not telemetry_published and run_id:
                    try:
                        self._publish_telemetry(
                            run_id=run_id,
                            exec_name=exec_name,
                            status="cancelled",
                            target_obj=target_obj_or_op,
                            wall_s=max(0.0, round(time.monotonic() - t0, 4)),
                            is_dirty=is_dirty,
                            head_sha=head_sha,
                            error=cancel_msg,
                        )
                        telemetry_published = True
                    except Exception as tel_exc:
                        self.stderr.write(
                            f"WARNING: failed to publish cancellation telemetry for "
                            f"{run_id}: {tel_exc}\n"
                        )
                        self.stderr.flush()
            elapsed = max(0.0, time.monotonic() - t0)
            actual = quantize_usd(
                self.target.cost_usd_per_hour * Decimal(str(elapsed)) / Decimal(3600)
            )
            if not started:
                spent = _ZERO
            elif confirmed_terminal:
                spent = min(eff_budget, max(actual, min_charge))
            else:
                # Fail closed: execution termination unconfirmed, charge full reserved cap.
                spent = eff_budget
            ledger.settle(eff_budget, spent)

    def execute_target(
        self,
        target_ref: str,
        target_obj: Stage[Any, Any] | Workflow[Any, Any],
        call_kwargs: Mapping[str, Any],
        *,
        pull_slots: PullSpec = None,
        budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
        cancel_event: threading.Event | None = None,
        on_execution_started: Callable[[str], None] | None = None,
        skip_cache_check: bool = False,
        resolved_env: ResolvedEnv | None = None,
    ) -> CloudRunRunOutcome:
        """Push a `@stage` or `@workflow` directly to Cloud Run Jobs with fail-closed timeout."""
        validate_target_ref(target_ref)
        validate_static_pull_spec(target_obj, pull_slots=pull_slots)
        if pull_slots is not None and self.local_store is None:
            raise ValueError("pull_slots requires CloudRunPushExecutor(local_store=...)")
        if budget_usd is not None and (
            budget_usd.is_nan() or budget_usd.is_infinite() or budget_usd < _ZERO
        ):
            raise ValueError(f"budget_usd must be finite and >= 0.00, got {budget_usd}")
        env_name = target_obj.env if isinstance(target_obj, Stage) else None
        resolved_env_spec = self.platform.env_for(env_name)
        env_info = self._submission_env(resolved_env_spec, resolved_env)
        env_compat = env_info.env_compat
        is_dirty = env_info.is_dirty
        head_sha = env_info.head_sha

        if isinstance(target_obj, Stage) and (head := _committed_head(env_info)):
            verify_committed_data(self.repo_root, head, set(target_obj.data_files), env_info.code_roots)
        probed_digest = None
        if isinstance(target_obj, Stage) and not skip_cache_check:
            ak, _, components = self.compute_stage_action_key(
                target_obj, (), dict(call_kwargs),
                env_compat=env_compat, is_dirty=is_dirty,
            )
            if (head := _committed_head(env_info)) and not set(components["code_files"]).issubset(
                committed_files(self.repo_root, head)
            ):
                raise IntegrityError("Cache key contains uncommitted source or data")
            rec = self.lookup_gcs_ac(ak, is_dirty=is_dirty)
            if rec is not None:
                prov = dataclasses.replace(rec.provenance, cached=True)
                self.last_provenance = prov
                val = reconstruct_stage_output(
                    target_obj.return_type, rec.outputs, rec.meta,
                    store=GcsReadMaterializer(self.cas_client, local_store=self.local_store),
                )
                record_stage_cache_hit(
                    self.local_store,
                    target_obj,
                    rec,
                    val,
                    runner_node=self.target.name,
                    is_dirty=is_dirty,
                    head_sha=head_sha,
                )
                hit_run_id = f"hit_{uuid.uuid4().hex[:16]}"
                hit_res = RunResult(
                    run_id=hit_run_id, status="succeeded",
                    outputs=tuple(
                        enrich_output_artifact(
                            OutputArtifact(slot=s, filename=h.filename, ref=h.ref),
                            self.cas_client.get_bytes,
                        )
                        for s, h in collect_output_handles(val) if h.ref is not None
                    ),
                    stage_outputs=rec.outputs, stage_meta=rec.meta, provenance=prov.to_dict(),
                )
                self._record_local_run(hit_res, result_object="", cached=True)
                views = self._hydrate_selected_outputs(hit_res, pull_slots=pull_slots)
                return CloudRunRunOutcome(
                    hit_run_id, self.target.name, "", True, 0, hit_res, 0.0, views
                )
            probed_digest = components["stage_code_digest"]

        # Estimate & validate target outside lock so dry-run trace / I/O never holds budget lock.
        ledger = self._budget_ledger
        rem_snapshot = ledger.remaining_usd
        plan_budget = min(budget_usd, rem_snapshot) if budget_usd is not None else rem_snapshot
        val_res, val_cands, val_est, stages = self._prepare_target_validation(
            target_obj, call_kwargs, env_name, plan_budget, cost_estimate_usd, env_info=env_info
        )
        # Atomically cap effective budget by executor's remaining budget & reserve before launch.
        eff_budget, task_timeout_s, min_charge = ledger.reserve(
            budget_usd,
            lambda eff: self._check_budget_locked(
                val_res, val_cands, val_est, eff, cost_estimate_usd
            ),
        )

        def _build_single_payload() -> (
            tuple[dict[str, Any], dict[str, Any], tuple[SubgraphStepSpec, ...]]
        ):
            spec_inputs, spec_params = encode_call_kwargs(
                target_obj.fn, call_kwargs, self.cas_client, local_store=self.local_store
            )
            return spec_inputs, spec_params, ()

        return self._run_remote_spec(
            env_info=env_info,
            resolved_env_spec=resolved_env_spec,
            target_ref=target_ref,
            target_obj_or_op=target_obj,
            stages=stages,
            probed_digest=probed_digest,
            build_payload=_build_single_payload,
            eff_budget=eff_budget,
            task_timeout_s=task_timeout_s,
            min_charge=min_charge,
            pull_slots=pull_slots,
            cancel_event=cancel_event,
            on_execution_started=on_execution_started,
        )

    def execute_subgraph(
        self,
        steps: Sequence[SubgraphStepInput],
        *,
        env_name: str | None = None,
        step_ref_lookup: StepRefLookup | None = None,
        budget_usd: Decimal | None = None,
        estimated_cost_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
        cancel_event: threading.Event | None = None,
        on_execution_started: Callable[[str], None] | None = None,
        resolved_env: ResolvedEnv | None = None,
    ) -> CloudRunRunOutcome:
        """Execute a coalesced multi-stage subgraph inside a single Cloud Run container."""
        if not steps:
            raise ValueError("execute_subgraph requires at least one SubgraphStepInput")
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
        first_env = env_name if env_name is not None else steps[0].stage.env
        resolved_env_spec = self.platform.env_for(first_env)
        for st_in in steps:
            st_env = self.platform.env_for(st_in.stage.env)
            if st_env.name != resolved_env_spec.name:
                raise NoQualifiedTargetError(
                    f"Cannot coalesce multi-env stages into {self.target.name!r}: "
                    f"{st_in.stage.op!r} requires env {st_env.name!r} != {resolved_env_spec.name!r}"
                )
        if self.target.egress != resolved_env_spec.egress:
            raise NoQualifiedTargetError(
                f"Target {self.target.name!r} egress={self.target.egress!r} "
                f"does not match env {resolved_env_spec.name!r} egress={resolved_env_spec.egress!r}"
            )
        env_info = self._submission_env(resolved_env_spec, resolved_env)

        t_spec = TargetSpec.from_cloudrun_target(self.target)
        eff_budget, task_timeout_s, min_charge = self._budget_ledger.reserve(
            budget_usd,
            lambda eff: self._check_budget_locked(
                None, (t_spec,), estimated_cost_usd, eff, cost_estimate_usd
            ),
        )

        def _build_subgraph_payload() -> (
            tuple[dict[str, Any], dict[str, Any], tuple[SubgraphStepSpec, ...]]
        ):
            wire_steps: list[SubgraphStepSpec] = []
            for idx, st_in in enumerate(steps):
                st_ref = _stage_ref(st_in.stage)
                st_inputs, st_params = encode_call_kwargs(
                    st_in.stage.fn,
                    st_in.bound_args,
                    self.cas_client,
                    local_store=self.local_store,
                    step_ref_lookup=step_ref_lookup,
                    step_index=idx,
                )
                wire_steps.append(
                    SubgraphStepSpec(
                        step_id=st_in.step_id,
                        target_ref=st_ref,
                        inputs=st_inputs,
                        params=st_params,
                        return_output=st_in.return_output,
                    )
                )
            return {}, {}, tuple(wire_steps)

        return self._run_remote_spec(
            env_info=env_info,
            resolved_env_spec=resolved_env_spec,
            target_ref=SUBGRAPH_TARGET_REF,
            target_obj_or_op="+".join(s.stage.op for s in steps),
            stages=(s.stage for s in steps),
            build_payload=_build_subgraph_payload,
            eff_budget=eff_budget,
            task_timeout_s=task_timeout_s,
            min_charge=min_charge,
            pull_slots=None,
            cancel_event=cancel_event,
            on_execution_started=on_execution_started,
        )

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        bound = stage.bind_arguments(*args, **kwargs)
        outcome = self.execute_target(_stage_ref(stage), stage, bound)
        return cast(
            R,
            reconstruct_stage_output(
                stage.return_type, outcome.result.stage_outputs, outcome.result.stage_meta,
                store=GcsReadMaterializer(self.cas_client, local_store=self.local_store),
            ),
        )

    def submit(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        job_key: str, budget_usd: Decimal | None = None, cost_estimate_usd: Decimal | None = None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        bound = stage.bind_arguments(*args, **kwargs)
        outcome = self.execute_target(
            _stage_ref(stage),
            stage,
            bound,
            budget_usd=budget_usd,
            cost_estimate_usd=cost_estimate_usd,
        )
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type, outcome.result.stage_outputs, outcome.result.stage_meta,
                store=GcsReadMaterializer(self.cas_client, local_store=self.local_store),
            ),
        )
        prov = (
            Provenance.from_dict(outcome.result.provenance)
            if outcome.result.provenance
            else Provenance(
                outcome.run_id, stage.op, "cloudrun", "",
                cached=outcome.cached, runner_node=self.target.name, wall_s=outcome.wall_s,
            )
        )
        return CacheHit(value=val, provenance=prov)
