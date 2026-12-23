"""`work` — typed workflow, Action Cache, and push-only heterogeneous compute SDK."""

from __future__ import annotations

from . import io
from .cloudrun import (
    CloudRunJobTransport,
    CloudRunPushExecutor,
    CloudRunRunOutcome,
    ExecutionStatus,
    GcloudRunJobTransport,
    parse_telemetry_run,
    sync_telemetry_from_target,
)
from .config import (
    ClientConfig,
    CloudRunTargetSpec,
    DirtyConfig,
    EnvLock,
    EnvLockEntry,
    EnvSpec,
    PlatformConfig,
    compute_env_compat_key,
    hash_lockfiles,
    hash_uv_lock_slice,
    load_client_config,
    load_env_lock,
    load_platform_config,
    validate_git_revision,
    write_env_lock,
)
from .cost import (
    DEFAULT_LINK_PROFILES,
    CostDecision,
    LinkProfile,
    StageEstimate,
    decide_fetch_vs_recompute,
    decide_stay_vs_move,
    decide_upload_vs_skip,
)
from .executor import (
    LocalInProcExecutor,
    TargetSpec,
    check_git_state,
    ensure_clean_or_warn,
    probe_local_gpu_info,
    select_target,
    validate_clean_env,
)
from .gcs import (
    GcloudCliTransport,
    GcsCasClient,
    GcsTransport,
    GoogleCloudStorageTransport,
    default_gcs_transport,
)
from .hashing import (
    canonical_json,
    canonicalize_param,
    check_ancestor_inits,
    check_stage_layout,
    collect_stage_files,
    compute_action_key,
    explain_key_diff,
    hash_python_file,
    normalize_op,
    stage_code_digest,
    transitive_module_paths,
)
from .models import (
    ModelLockEntry,
    hash_manifest_dir,
    load_models_lock,
    resolve_model_ref,
    sync_models,
)
from .overlay import (
    extract_dirty_overlay,
    pack_git_dirty_bundle,
)
from .planner import (
    DryRunPlanExecutor,
    PinnedWorkflowEstimate,
    PlannedStageEntry,
    compute_max_cost_usd,
    compute_task_timeout_s,
    estimate_pinned_workflow_cost,
    estimate_stage_candidates,
)
from .predictor import (
    StagePrediction,
    extract_features,
    predict_stage,
    predict_stage_outputs,
)
from .router import (
    AutoRoutingExecutor,
    StageRouteRecord,
)
from .stage import (
    Executor,
    Stage,
    Workflow,
    active_executor,
    check_registered_layout,
    output_dir,
    stage,
    use_executor,
    use_output_dir,
    workflow,
)
from .store import (
    LocalStore,
    Store,
    safe_link_or_copy,
    safe_rmtree,
)
from .types import (
    ActionRecord,
    ArtifactRef,
    BatchSize,
    BudgetExceededError,
    BundleLimitError,
    CacheHit,
    CasMissError,
    Dir,
    DirtyTreeError,
    File,
    IntegrityError,
    Model,
    ModelRef,
    NoQualifiedTargetError,
    NotMaterializedError,
    Provenance,
    Resources,
    StageRunRecord,
    StageRunStatus,
    SubmittedJob,
    WorkError,
    parse_gpu_spec,
)
from .wire import (
    OutputArtifact,
    RunResult,
    RunSpec,
    execute_run_spec,
    validate_target_ref,
)

__all__ = [
    "ActionRecord", "ArtifactRef", "AutoRoutingExecutor",
    "BatchSize", "BudgetExceededError", "BundleLimitError", "CacheHit",
    "CasMissError", "ClientConfig", "CloudRunJobTransport", "CloudRunPushExecutor",
    "CloudRunRunOutcome", "CloudRunTargetSpec",
    "CostDecision", "DEFAULT_LINK_PROFILES", "Dir", "DirtyConfig", "DirtyTreeError",
    "DryRunPlanExecutor", "EnvLock", "EnvLockEntry", "EnvSpec", "ExecutionStatus",
    "Executor", "File", "GcloudCliTransport", "GcloudRunJobTransport", "GcsCasClient",
    "GcsTransport", "GoogleCloudStorageTransport", "IntegrityError", "LinkProfile",
    "LocalInProcExecutor", "LocalStore", "Model", "ModelLockEntry", "ModelRef",
    "NoQualifiedTargetError", "NotMaterializedError", "OutputArtifact",
    "PinnedWorkflowEstimate", "PlannedStageEntry", "PlatformConfig",
    "Provenance",
    "Resources", "RunResult", "RunSpec", "Stage", "StageEstimate", "StagePrediction",
    "StageRouteRecord", "StageRunRecord", "StageRunStatus",
    "Store", "SubmittedJob", "TargetSpec", "WorkError", "Workflow", "active_executor",
    "canonical_json", "canonicalize_param", "check_ancestor_inits", "check_git_state",
    "check_registered_layout", "check_stage_layout", "collect_stage_files",
    "compute_action_key", "compute_env_compat_key", "compute_max_cost_usd",
    "compute_task_timeout_s",
    "decide_fetch_vs_recompute", "decide_stay_vs_move", "decide_upload_vs_skip",
    "default_gcs_transport", "ensure_clean_or_warn", "estimate_pinned_workflow_cost",
    "estimate_stage_candidates",
    "execute_run_spec", "explain_key_diff", "extract_dirty_overlay", "extract_features",
    "hash_lockfiles", "hash_manifest_dir", "hash_python_file",
    "hash_uv_lock_slice", "io", "load_client_config", "load_env_lock", "load_models_lock",
    "load_platform_config", "normalize_op", "output_dir", "pack_git_dirty_bundle",
    "parse_gpu_spec", "parse_telemetry_run", "predict_stage", "predict_stage_outputs",
    "probe_local_gpu_info", "resolve_model_ref",
    "safe_link_or_copy", "safe_rmtree", "select_target", "stage", "stage_code_digest",
    "sync_models", "sync_telemetry_from_target",
    "transitive_module_paths", "use_executor", "use_output_dir", "validate_clean_env",
    "validate_git_revision", "validate_target_ref", "workflow", "write_env_lock",
]
