"""`work` — typed workflow, Action Cache, and heterogeneous dispatch SDK."""

from __future__ import annotations

from . import io
from .config import (
    BurstLaneSpec,
    ClientConfig,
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
    DispatchPlaneExecutor,
    LocalInProcExecutor,
    TargetSpec,
    check_git_state,
    ensure_clean_or_warn,
    pack_dirty_bundle,
    select_target,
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
    CasClientProtocol,
    LocalStore,
    PlaneClientProtocol,
    RemoteStore,
    Store,
    safe_link_or_copy,
    safe_rmtree,
)
from .types import (
    AckDisposition,
    AckResult,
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
    SubmittedJob,
    WorkError,
    parse_gpu_spec,
)
from .worker import CompletionEvent, CompletionWorker

__all__ = [
    "AckDisposition", "AckResult", "ActionRecord", "ArtifactRef", "BatchSize",
    "BudgetExceededError", "BundleLimitError", "BurstLaneSpec", "CacheHit", "CasClientProtocol",
    "CasMissError", "ClientConfig", "CompletionEvent", "CompletionWorker", "CostDecision",
    "DEFAULT_LINK_PROFILES", "Dir", "DirtyConfig", "DirtyTreeError", "DispatchPlaneExecutor",
    "EnvLock", "EnvLockEntry", "EnvSpec", "Executor", "File", "IntegrityError", "LinkProfile",
    "LocalInProcExecutor", "LocalStore", "Model", "ModelLockEntry", "ModelRef",
    "NoQualifiedTargetError", "NotMaterializedError", "PlaneClientProtocol", "PlatformConfig",
    "Provenance", "RemoteStore", "Resources", "Stage", "StageEstimate", "Store", "SubmittedJob",
    "TargetSpec", "WorkError", "Workflow", "active_executor", "canonical_json",
    "canonicalize_param", "check_ancestor_inits", "check_git_state", "check_registered_layout",
    "check_stage_layout", "collect_stage_files", "compute_action_key", "compute_env_compat_key",
    "decide_fetch_vs_recompute", "decide_stay_vs_move", "decide_upload_vs_skip",
    "ensure_clean_or_warn", "explain_key_diff", "hash_lockfiles", "hash_manifest_dir",
    "hash_python_file", "hash_uv_lock_slice", "io", "load_client_config", "load_env_lock",
    "load_models_lock", "load_platform_config", "normalize_op", "output_dir", "pack_dirty_bundle",
    "parse_gpu_spec", "resolve_model_ref", "safe_link_or_copy", "safe_rmtree", "select_target",
    "stage", "stage_code_digest", "sync_models", "transitive_module_paths", "use_executor",
    "use_output_dir", "workflow", "write_env_lock",
]
