"""Push-only `work` CLI (run, plan, exec-spec, cache, debug, lineage, asset, env, models, smoke)."""

from __future__ import annotations

import argparse
import ctypes
import importlib
import inspect
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, TextIO, get_origin

from .cloudrun import (
    CloudRunPushExecutor,
    sync_telemetry_from_target,
)
from .cloudrun_deploy import (
    STAGING_TTL_DAYS,
    CloudRunDeployTransport,
    GcloudRunDeployTransport,
    prepare_container_environment,
    reconcile_cloudrun_job,
    resolve_exec_spec_config,
    run_cloudrun_smoke,
    verify_cuda_available,
)
from .config import (
    CloudRunTargetSpec,
    EnvLock,
    EnvSpec,
    PlatformConfig,
    RoutingPolicy,
    hash_lockfiles,
    hash_uv_lock_slice,
    load_client_config,
    load_env_lock,
    load_platform_config,
    write_env_lock,
)
from .cost import DEFAULT_LINK_PROFILES, LinkProfile, StageEstimate, decide_fetch_vs_recompute
from .executor import (
    LocalInProcExecutor,
    TargetSpec,
    validate_clean_env,
)
from .gc import (
    apply_gc,
    apply_gcs_gc,
    cache_stat,
    format_cache_stat,
    format_gc_report,
    format_gcs_cache_stat,
    format_gcs_gc_report,
    gcs_cache_stat,
    parse_duration_ms,
    parse_size_bytes,
    plan_gc,
    plan_gcs_gc,
)
from .gcs import GcsCasClient, validate_run_id
from .gcs_http import backing_gcs_from_env
from .graph_plan import optimize_workflow_plan
from .hashing import explain_key_diff, sha256_file, stage_code_digest
from .models import ModelLockEntry, load_models_lock, sync_models
from .overlay import resolve_git_toplevel
from .planner import (
    DryRunPlanExecutor,
    PlannedStageEntry,
    compute_max_cost_usd,
    compute_task_timeout_s,
    estimate_pinned_workflow_cost,
    is_handle_type,
    unmaterialized_output,
)
from .predictor import StagePrediction
from .router import AutoRoutingExecutor
from .stage import (
    Stage,
    Workflow,
    _coerce_value,
    _safe_hints,
    _unwrap_opt,
    collect_output_handles,
    use_executor,
)
from .store import (
    LocalStore,
    Store,
    _entry_target,
    manifest_payload_stats,
    parse_max_local_cas_bytes,
)
from .types import (
    ActionRecord,
    ArtifactRef,
    BudgetExceededError,
    Dir,
    File,
    NoQualifiedTargetError,
    format_bytes,
    validate_digest,
)
from .wire import (
    OutputArtifact,
    PullSpec,
    RunResult,
    build_run_manifest_record,
    enrich_output_artifact,
    execute_run_spec,
    format_output_manifest,
    parse_pull_spec,
    resolve_pull_slots,
    validate_static_pull_spec,
)

_CmdHandler = Callable[[argparse.Namespace, TextIO, TextIO], int]
_MAP_BRACKET_RE = re.compile(r"\A([A-Za-z_][A-Za-z0-9_]*)\[([^\]]+)\]\Z")
_ZERO = Decimal("0.00")


def _load_target_obj(spec: str) -> Any:
    if ":" in spec:
        mod_name, attr = spec.split(":", 1)
        return getattr(importlib.import_module(mod_name), attr)
    try:
        mod = importlib.import_module(spec)
    except ModuleNotFoundError:
        if "." not in spec:
            raise
        mod_name, attr = spec.rsplit(".", 1)
        return getattr(importlib.import_module(mod_name), attr)
    for kind in (Workflow, Stage):
        for obj in vars(mod).values():
            if isinstance(obj, kind):
                return obj
    raise LookupError(f"No @workflow or @stage found in module {spec!r}")


def _canonical_target_ref(spec: str, obj: Any) -> str:
    if ":" in spec:
        return spec
    fn = obj.fn if isinstance(obj, Stage | Workflow) else obj
    return f"{fn.__module__}:{fn.__qualname__}"


def _split_kv(item: str) -> tuple[str, str]:
    if "=" not in item:
        raise ValueError(f"Expected KEY=VALUE, got {item!r}")
    k, v = item.split("=", 1)
    return k.strip(), v.strip()


def _parse_kv_pairs(items: Sequence[str]) -> dict[str, str]:
    return dict(_split_kv(item) for item in items)


def _split_mapping_key(key: str) -> tuple[str, str] | None:
    if (m := _MAP_BRACKET_RE.match(key)) is not None:
        return m.group(1), m.group(2)
    if "." in key:
        param, sub = key.split(".", 1)
        if param and sub:
            return param, sub
    return None


def _parse_param_value(raw: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def _ref_from_uri(uri: str, store: Store) -> tuple[ArtifactRef, str]:
    if uri.startswith("ref://"):
        if (entry := store.ref_get(uri)) is None:
            raise FileNotFoundError(f"Ref not found: {uri}")
        digest = str(entry["digest"])
        mt = str(entry.get("media_type", "application/octet-stream"))
        kind: Literal["blob", "manifest"] = "manifest" if "manifest" in mt else "blob"
        if kind == "manifest":
            pb, fc = manifest_payload_stats(store.get_bytes(digest))
            ref = ArtifactRef(
                digest, store.blob_size(digest), kind, mt, payload_bytes=pb, file_count=fc
            )
        else:
            ref = ArtifactRef(digest, store.blob_size(digest), kind, mt)
        return ref, Path(uri[6:]).name or "file"
    if uri.startswith("cas://"):
        digest = uri[6:]
        validate_digest(digest)
        return ArtifactRef(digest, store.blob_size(digest), "blob"), "blob"
    raise ValueError(f"Expected explicit ref:// or cas:// URI, got {uri!r}")


def _resolve_input_arg(
    raw: str, store: Store, *, stage_local_paths: bool = True
) -> File[None] | Dir[None]:
    if raw.startswith(("ref://", "cas://")):
        ref, name = _ref_from_uri(raw, store)
        return Dir(ref, filename=name) if ref.kind == "manifest" else File(ref, filename=name)
    p = Path(raw)
    if p.is_dir():
        if not stage_local_paths:
            return Dir.from_path(p)
        return Dir(store.put_dir(p), p.name or "dir", None, p)
    if p.is_file():
        if not stage_local_paths:
            return File.from_path(p)
        return File(store.put_file(p), p.name, None, p)
    raise FileNotFoundError(f"Input path does not exist: {raw}")


def _parse_call_kwargs(
    args: argparse.Namespace,
    store: Store,
    target: Any = None,
    *,
    stage_local_paths: bool = True,
) -> dict[str, Any]:
    hints: dict[str, Any] = {}
    if target is not None:
        fn = target.fn if isinstance(target, Stage | Workflow) else target
        hints = _safe_hints(fn)

    seq_inputs: dict[str, list[File[None] | Dir[None]]] = {}
    map_inputs: dict[str, dict[str, File[None] | Dir[None]]] = {}
    for item in args.input:
        k, v = _split_kv(item)
        handle = _resolve_input_arg(v, store, stage_local_paths=stage_local_paths)
        if (mapped := _split_mapping_key(k)) is not None:
            param, subkey = mapped
            if param in seq_inputs:
                raise ValueError(f"Cannot mix scalar and mapping --input for {param!r}")
            bucket = map_inputs.setdefault(param, {})
            if subkey in bucket:
                raise ValueError(f"Duplicate mapping --input key: {k!r}")
            bucket[subkey] = handle
        else:
            if k in map_inputs:
                raise ValueError(f"Cannot mix mapping and scalar --input for {k!r}")
            seq_inputs.setdefault(k, []).append(handle)

    kw: dict[str, Any] = {}
    for param, mapping in map_inputs.items():
        if param in hints:
            m_origin = get_origin(_unwrap_opt(hints[param]))
            if m_origin not in (None, dict, Mapping):
                raise TypeError(f"Parameter {param!r} does not accept mapping --input keys")
        kw[param] = mapping
    for k, handles in seq_inputs.items():
        origin = get_origin(_unwrap_opt(hints[k])) if k in hints else None
        if origin is tuple:
            kw[k] = tuple(handles)
        elif origin in (list, Sequence):
            kw[k] = handles
        elif len(handles) > 1:
            if origin in (File, Dir):
                raise ValueError(f"Duplicate --input for scalar parameter {k!r}")
            kw[k] = tuple(handles)
        else:
            kw[k] = handles[0]

    for k, v in _parse_kv_pairs(args.param).items():
        parsed = _parse_param_value(v)
        kw[k] = _coerce_value(hints[k], parsed, strict=True) if k in hints else parsed
    return kw


def _probe_local_vram_mb() -> int:
    try:
        proc = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=2.0, check=False,
        )
        if proc.returncode != 0:
            return 0
        vals = [int(float(ln.strip())) for ln in proc.stdout.splitlines() if ln.strip()]
        return max(vals, default=0)
    except (OSError, subprocess.SubprocessError, ValueError):
        return 0


def _probe_local_ram_mb() -> int:
    try:
        if Path("/proc/meminfo").is_file():
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
        if os.name == "nt":
            class _MemStatus(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            st = _MemStatus(dwLength=ctypes.sizeof(_MemStatus))
            windll: Any = getattr(ctypes, "windll", None)
            if windll is not None and windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
                return int(st.ullAvailPhys) // (1024 * 1024)
        if hasattr(os, "sysconf"):
            pages = os.sysconf("SC_PHYS_PAGES")
            return int(os.sysconf("SC_PAGE_SIZE") * pages) // (1024 * 1024)
    except (OSError, ValueError, AttributeError):
        pass
    return 0


def _probe_local_target() -> TargetSpec:
    return TargetSpec(
        "local", "local", "local", vram_mb=_probe_local_vram_mb(), ram_mb=_probe_local_ram_mb()
    )


def _resolve_cli_repo_root(args: argparse.Namespace) -> Path:
    platform_arg = getattr(args, "platform", None)
    if platform_arg:
        return resolve_git_toplevel(Path(str(platform_arg)).resolve().parent)
    return resolve_git_toplevel(Path.cwd())


def _load_models_lock_for_cli(
    args: argparse.Namespace, *, repo_root: Path | None = None
) -> dict[str, ModelLockEntry]:
    raw = getattr(args, "models_lock", None)
    if raw is not None:
        path = Path(str(raw))
        if not path.is_file():
            raise FileNotFoundError(f"Models lockfile not found: {path}")
        return load_models_lock(path)
    cands = (Path("models.lock.json"), *((repo_root / "models.lock.json",) if repo_root else ()))
    for cand in cands:
        if cand.is_file():
            return load_models_lock(cand)
    return {}


def _open_local_store(
    cas_dir: str | None,
    backing_cas_dir: str | None = None,
    *,
    async_backing: bool = False,
) -> LocalStore:
    cfg = load_client_config()
    if (
        cas_dir is not None
        and Path(cas_dir).expanduser().resolve() != cfg.local_cas_dir.expanduser().resolve()
        and os.environ.get("WORK_ALLOW_EPHEMERAL_CAS", "") != "1"
    ):
        raise ValueError(
            f"Refusing non-default --cas-dir {cas_dir!r} (fragments shared cache). "
            f"Omit --cas-dir to share {cfg.local_cas_dir}, or set "
            "WORK_ALLOW_EPHEMERAL_CAS=1 inside containers/isolated tests."
        )
    cas_path = Path(cas_dir).expanduser() if cas_dir else cfg.local_cas_dir
    raw_backing = backing_cas_dir or os.environ.get("WORK_BACKING_CAS_DIR") or ""
    backing = Path(raw_backing).expanduser() if raw_backing.strip() else None
    backing_gcs = backing_gcs_from_env() if backing is not None else None
    max_local_bytes = parse_max_local_cas_bytes(os.environ.get("WORK_MAX_LOCAL_CAS_GB"))
    return LocalStore(
        cas_path,
        backing_dir=backing,
        backing_gcs=backing_gcs,
        identity_hex=cfg.identity_hex or "local",
        async_backing=async_backing,
        max_local_bytes=max_local_bytes,
    )


def _resolve_models_root(args: argparse.Namespace) -> Path | None:
    raw = (
        getattr(args, "models_root", None)
        or os.environ.get("MODELS_ROOT")
        or os.environ.get("POSE_INPUTS")
        or ""
    )
    return Path(str(raw)).expanduser() if str(raw).strip() else None


def _load_platform_for_cli(platform_arg: str | None) -> PlatformConfig:
    if platform_arg is not None:
        path = Path(platform_arg)
        if not path.is_file():
            raise FileNotFoundError(f"Platform config not found: {path}")
        return load_platform_config(path)
    for cand in (Path("platform.toml"), resolve_git_toplevel(Path.cwd()) / "platform.toml"):
        if cand.is_file():
            return load_platform_config(cand)
    return PlatformConfig(
        Path.cwd().name or "work",
        "default",
        envs={"default": EnvSpec("default", "", "")},
    )


def _resolve_exec_target_arg(args: argparse.Namespace) -> str:
    exec_target = str(getattr(args, "exec_target", "auto") or "auto").strip()
    local_flag = getattr(args, "local", None)
    if local_flag is True:
        if exec_target not in ("auto", "local"):
            raise ValueError(f"Cannot combine --local with --target {exec_target!r}")
        return "local"
    return exec_target


def _resolve_policy_arg(
    args: argparse.Namespace, platform: PlatformConfig
) -> RoutingPolicy:
    raw = args.policy
    if raw is None:
        return platform.default_policy
    if raw == "fastest":
        return "fastest"
    if raw == "cheapest":
        return "cheapest"
    raise ValueError(f"Invalid --policy {raw!r}; expected 'cheapest' or 'fastest'")


def _load_env_lock_for_cli(
    args: argparse.Namespace, *, repo_root: Path | None = None
) -> EnvLock | None:
    raw = getattr(args, "env_lock", None)
    if raw is not None:
        p = Path(str(raw))
        if not p.is_file():
            raise FileNotFoundError(f"Env lockfile not found: {p}")
        return load_env_lock(p)
    cands = (Path("env.lock.json"), *((repo_root / "env.lock.json",) if repo_root else ()))
    for cand in cands:
        if cand.is_file():
            return load_env_lock(cand)
    return None


def _make_gcs_cas_client(cr_target: CloudRunTargetSpec) -> GcsCasClient:
    return GcsCasClient(
        cr_target.bucket,
        cr_target.cas_prefix,
        telemetry_prefix=cr_target.telemetry_prefix,
        project=cr_target.project,
    )


def _make_deploy_transport() -> CloudRunDeployTransport:
    return GcloudRunDeployTransport()


def _make_cloudrun_executor(
    cr_target: CloudRunTargetSpec,
    platform: PlatformConfig,
    args: argparse.Namespace,
    *,
    local_store: LocalStore | None,
    stderr: TextIO,
) -> CloudRunPushExecutor:
    repo_root = _resolve_cli_repo_root(args)
    cfg = load_client_config()
    return CloudRunPushExecutor(
        cr_target,
        platform,
        env_lock=_load_env_lock_for_cli(args, repo_root=repo_root),
        models_lock=_load_models_lock_for_cli(args, repo_root=repo_root),
        repo_root=repo_root,
        identity_hex=cfg.identity_hex or "local",
        clean=bool(args.clean),
        dirty=True if args.dirty else (False if args.clean else None),
        budget_usd=Decimal(args.budget),
        local_store=local_store,
        stderr=stderr,
    )


def _make_auto_routing_executor(
    platform: PlatformConfig,
    args: argparse.Namespace,
    *,
    local_store: LocalStore,
    stderr: TextIO,
) -> AutoRoutingExecutor:
    repo_root = _resolve_cli_repo_root(args)
    cfg = load_client_config()
    return AutoRoutingExecutor(
        local_store,
        platform,
        local_target=_probe_local_target(),
        env_lock=_load_env_lock_for_cli(args, repo_root=repo_root),
        models_lock=_load_models_lock_for_cli(args, repo_root=repo_root),
        models_root=_resolve_models_root(args),
        repo_root=repo_root,
        identity_hex=cfg.identity_hex or "local",
        clean=bool(args.clean),
        dirty=True if args.dirty else (False if args.clean else None),
        explain_miss=bool(args.explain_miss),
        pdb_on_error=bool(args.pdb),
        budget_usd=Decimal(args.budget),
        policy=_resolve_policy_arg(args, platform),
        cloudrun_executor_factory=lambda cr_t: _make_cloudrun_executor(
            cr_t, platform, args, local_store=local_store, stderr=stderr
        ),
        stderr=stderr,
    )


def _make_plan_executor(
    exec_target: str,
    platform: PlatformConfig,
    args: argparse.Namespace,
    *,
    local_store: LocalStore,
    budget: Decimal,
    stderr: TextIO,
    pinned_env: str | None = None,
) -> DryRunPlanExecutor:
    repo_root = _resolve_cli_repo_root(args)
    cfg = load_client_config()
    return DryRunPlanExecutor(
        local_store,
        platform,
        exec_target=exec_target,
        local_target=_probe_local_target(),
        budget_usd=budget,
        env_lock=_load_env_lock_for_cli(args, repo_root=repo_root),
        models_lock=_load_models_lock_for_cli(args, repo_root=repo_root),
        models_root=_resolve_models_root(args),
        repo_root=repo_root,
        identity_hex=cfg.identity_hex or "local",
        clean=bool(args.clean),
        dirty=True if args.dirty else (False if args.clean else None),
        explain_miss=bool(args.explain_miss),
        pinned_env=pinned_env,
        policy=_resolve_policy_arg(args, platform),
        cloudrun_executor_factory=lambda cr_t: _make_cloudrun_executor(
            cr_t, platform, args, local_store=local_store, stderr=stderr
        ),
        stderr=stderr,
    )


def _build_plan_call_kwargs(
    args: argparse.Namespace, store: Store, target: Any
) -> dict[str, Any]:
    kw = _parse_call_kwargs(args, store, target, stage_local_paths=False)
    fn = target.fn if isinstance(target, Stage | Workflow) else target
    if not callable(fn):
        return kw
    sig = inspect.signature(fn)
    if not isinstance(target, Stage):
        hints = _safe_hints(fn)
        for name, param in sig.parameters.items():
            if name in kw or param.default is not inspect.Parameter.empty:
                continue
            if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                continue
            if name in hints and is_handle_type(hints[name]):
                kw[name] = unmaterialized_output(hints[name], slot_name=name)
    sig.bind(**kw)
    return kw


def render_lineage(target: str, store: Store, *, max_depth: int = 16) -> str:
    if target.startswith(("ref://", "cas://")):
        digest = _ref_from_uri(target, store)[0].digest
        short = f"{digest[:19]}..."
        label = f"{target} ({short})" if target.startswith("ref://") else short
    elif target.startswith("sha256:"):
        digest, label = target, target
    else:
        if not (p := Path(target)).is_file():
            raise FileNotFoundError(f"Lineage target not found: {target}")
        digest = sha256_file(p)
        label = f"{p.name} ({digest[:19]}...)"
    validate_digest(digest)
    lines, visited = [label], set[str]()

    def _walk(cur: str, indent: str, depth: int) -> None:
        if depth > max_depth or cur in visited or (rec := store.ac_find_by_output(cur)) is None:
            return
        visited.add(cur)
        params_s = ", ".join(f"{k}={v!r}" for k, v in sorted(rec.semantic_params.items()))
        tag = "-dirty" if rec.provenance.dirty else ""
        lines.append(f"{indent}+- produced_by: {rec.op}{tag} ({params_s})")
        for slot, inp in sorted(rec.inputs.items()):
            addr = str(inp.get("address", ""))
            lines.append(f"{indent}|   +- {slot}: {addr[:19]}...")
            if addr.startswith("sha256:"):
                _walk(addr, indent + "|   |   ", depth + 1)
        lines.append(
            f"{indent}+- runtime: env={rec.env_compat_key[:19]} "
            f"(node={rec.provenance.runner_node}, wall={rec.provenance.wall_s:.2f}s)"
        )

    _walk(digest, " ", 0)
    return "\n".join(lines)


def _cmd_run(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    if args.clean and args.dirty:
        raise ValueError("Cannot pass both --clean and --dirty")
    budget = Decimal(args.budget)
    if budget < _ZERO:
        raise ValueError(f"--budget must be >= 0.00, got {args.budget!r}")
    pull_spec = parse_pull_spec(getattr(args, "pull", None))
    exec_target = _resolve_exec_target_arg(args)
    platform = _load_platform_for_cli(getattr(args, "platform", None))
    target = _load_target_obj(args.spec)
    validate_static_pull_spec(target, pull_slots=pull_spec)

    # Defer local disk CAS staging until we know whether we are running locally or pushing to GCS.
    with _open_local_store(
        args.cas_dir, getattr(args, "backing_cas_dir", None), async_backing=True
    ) as store:
        kw = _parse_call_kwargs(
            args, store, target, stage_local_paths=(exec_target == "local")
        )
        if exec_target not in ("auto", "local"):
            cr_target = platform.target_for(exec_target)
            with _make_cloudrun_executor(
                cr_target, platform, args, local_store=store, stderr=stderr
            ) as cr_ex:
                outcome = cr_ex.execute_target(
                    _canonical_target_ref(args.spec, target),
                    target,
                    kw,
                    pull_slots=pull_spec,
                    budget_usd=budget,
                )
            tag = "HIT" if outcome.cached else f"execution={outcome.execution_name}"
            stdout.write(
                format_output_manifest(
                    outcome.run_id,
                    outcome.result.outputs,
                    header=f"OK ({cr_target.name}; {tag}; outputs={len(outcome.result.outputs)})",
                )
            )
            for slot, view in outcome.pulled_views:
                stdout.write(f"{slot} -> {view}\n")
            return 0

        repo_root = _resolve_cli_repo_root(args)
        if exec_target == "auto" and platform.targets:
            with _make_auto_routing_executor(
                platform, args, local_store=store, stderr=stderr
            ) as router:
                with use_executor(router):
                    result = target.run(**kw) if isinstance(target, Stage) else target(**kw)
                if args.clean and router.checked_stage_count == 0:
                    validate_clean_env(
                        platform,
                        None,
                        env_lock=_load_env_lock_for_cli(args, repo_root=repo_root),
                        repo_root=repo_root,
                        require_locked_revision=False,
                        identity_hex=store.identity_hex,
                        stderr=stderr,
                    )
                _emit_run_result(
                    result,
                    store,
                    stdout,
                    pull_spec=pull_spec,
                    target_label="auto",
                    router=router,
                )
            return 0

        env_lock = _load_env_lock_for_cli(args, repo_root=repo_root)
        ex = LocalInProcExecutor(
            store,
            dirty=True if args.dirty else (False if args.clean else None),
            clean=bool(args.clean),
            platform=platform,
            env_lock=env_lock,
            repo_root=repo_root,
            explain_miss=args.explain_miss,
            pdb_on_error=args.pdb,
            models_lock=_load_models_lock_for_cli(args, repo_root=repo_root),
            models_root=_resolve_models_root(args),
            stderr=stderr,
        )
        with use_executor(ex):
            result = target.run(**kw) if isinstance(target, Stage) else target(**kw)
        if args.clean and ex.prepared_stage_count == 0:
            validate_clean_env(
                platform,
                target.env if isinstance(target, Stage) else None,
                env_lock=env_lock,
                repo_root=repo_root,
                require_locked_revision=False,
                identity_hex=store.identity_hex,
                stderr=stderr,
            )
        _emit_run_result(
            result,
            store,
            stdout,
            pull_spec=pull_spec,
            target_label="local",
        )
    return 0


def _emit_run_result(
    result: Any,
    store: LocalStore,
    stdout: TextIO,
    *,
    pull_spec: PullSpec = None,
    target_label: str = "local",
    router: AutoRoutingExecutor | None = None,
) -> None:
    run_id = uuid.uuid4().hex
    handles = collect_output_handles(result)
    artifacts: list[tuple[OutputArtifact, File[Any] | Dir[Any]]] = []
    slot_targets: dict[str, str] = {}
    for slot, h in handles:
        if h.ref is not None:
            ref = h.ref
        else:
            ref = store.put_file(h.path) if isinstance(h, File) else store.put_dir(h.path)
        if ref.kind == "manifest" and (ref.payload_bytes is None or ref.file_count is None):
            if store.has_blob(ref.digest):
                art = enrich_output_artifact(OutputArtifact(slot, h.filename, ref), store.get_bytes)
            else:
                art = OutputArtifact(slot, h.filename, ref)
        else:
            art = OutputArtifact(slot, h.filename, ref)
        src_tgt = (
            router.ref_source_target(art.ref.digest)
            if (router is not None and h._local_path is None)
            else None
        )
        slot_targets[slot] = src_tgt or "local"
        artifacts.append((art, h))

    out_list = [art for art, _ in artifacts]
    store.record_run(
        run_id,
        build_run_manifest_record(
            run_id=run_id,
            target_name=target_label,
            outputs=out_list,
            slot_targets=slot_targets,
        ),
    )

    selected = resolve_pull_slots(
        [(art.slot, (art, h)) for art, h in artifacts],
        pull_slots=pull_spec,
    )
    if out_list:
        stdout.write(
            format_output_manifest(
                run_id,
                out_list,
                header=f"OK ({target_label}; outputs={len(out_list)})",
            )
        )
    else:
        stdout.write(f"OK ({target_label}; run_id={run_id}): {result!r}\n")

    if not selected:
        return

    if router is not None:
        router.ensure_handles_in_local_store([h for _, (_, h) in selected])
    for slot, (art, _) in selected:
        view = store.materialize_view(art.ref)
        stdout.write(f"{slot} -> {view}\n")


def _cmd_pull(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    run_id = validate_run_id(args.run_id)
    if args.all and args.slot:
        raise ValueError("Cannot combine --all with --slot")
    if not args.all and not args.slot:
        raise ValueError("work pull requires --slot <name> (repeatable/comma-separated) or --all")
    pull_spec: PullSpec = "all" if args.all else parse_pull_spec(args.slot)
    platform = _load_platform_for_cli(getattr(args, "platform", None))

    with _open_local_store(
        args.cas_dir, getattr(args, "backing_cas_dir", None), async_backing=False
    ) as store:
        local_rec = store.get_run(run_id)
        items: list[tuple[OutputArtifact, GcsCasClient | None]] = []
        cas_cache: dict[str, GcsCasClient] = {}
        adhoc_cas: dict[tuple[str, str, str | None], GcsCasClient] = {}

        def _cas_for_target(name: str) -> GcsCasClient:
            if name not in cas_cache:
                cas_cache[name] = _make_gcs_cas_client(platform.target_for(name))
            return cas_cache[name]

        def _cas_for_bucket(bucket: str, prefix: str, project: str | None) -> GcsCasClient:
            key = (bucket, prefix, project)
            if key not in adhoc_cas:
                adhoc_cas[key] = GcsCasClient(bucket, prefix, project=project)
            return adhoc_cas[key]

        try:
            if args.target:
                cr_target = platform.target_for(args.target)
                cas = _cas_for_target(cr_target.name)
                raw_res = cas.read_json(cas.run_object(run_id, "result.json"))
                if raw_res is not None:
                    run_res = RunResult.from_dict(raw_res)
                    if run_res.status != "succeeded":
                        raise RuntimeError(
                            f"Cloud Run run {run_id} did not succeed: {run_res.error}"
                        )
                    items = [(art, cas) for art in run_res.outputs]
                elif local_rec is not None and local_rec.get("target") == cr_target.name:
                    items = [
                        (OutputArtifact.from_dict(raw_o), cas)
                        for raw_o in local_rec.get("outputs", ())
                    ]
                else:
                    raise FileNotFoundError(
                        f"Run {run_id!r} result.json not found on target {cr_target.name!r}"
                    )
            else:
                if local_rec is None:
                    raise FileNotFoundError(
                        f"Run {run_id!r} not found in local CAS index; pass --target <name> to pull "
                        "from Cloud Run GCS"
                    )
                rec_target = str(local_rec.get("target", "local"))
                rec_bucket = str(local_rec.get("bucket", ""))
                rec_prefix = str(local_rec.get("cas_prefix", "staging/cas"))
                rec_project = str(local_rec.get("project", ""))
                rec_res_obj = str(local_rec.get("result_object", ""))
                if rec_target not in ("local", "auto") and not local_rec.get("cached") and rec_bucket:
                    if rec_target in platform.targets:
                        cas = _cas_for_target(rec_target)
                    else:
                        cas = _cas_for_bucket(rec_bucket, rec_prefix, rec_project or None)
                    obj_path = rec_res_obj or cas.run_object(run_id, "result.json")
                    raw_res = cas.read_json(obj_path)
                    if raw_res is None:
                        raise FileNotFoundError(
                            f"Run {run_id!r} result.json not found at gs://{rec_bucket}/{obj_path}"
                        )
                    run_res = RunResult.from_dict(raw_res)
                    if run_res.status != "succeeded":
                        raise RuntimeError(f"Run {run_id} did not succeed: {run_res.error}")
                    items = [(art, cas) for art in run_res.outputs]
                else:
                    for raw_o in local_rec.get("outputs", ()):
                        art = OutputArtifact.from_dict(raw_o)
                        slot_tgt = str(raw_o.get("target", rec_target))
                        if slot_tgt == "local":
                            items.append((art, None))
                        elif slot_tgt in platform.targets:
                            items.append((art, _cas_for_target(slot_tgt)))
                        elif rec_bucket:
                            items.append(
                                (
                                    art,
                                    _cas_for_bucket(rec_bucket, rec_prefix, rec_project or None),
                                )
                            )
                        else:
                            raise KeyError(
                                f"Unknown target {slot_tgt!r} for slot {art.slot!r}; pass --target"
                            )

            selected = resolve_pull_slots(
                [(art.slot, (art, src_cas)) for art, src_cas in items],
                pull_slots=pull_spec,
            )

            enriched: list[tuple[str, OutputArtifact, GcsCasClient | None]] = []
            for slot, (art, src_cas) in selected:
                if art.ref.kind == "manifest" and (
                    art.ref.payload_bytes is None or art.ref.file_count is None
                ):
                    getter = (
                        store.get_bytes
                        if store.has_blob(art.ref.digest)
                        else (src_cas.get_bytes if src_cas is not None else store.get_bytes)
                    )
                    art = enrich_output_artifact(art, getter)
                enriched.append((slot, art, src_cas))

            total_bytes = sum(art.ref.effective_payload_bytes for _, art, _ in enriched)
            total_files = sum(
                art.ref.file_count if art.ref.file_count is not None else 1
                for _, art, _ in enriched
            )
            stdout.write(
                f"Pulling {len(enriched)} slot(s) from {run_id} "
                f"({format_bytes(total_bytes)}, {total_files} file(s)) -> {store.cas_dir}\n"
            )

            export_dir = Path(args.export).resolve() if args.export else None
            if export_dir is not None:
                export_dir.mkdir(parents=True, exist_ok=True)
            for slot, art, src_cas in enriched:
                if src_cas is not None:
                    src_cas.download_to_local_store(art.ref, store)
                view = store.materialize_view(art.ref)
                stdout.write(f"{slot} -> {view}\n")
                if export_dir is not None:
                    dest = _entry_target(
                        export_dir, art.filename if art.ref.kind == "blob" else slot
                    )
                    stdout.write(f"Exported output -> {store.export_output(art.ref, dest)}\n")
        finally:
            for c in cas_cache.values():
                c.close()
            for c in adhoc_cas.values():
                c.close()
    return 0


def _format_pred_note(pred: StagePrediction | None) -> str:
    if pred is None:
        return ""
    vram_s = f"vram~{pred.peak_vram_mb}MB" if pred.peak_vram_mb is not None else "vram~n/a"
    rss_s = f"rss~{pred.peak_rss_mb}MB" if pred.peak_rss_mb is not None else "rss~n/a"
    return (
        f" [pred: ~{pred.wall_s:.2f}s, {vram_s}, {rss_s}, "
        f"n={pred.n_samples}/{pred.matched_by}]"
    )


def _format_cloud_target_summary(
    target_name: str,
    *,
    est_cost: Decimal | None,
    cost_usd_per_hour: Decimal,
    max_cost_usd: Decimal | None,
    task_timeout_s: int | None,
    is_lower_bound: bool = False,
) -> str:
    parts: list[str] = []
    if est_cost is not None:
        est_lbl = f"est >=${est_cost:.2f}" if is_lower_bound else f"est ~${est_cost:.2f}"
        parts.append(est_lbl)
        parts.append(f"${cost_usd_per_hour}/hr")
        if max_cost_usd is not None:
            parts.append(f"max <=${max_cost_usd:.2f}")
    else:
        parts.append("est UNKNOWN")
        if max_cost_usd is not None:
            parts.append(f"max <=${max_cost_usd:.2f}")
        parts.append(f"${cost_usd_per_hour}/hr")
    if task_timeout_s is not None:
        parts.append(f"timeout<={task_timeout_s}s")
    return f"{target_name} ({'; '.join(parts)})"


def _emit_planned_entry(
    entry: PlannedStageEntry,
    *,
    indent: str,
    local_has_backing: bool,
    stdout: TextIO,
) -> None:
    pred_note = "" if entry.cached else _format_pred_note(entry.prediction)
    if entry.blocked_error is not None:
        res_s = (
            f"vram>={entry.resources.min_vram_mb}MB ram>={entry.resources.min_ram_mb}MB"
            if entry.resources is not None
            else "dynamic resources"
        )
        stdout.write(
            f"{indent}{entry.op:<32} {'BLOCKED':<34} "
            f"{res_s} -> UNAVAILABLE ({entry.blocked_error}){pred_note}\n"
        )
        for reason in entry.miss_reasons:
            stdout.write(f"{indent}  miss: {reason}\n")
        return
    if entry.resources is None:
        stdout.write(
            f"{indent}{entry.op:<32} {'MISS':<34} "
            f"dynamic resources -> auto (resolved at stage.run){pred_note}\n"
        )
        return
    link = DEFAULT_LINK_PROFILES[
        "cloud_same_region"
        if (entry.target_tier == "cloud" or local_has_backing)
        else "local"
    ]
    cache_note = _format_plan_cache_note(entry.cache_record, entry.cost_usd_per_hour, link)
    if entry.target_tier is None:
        tgt = entry.target_node
    elif entry.target_tier == "cloud":
        tgt = (
            f"{entry.target_node} ($0.00)"
            if entry.cached
            else _format_cloud_target_summary(
                entry.target_node,
                est_cost=entry.estimated_cost_usd,
                cost_usd_per_hour=entry.cost_usd_per_hour,
                max_cost_usd=entry.max_cost_usd,
                task_timeout_s=entry.task_timeout_s,
            )
        )
    else:
        if entry.cached:
            tgt = f"{entry.target_node} ($0.00)"
        elif entry.estimated_cost_usd is not None:
            tgt = f"{entry.target_node} (${entry.estimated_cost_usd:.2f})"
        else:
            tgt = f"{entry.target_node} (UNKNOWN)"
    xfer_note = ""
    if not entry.cached:
        has_time = entry.transfer_wall_s is not None and entry.transfer_wall_s >= 0.1
        has_usd = (
            entry.transfer_cost_usd is not None
            and entry.transfer_cost_usd >= Decimal("0.01")
        )
        has_unknown = entry.transfer_wall_s is None or entry.transfer_cost_usd is None
        if has_time or has_usd or has_unknown:
            xs = (
                f"+{entry.transfer_wall_s:.1f}s"
                if entry.transfer_wall_s is not None
                else "UNKNOWN"
            )
            xu = (
                f"${entry.transfer_cost_usd:.2f}"
                if entry.transfer_cost_usd is not None
                else "UNKNOWN"
            )
            xfer_note = f" [xfer: {xs}/{xu}]"
    stdout.write(
        f"{indent}{entry.op:<32} {cache_note:<34} "
        f"vram>={entry.resources.min_vram_mb}MB ram>={entry.resources.min_ram_mb}MB "
        f"-> {tgt}{pred_note}{xfer_note}\n"
    )
    for reason in entry.miss_reasons:
        stdout.write(f"{indent}  miss: {reason}\n")
    for dq in entry.disqualified_reasons:
        stdout.write(f"{indent}  disqualified: {dq}\n")


def _cmd_plan(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    if args.clean and args.dirty:
        raise ValueError("Cannot pass both --clean and --dirty")
    budget = Decimal(args.budget)
    if budget < _ZERO:
        raise ValueError(f"--budget must be >= 0.00, got {args.budget!r}")
    exec_target = _resolve_exec_target_arg(args)
    platform = _load_platform_for_cli(getattr(args, "platform", None))
    policy = _resolve_policy_arg(args, platform)
    target = _load_target_obj(args.spec)
    policy_desc = (
        "fastest within budget"
        if policy == "fastest"
        else "cheapest (local > cheapest declared cloudrun target)"
    )
    stdout.write(
        f"Dry-Run Preview (stateless; budget cap: ${budget:.2f}; policy: {policy_desc}):\n"
    )
    with _open_local_store(args.cas_dir, args.backing_cas_dir) as store:
        plan_kw = _build_plan_call_kwargs(args, store, target)

        if not isinstance(target, Stage):
            wf_name = target.name if isinstance(target, Workflow) else str(args.spec)
            if exec_target not in ("auto", "local"):
                cr_target = platform.target_for(exec_target)
                env_spec = platform.env_for(None)
                if cr_target.egress != env_spec.egress:
                    raise NoQualifiedTargetError(
                        f"Target {cr_target.name!r} egress={cr_target.egress!r} "
                        f"does not match env {env_spec.name!r} egress={env_spec.egress!r}"
                    )
                with _make_plan_executor(
                    exec_target,
                    platform,
                    args,
                    local_store=store,
                    budget=budget,
                    stderr=stderr,
                    pinned_env=env_spec.name,
                ) as planner:
                    planner.trace(target, plan_kw)
                    for entry in planner.entries:
                        if entry.blocked_error is not None:
                            raise entry.blocked_error
                    wf_est = estimate_pinned_workflow_cost(
                        cr_target, planner.entries, planner.traced_complete
                    )
                    est = wf_est.cost_usd
                    wf_pred_note = ""
                    if est is not None and wf_est.total_wall_s is not None:
                        v_s = (
                            f"vram~{wf_est.max_vram_mb}MB"
                            if wf_est.max_vram_mb is not None
                            else "vram~n/a"
                        )
                        r_s = (
                            f"rss~{wf_est.max_rss_mb}MB"
                            if wf_est.max_rss_mb is not None
                            else "rss~n/a"
                        )
                        partial_s = "+" if wf_est.is_lower_bound else ""
                        wf_pred_note = (
                            f" [pred: ~{wf_est.total_wall_s:.2f}s{partial_s}, {v_s}, {r_s}]"
                        )
                    wf_timeout: int | None = None
                    if budget > _ZERO and (est is None or est <= budget):
                        try:
                            wf_timeout = compute_task_timeout_s(cr_target, budget)
                        except BudgetExceededError:
                            wf_timeout = None
                    wf_max_cost = (
                        compute_max_cost_usd(cr_target, budget, wf_timeout)
                        if wf_timeout is not None
                        else None
                    )
                    wf_hdr = _format_cloud_target_summary(
                        cr_target.name,
                        est_cost=est,
                        cost_usd_per_hour=cr_target.cost_usd_per_hour,
                        max_cost_usd=wf_max_cost,
                        task_timeout_s=wf_timeout,
                        is_lower_bound=wf_est.is_lower_bound,
                    )
                    stdout.write(
                        f"  workflow {wf_name} (dynamic DAG) -> {wf_hdr}{wf_pred_note}\n"
                    )
                    for entry in planner.entries:
                        _emit_planned_entry(
                            entry,
                            indent="    ",
                            local_has_backing=(store.backing_dir is not None),
                            stdout=stdout,
                        )
                    if not planner.traced_complete:
                        stdout.write(
                            "    ... (dynamic branch depends on uncached stage output)\n"
                        )
                    if budget <= _ZERO or (est is not None and est > budget):
                        cost_s = f"${est:.2f}" if est is not None else "UNKNOWN"
                        raise BudgetExceededError(
                            f"Target {cr_target.name!r} estimated cost {cost_s} "
                            f"exceeds budget ${budget:.2f}"
                        )
                    compute_task_timeout_s(cr_target, budget)
                    return 0

            with _make_plan_executor(
                exec_target, platform, args, local_store=store, budget=budget, stderr=stderr
            ) as planner:
                planner.trace(target, plan_kw)
                if exec_target == "auto" and platform.targets:
                    opt = optimize_workflow_plan(
                        planner.traced_nodes,
                        planner.entries,
                        platform=platform,
                        candidates=planner.candidates,
                        policy=policy,
                        budget_usd=budget,
                        traced_complete=planner.traced_complete,
                        io_reader=store,
                    )
                    cand_names = ", ".join(c.node for c in planner.candidates)
                    tot_parts: list[str] = []
                    if opt.total_wall_s is not None:
                        tot_parts.append(f"~{opt.total_wall_s:.1f}s")
                    if opt.total_cost_usd is not None:
                        tot_parts.append(f"~${opt.total_cost_usd:.2f}")
                    tot_s = f"; total {', '.join(tot_parts)}" if tot_parts else ""
                    stdout.write(
                        f"  workflow {wf_name} (auto per-stage routing; "
                        f"candidates: {cand_names}{tot_s}):\n"
                    )
                    batch_num = 0
                    for batch in opt.batches:
                        if batch.kind == "cloud_batch" and len(batch.node_indices) > 1:
                            batch_num += 1
                            ov = batch.container_overhead
                            b_parts = [f"{len(batch.node_indices)} stages coalesced"]
                            if (
                                ov.hydrate_bytes > 0
                                or ov.cold_start_s > 0.0
                                or ov.unoverlapped_mirror_s > 0.0
                            ):
                                b_parts.append(
                                    f"io/cold ~{ov.total_overhead_s:.1f}s/${ov.overhead_usd:.2f} "
                                    f"(hydrate {format_bytes(ov.hydrate_bytes)})"
                                )
                            if batch.total_wall_s is not None and batch.total_cost_usd is not None:
                                b_parts.append(
                                    f"est ~{batch.total_wall_s:.1f}s/${batch.total_cost_usd:.2f}"
                                )
                            if (
                                batch.coalesced_saved_s >= 0.1
                                or batch.coalesced_saved_usd >= Decimal("0.01")
                            ):
                                b_parts.append(
                                    f"saves ~{batch.coalesced_saved_s:.1f}s/"
                                    f"${batch.coalesced_saved_usd:.2f} vs split"
                                )
                            stdout.write(
                                f"    [batch #{batch_num}: {batch.target_node} — "
                                f"{'; '.join(b_parts)}]\n"
                            )
                            for n_idx in batch.node_indices:
                                _emit_planned_entry(
                                    opt.entries[n_idx],
                                    indent="      ",
                                    local_has_backing=(store.backing_dir is not None),
                                    stdout=stdout,
                                )
                        else:
                            for n_idx in batch.node_indices:
                                _emit_planned_entry(
                                    opt.entries[n_idx],
                                    indent="    ",
                                    local_has_backing=(store.backing_dir is not None),
                                    stdout=stdout,
                                )
                    if not planner.traced_complete:
                        stdout.write(
                            "    ... (dynamic branch depends on uncached stage output)\n"
                        )
                    if opt.blocked_error is not None:
                        raise opt.blocked_error
                    return 0
                if any(
                    e.blocked_error is not None or e.target_tier is None for e in planner.entries
                ):
                    stdout.write(f"  workflow {wf_name} (dynamic DAG):\n")
                else:
                    stdout.write(f"  workflow {wf_name} (dynamic DAG) -> local ($0.00)\n")
                wf_failed: BudgetExceededError | NoQualifiedTargetError | None = None
                for entry in planner.entries:
                    if wf_failed is None and entry.blocked_error is not None:
                        wf_failed = entry.blocked_error
                    _emit_planned_entry(
                        entry,
                        indent="    ",
                        local_has_backing=(store.backing_dir is not None),
                        stdout=stdout,
                    )
                if not planner.traced_complete:
                    stdout.write("    ... (dynamic branch depends on uncached stage output)\n")
                if wf_failed is not None:
                    raise wf_failed
                return 0

        with _make_plan_executor(
            exec_target, platform, args, local_store=store, budget=budget, stderr=stderr
        ) as planner:
            planner.trace(target, plan_kw)
            for entry in planner.entries:
                _emit_planned_entry(
                    entry,
                    indent="  ",
                    local_has_backing=(store.backing_dir is not None),
                    stdout=stdout,
                )
                if entry.blocked_error is not None:
                    raise entry.blocked_error
        return 0


def _cmd_exec_spec(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    cfg = resolve_exec_spec_config(
        spec_path=args.spec_path,
        cas_dir=args.cas_dir,
        backing_cas_dir=args.backing_cas_dir,
        app_src=args.app_src,
        scratch_src=args.scratch_src,
        models_lock=args.models_lock,
        models_root=args.models_root,
    )
    prepare_container_environment(check_cuda=False)
    res = execute_run_spec(
        cfg.spec_path,
        cas_dir=cfg.cas_dir,
        backing_dir=cfg.backing_dir,
        app_src=cfg.app_src,
        scratch_src=cfg.scratch_src,
        models_lock_path=(cfg.models_lock if cfg.models_lock_explicit else None),
        models_root=cfg.models_root,
        pre_exec_hook=(verify_cuda_available if cfg.require_cuda else None),
        stderr=stderr,
    )
    stdout.write(
        f"EXEC-SPEC OK run_id={res.run_id} outputs={len(res.outputs)}\n"
    )
    return 0


def _format_plan_cache_note(
    rec: ActionRecord | None, cost_usd_per_hour: Decimal, link: LinkProfile
) -> str:
    if rec is None:
        return "MISS"
    est = StageEstimate.from_action_record(rec, cost_usd_per_hour=cost_usd_per_hour)
    dec = decide_fetch_vs_recompute(est, link)
    if rec.provenance.wall_s > 0.0 and dec.action == "recompute":
        return f"RECOMPUTE ({dec.reason})"
    action_label = "fetch" if (rec.provenance.wall_s <= 0.0 and dec.chosen_usd == 0) else dec.action
    return (
        f"HIT (saved {rec.provenance.wall_s:.2f}s from {rec.provenance.runner_node}; "
        f"{dec.reason} -> {action_label})"
    )


def _cmd_cache_explain(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    op = args.stage
    if (":" in op or "." in op) and isinstance(obj := _load_target_obj(op), Stage):
        op = obj.op
        if not (hist := store.ac_get_history(op, limit=1)):
            stdout.write(f"No cached ActionKey history for {op}\n")
            return 0
        cd, cf = stage_code_digest(
            obj.fn, data_files=obj.data_files, dynamic_modules=obj.dynamic_modules
        )
        diffs = explain_key_diff(
            hist[0][1], {**hist[0][1], "stage_code_digest": cd, "code_files": cf}
        )
        stdout.write(
            "".join(f"{op}: {d}\n" for d in diffs)
            or f"{op}: UP-TO-DATE (no code changes since {hist[0][0][:19]})\n"
        )
        return 0
    if len(hist := store.ac_get_history(op, limit=2)) < 2:
        msg = (
            f"{op}: 1 recorded entry ({hist[0][0]})"
            if hist else f"No cached ActionKey history for {op}"
        )
        stdout.write(msg + "\n")
        return 0
    diffs = explain_key_diff(hist[1][1], hist[0][1])
    stdout.write(
        "".join(f"{op}: {d}\n" for d in diffs)
        or f"{op}: latest two entries have identical components\n"
    )
    return 0


def _resolve_cache_gcs_targets(
    raw_target: str, platform: PlatformConfig
) -> list[CloudRunTargetSpec]:
    t_name = raw_target.strip()
    if t_name == "all" and "all" not in platform.targets:
        if not platform.targets:
            raise KeyError("No targets declared in platform.toml for --target all")
        out: list[CloudRunTargetSpec] = []
        seen_buckets: set[tuple[str, str]] = set()
        for key in sorted(platform.targets):
            spec = platform.targets[key]
            bkey = (spec.bucket, spec.cas_prefix)
            if bkey not in seen_buckets:
                seen_buckets.add(bkey)
                out.append(spec)
        return out
    return [platform.target_for(t_name)]


def _cmd_cache_stat(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    raw_target = (getattr(args, "target", None) or "").strip()
    if raw_target and raw_target != "local":
        platform = _load_platform_for_cli(getattr(args, "platform", None))
        targets = _resolve_cache_gcs_targets(raw_target, platform)
        reports = []
        for cr_t in targets:
            with _make_gcs_cas_client(cr_t) as cas:
                reports.append(gcs_cache_stat(cas, target_name=cr_t.name))
        if args.as_json:
            payload: Any = (
                [r.to_dict() for r in reports] if raw_target == "all" else reports[0].to_dict()
            )
            stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        else:
            stdout.write("\n".join(format_gcs_cache_stat(r).rstrip("\n") for r in reports) + "\n")
        return 0

    with _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None)) as store:
        report = cache_stat(store)
    if args.as_json:
        stdout.write(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n")
    else:
        stdout.write(format_cache_stat(report))
    return 0


def _cmd_cache_gc(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    unused_ms = (
        parse_duration_ms(args.unused_for) if args.unused_for is not None else None
    )
    max_bytes = (
        parse_size_bytes(args.max_size) if args.max_size is not None else None
    )
    if unused_ms is None and max_bytes is None:
        raise ValueError(
            "work cache gc requires --unused-for <dur> (e.g. 7d, 48h) "
            "and/or --max-size <size> (e.g. 20G)"
        )
    raw_target = (getattr(args, "target", None) or "").strip()
    if raw_target and raw_target != "local":
        platform = _load_platform_for_cli(getattr(args, "platform", None))
        targets = _resolve_cache_gcs_targets(raw_target, platform)
        chunks: list[str] = []
        for cr_t in targets:
            with _make_gcs_cas_client(cr_t) as cas:
                g_plan = plan_gcs_gc(
                    cas,
                    target_name=cr_t.name,
                    unused_for_ms=unused_ms,
                    max_size_bytes=max_bytes,
                )
                if args.apply:
                    g_res = apply_gcs_gc(cas, g_plan)
                    chunks.append(format_gcs_gc_report(g_plan, result=g_res).rstrip("\n"))
                else:
                    chunks.append(format_gcs_gc_report(g_plan).rstrip("\n"))
        stdout.write("\n\n".join(chunks) + "\n")
        return 0

    with _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None)) as store:
        plan = plan_gc(store, unused_for_ms=unused_ms, max_size_bytes=max_bytes)
        if args.apply:
            result = apply_gc(store, plan)
            stdout.write(format_gc_report(plan, result=result))
        else:
            stdout.write(format_gc_report(plan))
    return 0


def _cmd_debug(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    if (inv := store.get_invocation(args.job)) is None:
        raise KeyError(f"No recorded invocation for job {args.job!r}")
    if args.in_container:
        mount = shlex.quote(f"{Path.cwd().as_posix()}:/app/src")
        pdb_flag = " --pdb" if args.pdb else ""
        stdout.write(
            f"docker run -it --rm -v {mount} {shlex.quote(args.image or 'work-env:latest')} "
            f"python -I -m work debug --job {shlex.quote(args.job)}{pdb_flag}\n"
        )
        return 0
    stdout.write(json.dumps(inv, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_lineage(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    stdout.write(render_lineage(args.target, store) + "\n")
    return 0


def _cmd_asset(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    if args.asset_cmd == "put":
        if not args.ref_uri.startswith("ref://"):
            raise ValueError(f"Destination must be an explicit ref:// URI, got {args.ref_uri!r}")
        src = Path(args.source)
        ref = (
            store.put_dir(src)
            if src.is_dir() else store.put_file(src, media_type=args.media_type)
        )
        store.ref_put(args.ref_uri, ref.digest, media_type=ref.media_type)
        stdout.write(f"Registered {args.ref_uri} -> {ref.digest} ({ref.size_bytes} bytes)\n")
        return 0
    if args.asset_cmd == "get":
        ref, _ = _ref_from_uri(args.uri, store)
        stdout.write(f"Copied {args.uri} -> {store.export_output(ref, Path(args.dest))}\n")
        return 0
    if args.asset_cmd == "ls":
        for item in store.ref_ls(args.prefix or ""):
            stdout.write(f"ref://{item['uri']}\t{item['digest']}\n")
        return 0
    removed = store.ref_rm(args.ref_uri)
    stdout.write(f"{'Removed' if removed else 'Not found'}: {args.ref_uri}\n")
    return 0 if removed else 1


def _cmd_env_lock(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    spec = load_platform_config(Path(args.platform)).env_for(args.env_name)
    lock_path = Path(args.lock)
    existing = load_env_lock(lock_path).get(spec.name)
    for path in args.lockfile or ([args.uv_lock] if args.uv_lock else []):
        rel = Path(path).resolve().relative_to(_resolve_cli_repo_root(args)).as_posix()
        if not rel.endswith(".lock") and rel not in spec.lockfiles:
            raise ValueError(f"Declare {rel!r} in [envs.{spec.name}].lockfiles before locking")
    if args.lockfile:
        uv_hash = hash_lockfiles([Path(p) for p in args.lockfile], spec.uv_lock_group)
    elif args.uv_lock:
        uv_hash = hash_uv_lock_slice(Path(args.uv_lock), spec.uv_lock_group)
    elif existing is not None and existing.uv_lock_slice_hash:
        uv_hash = existing.uv_lock_slice_hash
    else:
        uv_hash = hash_uv_lock_slice(None, spec.uv_lock_group)

    if args.image_ref:
        img_ref = (
            args.image_ref
            if "@" in args.image_ref
            else f"{args.image_ref}@{args.digest}"
        )
    elif existing is not None and existing.image_ref:
        img_ref = f"{existing.image_ref.split('@', 1)[0]}@{args.digest}"
    elif spec.image:
        img_ref = f"{spec.image.split('@', 1)[0]}@{args.digest}"
    else:
        img_ref = ""

    entry = write_env_lock(
        lock_path, spec.name, image_digest=args.digest, image_revision=args.revision or "",
        base_abi=spec.base_abi, uv_lock_slice_hash=uv_hash, cache_epoch=spec.cache_epoch,
        image_ref=img_ref,
    ).envs[spec.name]
    stdout.write(
        f"Locked env {spec.name} in {args.lock}: "
        f"digest={entry.image_digest} compat={entry.env_compat_key[:19]}...\n"
    )
    return 0


def _cmd_models_sync(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    for name, path in sorted(
        sync_models(Path(args.lock), Path(args.dest), names=args.names or None).items()
    ):
        stdout.write(f"Verified model {name} -> {path}\n")
    return 0


def _cmd_history(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    limit = int(args.limit)
    if limit < 1:
        raise ValueError(f"--limit must be >= 1, got {args.limit!r}")
    with _open_local_store(args.cas_dir, args.backing_cas_dir) as store:
        sync_notes: list[str] = []
        sync_targets: list[str] = list(args.sync_target)
        if sync_targets:
            platform = _load_platform_for_cli(args.platform)
            resolved_targets: list[CloudRunTargetSpec] = []
            seen: set[str] = set()
            for raw_t in sync_targets:
                t_name = raw_t.strip()
                if t_name == "all" and "all" not in platform.targets:
                    if not platform.targets:
                        raise KeyError("No targets declared in platform.toml for --sync-target all")
                    for key in sorted(platform.targets):
                        if key not in seen:
                            seen.add(key)
                            resolved_targets.append(platform.targets[key])
                else:
                    spec = platform.target_for(t_name)
                    if spec.name not in seen:
                        seen.add(spec.name)
                        resolved_targets.append(spec)
            for cr_t in resolved_targets:
                with _make_gcs_cas_client(cr_t) as cas:
                    n_ins = sync_telemetry_from_target(cas, store)
                sync_notes.append(f"Synced {n_ins} stage run(s) from {cr_t.name}")
        rows = store.query_stage_runs(
            op_substr=args.op,
            runner_node=args.node,
            status=args.status,
            limit=limit,
        )
    if args.as_json:
        stdout.write(json.dumps([r.to_dict() for r in rows], indent=2, sort_keys=True) + "\n")
        return 0
    for note in sync_notes:
        stdout.write(f"{note}\n")
    if not rows:
        stdout.write("No stage runs recorded.\n")
        return 0
    for r in rows:
        ts_str = (
            datetime.fromtimestamp(r.ts_ms / 1000.0, tz=UTC).strftime("%Y-%m-%d %H:%M:%S")
            if r.ts_ms > 0
            else "-"
        )
        gpu_s = r.gpu_model or "-"
        vram_s = f"{r.peak_vram_mb:5d}MB" if r.peak_vram_mb is not None else "    -  "
        rss_s = f"{r.peak_rss_mb:5d}MB" if r.peak_rss_mb is not None else "    -  "
        err_s = f"  err={r.error_type}: {r.error_message}" if r.status == "error" else ""
        stdout.write(
            f"{ts_str}  {r.status:<6}  {r.runner_node:<18}  {r.wall_s:7.2f}s  "
            f"${r.cost_usd:6.2f}  vram={vram_s}  rss={rss_s}  "
            f"{gpu_s:<20}  {r.op}  run={r.run_id}:{r.seq}{err_s}\n"
        )
    return 0


def _cmd_deploy(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    platform = _load_platform_for_cli(getattr(args, "platform", None))
    repo_root = _resolve_cli_repo_root(args)
    env_lock = _load_env_lock_for_cli(args, repo_root=repo_root)
    if env_lock is None:
        raise FileNotFoundError(
            "env.lock.json not found; run `work env lock` or pass --env-lock"
        )
    if args.target:
        targets = [platform.target_for(args.target)]
    else:
        if not platform.targets:
            raise ValueError("No Cloud Run targets declared in platform.toml")
        targets = [platform.targets[k] for k in sorted(platform.targets)]

    transport = None if args.dry_run else _make_deploy_transport()
    for cr_target in targets:
        res = reconcile_cloudrun_job(
            cr_target,
            platform,
            env_lock,
            env_name=args.env_name,
            transport=transport,
            dry_run=bool(args.dry_run),
            apply_lifecycle=bool(args.apply_lifecycle),
            staging_ttl_days=int(args.staging_ttl_days),
            use_cache=False,
            stderr=stderr,
        )
        stdout.write(
            f"{res.action.upper()} {res.target_name} job={res.job} hash={res.spec_hash}\n"
        )
        if res.command:
            stdout.write("  " + " ".join(shlex.quote(tok) for tok in res.command) + "\n")
        if res.lifecycle_applied:
            stdout.write(f"LIFECYCLE gs://{cr_target.bucket}\n")
        elif args.dry_run and res.lifecycle_policy is not None:
            stdout.write(
                f"LIFECYCLE (dry-run) gs://{cr_target.bucket}:\n"
                + json.dumps(res.lifecycle_policy, indent=2, sort_keys=True)
                + "\n"
            )
    return 0


def _cmd_smoke(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    if args.clean and args.dirty:
        raise ValueError("Cannot pass both --clean and --dirty")
    t0 = time.monotonic()
    raw_target = (getattr(args, "exec_target", None) or "").strip()
    if args.local and raw_target and raw_target != "local":
        raise ValueError(f"Cannot combine --local with --target {raw_target!r}")
    exec_target = "local" if (args.local or not raw_target) else raw_target
    if exec_target == "auto":
        raise ValueError(
            "work smoke requires an explicit Cloud Run --target <name> or local execution"
        )

    if exec_target != "local":
        if args.spec:
            raise ValueError(
                "work smoke --target <cloudrun> runs the built-in container self-test "
                "and does not accept a positional spec"
            )
        budget = Decimal(args.budget)
        if budget <= _ZERO:
            raise BudgetExceededError(
                f"Cloud Run smoke target {exec_target!r} requires --budget > 0.00 (got ${budget})"
            )
        platform = _load_platform_for_cli(getattr(args, "platform", None))
        cr_target = platform.target_for(exec_target)
        with _open_local_store(
            args.cas_dir, getattr(args, "backing_cas_dir", None), async_backing=False
        ) as store:
            with _make_cloudrun_executor(
                cr_target, platform, args, local_store=store, stderr=stderr
            ) as cr_ex:
                outcome, report = run_cloudrun_smoke(cr_ex, budget_usd=budget)
        cuda_info = report.get("cuda") or {}
        cuda_tag = (
            f"cuda={cuda_info.get('device_name', 'ok')}({cuda_info.get('total_vram_mb')}MiB)"
            if cuda_info.get("checked")
            else "cuda=cpu-only"
        )
        scratch_gb = (report.get("scratch") or {}).get("free_gb", "?")
        stdout.write(
            f"SMOKE PASS {cr_target.name} (execution={outcome.execution_name}; "
            f"timeout={outcome.task_timeout_s}s; {cuda_tag}; scratch_free={scratch_gb}GiB) "
            f"in {time.monotonic() - t0:.2f}s\n"
        )
        return 0

    if not args.spec:
        raise ValueError(
            "work smoke requires a stage/workflow spec unless --target <cloudrun> is specified"
        )
    platform = _load_platform_for_cli(getattr(args, "platform", None))
    repo_root = _resolve_cli_repo_root(args)
    env_lock = _load_env_lock_for_cli(args, repo_root=repo_root)
    with _open_local_store(
        args.cas_dir, getattr(args, "backing_cas_dir", None), async_backing=False
    ) as store:
        target = _load_target_obj(args.spec)
        kw = _parse_call_kwargs(args, store, target)
        ex = LocalInProcExecutor(
            store,
            dirty=True if args.dirty else (False if args.clean else None),
            clean=bool(args.clean),
            platform=platform,
            env_lock=env_lock,
            repo_root=repo_root,
            models_lock=_load_models_lock_for_cli(args, repo_root=repo_root),
            models_root=_resolve_models_root(args),
            stderr=stderr,
        )
        with use_executor(ex):
            result = target.run(**kw) if isinstance(target, Stage) else target(**kw)
        if args.clean and ex.prepared_stage_count == 0:
            validate_clean_env(
                platform,
                target.env if isinstance(target, Stage) else None,
                env_lock=env_lock,
                repo_root=repo_root,
                require_locked_revision=False,
                identity_hex=store.identity_hex,
                stderr=stderr,
            )
        for _, h in collect_output_handles(result):
            if h.ref is not None and not store.has_blob(h.ref.digest):
                raise RuntimeError(f"Smoke output missing from CAS: {h.ref.digest}")
    stdout.write(f"SMOKE PASS {args.spec} in {time.monotonic() - t0:.2f}s\n")
    return 0


def _add_sub(
    sub: Any, name: str, func: _CmdHandler, parents: Sequence[argparse.ArgumentParser] = ()
) -> argparse.ArgumentParser:
    p: argparse.ArgumentParser = sub.add_parser(name, parents=list(parents))
    p.set_defaults(func=func)
    return p


def _flags(p: argparse.ArgumentParser, *names: str) -> None:
    for n in names:
        p.add_argument(n, action="store_true", default=False)


def _opts(p: argparse.ArgumentParser, *items: tuple[str, str | None]) -> None:
    for name, default in items:
        p.add_argument(name, default=default)


def build_parser() -> argparse.ArgumentParser:
    cas_p, io_p, mode_p = (argparse.ArgumentParser(add_help=False) for _ in range(3))
    cas_p.add_argument("--cas-dir", default=None, help=argparse.SUPPRESS)
    cas_p.add_argument("--backing-cas-dir", default=None)
    for n in ("--input", "--param"):
        io_p.add_argument(n, action="append", default=[])
    mode_p.add_argument("--target", dest="exec_target", default="auto")
    mode_p.add_argument("--local", action="store_true", default=False)
    mode_p.add_argument("--policy", choices=("cheapest", "fastest"), default=None)
    _flags(mode_p, "--dirty", "--clean", "--explain-miss")
    _opts(
        mode_p,
        ("--budget", "0.00"),
        ("--platform", None),
        ("--env-lock", None),
        ("--models-lock", None),
        ("--models-root", None),
    )

    parser = argparse.ArgumentParser(prog="work", description="Typed workflow & Action Cache CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = _add_sub(sub, "run", _cmd_run, [cas_p, io_p, mode_p])
    p_run.add_argument("spec")
    _flags(p_run, "--pdb")
    p_run.add_argument("--pull", action="append", default=None)

    p_pull = _add_sub(sub, "pull", _cmd_pull, [cas_p])
    p_pull.add_argument("run_id")
    p_pull.add_argument("--slot", action="append", default=None)
    _flags(p_pull, "--all")
    _opts(p_pull, ("--export", None), ("--target", None), ("--platform", None))

    _add_sub(sub, "plan", _cmd_plan, [cas_p, io_p, mode_p]).add_argument("spec")

    p_exec = _add_sub(sub, "exec-spec", _cmd_exec_spec, [cas_p])
    p_exec.add_argument("spec_path", nargs="?", default=None)
    _opts(
        p_exec,
        ("--app-src", None),
        ("--scratch-src", None),
        ("--models-lock", None),
        ("--models-root", None),
    )

    c_sub = sub.add_parser("cache").add_subparsers(dest="cache_cmd", required=True)
    _add_sub(c_sub, "explain", _cmd_cache_explain, [cas_p]).add_argument("stage")
    p_cstat = _add_sub(c_sub, "stat", _cmd_cache_stat, [cas_p])
    p_cstat.add_argument("--json", dest="as_json", action="store_true", default=False)
    _opts(p_cstat, ("--target", None), ("--platform", None))
    p_cgc = _add_sub(c_sub, "gc", _cmd_cache_gc, [cas_p])
    _opts(
        p_cgc,
        ("--unused-for", None),
        ("--max-size", None),
        ("--target", None),
        ("--platform", None),
    )
    _flags(p_cgc, "--apply")

    p_dbg = _add_sub(sub, "debug", _cmd_debug, [cas_p])
    p_dbg.add_argument("--job", required=True)
    _flags(p_dbg, "--in-container", "--pdb")
    _opts(p_dbg, ("--image", None))

    _add_sub(sub, "lineage", _cmd_lineage, [cas_p]).add_argument("target")

    a_sub = sub.add_parser("asset").add_subparsers(dest="asset_cmd", required=True)
    p_aput = _add_sub(a_sub, "put", _cmd_asset, [cas_p])
    p_aput.add_argument("source")
    p_aput.add_argument("ref_uri")
    _opts(p_aput, ("--media-type", "application/octet-stream"))
    p_aget = _add_sub(a_sub, "get", _cmd_asset, [cas_p])
    p_aget.add_argument("uri")
    p_aget.add_argument("dest")
    _add_sub(a_sub, "ls", _cmd_asset, [cas_p]).add_argument("prefix", nargs="?", default="")
    _add_sub(a_sub, "rm", _cmd_asset, [cas_p]).add_argument("ref_uri")

    e_sub = sub.add_parser("env").add_subparsers(dest="env_cmd", required=True)
    p_elock = _add_sub(e_sub, "lock", _cmd_env_lock)
    p_elock.add_argument("env_name")
    p_elock.add_argument("--digest", required=True)
    _opts(
        p_elock, ("--revision", ""), ("--platform", "platform.toml"),
        ("--lock", "env.lock.json"), ("--uv-lock", None), ("--image-ref", None),
    )
    p_elock.add_argument("--lockfile", action="append", default=[])

    m_sub = sub.add_parser("models").add_subparsers(dest="models_cmd", required=True)
    p_msync = _add_sub(m_sub, "sync", _cmd_models_sync)
    _opts(p_msync, ("--lock", "models.lock.json"))
    p_msync.add_argument("--dest", required=True)
    p_msync.add_argument("names", nargs="*")

    p_hist = _add_sub(sub, "history", _cmd_history, [cas_p])
    _opts(
        p_hist,
        ("--op", None),
        ("--node", None),
        ("--platform", None),
    )
    p_hist.add_argument("--status", choices=("ok", "cached", "error"), default=None)
    p_hist.add_argument("--limit", type=int, default=50)
    p_hist.add_argument("--json", dest="as_json", action="store_true", default=False)
    p_hist.add_argument("--sync-target", action="append", default=[])

    p_deploy = _add_sub(sub, "deploy", _cmd_deploy)
    _opts(
        p_deploy,
        ("--target", None),
        ("--platform", None),
        ("--env-lock", None),
    )
    p_deploy.add_argument("--env", dest="env_name", default=None)
    p_deploy.add_argument("--staging-ttl-days", type=int, default=STAGING_TTL_DAYS)
    _flags(p_deploy, "--dry-run", "--apply-lifecycle")

    p_smoke = _add_sub(sub, "smoke", _cmd_smoke, [cas_p, io_p])
    p_smoke.add_argument("spec", nargs="?", default=None)
    p_smoke.add_argument("--target", dest="exec_target", default=None)
    p_smoke.add_argument("--local", action="store_true", default=False)
    _flags(p_smoke, "--dirty", "--clean")
    _opts(
        p_smoke,
        ("--budget", "0.00"),
        ("--platform", None),
        ("--env-lock", None),
        ("--models-lock", None),
        ("--models-root", None),
    )
    return parser


def main(
    argv: Sequence[str] | None = None, *,
    stdout: TextIO | None = None, stderr: TextIO | None = None,
) -> int:
    out, err = stdout or sys.stdout, stderr or sys.stderr
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    handler: _CmdHandler = args.func
    try:
        return handler(args, out, err)
    except Exception as exc:
        err.write(f"work error: {exc}\n")
        return 1
