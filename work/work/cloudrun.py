"""Direct push-only Cloud Run Jobs executor, fail-closed timeout, and `work exec-spec`."""

from __future__ import annotations

import copy
import dataclasses
import importlib
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import types
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import Enum
from pathlib import Path, PurePath
from typing import (
    Annotated,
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
    compute_cost_usd,
    ensure_clean_or_warn,
    probe_local_gpu_info,
    quantize_usd,
    select_target,
    validate_clean_env,
)
from .gcs import (
    GcloudCliTransport,
    GcsCasClient,
    GcsTransport,
    GoogleCloudStorageTransport,
    _win_to_wsl_path,
    default_gcs_transport,
    resolve_gcloud_command,
    validate_identity,
    validate_run_id,
)
from .hashing import (
    canonicalize_param,
    compute_action_key,
    explain_key_diff,
    sha256_bytes,
    stage_code_digest,
)
from .io import check_manifest_relpath
from .models import ModelLockEntry, load_models_lock, resolve_model_ref
from .overlay import extract_dirty_overlay, pack_git_dirty_bundle, resolve_git_toplevel
from .predictor import MIN_HIST_RUNS, StagePrediction, predict_stage, predict_stage_outputs
from .stage import (
    ManifestBlobReader,
    Stage,
    Workflow,
    _coerce_value,
    _decode_dc,
    _decode_seq,
    _safe_hints,
    _slot_key,
    _SymbolicDir,
    _SymbolicFile,
    _SymbolicNotMaterializedError,
    _UnmaterializedProxy,
    _unwrap_opt,
    collect_output_handles,
    compute_handle_stats_map,
    extract_input_meta,
    extract_output_meta,
    extract_stage_inputs,
    reconstruct_stage_output,
    serialize_stage_output,
    transform_models_in_args,
    use_executor,
)
from .store import (
    LocalStore,
    Store,
    _entry_target,
    _validate_manifest,
    _write_atomic_bytes,
    safe_rmtree,
)
from .types import (
    ActionRecord,
    ArtifactRef,
    BudgetExceededError,
    CacheHit,
    CasMissError,
    Dir,
    File,
    IntegrityError,
    ModelRef,
    NoQualifiedTargetError,
    Provenance,
    Resources,
    StageRunRecord,
    SubmittedJob,
    validate_filename,
)

__all__ = [
    "AutoRoutingExecutor",
    "CloudRunJobTransport",
    "CloudRunPushExecutor",
    "CloudRunRunOutcome",
    "DryRunPlanExecutor",
    "ExecutionStatus",
    "GcloudCliTransport",
    "GcloudRunJobTransport",
    "GcsCasClient",
    "GcsTransport",
    "GoogleCloudStorageTransport",
    "OutputArtifact",
    "PinnedWorkflowEstimate",
    "PlannedStageEntry",
    "RunResult",
    "RunSpec",
    "StageRouteRecord",
    "_win_to_wsl_path",
    "compute_max_cost_usd",
    "compute_task_timeout_s",
    "default_gcs_transport",
    "estimate_pinned_workflow_cost",
    "estimate_stage_candidates",
    "execute_run_spec",
    "extract_dirty_overlay",
    "pack_git_dirty_bundle",
    "parse_telemetry_run",
    "sync_telemetry_from_target",
    "validate_target_ref",
]

R = TypeVar("R")
_ZERO = Decimal("0.00")
_TARGET_REF_RE = re.compile(
    r"\A(?P<mod>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
    r":(?P<attr>[A-Za-z_][A-Za-z0-9_]*)\Z"
)
_ENV_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_ENV_SAFE_RE = re.compile(r"\A[A-Za-z0-9_./:-]+\Z")
_SLOT_RE = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
_EXEC_TERMINAL_RE = re.compile(
    r"(already (?:completed|finished|cancelled|succeeded|failed)"
    r"|cannot be cancelled"
    r"|execution\b[^\n]*\bnot found"
    r"|\bnot_found\b)",
    re.IGNORECASE,
)


def validate_target_ref(target_ref: str) -> tuple[str, str]:
    """Validate strict `module.path:attr` target reference (no shell or dunder escapes)."""
    if not isinstance(target_ref, str) or not (m := _TARGET_REF_RE.match(target_ref)):
        raise ValueError(
            f"Invalid work target ref {target_ref!r}; expected strict 'package.module:attr'"
        )
    mod_name, attr = m.group("mod"), m.group("attr")
    if attr.startswith("__") or any(seg.startswith("__") for seg in mod_name.split(".")):
        raise ValueError(f"Dunder target ref not allowed: {target_ref!r}")
    return mod_name, attr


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

    def __init__(self, *, gcloud_prefix: Sequence[str] | None = None) -> None:
        self._prefix = tuple(gcloud_prefix) if gcloud_prefix is not None else None

    def _cmd_base(self) -> tuple[str, ...]:
        if self._prefix is None:
            self._prefix, _ = resolve_gcloud_command()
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


def _contains_handle(val: Any) -> bool:
    if isinstance(val, File | Dir):
        return True
    if isinstance(val, list | tuple):
        return any(_contains_handle(x) for x in val)
    if isinstance(val, Mapping):
        return any(_contains_handle(v) for v in val.values())
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return any(_contains_handle(getattr(val, f.name)) for f in dataclasses.fields(val))
    return False


_WIRE_TYPE_KEY = "__work_type__"
_CLS_REF_RE = re.compile(
    r"\A(?P<mod>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
    r":(?P<qual>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\Z"
)


def _cls_ref(cls: type[Any]) -> str:
    """Return strict `module:QualName` identifier for a dataclass/Enum, rejecting `<locals>`."""
    mod, qual = cls.__module__, cls.__qualname__
    if "<locals>" in qual:
        raise TypeError(
            f"Cannot encode function-local type {mod}:{qual} in RunSpec; "
            "define dataclass/Enum types at module scope."
        )
    ref = f"{mod}:{qual}"
    if not _CLS_REF_RE.match(ref) or any(
        seg.startswith("__") for seg in (*mod.split("."), *qual.split("."))
    ):
        raise TypeError(f"Unsupported type reference for RunSpec: {ref!r}")
    return ref


def _resolve_cls_ref(cls_ref: str, *, expected: Literal["dataclass", "enum"]) -> type[Any]:
    """Safely import & verify a dataclass or Enum class reference before instantiation."""
    if not isinstance(cls_ref, str) or not (m := _CLS_REF_RE.match(cls_ref)):
        raise IntegrityError(f"Invalid RunSpec class reference: {cls_ref!r}")
    mod_name, qual = m.group("mod"), m.group("qual")
    if any(seg.startswith("__") for seg in (*mod_name.split("."), *qual.split("."))):
        raise IntegrityError(f"Dunder class reference not allowed in RunSpec: {cls_ref!r}")
    try:
        obj: Any = importlib.import_module(mod_name)
        for part in qual.split("."):
            obj = getattr(obj, part)
    except (ImportError, AttributeError) as exc:
        raise IntegrityError(f"Cannot resolve RunSpec class {cls_ref!r}: {exc}") from exc
    if not isinstance(obj, type):
        raise IntegrityError(f"RunSpec class ref {cls_ref!r} is not a type")
    if expected == "enum":
        if not issubclass(obj, Enum):
            raise IntegrityError(f"RunSpec enum ref {cls_ref!r} is not an Enum subclass")
        return obj
    if not dataclasses.is_dataclass(obj) or obj in (File, Dir, ModelRef):
        raise IntegrityError(f"RunSpec dataclass ref {cls_ref!r} is not a valid dataclass")
    return obj


def _contains_model_ref(val: Any) -> bool:
    if isinstance(val, ModelRef):
        return True
    if isinstance(val, list | tuple):
        return any(_contains_model_ref(x) for x in val)
    if isinstance(val, Mapping):
        return any(_contains_model_ref(v) for v in val.values())
    if (
        dataclasses.is_dataclass(val)
        and not isinstance(val, type)
        and not isinstance(val, File | Dir)
    ):
        return any(_contains_model_ref(getattr(val, f.name)) for f in dataclasses.fields(val))
    return False


def _spec_roundtrip_matches(orig: Any, decoded: Any) -> bool:
    """Verify exact runtime type & value parity across RunSpec JSON encode -> decode."""
    if type(orig) is not type(decoded):
        return False
    if isinstance(orig, File | Dir):
        if orig.filename != decoded.filename:
            return False
        if orig.ref is not None and orig.ref != decoded.ref:
            return False
        return _spec_roundtrip_matches(orig.meta, decoded.meta)
    if isinstance(orig, ModelRef):
        return bool(orig.name == decoded.name)
    if isinstance(orig, float):
        return (not math.isnan(orig)) and (not math.isnan(decoded)) and orig == decoded
    if isinstance(orig, Decimal):
        return (not orig.is_nan()) and (not decoded.is_nan()) and orig == decoded
    if isinstance(orig, list | tuple):
        return len(orig) == len(decoded) and all(
            _spec_roundtrip_matches(x, y) for x, y in zip(orig, decoded, strict=True)
        )
    if isinstance(orig, Mapping):
        if len(orig) != len(decoded):
            return False
        for k, v in orig.items():
            matched = False
            for dk, dv in decoded.items():
                if _values_equal_strict(k, dk):
                    if not _spec_roundtrip_matches(v, dv):
                        return False
                    matched = True
                    break
            if not matched:
                return False
        return True
    if dataclasses.is_dataclass(orig) and not isinstance(orig, type):
        return all(
            _spec_roundtrip_matches(getattr(orig, f.name), getattr(decoded, f.name))
            for f in dataclasses.fields(orig)
        )
    return bool(orig == decoded)


def _values_equal_strict(a: Any, b: Any) -> bool:
    """Exact runtime-type equality (so True != 1, 1 != 1.0, StrEnum != str)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        return (not math.isnan(a)) and (not math.isnan(b)) and a == b
    if isinstance(a, Decimal):
        return (not a.is_nan()) and (not b.is_nan()) and a == b
    if isinstance(a, list | tuple):
        return len(a) == len(b) and all(
            _values_equal_strict(x, y) for x, y in zip(a, b, strict=True)
        )
    if isinstance(a, Mapping):
        if len(a) != len(b):
            return False
        for k, v in a.items():
            matched = False
            for bk, bv in b.items():
                if _values_equal_strict(k, bk):
                    if not _values_equal_strict(v, bv):
                        return False
                    matched = True
                    break
            if not matched:
                return False
        return True
    if dataclasses.is_dataclass(a) and not isinstance(a, type):
        return all(
            _values_equal_strict(getattr(a, f.name), getattr(b, f.name))
            for f in dataclasses.fields(a)
        )
    return bool(a == b)


def _encode_spec_value(
    val: Any,
    cas_client: GcsCasClient,
    *,
    local_store: LocalStore | None = None,
    allow_handles: bool = True,
) -> Any:
    """Recursively encode stage/workflow args into a collision-free self-describing wire JSON."""
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, Enum):
        return {
            _WIRE_TYPE_KEY: "enum",
            "cls": _cls_ref(type(val)),
            "name": val.name,
            "value": _encode_spec_value(
                val.value, cas_client, local_store=local_store, allow_handles=False
            ),
        }
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise ValueError(f"Non-finite float not allowed in RunSpec: {val!r}")
        return val
    if isinstance(val, str):
        return val
    if isinstance(val, Decimal):
        if val.is_nan() or val.is_infinite():
            raise ValueError(f"Non-finite Decimal not allowed in RunSpec: {val!r}")
        return {_WIRE_TYPE_KEY: "decimal", "value": str(val)}
    if isinstance(val, PurePath):
        return {_WIRE_TYPE_KEY: "path", "value": val.as_posix()}
    if isinstance(val, File | Dir):
        if not allow_handles:
            raise TypeError(f"Unexpected {type(val).__name__} handle in non-input RunSpec params")
        is_file = isinstance(val, File)
        if val.ref is not None and cas_client.has_blob(val.ref.digest):
            ref = val.ref
        elif val._local_path is not None:
            ref = cas_client.put_file(val.path) if is_file else cas_client.put_dir(val.path)
        elif val.ref is not None and local_store is not None:
            ref = cas_client.upload_from_local_store(val.ref, local_store)
        elif val.ref is not None:
            raise CasMissError(val.ref.digest)
        else:
            raise ValueError(f"Input handle {val.filename!r} has neither local path nor CAS ref")
        encoded_meta = (
            _encode_spec_value(val.meta, cas_client, local_store=local_store, allow_handles=False)
            if val.meta is not None
            else None
        )
        return {
            _WIRE_TYPE_KEY: "handle",
            "kind": "file" if is_file else "dir",
            "ref": ref.to_dict(),
            "filename": validate_filename(val.filename),
            "meta": encoded_meta,
        }
    if isinstance(val, ModelRef):
        return {_WIRE_TYPE_KEY: "model", "name": val.name}
    if isinstance(val, tuple):
        return {
            _WIRE_TYPE_KEY: "tuple",
            "items": [
                _encode_spec_value(
                    x, cas_client, local_store=local_store, allow_handles=allow_handles
                )
                for x in val
            ],
        }
    if isinstance(val, list):
        return [
            _encode_spec_value(x, cas_client, local_store=local_store, allow_handles=allow_handles)
            for x in val
        ]
    if isinstance(val, Mapping):
        entries = [
            [
                _encode_spec_value(k, cas_client, local_store=local_store, allow_handles=False),
                _encode_spec_value(
                    v, cas_client, local_store=local_store, allow_handles=allow_handles
                ),
            ]
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
        ]
        return {_WIRE_TYPE_KEY: "mapping", "entries": entries}
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        cls_ref = _cls_ref(type(val))
        all_fields = sorted(dataclasses.fields(val), key=lambda x: x.name)
        init_fields = [f for f in all_fields if f.init]
        non_init_fields = [f for f in all_fields if not f.init]
        if non_init_fields:
            rebuilt = type(val)(**{f.name: getattr(val, f.name) for f in init_fields})
            for f in non_init_fields:
                cur_v, exp_v = getattr(val, f.name), getattr(rebuilt, f.name)
                if not _values_equal_strict(cur_v, exp_v):
                    raise ValueError(
                        f"Dataclass {type(val).__name__} has init=False field {f.name!r} "
                        f"with value {cur_v!r} differing from reconstructed {exp_v!r}; "
                        "mutated or non-deterministic init=False fields cannot round-trip"
                    )
        return {
            _WIRE_TYPE_KEY: "dataclass",
            "cls": cls_ref,
            "fields": {
                f.name: _encode_spec_value(
                    getattr(val, f.name),
                    cas_client,
                    local_store=local_store,
                    allow_handles=allow_handles,
                )
                for f in init_fields
            },
        }
    raise TypeError(f"Unsupported type for RunSpec: {type(val).__name__}")


def _strip_annotated(tp: Any) -> Any:
    while get_origin(tp) is Annotated:
        tp = get_args(tp)[0]
    return tp


def _decode_handle_node(node: Mapping[str, Any], tp: Any) -> File[Any] | Dir[Any]:
    kind = node.get("kind")
    if kind not in ("file", "dir"):
        raise IntegrityError(f"Unknown handle kind in RunSpec: {kind!r}")
    inner = _strip_annotated(tp)
    origin = get_origin(inner) or inner
    if inner not in (Any, object):
        if origin not in (File, Dir):
            raise TypeError(f"Expected {inner!r}, got RunSpec {kind} handle")
        if origin is File and kind != "file":
            raise TypeError(f"Expected File handle, got {kind!r}")
        if origin is Dir and kind != "dir":
            raise TypeError(f"Expected Dir handle, got {kind!r}")
    ref_raw = node.get("ref")
    if not isinstance(ref_raw, Mapping):
        raise IntegrityError(f"Handle ref must be a mapping, got {type(ref_raw).__name__}")
    try:
        ref = ArtifactRef.from_dict(ref_raw)
    except (KeyError, TypeError, ValueError) as exc:
        raise IntegrityError(f"Invalid handle ref in RunSpec: {exc}") from exc
    fname_raw = node.get("filename")
    if not isinstance(fname_raw, str):
        raise IntegrityError(f"Handle filename must be str, got {type(fname_raw).__name__}")
    try:
        fname = validate_filename(fname_raw)
    except ValueError as exc:
        raise IntegrityError(f"Invalid handle filename in RunSpec: {exc}") from exc
    meta_t = get_args(inner)[0] if (origin in (File, Dir) and get_args(inner)) else Any
    raw_meta = node.get("meta")
    meta = None if raw_meta is None else _decode_spec_value(raw_meta, meta_t)
    return (
        Dir(ref, filename=fname, meta=meta)
        if kind == "dir"
        else File(ref, filename=fname, meta=meta)
    )


def _decode_tagged_node(node: Mapping[str, Any], inner: Any, origin: Any) -> Any:
    wtype = node.get(_WIRE_TYPE_KEY)
    if not isinstance(wtype, str):
        raise IntegrityError("RunSpec JSON object missing string '__work_type__' tag")

    if wtype == "handle":
        return _decode_handle_node(node, inner)

    if wtype == "model":
        m_name = node.get("name")
        if not isinstance(m_name, str) or not m_name:
            raise IntegrityError(f"Invalid ModelRef name in RunSpec: {m_name!r}")
        if inner not in (Any, object, ModelRef):
            raise TypeError(f"Expected {inner!r}, got RunSpec ModelRef")
        return ModelRef(name=m_name)

    if wtype == "decimal":
        raw_val = node.get("value")
        if not isinstance(raw_val, str):
            raise IntegrityError(f"RunSpec decimal value must be str, got {type(raw_val).__name__}")
        try:
            dval = Decimal(raw_val)
        except InvalidOperation as exc:
            raise IntegrityError(f"Invalid Decimal value in RunSpec: {raw_val!r}") from exc
        if dval.is_nan() or dval.is_infinite():
            raise IntegrityError(f"Non-finite Decimal not allowed in RunSpec: {raw_val!r}")
        if inner not in (Any, object, Decimal):
            raise TypeError(f"Expected {inner!r}, got RunSpec Decimal")
        return dval

    if wtype == "path":
        raw_val = node.get("value")
        if not isinstance(raw_val, str):
            raise IntegrityError(f"RunSpec path value must be str, got {type(raw_val).__name__}")
        if inner in (Any, object, Path):
            return Path(raw_val)
        if isinstance(inner, type) and issubclass(inner, PurePath):
            return inner(raw_val)
        raise TypeError(f"Expected {inner!r}, got RunSpec Path")

    if wtype == "enum":
        raw_cls, raw_name = node.get("cls"), node.get("name")
        if (
            not isinstance(raw_cls, str)
            or not isinstance(raw_name, str)
            or not raw_name
            or "value" not in node
        ):
            raise IntegrityError(f"Malformed RunSpec enum object: {node!r}")
        if inner in (Any, object):
            enum_cls = _resolve_cls_ref(raw_cls, expected="enum")
        elif isinstance(inner, type) and issubclass(inner, Enum):
            if _cls_ref(inner) != raw_cls:
                raise TypeError(f"Expected enum {_cls_ref(inner)!r}, got {raw_cls!r}")
            enum_cls = inner
        elif origin is Literal:
            for cand in get_args(inner):
                if (
                    isinstance(cand, Enum)
                    and _cls_ref(type(cand)) == raw_cls
                    and cand.name == raw_name
                ):
                    try:
                        dec_val = _decode_spec_value(node["value"], type(cand.value))
                    except (TypeError, ValueError):
                        continue
                    if _values_equal_strict(dec_val, cand.value):
                        return cand
            raise ValueError(f"Enum {raw_cls}.{raw_name} not in {inner!r}")
        else:
            raise TypeError(f"Expected {inner!r}, got RunSpec enum {raw_cls}.{raw_name}")
        member = enum_cls.__members__.get(raw_name)
        if member is None:
            raise ValueError(f"{raw_name!r} is not a member of {enum_cls.__name__}")
        dec_val = _decode_spec_value(node["value"], type(member.value))
        if not _values_equal_strict(dec_val, member.value):
            raise ValueError(
                f"Enum {enum_cls.__name__}.{raw_name} value mismatch: "
                f"expected {member.value!r}, got {dec_val!r}"
            )
        return member

    if wtype == "tuple":
        raw_items = node.get("items")
        if not isinstance(raw_items, list):
            raise IntegrityError(
                f"RunSpec tuple items must be list, got {type(raw_items).__name__}"
            )
        if inner in (Any, object, tuple):
            return tuple(_decode_spec_value(x, Any) for x in raw_items)
        if origin is tuple:
            return _decode_seq(inner, raw_items, lambda t, x: _decode_spec_value(x, t), strict=True)
        if origin is Sequence:
            elem_t = get_args(inner)[0] if get_args(inner) else Any
            return tuple(_decode_spec_value(x, elem_t) for x in raw_items)
        raise TypeError(f"Expected {inner!r}, got RunSpec tuple")

    if wtype == "mapping":
        raw_entries = node.get("entries")
        if not isinstance(raw_entries, list):
            raise IntegrityError(
                f"RunSpec mapping entries must be list, got {type(raw_entries).__name__}"
            )
        if inner in (Any, object, dict, Mapping):
            k_t: Any = Any
            v_t: Any = Any
        elif origin in (dict, Mapping):
            t_args = get_args(inner)
            k_t, v_t = t_args if len(t_args) == 2 else (Any, Any)
        else:
            raise TypeError(f"Expected {inner!r}, got RunSpec mapping")
        out: dict[Any, Any] = {}
        for pair in raw_entries:
            if not isinstance(pair, list) or len(pair) != 2:
                raise IntegrityError("RunSpec mapping entry must be a 2-element [key, value] list")
            dk = _decode_spec_value(pair[0], k_t)
            if dk in out:
                raise ValueError(f"Duplicate decoded mapping key in RunSpec: {dk!r}")
            out[dk] = _decode_spec_value(pair[1], v_t)
        return out

    if wtype == "dataclass":
        raw_cls, raw_fields = node.get("cls"), node.get("fields")
        if not isinstance(raw_cls, str) or not isinstance(raw_fields, Mapping):
            raise IntegrityError(f"Malformed RunSpec dataclass object: {node!r}")
        if inner in (Any, object):
            dc_cls = _resolve_cls_ref(raw_cls, expected="dataclass")
        elif (
            isinstance(inner, type)
            and dataclasses.is_dataclass(inner)
            and inner not in (File, Dir, ModelRef)
        ):
            if _cls_ref(inner) == raw_cls:
                dc_cls = inner
            elif inner.__subclasses__():
                cand = _resolve_cls_ref(raw_cls, expected="dataclass")
                if not issubclass(cand, inner):
                    raise TypeError(f"Expected dataclass {_cls_ref(inner)!r}, got {raw_cls!r}")
                dc_cls = cand
            else:
                raise TypeError(f"Expected dataclass {_cls_ref(inner)!r}, got {raw_cls!r}")
        else:
            raise TypeError(f"Expected {inner!r}, got RunSpec dataclass {raw_cls!r}")
        return _decode_dc(dc_cls, raw_fields, lambda t, x: _decode_spec_value(x, t), strict=True)

    raise IntegrityError(f"Unknown RunSpec wire type: {wtype!r}")


def _decode_spec_value(node: Any, tp: Any = Any) -> Any:
    """Strictly decode self-describing RunSpec JSON values into exact annotated Python types."""
    inner = _strip_annotated(tp)
    origin = get_origin(inner)

    if origin in (Union, types.UnionType):
        arms = get_args(inner)
        if node is None:
            if type(None) in arms or any(
                get_origin(_strip_annotated(a)) is Literal
                and None in get_args(_strip_annotated(a))
                for a in arms
            ):
                return None
            raise TypeError(f"Expected {inner!r}, got None")
        for arm in arms:
            if arm is type(None):
                continue
            try:
                return _decode_spec_value(node, arm)
            except (TypeError, ValueError):
                continue
        raise TypeError(f"Cannot decode RunSpec value {node!r} as {inner!r}")

    if inner is type(None):
        if node is None:
            return None
        raise TypeError(f"Expected None, got {type(node).__name__}")
    if node is None:
        if inner in (Any, object) or (origin is Literal and None in get_args(inner)):
            return None
        raise TypeError(f"Expected {inner!r}, got None")

    if isinstance(node, Mapping):
        return _decode_tagged_node(node, inner, origin)

    if isinstance(node, list):
        if inner in (Any, object, list, Sequence):
            return [_decode_spec_value(x, Any) for x in node]
        if origin in (list, Sequence):
            return _decode_seq(inner, node, lambda t, x: _decode_spec_value(x, t), strict=True)
        raise TypeError(f"Expected {inner!r}, got list")

    if origin is Literal:
        allowed = get_args(inner)
        for cand in allowed:
            if type(node) is type(cand) and node == cand:
                return node
        raise ValueError(f"Expected one of {allowed!r}, got {node!r}")

    if inner in (Any, object):
        if isinstance(node, float) and (math.isnan(node) or math.isinf(node)):
            raise IntegrityError(f"Non-finite float not allowed in RunSpec: {node!r}")
        if isinstance(node, bool | int | float | str):
            return node
        raise TypeError(f"Unsupported RunSpec scalar type: {type(node).__name__}")
    if inner is bool:
        if isinstance(node, bool):
            return node
        raise TypeError(f"Expected bool, got {type(node).__name__}")
    if inner is int:
        if isinstance(node, int) and not isinstance(node, bool):
            return node
        raise TypeError(f"Expected int, got {type(node).__name__}")
    if inner is float:
        # Preserve `int` as `int` (PEP 484) so ActionKey / canonicalize_param stays identical!
        if isinstance(node, int) and not isinstance(node, bool):
            return node
        if isinstance(node, float):
            if math.isnan(node) or math.isinf(node):
                raise IntegrityError(f"Non-finite float not allowed in RunSpec: {node!r}")
            return node
        raise TypeError(f"Expected float, got {type(node).__name__}")
    if inner is str:
        if isinstance(node, str):
            return node
        raise TypeError(f"Expected str, got {type(node).__name__}")
    raise TypeError(f"Cannot decode RunSpec value {node!r} ({type(node).__name__}) as {inner!r}")


@dataclass(frozen=True)
class RunSpec:
    """Canonical `WORK_RUN_SPEC` handoff payload written to GCS for `work exec-spec`."""

    run_id: str
    target_ref: str
    inputs: dict[str, Any]
    params: dict[str, Any]
    dirty: bool
    dirty_bundle_ref: ArtifactRef | None = None
    dirty_deleted_paths: tuple[str, ...] = ()
    env_compat_key: str = "local"
    identity_hex: str = "local"
    result_relpath: str = ""
    target_name: str = "cloudrun"
    env_name: str = ""
    default_env_name: str = ""
    cost_usd_per_hour: str = "0.00"
    git_sha: str = ""

    def __post_init__(self) -> None:
        validate_run_id(self.run_id)
        validate_target_ref(self.target_ref)
        validate_identity(self.identity_hex)
        try:
            rate = Decimal(self.cost_usd_per_hour)
        except InvalidOperation as exc:
            raise ValueError(
                f"Invalid RunSpec.cost_usd_per_hour: {self.cost_usd_per_hour!r}"
            ) from exc
        if rate.is_nan() or rate.is_infinite() or rate < _ZERO:
            raise ValueError(f"Invalid RunSpec.cost_usd_per_hour: {self.cost_usd_per_hour!r}")
        if not self.result_relpath:
            object.__setattr__(self, "result_relpath", f"runs/{self.run_id}/result.json")
        check_manifest_relpath(self.result_relpath)
        if not self.dirty and (self.dirty_bundle_ref is not None or self.dirty_deleted_paths):
            raise ValueError("Clean RunSpec cannot carry dirty_bundle_ref or dirty_deleted_paths")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "work_run_spec/v0",
            "run_id": self.run_id,
            "target_ref": self.target_ref,
            "inputs": self.inputs,
            "params": self.params,
            "dirty": self.dirty,
            "dirty_bundle_ref": (
                self.dirty_bundle_ref.to_dict() if self.dirty_bundle_ref is not None else None
            ),
            "dirty_deleted_paths": list(self.dirty_deleted_paths),
            "env_compat_key": self.env_compat_key,
            "identity_hex": self.identity_hex,
            "result_relpath": self.result_relpath,
            "target_name": self.target_name,
            "env_name": self.env_name,
            "default_env_name": self.default_env_name,
            "cost_usd_per_hour": self.cost_usd_per_hour,
            "git_sha": self.git_sha,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunSpec:
        if not isinstance(data, Mapping):
            raise IntegrityError(f"RunSpec must be a mapping, got {type(data).__name__}")
        if data.get("kind") != "work_run_spec/v0":
            raise IntegrityError(f"Unsupported RunSpec kind: {data.get('kind')!r}")
        inputs_raw = data.get("inputs", {})
        params_raw = data.get("params", {})
        if not isinstance(inputs_raw, Mapping):
            raise IntegrityError(
                f"RunSpec.inputs must be a mapping, got {type(inputs_raw).__name__}"
            )
        if not isinstance(params_raw, Mapping):
            raise IntegrityError(
                f"RunSpec.params must be a mapping, got {type(params_raw).__name__}"
            )
        dirty_raw = data.get("dirty", False)
        if not isinstance(dirty_raw, bool):
            raise IntegrityError(f"RunSpec.dirty must be a bool, got {dirty_raw!r}")
        b_raw = data.get("dirty_bundle_ref")
        if b_raw is not None and not isinstance(b_raw, Mapping):
            raise IntegrityError(
                f"RunSpec.dirty_bundle_ref must be a mapping or null, got {type(b_raw).__name__}"
            )
        del_raw = data.get("dirty_deleted_paths", ())
        if isinstance(del_raw, str | bytes) or not isinstance(del_raw, Sequence):
            raise IntegrityError(
                f"RunSpec.dirty_deleted_paths must be a list of str, got {type(del_raw).__name__}"
            )
        deleted_paths: list[str] = []
        for item in del_raw:
            if not isinstance(item, str):
                raise IntegrityError(
                    f"RunSpec.dirty_deleted_paths entries must be str, got {item!r}"
                )
            deleted_paths.append(item)
        run_id_raw, target_ref_raw = data.get("run_id"), data.get("target_ref")
        if not isinstance(run_id_raw, str) or not isinstance(target_ref_raw, str):
            raise IntegrityError("RunSpec.run_id and target_ref must be str")
        env_key_raw = data.get("env_compat_key", "local")
        ident_raw = data.get("identity_hex", "local")
        res_rel_raw = data.get("result_relpath", "")
        t_name_raw = data.get("target_name", "cloudrun")
        env_name_raw = data.get("env_name", "")
        def_env_raw = data.get("default_env_name", "")
        rate_raw = data.get("cost_usd_per_hour", "0.00")
        sha_raw = data.get("git_sha", "")
        if not all(
            isinstance(x, str)
            for x in (
                env_key_raw,
                ident_raw,
                res_rel_raw,
                t_name_raw,
                env_name_raw,
                def_env_raw,
                rate_raw,
                sha_raw,
            )
        ):
            raise IntegrityError("RunSpec string metadata fields must be str")
        return cls(
            run_id=run_id_raw,
            target_ref=target_ref_raw,
            inputs=dict(inputs_raw),
            params=dict(params_raw),
            dirty=dirty_raw,
            dirty_bundle_ref=ArtifactRef.from_dict(b_raw) if b_raw is not None else None,
            dirty_deleted_paths=tuple(deleted_paths),
            env_compat_key=env_key_raw,
            identity_hex=ident_raw,
            result_relpath=res_rel_raw,
            target_name=t_name_raw,
            env_name=env_name_raw,
            default_env_name=def_env_raw,
            cost_usd_per_hour=rate_raw,
            git_sha=sha_raw,
        )


def _validate_slot(slot: str) -> str:
    if not isinstance(slot, str) or not _SLOT_RE.match(slot) or ".." in slot:
        raise ValueError(f"Invalid output slot name: {slot!r}")
    return slot


@dataclass(frozen=True)
class OutputArtifact:
    slot: str
    filename: str
    ref: ArtifactRef

    def __post_init__(self) -> None:
        _validate_slot(self.slot)
        validate_filename(self.filename)

    def to_dict(self) -> dict[str, Any]:
        return {"slot": self.slot, "filename": self.filename, "ref": self.ref.to_dict()}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OutputArtifact:
        if not isinstance(data, Mapping):
            raise IntegrityError(f"OutputArtifact must be a mapping, got {type(data).__name__}")
        slot_raw, fname_raw, ref_raw = data.get("slot"), data.get("filename"), data.get("ref")
        if not isinstance(slot_raw, str) or not isinstance(fname_raw, str):
            raise IntegrityError(
                f"OutputArtifact.slot and filename must be str, got {slot_raw!r}, {fname_raw!r}"
            )
        if not isinstance(ref_raw, Mapping):
            raise IntegrityError(
                f"OutputArtifact.ref must be a mapping, got {type(ref_raw).__name__}"
            )
        return cls(slot_raw, fname_raw, ArtifactRef.from_dict(ref_raw))


@dataclass(frozen=True)
class RunResult:
    """Canonical result file written atomically by `work exec-spec` after `store.flush()`."""

    run_id: str
    status: Literal["succeeded", "failed"]
    outputs: tuple[OutputArtifact, ...] = ()
    stage_outputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    stage_meta: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    stage_runs: tuple[StageRunRecord, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "work_run_result/v0",
            "run_id": self.run_id,
            "status": self.status,
            "outputs": [o.to_dict() for o in self.outputs],
            "stage_outputs": self.stage_outputs,
            "stage_meta": self.stage_meta,
            "provenance": self.provenance,
            "error": self.error,
            "stage_runs": [r.to_dict() for r in self.stage_runs],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunResult:
        if not isinstance(data, Mapping) or data.get("kind") != "work_run_result/v0":
            kind = data.get("kind") if isinstance(data, Mapping) else type(data).__name__
            raise IntegrityError(f"Unsupported RunResult kind: {kind!r}")
        status_raw = data.get("status")
        if status_raw not in ("succeeded", "failed"):
            raise IntegrityError(f"Invalid RunResult.status: {status_raw!r}")
        status: Literal["succeeded", "failed"] = (
            "succeeded" if status_raw == "succeeded" else "failed"
        )
        outputs_raw = data.get("outputs", ())
        if isinstance(outputs_raw, str | bytes) or not isinstance(outputs_raw, Sequence):
            raise IntegrityError(
                f"RunResult.outputs must be a sequence, got {type(outputs_raw).__name__}"
            )
        so_raw = data.get("stage_outputs", {})
        sm_raw = data.get("stage_meta", {})
        prov_raw = data.get("provenance", {})
        sr_raw = data.get("stage_runs", ())
        if (
            not isinstance(so_raw, Mapping)
            or not isinstance(sm_raw, Mapping)
            or not isinstance(prov_raw, Mapping)
        ):
            raise IntegrityError("RunResult stage_outputs/stage_meta/provenance must be mappings")
        if isinstance(sr_raw, str | bytes) or not isinstance(sr_raw, Sequence):
            raise IntegrityError(
                f"RunResult.stage_runs must be a sequence, got {type(sr_raw).__name__}"
            )
        return cls(
            run_id=str(data["run_id"]),
            status=status,
            outputs=tuple(OutputArtifact.from_dict(o) for o in outputs_raw),
            stage_outputs={str(k): dict(v) for k, v in so_raw.items()},
            stage_meta=dict(sm_raw),
            provenance=dict(prov_raw),
            error=str(data.get("error", "")),
            stage_runs=tuple(StageRunRecord.from_dict(r) for r in sr_raw),
        )


@dataclass(frozen=True)
class CloudRunRunOutcome:
    run_id: str
    target_name: str
    execution_name: str
    cached: bool
    task_timeout_s: int
    result: RunResult
    exported_paths: tuple[Path, ...] = ()
    wall_s: float = 0.0


def _load_target_from_ref(target_ref: str) -> Stage[Any, Any] | Workflow[Any, Any]:
    mod_name, attr = validate_target_ref(target_ref)
    obj = getattr(importlib.import_module(mod_name), attr)
    if not isinstance(obj, Stage | Workflow):
        raise TypeError(f"{target_ref!r} is not a work @stage or @workflow")
    return obj


def _evict_modules_under(root: Path, root_pkg: str = "") -> None:
    resolved = root.resolve()
    for name, mod in list(sys.modules.items()):
        if root_pkg and (name == root_pkg or name.startswith(f"{root_pkg}.")):
            del sys.modules[name]
            continue
        mod_file = getattr(mod, "__file__", None)
        if isinstance(mod_file, str):
            if Path(mod_file).resolve().is_relative_to(resolved):
                del sys.modules[name]
            continue
        # Also evict PEP 420 namespace packages (`__file__ is None`) rooted under `root`.
        mod_path = getattr(mod, "__path__", None)
        if mod_path is not None:
            for entry in list(mod_path):
                if isinstance(entry, str) and Path(entry).resolve().is_relative_to(resolved):
                    del sys.modules[name]
                    break


def execute_run_spec(
    spec_path: Path,
    *,
    cas_dir: Path,
    backing_dir: Path | None = None,
    app_src: Path | None = None,
    scratch_src: Path | None = None,
    models_lock_path: Path | None = None,
    models_root: Path | None = None,
    stderr: TextIO | None = None,
) -> RunResult:
    """Container-side `work exec-spec`: hydrate inputs, apply dirty overlay, run & publish."""
    spec_p = Path(spec_path).resolve()
    spec = RunSpec.from_dict(json.loads(spec_p.read_text(encoding="utf-8")))
    depth = len(Path(spec.result_relpath).parts)
    eff_backing = (
        Path(backing_dir).resolve()
        if backing_dir is not None
        else (
            spec_p.parents[depth - 1]
            if depth >= 2 and len(spec_p.parents) >= depth
            else spec_p.parent
        )
    )
    result_dest = _entry_target(eff_backing, spec.result_relpath)
    base_src = Path(app_src).resolve() if app_src is not None else Path.cwd().resolve()
    overlay_dir: Path | None = None
    overlay_created: Path | None = None
    old_sys_path, old_cwd = list(sys.path), Path.cwd()
    old_pythonpath = os.environ.get("PYTHONPATH")

    with LocalStore(
        Path(cas_dir), backing_dir=eff_backing, identity_hex=spec.identity_hex, async_backing=True
    ) as store:
        ex: LocalInProcExecutor | None = None
        try:
            eff_src = base_src
            if spec.dirty_bundle_ref is not None or spec.dirty_deleted_paths:
                b_bytes = (
                    store.get_bytes(spec.dirty_bundle_ref.digest)
                    if spec.dirty_bundle_ref is not None
                    else None
                )
                ov_dir = (
                    Path(scratch_src)
                    if scratch_src is not None
                    else (Path(cas_dir).resolve().parent / f"src_{spec.run_id}")
                )
                eff_src = extract_dirty_overlay(
                    base_src, ov_dir, bundle_bytes=b_bytes, deleted_paths=spec.dirty_deleted_paths
                )
                overlay_dir = eff_src
                overlay_created = eff_src if scratch_src is None else None
                sys.path[:] = [
                    str(eff_src),
                    *[p for p in old_sys_path if Path(p or ".").resolve() != base_src],
                ]
                root_pkg = validate_target_ref(spec.target_ref)[0].split(".", 1)[0]
                _evict_modules_under(base_src, root_pkg)
                pp_parts = [
                    p
                    for p in (old_pythonpath.split(os.pathsep) if old_pythonpath else [])
                    if p and Path(p).resolve() != base_src
                ]
                os.environ["PYTHONPATH"] = os.pathsep.join([str(eff_src), *pp_parts])
            else:
                if str(eff_src) not in sys.path:
                    sys.path.insert(0, str(eff_src))
                raw_pp = old_pythonpath.split(os.pathsep) if old_pythonpath else []
                pp_parts = [p for p in raw_pp if p]
                if str(eff_src) not in pp_parts:
                    os.environ["PYTHONPATH"] = os.pathsep.join([str(eff_src), *pp_parts])
            os.chdir(eff_src)

            target_obj = _load_target_from_ref(spec.target_ref)
            hints = _safe_hints(target_obj.fn)
            call_kwargs: dict[str, Any] = {
                k: _decode_spec_value(n, hints.get(k, Any)) for k, n in spec.inputs.items()
            }
            for k, v in spec.params.items():
                call_kwargs[k] = _decode_spec_value(v, hints.get(k, Any))

            if models_lock_path is not None:
                ml_p = Path(models_lock_path)
                if not ml_p.is_file():
                    raise FileNotFoundError(f"Models lockfile not found: {ml_p}")
                models_lock = load_models_lock(ml_p)
            else:
                default_ml = eff_src / "models.lock.json"
                models_lock = load_models_lock(default_ml) if default_ml.is_file() else {}

            ex = LocalInProcExecutor(
                store,
                env_compat_key=spec.env_compat_key,
                project_roots=[eff_src],
                models_lock=models_lock,
                models_root=models_root,
                dirty=spec.dirty,
                pinned_env=spec.env_name or None,
                pinned_default_env=spec.default_env_name or None,
                runner_node=spec.target_name,
                run_id_prefix=spec.run_id,
                git_sha=spec.git_sha or None,
                cost_usd_per_hour=Decimal(spec.cost_usd_per_hour),
                stderr=stderr or sys.stderr,
            )
            with use_executor(ex):
                raw_out = (
                    target_obj.run(**call_kwargs)
                    if isinstance(target_obj, Stage)
                    else target_obj(**call_kwargs)
                )

            out_artifacts = tuple(
                OutputArtifact(
                    slot=slot,
                    filename=h.filename,
                    ref=(
                        h.ref
                        or (
                            store.put_file(h.path)
                            if isinstance(h, File)
                            else store.put_dir(h.path)
                        )
                    ),
                )
                for slot, h in collect_output_handles(raw_out)
            )
            stage_outputs, stage_meta = serialize_stage_output(raw_out, store)
            prov_dict = ex.last_provenance.to_dict() if ex.last_provenance is not None else {}

            # Flush ALL async backing uploads (blobs before AC) BEFORE publishing result.json!
            store.flush()
            res = RunResult(
                run_id=spec.run_id, status="succeeded", outputs=out_artifacts,
                stage_outputs=stage_outputs, stage_meta=stage_meta, provenance=prov_dict,
                stage_runs=tuple(ex.recorded_stage_runs),
            )
            _write_atomic_bytes(
                result_dest, (json.dumps(res.to_dict(), indent=2, sort_keys=True) + "\n").encode()
            )
            return res
        except BaseException as exc:
            try:
                store.flush()
            except Exception:
                pass
            failed = RunResult(
                run_id=spec.run_id,
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
                stage_runs=tuple(ex.recorded_stage_runs) if ex is not None else (),
            )
            try:
                _write_atomic_bytes(
                    result_dest,
                    (json.dumps(failed.to_dict(), indent=2, sort_keys=True) + "\n").encode(),
                )
            except OSError:
                pass
            raise
        finally:
            sys.path[:] = old_sys_path
            if old_pythonpath is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = old_pythonpath
            try:
                os.chdir(old_cwd)
            except OSError:
                pass
            if overlay_dir is not None:
                _evict_modules_under(overlay_dir)
            if overlay_created is not None:
                safe_rmtree(overlay_created)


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
    return inserted


def _record_stage_cache_hit(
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


class _GcsReadMaterializer:
    def __init__(self, cas_client: GcsCasClient) -> None:
        self._cas = cas_client

    def get_bytes(self, digest: str) -> bytes:
        return self._cas.get_bytes(digest)

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        return self._cas.download_blob(ref, dest)

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        return self._cas.download_dir(ref, dest)


class _BudgetLedger:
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


def _iter_handles(val: Any) -> Iterator[File[Any] | Dir[Any]]:
    if isinstance(val, File | Dir):
        yield val
        return
    if isinstance(val, list | tuple):
        for item in val:
            yield from _iter_handles(item)
        return
    if isinstance(val, Mapping):
        for item in val.values():
            yield from _iter_handles(item)
        return
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        for f in dataclasses.fields(val):
            yield from _iter_handles(getattr(val, f.name))


class _CompositeBlobReader:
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


def _extract_stage_features_stateless(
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


def compute_max_cost_usd(
    target: CloudRunTargetSpec, budget_usd: Decimal, task_timeout_s: int
) -> Decimal:
    """Exact hard worst-case USD cost if Cloud Run kills the task at `task_timeout_s`."""
    if target.cost_usd_per_hour <= _ZERO or task_timeout_s <= 0:
        return _ZERO
    ceiling = quantize_usd(target.cost_usd_per_hour * Decimal(task_timeout_s) / Decimal(3600))
    return min(quantize_usd(budget_usd), ceiling)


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


def _is_handle_type(tp: Any) -> bool:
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


def _unmaterialized_output(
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
            return _unmaterialized_output(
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
                    _unmaterialized_output(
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
                dc_kw[f.name] = _unmaterialized_output(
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


def _has_symbolic_value(val: Any) -> bool:
    if isinstance(val, (_UnmaterializedProxy, _SymbolicFile, _SymbolicDir)):
        return True
    if isinstance(val, File | Dir):
        return (val.ref is None and val._local_path is None) or _has_symbolic_value(val.meta)
    if isinstance(val, list | tuple):
        return any(_has_symbolic_value(item) for item in val)
    if isinstance(val, Mapping):
        return any(_has_symbolic_value(item) for item in val.values())
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return any(_has_symbolic_value(getattr(val, f.name)) for f in dataclasses.fields(val))
    return False


def _has_unpredicted_symbolic_handle(val: Any) -> bool:
    """Return True if `val` contains an unpredicted symbolic handle or proxy with unknown size."""
    if isinstance(val, _UnmaterializedProxy):
        return True
    if isinstance(val, _SymbolicFile | _SymbolicDir):
        return val.predicted_stats is None and val.predicted_meta is None
    if isinstance(val, File | Dir):
        return val.ref is None and val._local_path is None
    if isinstance(val, list | tuple):
        return any(_has_unpredicted_symbolic_handle(item) for item in val)
    if isinstance(val, Mapping):
        return any(_has_unpredicted_symbolic_handle(item) for item in val.values())
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return any(
            _has_unpredicted_symbolic_handle(getattr(val, f.name))
            for f in dataclasses.fields(val)
        )
    return False


def _is_ref_in_local_store(local_store: LocalStore, ref: ArtifactRef) -> bool:
    if not local_store.has_blob(ref.digest):
        return False
    if ref.kind != "manifest":
        return True
    entries = _validate_manifest(json.loads(local_store.get_bytes(ref.digest).decode("utf-8")))
    return all(local_store.has_blob(str(item["address"])) for item in entries)


@dataclass(frozen=True)
class StageRouteRecord:
    op: str
    target: str
    tier: Literal["local", "lan", "cloud"]
    cached: bool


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


class _ResolvedEnv(NamedTuple):
    env_compat: str
    is_dirty: bool
    head_sha: str
    code_roots: tuple[str, ...]
    image_rev: str


@dataclass(frozen=True)
class _CloudCacheHit(Generic[R]):
    target: TargetSpec
    executor: CloudRunPushExecutor
    record: ActionRecord
    value: R
    source: Literal["local", "gcs"]
    resolved_env: _ResolvedEnv


@dataclass(frozen=True)
class _CloudCacheProbe(Generic[R]):
    hit: _CloudCacheHit[R] | None
    est_cands: tuple[TargetSpec, ...] | None
    probe_targets: tuple[TargetSpec, ...]
    primary_executor: CloudRunPushExecutor
    resolved_env: _ResolvedEnv
    action_key: str
    is_dirty: bool
    components: dict[str, Any]
    probed_nodes: frozenset[str]


class CloudRunPushExecutor:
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
        local_store: LocalStore | None = None,
        poll_interval_s: float = 5.0,
        stderr: TextIO | None = None,
    ) -> None:
        if clean and dirty is True:
            raise ValueError("Cannot pass both clean=True and dirty=True")
        eff_budget = budget_usd if budget_usd is not None else platform.default_max_cost_usd
        self._budget_ledger = _BudgetLedger(eff_budget)
        self.target, self.platform = target, platform
        self.env_lock = env_lock or EnvLock()
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.repo_root = resolve_git_toplevel(
            Path(repo_root) if repo_root is not None else Path.cwd()
        )
        self.identity_hex = validate_identity(identity_hex)
        self.clean, self._explicit_dirty, self.interactive = clean, dirty, interactive
        self.budget_usd = eff_budget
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
        self.job_transport: CloudRunJobTransport = (
            job_transport if job_transport is not None else GcloudRunJobTransport()
        )
        self.local_store = local_store
        self.poll_interval_s = max(0.0, float(poll_interval_s))
        self.stderr = stderr or sys.stderr
        self.last_provenance: Provenance | None = None

    @property
    def remaining_budget_usd(self) -> Decimal:
        return self._budget_ledger.remaining_usd

    def _resolve_env_and_dirty(self, env_name: str | None) -> _ResolvedEnv:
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
                repo_root=self.repo_root, clean_required=False, image_revision=image_rev,
                interactive=self.interactive, identity_hex=self.identity_hex, stderr=self.stderr,
            )
        return _ResolvedEnv(env_compat, is_dirty, head_sha, env_spec.code_roots, image_rev)

    def _compute_stage_action_key(
        self,
        stage: Stage[Any, Any],
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
        *,
        env_compat: str | None = None,
        is_dirty: bool | None = None,
    ) -> tuple[str, bool, dict[str, Any]]:
        if env_compat is None or is_dirty is None:
            env_info = self._resolve_env_and_dirty(stage.env)
            env_compat, is_dirty = env_info.env_compat, env_info.is_dirty
        bound = stage.bind_arguments(*args, **kwargs)
        resolved, models = transform_models_in_args(
            bound, lambda ref: resolve_model_ref(ref, self.models_lock, models_root=None)
        )
        cas_in, params, _ = extract_stage_inputs(
            resolved, stage.batch_size_params(), cast(Store, _DigestOnlyStore())
        )
        code_d, code_f = stage_code_digest(
            stage.fn, data_files=stage.data_files,
            dynamic_modules=stage.dynamic_modules, project_roots=[self.repo_root],
        )
        ak, comps = compute_action_key(
            op=stage.op, env_compat_key=env_compat, stage_code_digest=code_d,
            semantic_params=params,
            input_digests={s: str(d["address"]) for s, d in cas_in.items()},
            model_digests={m.name: (m.digest or f"unpinned:{m.name}") for m in models},
            code_files=code_f,
        )
        return ak, is_dirty, comps

    def _lookup_gcs_ac(self, action_key: str, *, is_dirty: bool) -> ActionRecord | None:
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
        ak, is_dirty, comps = self._compute_stage_action_key(stage, args, kwargs)
        return self._lookup_gcs_ac(ak, is_dirty=is_dirty), comps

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
                store=_GcsReadMaterializer(self.cas_client),
            ),
        )

    def _export_result_outputs(self, result: RunResult, out_dir: Path) -> tuple[Path, ...]:
        dest_root = Path(out_dir).resolve()
        dest_root.mkdir(parents=True, exist_ok=True)
        return tuple(
            self.cas_client.export_output(
                item.ref,
                _entry_target(dest_root, item.filename if item.ref.kind == "blob" else item.slot),
            )
            for item in result.outputs
        )

    def _publish_telemetry(
        self,
        *,
        run_id: str,
        exec_name: str,
        status: Literal["succeeded", "failed", "cancelled"],
        target_obj: Stage[Any, Any] | Workflow[Any, Any],
        wall_s: float,
        is_dirty: bool,
        head_sha: str,
        error: str = "",
        stage_runs: Sequence[StageRunRecord] = (),
    ) -> None:
        ts_ms = int(time.time() * 1000)
        eff_wall = max(0.0, float(wall_s))
        op_label = target_obj.op if isinstance(target_obj, Stage) else target_obj.name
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
        validated = parse_telemetry_run(payload, expected_run_id=run_id)
        self.cas_client.write_telemetry(run_id, payload)
        if self.local_store is not None:
            self.local_store.record_stage_runs(validated)

    def _silent_plan_clone(self, *, is_dirty: bool) -> CloudRunPushExecutor:
        """Non-interactive view reusing resolved dirty state to avoid duplicate stderr warnings."""
        clone = copy.copy(self)
        clone.interactive = False
        clone._explicit_dirty = is_dirty
        clone.clean = False
        return clone

    def _prepare_target_validation(
        self,
        target_obj: Stage[Any, Any] | Workflow[Any, Any],
        call_kwargs: Mapping[str, Any],
        env_name: str | None,
        plan_budget: Decimal,
        cost_estimate_usd: Decimal | None,
        *,
        is_dirty: bool = False,
    ) -> tuple[Resources | None, tuple[TargetSpec, ...], Decimal | None]:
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
            reader = _CompositeBlobReader(
                self.local_store, fallback_readers=lambda: (self.cas_client,)
            )
            params, in_meta, in_stats = _extract_stage_features_stateless(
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
            return res, est_cands, est_cands[0].estimated_cost_usd()
        if self.target.egress != env_spec.egress:
            raise NoQualifiedTargetError(
                f"Target {self.target.name!r} egress={self.target.egress!r} "
                f"does not match env {env_spec.name!r} egress={env_spec.egress!r}"
            )
        est_cost: Decimal | None = None
        if self.local_store is not None:
            silent_self = self._silent_plan_clone(is_dirty=is_dirty)
            planner = DryRunPlanExecutor(
                self.local_store,
                self.platform,
                exec_target=self.target.name,
                local_target=TargetSpec("local", "local", "local"),
                budget_usd=plan_budget,
                env_lock=self.env_lock,
                models_lock=self.models_lock,
                repo_root=self.repo_root,
                identity_hex=self.identity_hex,
                clean=False,
                dirty=is_dirty,
                pinned_env=env_spec.name,
                cloudrun_executor_factory=lambda _t: silent_self,
                stderr=self.stderr,
            )
            planner.trace(target_obj, call_kwargs)
            for entry in planner.entries:
                if entry.blocked_error is not None:
                    raise entry.blocked_error
            wf_est = estimate_pinned_workflow_cost(
                self.target, planner.entries, planner.traced_complete
            )
            est_cost = wf_est.cost_usd
        return None, (t_spec,), est_cost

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

    def execute_target(
        self,
        target_ref: str,
        target_obj: Stage[Any, Any] | Workflow[Any, Any],
        call_kwargs: Mapping[str, Any],
        *,
        out_dir: Path | None = None,
        budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
        cancel_event: threading.Event | None = None,
        on_execution_started: Callable[[str], None] | None = None,
        _skip_cache_check: bool = False,
        _resolved_env: _ResolvedEnv | None = None,
    ) -> CloudRunRunOutcome:
        """Push a `@stage` or `@workflow` directly to Cloud Run Jobs with fail-closed timeout."""
        validate_target_ref(target_ref)
        if budget_usd is not None and (
            budget_usd.is_nan() or budget_usd.is_infinite() or budget_usd < _ZERO
        ):
            raise ValueError(f"budget_usd must be finite and >= 0.00, got {budget_usd}")
        env_name = target_obj.env if isinstance(target_obj, Stage) else None
        resolved_env_spec = self.platform.env_for(env_name)
        env_info = (
            _resolved_env
            if _resolved_env is not None
            else self._resolve_env_and_dirty(env_name)
        )
        env_compat = env_info.env_compat
        is_dirty = env_info.is_dirty
        head_sha = env_info.head_sha
        code_roots = env_info.code_roots
        image_rev = env_info.image_rev

        if isinstance(target_obj, Stage) and not _skip_cache_check:
            ak, _, _ = self._compute_stage_action_key(
                target_obj, (), dict(call_kwargs),
                env_compat=env_compat, is_dirty=is_dirty,
            )
            rec = self._lookup_gcs_ac(ak, is_dirty=is_dirty)
            if rec is not None:
                prov = dataclasses.replace(rec.provenance, cached=True)
                self.last_provenance = prov
                val = reconstruct_stage_output(
                    target_obj.return_type, rec.outputs, rec.meta,
                    store=_GcsReadMaterializer(self.cas_client),
                )
                _record_stage_cache_hit(
                    self.local_store,
                    target_obj,
                    rec,
                    val,
                    runner_node=self.target.name,
                    is_dirty=is_dirty,
                    head_sha=head_sha,
                )
                hit_res = RunResult(
                    run_id="cache-hit", status="succeeded",
                    outputs=tuple(
                        OutputArtifact(slot=s, filename=h.filename, ref=h.ref)
                        for s, h in collect_output_handles(val) if h.ref is not None
                    ),
                    stage_outputs=rec.outputs, stage_meta=rec.meta, provenance=prov.to_dict(),
                )
                exported = self._export_result_outputs(hit_res, out_dir) if out_dir else ()
                return CloudRunRunOutcome(
                    "cache-hit", self.target.name, "", True, 0, hit_res, exported, 0.0
                )

        # Estimate & validate target outside lock so dry-run trace / I/O never holds budget lock.
        ledger = self._budget_ledger
        rem_snapshot = ledger.remaining_usd
        plan_budget = min(budget_usd, rem_snapshot) if budget_usd is not None else rem_snapshot
        val_res, val_cands, val_est = self._prepare_target_validation(
            target_obj, call_kwargs, env_name, plan_budget, cost_estimate_usd, is_dirty=is_dirty
        )
        # Atomically cap effective budget by executor's remaining budget & reserve before launch.
        with ledger._lock:
            eff_budget = (
                min(budget_usd, ledger._remaining_usd)
                if budget_usd is not None
                else ledger._remaining_usd
            )
            task_timeout_s, min_charge = self._check_budget_locked(
                val_res, val_cands, val_est, eff_budget, cost_estimate_usd
            )
            ledger._remaining_usd -= eff_budget

        started = False
        confirmed_terminal = False
        telemetry_published = False
        run_id = ""
        exec_name = ""
        t0 = time.monotonic()
        try:
            hints = _safe_hints(target_obj.fn)
            spec_inputs: dict[str, Any] = {}
            spec_params: dict[str, Any] = {}
            for k, v in call_kwargs.items():
                has_handle = _contains_handle(v)
                encoded = _encode_spec_value(
                    v, self.cas_client, local_store=self.local_store, allow_handles=has_handle
                )
                wire = json.loads(json.dumps(encoded))
                decoded = _decode_spec_value(wire, hints.get(k, Any))
                if not _spec_roundtrip_matches(v, decoded):
                    raise IntegrityError(
                        f"RunSpec round-trip type/value mismatch for parameter {k!r}: "
                        f"original={v!r} ({type(v).__name__}), "
                        f"decoded={decoded!r} ({type(decoded).__name__})"
                    )
                if not has_handle and not _contains_model_ref(v):
                    if canonicalize_param(decoded) != canonicalize_param(v):
                        raise IntegrityError(
                            f"RunSpec ActionKey canonicalization drift for parameter {k!r}: "
                            f"{canonicalize_param(v)!r} != {canonicalize_param(decoded)!r}"
                        )
                if has_handle:
                    spec_inputs[k] = encoded
                else:
                    spec_params[k] = encoded

            dirty_bundle_ref, dirty_deleted = (
                pack_git_dirty_bundle(
                    self.repo_root, cas_client=self.cas_client, code_roots=code_roots,
                    respect_gitignore=self.platform.dirty.respect_gitignore,
                    max_dirty_bundle_mb=self.platform.dirty.max_dirty_bundle_mb,
                    base_revision=image_rev,
                )
                if is_dirty else (None, ())
            )

            run_id = uuid.uuid4().hex
            spec_relpath = f"runs/{run_id}/request.json"
            result_relpath = f"runs/{run_id}/result.json"
            spec_obj = self.cas_client.run_object(run_id, "request.json")
            result_obj = self.cas_client.run_object(run_id, "result.json")
            spec = RunSpec(
                run_id=run_id, target_ref=target_ref, inputs=spec_inputs, params=spec_params,
                dirty=is_dirty, dirty_bundle_ref=dirty_bundle_ref,
                dirty_deleted_paths=dirty_deleted, env_compat_key=env_compat,
                identity_hex=self.identity_hex, result_relpath=result_relpath,
                target_name=self.target.name, env_name=resolved_env_spec.name,
                default_env_name=self.platform.default_env,
                cost_usd_per_hour=str(self.target.cost_usd_per_hour),
                git_sha=head_sha,
            )
            self.cas_client.write_json(spec_obj, spec.to_dict())

            container_spec = f"{self.target.gcs_cas_mount.rstrip('/')}/{spec_relpath}"
            t0 = time.monotonic()
            exec_name = self.job_transport.start_execution(
                self.target, env_vars={"WORK_RUN_SPEC": container_spec},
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
                        run_id=run_id, exec_name=exec_name, status="cancelled",
                        target_obj=target_obj, wall_s=round(time.monotonic() - t0, 4),
                        is_dirty=is_dirty, head_sha=head_sha, error="cancelled",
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
                        run_id=run_id, exec_name=exec_name, status="cancelled",
                        target_obj=target_obj, wall_s=round(time.monotonic() - t0, 4),
                        is_dirty=is_dirty, head_sha=head_sha, error=status.message or "cancelled",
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
                        run_id=run_id, exec_name=exec_name, status="failed",
                        target_obj=target_obj, wall_s=round(time.monotonic() - t0, 4),
                        is_dirty=is_dirty, head_sha=head_sha, error=err_detail,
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
                    run_id=run_id, exec_name=exec_name, status="failed",
                    target_obj=target_obj, wall_s=wall_s,
                    is_dirty=is_dirty, head_sha=head_sha, error=err_missing,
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
                    run_id=run_id, exec_name=exec_name, status="failed",
                    target_obj=target_obj, wall_s=wall_s,
                    is_dirty=is_dirty, head_sha=head_sha, error=run_res.error,
                    stage_runs=run_res.stage_runs,
                )
                telemetry_published = True
                raise RuntimeError(
                    f"Cloud Run execution {exec_name} reported failure: {run_res.error}"
                )
            self._publish_telemetry(
                run_id=run_id, exec_name=exec_name, status="succeeded",
                target_obj=target_obj, wall_s=wall_s,
                is_dirty=is_dirty, head_sha=head_sha,
                stage_runs=run_res.stage_runs,
            )
            telemetry_published = True
            if run_res.provenance:
                self.last_provenance = Provenance.from_dict(run_res.provenance)
            exported = self._export_result_outputs(run_res, out_dir) if out_dir is not None else ()
            return CloudRunRunOutcome(
                run_id, self.target.name, exec_name, False,
                task_timeout_s, run_res, exported, wall_s,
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
                            target_obj=target_obj,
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
            with ledger._lock:
                ledger._remaining_usd = max(
                    _ZERO, ledger._remaining_usd + (eff_budget - spent)
                )

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        bound = stage.bind_arguments(*args, **kwargs)
        ref = f"{stage.fn.__module__}:{stage.fn.__qualname__}"
        outcome = self.execute_target(ref, stage, bound)
        return cast(
            R,
            reconstruct_stage_output(
                stage.return_type, outcome.result.stage_outputs, outcome.result.stage_meta,
                store=_GcsReadMaterializer(self.cas_client),
            ),
        )

    def submit(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        job_key: str, budget_usd: Decimal | None = None, cost_estimate_usd: Decimal | None = None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        bound = stage.bind_arguments(*args, **kwargs)
        outcome = self.execute_target(
            f"{stage.fn.__module__}:{stage.fn.__qualname__}",
            stage,
            bound,
            budget_usd=budget_usd,
            cost_estimate_usd=cost_estimate_usd,
        )
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type, outcome.result.stage_outputs, outcome.result.stage_meta,
                store=_GcsReadMaterializer(self.cas_client),
            ),
        )
        prov = self.last_provenance or Provenance(
            outcome.run_id, stage.op, "cloudrun", "",
            cached=outcome.cached, runner_node=self.target.name, wall_s=outcome.wall_s,
        )
        return CacheHit(value=val, provenance=prov)


@dataclass(frozen=True)
class _LocalOrGcsProbe(Generic[R]):
    record: ActionRecord | None
    value: R | None
    source: Literal["local", "gcs"] | None
    action_key: str
    is_dirty: bool
    components: dict[str, Any]


@dataclass(frozen=True)
class _MissPrediction(Generic[R]):
    est_cands: tuple[TargetSpec, ...]
    preds: dict[str, StagePrediction]
    output_meta: dict[str, Any]
    output_stats: dict[str, dict[str, int]]
    symbolic_output: R


def _probe_local_then_gcs_cache(
    local_store: LocalStore,
    cr_ex: CloudRunPushExecutor,
    stage: Stage[Any, R],
    bound: Mapping[str, Any],
    *,
    env_compat: str | None = None,
    is_dirty: bool | None = None,
) -> _LocalOrGcsProbe[R]:
    """Compute ActionKey ONCE, then probe LocalStore AC before GCS AC."""
    ak, eff_dirty, comps = cr_ex._compute_stage_action_key(
        stage, (), bound, env_compat=env_compat, is_dirty=is_dirty
    )
    local_rec = local_store.ac_get(ak, dirty=eff_dirty)
    if local_rec is not None and all(
        _is_ref_in_local_store(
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
        return _LocalOrGcsProbe(local_rec, val, "local", ak, eff_dirty, comps)

    gcs_rec = cr_ex._lookup_gcs_ac(ak, is_dirty=eff_dirty)
    if gcs_rec is not None:
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type,
                gcs_rec.outputs,
                gcs_rec.meta,
                store=_GcsReadMaterializer(cr_ex.cas_client),
            ),
        )
        return _LocalOrGcsProbe(gcs_rec, val, "gcs", ak, eff_dirty, comps)

    return _LocalOrGcsProbe(None, None, None, ak, eff_dirty, comps)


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


def _probe_cloud_targets_cache(
    local_store: LocalStore,
    platform: PlatformConfig,
    get_cr_ex: Callable[[CloudRunTargetSpec], CloudRunPushExecutor],
    stage: Stage[Any, R],
    bound: Mapping[str, Any],
    targets: Sequence[TargetSpec],
    *,
    est_cands: tuple[TargetSpec, ...] | None = None,
) -> _CloudCacheProbe[R]:
    """Probe ordered cloud targets for $0.00 cache hits (computing ActionKey ONCE) before budget."""
    primary = targets[0]
    cr_ex = get_cr_ex(platform.target_for(primary.node))
    resolved_env = cr_ex._resolve_env_and_dirty(stage.env)
    first_probe = _probe_local_then_gcs_cache(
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
        return _CloudCacheProbe(
            hit=_CloudCacheHit(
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
        alt_rec = alt_ex._lookup_gcs_ac(ak, is_dirty=eff_dirty)
        if alt_rec is not None:
            alt_val = cast(
                R,
                reconstruct_stage_output(
                    stage.return_type,
                    alt_rec.outputs,
                    alt_rec.meta,
                    store=_GcsReadMaterializer(alt_ex.cas_client),
                ),
            )
            return _CloudCacheProbe(
                hit=_CloudCacheHit(alt_spec, alt_ex, alt_rec, alt_val, "gcs", resolved_env),
                est_cands=est_cands,
                probe_targets=probe_tuple,
                primary_executor=cr_ex,
                resolved_env=resolved_env,
                action_key=ak,
                is_dirty=eff_dirty,
                components=comps,
                probed_nodes=frozenset(probed_nodes),
            )
    return _CloudCacheProbe(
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


def _probe_ranked_cloud_cache(
    local_store: LocalStore,
    platform: PlatformConfig,
    get_cr_ex: Callable[[CloudRunTargetSpec], CloudRunPushExecutor],
    stage: Stage[Any, R],
    bound: Mapping[str, Any],
    *,
    res: Resources,
    hw_chosen: TargetSpec,
    candidates: Sequence[TargetSpec],
    allow_multi_target_est: bool,
    estimate_fn: Callable[[], tuple[TargetSpec, ...]],
) -> _CloudCacheProbe[R]:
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
    return _probe_cloud_targets_cache(
        local_store,
        platform,
        get_cr_ex,
        stage,
        bound,
        probe_targets,
        est_cands=est_cands,
    )


def _probe_alt_cloud_cache(
    cr_ex: CloudRunPushExecutor,
    stage: Stage[Any, R],
    ak: str,
    *,
    is_dirty: bool,
) -> tuple[ActionRecord, R] | None:
    """Shared post-selection alternate-target GCS AC probe returning `(rec, reconstructed_val)`."""
    alt_rec = cr_ex._lookup_gcs_ac(ak, is_dirty=is_dirty)
    if alt_rec is None:
        return None
    alt_val = cast(
        R,
        reconstruct_stage_output(
            stage.return_type,
            alt_rec.outputs,
            alt_rec.meta,
            store=_GcsReadMaterializer(cr_ex.cas_client),
        ),
    )
    return alt_rec, alt_val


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
        self._budget_ledger = _BudgetLedger(eff_budget)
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
        cr_ex._budget_ledger = self._budget_ledger
        self._cloudrun_executors[cr_target.name] = cr_ex
        return cr_ex

    def _register_output_refs(self, value: Any, cas_client: GcsCasClient) -> None:
        for handle in _iter_handles(value):
            if handle.ref is not None:
                self._ref_sources[handle.ref.digest] = cas_client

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
        for handle in _iter_handles(value):
            if handle._local_path is not None or handle.ref is None:
                continue
            if _is_ref_in_local_store(self.local_store, handle.ref):
                continue
            src_cas = self._find_remote_source(handle.ref.digest)
            src_cas.download_to_local_store(handle.ref, self.local_store)

    def _ensure_handles_available_for_cloudrun(
        self, value: Any, dest_cas: GcsCasClient
    ) -> None:
        """Bridge cross-bucket handles (`GCS_A -> LocalStore`) before `dest_cas` upload."""
        for handle in _iter_handles(value):
            if handle._local_path is not None or handle.ref is None:
                continue
            if dest_cas.has_blob(handle.ref.digest):
                continue
            if _is_ref_in_local_store(self.local_store, handle.ref):
                continue
            src_cas = self._find_remote_source(handle.ref.digest)
            src_cas.download_to_local_store(handle.ref, self.local_store)

    def _blob_reader(self) -> _CompositeBlobReader:
        return _CompositeBlobReader(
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
            params, in_meta, in_stats = _extract_stage_features_stateless(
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

        probe = _probe_ranked_cloud_cache(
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
            self._register_output_refs(probe.hit.value, probe.hit.executor.cas_client)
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
                    _record_stage_cache_hit(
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
            params, in_meta, in_stats = _extract_stage_features_stateless(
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

        probe = _probe_ranked_cloud_cache(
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
                self._register_output_refs(hit.value, hit.executor.cas_client)
            self.last_provenance = prov
            _record_stage_cache_hit(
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
            alt_hit = _probe_alt_cloud_cache(
                cr_ex, stage, probe.action_key, is_dirty=probe.is_dirty
            )
            if alt_hit is not None:
                alt_rec, val = alt_hit
                prov = dataclasses.replace(alt_rec.provenance, cached=True)
                cr_ex.last_provenance = prov
                self._register_output_refs(val, cr_ex.cas_client)
                self.last_provenance = prov
                _record_stage_cache_hit(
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
            else cr_ex._resolve_env_and_dirty(stage.env)
        )
        outcome = cr_ex.execute_target(
            target_ref,
            stage,
            bound,
            budget_usd=budget_usd,
            cost_estimate_usd=cost_estimate_usd,
            _skip_cache_check=True,
            _resolved_env=chosen_env,
        )
        val = cast(
            R,
            reconstruct_stage_output(
                stage.return_type,
                outcome.result.stage_outputs,
                outcome.result.stage_meta,
                store=_GcsReadMaterializer(cr_ex.cas_client),
            ),
        )
        self._register_output_refs(val, cr_ex.cas_client)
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
            Callable[[CloudRunTargetSpec], CloudRunPushExecutor] | None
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
        self._cloudrun_executors: dict[str, CloudRunPushExecutor] = {}
        self._ref_readers: dict[str, ManifestBlobReader] = {}
        self._blob_reader = _CompositeBlobReader(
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
        for handle in _iter_handles(value):
            if handle.ref is not None:
                self._ref_readers[handle.ref.digest] = reader

    def _get_cloudrun_executor(self, cr_target: CloudRunTargetSpec) -> CloudRunPushExecutor:
        if (existing := self._cloudrun_executors.get(cr_target.name)) is not None:
            return existing
        if self._cloudrun_factory is not None:
            cr_ex = self._cloudrun_factory(cr_target)
        else:
            cr_ex = CloudRunPushExecutor(
                cr_target,
                self.platform,
                env_lock=self.env_lock or EnvLock(),
                models_lock=self.models_lock,
                repo_root=self.repo_root,
                identity_hex=self.identity_hex,
                clean=self.clean,
                dirty=self._explicit_dirty,
                budget_usd=self.budget_usd,
                local_store=self.local_store,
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
        has_sym = _has_symbolic_value(bound)
        has_unpred_sym = has_sym and _has_unpredicted_symbolic_handle(bound)
        req_locked = (self.exec_target != "local") and bool(self.platform.targets)

        cached_feats: tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, int]]] | None = (
            None
        )
        cached_est: tuple[tuple[TargetSpec, ...], dict[str, StagePrediction]] | None = None

        def _get_feats() -> tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, int]]]:
            nonlocal cached_feats
            if cached_feats is None:
                cached_feats = _extract_stage_features_stateless(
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
                return {}, {}, cast(R, _unmaterialized_output(stage.return_type))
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
                _unmaterialized_output(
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
            probe = _probe_ranked_cloud_cache(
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
            cr_ex._resolve_env_and_dirty(stage.env)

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
                    alt_hit := _probe_alt_cloud_cache(
                        alt_cr_ex, stage, probed_ak, is_dirty=probed_dirty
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
        has_sym = _has_symbolic_value(bound)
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
            cr_ex._resolve_env_and_dirty(stage.env)
            return None

        def _est_lu() -> tuple[TargetSpec, ...]:
            params, in_meta, in_stats = _extract_stage_features_stateless(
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

        probe = _probe_ranked_cloud_cache(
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
