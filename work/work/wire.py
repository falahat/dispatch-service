"""Wire protocol (`RunSpec`, `RunResult`, `OutputArtifact`) and container-side `work exec-spec`."""

from __future__ import annotations

import dataclasses
import errno
import importlib
import json
import math
import os
import re
import sys
import threading
import time
import types
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import Enum
from pathlib import Path, PurePath
from typing import (
    Annotated,
    Any,
    Literal,
    TextIO,
    TypeVar,
    Union,
    get_args,
    get_origin,
)

from .executor import LocalInProcExecutor
from .gcs import GcsCasClient, validate_identity, validate_run_id
from .gcs_http import backing_gcs_from_env
from .hashing import canonicalize_param, module_spec, refresh_import_caches, stage_code_digest
from .io import check_manifest_relpath
from .models import load_models_lock
from .overlay import extract_dirty_overlay
from .stage import (
    Stage,
    Workflow,
    _decode_dc,
    _decode_seq,
    _safe_hints,
    _unwrap_opt,
    collect_output_handles,
    serialize_stage_output,
    use_executor,
)
from .store import (
    BackingBlobBackend,
    LocalStore,
    _entry_target,
    _HydrationCancelled,
    _write_atomic_bytes,
    format_transfer_rate,
    manifest_payload_stats,
    parse_max_local_cas_bytes,
    safe_rmtree,
)
from .types import (
    ArtifactRef,
    CasMissError,
    ContainerIoStats,
    Dir,
    File,
    IntegrityError,
    ModelRef,
    StageRunRecord,
    format_bytes,
    validate_digest,
    validate_filename,
)

__all__ = [
    "GcsReadMaterializer",
    "OutputArtifact",
    "PullSpec",
    "RunResult",
    "RunSpec",
    "StepRunResult",
    "SubgraphStepSpec",
    "build_run_manifest_record",
    "decode_spec_value",
    "encode_call_kwargs",
    "encode_spec_value",
    "enrich_output_artifact",
    "execute_run_spec",
    "format_output_manifest",
    "parse_pull_spec",
    "resolve_pull_slots",
    "spec_roundtrip_matches",
    "validate_slot",
    "validate_static_pull_spec",
    "validate_target_ref",
]

_T = TypeVar("_T")
PullSpec = tuple[str, ...] | Literal["all"] | None
_ZERO = Decimal("0.00")
_WIRE_TYPE_KEY = "__work_type__"
SUBGRAPH_TARGET_REF = "work.wire:subgraph"
StepRefResolver = Callable[[int, Sequence[str | int]], Any]
StepRefLookup = Callable[[Any], tuple[int, Sequence[str | int]] | None]
_TARGET_REF_RE = re.compile(
    r"\A(?P<mod>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
    r":(?P<attr>[A-Za-z_][A-Za-z0-9_]*)\Z"
)
_SLOT_RE = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9._-]{0,127}\Z")
_CLS_REF_RE = re.compile(
    r"\A(?P<mod>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)"
    r":(?P<qual>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\Z"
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


class GcsReadMaterializer:
    """Read-only `File`/`Dir` materializer backed by `GcsCasClient` + optional `LocalStore`."""

    def __init__(
        self, cas_client: GcsCasClient, *, local_store: LocalStore | None = None
    ) -> None:
        self._cas = cas_client
        self._local_store = local_store

    def get_bytes(self, digest: str) -> bytes:
        if self._local_store is not None and self._local_store.has_blob(digest):
            return self._local_store.get_bytes(digest)
        return self._cas.get_bytes(digest)

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        if self._local_store is not None:
            self._cas.download_to_local_store(ref, self._local_store)
            return self._local_store.materialize_blob(ref, dest)
        return self._cas.download_blob(ref, dest)

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        if self._local_store is not None:
            self._cas.download_to_local_store(ref, self._local_store)
            return self._local_store.materialize_dir(ref, dest)
        return self._cas.download_dir(ref, dest)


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


def spec_roundtrip_matches(orig: Any, decoded: Any) -> bool:
    """Verify exact runtime type & value parity across RunSpec JSON encode -> decode."""
    if type(orig) is not type(decoded):
        return False
    if isinstance(orig, File | Dir):
        if orig.filename != decoded.filename:
            return False
        if orig.ref is not None and orig.ref != decoded.ref:
            return False
        return spec_roundtrip_matches(orig.meta, decoded.meta)
    if isinstance(orig, ModelRef):
        return bool(orig.name == decoded.name)
    if isinstance(orig, float):
        return (not math.isnan(orig)) and (not math.isnan(decoded)) and orig == decoded
    if isinstance(orig, Decimal):
        return (not orig.is_nan()) and (not decoded.is_nan()) and orig == decoded
    if isinstance(orig, list | tuple):
        return len(orig) == len(decoded) and all(
            spec_roundtrip_matches(x, y) for x, y in zip(orig, decoded, strict=True)
        )
    if isinstance(orig, Mapping):
        if len(orig) != len(decoded):
            return False
        for k, v in orig.items():
            matched = False
            for dk, dv in decoded.items():
                if _values_equal_strict(k, dk):
                    if not spec_roundtrip_matches(v, dv):
                        return False
                    matched = True
                    break
            if not matched:
                return False
        return True
    if dataclasses.is_dataclass(orig) and not isinstance(orig, type):
        return all(
            spec_roundtrip_matches(getattr(orig, f.name), getattr(decoded, f.name))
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


def encode_spec_value(
    val: Any,
    cas_client: GcsCasClient,
    *,
    local_store: LocalStore | None = None,
    allow_handles: bool = True,
    step_ref_lookup: StepRefLookup | None = None,
) -> Any:
    """Recursively encode stage/workflow args into a collision-free self-describing wire JSON."""
    if step_ref_lookup is not None and (ref_target := step_ref_lookup(val)) is not None:
        return {
            _WIRE_TYPE_KEY: "step_ref",
            "step": int(ref_target[0]),
            "path": list(ref_target[1]),
        }
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, Enum):
        return {
            _WIRE_TYPE_KEY: "enum",
            "cls": _cls_ref(type(val)),
            "name": val.name,
            "value": encode_spec_value(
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
            encode_spec_value(val.meta, cas_client, local_store=local_store, allow_handles=False)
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
                encode_spec_value(
                    x,
                    cas_client,
                    local_store=local_store,
                    allow_handles=allow_handles,
                    step_ref_lookup=step_ref_lookup,
                )
                for x in val
            ],
        }
    if isinstance(val, list):
        return [
            encode_spec_value(
                x,
                cas_client,
                local_store=local_store,
                allow_handles=allow_handles,
                step_ref_lookup=step_ref_lookup,
            )
            for x in val
        ]
    if isinstance(val, Mapping):
        entries = [
            [
                encode_spec_value(k, cas_client, local_store=local_store, allow_handles=False),
                encode_spec_value(
                    v,
                    cas_client,
                    local_store=local_store,
                    allow_handles=allow_handles,
                    step_ref_lookup=step_ref_lookup,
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
        if non_init_fields and not _contains_step_ref(val, step_ref_lookup):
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
                f.name: encode_spec_value(
                    getattr(val, f.name),
                    cas_client,
                    local_store=local_store,
                    allow_handles=allow_handles,
                    step_ref_lookup=step_ref_lookup,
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
    meta = None if raw_meta is None else decode_spec_value(raw_meta, meta_t)
    return (
        Dir(ref, filename=fname, meta=meta)
        if kind == "dir"
        else File(ref, filename=fname, meta=meta)
    )


def _decode_tagged_node(
    node: Mapping[str, Any],
    inner: Any,
    origin: Any,
    *,
    step_resolver: StepRefResolver | None = None,
) -> Any:
    wtype = node.get(_WIRE_TYPE_KEY)
    if not isinstance(wtype, str):
        raise IntegrityError("RunSpec JSON object missing string '__work_type__' tag")

    if wtype == "step_ref":
        if step_resolver is None:
            raise IntegrityError("RunSpec step_ref is only valid inside subgraph steps")
        step_idx = node.get("step")
        raw_path = node.get("path", [])
        if isinstance(step_idx, bool) or not isinstance(step_idx, int) or step_idx < 0:
            raise IntegrityError(f"Invalid RunSpec step_ref step index: {step_idx!r}")
        if not isinstance(raw_path, list):
            raise IntegrityError(
                f"RunSpec step_ref path must be a list, got {type(raw_path).__name__}"
            )
        clean_path: list[str | int] = []
        for elem in raw_path:
            if isinstance(elem, bool):
                raise IntegrityError(f"RunSpec step_ref path element cannot be bool: {elem!r}")
            if isinstance(elem, int):
                if elem < 0:
                    raise IntegrityError(f"Negative step_ref path index not allowed: {elem!r}")
                clean_path.append(elem)
            elif isinstance(elem, str):
                if not elem or elem.startswith("__"):
                    raise IntegrityError(f"Invalid step_ref path segment: {elem!r}")
                clean_path.append(elem)
            else:
                raise IntegrityError(
                    f"Unsupported step_ref path element type: {type(elem).__name__}"
                )
        resolved = step_resolver(step_idx, clean_path)
        if inner not in (Any, object):
            if origin is File and not isinstance(resolved, File):
                raise TypeError(f"Expected File from step_ref, got {type(resolved).__name__}")
            if origin is Dir and not isinstance(resolved, Dir):
                raise TypeError(f"Expected Dir from step_ref, got {type(resolved).__name__}")
        return resolved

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
                        dec_val = decode_spec_value(node["value"], type(cand.value))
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
        dec_val = decode_spec_value(node["value"], type(member.value))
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
            return tuple(
                decode_spec_value(x, Any, step_resolver=step_resolver) for x in raw_items
            )
        if origin is tuple:
            return _decode_seq(
                inner,
                raw_items,
                lambda t, x: decode_spec_value(x, t, step_resolver=step_resolver),
                strict=True,
            )
        if origin is Sequence:
            elem_t = get_args(inner)[0] if get_args(inner) else Any
            return tuple(
                decode_spec_value(x, elem_t, step_resolver=step_resolver) for x in raw_items
            )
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
            dk = decode_spec_value(pair[0], k_t, step_resolver=step_resolver)
            if dk in out:
                raise ValueError(f"Duplicate decoded mapping key in RunSpec: {dk!r}")
            out[dk] = decode_spec_value(pair[1], v_t, step_resolver=step_resolver)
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
        return _decode_dc(
            dc_cls,
            raw_fields,
            lambda t, x: decode_spec_value(x, t, step_resolver=step_resolver),
            strict=True,
        )

    raise IntegrityError(f"Unknown RunSpec wire type: {wtype!r}")


def decode_spec_value(
    node: Any, tp: Any = Any, *, step_resolver: StepRefResolver | None = None
) -> Any:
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
                return decode_spec_value(node, arm, step_resolver=step_resolver)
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
        return _decode_tagged_node(node, inner, origin, step_resolver=step_resolver)

    if isinstance(node, list):
        if inner in (Any, object, list, Sequence):
            return [decode_spec_value(x, Any, step_resolver=step_resolver) for x in node]
        if origin in (list, Sequence):
            return _decode_seq(
                inner,
                node,
                lambda t, x: decode_spec_value(x, t, step_resolver=step_resolver),
                strict=True,
            )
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


def _contains_step_ref(val: Any, step_ref_lookup: StepRefLookup | None) -> bool:
    if step_ref_lookup is None:
        return False
    if step_ref_lookup(val) is not None:
        return True
    if isinstance(val, list | tuple):
        return any(_contains_step_ref(x, step_ref_lookup) for x in val)
    if isinstance(val, Mapping):
        return any(_contains_step_ref(v, step_ref_lookup) for v in val.values())
    if (
        dataclasses.is_dataclass(val)
        and not isinstance(val, type)
        and not isinstance(val, File | Dir | ModelRef)
    ):
        return any(
            _contains_step_ref(getattr(val, f.name), step_ref_lookup)
            for f in dataclasses.fields(val)
            if f.init
        )
    return False


def encode_call_kwargs(
    fn: Callable[..., Any],
    call_kwargs: Mapping[str, Any],
    cas_client: GcsCasClient,
    *,
    local_store: LocalStore | None = None,
    step_ref_lookup: StepRefLookup | None = None,
    step_index: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Encode stage/workflow kwargs into `(spec_inputs, spec_params)` with round-trip checks."""
    hints = _safe_hints(fn)
    spec_inputs: dict[str, Any] = {}
    spec_params: dict[str, Any] = {}
    for k, v in call_kwargs.items():
        has_ref = _contains_step_ref(v, step_ref_lookup)
        has_handle = _contains_handle(v)
        encoded = encode_spec_value(
            v,
            cas_client,
            local_store=local_store,
            allow_handles=(has_handle or has_ref),
            step_ref_lookup=step_ref_lookup,
        )
        wire = json.loads(json.dumps(encoded))
        if has_ref:
            if step_index is None:
                raise IntegrityError("step_ref encoding requires step_index")
            _validate_step_refs_in_node(wire, step_index=step_index)
            spec_inputs[k] = encoded
            continue
        decoded = decode_spec_value(wire, hints.get(k, Any))
        if not spec_roundtrip_matches(v, decoded):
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
    return spec_inputs, spec_params


def _validate_step_refs_in_node(node: Any, *, step_index: int) -> None:
    """Fail-closed static validation of `step_ref` DAG acyclicity and path safety."""
    if isinstance(node, Mapping):
        wtype = node.get(_WIRE_TYPE_KEY)
        if wtype == "step_ref":
            ref_idx = node.get("step")
            raw_path = node.get("path", [])
            if (
                isinstance(ref_idx, bool)
                or not isinstance(ref_idx, int)
                or not (0 <= ref_idx < step_index)
            ):
                raise IntegrityError(
                    f"Subgraph step {step_index} references invalid step index {ref_idx!r} "
                    f"(must be int in 0..{step_index - 1})"
                )
            if not isinstance(raw_path, list):
                raise IntegrityError(
                    f"Subgraph step_ref path must be a list, got {type(raw_path).__name__}"
                )
            for elem in raw_path:
                if isinstance(elem, bool):
                    raise IntegrityError(f"step_ref path element cannot be bool: {elem!r}")
                if isinstance(elem, int):
                    if elem < 0:
                        raise IntegrityError(f"Negative step_ref path index: {elem!r}")
                elif isinstance(elem, str):
                    if not elem or elem.startswith("__"):
                        raise IntegrityError(f"Invalid step_ref path segment: {elem!r}")
                else:
                    raise IntegrityError(
                        f"Unsupported step_ref path element: {type(elem).__name__}"
                    )
            return
        for v in node.values():
            _validate_step_refs_in_node(v, step_index=step_index)
    elif isinstance(node, list):
        for item in node:
            _validate_step_refs_in_node(item, step_index=step_index)


def _collect_wire_handle_refs(node: Any, out: list[ArtifactRef]) -> None:
    if isinstance(node, Mapping):
        if node.get(_WIRE_TYPE_KEY) == "handle":
            raw_ref = node.get("ref")
            if isinstance(raw_ref, Mapping):
                out.append(ArtifactRef.from_dict(raw_ref))
            return
        for v in node.values():
            _collect_wire_handle_refs(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_wire_handle_refs(item, out)


class _SubgraphInputPrefetcher:
    """Overlap future subgraph step external input hydration with earlier stages' compute."""

    def __init__(
        self,
        store: LocalStore,
        step_ext_refs: Sequence[tuple[ArtifactRef, ...]],
        *,
        stderr: TextIO | None = None,
    ) -> None:
        self._store = store
        self._step_ext_refs = tuple(step_ext_refs)
        self._stderr = stderr if stderr is not None else sys.stderr
        self._cond = threading.Condition()
        self._fg_active = 0
        self._current_step = -1
        self._started = False
        self._wakeup_seq = 0
        self._stop = threading.Event()
        self._active_cancel: threading.Event | None = None
        self._active_ref: ArtifactRef | None = None
        self._done: set[tuple[str, str]] = set()
        self._failed_refs: set[tuple[str, str]] = set()
        self._skipped_at_step: dict[tuple[str, str], int] = {}
        self._manifest_children: dict[str, tuple[str, ...]] = {}
        self._hydrated_bytes = 0
        self._hydrated_blobs = 0
        self._wall_s = 0.0
        self._thread: threading.Thread | None = None

    @staticmethod
    def _ref_key(ref: ArtifactRef) -> tuple[str, str]:
        return (ref.kind, ref.digest)

    def start(self) -> None:
        if self._store.backing_dir is None or len(self._step_ext_refs) < 2:
            return
        if not any(bool(refs) for refs in self._step_ext_refs[1:]):
            return
        self._thread = threading.Thread(
            target=self._run, name="work-subgraph-prefetch", daemon=True
        )
        self._thread.start()

    def advance_step(self, step_idx: int, *, all_inputs_local: bool = False) -> None:
        with self._cond:
            self._current_step = step_idx
            if all_inputs_local:
                self._started = True
            self._wakeup_seq += 1
            self._cond.notify_all()

    @staticmethod
    def _ref_overlaps_digests(
        store: LocalStore, ref: ArtifactRef, needed_digests: AbstractSet[str]
    ) -> bool:
        if ref.digest in needed_digests:
            return True
        if ref.kind != "manifest":
            return False
        children = store.expand_local_manifest_digests(ref.digest, ignore_corrupt=True)
        return children is not None and any(cd in needed_digests for cd in children)

    def on_hydrate_start(self, needed_digests: AbstractSet[str] | None = None) -> None:
        with self._cond:
            self._fg_active += 1
            active_cancel = self._active_cancel
            active_ref = self._active_ref
            if active_cancel is not None and needed_digests is None:
                active_cancel.set()
                active_cancel = None
            self._cond.notify_all()
        if (
            active_cancel is not None
            and active_ref is not None
            and needed_digests is not None
            and not self._ref_overlaps_digests(self._store, active_ref, needed_digests)
        ):
            with self._cond:
                if self._active_cancel is active_cancel:
                    active_cancel.set()

    def on_hydrate_end(self, succeeded: bool) -> None:
        with self._cond:
            self._fg_active = max(0, self._fg_active - 1)
            if succeeded:
                self._started = True
            self._wakeup_seq += 1
            self._cond.notify_all()

    @staticmethod
    def _ref_fully_local(
        store: LocalStore,
        ref: ArtifactRef,
        *,
        manifest_children: dict[str, tuple[str, ...]] | None = None,
    ) -> bool:
        if ref.kind != "manifest":
            return store.blob_path(ref.digest).is_file()
        if not store.blob_path(ref.digest).is_file():
            return False
        children = (
            manifest_children.get(ref.digest) if manifest_children is not None else None
        )
        if children is None:
            children = store.expand_local_manifest_digests(ref.digest, ignore_corrupt=True)
            if children is None:
                return False
            if manifest_children is not None:
                manifest_children[ref.digest] = children
        return all(store.blob_path(cd).is_file() for cd in children)

    def _pick_next_pending_ref(self, cur_step: int) -> tuple[ArtifactRef, int] | None:
        start_i = max(1, cur_step + 1)
        for s_idx in range(start_i, len(self._step_ext_refs)):
            for ref in self._step_ext_refs[s_idx]:
                key = self._ref_key(ref)
                with self._cond:
                    if key in self._failed_refs:
                        continue
                    if self._skipped_at_step.get(key) == cur_step:
                        continue
                if self._ref_fully_local(
                    self._store, ref, manifest_children=self._manifest_children
                ):
                    with self._cond:
                        self._done.add(key)
                        self._skipped_at_step.pop(key, None)
                    continue
                with self._cond:
                    self._done.discard(key)
                return ref, cur_step
        return None

    def _run(self) -> None:
        while True:
            with self._cond:
                while not self._stop.is_set() and (not self._started or self._fg_active > 0):
                    self._cond.wait()
                if self._stop.is_set():
                    return
                cur_step = self._current_step
                seq_before = self._wakeup_seq
            picked = self._pick_next_pending_ref(cur_step)
            if picked is None:
                with self._cond:
                    if (
                        not self._stop.is_set()
                        and self._wakeup_seq == seq_before
                        and self._current_step == cur_step
                    ):
                        self._cond.wait()
                continue
            nxt, picked_step = picked
            nxt_key = self._ref_key(nxt)
            with self._cond:
                if self._stop.is_set():
                    return
                if not self._started or self._fg_active > 0:
                    continue
                call_cancel = threading.Event()
                self._active_cancel = call_cancel
                self._active_ref = nxt
            t0 = time.monotonic()
            bg_before = self._store.backing_stats()
            fully_local = False
            paused = False
            failed_or_paused = False
            try:
                try:
                    self._store.prefetch_refs(
                        [nxt],
                        cancel_event=call_cancel,
                        non_evicting=True,
                        background=True,
                    )
                    if self._stop.is_set():
                        return
                    paused = call_cancel.is_set()
                    if not paused:
                        fully_local = self._ref_fully_local(
                            self._store, nxt, manifest_children=self._manifest_children
                        )
                except _HydrationCancelled:
                    if self._stop.is_set():
                        return
                    paused = True
                except (
                    OSError,
                    RuntimeError,
                    ValueError,
                    UnicodeDecodeError,
                    json.JSONDecodeError,
                    CasMissError,
                    IntegrityError,
                ) as exc:
                    if self._stop.is_set():
                        return
                    paused = call_cancel.is_set()
                    if not paused:
                        self._stderr.write(
                            f"[work] prefetch warning ({nxt.digest[:19]}): "
                            f"{type(exc).__name__}: {exc}\n"
                        )
                        self._stderr.flush()
                    with self._cond:
                        if paused:
                            pass
                        elif isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
                            self._skipped_at_step[nxt_key] = picked_step
                        else:
                            # Never abort an earlier stage; foreground owning step fails loud.
                            self._failed_refs.add(nxt_key)
                    failed_or_paused = True
            finally:
                bg_after = self._store.backing_stats()
                dh_b = bg_after.bg_hydrated_bytes - bg_before.bg_hydrated_bytes
                dh_n = bg_after.bg_hydrated_blobs - bg_before.bg_hydrated_blobs
                dt = max(0.0, time.monotonic() - t0)
                with self._cond:
                    if dh_b > 0 or dh_n > 0:
                        self._hydrated_bytes += dh_b
                        self._hydrated_blobs += dh_n
                        self._wall_s += dt
                    if self._active_cancel is call_cancel:
                        self._active_cancel = None
                        self._active_ref = None
            if failed_or_paused or paused:
                continue
            with self._cond:
                if fully_local:
                    self._done.add(nxt_key)
                    self._skipped_at_step.pop(nxt_key, None)
                else:
                    # Skipped or partially skipped due to capacity cap; retry after step advances.
                    self._skipped_at_step[nxt_key] = picked_step

    def close(self) -> tuple[int, int, float]:
        self._stop.set()
        with self._cond:
            self._wakeup_seq += 1
            if self._active_cancel is not None:
                self._active_cancel.set()
            self._cond.notify_all()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        with self._cond:
            return self._hydrated_bytes, self._hydrated_blobs, self._wall_s


def _collect_wire_step_refs(node: Any, out: set[int]) -> None:
    if isinstance(node, Mapping):
        if node.get(_WIRE_TYPE_KEY) == "step_ref":
            idx = node.get("step")
            if isinstance(idx, int) and not isinstance(idx, bool):
                out.add(idx)
            return
        for v in node.values():
            _collect_wire_step_refs(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_wire_step_refs(item, out)


def _traverse_step_output(val: Any, path: Sequence[str | int]) -> Any:
    """Safely extract a nested field/element from a prior step's concrete output."""
    cur = val
    for seg in path:
        if isinstance(seg, int):
            if not isinstance(cur, tuple | list):
                raise IntegrityError(
                    f"Cannot index {type(cur).__name__} with int step_ref segment {seg}"
                )
            if not (0 <= seg < len(cur)):
                raise IntegrityError(
                    f"step_ref index {seg} out of range for length {len(cur)}"
                )
            cur = cur[seg]
        else:
            if not seg or seg.startswith("__"):
                raise IntegrityError(f"Invalid step_ref attribute segment: {seg!r}")
            if isinstance(cur, Mapping):
                if seg not in cur:
                    raise IntegrityError(f"step_ref key {seg!r} missing from mapping output")
                cur = cur[seg]
            elif dataclasses.is_dataclass(cur) and not isinstance(cur, type):
                valid = {f.name for f in dataclasses.fields(cur)}
                if seg not in valid:
                    raise IntegrityError(
                        f"step_ref field {seg!r} missing from {type(cur).__name__}"
                    )
                cur = getattr(cur, seg)
            else:
                raise IntegrityError(
                    f"Cannot access field {seg!r} on step_ref output of type "
                    f"{type(cur).__name__}"
                )
    return cur


@dataclass(frozen=True)
class SubgraphStepSpec:
    """One `@stage` invocation inside a coalesced single-container `RunSpec`."""

    step_id: str
    target_ref: str
    inputs: dict[str, Any]
    params: dict[str, Any]
    return_output: bool = True

    def __post_init__(self) -> None:
        validate_slot(self.step_id)
        validate_target_ref(self.target_ref)
        if not isinstance(self.return_output, bool):
            raise ValueError(
                f"SubgraphStepSpec.return_output must be bool, got {self.return_output!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "target_ref": self.target_ref,
            "inputs": self.inputs,
            "params": self.params,
            "return_output": self.return_output,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SubgraphStepSpec:
        if not isinstance(data, Mapping):
            raise IntegrityError(
                f"SubgraphStepSpec must be a mapping, got {type(data).__name__}"
            )
        sid, tref = data.get("step_id"), data.get("target_ref")
        inp, par = data.get("inputs", {}), data.get("params", {})
        ret_out = data.get("return_output", True)
        if not isinstance(sid, str) or not isinstance(tref, str):
            raise IntegrityError("SubgraphStepSpec.step_id and target_ref must be str")
        if not isinstance(inp, Mapping) or not isinstance(par, Mapping):
            raise IntegrityError("SubgraphStepSpec.inputs and params must be mappings")
        if not isinstance(ret_out, bool):
            raise IntegrityError("SubgraphStepSpec.return_output must be bool")
        try:
            return cls(
                step_id=sid,
                target_ref=tref,
                inputs=dict(inp),
                params=dict(par),
                return_output=ret_out,
            )
        except ValueError as exc:
            raise IntegrityError(f"Invalid SubgraphStepSpec: {exc}") from exc


@dataclass(frozen=True)
class StepRunResult:
    """Per-step serialized output & provenance returned by a coalesced subgraph run."""

    step_id: str
    stage_outputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    stage_meta: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_slot(self.step_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "stage_outputs": self.stage_outputs,
            "stage_meta": self.stage_meta,
            "provenance": self.provenance,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StepRunResult:
        if not isinstance(data, Mapping):
            raise IntegrityError(f"StepRunResult must be a mapping, got {type(data).__name__}")
        sid = data.get("step_id")
        so = data.get("stage_outputs", {})
        sm = data.get("stage_meta", {})
        pr = data.get("provenance", {})
        if not isinstance(sid, str):
            raise IntegrityError("StepRunResult.step_id must be str")
        if (
            not isinstance(so, Mapping)
            or not isinstance(sm, Mapping)
            or not isinstance(pr, Mapping)
        ):
            raise IntegrityError("StepRunResult outputs/meta/provenance must be mappings")
        try:
            return cls(
                step_id=sid,
                stage_outputs={str(k): dict(v) for k, v in so.items()},
                stage_meta=dict(sm),
                provenance=dict(pr),
            )
        except ValueError as exc:
            raise IntegrityError(f"Invalid StepRunResult: {exc}") from exc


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
    steps: tuple[SubgraphStepSpec, ...] = ()
    expected_stage_code_digest: str | None = None
    stage_digests: dict[str, str] = field(default_factory=dict)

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
        try:
            if self.expected_stage_code_digest is not None:
                validate_digest(self.expected_stage_code_digest)
            for ref, digest in self.stage_digests.items():
                validate_target_ref(ref)
                validate_digest(digest)
        except ValueError as exc:
            raise IntegrityError("Invalid expected stage code digest or reference") from exc
        if self.steps and self.stage_digests:
            if set(self.stage_digests) != {step.target_ref for step in self.steps}:
                raise IntegrityError("Incomplete subgraph stage digests")
        elif self.stage_digests and self.expected_stage_code_digest is None:
            raise IntegrityError("Missing workflow code digest")
        if self.committed_overlay:
            if not (self.stage_digests if self.steps else self.expected_stage_code_digest):
                raise ValueError("Clean RunSpec overlay requires expected stage code digests")
        if self.steps:
            seen_ids: set[str] = set()
            for idx, step in enumerate(self.steps):
                if step.step_id in seen_ids:
                    raise IntegrityError(f"Duplicate SubgraphStepSpec.step_id: {step.step_id!r}")
                seen_ids.add(step.step_id)
                _validate_step_refs_in_node(step.inputs, step_index=idx)
                _validate_step_refs_in_node(step.params, step_index=idx)

    @property
    def committed_overlay(self) -> bool:
        return not self.dirty and bool(self.dirty_bundle_ref or self.dirty_deleted_paths)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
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
        if self.expected_stage_code_digest is not None:
            d["expected_stage_code_digest"] = self.expected_stage_code_digest
        if self.stage_digests:
            d["stage_digests"] = self.stage_digests
        if self.committed_overlay:
            # Workers that do not verify clean overlays must reject this request.
            d["kind"] = "work_run_spec/v1"
        if self.steps:
            d["steps"] = [s.to_dict() for s in self.steps]
        return d

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunSpec:
        if not isinstance(data, Mapping):
            raise IntegrityError(f"RunSpec must be a mapping, got {type(data).__name__}")
        if data.get("kind") not in ("work_run_spec/v0", "work_run_spec/v1"):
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
        steps_raw = data.get("steps", ())
        if isinstance(steps_raw, str | bytes) or not isinstance(steps_raw, Sequence):
            raise IntegrityError(
                f"RunSpec.steps must be a sequence, got {type(steps_raw).__name__}"
            )
        steps = tuple(SubgraphStepSpec.from_dict(item) for item in steps_raw)
        expected = data.get("expected_stage_code_digest")
        digests = data.get("stage_digests", {})
        if not isinstance(digests, Mapping):
            raise IntegrityError("RunSpec.stage_digests must be a mapping")
        committed = not dirty_raw and (b_raw is not None or bool(deleted_paths))
        if committed != (data["kind"] == "work_run_spec/v1"):
            raise IntegrityError("RunSpec version does not match overlay")
        if committed and not (digests if steps else expected):
            raise IntegrityError("Clean overlay missing expected stage code digests")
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
            steps=steps,
            expected_stage_code_digest=expected,
            stage_digests=dict(digests),
        )


def validate_slot(slot: str) -> str:
    if not isinstance(slot, str) or not _SLOT_RE.match(slot) or ".." in slot:
        raise ValueError(f"Invalid output slot name: {slot!r}")
    return slot


@dataclass(frozen=True)
class OutputArtifact:
    slot: str
    filename: str
    ref: ArtifactRef

    def __post_init__(self) -> None:
        validate_slot(self.slot)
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
    step_results: tuple[StepRunResult, ...] = ()
    container_io: ContainerIoStats | None = None
    container_wall_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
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
        if self.step_results:
            d["step_results"] = [sr.to_dict() for sr in self.step_results]
        if self.container_io is not None:
            d["container_io"] = self.container_io.to_dict()
        if self.container_wall_s > 0.0:
            d["container_wall_s"] = self.container_wall_s
        return d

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
        steps_raw = data.get("step_results", ())
        cio_raw = data.get("container_io")
        cwall_raw = data.get("container_wall_s", 0.0)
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
        if isinstance(steps_raw, str | bytes) or not isinstance(steps_raw, Sequence):
            raise IntegrityError(
                f"RunResult.step_results must be a sequence, got {type(steps_raw).__name__}"
            )
        if isinstance(cwall_raw, bool) or not isinstance(cwall_raw, int | float):
            raise IntegrityError(f"Invalid RunResult.container_wall_s: {cwall_raw!r}")
        cwall_f = float(cwall_raw)
        if not math.isfinite(cwall_f) or cwall_f < 0.0:
            raise IntegrityError(f"Invalid RunResult.container_wall_s: {cwall_raw!r}")
        return cls(
            run_id=str(data["run_id"]),
            status=status,
            outputs=tuple(OutputArtifact.from_dict(o) for o in outputs_raw),
            stage_outputs={str(k): dict(v) for k, v in so_raw.items()},
            stage_meta=dict(sm_raw),
            provenance=dict(prov_raw),
            error=str(data.get("error", "")),
            stage_runs=tuple(StageRunRecord.from_dict(r) for r in sr_raw),
            step_results=tuple(StepRunResult.from_dict(s) for s in steps_raw),
            container_io=(
                ContainerIoStats.from_dict(cio_raw) if cio_raw is not None else None
            ),
            container_wall_s=cwall_f,
        )


def parse_pull_spec(raw_values: Sequence[str] | None) -> PullSpec:
    """Parse repeatable/comma-separated `--pull` / `--slot` options into slots or `'all'`."""
    if not raw_values:
        return None
    parsed: list[str] = []
    seen: set[str] = set()
    has_all = False
    for raw in raw_values:
        if not raw or not raw.strip():
            raise ValueError("Pull slot specification must be non-empty")
        for part in raw.split(","):
            slot = part.strip()
            if not slot:
                raise ValueError(f"Empty slot name in pull specification: {raw!r}")
            if slot == "all":
                has_all = True
                continue
            validate_slot(slot)
            if slot not in seen:
                seen.add(slot)
                parsed.append(slot)
    if has_all:
        if parsed:
            raise ValueError("Cannot combine 'all' with explicit slot names in --pull")
        return "all"
    if not parsed:
        raise ValueError("Pull slot specification must be non-empty")
    return tuple(parsed)


def resolve_pull_slots(
    items: Sequence[tuple[str, _T]],
    *,
    pull_slots: PullSpec,
) -> list[tuple[str, _T]]:
    """Select requested slots (`None` -> empty, `'all'` -> all, else fail-loud exact match)."""
    if pull_slots is None:
        return []
    if pull_slots == "all":
        return list(items)
    available = {slot for slot, _ in items}
    requested = set(pull_slots)
    if unknown := sorted(requested - available):
        avail_s = ", ".join(sorted(available)) or "<none>"
        raise ValueError(f"Unknown output slot(s): {', '.join(unknown)} (available: {avail_s})")
    return [(slot, val) for slot, val in items if slot in requested]


def validate_static_pull_spec(target: Any, *, pull_slots: PullSpec) -> None:
    """Fail fast at $0 if a flat dataclass return type lacks requested `--pull` slots."""
    if not isinstance(pull_slots, tuple):
        return
    fn = target.fn if isinstance(target, Stage | Workflow) else target
    if not callable(fn):
        return
    ret = _unwrap_opt(_safe_hints(fn).get("return", Any))
    if not (isinstance(ret, type) and dataclasses.is_dataclass(ret)):
        return
    hints = _safe_hints(ret)
    handle_slots: list[str] = []
    for f in dataclasses.fields(ret):
        ft = _unwrap_opt(hints.get(f.name, Any))
        origin = get_origin(ft) or ft
        if origin in (File, Dir):
            handle_slots.append(f.name)
            continue
        if (
            ft in (Any, object)
            or origin in (list, tuple, Sequence, dict, Mapping)
            or (isinstance(ft, type) and dataclasses.is_dataclass(ft))
            or bool(get_args(ft))
        ):
            return
    if unknown := sorted(set(pull_slots) - set(handle_slots)):
        avail_s = ", ".join(sorted(handle_slots)) or "<none>"
        raise ValueError(
            f"Unknown output slot(s) for {ret.__name__}: "
            f"{', '.join(unknown)} (available: {avail_s})"
        )


def enrich_output_artifact(
    item: OutputArtifact, get_bytes: Callable[[str], bytes]
) -> OutputArtifact:
    """Populate missing `payload_bytes`/`file_count` on legacy manifest `OutputArtifact`s."""
    if item.ref.kind != "manifest" or (
        item.ref.payload_bytes is not None and item.ref.file_count is not None
    ):
        return item
    pb, fc = manifest_payload_stats(get_bytes(item.ref.digest))
    return OutputArtifact(
        slot=item.slot,
        filename=item.filename,
        ref=dataclasses.replace(item.ref, payload_bytes=pb, file_count=fc),
    )


def format_output_manifest(
    run_id: str, outputs: Sequence[OutputArtifact], *, header: str = ""
) -> str:
    """Render a compact output manifest table (`run_id`, slot, digest, payload bytes, files)."""
    lines: list[str] = []
    if header:
        lines.append(header)
    lines.append(f"run_id: {run_id}")
    if not outputs:
        lines.append("  (no artifact outputs)")
        return "\n".join(lines) + "\n"
    total_bytes = sum(item.ref.effective_payload_bytes for item in outputs)
    total_files = sum(
        item.ref.file_count if item.ref.file_count is not None else 1 for item in outputs
    )
    for item in outputs:
        fc = item.ref.file_count
        fc_s = f"{fc} file{'s' if fc != 1 else ''}" if fc is not None else "? files"
        lines.append(
            f"  {item.slot:<24} {item.ref.digest[:19]}...  "
            f"{format_bytes(item.ref.effective_payload_bytes):>10}  ({fc_s})"
        )
    lines.append(
        f"Total: {len(outputs)} slot(s), {format_bytes(total_bytes)}, {total_files} file(s)"
    )
    lines.append(f"Pull with: work pull {run_id} --slot <slot>")
    return "\n".join(lines) + "\n"


def build_run_manifest_record(
    *,
    run_id: str,
    target_name: str,
    outputs: Sequence[OutputArtifact],
    slot_targets: Mapping[str, str] | None = None,
    bucket: str = "",
    cas_prefix: str = "",
    project: str = "",
    result_object: str = "",
    cached: bool = False,
) -> dict[str, Any]:
    """Build local CAS run manifest record persisted for `work pull <run_id>`."""
    out_entries: list[dict[str, Any]] = []
    for item in outputs:
        entry = item.to_dict()
        if slot_targets is not None and item.slot in slot_targets:
            entry["target"] = slot_targets[item.slot]
        else:
            entry["target"] = target_name
        out_entries.append(entry)
    return {
        "kind": "work_run_manifest/v0",
        "run_id": run_id,
        "target": target_name,
        "bucket": bucket,
        "cas_prefix": cas_prefix,
        "project": project,
        "result_object": result_object,
        "cached": cached,
        "outputs": out_entries,
    }


def _load_target_from_ref(target_ref: str) -> Stage[Any, Any] | Workflow[Any, Any]:
    mod_name, attr = validate_target_ref(target_ref)
    obj = getattr(importlib.import_module(mod_name), attr)
    if not isinstance(obj, Stage | Workflow):
        raise TypeError(f"{target_ref!r} is not a work @stage or @workflow")
    return obj


def _overlay_paths(entries: Sequence[str], base: Path, overlay: Path) -> list[str]:
    """Give mirrored import roots priority, preserving their order before changing cwd."""
    mirrored, external = [], []
    for entry in entries:
        path = Path(entry).resolve()
        if path.is_relative_to(base):
            mirrored.append(str(overlay / path.relative_to(base)))
        else:
            external.append(str(path))
    return list(dict.fromkeys([str(overlay), *mirrored, *external]))


def _evict_modules_under(root: Path, packages: Sequence[str] = ()) -> None:
    # Inspect namespace paths before removing any of their parent packages.
    evict: list[str] = []
    for name in list(sys.modules):
        package = name.partition(".")[0]
        if package in packages and package != __package__:
            evict.append(name)
            continue
        if (mod := sys.modules.get(name)) is None:
            continue
        source = vars(mod).get("__file__")
        paths = vars(mod).get("__path__") or ()
        if (
            (isinstance(source, str) and Path(source).resolve().is_relative_to(root))
            or any(isinstance(p, str) and Path(p).resolve().is_relative_to(root) for p in paths)
        ):
            evict.append(name)
    if __name__ in evict:
        raise IntegrityError("The running worker SDK must be installed outside the app overlay")
    for name in evict:
        del sys.modules[name]


def target_digest(
    target: Stage[Any, Any] | Workflow[Any, Any], root: Path, *, verify: bool = False,
) -> str:
    """Fingerprint project code and optionally verify the worker's import origins."""
    modules: dict[str, Path] = {}
    digest, files = stage_code_digest(
        target.fn, project_roots=[root],
        module_paths=modules if verify else None,
        data_files=target.data_files if isinstance(target, Stage) else (),
        dynamic_modules=target.dynamic_modules if isinstance(target, Stage) else (),
    )
    if verify:
        entry = target.fn.__module__
        outside = any(Path(p).is_absolute() for p in files)
        if entry not in modules or entry not in sys.modules or outside:
            raise IntegrityError("Stage source or data outside effective source tree")
        for name, path in modules.items():
            # Check lazy imports too, without executing their module bodies.
            module = sys.modules.get(name)
            spec = module_spec(name)
            if path.is_dir():
                locations = spec.submodule_search_locations if spec and not spec.origin else None
                if not locations or Path(next(iter(locations))).resolve() != path:
                    raise IntegrityError(f"Stage namespace {name!r} did not load from {path}")
                continue
            if (
                not spec or not spec.origin or Path(spec.origin).resolve() != path
                or (module and (not module.__file__ or Path(module.__file__).resolve() != path))
            ):
                raise IntegrityError(f"Stage module {name!r} did not load from {path}")
    return digest


def _verified_target(
    ref: str, root: Path, expected: str | None,
) -> Stage[Any, Any] | Workflow[Any, Any]:
    if expected is None:
        return _load_target_from_ref(ref)
    try:
        target = _load_target_from_ref(ref)
        actual = target_digest(target, root, verify=True)
    except (ImportError, AttributeError, TypeError, OSError, SyntaxError, ValueError) as exc:
        raise IntegrityError(f"Cannot verify stage code for {ref}") from exc
    if actual != expected:
        raise IntegrityError(f"Stage code digest mismatch for {ref}")
    return target


def execute_run_spec(
    spec_path: Path,
    *,
    cas_dir: Path,
    backing_dir: Path | None = None,
    backing_gcs: BackingBlobBackend | None = None,
    app_src: Path | None = None,
    scratch_src: Path | None = None,
    models_lock_path: Path | None = None,
    models_root: Path | None = None,
    pre_exec_hook: Callable[[], Any] | None = None,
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

    max_local_bytes = parse_max_local_cas_bytes(os.environ.get("WORK_MAX_LOCAL_CAS_GB"))
    eff_backing_gcs: BackingBlobBackend | None = (
        backing_gcs if backing_gcs is not None else backing_gcs_from_env()
    )
    container_t0 = time.monotonic()
    with LocalStore(
        Path(cas_dir),
        backing_dir=eff_backing,
        backing_gcs=eff_backing_gcs,
        identity_hex=spec.identity_hex,
        async_backing=True,
        max_local_bytes=max_local_bytes,
    ) as store:
        ex: LocalInProcExecutor | None = None
        try:
            if pre_exec_hook is not None:
                pre_exec_hook()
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
                refs = [step.target_ref for step in spec.steps] or [spec.target_ref]
                packages = [validate_target_ref(ref)[0].partition(".")[0] for ref in refs]
                _evict_modules_under(base_src, packages)
                sys.path[:] = _overlay_paths(sys.path, base_src, eff_src)
                pythonpath = os.environ.get("PYTHONPATH")
                pp = pythonpath.split(os.pathsep) if pythonpath else []
                # Startup hooks may have added nested roots only to the parent interpreter.
                roots = [p for p in sys.path if Path(p).is_relative_to(eff_src)]
                child_paths = [*roots, *_overlay_paths(pp, base_src, eff_src)]
                os.environ["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(child_paths))
                refresh_import_caches()
            else:
                if str(eff_src) not in sys.path:
                    sys.path.insert(0, str(eff_src))
                raw_pp = old_pythonpath.split(os.pathsep) if old_pythonpath else []
                pp_parts = [p for p in raw_pp if p]
                if str(eff_src) not in pp_parts:
                    os.environ["PYTHONPATH"] = os.pathsep.join([str(eff_src), *pp_parts])
            os.chdir(eff_src)

            if models_lock_path is not None:
                ml_p = Path(models_lock_path)
                if not ml_p.is_file():
                    raise FileNotFoundError(f"Models lockfile not found: {ml_p}")
                models_lock = load_models_lock(ml_p)
            else:
                default_ml = eff_src / "models.lock.json"
                models_lock = load_models_lock(default_ml) if default_ml.is_file() else {}

            if spec.steps:
                # A rejected later step must not let earlier steps publish AC records.
                targets: list[Stage[Any, Any]] = []
                step_ext_refs: list[tuple[ArtifactRef, ...]] = []
                step_dep_indices: list[frozenset[int]] = []
                for st_spec in spec.steps:
                    ref = st_spec.target_ref
                    obj = _verified_target(ref, eff_src, spec.stage_digests.get(ref))
                    if not isinstance(obj, Stage):
                        raise IntegrityError(f"Subgraph step {ref!r} must resolve to a @stage")
                    targets.append(obj)
                    raw_refs: list[ArtifactRef] = []
                    _collect_wire_handle_refs(st_spec.inputs, raw_refs)
                    _collect_wire_handle_refs(st_spec.params, raw_refs)
                    dedup_refs: list[ArtifactRef] = []
                    seen_keys: set[tuple[str, str]] = set()
                    for r in raw_refs:
                        key = (r.kind, r.digest)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            dedup_refs.append(r)
                    step_ext_refs.append(tuple(dedup_refs))
                    refs_here: set[int] = set()
                    _collect_wire_step_refs(st_spec.inputs, refs_here)
                    _collect_wire_step_refs(st_spec.params, refs_here)
                    step_dep_indices.append(frozenset(refs_here))

                eff_stderr_pf = stderr or sys.stderr
                prefetcher = _SubgraphInputPrefetcher(
                    store, step_ext_refs, stderr=eff_stderr_pf
                )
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
                    release_backed_inputs=True,
                    on_hydrate_start=prefetcher.on_hydrate_start,
                    on_hydrate_end=prefetcher.on_hydrate_end,
                    expected_stage_digests=spec.stage_digests or None,
                    stderr=eff_stderr_pf,
                )

                step_values: list[Any] = []
                step_out_refs: list[tuple[ArtifactRef, ...]] = []
                step_results: list[StepRunResult] = []
                all_out_artifacts: list[OutputArtifact] = []
                last_stage_outputs: dict[str, dict[str, Any]] = {}
                last_stage_meta: dict[str, Any] = {}

                prefetcher.start()
                try:
                    with use_executor(ex):
                        for idx, st_spec in enumerate(spec.steps):
                            st_obj = targets[idx]
                            # Touch farthest-future steps first, nearer-future next, and current
                            # step LAST so LRU priority strictly prefers nearer consumers.
                            live_future_refs: list[ArtifactRef] = []
                            touch_order: list[ArtifactRef] = []
                            for fut_i in range(len(spec.steps) - 1, idx, -1):
                                live_future_refs.extend(step_ext_refs[fut_i])
                                touch_order.extend(step_ext_refs[fut_i])
                                for prev_i in range(idx):
                                    if prev_i in step_dep_indices[fut_i]:
                                        live_future_refs.extend(step_out_refs[prev_i])
                                        touch_order.extend(step_out_refs[prev_i])
                            current_step_refs: list[ArtifactRef] = list(step_ext_refs[idx])
                            for prev_i in range(idx):
                                if prev_i in step_dep_indices[idx]:
                                    current_step_refs.extend(step_out_refs[prev_i])
                            touch_order.extend(current_step_refs)
                            ex.set_keep_backed_refs(live_future_refs)
                            store.touch_refs(touch_order, ignore_corrupt_manifests=True)
                            prefetcher.advance_step(
                                idx,
                                all_inputs_local=not store.missing_ref_digests(
                                    current_step_refs, ignore_corrupt_manifests=True
                                ),
                            )

                            def _resolve_ref(
                                ref_idx: int,
                                path: Sequence[str | int],
                                _cur_idx: int = idx,
                            ) -> Any:
                                if not (0 <= ref_idx < _cur_idx):
                                    raise IntegrityError(
                                        f"Step {_cur_idx} cannot reference step {ref_idx}"
                                    )
                                return _traverse_step_output(step_values[ref_idx], path)

                            st_hints = _safe_hints(st_obj.fn)
                            st_kwargs: dict[str, Any] = {
                                k: decode_spec_value(
                                    n, st_hints.get(k, Any), step_resolver=_resolve_ref
                                )
                                for k, n in st_spec.inputs.items()
                            }
                            for k, v in st_spec.params.items():
                                st_kwargs[k] = decode_spec_value(
                                    v, st_hints.get(k, Any), step_resolver=_resolve_ref
                                )
                            val = st_obj.run(**st_kwargs)
                            step_values.append(val)
                            out_refs = tuple(
                                dict.fromkeys(
                                    h.ref
                                    for _, h in collect_output_handles(val)
                                    if h.ref is not None
                                )
                            )
                            step_out_refs.append(out_refs)
                            st_outputs, st_meta = serialize_stage_output(val, store)
                            st_prov = (
                                ex.last_provenance.to_dict()
                                if ex.last_provenance is not None else {}
                            )
                            if st_spec.return_output:
                                step_results.append(
                                    StepRunResult(
                                        step_id=st_spec.step_id,
                                        stage_outputs=st_outputs,
                                        stage_meta=st_meta,
                                        provenance=st_prov,
                                    )
                                )
                            last_stage_outputs, last_stage_meta = st_outputs, st_meta
                            if idx == len(spec.steps) - 1:
                                all_out_artifacts = [
                                    enrich_output_artifact(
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
                                        ),
                                        store.get_bytes,
                                    )
                                    for slot, h in collect_output_handles(val)
                                ]
                finally:
                    pf_bytes, pf_blobs, pf_wall_s = prefetcher.close()
                if pf_bytes > 0:
                    pf_s = max(1e-6, pf_wall_s)
                    pf_stats = store.backing_stats()
                    eff_stderr_pf.write(
                        f"[work] prefetch: {format_bytes(pf_bytes)} "
                        f"({pf_blobs} blob{'s' if pf_blobs != 1 else ''}) "
                        f"in {pf_s:.1f}s ({format_transfer_rate(pf_bytes, pf_s)}, "
                        f"via={pf_stats.transport})\n"
                    )
                    eff_stderr_pf.flush()
                out_artifacts = tuple(all_out_artifacts)
                stage_outputs, stage_meta = last_stage_outputs, last_stage_meta
                prov_dict = ex.last_provenance.to_dict() if ex.last_provenance is not None else {}
                final_step_results = tuple(step_results)
            else:
                target_obj = _verified_target(
                    spec.target_ref, eff_src, spec.expected_stage_code_digest
                )
                expected_stages = None
                if spec.expected_stage_code_digest is not None:
                    if isinstance(target_obj, Workflow):
                        expected_stages = spec.stage_digests
                        for ref, digest in expected_stages.items():
                            if not isinstance(_verified_target(ref, eff_src, digest), Stage):
                                raise IntegrityError(f"Expected a workflow stage at {ref!r}")
                    else:
                        fn = target_obj.fn
                        ref = f"{fn.__module__}:{fn.__qualname__}"
                        expected_stages = {ref: spec.expected_stage_code_digest}
                hints = _safe_hints(target_obj.fn)
                call_kwargs: dict[str, Any] = {
                    k: decode_spec_value(n, hints.get(k, Any)) for k, n in spec.inputs.items()
                }
                for k, v in spec.params.items():
                    call_kwargs[k] = decode_spec_value(v, hints.get(k, Any))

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
                    release_backed_inputs=isinstance(target_obj, Stage),
                    expected_stage_digests=expected_stages,
                    stderr=stderr or sys.stderr,
                )
                with use_executor(ex):
                    raw_out = (
                        target_obj.run(**call_kwargs)
                        if isinstance(target_obj, Stage)
                        else target_obj(**call_kwargs)
                    )

                out_artifacts = tuple(
                    enrich_output_artifact(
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
                        ),
                        store.get_bytes,
                    )
                    for slot, h in collect_output_handles(raw_out)
                )
                stage_outputs, stage_meta = serialize_stage_output(raw_out, store)
                prov_dict = ex.last_provenance.to_dict() if ex.last_provenance is not None else {}
                final_step_results = ()

            # Flush ALL async backing uploads (blobs before AC) BEFORE publishing result.json!
            flush_t0 = time.monotonic()
            store.flush()
            flush_s = time.monotonic() - flush_t0
            b_stats = store.backing_stats()
            if b_stats.mirrored_bytes > 0:
                mirror_s = max(b_stats.mirror_wall_s, flush_s, 1e-6)
                eff_stderr = stderr or sys.stderr
                eff_stderr.write(
                    f"[work] mirror: {format_bytes(b_stats.mirrored_bytes)} "
                    f"({b_stats.mirrored_blobs} blob{'s' if b_stats.mirrored_blobs != 1 else ''}) "
                    f"in {mirror_s:.1f}s "
                    f"({format_transfer_rate(b_stats.mirrored_bytes, mirror_s)}, "
                    f"flush {flush_s:.1f}s, via={b_stats.transport})\n"
                )
                eff_stderr.flush()
            container_wall_s = max(0.0, round(time.monotonic() - container_t0, 4))
            c_io = ContainerIoStats(
                run_id=spec.run_id,
                ts_ms=int(time.time() * 1000),
                runner_node=spec.target_name,
                hydrated_bytes=b_stats.hydrated_bytes,
                hydrate_s=round(b_stats.hydrate_wall_s, 4),
                mirrored_bytes=b_stats.mirrored_bytes,
                mirror_s=round(max(b_stats.mirror_wall_s, flush_s), 4),
                flush_s=round(flush_s, 4),
                cold_start_s=0.0,
                transport=b_stats.transport,
            )
            res = RunResult(
                run_id=spec.run_id, status="succeeded", outputs=out_artifacts,
                stage_outputs=stage_outputs, stage_meta=stage_meta, provenance=prov_dict,
                stage_runs=tuple(ex.recorded_stage_runs),
                step_results=final_step_results,
                container_io=c_io,
                container_wall_s=container_wall_s,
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
            try:
                if overlay_dir is not None:
                    _evict_modules_under(overlay_dir)
            finally:
                sys.path[:] = old_sys_path
                if old_pythonpath is None:
                    os.environ.pop("PYTHONPATH", None)
                else:
                    os.environ["PYTHONPATH"] = old_pythonpath
                os.chdir(old_cwd)
                if overlay_created is not None:
                    safe_rmtree(overlay_created)
