"""Wire protocol (`RunSpec`, `RunResult`, `OutputArtifact`) and container-side `work exec-spec`."""

from __future__ import annotations

import dataclasses
import importlib
import json
import math
import os
import re
import sys
import time
import types
from collections.abc import Callable, Mapping, Sequence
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
from .hashing import canonicalize_param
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
    _write_atomic_bytes,
    format_transfer_rate,
    manifest_payload_stats,
    parse_max_local_cas_bytes,
    safe_rmtree,
)
from .types import (
    ArtifactRef,
    CasMissError,
    Dir,
    File,
    IntegrityError,
    ModelRef,
    StageRunRecord,
    format_bytes,
    validate_filename,
)

__all__ = [
    "GcsReadMaterializer",
    "OutputArtifact",
    "PullSpec",
    "RunResult",
    "RunSpec",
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
) -> Any:
    """Recursively encode stage/workflow args into a collision-free self-describing wire JSON."""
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
                    x, cas_client, local_store=local_store, allow_handles=allow_handles
                )
                for x in val
            ],
        }
    if isinstance(val, list):
        return [
            encode_spec_value(x, cas_client, local_store=local_store, allow_handles=allow_handles)
            for x in val
        ]
    if isinstance(val, Mapping):
        entries = [
            [
                encode_spec_value(k, cas_client, local_store=local_store, allow_handles=False),
                encode_spec_value(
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
                f.name: encode_spec_value(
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
    meta = None if raw_meta is None else decode_spec_value(raw_meta, meta_t)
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
            return tuple(decode_spec_value(x, Any) for x in raw_items)
        if origin is tuple:
            return _decode_seq(inner, raw_items, lambda t, x: decode_spec_value(x, t), strict=True)
        if origin is Sequence:
            elem_t = get_args(inner)[0] if get_args(inner) else Any
            return tuple(decode_spec_value(x, elem_t) for x in raw_items)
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
            dk = decode_spec_value(pair[0], k_t)
            if dk in out:
                raise ValueError(f"Duplicate decoded mapping key in RunSpec: {dk!r}")
            out[dk] = decode_spec_value(pair[1], v_t)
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
        return _decode_dc(dc_cls, raw_fields, lambda t, x: decode_spec_value(x, t), strict=True)

    raise IntegrityError(f"Unknown RunSpec wire type: {wtype!r}")


def decode_spec_value(node: Any, tp: Any = Any) -> Any:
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
                return decode_spec_value(node, arm)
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
            return [decode_spec_value(x, Any) for x in node]
        if origin in (list, Sequence):
            return _decode_seq(inner, node, lambda t, x: decode_spec_value(x, t), strict=True)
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


def encode_call_kwargs(
    fn: Callable[..., Any],
    call_kwargs: Mapping[str, Any],
    cas_client: GcsCasClient,
    *,
    local_store: LocalStore | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Encode stage/workflow kwargs into `(spec_inputs, spec_params)` with round-trip checks."""
    hints = _safe_hints(fn)
    spec_inputs: dict[str, Any] = {}
    spec_params: dict[str, Any] = {}
    for k, v in call_kwargs.items():
        has_handle = _contains_handle(v)
        encoded = encode_spec_value(
            v, cas_client, local_store=local_store, allow_handles=has_handle
        )
        wire = json.loads(json.dumps(encoded))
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


def _evict_modules_under(root: Path, root_pkg: str = "") -> None:
    resolved = root.resolve()
    for name, mod in list(sys.modules.items()):
        if name == "work" or name.startswith("work."):
            continue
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
                k: decode_spec_value(n, hints.get(k, Any)) for k, n in spec.inputs.items()
            }
            for k, v in spec.params.items():
                call_kwargs[k] = decode_spec_value(v, hints.get(k, Any))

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
                release_backed_inputs=True,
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
