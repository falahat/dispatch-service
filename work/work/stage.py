"""`@stage`, `@workflow`, `Stage[P, R]`, `output_dir()`, and typed handle serialization.

Preserves exact `ParamSpec` `P` and return type `R` across `__call__`, `.run`, and `.lookup`,
while `.submit` preserves return type `R` under `mypy --strict` with zero plugins.
"""

from __future__ import annotations

import contextvars
import dataclasses
import inspect
import json
import math
import tempfile
import types
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import (
    Annotated,
    Any,
    Generic,
    ParamSpec,
    Protocol,
    TypeVar,
    Union,
    get_args,
    get_origin,
    get_type_hints,
    overload,
)

from .hashing import canonical_json, canonicalize_param, check_stage_layout, normalize_op
from .store import Store
from .types import (
    MAX_META_BYTES,
    ArtifactRef,
    BatchSize,
    CacheHit,
    Dir,
    File,
    ModelRef,
    Resources,
    SubmittedJob,
    parse_gpu_spec,
)

P = ParamSpec("P")
R = TypeVar("R")

_current_output_dir: contextvars.ContextVar[Path | None] = contextvars.ContextVar(
    "work_output_dir", default=None
)
_active_executor: contextvars.ContextVar[Executor | None] = contextvars.ContextVar(
    "work_executor", default=None
)

_registered_stages: dict[str, list[str]] = {}
_registered_workflows: dict[str, list[str]] = {}
_stages_by_op: dict[str, Stage[Any, Any]] = {}
RESERVED_STAGE_PARAMS: frozenset[str] = frozenset({"work_code", "_work_dirty"})


class Executor(Protocol):
    """Rule-of-Two Port #2: Stage execution backend (`LocalInProc` vs `DispatchPlane`)."""

    def run(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> R: ...

    def lookup(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> R | None: ...

    def submit(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        job_key: str,
        budget_usd: Decimal,
        cost_estimate_usd: Decimal | None,
    ) -> CacheHit[R] | SubmittedJob[R]: ...


def output_dir() -> Path:
    """Return the active per-invocation outputs directory, creating it on demand."""
    cur = _current_output_dir.get()
    if cur is None:
        cur = Path(tempfile.mkdtemp(prefix="work_out_"))
        _current_output_dir.set(cur)
    cur.mkdir(parents=True, exist_ok=True)
    return cur


@contextmanager
def use_output_dir(path: Path) -> Iterator[Path]:
    path.mkdir(parents=True, exist_ok=True)
    token = _current_output_dir.set(path)
    try:
        yield path
    finally:
        _current_output_dir.reset(token)


@contextmanager
def use_executor(executor: Executor) -> Iterator[Executor]:
    token = _active_executor.set(executor)
    try:
        yield executor
    finally:
        _active_executor.reset(token)


def active_executor() -> Executor | None:
    return _active_executor.get()


def get_registered_stage(op: str) -> Stage[Any, Any] | None:
    return _stages_by_op.get(op)


def check_registered_layout() -> list[str]:
    """Check all imported `@stage` and `@workflow` functions for file co-location warnings."""
    return check_stage_layout(_registered_stages, _registered_workflows)


def _record_module_symbol(registry: dict[str, list[str]], fn: Callable[..., Any]) -> None:
    src = inspect.getsourcefile(fn) or getattr(fn, "__module__", "<unknown>")
    key = Path(src).as_posix() if src != "<unknown>" else src
    names = registry.setdefault(key, [])
    if fn.__qualname__ not in names:
        names.append(fn.__qualname__)


def _safe_type_hints(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        return get_type_hints(fn, include_extras=True)
    except Exception:
        return {}


class Stage(Generic[P, R]):
    """Typed leaf compute stage supporting direct call, `.run`, `.lookup`, and `.submit`."""

    def __init__(
        self,
        fn: Callable[P, R],
        *,
        gpu: str | Resources | None = None,
        resources: Resources | Callable[..., Resources] | None = None,
        env: str | None = None,
        data_files: Sequence[str | Path] = (),
        dynamic_modules: Sequence[str] = (),
        op: str | None = None,
        op_version: int = 1,
        lane: str | None = None,
    ) -> None:
        self.fn = fn
        self.op = op if op is not None else normalize_op(fn.__module__, fn.__qualname__)
        self.op_version = op_version
        self.env = env
        self.lane = lane
        self.data_files = tuple(Path(p) for p in data_files)
        self.dynamic_modules = tuple(dynamic_modules)
        self._resources_spec: Resources | Callable[..., Resources] = (
            resources if resources is not None else parse_gpu_spec(gpu)
        )
        self.__name__ = fn.__name__
        self.__qualname__ = fn.__qualname__
        self.__module__ = fn.__module__
        self.__doc__ = fn.__doc__
        self._signature = inspect.signature(fn)
        reserved = sorted(set(self._signature.parameters.keys()) & RESERVED_STAGE_PARAMS)
        if reserved:
            raise ValueError(
                f"Stage {self.op} uses reserved parameter name(s): {', '.join(reserved)}"
            )
        self._hints = _safe_type_hints(fn)
        _record_module_symbol(_registered_stages, fn)
        _stages_by_op[self.op] = self

    @property
    def return_type(self) -> Any:
        return self._hints.get("return", Any)

    def bind_arguments(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        bound = self._signature.bind(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)

    def batch_size_params(self) -> dict[str, BatchSize]:
        """Return `{param_name: BatchSize}` for all `Annotated[int, BatchSize(...)]` parameters."""
        found: dict[str, BatchSize] = {}
        for name, hint in self._hints.items():
            if name == "return":
                continue
            if get_origin(hint) is Annotated:
                for extra in get_args(hint)[1:]:
                    if isinstance(extra, BatchSize):
                        found[name] = extra
        return found

    def apply_batch_scale(
        self,
        bound_args: Mapping[str, Any],
        batch_scale: float | Decimal | str,
    ) -> dict[str, Any]:
        """Scale all `BatchSize`-annotated parameters by `batch_scale`, clamping to `spec.min`."""
        scale = float(batch_scale)
        if scale <= 0:
            raise ValueError(f"batch_scale must be > 0, got {batch_scale!r}")
        updated = dict(bound_args)
        for name, spec in self.batch_size_params().items():
            if name in updated and isinstance(updated[name], int):
                updated[name] = max(spec.min, int(math.floor(updated[name] * scale)))
        return updated

    def resolve_resources(self, bound_args: Mapping[str, Any]) -> Resources:
        if isinstance(self._resources_spec, Resources):
            return self._resources_spec
        res_sig = inspect.signature(self._resources_spec)
        filtered = {k: v for k, v in bound_args.items() if k in res_sig.parameters}
        return self._resources_spec(**filtered)

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> R:
        """Direct in-process call with zero CAS or dispatch overhead (ideal for pytest)."""
        return self.fn(*args, **kwargs)

    def run(self, *args: P.args, **kwargs: P.kwargs) -> R:
        """Synchronous `/ac/`-checked execution via the active executor."""
        ex = _active_executor.get()
        if ex is None:
            raise RuntimeError(
                f"No active work executor for {self.op}. "
                "Wrap execution in `use_executor(...)` or run via `work run`."
            )
        return ex.run(self, args, kwargs)

    def lookup(self, *args: P.args, **kwargs: P.kwargs) -> R | None:
        """Instant read-only `/ac/` probe returning cached handles or `None`."""
        ex = _active_executor.get()
        if ex is None:
            raise RuntimeError(f"No active work executor for {self.op}.lookup()")
        return ex.lookup(self, args, kwargs)

    def submit(
        self,
        *args: Any,
        job_key: str,
        budget_usd: Decimal = Decimal("0.00"),
        cost_estimate_usd: Decimal | None = None,
        **kwargs: Any,
    ) -> CacheHit[R] | SubmittedJob[R]:
        """Non-blocking `/ac/`-checked submit for 24/7 daemons and FastAPI endpoints."""
        ex = _active_executor.get()
        if ex is None:
            raise RuntimeError(f"No active work executor for {self.op}.submit()")
        return ex.submit(
            self,
            args,
            kwargs,
            job_key=job_key,
            budget_usd=budget_usd,
            cost_estimate_usd=cost_estimate_usd,
        )


@overload
def stage(fn: Callable[P, R]) -> Stage[P, R]: ...


@overload
def stage(
    *,
    gpu: str | Resources | None = None,
    resources: Resources | Callable[..., Resources] | None = None,
    env: str | None = None,
    data_files: Sequence[str | Path] = (),
    dynamic_modules: Sequence[str] = (),
    op: str | None = None,
    op_version: int = 1,
    lane: str | None = None,
) -> Callable[[Callable[P, R]], Stage[P, R]]: ...


def stage(
    fn: Callable[P, R] | None = None,
    *,
    gpu: str | Resources | None = None,
    resources: Resources | Callable[..., Resources] | None = None,
    env: str | None = None,
    data_files: Sequence[str | Path] = (),
    dynamic_modules: Sequence[str] = (),
    op: str | None = None,
    op_version: int = 1,
    lane: str | None = None,
) -> Stage[P, R] | Callable[[Callable[P, R]], Stage[P, R]]:
    """Decorate a leaf compute function as a typed, cacheable `Stage[P, R]`."""

    def _wrap(target: Callable[P, R]) -> Stage[P, R]:
        return Stage(
            target,
            gpu=gpu,
            resources=resources,
            env=env,
            data_files=data_files,
            dynamic_modules=dynamic_modules,
            op=op,
            op_version=op_version,
            lane=lane,
        )

    return _wrap(fn) if fn is not None else _wrap


class Workflow(Generic[P, R]):
    """Conductor function composing `@stage` calls (kept separate from `@stage` modules)."""

    def __init__(self, fn: Callable[P, R], *, name: str | None = None) -> None:
        self.fn = fn
        self.name = name or normalize_op(fn.__module__, fn.__qualname__)
        self.__name__ = fn.__name__
        self.__qualname__ = fn.__qualname__
        self.__module__ = fn.__module__
        self.__doc__ = fn.__doc__
        _record_module_symbol(_registered_workflows, fn)

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> R:
        return self.fn(*args, **kwargs)


@overload
def workflow(fn: Callable[P, R]) -> Workflow[P, R]: ...


@overload
def workflow(*, name: str | None = None) -> Callable[[Callable[P, R]], Workflow[P, R]]: ...


def workflow(
    fn: Callable[P, R] | None = None,
    *,
    name: str | None = None,
) -> Workflow[P, R] | Callable[[Callable[P, R]], Workflow[P, R]]:
    """Decorate a conductor function orchestrating `@stage` invocations."""

    def _wrap(target: Callable[P, R]) -> Workflow[P, R]:
        return Workflow(target, name=name)

    return _wrap(fn) if fn is not None else _wrap


# --- Recursive input/output serialization & typed reconstruction ---


def _unwrap_optional(tp: Any) -> tuple[Any, bool]:
    origin = get_origin(tp)
    if origin in (Union, types.UnionType):
        args = [a for a in get_args(tp) if a is not type(None)]
        if len(args) == 1 and len(args) < len(get_args(tp)):
            return args[0], True
    return tp, False


def _coerce_value(tp: Any, raw: Any) -> Any:
    """Reconstruct a typed Python value (float, Decimal, Enum, dataclass, list) from JSON."""
    if raw is None:
        return None
    inner, _is_opt = _unwrap_optional(tp)
    origin = get_origin(inner)
    if origin is Annotated:
        inner = get_args(inner)[0]
        origin = get_origin(inner)

    if inner is Any or inner is object:
        return raw
    if inner is bool:
        return bool(raw)
    if inner is int:
        return int(raw)
    if inner is float:
        return float(raw)
    if inner is str:
        return str(raw)
    if inner is Decimal:
        return Decimal(str(raw))
    if inner is Path:
        return Path(str(raw))
    if isinstance(inner, type) and issubclass(inner, Enum):
        return inner(raw)
    if origin in (list, Sequence):
        elem_t = get_args(inner)[0] if get_args(inner) else Any
        return [_coerce_value(elem_t, item) for item in raw]
    if origin is tuple:
        t_args = get_args(inner)
        if len(t_args) == 2 and t_args[1] is Ellipsis:
            return tuple(_coerce_value(t_args[0], item) for item in raw)
        return tuple(_coerce_value(t, item) for t, item in zip(t_args, raw, strict=False))
    if origin in (dict, Mapping):
        k_t, v_t = get_args(inner) if len(get_args(inner)) == 2 else (Any, Any)
        return {_coerce_value(k_t, k): _coerce_value(v_t, v) for k, v in dict(raw).items()}
    if isinstance(inner, type) and dataclasses.is_dataclass(inner):
        hints = _safe_type_hints(inner)
        kwargs: dict[str, Any] = {}
        for f in dataclasses.fields(inner):
            if f.name in raw:
                kwargs[f.name] = _coerce_value(hints.get(f.name, Any), raw[f.name])
        return inner(**kwargs)
    return raw


def _slot_key(prefix: str) -> str:
    clean = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in prefix.lower())
    return clean[:64] or "slot"


def extract_stage_inputs(
    bound_args: Mapping[str, Any],
    batch_params: Mapping[str, BatchSize],
    store: Store,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any], dict[str, ModelRef]]:
    """Split bound stage args into `(cas_inputs, semantic_params, model_refs)`.

    Uploads any local-only `File`/`Dir` handles to `store`, excludes `BatchSize` params
    from `semantic_params`, and recursively handles `Sequence`, `Optional`, and dataclasses.
    """
    cas_inputs: dict[str, dict[str, Any]] = {}
    semantic_params: dict[str, Any] = {}
    models: dict[str, ModelRef] = {}

    def _visit(prefix: str, val: Any) -> Any:
        if isinstance(val, File):
            ref = val.ref
            if ref is None:
                ref = store.put_file(val.path)
            slot = _slot_key(prefix)
            cas_inputs[slot] = {
                "address": ref.digest,
                "kind": "blob",
                "size": ref.size_bytes,
                "filename": val.filename,
            }
            return None
        if isinstance(val, Dir):
            ref = val.ref
            if ref is None:
                ref = store.put_dir(val.path)
            slot = _slot_key(prefix)
            cas_inputs[slot] = {
                "address": ref.digest,
                "kind": "manifest",
                "size": ref.size_bytes,
                "filename": val.filename,
            }
            return None
        if isinstance(val, ModelRef):
            models[prefix] = val
            return None
        if isinstance(val, (list, tuple)):
            if any(isinstance(x, (File, Dir, ModelRef)) for x in val):
                for idx, item in enumerate(val):
                    _visit(f"{prefix}_{idx}", item)
                return {"__seq_len__": len(val)}
            return canonicalize_param(val)
        if dataclasses.is_dataclass(val) and not isinstance(val, type):
            field_params: dict[str, Any] = {}
            for f in dataclasses.fields(val):
                sub = _visit(f"{prefix}__{f.name}", getattr(val, f.name))
                if sub is not None:
                    field_params[f.name] = sub
            return field_params if field_params else None
        return canonicalize_param(val)

    for name, val in bound_args.items():
        if name in batch_params:
            continue
        param_val = _visit(name, val)
        if val is None:
            semantic_params[name] = None
        elif param_val is not None:
            semantic_params[name] = param_val

    return cas_inputs, semantic_params, models


def materialize_stage_inputs(
    bound_args: Mapping[str, Any],
    store: Store,
    inputs_dir: Path,
) -> dict[str, Any]:
    """Recursively materialize all `File`/`Dir` handles inside `bound_args` into `inputs_dir`."""

    def _mat(prefix: str, val: Any) -> Any:
        if isinstance(val, File):
            return val.materialize(store, inputs_dir / _slot_key(prefix))
        if isinstance(val, Dir):
            return val.materialize(store, inputs_dir / _slot_key(prefix))
        if isinstance(val, list):
            return [_mat(f"{prefix}_{i}", item) for i, item in enumerate(val)]
        if isinstance(val, tuple):
            return tuple(_mat(f"{prefix}_{i}", item) for i, item in enumerate(val))
        if dataclasses.is_dataclass(val) and not isinstance(val, type):
            updates = {
                f.name: _mat(f"{prefix}__{f.name}", getattr(val, f.name))
                for f in dataclasses.fields(val)
            }
            return dataclasses.replace(val, **updates)
        return val

    return {k: _mat(k, v) for k, v in bound_args.items()}


def serialize_stage_output(
    result: Any,
    store: Store,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Serialize any supported stage return value `R` into `(outputs, meta)`."""
    outputs: dict[str, dict[str, Any]] = {}
    meta: dict[str, Any] = {}

    def _store_handle(slot: str, handle: File[Any] | Dir[Any]) -> dict[str, Any]:
        if isinstance(handle, File):
            ref = handle.ref if handle.ref is not None else store.put_file(handle.path)
            outputs[slot] = {
                "address": ref.digest,
                "size": ref.size_bytes,
                "kind": "blob",
                "filename": handle.filename,
                "media_type": ref.media_type,
            }
            return {
                "filename": handle.filename,
                "meta": canonicalize_param(handle.meta) if handle.meta is not None else None,
            }
        ref = handle.ref if handle.ref is not None else store.put_dir(handle.path)
        outputs[slot] = {
            "address": ref.digest,
            "size": ref.size_bytes,
            "kind": "manifest",
            "filename": handle.filename,
            "media_type": ref.media_type,
        }
        return {
            "filename": handle.filename,
            "meta": canonicalize_param(handle.meta) if handle.meta is not None else None,
        }

    def _encode(prefix: str, val: Any) -> Any:
        if val is None:
            return {"__none__": True}
        if isinstance(val, (File, Dir)):
            slot = _slot_key(prefix)
            return {"__slot__": slot, **_store_handle(slot, val)}
        if isinstance(val, (list, tuple)):
            return {"__seq__": [_encode(f"{prefix}_{i}", item) for i, item in enumerate(val)]}
        if dataclasses.is_dataclass(val) and not isinstance(val, type):
            return {
                "__dc__": {
                    f.name: _encode(f"{prefix}__{f.name}", getattr(val, f.name))
                    for f in dataclasses.fields(val)
                }
            }
        return {"__val__": canonicalize_param(val)}

    encoded = _encode("out", result)
    meta["result"] = encoded

    meta_bytes = canonical_json(meta).encode("utf-8")
    if len(meta_bytes) > MAX_META_BYTES:
        meta_ref = store.put_bytes(meta_bytes, media_type="application/json")
        outputs["__meta__"] = {
            "address": meta_ref.digest,
            "size": meta_ref.size_bytes,
            "kind": "blob",
            "filename": "meta.json",
            "media_type": "application/json",
        }
        meta = {"__meta_ref__": meta_ref.digest}

    return outputs, meta


def reconstruct_stage_output(
    return_type: Any,
    outputs: Mapping[str, Mapping[str, Any]],
    meta: Mapping[str, Any],
    *,
    store: Store | None = None,
    materialize_dir: Path | None = None,
) -> Any:
    """Reconstruct typed return `R` from `(outputs, meta)` preserving `.filename` & `.meta`."""
    effective_meta: Mapping[str, Any] = meta
    if "__meta_ref__" in meta:
        if store is None:
            raise ValueError("Overflowed __meta_ref__ requires a Store to fetch metadata blob")
        raw = store.get_bytes(str(meta["__meta_ref__"]))
        effective_meta = dict(json.loads(raw.decode("utf-8")))

    encoded = effective_meta.get("result")

    def _build_handle(tp: Any, slot: str, desc: Mapping[str, Any]) -> File[Any] | Dir[Any]:
        inner, _ = _unwrap_optional(tp)
        origin = get_origin(inner) or inner
        meta_type = get_args(inner)[0] if get_args(inner) else Any
        entry = outputs[slot]
        kind_str = str(entry.get("kind", "manifest" if origin is Dir else "blob"))
        ref = ArtifactRef(
            digest=str(entry["address"]),
            size_bytes=int(entry.get("size", 0)),
            kind="manifest" if kind_str == "manifest" else "blob",
            media_type=str(entry.get("media_type", "application/octet-stream")),
        )
        raw_meta = desc.get("meta")
        typed_meta = _coerce_value(meta_type, raw_meta) if raw_meta is not None else None
        filename = str(desc.get("filename") or entry.get("filename") or (
            "dir" if ref.kind == "manifest" else "file"
        ))
        handle: File[Any] | Dir[Any]
        if origin is Dir or ref.kind == "manifest":
            handle = Dir(ref=ref, filename=filename, meta=typed_meta)
        else:
            handle = File(ref=ref, filename=filename, meta=typed_meta)
        if store is not None and materialize_dir is not None:
            return handle.materialize(store, materialize_dir / slot)
        return handle

    def _decode(tp: Any, node: Any) -> Any:
        if not isinstance(node, Mapping):
            return _coerce_value(tp, node)
        if node.get("__none__"):
            return None
        if "__slot__" in node:
            return _build_handle(tp, str(node["__slot__"]), node)
        if "__seq__" in node:
            inner, _ = _unwrap_optional(tp)
            origin = get_origin(inner)
            t_args = get_args(inner)
            items_raw = list(node["__seq__"])
            if origin is tuple:
                if len(t_args) == 2 and t_args[1] is Ellipsis:
                    return tuple(_decode(t_args[0], item) for item in items_raw)
                return tuple(_decode(t, item) for t, item in zip(t_args, items_raw, strict=False))
            elem_t = t_args[0] if t_args else Any
            return [_decode(elem_t, item) for item in items_raw]
        if "__dc__" in node:
            inner, _ = _unwrap_optional(tp)
            dc_map = node["__dc__"]
            if isinstance(inner, type) and dataclasses.is_dataclass(inner):
                hints = _safe_type_hints(inner)
                kwargs = {
                    f.name: _decode(hints.get(f.name, Any), dc_map[f.name])
                    for f in dataclasses.fields(inner)
                    if f.name in dc_map
                }
                return inner(**kwargs)
            return {k: _decode(Any, v) for k, v in dc_map.items()}
        if "__val__" in node:
            return _coerce_value(tp, node["__val__"])
        return _coerce_value(tp, node)

    if encoded is not None:
        return _decode(return_type, encoded)

    # Fallback for raw wire ActionResult from external compute containers without `result` wrapper.
    inner, _ = _unwrap_optional(return_type)
    origin = get_origin(inner) or inner
    if origin in (File, Dir):
        slot = "out" if "out" in outputs else next(iter(outputs))
        return _build_handle(inner, slot, {"filename": outputs[slot].get("filename"), "meta": meta})
    if isinstance(inner, type) and dataclasses.is_dataclass(inner):
        hints = _safe_type_hints(inner)
        kwargs = {}
        for f in dataclasses.fields(inner):
            f_tp = hints.get(f.name, Any)
            f_inner, _ = _unwrap_optional(f_tp)
            f_origin = get_origin(f_inner) or f_inner
            if f_origin in (File, Dir) and f.name in outputs:
                desc = {"filename": outputs[f.name].get("filename"), "meta": meta.get(f.name)}
                kwargs[f.name] = _build_handle(f_tp, f.name, desc)
            elif f.name in meta:
                kwargs[f.name] = _coerce_value(f_tp, meta[f.name])
        return inner(**kwargs)
    return _coerce_value(return_type, meta)


def collect_output_handles(value: Any, prefix: str = "") -> list[tuple[str, File[Any] | Dir[Any]]]:
    """Flatten all `File`/`Dir` handles inside a stage/workflow output for `--out` export."""
    found: list[tuple[str, File[Any] | Dir[Any]]] = []
    if isinstance(value, (File, Dir)):
        found.append((prefix or value.filename, value))
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            found.extend(collect_output_handles(item, f"{prefix}_{i}" if prefix else f"item_{i}"))
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        for f in dataclasses.fields(value):
            found.extend(collect_output_handles(getattr(value, f.name), f.name))
    return found
