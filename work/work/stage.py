"""`@stage`, `@workflow`, `Stage[P, R]`, `output_dir()`, and typed handle serialization."""

from __future__ import annotations

import contextvars
import dataclasses
import functools
import hashlib
import inspect
import json
import math
import os
import tempfile
import types
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import (
    Annotated,
    Any,
    Generic,
    Literal,
    NoReturn,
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
from .io import walk_regular_files
from .store import Store, _validate_manifest
from .types import (
    MAX_META_BYTES,
    ArtifactKind,
    ArtifactRef,
    BatchSize,
    CacheHit,
    CasMissError,
    Dir,
    File,
    MaterializeStore,
    ModelRef,
    NotMaterializedError,
    Resources,
    SubmittedJob,
    parse_gpu_spec,
)

P = ParamSpec("P")
R = TypeVar("R")
_T1 = TypeVar("_T1")
_T2 = TypeVar("_T2")
_T3 = TypeVar("_T3")
_T4 = TypeVar("_T4")
PathKey = tuple[str | int, ...]

_out_var: contextvars.ContextVar[Path | None] = contextvars.ContextVar("work_out", default=None)
_exec_var: contextvars.ContextVar[Executor | None] = contextvars.ContextVar("work_ex", default=None)
_parallel_depth_var: contextvars.ContextVar[int] = contextvars.ContextVar(
    "work_par_depth", default=0
)
_parallel_path_var: contextvars.ContextVar[tuple[tuple[int, int], ...]] = contextvars.ContextVar(
    "work_par_path", default=()
)
_parallel_wave_counter_var: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar(
    "work_par_wave_counter", default=None
)
_workflow_dispatch_ids_var: contextvars.ContextVar[frozenset[int]] = contextvars.ContextVar(
    "work_wf_dispatch_ids", default=frozenset()
)
_registered_stages: dict[str, list[str]] = {}
_registered_workflows: dict[str, list[str]] = {}


class Executor(Protocol):
    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R: ...
    def lookup(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> R | None: ...
    def submit(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        job_key: str, budget_usd: Decimal | None, cost_estimate_usd: Decimal | None,
    ) -> CacheHit[R] | SubmittedJob[R]: ...


def output_dir() -> Path:
    if (cur := _out_var.get()) is None:
        cur = Path(tempfile.mkdtemp(prefix="work_out_"))
        _out_var.set(cur)
    cur.mkdir(parents=True, exist_ok=True)
    return cur


@contextmanager
def use_output_dir(path: Path) -> Iterator[Path]:
    path.mkdir(parents=True, exist_ok=True)
    tok = _out_var.set(path)
    try:
        yield path
    finally:
        _out_var.reset(tok)


@contextmanager
def use_executor(executor: Executor) -> Iterator[Executor]:
    tok = _exec_var.set(executor)
    try:
        yield executor
    finally:
        _exec_var.reset(tok)


def active_executor() -> Executor | None:
    return _exec_var.get()


def in_parallel_context() -> bool:
    """Return True when executing inside a multi-branch `run_parallel(...)` worker."""
    return _parallel_depth_var.get() > 0


def current_parallel_branch() -> tuple[tuple[int, int], ...] | None:
    """Return the active nested `(wave_id, branch_idx)` path, or `None` outside `run_parallel`."""
    path = _parallel_path_var.get()
    return path if path else None


@contextmanager
def reset_parallel_wave_counter() -> Iterator[None]:
    """Scope deterministic `run_parallel` wave IDs to a single workflow trace/replay pass."""
    tok = _parallel_wave_counter_var.set([0])
    try:
        yield
    finally:
        _parallel_wave_counter_var.reset(tok)


@overload
def run_parallel(*, max_workers: int | None = None) -> tuple[()]: ...
@overload
def run_parallel(
    t1: Callable[[], _T1], /, *, max_workers: int | None = None
) -> tuple[_T1]: ...
@overload
def run_parallel(
    t1: Callable[[], _T1], t2: Callable[[], _T2], /, *, max_workers: int | None = None
) -> tuple[_T1, _T2]: ...
@overload
def run_parallel(
    t1: Callable[[], _T1],
    t2: Callable[[], _T2],
    t3: Callable[[], _T3],
    /,
    *,
    max_workers: int | None = None,
) -> tuple[_T1, _T2, _T3]: ...
@overload
def run_parallel(
    t1: Callable[[], _T1],
    t2: Callable[[], _T2],
    t3: Callable[[], _T3],
    t4: Callable[[], _T4],
    /,
    *,
    max_workers: int | None = None,
) -> tuple[_T1, _T2, _T3, _T4]: ...
@overload
def run_parallel(
    *thunks: Callable[[], R], max_workers: int | None = None
) -> tuple[R, ...]: ...
@overload
def run_parallel(
    *thunks: Callable[[], Any], max_workers: int | None = None
) -> tuple[Any, ...]: ...
def run_parallel(
    *thunks: Callable[[], Any], max_workers: int | None = None
) -> tuple[Any, ...]:
    """Run independent stage thunks concurrently, propagating active `contextvars` cleanly.

    Waits for all submitted thunks to settle and raises the first error in submission order
    deterministically, preserving active executor context, thread-safe budget ledgers, and
    local GPU serialization.
    """
    if max_workers is not None and (
        isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1
    ):
        raise ValueError(f"max_workers must be a positive int or None, got {max_workers!r}")
    if not thunks:
        return ()
    if len(thunks) == 1:
        return (thunks[0](),)
    eff_workers = len(thunks) if max_workers is None else min(len(thunks), max_workers)
    cur_depth = _parallel_depth_var.get()
    cur_path = _parallel_path_var.get()
    counter = _parallel_wave_counter_var.get()
    if counter is not None:
        wave_id = counter[0]
        counter[0] += 1
    else:
        wave_id = 0

    def _run_branch(branch_idx: int, fn: Callable[[], Any]) -> Any:
        d_tok = _parallel_depth_var.set(cur_depth + 1)
        p_tok = _parallel_path_var.set((*cur_path, (wave_id, branch_idx)))
        try:
            return fn()
        finally:
            _parallel_path_var.reset(p_tok)
            _parallel_depth_var.reset(d_tok)

    with ThreadPoolExecutor(
        max_workers=eff_workers, thread_name_prefix="work-parallel"
    ) as pool:
        futures = [
            pool.submit(contextvars.copy_context().run, _run_branch, idx, thunk)
            for idx, thunk in enumerate(thunks)
        ]
        wait(futures)
    return tuple(fut.result() for fut in futures)


def check_registered_layout() -> list[str]:
    return check_stage_layout(_registered_stages, _registered_workflows)


def _record_symbol(reg: dict[str, list[str]], fn: Callable[..., Any]) -> None:
    raw_src = inspect.getsourcefile(fn)
    src = (
        Path(raw_src).as_posix()
        if raw_src is not None
        else str(getattr(fn, "__module__", "<unknown>"))
    )
    names = reg.setdefault(src, [])
    if fn.__qualname__ not in names:
        names.append(fn.__qualname__)


def _safe_hints(obj: Any) -> dict[str, Any]:
    try:
        return get_type_hints(obj, include_extras=True)
    except Exception:
        return {}


class Stage(Generic[P, R]):
    """Typed leaf compute stage supporting direct call, `.run`, `.lookup`, and `.submit`."""

    def __init__(
        self, fn: Callable[P, R], *, gpu: str | Resources | None = None,
        resources: Resources | Callable[..., Resources] | None = None,
        env: str | None = None, data_files: Sequence[str | Path] = (),
        dynamic_modules: Sequence[str] = (), op: str | None = None,
        op_version: int = 1, lane: str | None = None, register: bool = True,
    ) -> None:
        self.fn = fn
        self.op = op if op is not None else normalize_op(fn.__module__, fn.__qualname__)
        self.op_version, self.env, self.lane = op_version, env, lane
        self.data_files = tuple(Path(p) for p in data_files)
        self.dynamic_modules = tuple(dynamic_modules)
        self._resources_spec: Resources | Callable[..., Resources] = (
            resources if resources is not None else parse_gpu_spec(gpu)
        )
        functools.update_wrapper(self, fn)
        self._sig = inspect.signature(fn)
        self._hints = _safe_hints(fn)
        if register:
            _record_symbol(_registered_stages, fn)

    @property
    def signature(self) -> inspect.Signature:
        return self._sig

    @property
    def type_hints(self) -> Mapping[str, Any]:
        return self._hints

    @property
    def return_type(self) -> Any:
        return self._hints.get("return", Any)

    def bind_arguments(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        bound = self._sig.bind(*args, **kwargs)
        bound.apply_defaults()
        return dict(bound.arguments)

    def batch_size_params(self) -> dict[str, BatchSize]:
        return {
            name: extra
            for name, hint in self._hints.items()
            if name != "return" and get_origin(hint) is Annotated
            for extra in get_args(hint)[1:]
            if isinstance(extra, BatchSize)
        }

    def apply_batch_scale(
        self, bound_args: Mapping[str, Any], batch_scale: float | Decimal | str
    ) -> dict[str, Any]:
        if (scale := float(batch_scale)) <= 0:
            raise ValueError(f"batch_scale must be > 0, got {batch_scale!r}")
        updated = dict(bound_args)
        for name, spec in self.batch_size_params().items():
            if name in updated and isinstance(updated[name], int):
                updated[name] = max(spec.min, int(math.floor(updated[name] * scale)))
        return updated

    def resolve_resources(self, bound_args: Mapping[str, Any]) -> Resources:
        if isinstance(self._resources_spec, Resources):
            return self._resources_spec
        params = inspect.signature(self._resources_spec).parameters
        return self._resources_spec(**{k: v for k, v in bound_args.items() if k in params})

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> R:
        ex = _exec_var.get()
        if ex is not None and not in_parallel_context():
            wf_runner = getattr(ex, "run_workflow", None)
            active_ids = _workflow_dispatch_ids_var.get()
            if callable(wf_runner) and id(self) not in active_ids:
                tok = _workflow_dispatch_ids_var.set(active_ids | {id(self)})
                try:
                    return wf_runner(self, args, kwargs)  # type: ignore[no-any-return]
                finally:
                    _workflow_dispatch_ids_var.reset(tok)
        return self.fn(*args, **kwargs)

    def _require_executor(self, method: str) -> Executor:
        if (ex := _exec_var.get()) is None:
            raise RuntimeError(f"No active work executor for {self.op}.{method}()")
        return ex

    def run(self, *args: P.args, **kwargs: P.kwargs) -> R:
        return self._require_executor("run").run(self, args, kwargs)

    def lookup(self, *args: P.args, **kwargs: P.kwargs) -> R | None:
        return self._require_executor("lookup").lookup(self, args, kwargs)

    def submit(
        self, *args: Any, job_key: str, budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None, **kwargs: Any,
    ) -> CacheHit[R] | SubmittedJob[R]:
        return self._require_executor("submit").submit(
            self, args, kwargs, job_key=job_key,
            budget_usd=budget_usd, cost_estimate_usd=cost_estimate_usd,
        )


@overload
def stage(fn: Callable[P, R]) -> Stage[P, R]: ...
@overload
def stage(
    *, gpu: str | Resources | None = None,
    resources: Resources | Callable[..., Resources] | None = None,
    env: str | None = None, data_files: Sequence[str | Path] = (),
    dynamic_modules: Sequence[str] = (), op: str | None = None,
    op_version: int = 1, lane: str | None = None, register: bool = True,
) -> Callable[[Callable[P, R]], Stage[P, R]]: ...
def stage(
    fn: Callable[P, R] | None = None, *, gpu: str | Resources | None = None,
    resources: Resources | Callable[..., Resources] | None = None,
    env: str | None = None, data_files: Sequence[str | Path] = (),
    dynamic_modules: Sequence[str] = (), op: str | None = None,
    op_version: int = 1, lane: str | None = None, register: bool = True,
) -> Stage[P, R] | Callable[[Callable[P, R]], Stage[P, R]]:
    def _wrap(target: Callable[P, R]) -> Stage[P, R]:
        return Stage(
            target, gpu=gpu, resources=resources, env=env, data_files=data_files,
            dynamic_modules=dynamic_modules, op=op, op_version=op_version, lane=lane,
            register=register,
        )

    return _wrap(fn) if fn is not None else _wrap


class Workflow(Generic[P, R]):
    """Conductor function composing `@stage` calls (kept separate from `@stage` modules)."""

    def __init__(self, fn: Callable[P, R], *, name: str | None = None) -> None:
        self.fn = fn
        self.name = name or normalize_op(fn.__module__, fn.__qualname__)
        functools.update_wrapper(self, fn)
        _record_symbol(_registered_workflows, fn)

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> R:
        ex = _exec_var.get()
        if ex is not None and not in_parallel_context():
            wf_runner = getattr(ex, "run_workflow", None)
            active_ids = _workflow_dispatch_ids_var.get()
            if callable(wf_runner) and id(self) not in active_ids:
                tok = _workflow_dispatch_ids_var.set(active_ids | {id(self)})
                try:
                    return wf_runner(self, args, kwargs)  # type: ignore[no-any-return]
                finally:
                    _workflow_dispatch_ids_var.reset(tok)
        return self.fn(*args, **kwargs)


@overload
def workflow(fn: Callable[P, R]) -> Workflow[P, R]: ...
@overload
def workflow(*, name: str | None = None) -> Callable[[Callable[P, R]], Workflow[P, R]]: ...
def workflow(
    fn: Callable[P, R] | None = None, *, name: str | None = None
) -> Workflow[P, R] | Callable[[Callable[P, R]], Workflow[P, R]]:
    return Workflow(fn, name=name) if fn is not None else (lambda t: Workflow(t, name=name))


def _slot_key(prefix: str) -> str:
    clean = "".join(
        c if (c.isascii() and (c.isalnum() or c == "_")) else "_" for c in prefix.lower()
    ).strip("_") or "slot"
    if len(clean) <= 64 and all(c.isascii() and (c.isalnum() or c == "_") for c in prefix):
        return clean
    suffix = hashlib.sha256(prefix.encode("utf-8")).hexdigest()[:8]
    return f"{clean[:55].rstrip('_') or 'slot'}_{suffix}"


def _persist_handle(
    val: File[Any] | Dir[Any],
    store: Store,
    *,
    include_mt: bool = False,
    consume_src: bool = False,
    ref_override: ArtifactRef | None = None,
) -> dict[str, Any]:
    is_file = isinstance(val, File)
    if ref_override is not None:
        ref = ref_override
    elif val.ref is not None:
        ref = val.ref
    elif is_file:
        ref = (
            store.put_file(val.path, consume_src=True)
            if consume_src
            else store.put_file(val.path)
        )
    else:
        ref = (
            store.put_dir(val.path, consume_src=True)
            if consume_src
            else store.put_dir(val.path)
        )
    desc: dict[str, Any] = {
        "address": ref.digest, "kind": "blob" if is_file else "manifest",
        "size": ref.size_bytes, "filename": val.filename,
    }
    if include_mt:
        desc["media_type"] = ref.media_type
    if not is_file:
        if ref.payload_bytes is not None:
            desc["payload_bytes"] = ref.payload_bytes
        if ref.file_count is not None:
            desc["file_count"] = ref.file_count
    return desc


def _walk_transform(
    val: Any, prefix: str, on_leaf: Callable[[str, Any], tuple[bool, Any]]
) -> Any:
    handled, repl = on_leaf(prefix, val)
    if handled:
        return repl
    if isinstance(val, list):
        return [_walk_transform(x, f"{prefix}_{i}", on_leaf) for i, x in enumerate(val)]
    if isinstance(val, tuple):
        return tuple(_walk_transform(x, f"{prefix}_{i}", on_leaf) for i, x in enumerate(val))
    if isinstance(val, dict):
        return {k: _walk_transform(v, f"{prefix}__{k}", on_leaf) for k, v in val.items()}
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        changes = {
            f.name: _walk_transform(getattr(val, f.name), f"{prefix}__{f.name}", on_leaf)
            for f in dataclasses.fields(val)
            if f.init
        }
        if all(changes[k] is getattr(val, k) for k in changes):
            return val
        return dataclasses.replace(val, **changes)
    return val


class _SymbolicNotMaterializedError(NotMaterializedError):
    """Raised ONLY by dry-run symbolic proxies/handles (never concrete `ref://` handles)."""


class _UnmaterializedProxy:
    """Placeholder for an uncached stage output during dry-run `work plan`."""

    def _fail(self, *_args: object, **_kwargs: object) -> NoReturn:
        raise _SymbolicNotMaterializedError(
            "Uncached stage output is not materialized during dry-run plan"
        )

    __getattr__ = __getitem__ = __iter__ = __len__ = __bool__ = _fail
    __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = __hash__ = _fail
    __add__ = __radd__ = __sub__ = __rsub__ = __mul__ = __rmul__ = _fail
    __truediv__ = __rtruediv__ = __floordiv__ = __rfloordiv__ = _fail
    __mod__ = __rmod__ = __pow__ = __rpow__ = __neg__ = __pos__ = __abs__ = _fail
    __contains__ = __call__ = __int__ = __float__ = __index__ = _fail
    __str__ = __format__ = _fail

    def __repr__(self) -> str:
        return "<UnmaterializedProxy>"


@dataclasses.dataclass(frozen=True)
class _SymbolicFile(File[Any]):
    """Unmaterialized `File` carrying optional predicted metadata & stats directly on the handle."""

    predicted_meta: Any = dataclasses.field(default=None, repr=False, compare=False)
    predicted_stats: Mapping[str, int] | None = dataclasses.field(
        default=None, repr=False, compare=False
    )

    @property
    def path(self) -> Path:
        raise _SymbolicNotMaterializedError(
            "Uncached stage output is not materialized during dry-run plan"
        )


@dataclasses.dataclass(frozen=True)
class _SymbolicDir(Dir[Any]):
    """Unmaterialized `Dir` carrying optional predicted metadata & stats directly on the handle."""

    predicted_meta: Any = dataclasses.field(default=None, repr=False, compare=False)
    predicted_stats: Mapping[str, int] | None = dataclasses.field(
        default=None, repr=False, compare=False
    )

    @property
    def path(self) -> Path:
        raise _SymbolicNotMaterializedError(
            "Uncached stage output is not materialized during dry-run plan"
        )


def extract_stage_inputs(
    bound_args: Mapping[str, Any],
    batch_params: Mapping[str, BatchSize],
    store: Store | None,
    *,
    persist_handles: bool = True,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any], dict[str, ModelRef]]:
    """Split bound args into `(cas_inputs, semantic_params, model_refs)` recursively.

    When `persist_handles=False`, extracts canonical `semantic_params` and `model_refs` in
    O(metadata) without hashing or reading any local file contents.
    """
    if persist_handles and store is None:
        raise ValueError("extract_stage_inputs(persist_handles=True) requires a Store")
    cas_in: dict[str, dict[str, Any]] = {}
    params: dict[str, Any] = {}
    models: dict[str, ModelRef] = {}

    def _enc(prefix: str, val: Any) -> Any:
        if isinstance(val, _UnmaterializedProxy):
            if persist_handles:
                raise _SymbolicNotMaterializedError(
                    "Uncached stage output is not materialized during dry-run plan"
                )
            return {"__symbolic__": True}
        if isinstance(val, (File, Dir)):
            slot = _slot_key(prefix)
            if persist_handles and store is not None:
                cas_in[slot] = _persist_handle(val, store)
            return {"__input_slot__": slot}
        if isinstance(val, ModelRef):
            models[prefix] = val
            return {"__model__": val.name}
        if isinstance(val, (list, tuple)):
            return [_enc(f"{prefix}_{i}", x) for i, x in enumerate(val)]
        if isinstance(val, Mapping):
            return {
                str(k): _enc(f"{prefix}__{k}", v)
                for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
            }
        if dataclasses.is_dataclass(val) and not isinstance(val, type):
            return {
                f.name: _enc(f"{prefix}__{f.name}", getattr(val, f.name))
                for f in sorted(dataclasses.fields(val), key=lambda x: x.name)
            }
        return canonicalize_param(val)

    for name, val in bound_args.items():
        if name in batch_params:
            continue
        if isinstance(val, (File, Dir, ModelRef)):
            _enc(name, val)
        else:
            params[name] = _enc(name, val)
    return cas_in, params, models


class ManifestBlobReader(Protocol):
    """Minimal read-only blob lookup interface for sizing `Dir` manifests."""

    def has_blob(self, digest: str) -> bool: ...
    def get_bytes(self, digest: str) -> bytes: ...


def _canonicalize_meta_value(val: Any) -> Any:
    """Recursively canonicalize metadata without ever leaking `ModelRef._local_path`."""
    if val is None or isinstance(val, _UnmaterializedProxy):
        return None
    if isinstance(val, ModelRef):
        return {"name": val.name, "digest": val.digest}
    if isinstance(val, (_SymbolicFile, _SymbolicDir)):
        if val.predicted_meta is not None:
            return _canonicalize_meta_value(val.predicted_meta)
        return (
            _canonicalize_meta_value(val.meta)
            if (val.meta is not None and not isinstance(val.meta, _UnmaterializedProxy))
            else None
        )
    if isinstance(val, (File, Dir)):
        return _canonicalize_meta_value(val.meta) if val.meta is not None else None
    if isinstance(val, (list, tuple)):
        return [_canonicalize_meta_value(item) for item in val]
    if isinstance(val, Mapping):
        return {
            str(k): _canonicalize_meta_value(v)
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
        }
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return {
            f.name: _canonicalize_meta_value(getattr(val, f.name))
            for f in sorted(dataclasses.fields(val), key=lambda x: x.name)
        }
    return canonicalize_param(val)


def _extract_input_meta_node(val: Any) -> Any:
    if isinstance(val, _UnmaterializedProxy):
        return None
    if isinstance(val, (_SymbolicFile, _SymbolicDir)):
        if val.predicted_meta is not None:
            return _canonicalize_meta_value(val.predicted_meta)
        return (
            _canonicalize_meta_value(val.meta)
            if (val.meta is not None and not isinstance(val.meta, _UnmaterializedProxy))
            else None
        )
    if isinstance(val, (File, Dir)):
        return _canonicalize_meta_value(val.meta) if val.meta is not None else None
    if isinstance(val, ModelRef):
        return None
    if isinstance(val, (list, tuple)):
        items = [_extract_input_meta_node(x) for x in val]
        return items if any(x is not None for x in items) else None
    if isinstance(val, Mapping):
        mapped = {
            str(k): sub
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
            if (sub := _extract_input_meta_node(v)) is not None
        }
        return mapped or None
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        fields_meta = {
            f.name: sub
            for f in sorted(dataclasses.fields(val), key=lambda x: x.name)
            if (sub := _extract_input_meta_node(getattr(val, f.name))) is not None
        }
        return fields_meta or None
    return None


def extract_input_meta(values: Mapping[str, Any]) -> dict[str, Any]:
    """Extract canonical `.meta` trees from all input `File`/`Dir` handles."""
    out: dict[str, Any] = {}
    for name, val in sorted(values.items()):
        if (sub := _extract_input_meta_node(val)) is not None:
            out[str(name)] = sub
    return out


def _extract_output_meta_elem(prefix: str, val: Any) -> Any:
    if val is None or isinstance(val, _UnmaterializedProxy):
        return None
    if isinstance(val, (File, Dir)):
        return _canonicalize_meta_value(val)
    if isinstance(val, ModelRef):
        return {"name": val.name, "digest": val.digest}
    if isinstance(val, tuple) and _is_handle_tuple_value(val):
        tup_prefix = prefix or "out"
        tupled = {
            f"{tup_prefix}_{i}": sub
            for i, item in enumerate(val)
            if (sub := _extract_output_meta_elem(f"{tup_prefix}_{i}", item)) is not None
        }
        return tupled or None
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        dc_meta = {
            f.name: sub
            for f in sorted(dataclasses.fields(val), key=lambda x: x.name)
            if (
                sub := _extract_output_meta_elem(
                    f"{prefix}__{f.name}" if prefix else f.name,
                    getattr(val, f.name),
                )
            )
            is not None
        }
        return dc_meta or None
    return _canonicalize_meta_value(val)


def extract_output_meta(result: Any) -> dict[str, Any]:
    """Extract canonical output metadata (handles, dataclasses, tuples, ModelRefs, scalars)."""
    if result is None or isinstance(result, _UnmaterializedProxy):
        return {}
    if isinstance(result, (File, Dir)):
        canon = _canonicalize_meta_value(result)
        if canon is None:
            return {}
        return dict(canon) if isinstance(canon, Mapping) else {"value": canon}
    if isinstance(result, ModelRef):
        return {"name": result.name, "digest": result.digest}
    if isinstance(result, tuple) and _is_handle_tuple_value(result):
        return {
            f"out_{i}": sub
            for i, item in enumerate(result)
            if (sub := _extract_output_meta_elem(f"out_{i}", item)) is not None
        }
    if dataclasses.is_dataclass(result) and not isinstance(result, type):
        return {
            f.name: sub
            for f in sorted(dataclasses.fields(result), key=lambda x: x.name)
            if (sub := _extract_output_meta_elem(f.name, getattr(result, f.name))) is not None
        }
    if isinstance(result, Mapping):
        return {
            str(k): _canonicalize_meta_value(v)
            for k, v in sorted(result.items(), key=lambda kv: str(kv[0]))
        }
    return {"value": _canonicalize_meta_value(result)}


def _single_handle_stats(
    handle: File[Any] | Dir[Any],
    reader: ManifestBlobReader | None,
) -> dict[str, int] | None:
    if isinstance(handle, (_SymbolicFile, _SymbolicDir)):
        if handle.predicted_stats:
            raw = {str(k): int(v) for k, v in handle.predicted_stats.items()}
            if isinstance(handle, _SymbolicFile) and "total_bytes" in raw:
                raw.setdefault("file_count", 1)
                raw.setdefault("max_file_bytes", raw["total_bytes"])
            return raw
        return None
    if isinstance(handle, File):
        if handle.ref is not None:
            sz = handle.ref.size_bytes
        elif handle._local_path is not None and handle._local_path.is_file():
            sz = handle._local_path.stat().st_size
        else:
            return None
        return {"total_bytes": sz, "file_count": 1, "max_file_bytes": sz}
    if handle.ref is not None and reader is not None:
        try:
            raw_manifest = reader.get_bytes(handle.ref.digest)
        except CasMissError:
            raw_manifest = None
        if raw_manifest is not None:
            entries = _validate_manifest(json.loads(raw_manifest.decode()))
            sizes = [int(e["size"]) for e in entries]
            return {
                "total_bytes": sum(sizes),
                "file_count": len(sizes),
                "max_file_bytes": max(sizes, default=0),
            }
    if handle._local_path is not None and handle._local_path.is_dir():
        sizes = [fp.stat().st_size for _, fp in walk_regular_files(handle._local_path)]
        return {
            "total_bytes": sum(sizes),
            "file_count": len(sizes),
            "max_file_bytes": max(sizes, default=0),
        }
    return None


def _collect_handles_in_collection(val: Any) -> list[File[Any] | Dir[Any]]:
    if isinstance(val, _UnmaterializedProxy):
        return []
    if isinstance(val, (File, Dir)):
        return [val]
    out: list[File[Any] | Dir[Any]] = []
    if isinstance(val, (list, tuple)):
        for item in val:
            out.extend(_collect_handles_in_collection(item))
    elif isinstance(val, Mapping):
        for _, item in sorted(val.items(), key=lambda kv: str(kv[0])):
            out.extend(_collect_handles_in_collection(item))
    elif (
        dataclasses.is_dataclass(val)
        and not isinstance(val, type)
        and not isinstance(val, ModelRef)
    ):
        for f in dataclasses.fields(val):
            out.extend(_collect_handles_in_collection(getattr(val, f.name)))
    return out


def compute_handle_stats_map(
    values: Mapping[str, Any],
    *,
    reader: ManifestBlobReader | None = None,
) -> dict[str, dict[str, int]]:
    """Compute payload byte & file-count stats for every File, Dir, and collection of handles."""
    stats: dict[str, dict[str, int]] = {}

    def _visit(prefix: str, val: Any) -> None:
        if isinstance(val, _UnmaterializedProxy):
            return
        if isinstance(val, (File, Dir)):
            if (st := _single_handle_stats(val, reader)) is not None:
                stats[_slot_key(prefix)] = st
            return
        if isinstance(val, (list, tuple, Mapping)):
            handles = _collect_handles_in_collection(val)
            if not handles:
                return
            resolved = [st for h in handles if (st := _single_handle_stats(h, reader)) is not None]
            if len(resolved) == len(handles):
                agg: dict[str, int] = {"handle_count": len(handles)}
                if all("total_bytes" in s for s in resolved):
                    agg["total_bytes"] = sum(s["total_bytes"] for s in resolved)
                if all("file_count" in s for s in resolved):
                    agg["file_count"] = sum(s["file_count"] for s in resolved)
                if all("max_file_bytes" in s for s in resolved):
                    agg["max_file_bytes"] = max(s["max_file_bytes"] for s in resolved)
                stats[_slot_key(prefix)] = agg
            return
        if (
            dataclasses.is_dataclass(val)
            and not isinstance(val, type)
            and not isinstance(val, ModelRef)
        ):
            for f in sorted(dataclasses.fields(val), key=lambda x: x.name):
                _visit(f"{prefix}__{f.name}", getattr(val, f.name))

    for name, val in sorted(values.items()):
        _visit(name, val)
    return stats


def _is_handle_tuple_value(val: tuple[Any, ...]) -> bool:
    return bool(val) and all(isinstance(item, (File, Dir)) for item in val)


def compute_output_stats(
    result: Any, *, reader: ManifestBlobReader | None = None
) -> dict[str, dict[str, int]]:
    """Compute payload stats for outputs using canonical nested dataclass & tuple slot keys."""
    stats: dict[str, dict[str, int]] = {}

    def _visit_out(prefix: str, val: Any) -> None:
        if val is None or isinstance(val, _UnmaterializedProxy):
            return
        if isinstance(val, (File, Dir)):
            if (st := _single_handle_stats(val, reader)) is not None:
                stats[_slot_key(prefix or "out")] = st
            return
        if isinstance(val, tuple) and _is_handle_tuple_value(val):
            tup_prefix = prefix or "out"
            for idx, item in enumerate(val):
                _visit_out(f"{tup_prefix}_{idx}", item)
            return
        if (
            dataclasses.is_dataclass(val)
            and not isinstance(val, type)
            and not isinstance(val, ModelRef)
        ):
            for f in sorted(dataclasses.fields(val), key=lambda x: x.name):
                child = f"{prefix}__{f.name}" if prefix else f.name
                _visit_out(child, getattr(val, f.name))
            return
        stats.update(compute_handle_stats_map({prefix or "out": val}, reader=reader))

    _visit_out("", result)
    return stats


def materialize_stage_inputs(
    bound_args: Mapping[str, Any], store: MaterializeStore, inputs_dir: Path
) -> dict[str, Any]:
    def _leaf(p: str, v: Any) -> tuple[bool, Any]:
        if isinstance(v, (File, Dir)):
            return True, v.materialize(store, inputs_dir / _slot_key(p))
        return False, v

    return {k: _walk_transform(v, k, _leaf) for k, v in bound_args.items()}


def transform_models_in_args(
    bound_args: Mapping[str, Any], resolver: Callable[[ModelRef], ModelRef]
) -> tuple[dict[str, Any], list[ModelRef]]:
    resolved: list[ModelRef] = []

    def _leaf(_p: str, v: Any) -> tuple[bool, Any]:
        if isinstance(v, ModelRef):
            resolved.append(r := resolver(v))
            return True, r
        return False, v

    return {k: _walk_transform(v, k, _leaf) for k, v in bound_args.items()}, resolved


def extract_handles_with_paths(
    val: Any, path: PathKey = ()
) -> list[tuple[PathKey, File[Any] | Dir[Any]]]:
    if isinstance(val, (File, Dir)):
        return [(path, val)]
    out: list[tuple[PathKey, File[Any] | Dir[Any]]] = []
    if isinstance(val, (list, tuple)):
        for i, x in enumerate(val):
            out.extend(extract_handles_with_paths(x, (*path, i)))
    elif dataclasses.is_dataclass(val) and not isinstance(val, type):
        for f in dataclasses.fields(val):
            out.extend(extract_handles_with_paths(getattr(val, f.name), (*path, f.name)))
    return out


def collect_output_handles(value: Any) -> list[tuple[str, File[Any] | Dir[Any]]]:
    return [(str(p[-1]) if p else h.filename, h) for p, h in extract_handles_with_paths(value)]


def _unwrap_opt(tp: Any) -> Any:
    while True:
        if get_origin(tp) is Annotated:
            tp = get_args(tp)[0]
            continue
        if get_origin(tp) in (Union, types.UnionType):
            args = [a for a in get_args(tp) if a is not type(None)]
            if len(args) == 1 and len(args) < len(get_args(tp)):
                tp = args[0]
                continue
        return tp


def _decode_seq(
    tp: Any, items: Sequence[Any], elem_fn: Callable[[Any, Any], Any], *, strict: bool = False
) -> Any:
    origin, t_args = get_origin(tp), get_args(tp)
    if origin is tuple:
        if len(t_args) == 2 and t_args[1] is Ellipsis:
            return tuple(elem_fn(t_args[0], x) for x in items)
        if strict and t_args and len(items) != len(t_args):
            raise ValueError(f"Expected {len(t_args)} elements for {tp}, got {len(items)}")
        return tuple(elem_fn(t, x) for t, x in zip(t_args, items, strict=False))
    return [elem_fn(t_args[0] if t_args else Any, x) for x in items]


def _decode_dc(
    tp: Any,
    mapping: Mapping[str, Any],
    field_fn: Callable[[Any, Any], Any],
    *,
    strict: bool = False,
) -> Any:
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        if strict:
            valid = {f.name for f in dataclasses.fields(tp) if f.init}
            if unknown := sorted(set(mapping) - valid):
                raise ValueError(f"Unknown field(s) for {tp.__name__}: {', '.join(unknown)}")
        hints = _safe_hints(tp)
        return tp(
            **{
                f.name: field_fn(hints.get(f.name, Any), mapping[f.name])
                for f in dataclasses.fields(tp) if f.name in mapping
            }
        )
    return {k: field_fn(Any, v) for k, v in mapping.items()}


def _coerce_value(tp: Any, raw: Any, *, strict: bool = False) -> Any:
    if raw is None or tp is type(None):
        return None
    inner = _unwrap_opt(tp)
    origin = get_origin(inner)
    if inner in (Any, object):
        return raw
    if origin is Literal:
        allowed = get_args(inner)
        if strict and raw not in allowed:
            raise ValueError(f"Expected one of {allowed!r}, got {raw!r}")
        return raw
    if origin in (Union, types.UnionType):
        members = [a for a in get_args(inner) if a is not type(None)]
        for member in members:
            if isinstance(member, type) and isinstance(raw, member):
                return raw
        for member in members:
            try:
                return _coerce_value(member, raw, strict=strict)
            except (TypeError, ValueError):
                continue
        if strict:
            raise TypeError(f"Cannot coerce {raw!r} to {inner!r}")
        return raw
    if inner is bool:
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, str):
            low = raw.strip().lower()
            if low in ("true", "1", "yes"):
                return True
            if low in ("false", "0", "no"):
                return False
            raise ValueError(f"Invalid boolean value: {raw!r}")
        return bool(raw)
    if inner in (int, float, str):
        return inner(raw)
    if inner is Decimal:
        return Decimal(str(raw))
    if inner is Path:
        return Path(str(raw))
    if isinstance(inner, type) and issubclass(inner, Enum):
        return inner(raw)
    if origin in (list, Sequence, tuple):
        if strict and isinstance(raw, (str, bytes, Mapping)):
            raise TypeError(f"Expected sequence for {inner!r}, got {type(raw).__name__}")
        return _decode_seq(
            inner, list(raw), lambda t, x: _coerce_value(t, x, strict=strict), strict=strict
        )
    if origin in (dict, Mapping):
        if strict and not isinstance(raw, Mapping):
            raise TypeError(f"Expected mapping for {inner!r}, got {type(raw).__name__}")
        k_t, v_t = get_args(inner) if len(get_args(inner)) == 2 else (Any, Any)
        return {
            _coerce_value(k_t, k, strict=strict): _coerce_value(v_t, v, strict=strict)
            for k, v in dict(raw).items()
        }
    if isinstance(inner, type) and dataclasses.is_dataclass(inner):
        if isinstance(raw, inner):
            return raw
        if not isinstance(raw, Mapping):
            raise TypeError(f"Expected mapping for {inner.__name__}, got {type(raw).__name__}")
        return _decode_dc(
            inner, raw, lambda t, x: _coerce_value(t, x, strict=strict), strict=strict
        )
    return raw


def _owned_local_path(path: Path, owned_root: Path, *, allow_equal: bool) -> Path | None:
    """Return resolved `path` iff it lies under `owned_root` with zero symlink hops."""
    try:
        if path.is_symlink():
            return None
        resolved = path.resolve(strict=True)
    except OSError:
        return None
    if resolved == owned_root:
        if not allow_equal:
            return None
    elif not resolved.is_relative_to(owned_root):
        return None
    anc = Path(os.path.abspath(path))
    while True:
        if anc.is_symlink():
            return None
        try:
            if os.path.samefile(anc, owned_root):
                return resolved
        except OSError:
            return None
        if anc.parent == anc:
            return None
        anc = anc.parent


def has_unpersisted_handle_under(result: Any, root: Path) -> bool:
    """Return True if any unpersisted (`ref is None`) handle in `result` overlaps `root`."""
    if not root.exists():
        return False
    resolved_root = root.resolve()
    abs_root = Path(os.path.abspath(root))
    for _, h in extract_handles_with_paths(result):
        if h.ref is not None or h._local_path is None:
            continue
        p = h._local_path
        is_dir = isinstance(h, Dir)
        try:
            rp = p.resolve()
            if rp.is_relative_to(resolved_root) or (is_dir and resolved_root.is_relative_to(rp)):
                return True
        except OSError:
            pass
        try:
            ap = Path(os.path.abspath(p))
            if ap.is_relative_to(abs_root) or (is_dir and abs_root.is_relative_to(ap)):
                return True
        except OSError:
            pass
    return False


def serialize_stage_output(
    result: Any,
    store: Store,
    *,
    owned_output_dir: Path | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    outputs: dict[str, dict[str, Any]] = {}
    owned_root: Path | None = (
        owned_output_dir.resolve()
        if (owned_output_dir is not None and owned_output_dir.exists())
        else None
    )
    consumable: set[tuple[Path, bool]] = set()
    pre_owned: dict[tuple[Path, bool], tuple[Path, bool]] = {}
    if owned_root is not None:
        owned_entries: list[tuple[Path, bool]] = []
        all_resolved: list[tuple[Path, bool]] = []
        blocked_paths: set[Path] = set()
        for _, h in extract_handles_with_paths(result):
            if h.ref is not None or h._local_path is None:
                continue
            is_dir = isinstance(h, Dir)
            abs_key = (Path(os.path.abspath(h._local_path)), is_dir)
            owned_p = _owned_local_path(h._local_path, owned_root, allow_equal=is_dir)
            if owned_p is not None:
                pre_owned[abs_key] = (owned_p, is_dir)
                owned_entries.append((owned_p, is_dir))
                all_resolved.append((owned_p, is_dir))
            else:
                try:
                    ext_p = h._local_path.resolve(strict=True)
                except OSError:
                    continue
                all_resolved.append((ext_p, is_dir))
                if ext_p == owned_root or ext_p.is_relative_to(owned_root):
                    blocked_paths.add(ext_p)
        unique_all = list(dict.fromkeys(all_resolved))
        for rp, is_dir in dict.fromkeys(owned_entries):
            if rp in blocked_paths:
                continue
            overlaps = any(
                (other_p != rp or other_is_dir != is_dir)
                and (rp.is_relative_to(other_p) or other_p.is_relative_to(rp))
                for other_p, other_is_dir in unique_all
            )
            if not overlaps:
                consumable.add((rp, is_dir))
    persisted_cache: dict[tuple[Path, bool], ArtifactRef] = {}

    def _enc(prefix: str, val: Any) -> Any:
        if val is None:
            return {"__none__": True}
        if isinstance(val, (File, Dir)):
            slot = _slot_key(prefix)
            is_dir = isinstance(val, Dir)
            cache_key: tuple[Path, bool] | None = None
            can_consume = False
            if owned_root is not None and val.ref is None and val._local_path is not None:
                cache_key = pre_owned.get((Path(os.path.abspath(val._local_path)), is_dir))
                if cache_key is not None:
                    can_consume = cache_key in consumable
            cached_ref = persisted_cache.get(cache_key) if cache_key is not None else None
            desc = _persist_handle(
                val,
                store,
                include_mt=True,
                consume_src=can_consume and cached_ref is None,
                ref_override=cached_ref,
            )
            if cache_key is not None and cached_ref is None:
                persisted_cache[cache_key] = ArtifactRef(
                    str(desc["address"]),
                    int(desc["size"]),
                    "manifest" if is_dir else "blob",
                    str(desc.get("media_type", "application/octet-stream")),
                    payload_bytes=(
                        int(desc["payload_bytes"]) if "payload_bytes" in desc else None
                    ),
                    file_count=int(desc["file_count"]) if "file_count" in desc else None,
                )
            outputs[slot] = desc
            return {
                "__slot__": slot, "filename": val.filename,
                "meta": canonicalize_param(val.meta) if val.meta is not None else None,
            }
        if isinstance(val, (list, tuple)):
            return {"__seq__": [_enc(f"{prefix}_{i}", x) for i, x in enumerate(val)]}
        if dataclasses.is_dataclass(val) and not isinstance(val, type):
            return {
                "__dc__": {
                    f.name: _enc(f"{prefix}__{f.name}", getattr(val, f.name))
                    for f in dataclasses.fields(val)
                }
            }
        return {"__val__": canonicalize_param(val)}

    meta: dict[str, Any] = {"result": _enc("out", result)}
    if len(meta_bytes := canonical_json(meta).encode("utf-8")) > MAX_META_BYTES:
        ref = store.put_bytes(meta_bytes, media_type="application/json")
        outputs["__meta__"] = {
            "address": ref.digest, "size": ref.size_bytes, "kind": "blob",
            "filename": "meta.json", "media_type": "application/json",
        }
        meta = {"__meta_ref__": ref.digest}
    return outputs, meta


class _OutputReader(MaterializeStore, Protocol):
    def get_bytes(self, digest: str) -> bytes: ...


def reconstruct_stage_output(
    return_type: Any, outputs: Mapping[str, Mapping[str, Any]], meta: Mapping[str, Any], *,
    store: _OutputReader | None = None, materialize_dir: Path | None = None,
) -> Any:
    eff: Mapping[str, Any] = meta
    if "__meta_ref__" in meta:
        if store is None:
            raise ValueError("Overflowed __meta_ref__ requires a store to fetch metadata blob")
        eff = dict(json.loads(store.get_bytes(str(meta["__meta_ref__"])).decode()))

    def _build_handle(tp: Any, slot: str, desc: Mapping[str, Any]) -> File[Any] | Dir[Any]:
        inner = _unwrap_opt(tp)
        origin = get_origin(inner) or inner
        meta_t = get_args(inner)[0] if get_args(inner) else Any
        entry = outputs[slot]
        raw_k = str(entry.get("kind", "manifest" if origin is Dir else "blob"))
        kind: ArtifactKind = "manifest" if raw_k == "manifest" else "blob"
        raw_pb = entry.get("payload_bytes") if kind == "manifest" else None
        raw_fc = entry.get("file_count") if kind == "manifest" else None
        ref = ArtifactRef(
            str(entry["address"]), int(entry.get("size", 0)), kind,
            str(entry.get("media_type", "application/octet-stream")),
            payload_bytes=int(raw_pb) if raw_pb is not None else None,
            file_count=int(raw_fc) if raw_fc is not None else None,
        )
        raw_m = desc.get("meta")
        tm = None if (raw_m is None or meta_t is type(None)) else _coerce_value(meta_t, raw_m)
        fb = "dir" if kind == "manifest" else "file"
        fname = str(desc.get("filename") or entry.get("filename") or fb)
        h: File[Any] | Dir[Any] = (
            Dir(ref, fname, tm) if (origin is Dir or kind == "manifest") else File(ref, fname, tm)
        )
        return h.materialize(store, materialize_dir / slot) if (store and materialize_dir) else h

    def _decode(tp: Any, node: Any) -> Any:
        if not isinstance(node, Mapping):
            return _coerce_value(tp, node)
        if node.get("__none__"):
            return None
        if "__slot__" in node:
            return _build_handle(tp, str(node["__slot__"]), node)
        if "__seq__" in node:
            return _decode_seq(_unwrap_opt(tp), list(node["__seq__"]), _decode)
        if "__dc__" in node:
            return _decode_dc(_unwrap_opt(tp), node["__dc__"], _decode)
        return _coerce_value(tp, node["__val__"] if "__val__" in node else node)

    if eff.get("result") is not None:
        return _decode(return_type, eff["result"])

    inner = _unwrap_opt(return_type)
    if (get_origin(inner) or inner) in (File, Dir):
        slot = "out" if "out" in outputs else next(iter(outputs))
        return _build_handle(inner, slot, {"filename": outputs[slot].get("filename"), "meta": eff})
    if isinstance(inner, type) and dataclasses.is_dataclass(inner):
        hints = _safe_hints(inner)
        kwargs: dict[str, Any] = {}
        for f in dataclasses.fields(inner):
            f_tp = hints.get(f.name, Any)
            f_in = _unwrap_opt(f_tp)
            if (get_origin(f_in) or f_in) in (File, Dir) and f.name in outputs:
                d = {"filename": outputs[f.name].get("filename"), "meta": eff.get(f.name)}
                kwargs[f.name] = _build_handle(f_tp, f.name, d)
            elif f.name in eff:
                kwargs[f.name] = _coerce_value(f_tp, eff[f.name])
        return inner(**kwargs)
    return _coerce_value(return_type, eff)
