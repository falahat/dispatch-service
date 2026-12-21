"""Typed protocol definitions and validation for the dispatch-service invoke contract v0."""

from __future__ import annotations

import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, Self, runtime_checkable

ERROR_CLASSES: frozenset[str] = frozenset({"oom", "timeout", "bad_input", "fatal", "unknown"})
MAX_META_BYTES = 4096
MAX_MESSAGE_CHARS = 2048

# Mirrors contracts/schemas/artifacts.schema.json relative_path:
# relative, no leading /, no .. segment, no backslash, no control characters.
_REL_PATH_RE = re.compile(r"^(?!/)(?!.*(^|/)\.\.(/|$))[^\\\x00-\x1f]+$")
_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_META_KEY_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")


class InvokeError(Exception):
    """Structured invocation failure mapped onto the invoke contract's error_class enum."""

    error_class: str = "unknown"

    def __init__(self, message: str, *, error_class: str | None = None) -> None:
        if error_class is not None:
            if error_class not in ERROR_CLASSES:
                raise ValueError(f"invalid error_class: {error_class!r}")
            self.error_class = error_class
        self.message = str(message)[:MAX_MESSAGE_CHARS]
        super().__init__(self.message)

    def to_dict(self) -> dict[str, str]:
        return {"error_class": self.error_class, "message": self.message}


class OomError(InvokeError):
    """Out-of-memory failure (host RAM or GPU VRAM)."""

    error_class = "oom"


class TimeoutError_(InvokeError):
    """Invocation exceeded its deadline_ts."""

    error_class = "timeout"


class BadInputError(InvokeError):
    """Malformed request, invalid path, or unusable inputs."""

    error_class = "bad_input"


class FatalError(InvokeError):
    """Unrecoverable runtime or CUDA failure requiring a fresh worker process."""

    error_class = "fatal"


class Contained:
    """Capture any ``Exception`` raised inside a ``with`` block (leaving ``SystemExit``
    and ``KeyboardInterrupt`` uncaught) for structured boundary error mapping."""

    def __init__(self) -> None:
        self.error: Exception | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        _tb: object,
    ) -> bool:
        if isinstance(exc_val, Exception):
            self.error = exc_val
            return True
        return False


def classify_exception(exc: BaseException) -> InvokeError:
    """Map an arbitrary exception onto the invoke contract's closed error_class enum."""
    if isinstance(exc, InvokeError):
        return exc
    if isinstance(exc, TimeoutError):
        return TimeoutError_(str(exc) or "timeout")
    text = f"{type(exc).__name__}: {exc}".lower()
    if isinstance(exc, MemoryError) or "out of memory" in text or "alloc_failed" in text:
        return OomError(str(exc) or type(exc).__name__)
    if "cuda" in text or "cudnn" in text or "device-side assert" in text:
        return FatalError(str(exc) or type(exc).__name__)
    return InvokeError(f"{type(exc).__name__}: {exc}", error_class="unknown")


def safe_join(workdir: str | Path, rel: str) -> Path:
    """Resolve a runner-supplied relative path strictly inside ``workdir``."""
    if not isinstance(rel, str) or not rel or not _REL_PATH_RE.match(rel):
        raise BadInputError(f"unsafe relative path: {rel!r}")
    base = Path(workdir).resolve()
    full = (base / rel).resolve()
    if full != base and base not in full.parents:
        raise BadInputError(f"path escapes workdir: {rel!r}")
    return full


def _validate_str_map(raw: Any, field_name: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise BadInputError(f"{field_name!r} must be a JSON object")
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise BadInputError(f"{field_name!r} entries must map strings to strings")
        out[k] = v
    return out


def _validate_canonical_value(value: Any, where: str) -> None:
    """Enforce artifacts.schema.json canonical_value (no floats)."""
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        raise BadInputError(f"{where}: floats are not allowed in meta (encode decimals as strings)")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _validate_canonical_value(item, f"{where}[{i}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or not _META_KEY_RE.match(k):
                raise BadInputError(f"{where}: invalid key {k!r}")
            _validate_canonical_value(v, f"{where}.{k}")
        return
    raise BadInputError(f"{where}: unsupported meta value type {type(value).__name__}")


def _parse_batch_scale(raw: str) -> float:
    try:
        val = float(raw)
    except ValueError as exc:
        raise BadInputError(f"invalid hints.batch_scale: {raw!r}") from exc
    if not math.isfinite(val) or val <= 0:
        raise BadInputError(f"hints.batch_scale must be finite and > 0, got {raw!r}")
    return val


def _validate_output_target(name: str, target: Any) -> str | dict[str, str]:
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise FatalError(f"invalid output name: {name!r}")
    if isinstance(target, str):
        if not _REL_PATH_RE.match(target):
            raise FatalError(f"unsafe output path for {name!r}: {target!r}")
        parts = target.split("/")
        if len(parts) < 2 or parts[0] != "outputs" or any(seg in ("", ".", "..") for seg in parts):
            raise FatalError(f"output path for {name!r} must stay inside 'outputs/': {target!r}")
        return target
    if (
        isinstance(target, dict)
        and set(target) == {"root", "path"}
        and isinstance(target["root"], str)
        and isinstance(target["path"], str)
    ):
        root, rel = target["root"], target["path"]
        if not _NAME_RE.match(root) or not _REL_PATH_RE.match(rel):
            raise FatalError(f"invalid local output target for {name!r}: {target!r}")
        parts = rel.split("/")
        if any(seg in ("", ".", "..") for seg in parts):
            raise FatalError(f"invalid local output path for {name!r}: {rel!r}")
        return {"root": root, "path": rel}
    raise FatalError(f"invalid output target for {name!r}: {target!r}")


@dataclass(frozen=True)
class InvokeRequest:
    """Validated ``POST /invoke`` request payload."""

    job_id: str
    invocation: dict[str, Any]
    workdir: str
    inputs: dict[str, str]
    outputs_dir: str
    deadline_ts: int | None = None
    roots: dict[str, str] = field(default_factory=dict)
    hints: dict[str, str] = field(default_factory=dict)
    models: dict[str, str] = field(default_factory=dict)
    dirty: bool = False

    @property
    def op(self) -> str:
        return str(self.invocation.get("op") or "")

    @property
    def op_version(self) -> int:
        raw = self.invocation.get("op_version", 1)
        return raw if isinstance(raw, int) and not isinstance(raw, bool) else 1

    @property
    def params(self) -> dict[str, Any]:
        raw = self.invocation.get("params")
        return raw if isinstance(raw, dict) else {}

    @property
    def batch_scale(self) -> float | None:
        raw = self.hints.get("batch_scale")
        if raw is None:
            return None
        return _parse_batch_scale(raw)

    @property
    def workdir_path(self) -> Path:
        return Path(self.workdir).resolve()

    @property
    def outputs_path(self) -> Path:
        return safe_join(self.workdir, self.outputs_dir)

    def remaining_seconds(self, now: float | None = None) -> float | None:
        """Seconds remaining until ``deadline_ts``, or ``None`` when unbounded."""
        if self.deadline_ts is None or self.deadline_ts == 0:
            return None
        current = time.time() if now is None else now
        return (self.deadline_ts / 1000.0) - current

    def resolve_input(self, name: str) -> Path:
        """Resolve a named input to its path (workdir-relative or local absolute path)."""
        if name not in self.inputs:
            raise BadInputError(f"missing input: {name!r}")
        raw = self.inputs[name]
        if os.path.isabs(raw) or bool(Path(raw).drive):
            if not self.roots:
                raise BadInputError(f"local input {name!r} requires declared roots")
            candidate = Path(raw).resolve()
            allowed = [Path(r).resolve() for r in self.roots.values()]
            if not any(candidate == root or root in candidate.parents for root in allowed):
                raise BadInputError(f"local input {name!r} outside declared roots")
            return candidate
        return safe_join(self.workdir, raw)

    def resolve_work_code(self) -> Path:
        """Resolve ``inputs['work_code']`` strictly inside ``workdir`` for ``--dirty`` jobs.

        Never falls back to ``/app/src`` or any default location.
        """
        rel = self.inputs.get("work_code")
        if not rel:
            raise BadInputError("dirty invocation requires inputs['work_code'] inside workdir")
        if os.path.isabs(rel):
            raise BadInputError(f"inputs['work_code'] must be relative to workdir, got {rel!r}")
        code_dir = safe_join(self.workdir, rel)
        if not code_dir.is_dir():
            raise BadInputError(f"inputs['work_code'] directory not found: {rel!r}")
        return code_dir

    def resolve_model(self, name: str) -> Path:
        """Resolve a declared model mount strictly inside ``workdir``."""
        if name not in self.models:
            raise BadInputError(f"undeclared model: {name!r}")
        return safe_join(self.workdir, self.models[name])

    @classmethod
    def from_dict(cls, raw: Any) -> InvokeRequest:
        """Parse and fail-closed validate a JSON invoke payload."""
        if not isinstance(raw, dict):
            raise BadInputError("request body must be a JSON object")

        job_id = raw.get("job_id", "")
        if not isinstance(job_id, str):
            raise BadInputError("'job_id' must be a string")

        workdir = raw.get("workdir")
        if not isinstance(workdir, str) or not workdir or not Path(workdir).is_dir():
            raise BadInputError(f"missing or invalid 'workdir': {workdir!r}")

        outputs_dir = raw.get("outputs_dir")
        if not isinstance(outputs_dir, str) or not outputs_dir:
            raise BadInputError("missing or invalid 'outputs_dir'")
        # Pre-validate outputs_dir containment inside workdir.
        safe_join(workdir, outputs_dir)

        invocation = raw.get("invocation")
        if not isinstance(invocation, dict):
            raise BadInputError("missing or invalid 'invocation'")
        op = invocation.get("op")
        if not isinstance(op, str) or not op:
            raise BadInputError("invocation missing non-empty 'op'")

        inputs = _validate_str_map(raw.get("inputs"), "inputs")
        roots = _validate_str_map(raw.get("roots"), "roots")
        hints = _validate_str_map(raw.get("hints"), "hints")
        if "batch_scale" in hints:
            _parse_batch_scale(hints["batch_scale"])
        models = _validate_str_map(raw.get("models"), "models")
        for model_name, model_rel in models.items():
            safe_join(workdir, model_rel)
            if not model_name:
                raise BadInputError("model name must not be empty")

        deadline_raw = raw.get("deadline_ts")
        if deadline_raw is None:
            deadline_ts: int | None = None
        elif (
            isinstance(deadline_raw, bool) or not isinstance(deadline_raw, int) or deadline_raw < 0
        ):
            raise BadInputError("'deadline_ts' must be a non-negative integer (ms epoch)")
        else:
            deadline_ts = deadline_raw

        dirty_raw = raw.get("dirty", False)
        if not isinstance(dirty_raw, bool):
            raise BadInputError("'dirty' must be a boolean")
        params_raw = invocation.get("params")
        params_dirty = isinstance(params_raw, dict) and params_raw.get("_work_dirty") is True
        dirty = dirty_raw or ("work_code" in inputs) or params_dirty

        return cls(
            job_id=job_id,
            invocation=invocation,
            workdir=workdir,
            inputs=inputs,
            outputs_dir=outputs_dir,
            deadline_ts=deadline_ts,
            roots=roots,
            hints=hints,
            models=models,
            dirty=dirty,
        )

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "job_id": self.job_id,
            "invocation": self.invocation,
            "workdir": self.workdir,
            "inputs": self.inputs,
            "outputs_dir": self.outputs_dir,
            "dirty": self.dirty,
        }
        if self.deadline_ts is not None:
            doc["deadline_ts"] = self.deadline_ts
        if self.roots:
            doc["roots"] = self.roots
        if self.hints:
            doc["hints"] = self.hints
        if self.models:
            doc["models"] = self.models
        return doc


@dataclass(frozen=True)
class InvokeResponse:
    """Validated ``POST /invoke`` success payload."""

    outputs: dict[str, str | dict[str, str]]
    metrics: dict[str, int] = field(default_factory=dict)
    meta: dict[str, Any] | None = None

    @classmethod
    def from_dict(cls, raw: Any) -> InvokeResponse:
        if not isinstance(raw, dict):
            raise FatalError("handler response must be a JSON object")
        outputs_raw = raw.get("outputs")
        if not isinstance(outputs_raw, dict):
            raise FatalError("handler response missing 'outputs' object")
        outputs: dict[str, str | dict[str, str]] = {}
        for name, target in outputs_raw.items():
            outputs[name] = _validate_output_target(name, target)

        metrics_raw = raw.get("metrics") or {}
        if not isinstance(metrics_raw, dict):
            raise FatalError("handler response 'metrics' must be an object")
        metrics: dict[str, int] = {}
        for k, v in metrics_raw.items():
            if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int):
                raise FatalError(f"metric {k!r} must be an integer, got {v!r}")
            metrics[k] = v

        meta_raw = raw.get("meta")
        meta: dict[str, Any] | None = None
        if meta_raw is not None:
            if not isinstance(meta_raw, dict):
                raise FatalError("handler response 'meta' must be an object")
            _validate_canonical_value(meta_raw, "meta")
            encoded = json.dumps(meta_raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(encoded) > MAX_META_BYTES:
                raise FatalError(f"response meta exceeds {MAX_META_BYTES} bytes")
            meta = meta_raw

        return cls(outputs=outputs, metrics=metrics, meta=meta)

    def to_dict(self) -> dict[str, Any]:
        # Re-validate outputs, metrics, and meta on serialization so constructed instances
        # stay strict.
        validated_outputs = {
            name: _validate_output_target(name, target) for name, target in self.outputs.items()
        }
        for k, v in self.metrics.items():
            if not isinstance(k, str) or isinstance(v, bool) or not isinstance(v, int):
                raise FatalError(f"metric {k!r} must be an integer, got {v!r}")
        doc: dict[str, Any] = {
            "outputs": validated_outputs,
            "metrics": self.metrics,
        }
        if self.meta is not None:
            _validate_canonical_value(self.meta, "meta")
            encoded = json.dumps(self.meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(encoded) > MAX_META_BYTES:
                raise FatalError(f"response meta exceeds {MAX_META_BYTES} bytes")
            doc["meta"] = self.meta
        return doc


@dataclass(frozen=True)
class HealthStatus:
    """``GET /healthz`` payload."""

    ready: bool
    op: str
    op_version: int = 1
    gpu: str | None = None
    vram_free_mb: int | None = None
    vram_reclaimable_mb: int | None = None

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "ready": self.ready,
            "op": self.op,
            "op_version": self.op_version,
        }
        if self.gpu is not None:
            doc["gpu"] = self.gpu
        if self.vram_free_mb is not None:
            doc["vram_free_mb"] = self.vram_free_mb
        if self.vram_reclaimable_mb is not None:
            doc["vram_reclaimable_mb"] = self.vram_reclaimable_mb
        return doc


@runtime_checkable
class OpHandler(Protocol):
    """Callable invoked for one compute request."""

    def __call__(self, request: InvokeRequest) -> InvokeResponse: ...


@runtime_checkable
class Executor(Protocol):
    """Execution backend plugged into :class:`dispatch_compute_py.server.ComputeServer`."""

    def execute(self, request: InvokeRequest) -> InvokeResponse: ...

    def health(self) -> HealthStatus: ...

    def close(self) -> None: ...
