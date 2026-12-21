"""Single-type Flyte-style artifact handles, resource specs, and Action Cache records.

All handles share the exact same static type inside a `@stage` body and at workflow
call sites so PEP 612 `ParamSpec` works under `mypy --strict` with zero plugins.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Generic, Literal, Protocol, TypeVar, overload

ArtifactKind = Literal["blob", "manifest"]
GpuRequirement = Literal["none", "required"]
GpuMode = Literal["shared", "mps", "exclusive"]
EgressPolicy = Literal["none", "allowed"]

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_GPU_SPEC_RE = re.compile(
    r"^(?P<num>[0-9]+(?:\.[0-9]+)?)(?P<unit>g|gb|m|mb)(?::(?P<mode>shared|mps|exclusive))?$",
    re.IGNORECASE,
)

MAX_META_BYTES = 4096

M = TypeVar("M")
_M2 = TypeVar("_M2")
R = TypeVar("R")


class WorkError(Exception):
    """Base error for work SDK operations."""


class NotMaterializedError(WorkError):
    """Raised when `.path` is accessed on a lazy handle that has not been fetched locally."""


class CasMissError(WorkError):
    """Raised when an `/ac/`-referenced blob or manifest is absent from CAS."""

    def __init__(self, digest: str, *, source_action_key: str | None = None) -> None:
        super().__init__(f"CAS blob missing: {digest}")
        self.digest = digest
        self.source_action_key = source_action_key


class IntegrityError(WorkError):
    """Raised when verify-on-read or model checksum verification fails."""


class DirtyTreeError(WorkError):
    """Raised when a `--clean` run sees uncommitted changes or a mismatched image revision."""


class BundleLimitError(WorkError):
    """Raised when a narrow `--dirty` code bundle exceeds `max_dirty_bundle_mb`."""


class BudgetExceededError(WorkError):
    """Raised when estimated job cost exceeds the caller's allowed budget."""


class NoQualifiedTargetError(WorkError):
    """Raised when no worker target satisfies a stage's hard capability predicates."""


def validate_digest(digest: str) -> str:
    """Validate `sha256:<64-lowercase-hex>` format and return the 64-char hex suffix."""
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        raise ValueError(f"Invalid CAS digest: {digest!r}")
    return digest[7:]


def validate_filename(filename: str) -> str:
    """Validate single-segment logical filename (matching `artifacts.schema.json`)."""
    if not isinstance(filename, str) or not _FILENAME_RE.match(filename) or ".." in filename:
        raise ValueError(f"Invalid logical filename: {filename!r}")
    return filename


class MaterializeStore(Protocol):
    """Minimal store interface needed by `File.materialize` and `Dir.materialize`."""

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path: ...

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path: ...


@dataclass(frozen=True)
class ArtifactRef:
    """Immutable pointer to a CAS blob or `manifest/v0` directory tree."""

    digest: str
    size_bytes: int
    kind: ArtifactKind = "blob"
    media_type: str = "application/octet-stream"

    def __post_init__(self) -> None:
        validate_digest(self.digest)
        if self.size_bytes < 0:
            raise ValueError(f"size_bytes must be >= 0, got {self.size_bytes}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "digest": self.digest,
            "size_bytes": self.size_bytes,
            "kind": self.kind,
            "media_type": self.media_type,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArtifactRef:
        kind_raw = str(data.get("kind", "blob"))
        kind: ArtifactKind = "manifest" if kind_raw == "manifest" else "blob"
        return cls(
            digest=str(data["digest"]),
            size_bytes=int(data["size_bytes"]),
            kind=kind,
            media_type=str(data.get("media_type", "application/octet-stream")),
        )


@dataclass(frozen=True)
class File(Generic[M]):
    """Typed single-file handle carrying optional CAS ref, preserved filename, and metadata."""

    ref: ArtifactRef | None = None
    filename: str = "file"
    meta: M | None = None
    _local_path: Path | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        validate_filename(self.filename)
        if self.ref is not None and self.ref.kind != "blob":
            raise ValueError(f"File handle requires kind='blob', got {self.ref.kind!r}")

    @property
    def path(self) -> Path:
        if self._local_path is None:
            raise NotMaterializedError(
                f"File {self.filename!r} is not materialized locally; call .materialize() first"
            )
        return self._local_path

    @overload
    @classmethod
    def from_path(
        cls,
        path: Path,
        *,
        meta: None = None,
        filename: str | None = None,
    ) -> File[None]: ...

    @overload
    @classmethod
    def from_path(
        cls,
        path: Path,
        *,
        meta: _M2,
        filename: str | None = None,
    ) -> File[_M2]: ...

    @classmethod
    def from_path(
        cls,
        path: Path,
        *,
        meta: Any = None,
        filename: str | None = None,
    ) -> File[Any]:
        p = Path(path)
        name = filename if filename is not None else p.name
        return cls(ref=None, filename=name, meta=meta, _local_path=p)

    def materialize(self, store: MaterializeStore, dest_dir: Path) -> File[M]:
        if self._local_path is not None and self._local_path.is_file():
            return self
        if self.ref is None:
            raise NotMaterializedError(f"File {self.filename!r} has neither ref nor local path")
        dest = Path(dest_dir) / self.filename
        local = store.materialize_blob(self.ref, dest)
        return File(ref=self.ref, filename=self.filename, meta=self.meta, _local_path=local)


@dataclass(frozen=True)
class Dir(Generic[M]):
    """Typed directory handle carrying optional `manifest/v0` ref and metadata."""

    ref: ArtifactRef | None = None
    filename: str = "dir"
    meta: M | None = None
    _local_path: Path | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        validate_filename(self.filename)
        if self.ref is not None and self.ref.kind != "manifest":
            raise ValueError(f"Dir handle requires kind='manifest', got {self.ref.kind!r}")

    @property
    def path(self) -> Path:
        if self._local_path is None:
            raise NotMaterializedError(
                f"Dir {self.filename!r} is not materialized locally; call .materialize() first"
            )
        return self._local_path

    def __truediv__(self, rel: str | Path) -> Path:
        return self.path / rel

    @overload
    @classmethod
    def from_path(
        cls,
        path: Path,
        *,
        meta: None = None,
        filename: str | None = None,
    ) -> Dir[None]: ...

    @overload
    @classmethod
    def from_path(
        cls,
        path: Path,
        *,
        meta: _M2,
        filename: str | None = None,
    ) -> Dir[_M2]: ...

    @classmethod
    def from_path(
        cls,
        path: Path,
        *,
        meta: Any = None,
        filename: str | None = None,
    ) -> Dir[Any]:
        p = Path(path)
        name = filename if filename is not None else (p.name or "dir")
        return cls(ref=None, filename=name, meta=meta, _local_path=p)

    def materialize(self, store: MaterializeStore, dest_dir: Path) -> Dir[M]:
        if self._local_path is not None and self._local_path.is_dir():
            return self
        if self.ref is None:
            raise NotMaterializedError(f"Dir {self.filename!r} has neither ref nor local path")
        dest = Path(dest_dir) / self.filename
        local = store.materialize_dir(self.ref, dest)
        return Dir(ref=self.ref, filename=self.filename, meta=self.meta, _local_path=local)


@dataclass(frozen=True)
class ModelRef:
    """Declared model weight dependency — hashed into ActionKey and mounted RO per job."""

    name: str
    digest: str | None = None
    mount_path: str | None = None
    _local_path: Path | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("ModelRef.name must be non-empty")
        if self.digest is not None:
            validate_digest(self.digest)

    @property
    def path(self) -> Path:
        if self._local_path is None:
            raise NotMaterializedError(f"Model {self.name!r} is not mounted locally")
        return self._local_path


def Model(name: str, *, local_path: Path | None = None) -> ModelRef:
    """Factory for declaring a `ModelRef` parameter default on a `@stage`."""
    return ModelRef(name=name, _local_path=Path(local_path) if local_path is not None else None)


@dataclass(frozen=True)
class BatchSize:
    """Annotation metadata marking an OOM-scalable batch parameter exempted from cache keys."""

    min: int = 1

    def __post_init__(self) -> None:
        if self.min < 1:
            raise ValueError(f"BatchSize.min must be >= 1, got {self.min}")


@dataclass(frozen=True)
class Resources:
    """Hard hardware predicates required to schedule a stage."""

    min_ram_mb: int = 1024
    gpu: GpuRequirement = "none"
    min_vram_mb: int = 0
    mode: GpuMode = "shared"
    egress: EgressPolicy = "none"

    def __post_init__(self) -> None:
        if self.min_ram_mb < 1:
            raise ValueError(f"min_ram_mb must be >= 1, got {self.min_ram_mb}")
        if self.min_vram_mb < 0:
            raise ValueError(f"min_vram_mb must be >= 0, got {self.min_vram_mb}")


def parse_gpu_spec(spec: str | Resources | None) -> Resources:
    """Parse shorthand GPU strings like `'6g'`, `'8192m'`, or `'8g:exclusive'` into `Resources`."""
    if spec is None:
        return Resources()
    if isinstance(spec, Resources):
        return spec
    cleaned = spec.strip().lower()
    if not cleaned or cleaned == "none":
        return Resources()
    m = _GPU_SPEC_RE.match(cleaned)
    if m is None:
        raise ValueError(f"Invalid GPU spec {spec!r}; expected e.g. '6g', '8192m', '8g:exclusive'")
    num = float(m.group("num"))
    unit = m.group("unit").lower()
    vram_mb = int(round(num * 1024)) if unit.startswith("g") else int(round(num))
    if vram_mb < 1:
        raise ValueError(f"GPU spec {spec!r} resolved to < 1 MiB")
    mode_raw = (m.group("mode") or "shared").lower()
    mode: GpuMode = (
        "exclusive" if mode_raw == "exclusive" else ("mps" if mode_raw == "mps" else "shared")
    )
    return Resources(gpu="required", min_vram_mb=vram_mb, mode=mode)


@dataclass(frozen=True)
class Provenance:
    """Execution provenance recorded inside every `/ac/` `ActionRecord`."""

    action_key: str
    op: str
    env_compat_key: str
    stage_code_digest: str
    dirty: bool = False
    runner_node: str = "local"
    runner_version: str = "local"
    gpu_model: str = ""
    driver_version: str = ""
    wall_s: float = 0.0
    cached: bool = False
    git_sha: str = ""
    upstream_pinned: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_key": self.action_key,
            "op": self.op,
            "env_compat_key": self.env_compat_key,
            "stage_code_digest": self.stage_code_digest,
            "dirty": self.dirty,
            "runner_node": self.runner_node,
            "runner_version": self.runner_version,
            "gpu_model": self.gpu_model,
            "driver_version": self.driver_version,
            "wall_s": self.wall_s,
            "cached": self.cached,
            "git_sha": self.git_sha,
            "upstream_pinned": self.upstream_pinned,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Provenance:
        return cls(
            action_key=str(data["action_key"]),
            op=str(data["op"]),
            env_compat_key=str(data.get("env_compat_key", "")),
            stage_code_digest=str(data.get("stage_code_digest", "")),
            dirty=bool(data.get("dirty", False)),
            runner_node=str(data.get("runner_node", "local")),
            runner_version=str(data.get("runner_version", "local")),
            gpu_model=str(data.get("gpu_model", "")),
            driver_version=str(data.get("driver_version", "")),
            wall_s=float(data.get("wall_s", 0.0)),
            cached=bool(data.get("cached", False)),
            git_sha=str(data.get("git_sha", "")),
            upstream_pinned=bool(data.get("upstream_pinned", False)),
        )


@dataclass(frozen=True)
class CacheHit(Generic[R]):
    """Immediate result returned by `Stage.submit()` on an `/ac/` cache hit."""

    value: R
    provenance: Provenance


@dataclass(frozen=True)
class SubmittedJob(Generic[R]):
    """Non-blocking handle returned by `Stage.submit()` when work is enqueued on the plane."""

    job_id: str
    job_key: str
    action_key: str
    op: str
    created: bool = True
    lane: str = ""
    state: str = "QUEUED"


class AckDisposition(Enum):
    """Terminal disposition sent to `dispatch-service` ONLY after consumer DB commit/reject."""

    PERSISTED = "persisted"
    REJECTED = "rejected"


@dataclass(frozen=True)
class ActionRecord:
    """Serializable `/ac/` entry binding an `ActionKey` to its CAS outputs and provenance."""

    action_key: str
    invocation_address: str
    op: str
    env_compat_key: str
    stage_code_digest: str
    semantic_params: dict[str, Any]
    inputs: dict[str, dict[str, Any]]
    outputs: dict[str, dict[str, Any]]
    meta: dict[str, Any]
    provenance: Provenance
    code_files: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        meta_bytes = json.dumps(self.meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(meta_bytes) > MAX_META_BYTES:
            raise ValueError(
                f"ActionRecord.meta exceeds {MAX_META_BYTES} bytes ({len(meta_bytes)})"
            )
        return {
            "kind": "action_record/v0",
            "action_key": self.action_key,
            "invocation_address": self.invocation_address,
            "op": self.op,
            "env_compat_key": self.env_compat_key,
            "stage_code_digest": self.stage_code_digest,
            "semantic_params": self.semantic_params,
            "inputs": self.inputs,
            "outputs": self.outputs,
            "meta": self.meta,
            "provenance": self.provenance.to_dict(),
            "code_files": self.code_files,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActionRecord:
        prov_raw = data.get("provenance")
        if not isinstance(prov_raw, Mapping):
            raise ValueError("ActionRecord missing provenance mapping")
        return cls(
            action_key=str(data["action_key"]),
            invocation_address=str(data["invocation_address"]),
            op=str(data["op"]),
            env_compat_key=str(data["env_compat_key"]),
            stage_code_digest=str(data["stage_code_digest"]),
            semantic_params=dict(data.get("semantic_params", {})),
            inputs={str(k): dict(v) for k, v in dict(data.get("inputs", {})).items()},
            outputs={str(k): dict(v) for k, v in dict(data.get("outputs", {})).items()},
            meta=dict(data.get("meta", {})),
            provenance=Provenance.from_dict(prov_raw),
            code_files={str(k): str(v) for k, v in dict(data.get("code_files", {})).items()},
        )
