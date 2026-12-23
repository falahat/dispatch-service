"""Single-type Flyte-style artifact handles, resource specs, and Action Cache records."""

from __future__ import annotations

import dataclasses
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

_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_GPU_SPEC_RE = re.compile(
    r"\A(?P<num>[0-9]+(?:\.[0-9]+)?)(?P<unit>g|gb|m|mb)(?::(?P<mode>shared|mps|exclusive))?\Z",
    re.IGNORECASE,
)
MAX_META_BYTES = 4096

M = TypeVar("M")
_M2 = TypeVar("_M2")
R = TypeVar("R")


class WorkError(Exception): ...
class NotMaterializedError(WorkError): ...


class CasMissError(WorkError):
    def __init__(self, digest: str, *, source_action_key: str | None = None) -> None:
        super().__init__(f"CAS blob missing: {digest}")
        self.digest, self.source_action_key = digest, source_action_key


class IntegrityError(WorkError): ...
class DirtyTreeError(WorkError): ...
class BundleLimitError(WorkError): ...
class BudgetExceededError(WorkError): ...
class NoQualifiedTargetError(WorkError): ...


def validate_digest(digest: str) -> str:
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        raise ValueError(f"Invalid CAS digest: {digest!r}")
    return digest[7:]


def validate_filename(filename: str) -> str:
    if not isinstance(filename, str) or not _FILENAME_RE.match(filename) or ".." in filename:
        raise ValueError(f"Invalid logical filename: {filename!r}")
    return filename


class MaterializeStore(Protocol):
    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path: ...
    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path: ...


@dataclass(frozen=True)
class ArtifactRef:
    digest: str
    size_bytes: int
    kind: ArtifactKind = "blob"
    media_type: str = "application/octet-stream"

    def __post_init__(self) -> None:
        validate_digest(self.digest)
        if self.size_bytes < 0:
            raise ValueError(f"size_bytes must be >= 0, got {self.size_bytes}")

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArtifactRef:
        kind: ArtifactKind = "manifest" if str(data.get("kind", "blob")) == "manifest" else "blob"
        return cls(
            str(data["digest"]),
            int(data["size_bytes"]),
            kind,
            str(data.get("media_type", "application/octet-stream")),
        )


@dataclass(frozen=True)
class _ArtifactHandle(Generic[M]):
    ref: ArtifactRef | None = None
    filename: str = "file"
    meta: M | None = None
    _local_path: Path | None = field(default=None, repr=False, compare=False)

    @property
    def path(self) -> Path:
        if self._local_path is None:
            raise NotMaterializedError(f"{type(self).__name__} {self.filename!r} not materialized")
        return self._local_path

    def _validate(self, expected_kind: ArtifactKind) -> None:
        validate_filename(self.filename)
        if self.ref is not None and self.ref.kind != expected_kind:
            raise ValueError(
                f"{type(self).__name__} requires kind={expected_kind!r}, got {self.ref.kind!r}"
            )


@dataclass(frozen=True)
class File(_ArtifactHandle[M]):
    filename: str = "file"

    def __post_init__(self) -> None:
        self._validate("blob")

    @overload
    @classmethod
    def from_path(
        cls, path: Path, *, meta: None = None, filename: str | None = None
    ) -> File[None]: ...

    @overload
    @classmethod
    def from_path(cls, path: Path, *, meta: _M2, filename: str | None = None) -> File[_M2]: ...

    @classmethod
    def from_path(cls, path: Path, *, meta: Any = None, filename: str | None = None) -> File[Any]:
        p = Path(path)
        return cls(None, filename if filename is not None else p.name, meta, p)

    def materialize(self, store: MaterializeStore, dest_dir: Path) -> File[M]:
        if self._local_path is not None and self._local_path.is_file():
            return self
        if self.ref is None:
            raise NotMaterializedError(f"File {self.filename!r} has neither ref nor local path")
        local = store.materialize_blob(self.ref, Path(dest_dir) / self.filename)
        return File(self.ref, self.filename, self.meta, local)


@dataclass(frozen=True)
class Dir(_ArtifactHandle[M]):
    filename: str = "dir"

    def __post_init__(self) -> None:
        self._validate("manifest")

    def __truediv__(self, rel: str | Path) -> Path:
        return self.path / rel

    @overload
    @classmethod
    def from_path(
        cls, path: Path, *, meta: None = None, filename: str | None = None
    ) -> Dir[None]: ...

    @overload
    @classmethod
    def from_path(cls, path: Path, *, meta: _M2, filename: str | None = None) -> Dir[_M2]: ...

    @classmethod
    def from_path(cls, path: Path, *, meta: Any = None, filename: str | None = None) -> Dir[Any]:
        p = Path(path)
        return cls(None, filename if filename is not None else (p.name or "dir"), meta, p)

    def materialize(self, store: MaterializeStore, dest_dir: Path) -> Dir[M]:
        if self._local_path is not None and self._local_path.is_dir():
            return self
        if self.ref is None:
            raise NotMaterializedError(f"Dir {self.filename!r} has neither ref nor local path")
        local = store.materialize_dir(self.ref, Path(dest_dir) / self.filename)
        return Dir(self.ref, self.filename, self.meta, local)


@dataclass(frozen=True)
class ModelRef:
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
    return ModelRef(name=name, _local_path=Path(local_path) if local_path is not None else None)


@dataclass(frozen=True)
class BatchSize:
    min: int = 1

    def __post_init__(self) -> None:
        if self.min < 1:
            raise ValueError(f"BatchSize.min must be >= 1, got {self.min}")


@dataclass(frozen=True)
class Resources:
    min_ram_mb: int = 1024
    gpu: GpuRequirement = "none"
    min_vram_mb: int = 0
    mode: GpuMode = "shared"
    egress: EgressPolicy = "none"

    def __post_init__(self) -> None:
        if self.min_ram_mb < 1 or self.min_vram_mb < 0:
            raise ValueError(f"Invalid resource bounds: {self}")


def parse_gpu_spec(spec: str | Resources | None) -> Resources:
    if spec is None or isinstance(spec, Resources):
        return Resources() if spec is None else spec
    cleaned = spec.strip().lower()
    if not cleaned or cleaned == "none":
        return Resources()
    if (m := _GPU_SPEC_RE.match(cleaned)) is None:
        raise ValueError(f"Invalid GPU spec {spec!r}; expected e.g. '6g', '8192m', '8g:exclusive'")
    num = float(m.group("num"))
    vram = int(round(num * 1024)) if m.group("unit").lower().startswith("g") else int(round(num))
    if vram < 1:
        raise ValueError(f"GPU spec {spec!r} resolved to < 1 MiB")
    mode_raw = (m.group("mode") or "shared").lower()
    mode: GpuMode = (
        "exclusive" if mode_raw == "exclusive" else ("mps" if mode_raw == "mps" else "shared")
    )
    return Resources(gpu="required", min_vram_mb=vram, mode=mode)


@dataclass(frozen=True)
class Provenance:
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
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Provenance:
        return cls(
            str(d["action_key"]), str(d["op"]), str(d.get("env_compat_key", "")),
            str(d.get("stage_code_digest", "")), bool(d.get("dirty", False)),
            str(d.get("runner_node", "local")), str(d.get("runner_version", "local")),
            str(d.get("gpu_model", "")), str(d.get("driver_version", "")),
            float(d.get("wall_s", 0.0)), bool(d.get("cached", False)),
            str(d.get("git_sha", "")), bool(d.get("upstream_pinned", False)),
        )


@dataclass(frozen=True)
class CacheHit(Generic[R]):
    value: R
    provenance: Provenance


@dataclass(frozen=True)
class SubmittedJob(Generic[R]):
    job_id: str
    job_key: str
    action_key: str
    op: str
    created: bool = True
    lane: str = ""
    state: str = "QUEUED"


class AckDisposition(Enum):
    PERSISTED = "persisted"
    REJECTED = "rejected"


@dataclass(frozen=True)
class AckResult:
    disposition: AckDisposition | Literal["persisted", "rejected"] = AckDisposition.PERSISTED
    reason: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, AckDisposition):
            AckDisposition(self.disposition)

    @property
    def ack_disposition(self) -> AckDisposition:
        return (
            self.disposition
            if isinstance(self.disposition, AckDisposition)
            else AckDisposition(self.disposition)
        )


@dataclass(frozen=True)
class ActionRecord:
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
        meta_len = len(json.dumps(self.meta, sort_keys=True, separators=(",", ":")).encode())
        if meta_len > MAX_META_BYTES:
            raise ValueError(f"ActionRecord.meta exceeds {MAX_META_BYTES} bytes ({meta_len})")
        return {"kind": "action_record/v0", **dataclasses.asdict(self)}

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> ActionRecord:
        if not isinstance(prov_raw := d.get("provenance"), Mapping):
            raise ValueError("ActionRecord missing provenance mapping")
        return cls(
            str(d["action_key"]), str(d["invocation_address"]), str(d["op"]),
            str(d["env_compat_key"]), str(d["stage_code_digest"]),
            dict(d.get("semantic_params", {})),
            {str(k): dict(v) for k, v in dict(d.get("inputs", {})).items()},
            {str(k): dict(v) for k, v in dict(d.get("outputs", {})).items()},
            dict(d.get("meta", {})),
            Provenance.from_dict(prov_raw),
            {str(k): str(v) for k, v in dict(d.get("code_files", {})).items()},
        )
