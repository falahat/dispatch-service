"""Single-type Flyte-style artifact handles, resource specs, and Action Cache records."""

from __future__ import annotations

import dataclasses
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generic, Literal, Protocol, TypeVar, overload

ArtifactKind = Literal["blob", "manifest"]
GpuRequirement = Literal["none", "required"]
GpuMode = Literal["shared", "mps", "exclusive"]
EgressPolicy = Literal["none", "allowed"]
StageRunStatus = Literal["ok", "cached", "error"]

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


def format_bytes(num_bytes: int) -> str:
    """Format a non-negative byte count in human-readable IEC binary units."""
    if num_bytes < 0:
        raise ValueError(f"Byte count must be >= 0, got {num_bytes}")
    if num_bytes < 1024:
        return f"{num_bytes} B"
    val = float(num_bytes)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        val /= 1024.0
        if val < 1024.0 or unit == "TiB":
            return f"{val:.2f} {unit}"
    return f"{num_bytes} B"


class MaterializeStore(Protocol):
    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path: ...
    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path: ...


@dataclass(frozen=True)
class ArtifactRef:
    digest: str
    size_bytes: int
    kind: ArtifactKind = "blob"
    media_type: str = "application/octet-stream"
    payload_bytes: int | None = None
    file_count: int | None = None

    def __post_init__(self) -> None:
        validate_digest(self.digest)
        if self.size_bytes < 0:
            raise ValueError(f"size_bytes must be >= 0, got {self.size_bytes}")
        if self.kind == "blob":
            if self.payload_bytes is None:
                object.__setattr__(self, "payload_bytes", self.size_bytes)
            elif self.payload_bytes != self.size_bytes:
                raise ValueError(
                    f"Blob ArtifactRef payload_bytes ({self.payload_bytes}) "
                    f"!= size_bytes ({self.size_bytes})"
                )
            if self.file_count is None:
                object.__setattr__(self, "file_count", 1)
            elif self.file_count != 1:
                raise ValueError(f"Blob ArtifactRef file_count must be 1, got {self.file_count}")
        else:
            if self.payload_bytes is not None and self.payload_bytes < 0:
                raise ValueError(f"payload_bytes must be >= 0, got {self.payload_bytes}")
            if self.file_count is not None and self.file_count < 0:
                raise ValueError(f"file_count must be >= 0, got {self.file_count}")

    @property
    def effective_payload_bytes(self) -> int:
        return self.payload_bytes if self.payload_bytes is not None else self.size_bytes

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "digest": self.digest,
            "size_bytes": self.size_bytes,
            "kind": self.kind,
            "media_type": self.media_type,
        }
        if self.payload_bytes is not None:
            d["payload_bytes"] = self.payload_bytes
        if self.file_count is not None:
            d["file_count"] = self.file_count
        return d

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArtifactRef:
        kind: ArtifactKind = "manifest" if str(data.get("kind", "blob")) == "manifest" else "blob"
        raw_pb = data.get("payload_bytes")
        raw_fc = data.get("file_count")
        return cls(
            str(data["digest"]),
            int(data["size_bytes"]),
            kind,
            str(data.get("media_type", "application/octet-stream")),
            payload_bytes=int(raw_pb) if raw_pb is not None else None,
            file_count=int(raw_fc) if raw_fc is not None else None,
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
    peak_rss_mb: int | None = None
    peak_vram_mb: int | None = None
    cpu_count: int = 0
    cost_usd: float = 0.0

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
            _strict_optional_int(d, "peak_rss_mb", owner="Provenance"),
            _strict_optional_int(d, "peak_vram_mb", owner="Provenance"),
            _strict_int(d, "cpu_count", owner="Provenance"),
            _strict_float(d, "cost_usd", owner="Provenance"),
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


def _coerce_json_obj(raw: Any, field_name: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise IntegrityError(f"{field_name} must be a JSON object, got {type(raw).__name__}")
    return {str(k): v for k, v in raw.items()}


def _coerce_stats_map(raw: Any, field_name: str = "stats") -> dict[str, dict[str, int]]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise IntegrityError(f"{field_name} must be a mapping, got {type(raw).__name__}")
    out: dict[str, dict[str, int]] = {}
    for slot, entry in raw.items():
        if not isinstance(entry, Mapping):
            raise IntegrityError(f"{field_name}[{slot!r}] must be a mapping")
        cleaned: dict[str, int] = {}
        for k, v in entry.items():
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise IntegrityError(
                    f"{field_name}[{slot!r}][{k!r}] must be a non-negative int, got {v!r}"
                )
            cleaned[str(k)] = v
        out[str(slot)] = cleaned
    return out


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
    input_meta: dict[str, Any] = field(default_factory=dict)
    input_stats: dict[str, dict[str, int]] = field(default_factory=dict)
    output_stats: dict[str, dict[str, int]] = field(default_factory=dict)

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
            _coerce_json_obj(d.get("semantic_params"), "semantic_params"),
            {str(k): dict(v) for k, v in _coerce_json_obj(d.get("inputs"), "inputs").items()},
            {str(k): dict(v) for k, v in _coerce_json_obj(d.get("outputs"), "outputs").items()},
            _coerce_json_obj(d.get("meta"), "meta"),
            Provenance.from_dict(prov_raw),
            {
                str(k): str(v)
                for k, v in _coerce_json_obj(d.get("code_files"), "code_files").items()
            },
            _coerce_json_obj(d.get("input_meta"), "input_meta"),
            _coerce_stats_map(d.get("input_stats"), "input_stats"),
            _coerce_stats_map(d.get("output_stats"), "output_stats"),
        )


def _strict_int(
    d: Mapping[str, Any],
    key: str,
    *,
    required: bool = False,
    default: int = 0,
    owner: str = "StageRunRecord",
) -> int:
    if key not in d:
        if required:
            raise IntegrityError(f"{owner} missing required field {key!r}")
        return default
    val = d[key]
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise IntegrityError(f"{owner}.{key} must be a non-negative int, got {val!r}")
    return val


def _strict_float(
    d: Mapping[str, Any],
    key: str,
    *,
    required: bool = False,
    default: float = 0.0,
    owner: str = "StageRunRecord",
) -> float:
    if key not in d:
        if required:
            raise IntegrityError(f"{owner} missing required field {key!r}")
        return default
    val = d[key]
    if not isinstance(val, int | float) or isinstance(val, bool):
        raise IntegrityError(f"{owner}.{key} must be a finite number, got {val!r}")
    try:
        f = float(val)
    except OverflowError as exc:
        raise IntegrityError(f"{owner}.{key} overflows float64, got {val!r}") from exc
    if not math.isfinite(f) or f < 0.0:
        raise IntegrityError(f"{owner}.{key} must be finite >= 0.0, got {val!r}")
    return f


def _strict_str(
    d: Mapping[str, Any],
    key: str,
    *,
    required: bool = False,
    non_empty: bool = False,
    default: str = "",
) -> str:
    if key not in d:
        if required:
            raise IntegrityError(f"StageRunRecord missing required field {key!r}")
        return default
    val = d[key]
    if not isinstance(val, str):
        raise IntegrityError(f"StageRunRecord.{key} must be str, got {type(val).__name__}")
    if non_empty and not val.strip():
        raise IntegrityError(f"StageRunRecord.{key} must be a non-empty str")
    return val


def _strict_optional_int(
    d: Mapping[str, Any], key: str, *, owner: str = "StageRunRecord"
) -> int | None:
    if key not in d or d[key] is None:
        return None
    val = d[key]
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise IntegrityError(
            f"{owner}.{key} must be a non-negative int or null, got {val!r}"
        )
    return val


@dataclass(frozen=True)
class StageRunRecord:
    """Append-only stage execution telemetry row persisted in `stage_runs` & GCS telemetry."""

    run_id: str
    ts_ms: int
    action_key: str
    op: str
    status: StageRunStatus
    runner_node: str = "local"
    gpu_model: str = ""
    cpu_count: int = 0
    wall_s: float = 0.0
    cost_usd: float = 0.0
    peak_rss_mb: int | None = None
    peak_vram_mb: int | None = None
    dirty: bool = False
    git_sha: str = ""
    semantic_params: dict[str, Any] = field(default_factory=dict)
    input_meta: dict[str, Any] = field(default_factory=dict)
    output_meta: dict[str, Any] = field(default_factory=dict)
    input_stats: dict[str, dict[str, int]] = field(default_factory=dict)
    output_stats: dict[str, dict[str, int]] = field(default_factory=dict)
    error_type: str = ""
    error_message: str = ""
    seq: int = 0

    def __post_init__(self) -> None:
        for fname, sval in (
            ("run_id", self.run_id),
            ("op", self.op),
            ("runner_node", self.runner_node),
        ):
            if not isinstance(sval, str) or not sval.strip():
                raise ValueError(f"StageRunRecord.{fname} must be a non-empty str, got {sval!r}")
        if self.status not in ("ok", "cached", "error"):
            raise ValueError(f"Invalid StageRunRecord.status: {self.status!r}")
        if not isinstance(self.dirty, bool):
            raise ValueError(
                f"StageRunRecord.dirty must be bool, got {type(self.dirty).__name__}"
            )
        for fname, ival in (
            ("seq", self.seq),
            ("ts_ms", self.ts_ms),
            ("cpu_count", self.cpu_count),
        ):
            if isinstance(ival, bool) or not isinstance(ival, int) or ival < 0:
                raise ValueError(
                    f"StageRunRecord.{fname} must be a non-negative int, got {ival!r}"
                )
        for fname, opt_i in (
            ("peak_rss_mb", self.peak_rss_mb),
            ("peak_vram_mb", self.peak_vram_mb),
        ):
            if opt_i is not None and (
                isinstance(opt_i, bool) or not isinstance(opt_i, int) or opt_i < 0
            ):
                raise ValueError(
                    f"StageRunRecord.{fname} must be a non-negative int or None, got {opt_i!r}"
                )
        for fname, fval in (("wall_s", self.wall_s), ("cost_usd", self.cost_usd)):
            if isinstance(fval, bool) or not isinstance(fval, int | float):
                raise ValueError(
                    f"StageRunRecord.{fname} must be a finite number >= 0.0, got {fval!r}"
                )
            try:
                fnum = float(fval)
            except OverflowError as exc:
                raise ValueError(
                    f"StageRunRecord.{fname} overflows float64, got {fval!r}"
                ) from exc
            if not math.isfinite(fnum) or fnum < 0.0:
                raise ValueError(
                    f"StageRunRecord.{fname} must be a finite number >= 0.0, got {fval!r}"
                )

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> StageRunRecord:
        if not isinstance(d, Mapping):
            raise IntegrityError(f"StageRunRecord must be a mapping, got {type(d).__name__}")
        run_id = _strict_str(d, "run_id", required=True, non_empty=True)
        seq = _strict_int(d, "seq", required=True)
        ts_ms = _strict_int(d, "ts_ms", required=True)
        action_key = _strict_str(d, "action_key", required=True)
        op = _strict_str(d, "op", required=True, non_empty=True)
        runner_node = _strict_str(d, "runner_node", required=True, non_empty=True)
        wall_s = _strict_float(d, "wall_s", required=True)
        if "status" not in d:
            raise IntegrityError("StageRunRecord missing required field 'status'")
        st_raw = d["status"]
        if st_raw not in ("ok", "cached", "error"):
            raise IntegrityError(f"Invalid StageRunRecord status: {st_raw!r}")
        st: StageRunStatus = (
            "ok" if st_raw == "ok" else ("cached" if st_raw == "cached" else "error")
        )
        dirty_raw = d.get("dirty", False)
        if not isinstance(dirty_raw, bool):
            raise IntegrityError(
                f"StageRunRecord.dirty must be bool, got {type(dirty_raw).__name__}"
            )
        return cls(
            run_id=run_id,
            ts_ms=ts_ms,
            action_key=action_key,
            op=op,
            status=st,
            runner_node=runner_node,
            gpu_model=_strict_str(d, "gpu_model"),
            cpu_count=_strict_int(d, "cpu_count"),
            wall_s=wall_s,
            cost_usd=_strict_float(d, "cost_usd"),
            peak_rss_mb=_strict_optional_int(d, "peak_rss_mb"),
            peak_vram_mb=_strict_optional_int(d, "peak_vram_mb"),
            dirty=dirty_raw,
            git_sha=_strict_str(d, "git_sha"),
            semantic_params=_coerce_json_obj(d.get("semantic_params"), "semantic_params"),
            input_meta=_coerce_json_obj(d.get("input_meta"), "input_meta"),
            output_meta=_coerce_json_obj(d.get("output_meta"), "output_meta"),
            input_stats=_coerce_stats_map(d.get("input_stats"), "input_stats"),
            output_stats=_coerce_stats_map(d.get("output_stats"), "output_stats"),
            error_type=_strict_str(d, "error_type"),
            error_message=_strict_str(d, "error_message"),
            seq=seq,
        )


@dataclass(frozen=True)
class ContainerIoStats:
    """Per-container hydration, mirror, and cold-start telemetry for I/O profile calibration."""

    run_id: str
    ts_ms: int
    runner_node: str
    hydrated_bytes: int = 0
    hydrate_s: float = 0.0
    mirrored_bytes: int = 0
    mirror_s: float = 0.0
    flush_s: float = 0.0
    cold_start_s: float = 0.0
    transport: str = "fuse"

    def __post_init__(self) -> None:
        for fname, sval in (
            ("run_id", self.run_id),
            ("runner_node", self.runner_node),
            ("transport", self.transport),
        ):
            if not isinstance(sval, str) or not sval.strip():
                raise ValueError(
                    f"ContainerIoStats.{fname} must be a non-empty str, got {sval!r}"
                )
        for fname, ival in (
            ("ts_ms", self.ts_ms),
            ("hydrated_bytes", self.hydrated_bytes),
            ("mirrored_bytes", self.mirrored_bytes),
        ):
            if isinstance(ival, bool) or not isinstance(ival, int) or ival < 0:
                raise ValueError(
                    f"ContainerIoStats.{fname} must be a non-negative int, got {ival!r}"
                )
        for fname, fval in (
            ("hydrate_s", self.hydrate_s),
            ("mirror_s", self.mirror_s),
            ("flush_s", self.flush_s),
            ("cold_start_s", self.cold_start_s),
        ):
            if isinstance(fval, bool) or not isinstance(fval, int | float):
                raise ValueError(
                    f"ContainerIoStats.{fname} must be finite >= 0.0, got {fval!r}"
                )
            fnum = float(fval)
            if not math.isfinite(fnum) or fnum < 0.0:
                raise ValueError(
                    f"ContainerIoStats.{fname} must be finite >= 0.0, got {fval!r}"
                )

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> ContainerIoStats:
        if not isinstance(d, Mapping):
            raise IntegrityError(
                f"ContainerIoStats must be a mapping, got {type(d).__name__}"
            )
        run_id = d.get("run_id")
        runner_node = d.get("runner_node")
        transport = d.get("transport", "fuse")
        if not isinstance(run_id, str) or not run_id.strip():
            raise IntegrityError("ContainerIoStats.run_id must be a non-empty str")
        if not isinstance(runner_node, str) or not runner_node.strip():
            raise IntegrityError("ContainerIoStats.runner_node must be a non-empty str")
        if not isinstance(transport, str) or not transport.strip():
            raise IntegrityError("ContainerIoStats.transport must be a non-empty str")
        return cls(
            run_id=run_id,
            ts_ms=_strict_int(d, "ts_ms", owner="ContainerIoStats"),
            runner_node=runner_node,
            hydrated_bytes=_strict_int(d, "hydrated_bytes", owner="ContainerIoStats"),
            hydrate_s=_strict_float(d, "hydrate_s", owner="ContainerIoStats"),
            mirrored_bytes=_strict_int(d, "mirrored_bytes", owner="ContainerIoStats"),
            mirror_s=_strict_float(d, "mirror_s", owner="ContainerIoStats"),
            flush_s=_strict_float(d, "flush_s", owner="ContainerIoStats"),
            cold_start_s=_strict_float(d, "cold_start_s", owner="ContainerIoStats"),
            transport=transport,
        )
