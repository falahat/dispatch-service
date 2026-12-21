"""Shared `CompletionWorker` for async services (`easy-podcast` & `antibody-analysis`)."""

from __future__ import annotations

import inspect
import logging
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Generic, TypeVar, overload

from .stage import Stage, reconstruct_stage_output
from .store import CasClientProtocol, PlaneClientProtocol, safe_rmtree
from .types import AckDisposition, AckResult, ArtifactRef, IntegrityError, Provenance

logger = logging.getLogger(__name__)
R = TypeVar("R")


@dataclass(frozen=True)
class CompletionEvent(Generic[R]):
    """Typed completion payload delivered to 1-arg `@worker.on_complete` handlers."""

    job_id: str
    job_key: str
    op: str
    result: R
    provenance: Provenance
    action_result: dict[str, Any]
    invocation: dict[str, Any]


HandlerReturn = (
    AckDisposition
    | AckResult
    | str
    | tuple[AckDisposition | str, str | None]
    | None
)
EventHandler = Callable[[CompletionEvent[R]], HandlerReturn]
LegacyHandler = Callable[[str, R, Provenance], HandlerReturn]
CompletionHandler = EventHandler[R] | LegacyHandler[R]


@dataclass(frozen=True)
class _RegisteredHandler(Generic[R]):
    stage: Stage[Any, R]
    handler: Callable[..., HandlerReturn]
    takes_event: bool


def _takes_event(fn: Callable[..., Any]) -> bool:
    params = [
        p for p in inspect.signature(fn).parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(
        p.kind is inspect.Parameter.VAR_POSITIONAL
        for p in inspect.signature(fn).parameters.values()
    )
    return len(params) == 1 and not has_varargs


def _normalize_ack(raw: object, op: str) -> tuple[AckDisposition, str | None]:
    if raw is None:
        return AckDisposition.PERSISTED, None
    if isinstance(raw, AckDisposition):
        return raw, None
    if isinstance(raw, AckResult):
        return raw.ack_disposition, raw.reason
    if isinstance(raw, str):
        return AckDisposition(raw), None
    if isinstance(raw, tuple) and len(raw) == 2:
        disp_raw, reason_raw = raw
        if not isinstance(disp_raw, (AckDisposition, str)):
            got = type(disp_raw).__name__
            raise TypeError(f"Handler for {op!r} tuple[0] must be disposition, got {got}")
        disp = disp_raw if isinstance(disp_raw, AckDisposition) else AckDisposition(disp_raw)
        if reason_raw is not None and not isinstance(reason_raw, str):
            got = type(reason_raw).__name__
            raise TypeError(f"Handler for {op!r} tuple[1] reason must be str|None, got {got}")
        return disp, reason_raw
    raise TypeError(f"Handler for {op!r} returned unsupported ack value: {type(raw).__name__}")


class _CompleteRegistrar(Generic[R]):
    def __init__(self, handlers: dict[str, _RegisteredHandler[Any]], stage: Stage[Any, R]) -> None:
        self._handlers = handlers
        self._stage = stage

    @overload
    def __call__(self, fn: EventHandler[R]) -> EventHandler[R]: ...
    @overload
    def __call__(self, fn: LegacyHandler[R]) -> LegacyHandler[R]: ...
    def __call__(self, fn: CompletionHandler[R]) -> CompletionHandler[R]:
        self._handlers[self._stage.op] = _RegisteredHandler(self._stage, fn, _takes_event(fn))
        return fn


class _CasMaterializer:
    """Thin CAS reader for `CompletionWorker` (zero SQLite state)."""

    def __init__(self, cas_client: CasClientProtocol) -> None:
        self._cas = cas_client

    def get_bytes(self, digest: str) -> bytes:
        return self._cas.get(digest)

    def materialize_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        dest_path = Path(dest)
        written = self._cas.get_to_file(ref.digest, dest_path)
        if written != ref.size_bytes:
            dest_path.unlink(missing_ok=True)
            raise IntegrityError(
                f"Blob size mismatch for {ref.digest}: expected {ref.size_bytes}, got {written}"
            )
        return dest_path

    def materialize_dir(self, ref: ArtifactRef, dest: Path) -> Path:
        dest_path = Path(dest)
        safe_rmtree(dest_path)
        self._cas.get_folder(ref.digest, dest_path)
        return dest_path


class CompletionWorker:
    """Typed completion consumer unifying `easy-podcast` and `antibody-analysis`."""

    def __init__(
        self,
        plane_client: PlaneClientProtocol,
        cas_client: CasClientProtocol,
        *,
        staging_dir: Path | None = None,
        resubscribe_backoff_s: float = 0.5,
    ) -> None:
        self.plane_client, self.cas_client = plane_client, cas_client
        self._owns_staging = staging_dir is None
        self._staging_root = (
            Path(staging_dir) if staging_dir else Path(tempfile.mkdtemp(prefix="work_worker_"))
        )
        self._staging_root.mkdir(parents=True, exist_ok=True)
        self._resubscribe_backoff_s = max(0.0, float(resubscribe_backoff_s))
        self._stop_event = threading.Event()
        self._materializer = _CasMaterializer(cas_client)
        self._handlers: dict[str, _RegisteredHandler[Any]] = {}

    def close(self) -> None:
        self._stop_event.set()
        if callable(stop_fn := getattr(self.plane_client, "stop_completions", None)):
            stop_fn()
        if self._owns_staging:
            safe_rmtree(self._staging_root)

    def __enter__(self) -> CompletionWorker:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def on_complete(self, stage: Stage[Any, R]) -> _CompleteRegistrar[R]:
        return _CompleteRegistrar(self._handlers, stage)

    def process_one(self, completion: Mapping[str, Any]) -> AckDisposition:
        job_id, job_key = str(completion["job_id"]), str(completion["job_key"])
        if not isinstance(ar := completion["action_result"], Mapping):
            raise ValueError(f"Completion for {job_id} missing action_result mapping")
        inv_addr = str(ar["invocation_address"])
        inv = self.cas_client.get_json(inv_addr)
        if not isinstance(inv, Mapping) or "op" not in inv:
            raise ValueError(f"Malformed invocation/v0 at {inv_addr}")
        if (entry := self._handlers.get(op := str(inv["op"]))) is None:
            raise KeyError(f"No completion handler registered for stage op {op!r}")

        outputs_raw, meta_raw = ar.get("outputs") or {}, ar.get("meta") or {}
        runner_raw, metrics_raw = ar.get("runner") or {}, ar.get("metrics") or {}
        job_dir = Path(tempfile.mkdtemp(prefix=f"{job_id}_", dir=self._staging_root))
        try:
            typed_result = reconstruct_stage_output(
                entry.stage.return_type, outputs_raw, meta_raw,
                store=self._materializer, materialize_dir=job_dir,
            )
            prov = Provenance(
                str(completion.get("action_key", inv_addr)), op,
                str(meta_raw.get("env_compat_key", "")), str(meta_raw.get("stage_code_digest", "")),
                runner_node=str(runner_raw.get("node", "")),
                runner_version=str(runner_raw.get("version", "")),
                gpu_model=str(metrics_raw.get("gpu_model", "")),
                wall_s=float(metrics_raw.get("wall_s", 0.0)),
            )
            if entry.takes_event:
                event: CompletionEvent[Any] = CompletionEvent(
                    job_id, job_key, op, typed_result, prov, dict(ar), dict(inv)
                )
                raw_ret: object = entry.handler(event)
            else:
                raw_ret = entry.handler(job_key, typed_result, prov)
            disp, reason = _normalize_ack(raw_ret, op)
            if reason is not None:
                self.plane_client.ack(job_id, disp.value, reason=reason)
            else:
                self.plane_client.ack(job_id, disp.value)
            return disp
        finally:
            safe_rmtree(job_dir)

    def run(
        self,
        *,
        max_events: int | None = None,
        on_error: Callable[[str, Exception], None] | None = None,
    ) -> int:
        acked = seen = 0
        self._stop_event.clear()
        while not self._stop_event.is_set():
            resubscribe = False
            for completion in self.plane_client.completions():
                seen += 1
                job_id = str(completion.get("job_id", "<unknown>"))
                try:
                    self.process_one(completion)
                    acked += 1
                except Exception as exc:
                    logger.warning("Deferred ack for job %s; re-subscribing: %s", job_id, exc)
                    if on_error is not None:
                        on_error(job_id, exc)
                    if callable(stop_fn := getattr(self.plane_client, "stop_completions", None)):
                        stop_fn()
                    resubscribe = True
                    break
                if max_events is not None and seen >= max_events:
                    return acked
            if not resubscribe or (max_events is not None and seen >= max_events):
                break
            if self._stop_event.wait(self._resubscribe_backoff_s):
                break
        return acked
