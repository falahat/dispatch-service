"""Shared `CompletionWorker` for async services (`easy-podcast` & `antibody-analysis`).

Commit-before-ack invariant:
1. Fetch & verify `invocation/v0` and every CAS output blob/manifest.
2. Reconstruct typed return value `R` and `Provenance`.
3. Invoke the registered user handler `(job_key, result, provenance) -> AckDisposition`.
4. Call `plane_client.ack(job_id, disposition.value)` ONLY AFTER the handler returns
   `AckDisposition.PERSISTED` or `AckDisposition.REJECTED`.
5. On any transient exception (DB error, CAS unreachable, integrity error), do NOT ack so
   `dispatch-service` redelivers cleanly.
"""

from __future__ import annotations

import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Generic, TypeVar

from .stage import Stage, reconstruct_stage_output
from .store import CasClientProtocol, PlaneClientProtocol, RemoteStore, safe_rmtree
from .types import AckDisposition, Provenance

R = TypeVar("R")

CompletionHandler = Callable[[str, R, Provenance], AckDisposition]


@dataclass(frozen=True)
class _RegisteredHandler(Generic[R]):
    stage: Stage[Any, R]
    handler: CompletionHandler[R]


class CompletionWorker:
    """Typed completion consumer unifying `easy-podcast` and `antibody-analysis`."""

    def __init__(
        self,
        plane_client: PlaneClientProtocol,
        cas_client: CasClientProtocol,
        *,
        staging_dir: Path | None = None,
    ) -> None:
        self.plane_client = plane_client
        self.cas_client = cas_client
        self._staging_root = (
            Path(staging_dir)
            if staging_dir is not None
            else Path(tempfile.mkdtemp(prefix="work_worker_"))
        )
        self._staging_root.mkdir(parents=True, exist_ok=True)
        self._store = RemoteStore(
            cas_client=cas_client,
            plane_client=plane_client,
            identity_hex="worker",
            local_staging_dir=self._staging_root / "_meta",
        )
        self._handlers: dict[str, _RegisteredHandler[Any]] = {}

    def on_complete(
        self,
        stage: Stage[Any, R],
    ) -> Callable[[CompletionHandler[R]], CompletionHandler[R]]:
        """Register a typed completion handler for `stage`."""

        def _register(fn: CompletionHandler[R]) -> CompletionHandler[R]:
            self._handlers[stage.op] = _RegisteredHandler(stage=stage, handler=fn)
            return fn

        return _register

    def process_one(self, completion: Mapping[str, Any]) -> AckDisposition:
        """Fetch outputs, call the handler, and ack ONLY after handler returns a disposition."""
        job_id = str(completion["job_id"])
        job_key = str(completion["job_key"])
        action_result = completion["action_result"]
        if not isinstance(action_result, Mapping):
            raise ValueError(f"Completion for {job_id} missing action_result mapping")

        inv_addr = str(action_result["invocation_address"])
        invocation = self.cas_client.get_json(inv_addr)
        if not isinstance(invocation, Mapping) or "op" not in invocation:
            raise ValueError(f"Malformed invocation/v0 at {inv_addr}")
        op = str(invocation["op"])

        entry = self._handlers.get(op)
        if entry is None:
            raise KeyError(f"No completion handler registered for stage op {op!r}")

        outputs_raw = action_result.get("outputs") or {}
        meta_raw = action_result.get("meta") or {}
        runner_raw = action_result.get("runner") or {}
        metrics_raw = action_result.get("metrics") or {}

        job_dir = Path(tempfile.mkdtemp(prefix=f"{job_id}_", dir=self._staging_root))
        try:
            typed_result = reconstruct_stage_output(
                entry.stage.return_type,
                outputs_raw,
                meta_raw,
                store=self._store,
                materialize_dir=job_dir,
            )
            provenance = Provenance(
                action_key=str(completion.get("action_key", inv_addr)),
                op=op,
                env_compat_key=str(meta_raw.get("env_compat_key", "")),
                stage_code_digest=str(meta_raw.get("stage_code_digest", "")),
                runner_node=str(runner_raw.get("node", "")),
                runner_version=str(runner_raw.get("version", "")),
                gpu_model=str(metrics_raw.get("gpu_model", "")),
                wall_s=float(metrics_raw.get("wall_s", 0.0)),
                cached=False,
            )

            # Commit-before-ack: handler persists or rejects BEFORE we ever call ack().
            disposition: object = entry.handler(job_key, typed_result, provenance)
            if not isinstance(disposition, AckDisposition):
                got_name = type(disposition).__name__
                raise TypeError(
                    f"Handler for {op!r} must return AckDisposition, got {got_name}"
                )
            self.plane_client.ack(job_id, disposition.value)
            return disposition
        finally:
            safe_rmtree(job_dir)

    def run(
        self,
        *,
        max_events: int | None = None,
        on_error: Callable[[str, Exception], None] | None = None,
    ) -> int:
        """Consume `plane_client.completions()`, deferring ack on any transient error."""
        acked = 0
        seen = 0
        for completion in self.plane_client.completions():
            seen += 1
            job_id = str(completion.get("job_id", "<unknown>"))
            try:
                self.process_one(completion)
                acked += 1
            except Exception as exc:
                # Never ack on error so the plane redelivers cleanly.
                if on_error is not None:
                    on_error(job_id, exc)
            if max_events is not None and seen >= max_events:
                break
        return acked
