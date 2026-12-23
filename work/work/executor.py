"""Local execution (`LocalInProcExecutor`), target selection, and git dirty helpers."""

from __future__ import annotations

import ctypes
import dataclasses
import pdb
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Generic, Literal, TextIO, TypeVar, cast

from .config import (
    CloudRunTargetSpec,
    EnvLock,
    PlatformConfig,
    git_revision_matches,
    load_client_config,
    validate_git_revision,
)
from .hashing import (
    canonical_json,
    compute_action_key,
    explain_key_diff,
    sha256_file,
    stage_code_digest,
)
from .models import ModelLockEntry, hash_manifest_dir, resolve_model_ref
from .stage import (
    Stage,
    extract_stage_inputs,
    materialize_stage_inputs,
    reconstruct_stage_output,
    serialize_stage_output,
    transform_models_in_args,
    use_output_dir,
)
from .store import LocalStore, Store, safe_rmtree
from .types import (
    ActionRecord,
    ArtifactRef,
    BudgetExceededError,
    CacheHit,
    DirtyTreeError,
    EgressPolicy,
    NoQualifiedTargetError,
    Provenance,
    Resources,
    SubmittedJob,
)

R = TypeVar("R")
_S = TypeVar("_S", bound=Store)
_ZERO = Decimal("0.00")
_YELLOW, _RESET = "\x1b[1;33m", "\x1b[0m"


@dataclass(frozen=True)
class TargetSpec:
    node: str
    lane: str
    tier: Literal["local", "lan", "cloud"]
    vram_mb: int = 0
    ram_mb: int = 0
    egress: EgressPolicy = "none"
    cost_usd_per_hour: Decimal = _ZERO
    idle: bool = True
    estimated_wall_s: int = 60

    def estimated_cost_usd(self) -> Decimal:
        if self.cost_usd_per_hour <= _ZERO:
            return _ZERO
        cost = self.cost_usd_per_hour * Decimal(self.estimated_wall_s) / Decimal(3600)
        return cost.quantize(Decimal("0.01"))

    @classmethod
    def from_cloudrun_target(cls, spec: CloudRunTargetSpec) -> TargetSpec:
        return cls(
            node=spec.name,
            lane=spec.name,
            tier="cloud",
            vram_mb=spec.vram_mb,
            ram_mb=spec.ram_mb,
            egress=spec.egress,
            cost_usd_per_hour=spec.cost_usd_per_hour,
            idle=True,
            estimated_wall_s=spec.est_wall_s,
        )


def select_target(
    resources: Resources, targets: Sequence[TargetSpec], *,
    budget_usd: Decimal | None = _ZERO, prefer_nodes: Sequence[str] = (),
) -> TargetSpec:
    """Filter by hard predicates, then pick `idle free local > idle free LAN > cheapest cloud`."""
    qualified, budget_blocked = list[TargetSpec](), False
    for t in targets:
        if resources.gpu == "required" and (t.vram_mb <= 0 or t.vram_mb < resources.min_vram_mb):
            continue
        if (t.ram_mb > 0 and t.ram_mb < resources.min_ram_mb) or t.egress != resources.egress:
            continue
        if (
            budget_usd is not None
            and t.cost_usd_per_hour > _ZERO
            and (budget_usd <= _ZERO or t.estimated_cost_usd() > budget_usd)
        ):
            budget_blocked = True
            continue
        qualified.append(t)
    if not qualified:
        if budget_blocked and budget_usd is not None:
            raise BudgetExceededError(
                f"Qualified targets exceed budget ${budget_usd:.2f}; pass --budget to authorize"
            )
        raise NoQualifiedTargetError(
            f"No target satisfies {resources} (candidates: {[t.node for t in targets]})"
        )
    rank, pref = {"local": 0, "lan": 1, "cloud": 2}, list(prefer_nodes)
    return min(
        qualified,
        key=lambda t: (
            0 if t.cost_usd_per_hour <= _ZERO else 1, 0 if t.idle else 1,
            pref.index(t.node) if t.node in pref else len(pref),
            rank[t.tier], t.cost_usd_per_hour, t.vram_mb, t.node,
        ),
    )


def check_git_state(repo_root: Path) -> tuple[bool, str]:
    root = str(Path(repo_root))
    st = subprocess.run(
        ["git", "-C", root, "status", "--porcelain"], capture_output=True, text=True, check=False
    )
    if st.returncode != 0:
        return True, ""
    hd = subprocess.run(
        ["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True, check=False
    )
    return bool(st.stdout.strip()), (hd.stdout.strip().lower() if hd.returncode == 0 else "")


def ensure_clean_or_warn(
    *, repo_root: Path, clean_required: bool, image_revision: str = "",
    interactive: bool = True, identity_hex: str = "local", stderr: TextIO | None = None,
) -> tuple[bool, str]:
    is_dirty, head_sha = check_git_state(repo_root)
    norm_rev = validate_git_revision(image_revision)
    rev_mismatch = bool(norm_rev and not git_revision_matches(head_sha, norm_rev))
    if clean_required:
        if is_dirty:
            raise DirtyTreeError(
                "Clean run refused (--clean): git working tree has uncommitted changes."
            )
        if rev_mismatch:
            raise DirtyTreeError(
                f"Clean run refused (--clean): HEAD {head_sha!r} != "
                f"image revision {norm_rev!r}."
            )
        return False, head_sha
    effective_dirty = is_dirty or rev_mismatch
    if effective_dirty and interactive:
        out = stderr or sys.stderr
        reason = (
            "Dirty git tree detected"
            if is_dirty
            else f"Git HEAD {head_sha[:12]} differs from image revision {norm_rev[:12]}"
        )
        out.write(
            f"{_YELLOW}WARNING: {reason} — routing Action Cache to "
            f"/ac/dirty/{identity_hex}/ (pass --clean in CI/release to fail closed).{_RESET}\n"
        )
        out.flush()
    return effective_dirty, head_sha


def validate_clean_env(
    platform: PlatformConfig,
    env_name: str | None,
    *,
    env_lock: EnvLock | None,
    repo_root: Path,
    require_locked_revision: bool = False,
    identity_hex: str = "local",
    stderr: TextIO | None = None,
) -> str:
    """Enforce `--clean` git tree + `env.lock.json` parity for `env_name`; returns `head_sha`."""
    env_spec = platform.env_for(env_name)
    if require_locked_revision:
        entry = env_lock.get(env_spec.name) if env_lock is not None else None
        rev = entry.image_revision if entry is not None else ""
        if not rev:
            raise DirtyTreeError(
                f"Clean Cloud Run run (--clean) requires env {env_spec.name!r} with a "
                "non-empty image_revision in env.lock.json."
            )
    elif env_lock is not None:
        entry = env_lock.get(env_spec.name)
        if entry is None:
            raise DirtyTreeError(
                f"Clean run refused (--clean): env {env_spec.name!r} not found in env.lock.json "
                f"(known: {sorted(env_lock.envs)})."
            )
        rev = entry.image_revision
    else:
        rev = ""
    _, head_sha = ensure_clean_or_warn(
        repo_root=repo_root,
        clean_required=True,
        image_revision=rev,
        interactive=False,
        identity_hex=identity_hex,
        stderr=stderr,
    )
    return head_sha


class _DigestOnlyStore:
    """Stateless hashing adapter reusing `extract_stage_inputs` without disk copies."""

    def put_file(self, src: Path, *, media_type: str = "application/octet-stream") -> ArtifactRef:
        p = Path(src)
        return ArtifactRef(sha256_file(p), p.stat().st_size, "blob", media_type)

    def put_dir(self, src: Path) -> ArtifactRef:
        return ArtifactRef(
            hash_manifest_dir(Path(src)), 0, "manifest", "application/vnd.dispatch.manifest+json"
        )


@dataclass(frozen=True)
class _PreparedCall:
    is_dirty: bool
    env_compat_key: str
    head_sha: str
    resolved_args: dict[str, Any]
    cas_inputs: dict[str, dict[str, Any]]
    semantic_params: dict[str, Any]
    model_mounts: list[str]
    code_digest: str
    action_key: str
    code_files: dict[str, str]
    components: dict[str, Any]


class _BaseExecutor(Generic[_S]):
    store: _S
    models_lock: Mapping[str, ModelLockEntry]
    stderr: TextIO
    last_provenance: Provenance | None

    def _prepare(
        self, stage: Stage[Any, Any], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _PreparedCall:
        raise NotImplementedError

    def _check_hit(self, prep: _PreparedCall) -> ActionRecord | None:
        raise NotImplementedError

    def _build_prep(
        self, stage: Stage[Any, Any], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        env_compat_key: str, is_dirty: bool, head_sha: str,
        project_roots: Sequence[Path], models_root: Path | None,
        digest_only: bool = False,
    ) -> _PreparedCall:
        bound = stage.bind_arguments(*args, **kwargs)
        resolved, models = transform_models_in_args(
            bound, lambda ref: resolve_model_ref(ref, self.models_lock, models_root=models_root)
        )
        m_digests = {m.name: (m.digest or f"unpinned:{m.name}") for m in models}
        m_mounts = sorted({m.mount_path for m in models if m.mount_path})
        eff_store: Store = cast(Store, _DigestOnlyStore()) if digest_only else self.store
        cas_in, params, _ = extract_stage_inputs(resolved, stage.batch_size_params(), eff_store)
        code_d, code_f = stage_code_digest(
            stage.fn, data_files=stage.data_files,
            dynamic_modules=stage.dynamic_modules, project_roots=project_roots,
        )
        ak, comps = compute_action_key(
            op=stage.op, env_compat_key=env_compat_key, stage_code_digest=code_d,
            semantic_params=params,
            input_digests={s: str(d["address"]) for s, d in cas_in.items()},
            model_digests=m_digests, code_files=code_f,
        )
        return _PreparedCall(
            is_dirty, env_compat_key, head_sha, resolved, cas_in,
            params, m_mounts, code_d, ak, code_f, comps,
        )

    def _put_invocation(
        self, stage: Stage[Any, Any], params: Mapping[str, Any],
        wire_inputs: Mapping[str, Mapping[str, Any]], model_mounts: Sequence[str],
    ) -> ArtifactRef:
        in_out = {
            slot: (
                {"address": d["address"], "kind": d["kind"], "filename": d["filename"]}
                if d["kind"] == "blob" and d.get("filename")
                else {"address": d["address"], "kind": d["kind"]}
            )
            for slot, d in sorted(wire_inputs.items())
        }
        payload: dict[str, Any] = {
            "kind": "invocation/v0", "op": stage.op, "op_version": stage.op_version,
            "params": dict(params), "inputs": in_out,
        }
        if model_mounts:
            payload["models"] = list(model_mounts)
        return self.store.put_bytes(canonical_json(payload).encode(), media_type="application/json")

    def _record_invocation(
        self, stage: Stage[Any, Any], prep: _PreparedCall, job_id: str,
        wire_inputs: Mapping[str, Mapping[str, Any]], inv_addr: str, job_key: str = "",
    ) -> None:
        rec: dict[str, Any] = {
            "job_id": job_id, "action_key": prep.action_key, "invocation_address": inv_addr,
            "op": stage.op, "module": stage.fn.__module__, "qualname": stage.fn.__qualname__,
            "inputs": dict(wire_inputs), "semantic_params": prep.semantic_params,
            "models": prep.model_mounts, "dirty": prep.is_dirty,
        }
        if job_key:
            rec["job_key"] = job_key
        self.store.record_invocation(job_id, rec)

    def _put_action_record(
        self, stage: Stage[Any, Any], prep: _PreparedCall, inv_addr: str,
        outputs: dict[str, dict[str, Any]], meta: dict[str, Any], prov: Provenance,
    ) -> None:
        rec = ActionRecord(
            prep.action_key, inv_addr, stage.op, prep.env_compat_key, prep.code_digest,
            prep.semantic_params, prep.cas_inputs, outputs, meta, prov, prep.code_files,
        )
        self.store.ac_put(rec, dirty=prep.is_dirty, components=prep.components)

    def _lookup_with_prov(
        self, stage: Stage[Any, R], prep: _PreparedCall
    ) -> tuple[R, Provenance] | None:
        if (record := self._check_hit(prep)) is None:
            return None
        val: R = reconstruct_stage_output(
            stage.return_type, record.outputs, record.meta, store=self.store
        )
        return val, dataclasses.replace(record.provenance, cached=True)

    def lookup(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> R | None:
        if (hit := self._lookup_with_prov(stage, self._prepare(stage, args, kwargs))) is None:
            return None
        self.last_provenance = hit[1]
        return hit[0]


@contextmanager
def _acquire_local_gpu_lock(lock_path: Path) -> Iterator[None]:
    """OS-kernel-backed cross-process exclusive lock for local GPU execution."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+b") as fh:
        if sys.platform == "win32":
            import msvcrt

            class _Overlapped(ctypes.Structure):
                _fields_ = [
                    ("Internal", ctypes.c_void_p),
                    ("InternalHigh", ctypes.c_void_p),
                    ("Offset", ctypes.c_uint32),
                    ("OffsetHigh", ctypes.c_uint32),
                    ("hEvent", ctypes.c_void_p),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.LockFileEx.argtypes = [
                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
            ]
            k32.LockFileEx.restype = ctypes.c_int
            k32.UnlockFileEx.argtypes = [
                ctypes.c_void_p, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
            ]
            k32.UnlockFileEx.restype = ctypes.c_int
            handle = msvcrt.get_osfhandle(fh.fileno())
            ov = _Overlapped()
            if not k32.LockFileEx(handle, 0x00000002, 0, 1, 0, ctypes.byref(ov)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                yield
            finally:
                k32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(ov))
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class LocalInProcExecutor(_BaseExecutor[LocalStore]):
    """In-process local executor with `/ac/` caching, Early Cutoff, `--explain-miss`, `--pdb`."""

    def __init__(
        self, store: LocalStore, *, env_compat_key: str = "local",
        project_roots: Sequence[Path] = (),
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        models_root: Path | None = None, dirty: bool | None = None,
        clean: bool = False,
        platform: PlatformConfig | None = None,
        env_lock: EnvLock | None = None,
        repo_root: Path | None = None,
        pinned_env: str | None = None,
        pinned_default_env: str | None = None,
        gpu_lock_path: Path | None = None,
        explain_miss: bool = False, pdb_on_error: bool = False, pdb_enter: bool = False,
        batch_scale: float | Decimal | None = None, bust_ops: set[str] | None = None,
        runner_node: str = "local",
        stderr: TextIO | None = None,
    ) -> None:
        if clean and dirty is True:
            raise ValueError("Cannot pass both clean=True and dirty=True")
        if clean and (platform is None or repo_root is None):
            raise ValueError(
                "LocalInProcExecutor(clean=True) requires both platform and repo_root"
            )
        self.store, self.env_compat_key = store, env_compat_key
        self.project_roots = tuple(Path(p).resolve() for p in project_roots)
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.models_root = Path(models_root) if models_root is not None else None
        self.clean = clean
        self.platform = platform
        self.env_lock = env_lock
        self.repo_root = Path(repo_root) if repo_root is not None else None
        self.pinned_env = pinned_env
        self.pinned_default_env = pinned_default_env
        self.dirty = False if clean else (True if dirty is None else dirty)
        self.explain_miss = explain_miss
        self.pdb_on_error, self.pdb_enter = pdb_on_error, pdb_enter
        self.batch_scale, self.bust_ops = batch_scale, set(bust_ops or ())
        self.runner_node = runner_node or "local"
        self.gpu_lock_path: Path = (
            Path(gpu_lock_path)
            if gpu_lock_path is not None
            else (
                load_client_config().local_cas_dir / "gpu.lock"
                if self.runner_node == "local"
                else Path(store.cas_dir) / "gpu.lock"
            )
        )
        self.stderr, self.last_provenance = stderr or sys.stderr, None
        self.run_count_by_op: dict[str, int] = {}
        self.prepared_stage_count: int = 0

    def _validate_pinned_env(self, stage: Stage[Any, Any]) -> None:
        if self.pinned_env is None:
            return
        stage_env_name = (
            stage.env
            if stage.env is not None
            else (self.pinned_default_env or self.pinned_env)
        )
        if stage_env_name != self.pinned_env:
            raise NoQualifiedTargetError(
                f"Cannot run stage {stage.op!r} requiring env {stage_env_name!r} inside "
                f"single-container target {self.runner_node!r} pinned to env "
                f"{self.pinned_env!r}; use --target auto"
            )

    def _validate_stage_clean(self, stage: Stage[Any, Any]) -> str:
        if not self.clean:
            return ""
        if self.platform is None or self.repo_root is None:
            raise ValueError(
                "LocalInProcExecutor(clean=True) requires both platform and repo_root"
            )
        return validate_clean_env(
            self.platform,
            stage.env,
            env_lock=self.env_lock,
            repo_root=self.repo_root,
            require_locked_revision=False,
            identity_hex=self.store.identity_hex,
            stderr=self.stderr,
        )

    def _prepare(
        self,
        stage: Stage[Any, Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        digest_only: bool = False,
    ) -> _PreparedCall:
        self._validate_pinned_env(stage)
        head_sha = self._validate_stage_clean(stage)
        self.prepared_stage_count += 1
        return self._build_prep(
            stage, args, kwargs, env_compat_key=self.env_compat_key, is_dirty=self.dirty,
            head_sha=head_sha, project_roots=self.project_roots, models_root=self.models_root,
            digest_only=digest_only,
        )

    def _check_hit(self, prep: _PreparedCall) -> ActionRecord | None:
        rec = self.store.ac_get(prep.action_key, dirty=self.dirty)
        if rec is None:
            return None
        if not all(self.store.has_blob(str(e["address"])) for e in rec.outputs.values()):
            return None
        return rec

    def _run_with_prov(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[R, Provenance]:
        prep = self._prepare(stage, args, kwargs)
        if stage.op not in self.bust_ops:
            if (hit := self._lookup_with_prov(stage, prep)) is not None:
                self.last_provenance = hit[1]
                return hit
            if self.store.ac_get(prep.action_key, dirty=self.dirty) is not None:
                self.store.ac_invalidate(prep.action_key, dirty=self.dirty)
        if self.explain_miss and (hist := self.store.ac_get_history(stage.op, limit=1)):
            if diffs := explain_key_diff(hist[0][1], prep.components):
                self.stderr.write(f"[miss {stage.op}] " + "; ".join(diffs) + "\n")
                self.stderr.flush()

        inv = self._put_invocation(stage, prep.semantic_params, prep.cas_inputs, prep.model_mounts)
        self._record_invocation(
            stage, prep, f"local_{uuid.uuid4().hex[:12]}", prep.cas_inputs, inv.digest
        )
        exec_args = (
            stage.apply_batch_scale(prep.resolved_args, self.batch_scale)
            if self.batch_scale is not None else prep.resolved_args
        )
        work_dir = Path(tempfile.mkdtemp(prefix=f"work_{stage.op[:24]}_"))
        try:
            mat_args = materialize_stage_inputs(exec_args, self.store, work_dir / "inputs")
            res = stage.resolve_resources(mat_args)
            gpu_lock: AbstractContextManager[None] = (
                _acquire_local_gpu_lock(self.gpu_lock_path)
                if res.gpu == "required"
                else nullcontext()
            )
            with gpu_lock:
                t0 = time.monotonic()
                with use_output_dir(work_dir / "outputs"):
                    try:
                        raw: R = (
                            cast(R, pdb.runcall(stage.fn, **mat_args))
                            if self.pdb_enter else stage.fn(**mat_args)
                        )
                    except Exception as exc:
                        if self.pdb_on_error:
                            pdb.post_mortem(exc.__traceback__)
                        raise
                wall_s = round(time.monotonic() - t0, 4)
            self.run_count_by_op[stage.op] = self.run_count_by_op.get(stage.op, 0) + 1
            outputs, meta = serialize_stage_output(raw, self.store)
            prov = Provenance(
                prep.action_key, stage.op, self.env_compat_key, prep.code_digest,
                dirty=self.dirty, runner_node=self.runner_node,
                wall_s=wall_s,
            )
            self._put_action_record(stage, prep, inv.digest, outputs, meta, prov)
            self.last_provenance = prov
            val: R = reconstruct_stage_output(stage.return_type, outputs, meta, store=self.store)
            return val, prov
        finally:
            safe_rmtree(work_dir)

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        return self._run_with_prov(stage, args, kwargs)[0]

    def submit(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        job_key: str, budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        val, prov = self._run_with_prov(stage, args, kwargs)
        return CacheHit(value=val, provenance=prov)
