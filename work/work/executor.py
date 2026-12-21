"""Rule-of-Two Port #2: `LocalInProcExecutor` and `DispatchPlaneExecutor`.

Implements hard capability predicates + static tie-breaker routing
(`idle free local > idle free LAN > cheapest qualified cloud`), interactive dirty-tree
auto-detection with `--clean` fail-closed enforcement, narrow per-stage `manifest/v0`
code bundling with `.gitignore` + `max_dirty_bundle_mb` caps, and advisory `/ac/`
`cas_miss` auto-recovery.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import os
import pdb
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, TextIO, TypeVar, cast

from .config import EnvLock, PlatformConfig
from .hashing import (
    canonical_json,
    compute_action_key,
    explain_key_diff,
    sha256_bytes,
    stage_code_digest,
    transitive_module_paths,
)
from .models import ModelLockEntry, resolve_model_ref
from .stage import (
    RESERVED_STAGE_PARAMS,
    Stage,
    extract_stage_inputs,
    materialize_stage_inputs,
    reconstruct_stage_output,
    serialize_stage_output,
    use_output_dir,
)
from .store import LocalStore, PlaneClientProtocol, RemoteStore, Store, safe_rmtree
from .types import (
    ActionRecord,
    ArtifactRef,
    BudgetExceededError,
    BundleLimitError,
    CacheHit,
    CasMissError,
    Dir,
    DirtyTreeError,
    EgressPolicy,
    File,
    ModelRef,
    NoQualifiedTargetError,
    Provenance,
    Resources,
    SubmittedJob,
)

R = TypeVar("R")

_YELLOW_BOLD = "\x1b[1;33m"
_RESET = "\x1b[0m"


@dataclass(frozen=True)
class TargetSpec:
    """Candidate worker node/tier for hard-predicate capability matchmaking."""

    node: str
    lane: str
    tier: Literal["local", "lan", "cloud"]
    vram_mb: int = 0
    ram_mb: int = 0
    egress: EgressPolicy = "none"
    cost_usd_per_hour: Decimal = Decimal("0.00")
    idle: bool = True
    estimated_wall_s: int = 60

    def estimated_cost_usd(self) -> Decimal:
        if self.cost_usd_per_hour <= Decimal("0.00"):
            return Decimal("0.00")
        return (self.cost_usd_per_hour * Decimal(self.estimated_wall_s) / Decimal(3600)).quantize(
            Decimal("0.01")
        )


def select_target(
    resources: Resources,
    targets: Sequence[TargetSpec],
    *,
    budget_usd: Decimal = Decimal("0.00"),
    prefer_nodes: Sequence[str] = (),
) -> TargetSpec:
    """Filter by hard predicates, then pick `idle free local > idle free LAN > cheapest cloud`."""
    qualified: list[TargetSpec] = []
    budget_blocked = False

    for target in targets:
        if resources.gpu == "required":
            if target.vram_mb <= 0 or target.vram_mb < resources.min_vram_mb:
                continue
        if target.ram_mb > 0 and target.ram_mb < resources.min_ram_mb:
            continue
        if target.egress != resources.egress:
            continue
        if target.cost_usd_per_hour > Decimal("0.00"):
            if budget_usd <= Decimal("0.00") or target.estimated_cost_usd() > budget_usd:
                budget_blocked = True
                continue
        qualified.append(target)

    if not qualified:
        if budget_blocked:
            raise BudgetExceededError(
                f"Qualified targets exceed budget ${budget_usd:.2f}; pass --budget to authorize"
            )
        raise NoQualifiedTargetError(
            f"No target satisfies {resources} (candidates: {[t.node for t in targets]})"
        )

    tier_rank: dict[str, int] = {"local": 0, "lan": 1, "cloud": 2}
    pref_list = list(prefer_nodes)

    def _rank(t: TargetSpec) -> tuple[int, int, int, int, Decimal, int, str]:
        is_free = t.cost_usd_per_hour <= Decimal("0.00")
        pref_idx = pref_list.index(t.node) if t.node in pref_list else len(pref_list)
        return (
            0 if is_free else 1,
            0 if t.idle else 1,
            pref_idx,
            tier_rank[t.tier],
            t.cost_usd_per_hour,
            t.vram_mb,
            t.node,
        )

    return min(qualified, key=_rank)


def check_git_state(repo_root: Path) -> tuple[bool, str]:
    """Return `(is_dirty, head_sha)` for a git working tree."""
    root = Path(repo_root)
    status_proc = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    )
    if status_proc.returncode != 0:
        return True, ""
    head_proc = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    head_sha = head_proc.stdout.strip() if head_proc.returncode == 0 else ""
    is_dirty = bool(status_proc.stdout.strip())
    return is_dirty, head_sha


def ensure_clean_or_warn(
    *,
    repo_root: Path,
    clean_required: bool,
    image_revision: str = "",
    interactive: bool = True,
    identity_hex: str = "local",
    stderr: TextIO | None = None,
) -> tuple[bool, str]:
    """Enforce Decision A4: auto-dirty with yellow banner interactively; fail closed on `--clean`.

    Returns `(is_dirty, head_sha)`.
    """
    is_dirty, head_sha = check_git_state(repo_root)
    if clean_required:
        if is_dirty:
            raise DirtyTreeError(
                "Clean run refused (--clean): git working tree has uncommitted changes."
            )
        if image_revision and head_sha != image_revision:
            raise DirtyTreeError(
                f"Clean run refused (--clean): git HEAD {head_sha!r} != "
                f"image revision {image_revision!r}."
            )
        return False, head_sha

    if is_dirty:
        out = stderr if stderr is not None else sys.stderr
        if interactive:
            out.write(
                f"{_YELLOW_BOLD}WARNING: Dirty git tree detected — routing Action Cache to "
                f"/ac/dirty/{identity_hex}/ (pass --clean in CI/release to fail closed).{_RESET}\n"
            )
            out.flush()
        return True, head_sha
    return False, head_sha


def _load_gitignore_patterns(repo_root: Path) -> list[str]:
    gi = repo_root / ".gitignore"
    if not gi.is_file():
        return []
    patterns: list[str] = []
    for line in gi.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue
        patterns.append(stripped)
    return patterns


def _matches_gitignore(rel_posix: str, patterns: Sequence[str]) -> bool:
    parts = rel_posix.split("/")
    for pat in patterns:
        clean = pat.rstrip("/")
        if pat.endswith("/"):
            if any(fnmatch.fnmatch(seg, clean) for seg in parts[:-1]):
                return True
        if fnmatch.fnmatch(rel_posix, clean) or any(fnmatch.fnmatch(seg, clean) for seg in parts):
            return True
    return False


def _git_ignored_paths(repo_root: Path, rel_paths: Sequence[str]) -> set[str]:
    if not rel_paths or not (repo_root / ".git").exists():
        return set()
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "check-ignore", "--stdin"],
        input="\n".join(rel_paths) + "\n",
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 1):
        return set()
    return {line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()}


def pack_dirty_bundle(
    stage: Stage[Any, Any],
    *,
    repo_root: Path,
    store: Store,
    respect_gitignore: bool = True,
    max_dirty_bundle_mb: int = 25,
) -> ArtifactRef:
    """Pack narrow per-stage `manifest/v0` dirty code overlay respecting `.gitignore` and cap."""
    root = Path(repo_root).resolve()
    py_paths = transitive_module_paths(
        stage.fn,
        [root],
        dynamic_modules=stage.dynamic_modules,
        include_ancestor_inits=True,
        reject_symlinks=True,
    )
    candidates: list[Path] = list(py_paths)

    for data_item in stage.data_files:
        p = data_item if data_item.is_absolute() else (root / data_item)
        if not p.exists() and not p.is_symlink():
            raise FileNotFoundError(f"Declared data_file missing for dirty bundle: {data_item}")
        if p.is_symlink():
            raise ValueError(f"Symlink not allowed in dirty bundle: {p}")
        if p.is_dir():
            for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
                dirnames[:] = [d for d in sorted(dirnames) if d != ".git"]
                for dname in dirnames:
                    dp = Path(dirpath) / dname
                    if dp.is_symlink():
                        raise ValueError(f"Symlink directory not allowed in dirty bundle: {dp}")
                for fname in sorted(filenames):
                    fp = Path(dirpath) / fname
                    if fp.is_symlink():
                        raise ValueError(f"Symlink not allowed in dirty bundle: {fp}")
                    candidates.append(fp)
        else:
            candidates.append(p)

    unique_files: dict[str, Path] = {}
    for fp in candidates:
        if fp.is_symlink():
            raise ValueError(f"Symlink not allowed in dirty bundle: {fp}")
        resolved = fp.resolve()
        try:
            rel_path = resolved.relative_to(root)
        except ValueError:
            continue
        if ".git" in rel_path.parts:
            continue
        unique_files[rel_path.as_posix()] = resolved

    if respect_gitignore and unique_files:
        patterns = _load_gitignore_patterns(root)
        git_ignored = _git_ignored_paths(root, sorted(unique_files.keys()))
        unique_files = {
            rel: fp
            for rel, fp in unique_files.items()
            if rel not in git_ignored and not _matches_gitignore(rel, patterns)
        }

    max_bytes = max_dirty_bundle_mb * 1024 * 1024
    total_bytes = sum(fp.stat().st_size for fp in unique_files.values())
    if total_bytes > max_bytes:
        raise BundleLimitError(
            f"Dirty code bundle for {stage.op} is {total_bytes / (1024 * 1024):.2f} MiB, "
            f"exceeding max_dirty_bundle_mb={max_dirty_bundle_mb} MiB"
        )

    entries: list[dict[str, Any]] = []
    for rel in sorted(unique_files.keys()):
        ref = store.put_file(unique_files[rel])
        entries.append({"path": rel, "address": ref.digest, "size": ref.size_bytes})
    return store.put_manifest(entries)


def _resolve_models_in_args(
    bound_args: Mapping[str, Any],
    models_lock: Mapping[str, ModelLockEntry],
    models_root: Path | None,
) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    resolved_args = dict(bound_args)
    model_digests: dict[str, str] = {}
    model_mounts: list[str] = []

    for name, val in bound_args.items():
        if isinstance(val, ModelRef):
            resolved = resolve_model_ref(val, models_lock, models_root=models_root)
            resolved_args[name] = resolved
            model_digests[resolved.name] = resolved.digest or f"unpinned:{resolved.name}"
            if resolved.mount_path:
                model_mounts.append(resolved.mount_path)
    return resolved_args, model_digests, sorted(set(model_mounts))


def _outputs_exist_in_store(outputs: Mapping[str, Mapping[str, Any]], store: Store) -> bool:
    for entry in outputs.values():
        addr = str(entry["address"])
        if not store.has_blob(addr):
            return False
    return True


def _build_invocation_payload(
    stage: Stage[Any, Any],
    *,
    semantic_params: Mapping[str, Any],
    cas_inputs: Mapping[str, Mapping[str, Any]],
    model_mounts: Sequence[str],
) -> dict[str, Any]:
    wire_inputs: dict[str, dict[str, Any]] = {}
    for slot, desc in sorted(cas_inputs.items()):
        item: dict[str, Any] = {"address": desc["address"], "kind": desc["kind"]}
        if desc["kind"] == "blob" and desc.get("filename"):
            item["filename"] = desc["filename"]
        wire_inputs[slot] = item
    payload: dict[str, Any] = {
        "kind": "invocation/v0",
        "op": stage.op,
        "op_version": stage.op_version,
        "params": dict(semantic_params),
        "inputs": wire_inputs,
    }
    if model_mounts:
        payload["models"] = list(model_mounts)
    return payload


class LocalInProcExecutor:
    """In-process local executor with `/ac/` caching, Early Cutoff, `--explain-miss`, `--pdb`."""

    def __init__(
        self,
        store: LocalStore,
        *,
        env_compat_key: str = "local",
        project_roots: Sequence[Path] = (),
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        models_root: Path | None = None,
        dirty: bool = True,
        explain_miss: bool = False,
        pdb_on_error: bool = False,
        pdb_enter: bool = False,
        batch_scale: float | Decimal | None = None,
        bust_ops: set[str] | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        self.store = store
        self.env_compat_key = env_compat_key
        self.project_roots = tuple(Path(p).resolve() for p in project_roots)
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.models_root = Path(models_root) if models_root is not None else None
        self.dirty = dirty
        self.explain_miss = explain_miss
        self.pdb_on_error = pdb_on_error
        self.pdb_enter = pdb_enter
        self.batch_scale = batch_scale
        self.bust_ops: set[str] = set(bust_ops or ())
        self.stderr = stderr if stderr is not None else sys.stderr
        self.last_provenance: Provenance | None = None
        self.run_count_by_op: dict[str, int] = {}

    def _prepare(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[
        dict[str, Any],
        dict[str, dict[str, Any]],
        dict[str, Any],
        list[str],
        str,
        str,
        dict[str, str],
        dict[str, Any],
    ]:
        bound = stage.bind_arguments(*args, **kwargs)
        resolved_args, model_digests, model_mounts = _resolve_models_in_args(
            bound, self.models_lock, self.models_root
        )
        batch_params = stage.batch_size_params()
        cas_inputs, semantic_params, _ = extract_stage_inputs(
            resolved_args, batch_params, self.store
        )
        code_digest, code_files = stage_code_digest(
            stage.fn,
            data_files=stage.data_files,
            dynamic_modules=stage.dynamic_modules,
            project_roots=self.project_roots,
        )
        input_digests = {slot: str(desc["address"]) for slot, desc in cas_inputs.items()}
        action_key, components = compute_action_key(
            op=stage.op,
            env_compat_key=self.env_compat_key,
            stage_code_digest=code_digest,
            semantic_params=semantic_params,
            input_digests=input_digests,
            model_digests=model_digests,
            code_files=code_files,
        )
        return (
            resolved_args,
            cas_inputs,
            semantic_params,
            model_mounts,
            code_digest,
            action_key,
            code_files,
            components,
        )

    def lookup(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> R | None:
        _, _, _, _, _, action_key, _, _ = self._prepare(stage, args, kwargs)
        record = self.store.ac_get(action_key, dirty=self.dirty)
        if record is None or not _outputs_exist_in_store(record.outputs, self.store):
            return None
        self.last_provenance = Provenance(**{**record.provenance.to_dict(), "cached": True})
        val: R = reconstruct_stage_output(
            stage.return_type, record.outputs, record.meta, store=self.store
        )
        return val

    def run(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> R:
        (
            resolved_args,
            cas_inputs,
            semantic_params,
            model_mounts,
            code_digest,
            action_key,
            code_files,
            components,
        ) = self._prepare(stage, args, kwargs)

        if stage.op not in self.bust_ops:
            record = self.store.ac_get(action_key, dirty=self.dirty)
            if record is not None:
                if _outputs_exist_in_store(record.outputs, self.store):
                    self.last_provenance = Provenance(
                        **{**record.provenance.to_dict(), "cached": True}
                    )
                    cached_val: R = reconstruct_stage_output(
                        stage.return_type, record.outputs, record.meta, store=self.store
                    )
                    return cached_val
                # Advisory /ac/ pointed to evicted CAS blob: invalidate and recompute.
                self.store.ac_invalidate(action_key, dirty=self.dirty)

        if self.explain_miss:
            history = self.store.ac_get_history(stage.op, limit=1)
            if history:
                diffs = explain_key_diff(history[0][1], components)
                if diffs:
                    self.stderr.write(f"[miss {stage.op}] " + "; ".join(diffs) + "\n")
                    self.stderr.flush()

        invocation_payload = _build_invocation_payload(
            stage,
            semantic_params=semantic_params,
            cas_inputs=cas_inputs,
            model_mounts=model_mounts,
        )
        inv_ref = self.store.put_bytes(
            canonical_json(invocation_payload).encode("utf-8"), media_type="application/json"
        )
        job_id = f"local_{uuid.uuid4().hex[:12]}"
        # Persist invocation at submit time so `work debug --job <id>` works on attempt-1 crash.
        self.store.record_invocation(
            job_id,
            {
                "job_id": job_id,
                "action_key": action_key,
                "invocation_address": inv_ref.digest,
                "op": stage.op,
                "module": stage.__module__,
                "qualname": stage.__qualname__,
                "inputs": cas_inputs,
                "semantic_params": semantic_params,
                "models": model_mounts,
                "dirty": self.dirty,
            },
        )

        exec_args = resolved_args
        if self.batch_scale is not None:
            exec_args = stage.apply_batch_scale(exec_args, self.batch_scale)

        work_dir = Path(tempfile.mkdtemp(prefix=f"work_{stage.op[:24]}_"))
        try:
            mat_args = materialize_stage_inputs(exec_args, self.store, work_dir / "inputs")
            t0 = time.monotonic()
            with use_output_dir(work_dir / "outputs"):
                try:
                    if self.pdb_enter:
                        raw_result: R = cast(R, pdb.runcall(stage.fn, **mat_args))
                    else:
                        raw_result = stage.fn(**mat_args)
                except Exception as exc:
                    if self.pdb_on_error:
                        pdb.post_mortem(exc.__traceback__)
                    raise
            wall_s = time.monotonic() - t0
            self.run_count_by_op[stage.op] = self.run_count_by_op.get(stage.op, 0) + 1

            outputs, meta = serialize_stage_output(raw_result, self.store)
            provenance = Provenance(
                action_key=action_key,
                op=stage.op,
                env_compat_key=self.env_compat_key,
                stage_code_digest=code_digest,
                dirty=self.dirty,
                runner_node="local",
                runner_version="local",
                wall_s=round(wall_s, 4),
                cached=False,
            )
            action_record = ActionRecord(
                action_key=action_key,
                invocation_address=inv_ref.digest,
                op=stage.op,
                env_compat_key=self.env_compat_key,
                stage_code_digest=code_digest,
                semantic_params=semantic_params,
                inputs=cas_inputs,
                outputs=outputs,
                meta=meta,
                provenance=provenance,
                code_files=code_files,
            )
            self.store.ac_put(action_record, dirty=self.dirty, components=components)
            self.last_provenance = provenance
            final_val: R = reconstruct_stage_output(
                stage.return_type, outputs, meta, store=self.store
            )
            return final_val
        finally:
            safe_rmtree(work_dir)

    def submit(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        job_key: str,
        budget_usd: Decimal,
        cost_estimate_usd: Decimal | None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        hit = self.lookup(stage, args, kwargs)
        if hit is not None and self.last_provenance is not None:
            return CacheHit(value=hit, provenance=self.last_provenance)
        val = self.run(stage, args, kwargs)
        assert self.last_provenance is not None
        return CacheHit(value=val, provenance=self.last_provenance)


def _replace_digest_in_value(val: Any, old_digest: str, replacement: Any) -> Any:
    if isinstance(val, (File, Dir)) and val.ref is not None and val.ref.digest == old_digest:
        return replacement
    if isinstance(val, list):
        return [_replace_digest_in_value(item, old_digest, replacement) for item in val]
    if isinstance(val, tuple):
        return tuple(_replace_digest_in_value(item, old_digest, replacement) for item in val)
    if isinstance(val, dict):
        return {k: _replace_digest_in_value(v, old_digest, replacement) for k, v in val.items()}
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        updates = {
            f.name: _replace_digest_in_value(getattr(val, f.name), old_digest, replacement)
            for f in dataclasses.fields(val)
        }
        return dataclasses.replace(val, **updates)
    return val


class DispatchPlaneExecutor:
    """Remote dispatch executor with capability routing, dirty bundles, and cas_miss recovery."""

    def __init__(
        self,
        store: RemoteStore,
        plane_client: PlaneClientProtocol,
        platform: PlatformConfig,
        *,
        env_lock: EnvLock | None = None,
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        repo_root: Path | None = None,
        targets: Sequence[TargetSpec] = (),
        clean: bool = False,
        dirty: bool | None = None,
        interactive: bool = True,
        budget_usd: Decimal | None = None,
        prefer_nodes: Sequence[str] = (),
        explain_miss: bool = False,
        stderr: TextIO | None = None,
    ) -> None:
        self.store = store
        self.plane_client = plane_client
        self.platform = platform
        self.env_lock = env_lock or EnvLock()
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.repo_root = Path(repo_root).resolve() if repo_root is not None else Path.cwd()
        self.targets = tuple(targets)
        self.clean = clean
        self._explicit_dirty = dirty
        self.interactive = interactive
        self.budget_usd = (
            budget_usd if budget_usd is not None else platform.default_max_cost_usd
        )
        self.prefer_nodes = tuple(prefer_nodes)
        self.explain_miss = explain_miss
        self.stderr = stderr if stderr is not None else sys.stderr
        self.last_provenance: Provenance | None = None
        self._bypass_ac: set[str] = set()
        # Maps output digest -> (source_action_key, recompute_fn) for advisory cas_miss fallback.
        self._ac_producers: dict[str, tuple[str, Callable[[], Any]]] = {}

    def _resolve_dirty_and_env(self, stage: Stage[Any, Any]) -> tuple[bool, str, str]:
        env_spec = self.platform.env_for(stage.env)
        lock_entry = self.env_lock.get(env_spec.name)
        env_compat_key = (
            lock_entry.env_compat_key
            if lock_entry is not None
            else sha256_bytes(f"{env_spec.base_abi}:{env_spec.cache_epoch}".encode())
        )
        image_rev = lock_entry.image_revision if lock_entry is not None else ""

        if self.clean:
            is_dirty, head_sha = ensure_clean_or_warn(
                repo_root=self.repo_root,
                clean_required=True,
                image_revision=image_rev,
                interactive=self.interactive,
                identity_hex=self.store.identity_hex,
                stderr=self.stderr,
            )
            return is_dirty, env_compat_key, head_sha

        if self._explicit_dirty is not None:
            _, head_sha = check_git_state(self.repo_root)
            return self._explicit_dirty, env_compat_key, head_sha

        is_dirty, head_sha = ensure_clean_or_warn(
            repo_root=self.repo_root,
            clean_required=False,
            image_revision=image_rev,
            interactive=self.interactive,
            identity_hex=self.store.identity_hex,
            stderr=self.stderr,
        )
        return is_dirty, env_compat_key, head_sha

    def _fleet_targets(self) -> list[TargetSpec]:
        if self.targets:
            return list(self.targets)
        derived: list[TargetSpec] = []
        for runner in self.plane_client.fleet():
            if not runner.get("online", True):
                continue
            if runner.get("quarantined", False):
                continue
            if runner.get("draining", False):
                continue
            if runner.get("held", False):
                continue
            node = str(runner.get("node", "worker"))
            lanes = runner.get("lanes") or ["default"]
            running_jobs = runner.get("running_jobs")
            idle = (
                int(running_jobs) == 0
                if running_jobs is not None
                else (not bool(runner.get("current_job_id")))
            )
            vram_mb = int(runner.get("vram_free_mb", 0) or 0)
            gpus = runner.get("gpus")
            if isinstance(gpus, list) and gpus:
                gpu_vals = [int(g.get("free_mb", 0) or 0) for g in gpus if isinstance(g, dict)]
                if gpu_vals:
                    vram_mb = max(vram_mb, max(gpu_vals))
            ram_mb = int(runner.get("ram_free_mb", 0) or 0)
            for lane in lanes:
                derived.append(
                    TargetSpec(
                        node=node,
                        lane=str(lane),
                        tier="lan",
                        vram_mb=vram_mb,
                        ram_mb=ram_mb,
                        idle=idle,
                    )
                )
        return derived

    def _register_ac_producers(
        self,
        outputs: Mapping[str, Mapping[str, Any]],
        action_key: str,
        recompute_fn: Callable[[], Any],
    ) -> None:
        for entry in outputs.values():
            addr = str(entry["address"])
            self._ac_producers[addr] = (action_key, recompute_fn)

    def _prepare_remote(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[
        bool,
        str,
        str,
        dict[str, Any],
        dict[str, dict[str, Any]],
        dict[str, Any],
        list[str],
        str,
        str,
        dict[str, str],
        dict[str, Any],
    ]:
        is_dirty, env_compat_key, head_sha = self._resolve_dirty_and_env(stage)
        bound = stage.bind_arguments(*args, **kwargs)
        resolved_args, model_digests, model_mounts = _resolve_models_in_args(
            bound, self.models_lock, None
        )
        batch_params = stage.batch_size_params()
        cas_inputs, semantic_params, _ = extract_stage_inputs(
            resolved_args, batch_params, self.store
        )
        code_digest, code_files = stage_code_digest(
            stage.fn,
            data_files=stage.data_files,
            dynamic_modules=stage.dynamic_modules,
            project_roots=[self.repo_root],
        )
        input_digests = {slot: str(desc["address"]) for slot, desc in cas_inputs.items()}
        action_key, components = compute_action_key(
            op=stage.op,
            env_compat_key=env_compat_key,
            stage_code_digest=code_digest,
            semantic_params=semantic_params,
            input_digests=input_digests,
            model_digests=model_digests,
            code_files=code_files,
        )
        return (
            is_dirty,
            env_compat_key,
            head_sha,
            resolved_args,
            cas_inputs,
            semantic_params,
            model_mounts,
            code_digest,
            action_key,
            code_files,
            components,
        )

    def lookup(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> R | None:
        is_dirty, _, _, _, _, _, _, _, action_key, _, _ = self._prepare_remote(stage, args, kwargs)
        if action_key in self._bypass_ac:
            return None
        record = self.store.ac_get(action_key, dirty=is_dirty)
        if record is None:
            return None
        self.last_provenance = Provenance(**{**record.provenance.to_dict(), "cached": True})
        val: R = reconstruct_stage_output(
            stage.return_type, record.outputs, record.meta, store=self.store
        )
        return val

    def _enqueue_job(
        self,
        stage: Stage[Any, R],
        *,
        is_dirty: bool,
        resolved_args: Mapping[str, Any],
        cas_inputs: Mapping[str, Mapping[str, Any]],
        semantic_params: Mapping[str, Any],
        model_mounts: Sequence[str],
        action_key: str,
        job_key: str,
        budget_usd: Decimal,
        cost_estimate_usd: Decimal | None,
    ) -> tuple[str, bool, TargetSpec, str]:
        resources = stage.resolve_resources(resolved_args)
        env_spec = self.platform.env_for(stage.env)
        resources = Resources(
            min_ram_mb=resources.min_ram_mb,
            gpu=resources.gpu,
            min_vram_mb=resources.min_vram_mb,
            mode=resources.mode,
            egress=env_spec.egress,
        )
        target = select_target(
            resources,
            self._fleet_targets(),
            budget_usd=budget_usd,
            prefer_nodes=self.prefer_nodes,
        )
        effective_cost = (
            cost_estimate_usd if cost_estimate_usd is not None else target.estimated_cost_usd()
        )
        if effective_cost > budget_usd:
            raise BudgetExceededError(
                f"Estimated cost ${effective_cost:.2f} exceeds budget ${budget_usd:.2f}"
            )

        wire_inputs = dict(cas_inputs)
        wire_params = dict(semantic_params)
        reserved_conflicts = (
            set(wire_inputs.keys()) | set(wire_params.keys())
        ) & RESERVED_STAGE_PARAMS
        if reserved_conflicts:
            raise ValueError(
                f"Stage {stage.op} uses reserved wire field(s): "
                f"{', '.join(sorted(reserved_conflicts))}"
            )
        if is_dirty:
            bundle_ref = pack_dirty_bundle(
                stage,
                repo_root=self.repo_root,
                store=self.store,
                respect_gitignore=self.platform.dirty.respect_gitignore,
                max_dirty_bundle_mb=self.platform.dirty.max_dirty_bundle_mb,
            )
            wire_inputs["work_code"] = {
                "address": bundle_ref.digest,
                "kind": "manifest",
                "size": bundle_ref.size_bytes,
            }
            wire_params["_work_dirty"] = True

        invocation = _build_invocation_payload(
            stage,
            semantic_params=wire_params,
            cas_inputs=wire_inputs,
            model_mounts=model_mounts,
        )
        inv_ref = self.store.put_bytes(
            canonical_json(invocation).encode("utf-8"), media_type="application/json"
        )
        policy: dict[str, Any] = {"min_ram_mb": resources.min_ram_mb}
        if resources.gpu == "required":
            policy["gpu"] = {"memory_mb": resources.min_vram_mb, "mode": resources.mode}
        if self.prefer_nodes:
            policy["prefer_nodes"] = list(self.prefer_nodes)

        job_spec: dict[str, Any] = {
            "job_key": job_key,
            "lane": stage.lane or target.lane,
            "invocation_address": inv_ref.digest,
            "policy": policy,
        }
        if effective_cost > Decimal("0.00"):
            job_spec["cost_estimate_usd"] = f"{effective_cost:.2f}"

        results = self.plane_client.enqueue([job_spec])
        job_id = str(results[0]["job_id"])
        created = bool(results[0].get("created", True))
        self.store.record_invocation(
            job_id,
            {
                "job_id": job_id,
                "job_key": job_key,
                "action_key": action_key,
                "invocation_address": inv_ref.digest,
                "op": stage.op,
                "module": stage.__module__,
                "qualname": stage.__qualname__,
                "inputs": wire_inputs,
                "semantic_params": dict(semantic_params),
                "models": list(model_mounts),
                "dirty": is_dirty,
            },
        )
        return job_id, created, target, inv_ref.digest

    def submit(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        job_key: str,
        budget_usd: Decimal,
        cost_estimate_usd: Decimal | None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        (
            is_dirty,
            _,
            _,
            resolved_args,
            cas_inputs,
            semantic_params,
            model_mounts,
            _,
            action_key,
            _,
            _,
        ) = self._prepare_remote(stage, args, kwargs)

        if action_key not in self._bypass_ac:
            record = self.store.ac_get(action_key, dirty=is_dirty)
            if record is not None:
                prov = Provenance(**{**record.provenance.to_dict(), "cached": True})
                self.last_provenance = prov
                val: R = reconstruct_stage_output(
                    stage.return_type, record.outputs, record.meta, store=self.store
                )
                return CacheHit(value=val, provenance=prov)

        effective_budget = max(budget_usd, self.budget_usd) if budget_usd > 0 else self.budget_usd
        job_id, created, target, _ = self._enqueue_job(
            stage,
            is_dirty=is_dirty,
            resolved_args=resolved_args,
            cas_inputs=cas_inputs,
            semantic_params=semantic_params,
            model_mounts=model_mounts,
            action_key=action_key,
            job_key=job_key,
            budget_usd=effective_budget,
            cost_estimate_usd=cost_estimate_usd,
        )
        return SubmittedJob(
            job_id=job_id,
            job_key=job_key,
            action_key=action_key,
            op=stage.op,
            created=created,
            lane=stage.lane or target.lane,
        )

    def _is_cas_miss_view(self, view: Mapping[str, Any]) -> bool:
        if str(view.get("state", "")) != "FAILED":
            return False
        if str(view.get("reason", "")) in ("input_evicted", "cas_miss"):
            return True
        timeline = view.get("timeline")
        if isinstance(timeline, list):
            for entry in timeline:
                if isinstance(entry, Mapping) and str(entry.get("reason", "")) in (
                    "input_evicted",
                    "cas_miss",
                ):
                    return True
        return False

    def run(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> R:
        (
            is_dirty,
            env_compat_key,
            head_sha,
            resolved_args,
            cas_inputs,
            semantic_params,
            model_mounts,
            code_digest,
            action_key,
            code_files,
            components,
        ) = self._prepare_remote(stage, args, kwargs)

        if action_key not in self._bypass_ac:
            record = self.store.ac_get(action_key, dirty=is_dirty)
            if record is not None:
                prov = Provenance(**{**record.provenance.to_dict(), "cached": True})
                self.last_provenance = prov

                def _recompute() -> R:
                    self.store.invalidate_ac_local(action_key)
                    self._bypass_ac.add(action_key)
                    try:
                        return self.run(stage, args, kwargs)
                    finally:
                        self._bypass_ac.discard(action_key)

                self._register_ac_producers(record.outputs, action_key, _recompute)
                cached_val: R = reconstruct_stage_output(
                    stage.return_type, record.outputs, record.meta, store=self.store
                )
                return cached_val

        job_key = f"{stage.op}:{action_key[7:23]}:{uuid.uuid4().hex[:8]}"
        job_id, _, _, inv_addr = self._enqueue_job(
            stage,
            is_dirty=is_dirty,
            resolved_args=resolved_args,
            cas_inputs=cas_inputs,
            semantic_params=semantic_params,
            model_mounts=model_mounts,
            action_key=action_key,
            job_key=job_key,
            budget_usd=self.budget_usd,
            cost_estimate_usd=None,
        )
        view = self.plane_client.wait(job_id)

        if self._is_cas_miss_view(view):
            # Advisory /ac/ cas_miss recovery: invalidate stale upstream /ac/ & recompute once.
            recovered_args = list(args)
            recovered_kwargs = dict(kwargs)
            recovered = False
            for desc in cas_inputs.values():
                digest = str(desc["address"])
                if digest in self._ac_producers:
                    src_key, recompute_fn = self._ac_producers.pop(digest)
                    self.store.invalidate_ac_local(src_key)
                    fresh = recompute_fn()
                    recovered_args = [
                        _replace_digest_in_value(a, digest, fresh) for a in recovered_args
                    ]
                    recovered_kwargs = {
                        k: _replace_digest_in_value(v, digest, fresh)
                        for k, v in recovered_kwargs.items()
                    }
                    recovered = True
            if recovered:
                return self.run(stage, tuple(recovered_args), recovered_kwargs)
            missing_addr = (
                str(next(iter(cas_inputs.values()))["address"]) if cas_inputs else inv_addr
            )
            raise CasMissError(missing_addr)

        state = str(view.get("state", ""))
        if state not in ("SUCCEEDED", "PERSISTING"):
            raise RuntimeError(
                f"Remote stage {stage.op} ({job_id}) failed with state={state}: "
                f"{view.get('reason', '')}"
            )

        action_result = view.get("action_result") or {}
        outputs = dict(action_result.get("outputs", {}))
        meta = dict(action_result.get("meta", {}))
        runner_info = action_result.get("runner") or {}
        metrics = action_result.get("metrics") or {}
        provenance = Provenance(
            action_key=action_key,
            op=stage.op,
            env_compat_key=env_compat_key,
            stage_code_digest=code_digest,
            dirty=is_dirty,
            runner_node=str(runner_info.get("node", "remote")),
            runner_version=str(runner_info.get("version", "")),
            wall_s=float(metrics.get("wall_s", 0.0)),
            cached=False,
            git_sha=head_sha,
        )
        action_record = ActionRecord(
            action_key=action_key,
            invocation_address=inv_addr,
            op=stage.op,
            env_compat_key=env_compat_key,
            stage_code_digest=code_digest,
            semantic_params=semantic_params,
            inputs=cas_inputs,
            outputs=outputs,
            meta=meta,
            provenance=provenance,
            code_files=code_files,
        )
        # Reconstruct and persist /ac/ BEFORE acking PERSISTING so crash never drops results.
        val: R = reconstruct_stage_output(
            stage.return_type, outputs, meta, store=self.store
        )
        self.store.ac_put(action_record, dirty=is_dirty, components=components)
        if state == "PERSISTING":
            self.plane_client.ack(job_id, "persisted")
        self.last_provenance = provenance
        return val
