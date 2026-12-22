"""Rule-of-Two Port #2: `LocalInProcExecutor` and `DispatchPlaneExecutor`."""

from __future__ import annotations

import dataclasses
import fnmatch
import pdb
import subprocess
import sys
import tempfile
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Generic, Literal, TextIO, TypeVar, cast

from .config import EnvLock, PlatformConfig
from .hashing import (
    canonical_json,
    collect_stage_files,
    compute_action_key,
    explain_key_diff,
    sha256_bytes,
    stage_code_digest,
)
from .models import ModelLockEntry, resolve_model_ref
from .stage import (
    RESERVED_STAGE_PARAMS,
    PathKey,
    Stage,
    extract_handles_with_paths,
    extract_stage_inputs,
    get_at_path,
    materialize_stage_inputs,
    reconstruct_stage_output,
    replace_digest_in_value,
    serialize_stage_output,
    transform_models_in_args,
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
_MAX_AC_PRODUCERS = 256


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


def select_target(
    resources: Resources, targets: Sequence[TargetSpec], *,
    budget_usd: Decimal = _ZERO, prefer_nodes: Sequence[str] = (),
) -> TargetSpec:
    """Filter by hard predicates, then pick `idle free local > idle free LAN > cheapest cloud`."""
    qualified, budget_blocked = list[TargetSpec](), False
    for t in targets:
        if resources.gpu == "required" and (t.vram_mb <= 0 or t.vram_mb < resources.min_vram_mb):
            continue
        if (t.ram_mb > 0 and t.ram_mb < resources.min_ram_mb) or t.egress != resources.egress:
            continue
        if t.cost_usd_per_hour > _ZERO and (
            budget_usd <= _ZERO or t.estimated_cost_usd() > budget_usd
        ):
            budget_blocked = True
            continue
        qualified.append(t)
    if not qualified:
        if budget_blocked:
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
    return bool(st.stdout.strip()), (hd.stdout.strip() if hd.returncode == 0 else "")


def ensure_clean_or_warn(
    *, repo_root: Path, clean_required: bool, image_revision: str = "",
    interactive: bool = True, identity_hex: str = "local", stderr: TextIO | None = None,
) -> tuple[bool, str]:
    is_dirty, head_sha = check_git_state(repo_root)
    if clean_required:
        if is_dirty:
            raise DirtyTreeError(
                "Clean run refused (--clean): git working tree has uncommitted changes."
            )
        if image_revision and head_sha != image_revision:
            raise DirtyTreeError(
                f"Clean run refused (--clean): HEAD {head_sha!r} != "
                f"image revision {image_revision!r}."
            )
        return False, head_sha
    if is_dirty and interactive:
        out = stderr or sys.stderr
        out.write(
            f"{_YELLOW}WARNING: Dirty git tree detected — routing Action Cache to "
            f"/ac/dirty/{identity_hex}/ (pass --clean in CI/release to fail closed).{_RESET}\n"
        )
        out.flush()
    return is_dirty, head_sha


def _filter_ignored(repo_root: Path, rel_paths: Sequence[str]) -> set[str]:
    """Use authoritative NUL-delimited `git check-ignore -z` (immune to Windows CRLF stdin)."""
    if not rel_paths:
        return set()
    if (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "check-ignore", "--stdin", "-z"],
            input=("\0".join(rel_paths) + "\0").encode("utf-8"), capture_output=True, check=False,
        )
        if proc.returncode in (0, 1):
            raw = proc.stdout.decode("utf-8", errors="replace").split("\0")
            return {p.replace("\\", "/") for p in raw if p}
    if not (gi := repo_root / ".gitignore").is_file():
        return set()
    pats = [
        ln.strip().rstrip("/") for ln in gi.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith(("#", "!"))
    ]
    return {
        r for r in rel_paths
        if any(fnmatch.fnmatch(r, p) or fnmatch.fnmatch(r.rsplit("/", 1)[-1], p) for p in pats)
    }


def pack_dirty_bundle(
    stage: Stage[Any, Any], *, repo_root: Path, store: Store,
    respect_gitignore: bool = True, max_dirty_bundle_mb: int = 25,
) -> ArtifactRef:
    root = Path(repo_root).resolve()
    py_paths, data_paths, _ = collect_stage_files(
        stage.fn, data_files=stage.data_files,
        dynamic_modules=stage.dynamic_modules, project_roots=[root],
    )
    unique: dict[str, Path] = {}
    for fp in (*py_paths, *data_paths):
        try:
            rel = fp.resolve().relative_to(root)
        except ValueError:
            continue
        if ".git" not in rel.parts:
            unique[rel.as_posix()] = fp.resolve()
    if respect_gitignore and unique:
        ignored = _filter_ignored(root, sorted(unique))
        unique = {rel: fp for rel, fp in unique.items() if rel not in ignored}
    total = sum(fp.stat().st_size for fp in unique.values())
    if total > max_dirty_bundle_mb * 1024 * 1024:
        raise BundleLimitError(
            f"Dirty code bundle for {stage.op} is {total / (1024 * 1024):.2f} MiB, "
            f"exceeding max_dirty_bundle_mb={max_dirty_bundle_mb} MiB"
        )
    return store.put_manifest([
        {"path": rel, "address": (r := store.put_file(unique[rel])).digest, "size": r.size_bytes}
        for rel in sorted(unique)
    ])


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


def _make_path_extractor(path: PathKey) -> Callable[[Any], Any]:
    return lambda fresh: get_at_path(fresh, path)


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
    ) -> _PreparedCall:
        bound = stage.bind_arguments(*args, **kwargs)
        resolved, models = transform_models_in_args(
            bound, lambda ref: resolve_model_ref(ref, self.models_lock, models_root=models_root)
        )
        m_digests = {m.name: (m.digest or f"unpinned:{m.name}") for m in models}
        m_mounts = sorted({m.mount_path for m in models if m.mount_path})
        cas_in, params, _ = extract_stage_inputs(resolved, stage.batch_size_params(), self.store)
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


class LocalInProcExecutor(_BaseExecutor[LocalStore]):
    """In-process local executor with `/ac/` caching, Early Cutoff, `--explain-miss`, `--pdb`."""

    def __init__(
        self, store: LocalStore, *, env_compat_key: str = "local",
        project_roots: Sequence[Path] = (),
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        models_root: Path | None = None, dirty: bool = True,
        explain_miss: bool = False, pdb_on_error: bool = False, pdb_enter: bool = False,
        batch_scale: float | Decimal | None = None, bust_ops: set[str] | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        self.store, self.env_compat_key = store, env_compat_key
        self.project_roots = tuple(Path(p).resolve() for p in project_roots)
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.models_root = Path(models_root) if models_root is not None else None
        self.dirty, self.explain_miss = dirty, explain_miss
        self.pdb_on_error, self.pdb_enter = pdb_on_error, pdb_enter
        self.batch_scale, self.bust_ops = batch_scale, set(bust_ops or ())
        self.stderr, self.last_provenance = stderr or sys.stderr, None
        self.run_count_by_op: dict[str, int] = {}

    def _prepare(
        self, stage: Stage[Any, Any], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _PreparedCall:
        return self._build_prep(
            stage, args, kwargs, env_compat_key=self.env_compat_key, is_dirty=self.dirty,
            head_sha="", project_roots=self.project_roots, models_root=self.models_root,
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
            self.run_count_by_op[stage.op] = self.run_count_by_op.get(stage.op, 0) + 1
            outputs, meta = serialize_stage_output(raw, self.store)
            prov = Provenance(
                prep.action_key, stage.op, self.env_compat_key, prep.code_digest,
                dirty=self.dirty, wall_s=round(time.monotonic() - t0, 4),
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


class DispatchPlaneExecutor(_BaseExecutor[RemoteStore]):
    """Remote dispatch executor with capability routing, dirty bundles, and cas_miss recovery."""

    def __init__(
        self, store: RemoteStore, plane_client: PlaneClientProtocol, platform: PlatformConfig, *,
        env_lock: EnvLock | None = None, models_lock: Mapping[str, ModelLockEntry] | None = None,
        repo_root: Path | None = None, targets: Sequence[TargetSpec] = (),
        lane_egress: Mapping[str, EgressPolicy] | None = None,
        default_egress: EgressPolicy = "none", clean: bool = False, dirty: bool | None = None,
        interactive: bool = True, budget_usd: Decimal | None = None,
        prefer_nodes: Sequence[str] = (), explain_miss: bool = False,
        lane: str | None = None, cost_estimate_usd: Decimal | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        if cost_estimate_usd is not None and cost_estimate_usd < _ZERO:
            raise ValueError(f"cost_estimate_usd must be >= 0.00, got {cost_estimate_usd}")
        self.store, self.plane_client, self.platform = store, plane_client, platform
        self.env_lock = env_lock or EnvLock()
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.repo_root = Path(repo_root).resolve() if repo_root is not None else Path.cwd()
        self.targets, self.default_egress = tuple(targets), default_egress
        self.lane_egress: Mapping[str, EgressPolicy] = lane_egress or {}
        self.clean, self._explicit_dirty, self.interactive = clean, dirty, interactive
        self.budget_usd = budget_usd if budget_usd is not None else platform.default_max_cost_usd
        self.prefer_nodes, self.explain_miss = tuple(prefer_nodes), explain_miss
        self.lane, self.cost_estimate_usd = lane, cost_estimate_usd
        self.stderr, self.last_provenance = stderr or sys.stderr, None
        self._bypass_ac: set[str] = set()
        self._ac_producers: OrderedDict[
            str, tuple[str, Callable[[], Any], Callable[[Any], Any]]
        ] = OrderedDict()

    def _prepare(
        self, stage: Stage[Any, Any], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _PreparedCall:
        env_spec = self.platform.env_for(stage.env)
        lock = self.env_lock.get(env_spec.name)
        env_compat = (
            lock.env_compat_key if lock is not None
            else sha256_bytes(f"{env_spec.base_abi}:{env_spec.cache_epoch}".encode())
        )
        if not self.clean and self._explicit_dirty is not None:
            _, head_sha = check_git_state(self.repo_root)
            is_dirty = self._explicit_dirty
        else:
            is_dirty, head_sha = ensure_clean_or_warn(
                repo_root=self.repo_root, clean_required=self.clean,
                image_revision=lock.image_revision if lock is not None else "",
                interactive=self.interactive, identity_hex=self.store.identity_hex,
                stderr=self.stderr,
            )
        return self._build_prep(
            stage, args, kwargs, env_compat_key=env_compat, is_dirty=is_dirty,
            head_sha=head_sha, project_roots=[self.repo_root], models_root=None,
        )

    def _check_hit(self, prep: _PreparedCall) -> ActionRecord | None:
        return None if prep.action_key in self._bypass_ac else self.store.ac_get(
            prep.action_key, dirty=prep.is_dirty
        )

    def _fleet_targets(self) -> list[TargetSpec]:
        if self.targets:
            return list(self.targets)
        derived: list[TargetSpec] = []
        online_lanes: set[str] = set()
        for r in self.plane_client.fleet():
            if not r.get("online", True) or any(
                r.get(k) for k in ("quarantined", "draining", "held")
            ):
                continue
            rj = r.get("running_jobs")
            idle = int(rj) == 0 if rj is not None else (not bool(r.get("current_job_id")))
            vram = int(r.get("vram_free_mb", 0) or 0)
            if isinstance(gpus := r.get("gpus"), list):
                gpu_mb = [int(g.get("free_mb", 0) or 0) for g in gpus if isinstance(g, dict)]
                vram = max([vram, *gpu_mb])
            ram, r_eg = int(r.get("ram_free_mb", 0) or 0), r.get("egress")
            node = str(r.get("node", "worker"))
            for lane in r.get("lanes") or ["default"]:
                ls = str(lane)
                online_lanes.add(ls)
                d_eg = self.lane_egress.get(ls, self.default_egress)
                eg: EgressPolicy = "allowed" if r_eg == "allowed" else d_eg
                derived.append(TargetSpec(node, ls, "lan", vram, ram, eg, idle=idle))
        for b in self.platform.burst_lanes.values():
            derived.append(
                TargetSpec(
                    node=b.node,
                    lane=b.lane,
                    tier=b.tier,
                    vram_mb=b.vram_mb,
                    ram_mb=b.ram_mb,
                    egress=b.egress,
                    cost_usd_per_hour=b.cost_usd_per_hour,
                    idle=b.lane not in online_lanes,
                    estimated_wall_s=max(1, int(round(b.est_wall_s))),
                )
            )
        return derived

    def _candidate_targets(self, stage_lane: str | None = None) -> list[TargetSpec]:
        all_targets = self._fleet_targets()
        forced = self.lane or stage_lane
        return [t for t in all_targets if t.lane == forced] if forced else all_targets

    def _register_ac_producers(
        self, cached_val: Any, action_key: str, recompute_fn: Callable[[], Any]
    ) -> None:
        for path, handle in extract_handles_with_paths(cached_val):
            if handle.ref is None:
                continue
            d = handle.ref.digest
            if d in self._ac_producers:
                self._ac_producers.move_to_end(d)
            self._ac_producers[d] = (action_key, recompute_fn, _make_path_extractor(path))
            while len(self._ac_producers) > _MAX_AC_PRODUCERS:
                self._ac_producers.popitem(last=False)

    def _effective_submit_budget(self, budget_usd: Decimal | None) -> Decimal:
        if budget_usd is not None and budget_usd < _ZERO:
            raise ValueError(f"budget_usd must be >= 0.00, got {budget_usd}")
        if budget_usd is None:
            return self.budget_usd
        if budget_usd > _ZERO and self.budget_usd > _ZERO:
            return min(budget_usd, self.budget_usd)
        return budget_usd

    def _enqueue_job(
        self, stage: Stage[Any, Any], prep: _PreparedCall, *,
        job_key: str, budget_usd: Decimal, cost_estimate_usd: Decimal | None,
    ) -> tuple[str, bool, TargetSpec, str]:
        env_spec = self.platform.env_for(stage.env)
        resources = dataclasses.replace(
            stage.resolve_resources(prep.resolved_args), egress=env_spec.egress
        )
        target = select_target(
            resources,
            self._candidate_targets(stage.lane),
            budget_usd=budget_usd,
            prefer_nodes=self.prefer_nodes,
        )
        explicit_cost = (
            cost_estimate_usd if cost_estimate_usd is not None else self.cost_estimate_usd
        )
        if explicit_cost is not None:
            cost = explicit_cost
        elif target.cost_usd_per_hour > _ZERO:
            burst = self.platform.burst_lanes.get(target.lane)
            min_cost = burst.min_cost_estimate_usd if burst is not None else Decimal("0.01")
            cost = max(target.estimated_cost_usd(), min_cost)
        else:
            cost = _ZERO
        if cost > budget_usd:
            raise BudgetExceededError(f"Cost ${cost:.2f} exceeds budget ${budget_usd:.2f}")

        wire_in, wire_params = dict(prep.cas_inputs), dict(prep.semantic_params)
        if conflicts := (set(wire_in) | set(wire_params)) & RESERVED_STAGE_PARAMS:
            raise ValueError(
                f"Stage {stage.op} uses reserved wire field(s): {', '.join(sorted(conflicts))}"
            )
        if prep.is_dirty:
            bundle = pack_dirty_bundle(
                stage, repo_root=self.repo_root, store=self.store,
                respect_gitignore=self.platform.dirty.respect_gitignore,
                max_dirty_bundle_mb=self.platform.dirty.max_dirty_bundle_mb,
            )
            wire_in["work_code"] = {
                "address": bundle.digest, "kind": "manifest", "size": bundle.size_bytes
            }
            wire_params["_work_dirty"] = True

        inv_ref = self._put_invocation(stage, wire_params, wire_in, prep.model_mounts)
        policy: dict[str, Any] = {"min_ram_mb": resources.min_ram_mb}
        if resources.gpu == "required":
            policy["gpu"] = {"memory_mb": resources.min_vram_mb, "mode": resources.mode}
        if self.prefer_nodes:
            policy["prefer_nodes"] = list(self.prefer_nodes)
        job_spec: dict[str, Any] = {
            "job_key": job_key, "lane": self.lane or stage.lane or target.lane,
            "invocation_address": inv_ref.digest, "policy": policy,
        }
        if cost > _ZERO:
            job_spec["cost_estimate_usd"] = f"{cost:.2f}"

        res = self.plane_client.enqueue([job_spec])[0]
        job_id = str(res["job_id"])
        self._record_invocation(stage, prep, job_id, wire_in, inv_ref.digest, job_key=job_key)
        return job_id, bool(res.get("created", True)), target, inv_ref.digest

    def submit(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        job_key: str, budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        budget, prep = self._effective_submit_budget(budget_usd), self._prepare(stage, args, kwargs)
        if (hit := self._lookup_with_prov(stage, prep)) is not None:
            self.last_provenance = hit[1]
            return CacheHit(value=hit[0], provenance=hit[1])
        job_id, created, target, _ = self._enqueue_job(
            stage, prep, job_key=job_key, budget_usd=budget, cost_estimate_usd=cost_estimate_usd
        )
        return SubmittedJob(
            job_id, job_key, prep.action_key, stage.op,
            created=created, lane=stage.lane or target.lane,
        )

    def _is_cas_miss_view(self, view: Mapping[str, Any]) -> bool:
        if str(view.get("state", "")) != "FAILED":
            return False
        if str(view.get("reason", "")) in ("input_evicted", "cas_miss"):
            return True
        tl = view.get("timeline")
        return isinstance(tl, list) and any(
            isinstance(e, Mapping) and str(e.get("reason", "")) in ("input_evicted", "cas_miss")
            for e in tl
        )

    def _wait_for_job(self, job_id: str) -> dict[str, Any]:
        """Wait until runner finishes (including PERSISTING on wait_for_executor=true planes)."""
        logs_fn = getattr(self.plane_client, "logs", None)
        job_fn = getattr(self.plane_client, "job", None)
        if callable(logs_fn) and callable(job_fn):
            after = 0
            while True:
                page = logs_fn(job_id, after=after, wait=True)
                after = int(page.get("next_offset", after))
                if page.get("done"):
                    break
            return dict(job_fn(job_id))
        return dict(self.plane_client.wait(job_id))

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        prep = self._prepare(stage, args, kwargs)
        if (hit := self._lookup_with_prov(stage, prep)) is not None:
            cached_val, prov = hit
            self.last_provenance = prov

            def _recompute() -> R:
                self.store.ac_invalidate(prep.action_key, dirty=prep.is_dirty)
                self._bypass_ac.add(prep.action_key)
                try:
                    return self.run(stage, args, kwargs)
                finally:
                    self._bypass_ac.discard(prep.action_key)

            self._register_ac_producers(cached_val, prep.action_key, _recompute)
            return cached_val

        job_key = f"{stage.op}:{prep.action_key[7:23]}:{uuid.uuid4().hex[:8]}"
        job_id, _, _, inv_addr = self._enqueue_job(
            stage, prep, job_key=job_key, budget_usd=self.budget_usd, cost_estimate_usd=None
        )
        view = self._wait_for_job(job_id)

        if self._is_cas_miss_view(view):
            rec_args, rec_kwargs, recovered, recomputed = list(args), dict(kwargs), False, {}
            for desc in prep.cas_inputs.values():
                if (digest := str(desc["address"])) in self._ac_producers:
                    src_key, recompute_fn, slot_ext = self._ac_producers.pop(digest)
                    if src_key not in recomputed:
                        self.store.ac_invalidate(src_key, dirty=prep.is_dirty)
                        recomputed[src_key] = recompute_fn()
                    fresh = slot_ext(recomputed[src_key])
                    rec_args = [replace_digest_in_value(a, digest, fresh) for a in rec_args]
                    rec_kwargs = {
                        k: replace_digest_in_value(v, digest, fresh) for k, v in rec_kwargs.items()
                    }
                    recovered = True
            if recovered:
                return self.run(stage, tuple(rec_args), rec_kwargs)
            first_in = next(iter(prep.cas_inputs.values()), None)
            raise CasMissError(str(first_in["address"]) if first_in is not None else inv_addr)

        if (state := str(view.get("state", ""))) not in ("SUCCEEDED", "PERSISTING"):
            raise RuntimeError(
                f"Remote stage {stage.op} ({job_id}) failed: {state} ({view.get('reason', '')})"
            )
        ar = view.get("action_result") or {}
        outputs, meta = dict(ar.get("outputs", {})), dict(ar.get("meta", {}))
        runner_info, metrics = ar.get("runner") or {}, ar.get("metrics") or {}
        prov = Provenance(
            prep.action_key, stage.op, prep.env_compat_key, prep.code_digest,
            dirty=prep.is_dirty, runner_node=str(runner_info.get("node", "remote")),
            runner_version=str(runner_info.get("version", "")),
            wall_s=float(metrics.get("wall_s", 0.0)), git_sha=prep.head_sha,
        )
        val: R = reconstruct_stage_output(stage.return_type, outputs, meta, store=self.store)
        self._put_action_record(stage, prep, inv_addr, outputs, meta, prov)
        if state == "PERSISTING":
            self.plane_client.ack(job_id, "persisted")
        self.last_provenance = prov
        return val
