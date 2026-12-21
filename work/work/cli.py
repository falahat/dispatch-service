"""Unified `work` CLI (run, plan, cache explain, debug, lineage, asset, env, models, smoke)."""

from __future__ import annotations

import argparse
import importlib
import json
import shlex
import sys
import time
from collections.abc import Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any, TextIO

from .config import (
    hash_uv_lock_slice,
    load_client_config,
    load_env_lock,
    load_platform_config,
    write_env_lock,
)
from .executor import (
    LocalInProcExecutor,
    TargetSpec,
    ensure_clean_or_warn,
    select_target,
)
from .hashing import explain_key_diff, sha256_file, stage_code_digest
from .models import load_models_lock, sync_models
from .stage import (
    Stage,
    Workflow,
    collect_output_handles,
    use_executor,
)
from .store import LocalStore, Store
from .types import ArtifactRef, Dir, File, validate_digest


def _load_target_obj(spec: str) -> Any:
    """Resolve `module:attr`, `module.attr`, or `module` (single Workflow/Stage)."""
    if ":" in spec:
        mod_name, attr = spec.split(":", 1)
        mod = importlib.import_module(mod_name)
        return getattr(mod, attr)
    try:
        mod = importlib.import_module(spec)
    except ModuleNotFoundError:
        if "." not in spec:
            raise
        mod_name, attr = spec.rsplit(".", 1)
        mod = importlib.import_module(mod_name)
        return getattr(mod, attr)
    for obj in vars(mod).values():
        if isinstance(obj, Workflow):
            return obj
    for obj in vars(mod).values():
        if isinstance(obj, Stage):
            return obj
    raise LookupError(f"No @workflow or @stage found in module {spec!r}")


def _parse_kv_pairs(items: Sequence[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"Expected KEY=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        parsed[k.strip()] = v.strip()
    return parsed


def _parse_param_value(raw: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw


def _resolve_input_arg(raw: str, store: Store) -> File[None] | Dir[None]:
    """Resolve `ref://...`, `cas://sha256:...`, or local filesystem path into a handle."""
    if raw.startswith("ref://"):
        entry = store.ref_get(raw)
        if entry is None:
            raise FileNotFoundError(f"Asset ref not found: {raw}")
        digest = str(entry["digest"])
        size = store.blob_size(digest)
        name = Path(raw[6:]).name or "file"
        media_type = str(entry.get("media_type", "application/octet-stream"))
        if "manifest" in media_type:
            return Dir(
                ref=ArtifactRef(
                    digest=digest, size_bytes=size, kind="manifest", media_type=media_type
                ),
                filename=name,
            )
        return File(
            ref=ArtifactRef(digest=digest, size_bytes=size, kind="blob", media_type=media_type),
            filename=name,
        )
    if raw.startswith("cas://"):
        digest = raw[6:]
        validate_digest(digest)
        size = store.blob_size(digest)
        return File(ref=ArtifactRef(digest=digest, size_bytes=size, kind="blob"), filename="blob")
    p = Path(raw)
    if p.is_dir():
        ref = store.put_dir(p)
        return Dir(ref=ref, filename=p.name or "dir", _local_path=p)
    if p.is_file():
        ref = store.put_file(p)
        return File(ref=ref, filename=p.name, _local_path=p)
    raise FileNotFoundError(f"Input path does not exist: {raw}")


def _open_local_store(cas_dir: str | None) -> LocalStore:
    if cas_dir:
        base = Path(cas_dir)
    else:
        base = load_client_config().local_cas_dir
    return LocalStore(base)


def render_lineage(
    target: str,
    store: Store,
    *,
    max_depth: int = 16,
) -> str:
    """Recursive ~40-LOC provenance tree reader directly over `/ac/` `ActionRecord` JSON."""
    digest = target
    label = target
    if target.startswith("ref://"):
        entry = store.ref_get(target)
        if entry is None:
            raise FileNotFoundError(f"Ref not found: {target}")
        digest = str(entry["digest"])
        label = f"{target} ({digest[:19]}...)"
    elif target.startswith("cas://"):
        digest = target[6:]
        label = f"{digest[:19]}..."
    elif not target.startswith("sha256:"):
        p = Path(target)
        if not p.is_file():
            raise FileNotFoundError(f"Lineage target not found: {target}")
        digest = sha256_file(p)
        label = f"{p.name} ({digest[:19]}...)"

    validate_digest(digest)
    lines: list[str] = [label]
    visited: set[str] = set()

    def _walk(cur_digest: str, indent: str, depth: int) -> None:
        if depth > max_depth or cur_digest in visited:
            return
        visited.add(cur_digest)
        rec = store.ac_find_by_output(cur_digest)
        if rec is None:
            return
        params_str = ", ".join(f"{k}={v!r}" for k, v in sorted(rec.semantic_params.items()))
        dirty_tag = "-dirty" if rec.provenance.dirty else ""
        lines.append(f"{indent}+- produced_by: {rec.op}{dirty_tag} ({params_str})")
        for slot, inp in sorted(rec.inputs.items()):
            inp_addr = str(inp.get("address", ""))
            lines.append(f"{indent}|   +- {slot}: {inp_addr[:19]}...")
            if inp_addr.startswith("sha256:"):
                _walk(inp_addr, indent + "|   |   ", depth + 1)
        lines.append(
            f"{indent}+- runtime: env={rec.env_compat_key[:19]} "
            f"(node={rec.provenance.runner_node}, wall={rec.provenance.wall_s:.2f}s)"
        )

    _walk(digest, " ", 0)
    return "\n".join(lines)


def _cmd_run(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    if args.clean and args.dirty:
        raise ValueError("Cannot pass both --clean and --dirty")
    budget = Decimal(args.budget)
    if budget < Decimal("0.00"):
        raise ValueError(f"--budget must be >= 0.00, got {args.budget!r}")
    store = _open_local_store(args.cas_dir)
    if args.clean:
        env_lock = load_env_lock(Path(args.env_lock)) if args.env_lock else None
        img_rev = ""
        if env_lock and env_lock.envs:
            img_rev = next(iter(env_lock.envs.values())).image_revision
        ensure_clean_or_warn(
            repo_root=Path.cwd(),
            clean_required=True,
            image_revision=img_rev,
            interactive=False,
            stderr=stderr,
        )
    target = _load_target_obj(args.target)
    models_lock = load_models_lock(Path(args.models_lock)) if args.models_lock else {}
    executor = LocalInProcExecutor(
        store,
        dirty=not args.clean,
        explain_miss=args.explain_miss,
        pdb_on_error=args.pdb,
        models_lock=models_lock,
        stderr=stderr,
    )
    call_kwargs: dict[str, Any] = {}
    for k, v in _parse_kv_pairs(args.input).items():
        call_kwargs[k] = _resolve_input_arg(v, store)
    for k, v in _parse_kv_pairs(args.param).items():
        call_kwargs[k] = _parse_param_value(v)

    if isinstance(target, Stage):
        bound = target.bind_arguments(**call_kwargs)
        res = target.resolve_resources(bound)
        local_targets = [
            TargetSpec(node="local", lane="local", tier="local", vram_mb=12288, ram_mb=32768)
        ]
        select_target(res, local_targets, budget_usd=budget, prefer_nodes=args.prefer)

    with use_executor(executor):
        result = target.run(**call_kwargs) if isinstance(target, Stage) else target(**call_kwargs)

    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        for slot_name, handle in collect_output_handles(result):
            ref = handle.ref
            if ref is None:
                ref = store.put_file(handle.path) if isinstance(handle, File) else store.put_dir(
                    handle.path
                )
            dest_name = handle.filename if isinstance(handle, File) else slot_name
            exported = store.export_output(ref, out_dir / dest_name)
            stdout.write(f"Copied output -> {exported}\n")
    else:
        stdout.write(f"OK: {result!r}\n")
    return 0


def _cmd_plan(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    """Stateless read-only preview — NEVER writes plan.json."""
    if args.clean and args.dirty:
        raise ValueError("Cannot pass both --clean and --dirty")
    store = _open_local_store(args.cas_dir)
    target = _load_target_obj(args.target)
    budget = Decimal(args.budget)
    default_targets = [
        TargetSpec(node="local", lane="local", tier="local", vram_mb=12288, ram_mb=32768),
    ]
    stdout.write(
        f"Dry-Run Preview (stateless; budget cap: ${budget:.2f}; "
        "policy: idle free local > idle free LAN > cheapest cloud):\n"
    )
    if isinstance(target, Stage):
        call_kwargs: dict[str, Any] = {}
        for k, v in _parse_kv_pairs(args.input).items():
            call_kwargs[k] = _resolve_input_arg(v, store)
        for k, v in _parse_kv_pairs(args.param).items():
            call_kwargs[k] = _parse_param_value(v)
        executor = LocalInProcExecutor(store, dirty=not args.clean)
        hit = executor.lookup(target, (), call_kwargs)
        bound = target.bind_arguments(**call_kwargs)
        res = target.resolve_resources(bound)
        try:
            chosen = select_target(
                res, default_targets, budget_usd=budget, prefer_nodes=args.prefer
            )
            tgt_desc = f"{chosen.node} (${chosen.estimated_cost_usd():.2f})"
        except Exception as exc:
            tgt_desc = f"UNAVAILABLE ({exc})"
        status = "HIT" if hit is not None else "MISS"
        stdout.write(
            f"  {target.op:<32} {status:<8} "
            f"vram>={res.min_vram_mb}MB ram>={res.min_ram_mb}MB -> {tgt_desc}\n"
        )
    else:
        stdout.write(f"  workflow {getattr(target, 'name', args.target)} (dynamic DAG)\n")
    return 0


def _cmd_cache_explain(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir)
    op = args.stage
    if ":" in op or "." in op:
        obj = _load_target_obj(op)
        if isinstance(obj, Stage):
            op = obj.op
            history = store.ac_get_history(op, limit=1)
            if not history:
                stdout.write(f"No cached ActionKey history for {op}\n")
                return 0
            code_digest, code_files = stage_code_digest(
                obj.fn, data_files=obj.data_files, dynamic_modules=obj.dynamic_modules
            )
            prev_comp = history[0][1]
            cur_comp = dict(prev_comp)
            cur_comp["stage_code_digest"] = code_digest
            cur_comp["code_files"] = code_files
            diffs = explain_key_diff(prev_comp, cur_comp)
            if not diffs:
                stdout.write(f"{op}: UP-TO-DATE (no code changes since {history[0][0][:19]})\n")
            else:
                for line in diffs:
                    stdout.write(f"{op}: {line}\n")
            return 0

    history = store.ac_get_history(op, limit=2)
    if not history:
        stdout.write(f"No cached ActionKey history for {op}\n")
        return 0
    if len(history) == 1:
        stdout.write(f"{op}: 1 recorded entry ({history[0][0]})\n")
        return 0
    diffs = explain_key_diff(history[1][1], history[0][1])
    if not diffs:
        stdout.write(f"{op}: latest two entries have identical components\n")
    else:
        for line in diffs:
            stdout.write(f"{op}: {line}\n")
    return 0


def _cmd_debug(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir)
    inv = store.get_invocation(args.job)
    if inv is None:
        raise KeyError(f"No recorded invocation for job {args.job!r}")
    if args.in_container:
        image = args.image or "work-env:latest"
        mount_arg = shlex.quote(f"{Path.cwd().as_posix()}:/app/src")
        pdb_flag = " --pdb" if args.pdb else ""
        cmd = (
            f"docker run -it --rm -v {mount_arg} "
            f"{shlex.quote(image)} python -I -m work debug --job {shlex.quote(args.job)}{pdb_flag}"
        )
        stdout.write(f"{cmd}\n")
        return 0
    stdout.write(json.dumps(inv, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_lineage(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir)
    stdout.write(render_lineage(args.target, store) + "\n")
    return 0


def _cmd_asset(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir)
    action = args.asset_cmd
    if action == "put":
        src = Path(args.source)
        ref = (
            store.put_dir(src)
            if src.is_dir()
            else store.put_file(src, media_type=args.media_type)
        )
        if not args.ref_uri.startswith("ref://"):
            raise ValueError(f"Destination must be an explicit ref:// URI, got {args.ref_uri!r}")
        store.ref_put(args.ref_uri, ref.digest, media_type=ref.media_type)
        stdout.write(f"Registered {args.ref_uri} -> {ref.digest} ({ref.size_bytes} bytes)\n")
        return 0
    if action == "get":
        uri: str = args.uri
        if uri.startswith("ref://"):
            entry = store.ref_get(uri)
            if entry is None:
                raise FileNotFoundError(f"Ref not found: {uri}")
            digest = str(entry["digest"])
            kind = "manifest" if "manifest" in str(entry.get("media_type", "")) else "blob"
        elif uri.startswith("cas://"):
            digest = uri[6:]
            validate_digest(digest)
            kind = "blob"
        else:
            raise ValueError(f"asset get requires explicit ref:// or cas:// URI, got {uri!r}")
        size = store.blob_size(digest)
        ref = ArtifactRef(
            digest=digest, size_bytes=size, kind="manifest" if kind == "manifest" else "blob"
        )
        exported = store.export_output(ref, Path(args.dest))
        stdout.write(f"Copied {uri} -> {exported}\n")
        return 0
    if action == "ls":
        for item in store.ref_ls(args.prefix or ""):
            stdout.write(f"ref://{item['uri']}\t{item['digest']}\n")
        return 0
    if action == "rm":
        removed = store.ref_rm(args.ref_uri)
        stdout.write(f"{'Removed' if removed else 'Not found'}: {args.ref_uri}\n")
        return 0 if removed else 1
    raise ValueError(f"Unknown asset subcommand: {action!r}")


def _cmd_env_lock(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    platform = load_platform_config(Path(args.platform))
    env_spec = platform.env_for(args.env_name)
    uv_lock_path = Path(args.uv_lock) if args.uv_lock else None
    uv_hash = hash_uv_lock_slice(uv_lock_path, env_spec.uv_lock_group)
    lock = write_env_lock(
        Path(args.lock),
        env_spec.name,
        image_digest=args.digest,
        image_revision=args.revision or "",
        base_abi=env_spec.base_abi,
        uv_lock_slice_hash=uv_hash,
        cache_epoch=env_spec.cache_epoch,
    )
    entry = lock.envs[env_spec.name]
    stdout.write(
        f"Locked env {env_spec.name} in {args.lock}: "
        f"digest={entry.image_digest} compat={entry.env_compat_key[:19]}...\n"
    )
    return 0


def _cmd_models_sync(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    names = args.names if args.names else None
    synced = sync_models(Path(args.lock), Path(args.dest), names=names)
    for name, path in sorted(synced.items()):
        stdout.write(f"Verified model {name} -> {path}\n")
    return 0


def _cmd_smoke(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    t0 = time.monotonic()
    store = _open_local_store(args.cas_dir)
    target = _load_target_obj(args.target)
    executor = LocalInProcExecutor(store, dirty=True, stderr=stderr)
    call_kwargs: dict[str, Any] = {}
    for k, v in _parse_kv_pairs(args.input).items():
        call_kwargs[k] = _resolve_input_arg(v, store)
    for k, v in _parse_kv_pairs(args.param).items():
        call_kwargs[k] = _parse_param_value(v)
    with use_executor(executor):
        result = target.run(**call_kwargs) if isinstance(target, Stage) else target(**call_kwargs)
    for _slot, handle in collect_output_handles(result):
        if handle.ref is not None and not store.has_blob(handle.ref.digest):
            raise RuntimeError(f"Smoke output missing from CAS: {handle.ref.digest}")
    stdout.write(f"SMOKE PASS {args.target} in {time.monotonic() - t0:.2f}s\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="work", description="Typed workflow & Action Cache CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run a @stage or @workflow")
    p_run.add_argument("target")
    p_run.add_argument("--local", action="store_true", default=True)
    p_run.add_argument("--dirty", action="store_true", default=False)
    p_run.add_argument("--clean", action="store_true", default=False)
    p_run.add_argument("--budget", default="0.00")
    p_run.add_argument("--prefer", action="append", default=[])
    p_run.add_argument("--explain-miss", action="store_true", default=False)
    p_run.add_argument("--out", default=None)
    p_run.add_argument("--pdb", action="store_true", default=False)
    p_run.add_argument("--input", action="append", default=[])
    p_run.add_argument("--param", action="append", default=[])
    p_run.add_argument("--cas-dir", default=None)
    p_run.add_argument("--env-lock", default=None)
    p_run.add_argument("--models-lock", default=None)

    p_plan = sub.add_parser("plan", help="Stateless read-only cache and routing preview")
    p_plan.add_argument("target")
    p_plan.add_argument("--local", action="store_true", default=True)
    p_plan.add_argument("--dirty", action="store_true", default=False)
    p_plan.add_argument("--clean", action="store_true", default=False)
    p_plan.add_argument("--budget", default="0.00")
    p_plan.add_argument("--prefer", action="append", default=[])
    p_plan.add_argument("--input", action="append", default=[])
    p_plan.add_argument("--param", action="append", default=[])
    p_plan.add_argument("--cas-dir", default=None)

    p_cache = sub.add_parser("cache", help="Inspect Action Cache keys and misses")
    cache_sub = p_cache.add_subparsers(dest="cache_cmd", required=True)
    p_cexp = cache_sub.add_parser("explain", help="Explain ActionKey diff for a stage")
    p_cexp.add_argument("stage")
    p_cexp.add_argument("--cas-dir", default=None)

    p_dbg = sub.add_parser("debug", help="Reproduce a recorded invocation locally or in container")
    p_dbg.add_argument("--job", required=True)
    p_dbg.add_argument("--in-container", action="store_true", default=False)
    p_dbg.add_argument("--pdb", action="store_true", default=False)
    p_dbg.add_argument("--image", default=None)
    p_dbg.add_argument("--cas-dir", default=None)

    p_lin = sub.add_parser("lineage", help="Print recursive provenance tree from /ac/ records")
    p_lin.add_argument("target")
    p_lin.add_argument("--cas-dir", default=None)

    p_asset = sub.add_parser("asset", help="Manage CAS blobs and explicit ref:// aliases")
    asset_sub = p_asset.add_subparsers(dest="asset_cmd", required=True)
    p_aput = asset_sub.add_parser("put")
    p_aput.add_argument("source")
    p_aput.add_argument("ref_uri")
    p_aput.add_argument("--media-type", default="application/octet-stream")
    p_aput.add_argument("--cas-dir", default=None)
    p_aget = asset_sub.add_parser("get")
    p_aget.add_argument("uri")
    p_aget.add_argument("dest")
    p_aget.add_argument("--cas-dir", default=None)
    p_als = asset_sub.add_parser("ls")
    p_als.add_argument("prefix", nargs="?", default="")
    p_als.add_argument("--cas-dir", default=None)
    p_arm = asset_sub.add_parser("rm")
    p_arm.add_argument("ref_uri")
    p_arm.add_argument("--cas-dir", default=None)

    p_env = sub.add_parser("env", help="Manage env.lock.json without mutating platform.toml")
    env_sub = p_env.add_subparsers(dest="env_cmd", required=True)
    p_elock = env_sub.add_parser("lock")
    p_elock.add_argument("env_name")
    p_elock.add_argument("--digest", required=True)
    p_elock.add_argument("--revision", default="")
    p_elock.add_argument("--platform", default="platform.toml")
    p_elock.add_argument("--lock", default="env.lock.json")
    p_elock.add_argument("--uv-lock", default=None)

    p_models = sub.add_parser("models", help="Verify and sync pinned model weights")
    models_sub = p_models.add_subparsers(dest="models_cmd", required=True)
    p_msync = models_sub.add_parser("sync")
    p_msync.add_argument("--lock", default="models.lock.json")
    p_msync.add_argument("--dest", required=True)
    p_msync.add_argument("names", nargs="*")

    p_smoke = sub.add_parser("smoke", help="Run a smoke workflow and verify outputs")
    p_smoke.add_argument("target")
    p_smoke.add_argument("--local", action="store_true", default=True)
    p_smoke.add_argument("--input", action="append", default=[])
    p_smoke.add_argument("--param", action="append", default=[])
    p_smoke.add_argument("--cas-dir", default=None)

    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    args = build_parser().parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "run":
            return _cmd_run(args, out, err)
        if args.command == "plan":
            return _cmd_plan(args, out, err)
        if args.command == "cache" and args.cache_cmd == "explain":
            return _cmd_cache_explain(args, out, err)
        if args.command == "debug":
            return _cmd_debug(args, out, err)
        if args.command == "lineage":
            return _cmd_lineage(args, out, err)
        if args.command == "asset":
            return _cmd_asset(args, out, err)
        if args.command == "env" and args.env_cmd == "lock":
            return _cmd_env_lock(args, out, err)
        if args.command == "models" and args.models_cmd == "sync":
            return _cmd_models_sync(args, out, err)
        if args.command == "smoke":
            return _cmd_smoke(args, out, err)
    except Exception as exc:
        err.write(f"work error: {exc}\n")
        return 1
    return 1
