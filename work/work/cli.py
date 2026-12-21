"""Unified `work` CLI (run, plan, cache explain, debug, lineage, asset, env, models, smoke)."""

from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import os
import shlex
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, TextIO

from .config import (
    EnvSpec,
    PlatformConfig,
    hash_uv_lock_slice,
    load_client_config,
    load_env_lock,
    load_platform_config,
    write_env_lock,
)
from .cost import DEFAULT_LINK_PROFILES, LinkProfile, StageEstimate, decide_fetch_vs_recompute
from .executor import (
    DispatchPlaneExecutor,
    LocalInProcExecutor,
    TargetSpec,
    ensure_clean_or_warn,
    select_target,
)
from .hashing import explain_key_diff, sha256_file, stage_code_digest
from .models import load_models_lock, sync_models
from .stage import Stage, Workflow, collect_output_handles, use_executor
from .store import LocalStore, RemoteStore, Store
from .types import ActionRecord, ArtifactRef, Dir, File, validate_digest

_CmdHandler = Callable[[argparse.Namespace, TextIO, TextIO], int]


def _load_target_obj(spec: str) -> Any:
    if ":" in spec:
        mod_name, attr = spec.split(":", 1)
        return getattr(importlib.import_module(mod_name), attr)
    try:
        mod = importlib.import_module(spec)
    except ModuleNotFoundError:
        if "." not in spec:
            raise
        mod_name, attr = spec.rsplit(".", 1)
        return getattr(importlib.import_module(mod_name), attr)
    for kind in (Workflow, Stage):
        for obj in vars(mod).values():
            if isinstance(obj, kind):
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


def _ref_from_uri(uri: str, store: Store) -> tuple[ArtifactRef, str]:
    if uri.startswith("ref://"):
        if (entry := store.ref_get(uri)) is None:
            raise FileNotFoundError(f"Ref not found: {uri}")
        digest = str(entry["digest"])
        mt = str(entry.get("media_type", "application/octet-stream"))
        kind: Literal["blob", "manifest"] = "manifest" if "manifest" in mt else "blob"
        return ArtifactRef(digest, store.blob_size(digest), kind, mt), Path(uri[6:]).name or "file"
    if uri.startswith("cas://"):
        digest = uri[6:]
        validate_digest(digest)
        return ArtifactRef(digest, store.blob_size(digest), "blob"), "blob"
    raise ValueError(f"Expected explicit ref:// or cas:// URI, got {uri!r}")


def _resolve_input_arg(raw: str, store: Store) -> File[None] | Dir[None]:
    if raw.startswith(("ref://", "cas://")):
        ref, name = _ref_from_uri(raw, store)
        return Dir(ref, filename=name) if ref.kind == "manifest" else File(ref, filename=name)
    p = Path(raw)
    if p.is_dir():
        return Dir(store.put_dir(p), p.name or "dir", None, p)
    if p.is_file():
        return File(store.put_file(p), p.name, None, p)
    raise FileNotFoundError(f"Input path does not exist: {raw}")


def _parse_call_kwargs(args: argparse.Namespace, store: Store) -> dict[str, Any]:
    kw: dict[str, Any] = {
        k: _resolve_input_arg(v, store) for k, v in _parse_kv_pairs(args.input).items()
    }
    kw.update({k: _parse_param_value(v) for k, v in _parse_kv_pairs(args.param).items()})
    return kw


def _open_local_store(
    cas_dir: str | None,
    backing_cas_dir: str | None = None,
    *,
    async_backing: bool = False,
) -> LocalStore:
    cfg = load_client_config()
    cas_path = Path(cas_dir) if cas_dir else cfg.local_cas_dir
    raw_backing = backing_cas_dir or os.environ.get("WORK_BACKING_CAS_DIR") or ""
    backing = Path(raw_backing).expanduser() if raw_backing.strip() else None
    return LocalStore(
        cas_path,
        backing_dir=backing,
        identity_hex=cfg.identity_hex or "local",
        async_backing=async_backing,
    )


def _resolve_models_root(args: argparse.Namespace) -> Path | None:
    raw = getattr(args, "models_root", None) or os.environ.get("MODELS_ROOT") or ""
    return Path(str(raw)).expanduser() if str(raw).strip() else None


def _load_platform_for_cli(platform_arg: str | None) -> PlatformConfig:
    path = Path(platform_arg or "platform.toml")
    if path.is_file():
        return load_platform_config(path)
    if platform_arg is not None:
        raise FileNotFoundError(f"Platform config not found: {path}")
    return PlatformConfig(
        Path.cwd().name or "work",
        "default",
        envs={"default": EnvSpec("default", "", "")},
    )


def _connect_remote_clients(addr: str, cas_url: str, cred_path: Path) -> tuple[Any, Any, str]:
    dc_mod: Any = importlib.import_module("dispatch_client")
    cas_mod: Any = importlib.import_module("dispatch_client.cas")
    cred = cas_mod.Credential.load(cred_path)
    return dc_mod.DispatchClient(addr), cas_mod.CasClient(cas_url, cred), str(cred.pubkey_hex)


@contextlib.contextmanager
def _open_remote_runtime(
    args: argparse.Namespace, stderr: TextIO
) -> Iterator[tuple[RemoteStore, DispatchPlaneExecutor]]:
    cfg = load_client_config()
    addr = str(args.addr or os.environ.get("DISPATCH_ADDR") or cfg.control_plane).strip()
    cas_url = str(args.cas_url or os.environ.get("DISPATCH_CAS_URL") or cfg.cas_url).strip()
    cred_raw = args.credential or os.environ.get("DISPATCH_CREDENTIAL") or (
        str(cfg.credential) if cfg.credential is not None else ""
    )
    if not addr or not cas_url or not cred_raw:
        raise ValueError(
            "Remote execution (--no-local) requires --addr/control_plane, "
            "--cas-url/cas_url, and --credential/credential"
        )
    cred_path = Path(str(cred_raw)).expanduser()
    plane_client, cas_client, pubkey_hex = _connect_remote_clients(addr, cas_url, cred_path)
    try:
        staging = Path(args.cas_dir) if args.cas_dir else cfg.local_cas_dir
        store = RemoteStore(
            cas_client,
            plane_client,
            identity_hex=cfg.identity_hex or pubkey_hex,
            local_staging_dir=staging,
        )
        platform = _load_platform_for_cli(getattr(args, "platform", None))
        env_lock_path = Path(args.env_lock) if getattr(args, "env_lock", None) else Path(
            "env.lock.json"
        )
        models_lock_path = Path(args.models_lock) if getattr(args, "models_lock", None) else Path(
            "models.lock.json"
        )
        ex = DispatchPlaneExecutor(
            store,
            plane_client,
            platform,
            env_lock=load_env_lock(env_lock_path) if env_lock_path.is_file() else None,
            models_lock=load_models_lock(models_lock_path) if models_lock_path.is_file() else None,
            repo_root=Path.cwd(),
            clean=bool(args.clean),
            dirty=True if args.dirty else (False if args.clean else None),
            budget_usd=Decimal(args.budget),
            prefer_nodes=list(args.prefer),
            explain_miss=bool(getattr(args, "explain_miss", False)),
            stderr=stderr,
        )
        yield store, ex
    finally:
        close = getattr(plane_client, "close", None)
        if callable(close):
            close()


def render_lineage(target: str, store: Store, *, max_depth: int = 16) -> str:
    if target.startswith(("ref://", "cas://")):
        digest = _ref_from_uri(target, store)[0].digest
        short = f"{digest[:19]}..."
        label = f"{target} ({short})" if target.startswith("ref://") else short
    elif target.startswith("sha256:"):
        digest, label = target, target
    else:
        if not (p := Path(target)).is_file():
            raise FileNotFoundError(f"Lineage target not found: {target}")
        digest = sha256_file(p)
        label = f"{p.name} ({digest[:19]}...)"
    validate_digest(digest)
    lines, visited = [label], set[str]()

    def _walk(cur: str, indent: str, depth: int) -> None:
        if depth > max_depth or cur in visited or (rec := store.ac_find_by_output(cur)) is None:
            return
        visited.add(cur)
        params_s = ", ".join(f"{k}={v!r}" for k, v in sorted(rec.semantic_params.items()))
        tag = "-dirty" if rec.provenance.dirty else ""
        lines.append(f"{indent}+- produced_by: {rec.op}{tag} ({params_s})")
        for slot, inp in sorted(rec.inputs.items()):
            addr = str(inp.get("address", ""))
            lines.append(f"{indent}|   +- {slot}: {addr[:19]}...")
            if addr.startswith("sha256:"):
                _walk(addr, indent + "|   |   ", depth + 1)
        lines.append(
            f"{indent}+- runtime: env={rec.env_compat_key[:19]} "
            f"(node={rec.provenance.runner_node}, wall={rec.provenance.wall_s:.2f}s)"
        )

    _walk(digest, " ", 0)
    return "\n".join(lines)


def _cmd_run(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    if args.clean and args.dirty:
        raise ValueError("Cannot pass both --clean and --dirty")
    if Decimal(args.budget) < Decimal("0.00"):
        raise ValueError(f"--budget must be >= 0.00, got {args.budget!r}")
    target = _load_target_obj(args.target)
    if not args.local:
        with _open_remote_runtime(args, stderr) as (rstore, rex):
            kw = _parse_call_kwargs(args, rstore)
            with use_executor(rex):
                result = target.run(**kw) if isinstance(target, Stage) else target(**kw)
            _emit_run_result(result, rstore, args.out, stdout)
        return 0
    with _open_local_store(
        args.cas_dir, getattr(args, "backing_cas_dir", None), async_backing=True
    ) as store:
        if args.clean:
            lock = load_env_lock(Path(args.env_lock)) if args.env_lock else None
            rev = next(iter(lock.envs.values())).image_revision if (lock and lock.envs) else ""
            ensure_clean_or_warn(
                repo_root=Path.cwd(), clean_required=True, image_revision=rev,
                interactive=False, stderr=stderr,
            )
        ex = LocalInProcExecutor(
            store, dirty=not args.clean, explain_miss=args.explain_miss, pdb_on_error=args.pdb,
            models_lock=load_models_lock(Path(args.models_lock)) if args.models_lock else {},
            models_root=_resolve_models_root(args),
            stderr=stderr,
        )
        kw = _parse_call_kwargs(args, store)
        with use_executor(ex):
            result = target.run(**kw) if isinstance(target, Stage) else target(**kw)
        _emit_run_result(result, store, args.out, stdout)
    return 0


def _emit_run_result(result: Any, store: Store, out_arg: str | None, stdout: TextIO) -> None:
    if out_arg:
        out_dir = Path(out_arg)
        out_dir.mkdir(parents=True, exist_ok=True)
        for slot, h in collect_output_handles(result):
            ref = h.ref or (
                store.put_file(h.path) if isinstance(h, File) else store.put_dir(h.path)
            )
            dest = out_dir / (h.filename if isinstance(h, File) else slot)
            stdout.write(f"Copied output -> {store.export_output(ref, dest)}\n")
    else:
        stdout.write(f"OK: {result!r}\n")


def _cmd_plan(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    if args.clean and args.dirty:
        raise ValueError("Cannot pass both --clean and --dirty")
    target, budget = _load_target_obj(args.target), Decimal(args.budget)
    stdout.write(
        f"Dry-Run Preview (stateless; budget cap: ${budget:.2f}; "
        "policy: idle free local > idle free LAN > cheapest cloud):\n"
    )
    if not isinstance(target, Stage):
        stdout.write(f"  workflow {getattr(target, 'name', args.target)} (dynamic DAG)\n")
        return 0
    miss_reasons: list[str] = []
    rec: ActionRecord | None = None
    chosen: TargetSpec | None = None
    link: LinkProfile = DEFAULT_LINK_PROFILES["local"]
    if not args.local:
        with _open_remote_runtime(args, stderr) as (rstore, rex):
            kw = _parse_call_kwargs(args, rstore)
            prep = rex._prepare(target, (), kw)
            rec = rex._check_hit(prep)
            res = target.resolve_resources(target.bind_arguments(**kw))
            try:
                chosen = select_target(
                    res, rex._fleet_targets(), budget_usd=budget, prefer_nodes=args.prefer
                )
                tgt = f"{chosen.node} (${chosen.estimated_cost_usd():.2f})"
            except Exception as exc:
                tgt = f"UNAVAILABLE ({exc})"
            link = DEFAULT_LINK_PROFILES[
                "wan" if (chosen is not None and chosen.tier == "cloud") else "lan"
            ]
            if rec is None and args.explain_miss:
                miss_reasons = _plan_miss_reasons(rstore, target.op, prep.components)
    else:
        store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
        kw = _parse_call_kwargs(args, store)
        lex = LocalInProcExecutor(
            store, dirty=not args.clean,
            models_lock=load_models_lock(Path(args.models_lock)) if args.models_lock else {},
            models_root=_resolve_models_root(args),
        )
        prep = lex._prepare(target, (), kw)
        rec = lex._check_hit(prep)
        res = target.resolve_resources(target.bind_arguments(**kw))
        try:
            chosen = select_target(
                res, [TargetSpec("local", "local", "local", 12288, 32768)],
                budget_usd=budget, prefer_nodes=args.prefer,
            )
            tgt = f"{chosen.node} (${chosen.estimated_cost_usd():.2f})"
        except Exception as exc:
            tgt = f"UNAVAILABLE ({exc})"
        link = DEFAULT_LINK_PROFILES[
            "cloud_same_region" if store.backing_dir is not None else "local"
        ]
        if rec is None and args.explain_miss:
            miss_reasons = _plan_miss_reasons(store, target.op, prep.components)
    cache_note = _format_plan_cache_note(rec, chosen, link)
    stdout.write(
        f"  {target.op:<32} {cache_note:<34} "
        f"vram>={res.min_vram_mb}MB ram>={res.min_ram_mb}MB -> {tgt}\n"
    )
    for reason in miss_reasons:
        stdout.write(f"    miss: {reason}\n")
    return 0


def _format_plan_cache_note(
    rec: ActionRecord | None, chosen: TargetSpec | None, link: LinkProfile
) -> str:
    if rec is None:
        return "MISS"
    cost_hr = chosen.cost_usd_per_hour if chosen is not None else Decimal("0.00")
    est = StageEstimate.from_action_record(rec, cost_usd_per_hour=cost_hr)
    dec = decide_fetch_vs_recompute(est, link)
    if rec.provenance.wall_s > 0.0 and dec.action == "recompute":
        return f"RECOMPUTE ({dec.reason})"
    action_label = "fetch" if (rec.provenance.wall_s <= 0.0 and dec.chosen_usd == 0) else dec.action
    return (
        f"HIT (saved {rec.provenance.wall_s:.2f}s from {rec.provenance.runner_node}; "
        f"{dec.reason} -> {action_label})"
    )


def _plan_miss_reasons(
    store: Store, op: str, new_components: dict[str, Any]
) -> list[str]:
    if not (hist := store.ac_get_history(op, limit=1)):
        return [f"no prior ActionKey history for {op}"]
    return explain_key_diff(hist[0][1], new_components) or ["cached output blobs missing/evicted"]


def _cmd_cache_explain(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    op = args.stage
    if (":" in op or "." in op) and isinstance(obj := _load_target_obj(op), Stage):
        op = obj.op
        if not (hist := store.ac_get_history(op, limit=1)):
            stdout.write(f"No cached ActionKey history for {op}\n")
            return 0
        cd, cf = stage_code_digest(
            obj.fn, data_files=obj.data_files, dynamic_modules=obj.dynamic_modules
        )
        diffs = explain_key_diff(
            hist[0][1], {**hist[0][1], "stage_code_digest": cd, "code_files": cf}
        )
        stdout.write(
            "".join(f"{op}: {d}\n" for d in diffs)
            or f"{op}: UP-TO-DATE (no code changes since {hist[0][0][:19]})\n"
        )
        return 0
    if len(hist := store.ac_get_history(op, limit=2)) < 2:
        msg = (
            f"{op}: 1 recorded entry ({hist[0][0]})"
            if hist else f"No cached ActionKey history for {op}"
        )
        stdout.write(msg + "\n")
        return 0
    diffs = explain_key_diff(hist[1][1], hist[0][1])
    stdout.write(
        "".join(f"{op}: {d}\n" for d in diffs)
        or f"{op}: latest two entries have identical components\n"
    )
    return 0


def _cmd_debug(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    if (inv := store.get_invocation(args.job)) is None:
        raise KeyError(f"No recorded invocation for job {args.job!r}")
    if args.in_container:
        mount = shlex.quote(f"{Path.cwd().as_posix()}:/app/src")
        pdb_flag = " --pdb" if args.pdb else ""
        stdout.write(
            f"docker run -it --rm -v {mount} {shlex.quote(args.image or 'work-env:latest')} "
            f"python -I -m work debug --job {shlex.quote(args.job)}{pdb_flag}\n"
        )
        return 0
    stdout.write(json.dumps(inv, indent=2, sort_keys=True) + "\n")
    return 0


def _cmd_lineage(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    stdout.write(render_lineage(args.target, store) + "\n")
    return 0


def _cmd_asset(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    if args.asset_cmd == "put":
        if not args.ref_uri.startswith("ref://"):
            raise ValueError(f"Destination must be an explicit ref:// URI, got {args.ref_uri!r}")
        src = Path(args.source)
        ref = (
            store.put_dir(src)
            if src.is_dir() else store.put_file(src, media_type=args.media_type)
        )
        store.ref_put(args.ref_uri, ref.digest, media_type=ref.media_type)
        stdout.write(f"Registered {args.ref_uri} -> {ref.digest} ({ref.size_bytes} bytes)\n")
        return 0
    if args.asset_cmd == "get":
        ref, _ = _ref_from_uri(args.uri, store)
        stdout.write(f"Copied {args.uri} -> {store.export_output(ref, Path(args.dest))}\n")
        return 0
    if args.asset_cmd == "ls":
        for item in store.ref_ls(args.prefix or ""):
            stdout.write(f"ref://{item['uri']}\t{item['digest']}\n")
        return 0
    removed = store.ref_rm(args.ref_uri)
    stdout.write(f"{'Removed' if removed else 'Not found'}: {args.ref_uri}\n")
    return 0 if removed else 1


def _cmd_env_lock(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    spec = load_platform_config(Path(args.platform)).env_for(args.env_name)
    uv_hash = hash_uv_lock_slice(Path(args.uv_lock) if args.uv_lock else None, spec.uv_lock_group)
    entry = write_env_lock(
        Path(args.lock), spec.name, image_digest=args.digest, image_revision=args.revision or "",
        base_abi=spec.base_abi, uv_lock_slice_hash=uv_hash, cache_epoch=spec.cache_epoch,
    ).envs[spec.name]
    stdout.write(
        f"Locked env {spec.name} in {args.lock}: "
        f"digest={entry.image_digest} compat={entry.env_compat_key[:19]}...\n"
    )
    return 0


def _cmd_models_sync(args: argparse.Namespace, stdout: TextIO, _stderr: TextIO) -> int:
    for name, path in sorted(
        sync_models(Path(args.lock), Path(args.dest), names=args.names or None).items()
    ):
        stdout.write(f"Verified model {name} -> {path}\n")
    return 0


def _cmd_smoke(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    t0 = time.monotonic()
    store = _open_local_store(args.cas_dir, getattr(args, "backing_cas_dir", None))
    target = _load_target_obj(args.target)
    kw = _parse_call_kwargs(args, store)
    with use_executor(LocalInProcExecutor(store, dirty=True, stderr=stderr)):
        result = target.run(**kw) if isinstance(target, Stage) else target(**kw)
    for _, h in collect_output_handles(result):
        if h.ref is not None and not store.has_blob(h.ref.digest):
            raise RuntimeError(f"Smoke output missing from CAS: {h.ref.digest}")
    stdout.write(f"SMOKE PASS {args.target} in {time.monotonic() - t0:.2f}s\n")
    return 0


def _add_sub(
    sub: Any, name: str, func: _CmdHandler, parents: Sequence[argparse.ArgumentParser] = ()
) -> argparse.ArgumentParser:
    p: argparse.ArgumentParser = sub.add_parser(name, parents=list(parents))
    p.set_defaults(func=func)
    return p


def _flags(p: argparse.ArgumentParser, *names: str) -> None:
    for n in names:
        p.add_argument(n, action="store_true", default=False)


def _opts(p: argparse.ArgumentParser, *items: tuple[str, str | None]) -> None:
    for name, default in items:
        p.add_argument(name, default=default)


def build_parser() -> argparse.ArgumentParser:
    cas_p, io_p, mode_p = (argparse.ArgumentParser(add_help=False) for _ in range(3))
    _opts(cas_p, ("--cas-dir", None), ("--backing-cas-dir", None))
    for n in ("--input", "--param"):
        io_p.add_argument(n, action="append", default=[])
    mode_p.add_argument("--local", action=argparse.BooleanOptionalAction, default=True)
    _flags(mode_p, "--dirty", "--clean", "--explain-miss")
    _opts(
        mode_p,
        ("--budget", "0.00"),
        ("--addr", None),
        ("--cas-url", None),
        ("--credential", None),
        ("--platform", None),
        ("--env-lock", None),
        ("--models-lock", None),
        ("--models-root", None),
    )
    mode_p.add_argument("--prefer", action="append", default=[])

    parser = argparse.ArgumentParser(prog="work", description="Typed workflow & Action Cache CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = _add_sub(sub, "run", _cmd_run, [cas_p, io_p, mode_p])
    p_run.add_argument("target")
    _flags(p_run, "--pdb")
    _opts(p_run, ("--out", None))

    _add_sub(sub, "plan", _cmd_plan, [cas_p, io_p, mode_p]).add_argument("target")
    c_sub = sub.add_parser("cache").add_subparsers(dest="cache_cmd", required=True)
    _add_sub(c_sub, "explain", _cmd_cache_explain, [cas_p]).add_argument("stage")

    p_dbg = _add_sub(sub, "debug", _cmd_debug, [cas_p])
    p_dbg.add_argument("--job", required=True)
    _flags(p_dbg, "--in-container", "--pdb")
    _opts(p_dbg, ("--image", None))

    _add_sub(sub, "lineage", _cmd_lineage, [cas_p]).add_argument("target")

    a_sub = sub.add_parser("asset").add_subparsers(dest="asset_cmd", required=True)
    p_aput = _add_sub(a_sub, "put", _cmd_asset, [cas_p])
    p_aput.add_argument("source")
    p_aput.add_argument("ref_uri")
    _opts(p_aput, ("--media-type", "application/octet-stream"))
    p_aget = _add_sub(a_sub, "get", _cmd_asset, [cas_p])
    p_aget.add_argument("uri")
    p_aget.add_argument("dest")
    _add_sub(a_sub, "ls", _cmd_asset, [cas_p]).add_argument("prefix", nargs="?", default="")
    _add_sub(a_sub, "rm", _cmd_asset, [cas_p]).add_argument("ref_uri")

    e_sub = sub.add_parser("env").add_subparsers(dest="env_cmd", required=True)
    p_elock = _add_sub(e_sub, "lock", _cmd_env_lock)
    p_elock.add_argument("env_name")
    p_elock.add_argument("--digest", required=True)
    _opts(
        p_elock, ("--revision", ""), ("--platform", "platform.toml"),
        ("--lock", "env.lock.json"), ("--uv-lock", None),
    )

    m_sub = sub.add_parser("models").add_subparsers(dest="models_cmd", required=True)
    p_msync = _add_sub(m_sub, "sync", _cmd_models_sync)
    _opts(p_msync, ("--lock", "models.lock.json"))
    p_msync.add_argument("--dest", required=True)
    p_msync.add_argument("names", nargs="*")

    p_smoke = _add_sub(sub, "smoke", _cmd_smoke, [cas_p, io_p])
    p_smoke.add_argument("target")
    p_smoke.add_argument("--local", action=argparse.BooleanOptionalAction, default=True)
    return parser


def main(
    argv: Sequence[str] | None = None, *,
    stdout: TextIO | None = None, stderr: TextIO | None = None,
) -> int:
    out, err = stdout or sys.stdout, stderr or sys.stderr
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    handler: _CmdHandler = args.func
    try:
        return handler(args, out, err)
    except Exception as exc:
        err.write(f"work error: {exc}\n")
        return 1
