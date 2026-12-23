"""Version-independent AST hashing, shared stage file collection, ActionKey, and diffing."""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import importlib.util
import inspect
import json
import math
import re
import sys
import warnings
from collections.abc import Callable, Mapping, Sequence
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any

from .io import walk_regular_files

_NON_OP_CHAR_RE = re.compile(r"[^a-z0-9_]+")
_OP_VALID_RE = re.compile(r"\A[a-z0-9_]{1,64}\Z")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def normalize_op(module: str, qualname: str) -> str:
    mod_c = module.replace(".", "__").strip("_")
    qual_c = qualname.replace("<locals>.", "").replace(".", "__").strip("_")
    combined = f"{mod_c}__{qual_c}" if mod_c else qual_c
    lowered = _NON_OP_CHAR_RE.sub("_", combined.lower()).strip("_") or "op"
    if len(lowered) <= 64 and _OP_VALID_RE.match(lowered):
        return lowered
    suffix = hashlib.sha256(f"{module}:{qualname}".encode()).hexdigest()[:8]
    return f"{lowered[:55].rstrip('_') or 'op'}_{suffix}"


def canonicalize_param(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise ValueError(f"Non-finite float not allowed in canonical params: {val!r}")
        return "0.0" if val == 0.0 else str(val)
    if isinstance(val, Decimal):
        if val.is_nan() or val.is_infinite():
            raise ValueError(f"Non-finite Decimal not allowed in canonical params: {val!r}")
        return "0.0" if val == 0 else format(val.normalize(), "f")
    if isinstance(val, Enum):
        return canonicalize_param(val.value)
    if isinstance(val, Path):
        return val.as_posix()
    if isinstance(val, (list, tuple)):
        return [canonicalize_param(v) for v in val]
    if isinstance(val, (set, frozenset)):
        return sorted((canonicalize_param(v) for v in val), key=canonical_json)
    if isinstance(val, Mapping):
        return {
            str(k): canonicalize_param(v)
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
        }
    if dataclasses.is_dataclass(val) and not isinstance(val, type):
        return {
            f.name: canonicalize_param(getattr(val, f.name))
            for f in sorted(dataclasses.fields(val), key=lambda x: x.name)
        }
    raise TypeError(f"Unsupported type for canonical param: {type(val).__name__}")


def hash_python_file(path: Path) -> str:
    """Hash a Python source file via docstring-stripped `ast.unparse(tree)` (decorators intact)."""
    tree = ast.parse(Path(path).read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        ):
            if len(node.body) == 1 and not isinstance(node, ast.Module):
                node.body[0] = ast.Pass()
            else:
                node.body.pop(0)
    return sha256_bytes(ast.unparse(tree).encode("utf-8"))


def _resolve_roots(
    fn: Callable[..., Any], project_roots: Sequence[Path]
) -> tuple[Path, list[Path]]:
    if (src := inspect.getsourcefile(fn)) is not None:
        raw_entry = Path(src)
    else:
        mod = sys.modules.get(getattr(fn, "__module__", ""))
        if not isinstance(mod_file := getattr(mod, "__file__", None), str):
            raise FileNotFoundError(f"Cannot locate source file for callable {fn!r}")
        raw_entry = Path(mod_file)
    if project_roots:
        return raw_entry, [Path(r).resolve() for r in project_roots]
    resolved, mod_name = raw_entry.resolve(), getattr(fn, "__module__", "")
    parts = [p for p in mod_name.split(".") if p] if mod_name and mod_name != "__main__" else []
    up = len(parts) if resolved.name == "__init__.py" else max(0, len(parts) - 1)
    root = resolved.parent
    for _ in range(up):
        root = root.parent
    return raw_entry, [root.resolve()]


def _check_no_symlink(path: Path, roots: Sequence[Path] = ()) -> None:
    if path.is_symlink():
        raise ValueError(f"Symlink not allowed in stage source/data: {path}")
    r_roots, cur = [r.resolve() for r in roots], path.parent
    while cur != cur.parent:
        if cur.is_symlink():
            raise ValueError(f"Symlink directory not allowed in stage source/data: {cur}")
        if any(cur == rr or cur.resolve() == rr for rr in r_roots):
            break
        cur = cur.parent


def _resolve_module(
    mod_name: str, roots: Sequence[Path], *, reject_symlinks: bool = False
) -> tuple[Path, bool] | None:
    if not (parts := [p for p in mod_name.split(".") if p]):
        return None
    for root in roots:
        for cand, is_pkg in (
            (root.joinpath(*parts).with_suffix(".py"), False),
            (root.joinpath(*parts) / "__init__.py", True),
        ):
            if cand.is_symlink() or cand.is_file():
                if reject_symlinks:
                    _check_no_symlink(cand, roots)
                return cand.resolve(), is_pkg
    return None


def _module_name_for_path(path: Path, roots: Sequence[Path]) -> tuple[str, bool] | None:
    resolved = path.resolve()
    for root in roots:
        try:
            parts = list(resolved.relative_to(root).parts)
        except ValueError:
            continue
        if parts and parts[-1] == "__init__.py":
            return ".".join(parts[:-1]), True
        if parts and parts[-1].endswith(".py"):
            return ".".join([*parts[:-1], parts[-1][:-3]]), False
    return None


def _walk_imports(
    entry_files: Sequence[Path], roots: Sequence[Path], *, reject_symlinks: bool = False
) -> list[Path]:
    visited, queue = set[Path](), list[Path]()
    for p in entry_files:
        if reject_symlinks:
            _check_no_symlink(p, roots)
        queue.append(p.resolve())

    def _enqueue(name: str) -> None:
        if (found := _resolve_module(name, roots, reject_symlinks=reject_symlinks)) is not None:
            if found[0] not in visited:
                queue.append(found[0])

    while queue:
        if (cur := queue.pop()) in visited or not cur.is_file():
            continue
        visited.add(cur)
        mod_info = _module_name_for_path(cur, roots)
        pkg = (
            (mod_info[0].split(".") if mod_info[1] else mod_info[0].split(".")[:-1])
            if mod_info else []
        )
        for node in ast.walk(ast.parse(cur.read_text(encoding="utf-8"), filename=str(cur))):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _enqueue(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    if (up := node.level - 1) > len(pkg):
                        continue
                    base = ".".join(pkg[: len(pkg) - up] + ([node.module] if node.module else []))
                else:
                    base = node.module or ""
                if not base:
                    continue
                _enqueue(base)
                for alias in node.names:
                    if alias.name == "*":
                        warnings.warn(
                            f"Wildcard import 'from {base} import *' in {cur}; "
                            "declare dynamic_modules if submodules are loaded indirectly",
                            UserWarning, stacklevel=3,
                        )
                    else:
                        _enqueue(f"{base}.{alias.name}")
    return sorted(visited, key=lambda p: p.as_posix())


def _resolve_dynamic(mod_name: str, roots: Sequence[Path], *, reject_symlinks: bool) -> Path:
    if found := _resolve_module(mod_name, roots, reject_symlinks=reject_symlinks):
        return found[0]
    spec = importlib.util.find_spec(mod_name)
    if spec is not None and spec.origin and spec.origin != "built-in":
        if reject_symlinks:
            _check_no_symlink(Path(spec.origin), roots)
        return Path(spec.origin).resolve()
    raise FileNotFoundError(f"Dynamic module {mod_name!r} could not be resolved")


def transitive_module_paths(
    fn: Callable[..., Any], project_roots: Sequence[Path] = (), *,
    dynamic_modules: Sequence[str] = (), include_ancestor_inits: bool = False,
    reject_symlinks: bool = False,
) -> list[Path]:
    raw_entry, roots = _resolve_roots(fn, project_roots)
    if reject_symlinks:
        _check_no_symlink(raw_entry, roots)
    entries = [raw_entry] + [
        _resolve_dynamic(m, roots, reject_symlinks=reject_symlinks) for m in dynamic_modules
    ]
    paths = _walk_imports(entries, roots, reject_symlinks=reject_symlinks)
    if include_ancestor_inits:
        inits: set[Path] = set()
        for p in paths:
            for root in roots:
                try:
                    rel = p.resolve().relative_to(root)
                except ValueError:
                    continue
                cur = root
                for part in rel.parts[:-1]:
                    cur = cur / part
                    init_p = cur / "__init__.py"
                    if init_p.is_symlink() or init_p.is_file():
                        if reject_symlinks:
                            _check_no_symlink(init_p, roots)
                        inits.add(init_p.resolve())
        if inits:
            paths = _walk_imports([*paths, *sorted(inits)], roots, reject_symlinks=reject_symlinks)
    return paths


def collect_stage_files(
    fn: Callable[..., Any], *, data_files: Sequence[str | Path] = (),
    dynamic_modules: Sequence[str] = (), project_roots: Sequence[Path] = (),
) -> tuple[list[Path], list[Path], list[Path]]:
    """Single source of truth for stage code & data files (hashing AND dirty bundling)."""
    _, roots = _resolve_roots(fn, project_roots)
    py_paths = transitive_module_paths(
        fn, roots, dynamic_modules=dynamic_modules,
        include_ancestor_inits=True, reject_symlinks=True,
    )
    data_out: set[Path] = set()
    for item in data_files:
        p = Path(item)
        if not p.is_absolute():
            for root in roots:
                if (cand := root / p).exists() or cand.is_symlink():
                    p = cand
                    break
        if not p.exists() and not p.is_symlink():
            raise FileNotFoundError(f"Declared data_file not found: {item}")
        _check_no_symlink(p, roots)
        if p.is_dir():
            for _, fp in walk_regular_files(p, prune_git=True):
                if ".git" not in fp.parts:
                    data_out.add(fp.resolve())
        elif ".git" not in p.parts:
            data_out.add(p.resolve())
    return py_paths, sorted(data_out, key=lambda x: x.as_posix()), roots


def _rel_label(path: Path, roots: Sequence[Path]) -> str:
    resolved = path.resolve()
    for root in roots:
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError:
            continue
    return resolved.as_posix()


def stage_code_digest(
    fn: Callable[..., Any], *, data_files: Sequence[str | Path] = (),
    dynamic_modules: Sequence[str] = (), project_roots: Sequence[Path] = (),
) -> tuple[str, dict[str, str]]:
    py_paths, data_paths, roots = collect_stage_files(
        fn, data_files=data_files, dynamic_modules=dynamic_modules, project_roots=project_roots
    )
    hashes = {_rel_label(p, roots): hash_python_file(p) for p in py_paths}
    for dp in data_paths:
        hashes.setdefault(_rel_label(dp, roots), sha256_file(dp))
    ordered = dict(sorted(hashes.items()))
    return sha256_bytes(canonical_json(ordered).encode("utf-8")), ordered


def compute_action_key(
    *, op: str, env_compat_key: str, stage_code_digest: str,
    semantic_params: Mapping[str, Any], input_digests: Mapping[str, str],
    model_digests: Mapping[str, str] | None = None, code_files: Mapping[str, str] | None = None,
) -> tuple[str, dict[str, Any]]:
    hashed: dict[str, Any] = {
        "op": op, "env_compat_key": env_compat_key, "stage_code_digest": stage_code_digest,
        "semantic_params": canonicalize_param(dict(semantic_params)),
        "input_digests": dict(sorted(input_digests.items())),
        "model_digests": dict(sorted((model_digests or {}).items())),
    }
    comps = dict(hashed)
    if code_files is not None:
        comps["code_files"] = dict(sorted(code_files.items()))
    return sha256_bytes(canonical_json(hashed).encode("utf-8")), comps


def explain_key_diff(old_c: Mapping[str, Any], new_c: Mapping[str, Any]) -> list[str]:
    diffs: list[str] = []
    for k in ("op", "env_compat_key"):
        if old_c.get(k) != new_c.get(k):
            diffs.append(f"{k} changed: {old_c.get(k)!r} -> {new_c.get(k)!r}")
    if old_c.get("stage_code_digest") != new_c.get("stage_code_digest"):
        old_f, new_f = old_c.get("code_files"), new_c.get("code_files")
        changed = (
            [p for p in sorted(set(old_f) | set(new_f)) if old_f.get(p) != new_f.get(p)]
            if isinstance(old_f, Mapping) and isinstance(new_f, Mapping) else []
        )
        msg = (
            f"stage_code_digest changed: {', '.join(changed)}"
            if changed else "stage_code_digest changed"
        )
        diffs.append(msg)
    for sec in ("semantic_params", "input_digests", "model_digests"):
        old_m, new_m = old_c.get(sec, {}), new_c.get(sec, {})
        if isinstance(old_m, Mapping) and isinstance(new_m, Mapping):
            for k in sorted(set(old_m) | set(new_m)):
                if old_m.get(k) != new_m.get(k):
                    diffs.append(f"{sec}.{k} changed: {old_m.get(k)!r} -> {new_m.get(k)!r}")
        elif old_m != new_m:
            diffs.append(f"{sec} changed")
    return diffs


def _check_init_logic(init_path: Path, max_lines: int) -> str | None:
    try:
        text = init_path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(init_path))
    except (OSError, SyntaxError):
        return None
    defs = [
        n.name for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    if defs:
        return f"defines {', '.join(defs[:3])}"
    doc_span: tuple[int, int] | None = None
    if (
        tree.body
        and isinstance(tree.body[0], ast.Expr)
        and isinstance(tree.body[0].value, ast.Constant)
        and isinstance(tree.body[0].value.value, str)
    ):
        doc_span = (tree.body[0].lineno, tree.body[0].end_lineno or tree.body[0].lineno)
    exec_lines = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        if doc_span is not None and doc_span[0] <= idx <= doc_span[1]:
            continue
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            exec_lines += 1
    if exec_lines > max_lines:
        return f"{exec_lines} executable lines (> {max_lines})"
    return None


def check_ancestor_inits(
    module_stages: Mapping[str, Sequence[str]], *, max_lines: int = 15
) -> list[str]:
    init_to_stages: dict[Path, list[str]] = {}
    for mod, stages in module_stages.items():
        if not stages:
            continue
        p = Path(mod)
        if not p.is_file():
            continue
        cur = p.resolve().parent
        while (init_p := cur / "__init__.py").is_file():
            names = init_to_stages.setdefault(init_p.resolve(), [])
            for s in stages:
                if s not in names:
                    names.append(s)
            if cur.parent == cur:
                break
            cur = cur.parent
    out: list[str] = []
    for init_p in sorted(init_to_stages, key=lambda x: x.as_posix()):
        if (reason := _check_init_logic(init_p, max_lines)) is not None:
            stages_s = ", ".join(init_to_stages[init_p])
            out.append(
                f"{init_p.as_posix()}: ancestor __init__.py has substantial executable logic "
                f"({reason}) shared by @stage(s) ({stages_s}); edits invalidate every stage in "
                "the package"
            )
    return out


def check_stage_layout(
    module_stages: Mapping[str, Sequence[str]], module_workflows: Mapping[str, Sequence[str]]
) -> list[str]:
    out: list[str] = []
    for mod in sorted(set(module_stages) | set(module_workflows)):
        stages, workflows = list(module_stages.get(mod, ())), list(module_workflows.get(mod, ()))
        if stages and workflows:
            out.append(
                f"{mod}: @workflow ({', '.join(workflows)}) shares a file with @stage "
                f"({', '.join(stages)}); move @workflow to a separate conductor module"
            )
        if len(stages) > 1:
            out.append(
                f"{mod}: multiple @stage functions share one file ({', '.join(stages)}); "
                "editing one will invalidate AST hashes of all co-located stages"
            )
    out.extend(check_ancestor_inits(module_stages))
    return out
