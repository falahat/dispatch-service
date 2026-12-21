"""Version-independent AST hashing, canonical parameter encoding, ActionKey, and diffing.

Uses `ast.unparse(strip_docstrings(tree))` rather than `ast.dump()` so hashes remain
stable across Python 3.11–3.14 while keeping decorators intact (no AST decorator stripping).
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import importlib.util
import inspect
import json
import math
import os
import re
import sys
import warnings
from collections.abc import Callable, Mapping, Sequence
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any

_NON_OP_CHAR_RE = re.compile(r"[^a-z0-9_]+")
_OP_VALID_RE = re.compile(r"^[a-z0-9_]{1,64}$")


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
    """Normalize `(module, qualname)` to a wire-valid `op` matching `^[a-z0-9_]{1,64}$`."""
    mod_clean = module.replace(".", "__").strip("_")
    qual_clean = qualname.replace("<locals>.", "").replace(".", "__").strip("_")
    combined = f"{mod_clean}__{qual_clean}" if mod_clean else qual_clean
    lowered = _NON_OP_CHAR_RE.sub("_", combined.lower()).strip("_")
    if not lowered:
        lowered = "op"
    if len(lowered) <= 64 and _OP_VALID_RE.match(lowered):
        return lowered
    suffix = hashlib.sha256(f"{module}:{qualname}".encode()).hexdigest()[:8]
    prefix = lowered[:55].rstrip("_") or "op"
    return f"{prefix}_{suffix}"


def canonicalize_param(val: Any) -> Any:
    """Encode semantic parameters into wire-safe, cross-platform canonical JSON values.

    Floats become canonical exact strings (`-0.0 -> "0.0"`) and non-finite values fail closed.
    """
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise ValueError(f"Non-finite float not allowed in canonical params: {val!r}")
        if val == 0.0:
            return "0.0"
        return str(val)
    if isinstance(val, Decimal):
        if val.is_nan() or val.is_infinite():
            raise ValueError(f"Non-finite Decimal not allowed in canonical params: {val!r}")
        if val == 0:
            return "0.0"
        return format(val.normalize(), "f")
    if isinstance(val, Enum):
        return canonicalize_param(val.value)
    if isinstance(val, Path):
        return val.as_posix()
    if isinstance(val, (list, tuple)):
        return [canonicalize_param(v) for v in val]
    if isinstance(val, (set, frozenset)):
        items = [canonicalize_param(v) for v in val]
        return sorted(items, key=canonical_json)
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


def _strip_docstrings(tree: ast.AST) -> ast.AST:
    """Remove leading docstring literals from module/class/function bodies in place."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                if len(node.body) == 1 and not isinstance(node, ast.Module):
                    node.body[0] = ast.Pass()
                else:
                    node.body.pop(0)
    return tree


def hash_python_file(path: Path) -> str:
    """Hash a Python source file via docstring-stripped `ast.unparse(tree)`."""
    source = Path(path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    _strip_docstrings(tree)
    canonical_src = ast.unparse(tree)
    return sha256_bytes(canonical_src.encode("utf-8"))


def _infer_project_roots(fn: Callable[..., Any], entry_file: Path) -> list[Path]:
    mod_name = getattr(fn, "__module__", "")
    parts = [p for p in mod_name.split(".") if p] if mod_name and mod_name != "__main__" else []
    is_pkg = entry_file.name == "__init__.py"
    up = len(parts) if is_pkg else max(0, len(parts) - 1)
    root = entry_file.parent
    for _ in range(up):
        root = root.parent
    return [root.resolve()]


def _check_no_symlink(path: Path, roots: Sequence[Path] = ()) -> None:
    """Reject symlinks on `path` itself and any intermediate directory under `roots`."""
    if path.is_symlink():
        raise ValueError(f"Symlink not allowed in stage source/data: {path}")
    resolved_roots = [r.resolve() for r in roots]
    cur = path.parent
    while cur != cur.parent:
        if cur.is_symlink():
            raise ValueError(f"Symlink directory not allowed in stage source/data: {cur}")
        if any(cur == rr or cur.resolve() == rr for rr in resolved_roots):
            break
        cur = cur.parent


def _resolve_module_in_roots(
    mod_name: str,
    roots: Sequence[Path],
    *,
    reject_symlinks: bool = False,
) -> tuple[Path, bool] | None:
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return None
    for root in roots:
        py_file = root.joinpath(*parts).with_suffix(".py")
        if py_file.is_symlink() or py_file.is_file():
            if reject_symlinks:
                _check_no_symlink(py_file, roots)
            return py_file.resolve(), False
        init_file = root.joinpath(*parts) / "__init__.py"
        if init_file.is_symlink() or init_file.is_file():
            if reject_symlinks:
                _check_no_symlink(init_file, roots)
            return init_file.resolve(), True
    return None


def _module_name_for_path(path: Path, roots: Sequence[Path]) -> tuple[str, bool] | None:
    resolved = path.resolve()
    for root in roots:
        try:
            rel = resolved.relative_to(root)
        except ValueError:
            continue
        parts = list(rel.parts)
        if not parts:
            continue
        if parts[-1] == "__init__.py":
            return ".".join(parts[:-1]), True
        if parts[-1].endswith(".py"):
            parts[-1] = parts[-1][:-3]
            return ".".join(parts), False
    return None


def _walk_imports_from_files(
    entry_files: Sequence[Path],
    roots: Sequence[Path],
    *,
    reject_symlinks: bool = False,
) -> list[Path]:
    visited: set[Path] = set()
    queue: list[Path] = []
    for p in entry_files:
        if reject_symlinks:
            _check_no_symlink(p, roots)
        queue.append(p.resolve())

    while queue:
        cur = queue.pop()
        if cur in visited or not cur.is_file():
            continue
        visited.add(cur)

        mod_info = _module_name_for_path(cur, roots)
        if mod_info is not None:
            cur_mod, is_pkg = mod_info
            cur_pkg_parts = cur_mod.split(".") if is_pkg else cur_mod.split(".")[:-1]
        else:
            cur_pkg_parts = []

        tree = ast.parse(cur.read_text(encoding="utf-8"), filename=str(cur))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found = _resolve_module_in_roots(
                        alias.name, roots, reject_symlinks=reject_symlinks
                    )
                    if found is not None and found[0] not in visited:
                        queue.append(found[0])
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    up = node.level - 1
                    if up > len(cur_pkg_parts):
                        continue
                    base_parts = cur_pkg_parts[: len(cur_pkg_parts) - up]
                    mod_base = ".".join(base_parts + ([node.module] if node.module else []))
                else:
                    mod_base = node.module or ""
                if not mod_base:
                    continue
                base_found = _resolve_module_in_roots(
                    mod_base, roots, reject_symlinks=reject_symlinks
                )
                if base_found is not None and base_found[0] not in visited:
                    queue.append(base_found[0])
                for alias in node.names:
                    if alias.name == "*":
                        warnings.warn(
                            f"Wildcard import 'from {mod_base} import *' in {cur}; "
                            "declare dynamic_modules if submodules are loaded indirectly",
                            UserWarning,
                            stacklevel=3,
                        )
                        continue
                    sub_found = _resolve_module_in_roots(
                        f"{mod_base}.{alias.name}", roots, reject_symlinks=reject_symlinks
                    )
                    if sub_found is not None and sub_found[0] not in visited:
                        queue.append(sub_found[0])

    return sorted(visited, key=lambda p: p.as_posix())


def _source_file_for_fn(fn: Callable[..., Any], *, resolve: bool = True) -> Path:
    src = inspect.getsourcefile(fn)
    if src is not None:
        return Path(src).resolve() if resolve else Path(src)
    mod_name = getattr(fn, "__module__", "")
    mod = sys.modules.get(mod_name)
    mod_file = getattr(mod, "__file__", None) if mod is not None else None
    if isinstance(mod_file, str):
        return Path(mod_file).resolve() if resolve else Path(mod_file)
    raise FileNotFoundError(f"Cannot locate source file for callable {fn!r}")


def _ancestor_init_files(
    py_paths: Sequence[Path],
    roots: Sequence[Path],
    *,
    reject_symlinks: bool = False,
) -> list[Path]:
    """Collect ancestor `__init__.py` files for `py_paths` strictly under `roots`."""
    inits: set[Path] = set()
    for p in py_paths:
        resolved = p.resolve()
        for root in roots:
            try:
                rel = resolved.relative_to(root)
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
    return sorted(inits, key=lambda x: x.as_posix())


def transitive_module_paths(
    fn: Callable[..., Any],
    project_roots: Sequence[Path] = (),
    *,
    dynamic_modules: Sequence[str] = (),
    include_ancestor_inits: bool = False,
    reject_symlinks: bool = False,
) -> list[Path]:
    """Return sorted local `.py` files transitively imported by `fn` under `project_roots`."""
    raw_entry = _source_file_for_fn(fn, resolve=False)
    roots = (
        [Path(r).resolve() for r in project_roots]
        if project_roots
        else _infer_project_roots(fn, raw_entry.resolve())
    )
    if reject_symlinks:
        _check_no_symlink(raw_entry, roots)
    entries = [raw_entry] + [
        _resolve_dynamic_module(m, roots, reject_symlinks=reject_symlinks)
        for m in dynamic_modules
    ]
    paths = _walk_imports_from_files(entries, roots, reject_symlinks=reject_symlinks)
    if include_ancestor_inits:
        ancestors = _ancestor_init_files(paths, roots, reject_symlinks=reject_symlinks)
        if ancestors:
            paths = _walk_imports_from_files(
                [*paths, *ancestors], roots, reject_symlinks=reject_symlinks
            )
    return paths


def _rel_label(path: Path, roots: Sequence[Path]) -> str:
    resolved = path.resolve()
    for root in roots:
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError:
            continue
    return resolved.as_posix()


def _resolve_dynamic_module(
    mod_name: str,
    roots: Sequence[Path],
    *,
    reject_symlinks: bool = False,
) -> Path:
    found = _resolve_module_in_roots(mod_name, roots, reject_symlinks=reject_symlinks)
    if found is not None:
        return found[0]
    spec = importlib.util.find_spec(mod_name)
    if spec is not None and spec.origin and spec.origin != "built-in":
        origin_p = Path(spec.origin)
        if reject_symlinks:
            _check_no_symlink(origin_p, roots)
        return origin_p.resolve()
    raise FileNotFoundError(f"Dynamic module {mod_name!r} could not be resolved")


def _collect_data_files(
    data_files: Sequence[str | Path], roots: Sequence[Path]
) -> list[Path]:
    out: list[Path] = []
    for item in data_files:
        p = Path(item)
        if not p.is_absolute():
            for root in roots:
                cand = root / p
                if cand.exists():
                    p = cand
                    break
        if not p.exists():
            raise FileNotFoundError(f"Declared data_file not found: {item}")
        if p.is_symlink():
            raise ValueError(f"Symlink not allowed in data_files: {p}")
        if p.is_dir():
            for dirpath, _dirnames, filenames in os.walk(p):
                for fname in sorted(filenames):
                    fp = Path(dirpath) / fname
                    if fp.is_symlink():
                        raise ValueError(f"Symlink not allowed in data_files dir: {fp}")
                    out.append(fp.resolve())
        else:
            out.append(p.resolve())
    return sorted(set(out), key=lambda x: x.as_posix())


def stage_code_digest(
    fn: Callable[..., Any],
    *,
    data_files: Sequence[str | Path] = (),
    dynamic_modules: Sequence[str] = (),
    project_roots: Sequence[Path] = (),
) -> tuple[str, dict[str, str]]:
    """Compute `(combined_sha256, {relpath: file_sha256})` for a stage function."""
    entry = _source_file_for_fn(fn)
    roots = [Path(r).resolve() for r in project_roots] if project_roots else _infer_project_roots(
        fn, entry
    )
    entries = [entry] + [_resolve_dynamic_module(m, roots) for m in dynamic_modules]
    py_paths = _walk_imports_from_files(entries, roots)

    file_hashes: dict[str, str] = {}
    for py_path in py_paths:
        file_hashes[_rel_label(py_path, roots)] = hash_python_file(py_path)
    for data_path in _collect_data_files(data_files, roots):
        file_hashes[_rel_label(data_path, roots)] = sha256_file(data_path)

    sorted_hashes = dict(sorted(file_hashes.items()))
    combined = sha256_bytes(canonical_json(sorted_hashes).encode("utf-8"))
    return combined, sorted_hashes


def compute_action_key(
    *,
    op: str,
    env_compat_key: str,
    stage_code_digest: str,
    semantic_params: Mapping[str, Any],
    input_digests: Mapping[str, str],
    model_digests: Mapping[str, str] | None = None,
    code_files: Mapping[str, str] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Compute canonical `ActionKey` and return `(action_key, explainable_components)`."""
    hashed_components: dict[str, Any] = {
        "op": op,
        "env_compat_key": env_compat_key,
        "stage_code_digest": stage_code_digest,
        "semantic_params": canonicalize_param(dict(semantic_params)),
        "input_digests": dict(sorted(input_digests.items())),
        "model_digests": dict(sorted((model_digests or {}).items())),
    }
    action_key = sha256_bytes(canonical_json(hashed_components).encode("utf-8"))
    components = dict(hashed_components)
    if code_files is not None:
        components["code_files"] = dict(sorted(code_files.items()))
    return action_key, components


def explain_key_diff(
    old_components: Mapping[str, Any],
    new_components: Mapping[str, Any],
) -> list[str]:
    """Return human-readable explanations of every key component that differs."""
    diffs: list[str] = []

    for scalar in ("op", "env_compat_key"):
        old_v = old_components.get(scalar)
        new_v = new_components.get(scalar)
        if old_v != new_v:
            diffs.append(f"{scalar} changed: {old_v!r} -> {new_v!r}")

    if old_components.get("stage_code_digest") != new_components.get("stage_code_digest"):
        old_files = old_components.get("code_files")
        new_files = new_components.get("code_files")
        if isinstance(old_files, Mapping) and isinstance(new_files, Mapping):
            all_paths = sorted(set(old_files.keys()) | set(new_files.keys()))
            changed = [p for p in all_paths if old_files.get(p) != new_files.get(p)]
            if changed:
                diffs.append(f"stage_code_digest changed: {', '.join(changed)}")
            else:
                diffs.append("stage_code_digest changed")
        else:
            diffs.append(
                f"stage_code_digest changed: {old_components.get('stage_code_digest')!r} -> "
                f"{new_components.get('stage_code_digest')!r}"
            )

    for section in ("semantic_params", "input_digests", "model_digests"):
        old_map = old_components.get(section, {})
        new_map = new_components.get(section, {})
        if not isinstance(old_map, Mapping) or not isinstance(new_map, Mapping):
            if old_map != new_map:
                diffs.append(f"{section} changed")
            continue
        for key in sorted(set(old_map.keys()) | set(new_map.keys())):
            if old_map.get(key) != new_map.get(key):
                diffs.append(
                    f"{section}.{key} changed: {old_map.get(key)!r} -> {new_map.get(key)!r}"
                )

    return diffs


def check_stage_layout(
    module_stages: Mapping[str, Sequence[str]],
    module_workflows: Mapping[str, Sequence[str]],
) -> list[str]:
    """Lint for file-layout patterns that cause unnecessary file-level AST invalidation."""
    lint_warnings: list[str] = []
    all_modules = sorted(set(module_stages.keys()) | set(module_workflows.keys()))
    for mod in all_modules:
        stages = list(module_stages.get(mod, ()))
        workflows = list(module_workflows.get(mod, ()))
        if stages and workflows:
            lint_warnings.append(
                f"{mod}: @workflow ({', '.join(workflows)}) shares a file with @stage "
                f"({', '.join(stages)}); move @workflow to a separate conductor module"
            )
        if len(stages) > 1:
            lint_warnings.append(
                f"{mod}: multiple @stage functions share one file ({', '.join(stages)}); "
                "editing one will invalidate AST hashes of all co-located stages"
            )
    return lint_warnings
