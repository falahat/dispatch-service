"""Bounded Git overlays for working trees and immutable commits."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tarfile
import tomllib
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

from .config import env_lockfiles, validate_git_revision
from .gcs import GcsCasClient
from .hashing import collect_data_files
from .io import check_manifest_relpath, walk_regular_files
from .store import _entry_target, _unlink_force, safe_link_or_copy, safe_rmtree
from .types import ArtifactRef, BundleLimitError, DirtyTreeError, IntegrityError

_TAR_MT = "application/x-tar"
_WIN_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:")
_DEFAULT_MAX_OVERLAY_BYTES = 256 * 1024 * 1024
_ALWAYS_INCLUDE_ROOT_FILES: frozenset[str] = frozenset({"models.lock.json", "platform.toml"})
_Delta = tuple[Sequence[str], Sequence[str]]


def resolve_git_toplevel(path: Path) -> Path:
    """Resolve `path` to its git worktree toplevel when inside a git repo, else `path.resolve()`."""
    resolved = Path(path).resolve()
    probe_dir = resolved if resolved.is_dir() else resolved.parent
    try:
        proc = subprocess.run(
            ["git", "-C", str(probe_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return resolved
    if proc.returncode == 0 and (top := proc.stdout.strip()):
        return Path(top).resolve()
    return resolved


def _is_bytecode(path: str) -> bool:
    return "__pycache__" in path.split("/") or path.endswith(".pyc")


def _matches_code_roots(rel_posix: str, code_roots: Sequence[str]) -> bool:
    if _is_bytecode(rel_posix):
        return False
    if rel_posix in _ALWAYS_INCLUDE_ROOT_FILES:
        return True
    if not code_roots:
        return True
    return any(
        (norm := r.replace("\\", "/").strip("/"))
        and (norm == "." or rel_posix == norm or rel_posix.startswith(f"{norm}/"))
        for r in code_roots
    )


def _is_link_or_junction(path: Path) -> bool:
    is_junc = getattr(path, "is_junction", None)
    return path.is_symlink() or (callable(is_junc) and bool(is_junc()))


def _assert_no_symlink_inside(path: Path, root: Path) -> None:
    resolved_root, cur = root.resolve(), path
    while True:
        if _is_link_or_junction(cur):
            raise ValueError(f"Symlink/junction not allowed in dirty bundle: {cur}")
        if cur == resolved_root or cur.resolve() == resolved_root:
            break
        if cur.parent == cur:
            raise ValueError(f"Path escapes repo root {resolved_root}: {path}")
        cur = cur.parent
    if not path.resolve().is_relative_to(resolved_root):
        raise ValueError(f"Path escapes repo root {resolved_root}: {path}")


def _git(root: Path, *args: str) -> bytes:
    return subprocess.check_output(
        ["git", "--no-replace-objects", "--literal-pathspecs", "-C", str(root), *args],
        stderr=subprocess.PIPE,
    )


def _git_diff(root: Path, revision: str) -> tuple[set[str], set[str]]:
    # Renames are a deletion and an addition, even across code root boundaries.
    raw = _git(root, "diff", "--name-status", "--no-renames", "-z", revision, "--")
    fields = iter(raw.decode("utf-8").split("\0")[:-1])
    modified, deleted = set[str](), set[str]()
    for status, path in zip(fields, fields, strict=True):
        (deleted if status == "D" else modified).add(check_manifest_relpath(path))
    return modified, deleted


def _git_dirty_paths(
    repo_root: Path, *, respect_gitignore: bool, base_revision: str = ""
) -> tuple[list[str], list[str]]:
    """Return `(modified_or_untracked_rel_paths, deleted_rel_paths)` via NUL-delimited git."""
    root = resolve_git_toplevel(repo_root)
    if base_revision:
        rev = validate_git_revision(base_revision)
        probe = subprocess.run(
            ["git", "-C", str(root), "cat-file", "-e", f"{rev}^{{commit}}"],
            capture_output=True, check=False,
        )
        if probe.returncode != 0:
            raise RuntimeError(
                f"Base image_revision {rev!r} not found in git history of {root}; "
                "fetch the commit or update env.lock.json before running dirty push."
            )
        modified, deleted = _git_diff(root, rev)
        flags = ["--exclude-standard"] if respect_gitignore else []
        untracked = _git(root, "ls-files", "--others", "--full-name", "-z", *flags)
        modified.update(untracked.decode("utf-8").split("\0")[:-1])
        return sorted(modified), sorted(deleted - modified)
    cmd = ["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"]
    if not respect_gitignore:
        cmd.append("--ignored=matching")
    proc = subprocess.run(cmd, capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git status failed in {root}: {proc.stderr.decode('utf-8', errors='replace')}"
        )
    tokens = proc.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    modified, deleted, idx = set[str](), set[str](), 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if len(entry) < 4:
            continue
        x, y, raw_path = entry[0], entry[1], entry[3:].replace("\\", "/")
        if x in ("R", "C") or y in ("R", "C"):
            old_path = tokens[idx].replace("\\", "/") if idx < len(tokens) else ""
            idx += 1
            if "R" in (x, y) and old_path:
                deleted.add(old_path)
            (deleted if y == "D" else modified).add(raw_path)
        elif x == "D" or y == "D":
            deleted.add(raw_path)
        else:
            modified.add(raw_path)
    return sorted(modified), sorted(deleted - modified)


def _committed_envs(root: Path, revision: str) -> dict[str, dict[str, Any]]:
    if not _git(root, "ls-tree", revision, "--", "platform.toml"):
        return {}
    raw = _git(root, "cat-file", "blob", f"{revision}:platform.toml")
    return dict(tomllib.loads(raw.decode()).get("envs", {}))


def _lock_inputs(root: Path, revision: str) -> dict[str, Any]:
    # Publishing an image changes its own pin after the source commit is baked.
    # Keep every dependency and compatibility field in the comparison.
    raw = _git(root, "cat-file", "blob", f"{revision}:env.lock.json")
    lock: dict[str, Any] = json.loads(raw)
    for env in lock["envs"].values():
        for key in ("image_revision", "image_digest", "image_ref", "updated_ts"):
            env.pop(key, None)
    return lock


def _commit_delta(root: Path, base: str, head: str) -> _Delta | None:
    try:
        _git(root, "merge-base", "--is-ancestor", base, head)
    except subprocess.CalledProcessError as exc:
        raise DirtyTreeError("Cannot establish image ancestry") from exc
    modified, deleted = _git_diff(root, f"{base}..{head}")
    protected = {"worker/Containerfile.work"}
    changed = modified | deleted
    envs = _committed_envs(root, head)
    if "platform.toml" in changed and envs != _committed_envs(root, base):
        return None
    if "env.lock.json" in changed:
        try:
            if _lock_inputs(root, base) != _lock_inputs(root, head):
                return None
        except (subprocess.CalledProcessError, ValueError, KeyError, TypeError, AttributeError):
            return None
    for env in envs.values():
        protected.update(env_lockfiles(env.get("lockfiles", ())))
    if any(
        p in protected or p.endswith(".lock") or Path(p).name == "pyproject.toml"
        for p in changed
    ):
        return None
    return tuple(sorted(modified)), tuple(sorted(deleted))


_cached_delta = lru_cache(_commit_delta)


@lru_cache
def _tree(root: Path, head: str) -> dict[str, bytes]:
    entries = _git(root, "ls-tree", "-rlz", head).split(b"\0")[:-1]
    return {name.decode(): meta for meta, name in (e.split(b"\t", 1) for e in entries)}


def committed_files(root: Path, head: str) -> dict[str, bytes]:
    if len(head) not in (40, 64):
        head = _git(root, "rev-parse", "--verify", f"{head}^{{commit}}").decode().strip()
    return _tree(root, head)


def committed_paths(
    root: Path, base: str, head: str, lockfiles: Sequence[str] = (),
    config_sources: Sequence[Path] = (),
) -> _Delta | None:
    # An external config can be used at the exact image revision, but Git
    # cannot prove it stayed unchanged across a committed overlay.
    if any(not path.is_relative_to(root) for path in config_sources):
        return None
    if not validate_git_revision(base) or not validate_git_revision(head):
        return None
    # Cache only full Git object IDs. Abbreviations can become ambiguous after a fetch.
    full_ids = len(base) == len(head) and len(head) in (40, 64)
    lookup = _cached_delta if full_ids else _commit_delta
    try:
        delta = lookup(root, base, head)
    except DirtyTreeError:
        return None
    if delta is None:
        return None
    sources = {path.relative_to(root).as_posix() for path in config_sources}
    pins = set(env_lockfiles(lockfiles))
    if not (sources | pins).issubset(committed_files(root, head)):
        return None
    # Standard configs are checked by content. Explicit pins always protect the whole file.
    pins.update(sources - {"platform.toml", "env.lock.json"})
    return None if any(pins.intersection(paths) for paths in delta) else delta


def verify_committed_data(
    root: Path, head: str, paths: set[str | Path], code_roots: Sequence[str] = (),
) -> None:
    """Require the same declared data bytes in the checkout and the committed overlay."""
    for path in collect_data_files(tuple(paths), [root]):
        name = path.relative_to(root).as_posix()
        if name not in committed_files(root, head) or not _matches_code_roots(name, code_roots):
            raise IntegrityError(f"Missing committed data in code roots: {name}")
        oid, _, mode = _blob(root, head, name)
        actual = _git(root, "hash-object", "--no-filters", "--", name).decode().strip()
        if actual != oid or bool(mode & 0o111) != bool(path.stat().st_mode & 0o111):
            raise IntegrityError(f"Checkout differs from committed data: {name}")


def _blob(root: Path, head: str, path: str) -> tuple[str, int, int]:
    mode, kind, oid, size = committed_files(root, head)[path].split()
    if mode not in (b"100644", b"100755") or kind != b"blob":
        raise IntegrityError(f"Expected a regular Git blob for {path!r}")
    return oid.decode("ascii"), int(size), int(mode, 8) & 0o777


def pack_git_dirty_bundle(
    repo_root: Path,
    *,
    cas_client: GcsCasClient,
    code_roots: Sequence[str] = (),
    respect_gitignore: bool = True,
    max_dirty_bundle_mb: int = 25,
    base_revision: str = "",
    committed_head: str = "",
    lockfiles: Sequence[str] = (), config_sources: Sequence[Path] = (),
) -> tuple[ArtifactRef | None, tuple[str, ...]]:
    """Pack a pinned commit delta, or the dirty worktree when no commit is supplied."""
    root = resolve_git_toplevel(repo_root)
    if committed_head:
        delta = committed_paths(root, base_revision, committed_head, lockfiles, config_sources)
        if delta is None:
            raise IntegrityError("Ineligible committed overlay")
        raw_mod, raw_del = delta
    else:
        raw_mod, raw_del = _git_dirty_paths(
            root, respect_gitignore=respect_gitignore, base_revision=base_revision
        )
    files: list[tuple[str, Path | str, int, int]] = []
    deleted = tuple(
        check_manifest_relpath(rel)
        for rel in raw_del
        if ".git" not in rel.split("/") and _matches_code_roots(rel, code_roots)
    )
    for rel in raw_mod:
        if ".git" in rel.split("/") or not _matches_code_roots(rel, code_roots):
            continue
        checked = check_manifest_relpath(rel)
        if committed_head:
            files.append((checked, *_blob(root, committed_head, checked)))
            continue
        target = _entry_target(root, checked)
        _assert_no_symlink_inside(target, root)
        if not target.exists():
            raise FileNotFoundError(
                f"Git reported modified/untracked path missing on disk: {target}"
            )
        if target.is_dir():
            continue
        if not target.is_file():
            raise ValueError(f"Non-regular file not allowed in dirty bundle: {target}")
        stat = target.stat()
        files.append((checked, target, stat.st_size, 0o755 if stat.st_mode & 0o111 else 0o644))

    total = sum(size for _, _, size, _ in files)
    if total > max_dirty_bundle_mb * 1024 * 1024:
        raise BundleLimitError(
            f"Dirty code bundle is {total / (1024 * 1024):.2f} MiB, "
            f"exceeding max_dirty_bundle_mb={max_dirty_bundle_mb} MiB"
        )
    # Even an empty committed delta must reach a verifying worker (versioned RunSpec).
    if not files and (deleted or not committed_head):
        return None, deleted

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for rel, fp, size, mode in files:
            info = tarfile.TarInfo(name=rel)
            info.size, info.mode = size, mode
            with fp.open("rb") if isinstance(fp, Path) else io.BytesIO(
                _git(root, "cat-file", "blob", fp)
            ) as fh:
                tf.addfile(info, fileobj=fh)
    return cas_client.put_bytes(buf.getvalue(), media_type=_TAR_MT), deleted


def _assert_safe_tar_relpath(name: str, *, is_dir: bool) -> str:
    cleaned = name[:-1] if (is_dir and name.endswith("/")) else name
    if _WIN_DRIVE_PREFIX_RE.match(cleaned):
        raise IntegrityError(f"Drive-prefixed path not allowed in dirty bundle: {name!r}")
    try:
        return check_manifest_relpath(cleaned)
    except ValueError as exc:
        raise IntegrityError(f"Unsafe path in dirty bundle: {name!r}") from exc


def extract_dirty_overlay(
    app_src: Path,
    overlay_dir: Path,
    *,
    bundle_bytes: bytes | None = None,
    deleted_paths: Sequence[str] = (),
    max_extract_bytes: int = _DEFAULT_MAX_OVERLAY_BYTES,
) -> Path:
    """Create isolated `overlay_dir` from `app_src` + dirty tarball without mutating `app_src`."""
    src_root, dst_root = Path(app_src).resolve(), Path(overlay_dir).resolve()
    if (
        dst_root == src_root
        or dst_root.is_relative_to(src_root)
        or src_root.is_relative_to(dst_root)
    ):
        raise ValueError(
            f"overlay_dir ({dst_root}) must not equal or overlap app_src ({src_root})"
        )
    safe_rmtree(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)

    deleted = {_assert_safe_tar_relpath(rel, is_dir=False) for rel in deleted_paths}
    for rel, fp in walk_regular_files(src_root, prune_git=True):
        if rel not in deleted and not _is_bytecode(rel):
            safe_link_or_copy(fp, _entry_target(dst_root, rel))

    if bundle_bytes is None:
        return dst_root

    total_written = 0
    with tarfile.open(fileobj=io.BytesIO(bundle_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise IntegrityError(f"Link entry not allowed in dirty bundle: {member.name!r}")
            if not (member.isfile() or member.isdir()):
                raise IntegrityError(f"Special file not allowed in dirty bundle: {member.name!r}")
            rel = _assert_safe_tar_relpath(member.name, is_dir=member.isdir())
            if _is_bytecode(rel):
                raise IntegrityError("Compiled Python caches cannot be overlaid")
            target = _entry_target(dst_root, rel)
            cur = target.parent
            while cur != dst_root and cur != cur.parent:
                if _is_link_or_junction(cur):
                    raise IntegrityError(f"Symlink/junction parent in overlay: {cur}")
                cur = cur.parent
            if member.isdir():
                if target.is_file() or target.is_symlink():
                    _unlink_force(target)
                target.mkdir(parents=True, exist_ok=True)
                continue
            if member.size < 0 or total_written + member.size > max_extract_bytes:
                raise BundleLimitError(
                    f"Dirty bundle exceeds extraction limit ({max_extract_bytes} bytes)"
                )
            if (extracted := tf.extractfile(member)) is None:
                raise IntegrityError(f"Unreadable tar member: {member.name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            # Break any hardlink back to `app_src` BEFORE writing dirty bytes.
            if target.is_dir() and not target.is_symlink():
                safe_rmtree(target)
            else:
                _unlink_force(target)
            with extracted, target.open("wb") as out_fh:
                while chunk := extracted.read(1 << 20):
                    total_written += len(chunk)
                    if total_written > max_extract_bytes:
                        raise BundleLimitError(
                            f"Dirty bundle stream exceeded limit ({max_extract_bytes} bytes)"
                        )
                    out_fh.write(chunk)
            os.chmod(target, 0o755 if member.mode & 0o111 else 0o644)
    return dst_root
