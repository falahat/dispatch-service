"""Bounded git dirty-bundle packing and hardened isolated container overlay extraction."""

from __future__ import annotations

import io
import os
import re
import subprocess
import tarfile
from collections.abc import Sequence
from pathlib import Path

from .config import validate_git_revision
from .gcs import GcsCasClient
from .io import check_manifest_relpath, walk_regular_files
from .store import _entry_target, _unlink_force, safe_link_or_copy, safe_rmtree
from .types import ArtifactRef, BundleLimitError, IntegrityError

_TAR_MT = "application/x-tar"
_WIN_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:")
_DEFAULT_MAX_OVERLAY_BYTES = 256 * 1024 * 1024
_ALWAYS_INCLUDE_ROOT_FILES: frozenset[str] = frozenset({"models.lock.json", "platform.toml"})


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


def _matches_code_roots(rel_posix: str, code_roots: Sequence[str]) -> bool:
    if rel_posix in _ALWAYS_INCLUDE_ROOT_FILES:
        return True
    if not code_roots:
        return True
    return any(
        (norm := r.replace("\\", "/").strip("/"))
        and (rel_posix == norm or rel_posix.startswith(f"{norm}/"))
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


def _git_diff_against_base(
    repo_root: Path, base_revision: str, *, respect_gitignore: bool
) -> tuple[list[str], list[str]]:
    diff_p = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--name-status", "-z", base_revision, "--"],
        capture_output=True, check=False,
    )
    if diff_p.returncode != 0:
        raise RuntimeError(
            f"git diff against {base_revision!r} failed: "
            f"{diff_p.stderr.decode('utf-8', errors='replace')}"
        )
    tokens = diff_p.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    modified, deleted, idx = set[str](), set[str](), 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if not status:
            continue
        code = status[0]
        if code in ("R", "C"):
            if idx + 1 >= len(tokens):
                break
            old_p, new_p = tokens[idx].replace("\\", "/"), tokens[idx + 1].replace("\\", "/")
            idx += 2
            if code == "R" and old_p:
                deleted.add(old_p)
            if new_p:
                modified.add(new_p)
        else:
            if idx >= len(tokens):
                break
            p = tokens[idx].replace("\\", "/")
            idx += 1
            if p:
                (deleted if code == "D" else modified).add(p)

    u_cmd = ["git", "-C", str(repo_root), "ls-files", "--others", "--full-name", "-z"]
    if respect_gitignore:
        u_cmd.append("--exclude-standard")
    u_p = subprocess.run(u_cmd, capture_output=True, check=False)
    if u_p.returncode != 0:
        raise RuntimeError(
            f"git ls-files failed in {repo_root}: {u_p.stderr.decode('utf-8', errors='replace')}"
        )
    for raw_u in u_p.stdout.decode("utf-8", errors="surrogateescape").split("\0"):
        if raw_u:
            modified.add(raw_u.replace("\\", "/"))
    return sorted(modified), sorted(deleted - modified)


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
        return _git_diff_against_base(root, rev, respect_gitignore=respect_gitignore)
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


def pack_git_dirty_bundle(
    repo_root: Path,
    *,
    cas_client: GcsCasClient,
    code_roots: Sequence[str] = (),
    respect_gitignore: bool = True,
    max_dirty_bundle_mb: int = 25,
    base_revision: str = "",
) -> tuple[ArtifactRef | None, tuple[str, ...]]:
    """Build deterministic bounded `.tar` of git-modified/untracked files under `code_roots`."""
    root = resolve_git_toplevel(repo_root)
    raw_mod, raw_del = _git_dirty_paths(
        root, respect_gitignore=respect_gitignore, base_revision=base_revision
    )
    files: list[tuple[str, Path]] = []
    deleted = [
        check_manifest_relpath(rel)
        for rel in raw_del
        if ".git" not in rel.split("/") and _matches_code_roots(rel, code_roots)
    ]
    for rel in raw_mod:
        if ".git" in rel.split("/") or not _matches_code_roots(rel, code_roots):
            continue
        checked = check_manifest_relpath(rel)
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
        files.append((checked, target))

    files.sort(key=lambda item: item[0])
    total = sum(fp.stat().st_size for _, fp in files)
    if total > max_dirty_bundle_mb * 1024 * 1024:
        raise BundleLimitError(
            f"Dirty code bundle is {total / (1024 * 1024):.2f} MiB, "
            f"exceeding max_dirty_bundle_mb={max_dirty_bundle_mb} MiB"
        )
    if not files:
        return None, tuple(sorted(set(deleted)))

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for rel, fp in files:
            info = tarfile.TarInfo(name=rel)
            info.size, info.mtime, info.uid, info.gid = fp.stat().st_size, 0, 0, 0
            info.uname, info.gname, info.mode, info.type = "", "", 0o644, tarfile.REGTYPE
            with fp.open("rb") as fh:
                tf.addfile(info, fileobj=fh)
    return cas_client.put_bytes(buf.getvalue(), media_type=_TAR_MT), tuple(sorted(set(deleted)))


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

    for rel, fp in walk_regular_files(src_root, prune_git=True):
        if "__pycache__" not in rel.split("/"):
            safe_link_or_copy(fp, _entry_target(dst_root, rel))

    for rel in deleted_paths:
        target = _entry_target(dst_root, _assert_safe_tar_relpath(rel, is_dir=False))
        if target.is_file() or target.is_symlink():
            _unlink_force(target)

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
            os.chmod(target, 0o644)
    return dst_root
