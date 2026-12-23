"""Tests for target selection, dirty bundling, and clean-tree checks."""

from __future__ import annotations

import importlib
import io
import os
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

from work import (
    BudgetExceededError,
    DirtyTreeError,
    NoQualifiedTargetError,
    Resources,
    TargetSpec,
    collect_stage_files,
    ensure_clean_or_warn,
    select_target,
    stage_code_digest,
)


def _init_git_repo(repo: Path) -> str:
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / ".gitignore").write_text("*.tmp\ndebug_dumps/\n__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "gpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "data").mkdir()
    (pkg / "data" / "keep.txt").write_text("keep", encoding="utf-8")
    (pkg / "data" / "ignored.tmp").write_text("x" * 2048, encoding="utf-8")
    (pkg / "stage_a.py").write_text(
        "from work import File, stage\n"
        "@stage(gpu='6g', data_files=['gpkg/data'])\n"
        "def run_a(x: File[None]) -> File[None]:\n"
        "    return x\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_select_target_predicates_and_tie_breaker() -> None:
    targets = [
        TargetSpec(
            node="cloud-bw",
            lane="cr-bw",
            tier="cloud",
            vram_mb=96000,
            ram_mb=65536,
            cost_usd_per_hour=Decimal("4.50"),
        ),
        TargetSpec(
            node="cloud-l4",
            lane="cr-l4",
            tier="cloud",
            vram_mb=24576,
            ram_mb=32768,
            cost_usd_per_hour=Decimal("0.90"),
        ),
        TargetSpec(node="bigboi", lane="lan", tier="lan", vram_mb=8192, ram_mb=65536),
        TargetSpec(node="laptop", lane="local", tier="local", vram_mb=12288, ram_mb=32768),
    ]
    assert select_target(Resources(gpu="required", min_vram_mb=6144), targets).node == "laptop"
    busy_local = [
        TargetSpec(**{**t.__dict__, "idle": False}) if t.node == "laptop" else t for t in targets
    ]
    assert select_target(Resources(gpu="required", min_vram_mb=6144), busy_local).node == "bigboi"
    with pytest.raises(BudgetExceededError):
        select_target(Resources(gpu="required", min_vram_mb=18000), targets)
    assert (
        select_target(
            Resources(gpu="required", min_vram_mb=18000), targets, budget_usd=Decimal("1.00")
        ).node
        == "cloud-l4"
    )
    with pytest.raises(NoQualifiedTargetError):
        select_target(
            Resources(gpu="required", min_vram_mb=200000), targets, budget_usd=Decimal("10.00")
        )


def test_clean_tree_check_and_dirty_warning(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head_sha = _init_git_repo(repo)

    (repo / "gpkg" / "data" / "extra.bin").write_bytes(b"dirty")
    with pytest.raises(DirtyTreeError, match="uncommitted changes"):
        ensure_clean_or_warn(
            repo_root=repo, clean_required=True, image_revision=head_sha, interactive=False
        )

    err_buf = io.StringIO()
    is_dirty, sha = ensure_clean_or_warn(
        repo_root=repo,
        clean_required=False,
        image_revision=head_sha,
        interactive=True,
        identity_hex="abcd1234",
        stderr=err_buf,
    )
    assert is_dirty is True and sha == head_sha
    assert "WARNING: Dirty git tree detected" in err_buf.getvalue()
    assert "/ac/dirty/abcd1234/" in err_buf.getvalue()

    (repo / "gpkg" / "data" / "extra.bin").unlink()
    with pytest.raises(DirtyTreeError, match="image revision"):
        ensure_clean_or_warn(
            repo_root=repo, clean_required=True, image_revision="deadbeef" * 5
        )
    rev_err = io.StringIO()
    rev_dirty, rev_sha = ensure_clean_or_warn(
        repo_root=repo,
        clean_required=False,
        image_revision="deadbeef" * 5,
        interactive=True,
        identity_hex="abcd1234",
        stderr=rev_err,
    )
    assert rev_dirty is True and rev_sha == head_sha
    assert "differs from image revision" in rev_err.getvalue()

    is_dirty_clean, sha_clean = ensure_clean_or_warn(
        repo_root=repo, clean_required=True, image_revision=head_sha
    )
    assert is_dirty_clean is False and sha_clean == head_sha


def test_shared_collect_stage_files_dot_git_ancestors_and_real_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "repo2"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)

    pkg = repo / "gpkg2"
    nested = pkg / "sub" / "inner"
    nested.mkdir(parents=True)
    (pkg / "__init__.py").write_text("TOP = 1\n", encoding="utf-8")
    (pkg / "sub" / "__init__.py").write_text("SUB = 2\n", encoding="utf-8")
    (nested / "__init__.py").write_text("INNER = 3\n", encoding="utf-8")
    (pkg / "plugin.py").write_text("PLUG = 4\n", encoding="utf-8")
    (nested / "entry.py").write_text(
        "from work import File, stage\n"
        "@stage(data_files=['.'], dynamic_modules=['gpkg2.plugin'])\n"
        "def run_nested(x: File[None]) -> File[None]:\n"
        "    return x\n",
        encoding="utf-8",
    )

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("gpkg2.sub.inner.entry")
        d1, hashed_files = stage_code_digest(
            mod.run_nested.fn,
            data_files=mod.run_nested.data_files,
            dynamic_modules=mod.run_nested.dynamic_modules,
            project_roots=[repo],
        )
        py_p, data_p, _ = collect_stage_files(
            mod.run_nested.fn,
            data_files=mod.run_nested.data_files,
            dynamic_modules=mod.run_nested.dynamic_modules,
            project_roots=[repo],
        )
        collected = [p.relative_to(repo.resolve()).as_posix() for p in (*py_p, *data_p)]
        assert not any(p == ".git" or p.startswith(".git/") or "/.git/" in p for p in collected)
        for expected in (
            "gpkg2/__init__.py",
            "gpkg2/sub/__init__.py",
            "gpkg2/sub/inner/__init__.py",
            "gpkg2/plugin.py",
            "gpkg2/sub/inner/entry.py",
        ):
            assert expected in hashed_files

        (pkg / "__init__.py").write_text("TOP = 99\n", encoding="utf-8")
        d2, _ = stage_code_digest(
            mod.run_nested.fn,
            data_files=mod.run_nested.data_files,
            dynamic_modules=mod.run_nested.dynamic_modules,
            project_roots=[repo],
        )
        assert d1 != d2
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "gpkg2" or name.startswith("gpkg2."):
                del sys.modules[name]


def test_collect_stage_files_rejects_real_symlink(tmp_path: Path) -> None:
    repo = tmp_path / "sym_repo"
    pkg = repo / "sympkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "real.txt").write_text("ok", encoding="utf-8")
    (pkg / "entry.py").write_text(
        "from work import File, stage\n"
        "@stage(data_files=['sympkg'])\n"
        "def run_sym(x: File[None]) -> File[None]:\n"
        "    return x\n",
        encoding="utf-8",
    )
    try:
        os.symlink(pkg / "real.txt", pkg / "link.txt")
    except OSError:
        pytest.skip("OS does not allow creating symlinks in this environment")
    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("sympkg.entry")
        with pytest.raises(ValueError, match="Symlink"):
            collect_stage_files(
                mod.run_sym.fn, data_files=mod.run_sym.data_files, project_roots=[repo]
            )
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "sympkg" or name.startswith("sympkg."):
                del sys.modules[name]
