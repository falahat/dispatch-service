"""Tests for deterministic serializers, AST hashing, Early Cutoff, explain, and layout lint."""

from __future__ import annotations

import importlib
import os
import sys
import tarfile
import time
import warnings
import zipfile
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any

import pytest

from work import (
    LocalInProcExecutor,
    LocalStore,
    canonicalize_param,
    check_stage_layout,
    compute_action_key,
    explain_key_diff,
    hash_python_file,
    normalize_op,
    stage_code_digest,
    transitive_module_paths,
    use_executor,
)
from work import io as work_io


class Mode(Enum):
    FAST = "fast"


def test_save_npz_deterministic_across_timestamps_and_key_order(tmp_path: Path) -> None:
    p1 = work_io.save_npz(tmp_path / "a.npz", {"z": [1, 2, 3], "a": b"raw-bytes"})
    time.sleep(0.05)
    p2 = work_io.save_npz(tmp_path / "b.npz", {"a": b"raw-bytes", "z": [1, 2, 3]})

    assert p1.read_bytes() == p2.read_bytes()
    with zipfile.ZipFile(p1, "r") as zf:
        infos = zf.infolist()
        assert [zi.filename for zi in infos] == ["a.bin", "z.json"]
        assert all(zi.date_time == (1980, 1, 1, 0, 0, 0) for zi in infos)
    loaded = work_io.load_npz(p1)
    assert loaded == {"a": b"raw-bytes", "z": [1, 2, 3]}


def test_save_tar_deterministic_and_rejects_symlinks(tmp_path: Path) -> None:
    d1 = tmp_path / "d1"
    (d1 / "sub").mkdir(parents=True)
    (d1 / "b.txt").write_text("two", encoding="utf-8")
    (d1 / "sub" / "a.txt").write_text("one", encoding="utf-8")

    d2 = tmp_path / "d2"
    (d2 / "sub").mkdir(parents=True)
    (d2 / "sub" / "a.txt").write_text("one", encoding="utf-8")
    (d2 / "b.txt").write_text("two", encoding="utf-8")

    t1 = work_io.save_tar(tmp_path / "t1.tar", d1)
    t2 = work_io.save_tar(tmp_path / "t2.tar", d2)
    assert t1.read_bytes() == t2.read_bytes()

    with tarfile.open(t1, "r") as tf:
        members = tf.getmembers()
        assert [m.name for m in members] == ["b.txt", "sub/a.txt"]
        for m in members:
            assert m.mtime == 0
            assert m.uid == 0
            assert m.gid == 0
            assert m.uname == ""
            assert m.gname == ""
            assert m.mode == 0o644


def test_save_tar_rejects_real_symlink(tmp_path: Path) -> None:
    sym_dir = tmp_path / "sym_root"
    sym_dir.mkdir()
    real_file = sym_dir / "real.txt"
    real_file.write_text("ok", encoding="utf-8")
    try:
        os.symlink(real_file, sym_dir / "link.txt")
    except OSError:
        pytest.skip("OS does not allow creating symlinks in this environment")
    with pytest.raises(ValueError, match="Symlink"):
        work_io.save_tar(tmp_path / "sym.tar", sym_dir)


def test_normalize_op_and_canonicalize_param() -> None:
    assert normalize_op("pose.room_v2", "bake") == "pose__room_v2__bake"
    long_op = normalize_op(
        "a.very.deeply.nested.package.module.name", "super_long_stage_function_name"
    )
    assert len(long_op) <= 64
    assert long_op.replace("_", "").isalnum()

    assert canonicalize_param(-0.0) == "0.0"
    assert canonicalize_param(0.0) == "0.0"
    assert canonicalize_param(0.015) == "0.015"
    assert canonicalize_param(Decimal("0.0150")) == "0.015"
    assert canonicalize_param(Mode.FAST) == "fast"
    assert canonicalize_param({"b": 1, "a": -0.0}) == {"a": "0.0", "b": 1}

    with pytest.raises(ValueError, match="Non-finite"):
        canonicalize_param(float("nan"))
    with pytest.raises(ValueError, match="Non-finite"):
        canonicalize_param(float("inf"))


def test_ast_unparse_docstring_invariance_and_decorator_preservation(tmp_path: Path) -> None:
    f1 = tmp_path / "mod1.py"
    f2 = tmp_path / "mod2.py"
    f3 = tmp_path / "mod3.py"

    f1.write_text(
        '"""Module docstring v1."""\n'
        "@dec(a=1)\n"
        "def run(x: int) -> int:\n"
        '    """Old docstring."""\n'
        "    # Comment 1\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    f2.write_text(
        '"""Completely rewritten module docstring!"""\n'
        "@dec(a=1)\n"
        "def run(x: int) -> int:\n"
        '    """Brand new docstring."""\n'
        "    # Different comment\n"
        "    return x + 1\n",
        encoding="utf-8",
    )
    f3.write_text(
        "@dec(a=2)\n"
        "def run(x: int) -> int:\n"
        "    return x + 1\n",
        encoding="utf-8",
    )

    assert hash_python_file(f1) == hash_python_file(f2)
    # Decorators MUST NOT be stripped — changing @dec(a=1) -> @dec(a=2) MUST change the digest!
    assert hash_python_file(f1) != hash_python_file(f3)


def test_transitive_imports_star_warning_and_explain_diff(tmp_path: Path) -> None:
    pkg = tmp_path / "demo_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "helper.py").write_text("FACTOR = 2\n", encoding="utf-8")
    (pkg / "star_mod.py").write_text("EXTRA = 10\n", encoding="utf-8")
    (pkg / "stage_mod.py").write_text(
        "from .helper import FACTOR\n"
        "from demo_pkg.star_mod import *\n"
        "def compute(x: int) -> int:\n"
        "    return x * FACTOR + EXTRA\n",
        encoding="utf-8",
    )

    sys.path.insert(0, str(tmp_path))
    try:
        mod = importlib.import_module("demo_pkg.stage_mod")
        fn: Any = mod.compute
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            paths = transitive_module_paths(fn, [tmp_path])
        rel = [p.relative_to(tmp_path).as_posix() for p in paths]
        assert "demo_pkg/helper.py" in rel
        assert "demo_pkg/star_mod.py" in rel
        assert "demo_pkg/stage_mod.py" in rel
        assert any("Wildcard import" in str(w.message) for w in caught)

        d1, files1 = stage_code_digest(fn, project_roots=[tmp_path])
        k1, comp1 = compute_action_key(
            op="demo_pkg__stage_mod__compute",
            env_compat_key="sha256:" + "0" * 64,
            stage_code_digest=d1,
            semantic_params={"x": 5},
            input_digests={},
            code_files=files1,
        )

        # Edit helper.py only -> explain_key_diff must pinpoint demo_pkg/helper.py!
        (pkg / "helper.py").write_text("FACTOR = 3\n", encoding="utf-8")
        d2, files2 = stage_code_digest(fn, project_roots=[tmp_path])
        k2, comp2 = compute_action_key(
            op="demo_pkg__stage_mod__compute",
            env_compat_key="sha256:" + "0" * 64,
            stage_code_digest=d2,
            semantic_params={"x": 5},
            input_digests={},
            code_files=files2,
        )
        assert k1 != k2
        diffs = explain_key_diff(comp1, comp2)
        assert any("demo_pkg/helper.py" in d for d in diffs)
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "demo_pkg" or name.startswith("demo_pkg."):
                del sys.modules[name]


def test_check_stage_layout_warns_on_colocation() -> None:
    warns = check_stage_layout(
        module_stages={
            "pose/room_v2/pipeline.py": ["ingest", "bake"],
            "pose/room_v2/sfm.py": ["sfm"],
        },
        module_workflows={"pose/room_v2/pipeline.py": ["run_room_scan"]},
    )
    assert len(warns) == 2
    assert any("@workflow" in w and "pipeline.py" in w for w in warns)
    assert any("multiple @stage" in w and "pipeline.py" in w for w in warns)


def test_early_cutoff_with_save_npz(tmp_path: Path) -> None:
    pkg = tmp_path / "ec_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "upstream.py").write_text(
        "from pathlib import Path\n"
        "import work\n"
        "from work import File, stage\n"
        "@stage\n"
        "def produce(seed: int) -> File[None]:\n"
        "    out = work.output_dir() / 'data.npz'\n"
        "    vals = [seed + i for i in range(4)]\n"
        "    work.io.save_npz(out, {'vals': vals})\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "downstream.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage\n"
        "def consume(inp: File[None]) -> File[None]:\n"
        "    loaded = work.io.load_npz(inp.path)\n"
        "    out = work.output_dir() / 'sum.txt'\n"
        "    out.write_text(str(sum(loaded['vals'])), encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    sys.path.insert(0, str(tmp_path))
    try:
        up_mod = importlib.import_module("ec_pkg.upstream")
        dn_mod = importlib.import_module("ec_pkg.downstream")
        store = LocalStore(tmp_path / "cas")
        ex = LocalInProcExecutor(store, project_roots=[tmp_path], dirty=True)

        with use_executor(ex):
            a1 = up_mod.produce.run(10)
            b1 = dn_mod.consume.run(a1)
            assert ex.run_count_by_op[up_mod.produce.op] == 1
            assert ex.run_count_by_op[dn_mod.consume.op] == 1

            # Refactor upstream.py (real AST change!) producing byte-identical .npz.
            (pkg / "upstream.py").write_text(
                "from pathlib import Path\n"
                "import work\n"
                "from work import File, stage\n"
                "@stage\n"
                "def produce(seed: int) -> File[None]:\n"
                "    out = work.output_dir() / 'data.npz'\n"
                "    vals = []\n"
                "    for i in range(4):\n"
                "        vals.append(seed + i)\n"
                "    work.io.save_npz(out, {'vals': vals})\n"
                "    return File.from_path(out)\n",
                encoding="utf-8",
            )
            a2 = up_mod.produce.run(10)
            assert a2.ref == a1.ref  # Byte-identical Early Cutoff!
            assert ex.run_count_by_op[up_mod.produce.op] == 2

            b2 = dn_mod.consume.run(a2)
            assert b2.ref == b1.ref
            # Downstream stage MUST NOT have re-executed!
            assert ex.run_count_by_op[dn_mod.consume.op] == 1
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "ec_pkg" or name.startswith("ec_pkg."):
                del sys.modules[name]
