"""Local Git and worker replay checks using the filesystem CAS transport."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

from work import IntegrityError, RunSpec, execute_run_spec, stage_code_digest, wire


def test_cannot_evict_running_sdk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wire, "__file__", str(tmp_path / "work/wire.py"))
    with pytest.raises(IntegrityError, match="running worker SDK"):
        wire._evict_modules_under(tmp_path)
    assert sys.modules["work.wire"] is wire


@pytest.mark.parametrize("duplicate", [False, True])
def test_child_inherits_nested_import_and_namespace_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, duplicate: bool,
) -> None:
    app = tmp_path / "app"
    ns = app / "src/nsdemo"
    ns.mkdir(parents=True)
    (ns / "value.py").write_text("VALUE = 'new'")
    (ns / "logic.py").write_text("from . import value")
    if duplicate:
        (app / "nsdemo").mkdir()
        (app / "nsdemo/value.py").write_text("VALUE = 'root'")
    (ns / "step.py").write_text(
        "import subprocess, sys, work\n"
        "from nsdemo.logic import value\n"
        "@work.stage\n"
        "def run() -> str:\n"
        "    cmd = 'from nsdemo import value; print(value.__file__)'\n"
        "    child = subprocess.check_output([sys.executable, '-c', cmd], text=True).strip()\n"
        "    assert child == value.__file__\n"
        "    return child\n"
    )
    monkeypatch.syspath_prepend(str(ns))
    monkeypatch.syspath_prepend(str(app / "src"))
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.syspath_prepend(str(app))
    stage = importlib.import_module("nsdemo.step").run
    digest, files = stage_code_digest(stage.fn, project_roots=[app])
    assert ("nsdemo/value.py" if duplicate else "src/nsdemo/value.py") in files
    del sys.modules["nsdemo.step"]
    monkeypatch.setitem(sys.modules, "nsdemo.step", None)
    spec = RunSpec(
        "child", "nsdemo.step:run", {}, {}, False, dirty_deleted_paths=("old",),
        expected_stage_code_digest=digest,
    )
    request = tmp_path / "request.json"
    request.write_text(json.dumps(spec.to_dict()))
    result = execute_run_spec(
        request, cas_dir=tmp_path / "cas", backing_dir=tmp_path / "backing", app_src=app
    )
    child_file = Path(result.stage_meta["result"]["__val__"])
    root = tmp_path / "src_child"
    assert child_file == (root if duplicate else root / "src") / "nsdemo/value.py"
    assert "nsdemo" not in sys.modules


@pytest.mark.parametrize(
    "failure", ["digest", "base_src", "external", "lazy", "later_step", "order"],
)
def test_integrity_error_before_execution_or_ac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str,
) -> None:
    app, backing = tmp_path / "app", tmp_path / "backing"
    src = app / "src"
    src.mkdir(parents=True)
    marker = tmp_path / "executed"
    (src / "helper.py").write_text("VALUE = 1")
    if failure == "order":
        (app / "helper.py").write_text("VALUE = 2")
    lazy = ""
    if failure == "lazy":
        (src / "shadow").mkdir()
        (src / "shadow/value.py").write_text("VALUE = 1")
        (tmp_path / "shadow").mkdir()
        (tmp_path / "shadow/__init__.py").touch()
        (tmp_path / "shadow/value.py").write_text("VALUE = 2")
        monkeypatch.syspath_prepend(str(tmp_path))
        lazy = "    import shadow.value\n"
    (app / "guard.py").write_text(
        "import work, helper\nfrom pathlib import Path\n"
        "@work.stage\n"
        "def run() -> int:\n"
        f"{lazy}"
        f"    Path({str(marker)!r}).touch()\n"
        "    return helper.VALUE\n"
        "@work.stage\n"
        "def later() -> int:\n"
        "    return 2\n"
    )
    monkeypatch.syspath_prepend(str(app))
    monkeypatch.syspath_prepend(str(src))
    stage = importlib.import_module("guard").run
    digest, files = stage_code_digest(stage.fn, project_roots=[app])
    assert "src/helper.py" in files and "helper.py" not in files
    bad = "sha256:" + "0" * 64
    if failure in ("base_src", "external"):
        shadow = ModuleType("helper")
        shadow.__file__ = str((src if failure == "base_src" else tmp_path) / "helper.py")
        original = importlib.import_module

        def inject(name: str, package: str | None = None) -> ModuleType:
            if name == "guard":
                monkeypatch.setitem(sys.modules, "helper", shadow)
            return original(name, package)

        monkeypatch.setattr(importlib, "import_module", inject)
    spec = RunSpec(
        "guard", "guard:run", {}, {}, False, dirty_deleted_paths=("obsolete",),
        expected_stage_code_digest=bad if failure == "digest" else digest,
    )
    if failure == "later_step":
        spec = RunSpec(
            "guard", wire.SUBGRAPH_TARGET_REF, {}, {}, False, dirty_deleted_paths=("obsolete",),
            steps=(
                wire.SubgraphStepSpec("first", "guard:run", {}, {}),
                wire.SubgraphStepSpec("last", "guard:later", {}, {}),
            ),
            stage_digests={"guard:run": digest, "guard:later": bad},
        )
    request = tmp_path / "request.json"
    request.write_text(json.dumps(spec.to_dict()))
    with pytest.raises(IntegrityError, match="digest mismatch|did not load"):
        execute_run_spec(request, cas_dir=tmp_path / "cas", backing_dir=backing, app_src=app)
    assert not marker.exists()
    assert not (backing / "ac").exists()
