"""Local Git and worker replay checks using the filesystem CAS transport."""

from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
from decimal import Decimal
from functools import partial
from pathlib import Path
from types import ModuleType

import pytest
import test_cloudrun_push as demo

import work
from work import File, IntegrityError, PlatformConfig, RunSpec, wire
from work.executor import ensure_clean_or_warn


def _commit(repo: Path) -> str:
    git = ["git", "-C", str(repo)]
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "update"], check=True)
    return subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()


def _replay(tmp_path: Path, spec: RunSpec) -> work.RunResult:
    request = tmp_path / "request.json"
    request.write_text(json.dumps(spec.to_dict()))
    return work.execute_run_spec(
        request, app_src=tmp_path / "app",
        cas_dir=tmp_path / "cas", backing_dir=tmp_path / "backing",
    )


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
    digest, files = work.stage_code_digest(stage.fn, project_roots=[app])
    assert ("nsdemo/value.py" if duplicate else "src/nsdemo/value.py") in files
    del sys.modules["nsdemo.step"]
    monkeypatch.setitem(sys.modules, "nsdemo.step", None)
    spec = RunSpec(
        "child", "nsdemo.step:run", {}, {}, False, dirty_deleted_paths=("old",),
        expected_stage_code_digest=digest,
    )
    result = _replay(tmp_path, spec)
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
    digest, files = work.stage_code_digest(stage.fn, project_roots=[app])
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
    with pytest.raises(IntegrityError, match="digest mismatch|did not load"):
        _replay(tmp_path, spec)
    assert not marker.exists()
    assert not (backing / "ac").exists()


def _bake_nested_app(repo: Path, app: Path) -> str:
    demo._init_demo_repo(repo)
    (repo / "src").mkdir()
    (repo / "crdemo").rename(repo / "src/crdemo")
    pkg = repo / "src/crdemo"
    (repo / "src/crdemo.py").write_text("raise AssertionError('package has priority')")
    (pkg / "asset.js").write_bytes(b"old")
    (pkg / "config.example.py").write_bytes(b"data only!")
    optional = repo / "src/optional_demo"
    optional.mkdir()
    (optional / "__init__.py").write_text("raise AssertionError('unused package')")
    (optional / "unused.py").write_text(
        "import work\nraise AssertionError('unused module')\n"
        "@work.stage\ndef unused(): pass\n"
    )
    (pkg / "lazy.py").write_text(
        "import work\n@work.workflow\n"
        "def load() -> str:\n"
        "    if False: import optional_demo.unused\n"
        "    from crdemo.asset import read\n"
        "    return read.run()\n"
        "@work.workflow\n"
        "def partial(raw: work.File[None]) -> str:\n"
        "    from crdemo.s1 import ingest\n"
        "    return ingest.run(raw).path.name\n"
    )
    (pkg / "asset.py").write_text(
        "from pathlib import Path\nfrom work import stage as task\n"
        "@task(data_files=['src/crdemo/asset.js', 'src/crdemo/config.example.py'])\n"
        "def read() -> str:\n"
        "    return Path(__file__).with_suffix('.js').read_text()\n"
    )
    base = _commit(repo)
    shutil.copytree(repo, app, ignore=shutil.ignore_patterns(".git"))
    return base


def test_clean_commit_nested_src_cache_and_data_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo, app = tmp_path / "repo", tmp_path / "app"
    base = _bake_nested_app(repo, app)
    pkg = repo / "src/crdemo"
    target, gcs = demo._make_target(), demo.FsGcsTransport(tmp_path / "gcs")
    env = work.EnvSpec("demo", "img", "cpu", code_roots=("src",))
    platform = PlatformConfig("test", "demo", envs={"demo": env}, targets={target.name: target})
    entry = work.EnvLockEntry("demo", "img", "key", "cpu", "deps", image_revision=base)
    jobs = demo.SimulatedCloudRunTransport(gcs, container_cas_dir=tmp_path / "cas", app_src=app)
    raw = tmp_path / "input"
    raw.write_bytes(b"test")
    mid = File.from_path(raw)
    monkeypatch.syspath_prepend(str(repo / "src"))
    ingest = importlib.import_module("crdemo.s1").ingest
    asset = importlib.import_module("crdemo.asset").read
    monkeypatch.syspath_prepend(str(app / "src"))
    for name in ("crdemo.s1", "crdemo.asset", "crdemo"):
        del sys.modules[name]
    with work.GcsCasClient(target.bucket, target.cas_prefix, transport=gcs) as cas:
        ex = work.CloudRunPushExecutor(
            target, platform, env_lock=work.EnvLock({"demo": entry}), repo_root=repo,
            cas_client=cas, job_transport=jobs, budget_usd=Decimal("5"), poll_interval_s=0,
        )
        first = ex.execute_target("crdemo.s1:ingest", ingest, {"raw": mid})
        old = ex.execute_target("crdemo.asset:read", asset, {})
        assert not first.cached and old.result.stage_meta["result"]["__val__"] == "old"
        source = pkg / "s2.py"
        source.write_text(source.read_text().replace("T_CLEAN", "T_NEW"))
        (pkg / "asset.js").write_bytes(b"new")
        (pkg / "s3.py").unlink()
        head = _commit(repo)
        assert ex.execute_target("crdemo.s1:ingest", ingest, {"raw": mid}).cached
        assert len(jobs.starts) == 2
        monkeypatch.syspath_prepend(str(repo / "src"))
        del sys.modules["crdemo"]
        transform = importlib.import_module("crdemo.s2").transform
        monkeypatch.syspath_prepend(str(app / "src"))
        monkeypatch.setenv("PYTHONPATH", os.pathsep.join([str(app), str(app / "src")]))
        for name in ("crdemo.s2", "crdemo"):
            del sys.modules[name]
        baked = importlib.import_module("crdemo.s2")
        assert baked.__file__ and Path(baked.__file__).is_relative_to(app)
        result = ex.execute_target("crdemo.s2:transform", transform, {"mid": mid})
        assert not result.cached
        assert cas.get_bytes(result.result.outputs[0].ref.digest) == b"test:T_NEW:v1"
        request = cas.read_json(cas.run_object(result.run_id, "request.json"))
        assert request is not None and request["kind"] == "work_run_spec/v1"
        spec = RunSpec.from_dict(request)
        assert not spec.dirty and spec.git_sha == head
        assert spec.dirty_deleted_paths == ("src/crdemo/s3.py",)
        for invalid in ({"expected_stage_code_digest": None}, {"kind": "work_run_spec/v0"}):
            with pytest.raises(IntegrityError):
                RunSpec.from_dict({**request, **invalid})
        assert ex.execute_target("crdemo.s2:transform", transform, {"mid": mid}).cached
        new = ex.execute_target("crdemo.asset:read", asset, {})
        assert not new.cached and new.result.stage_meta["result"]["__val__"] == "new"
        monkeypatch.syspath_prepend(str(repo / "src"))
        lazy = importlib.import_module("crdemo.lazy")
        ex.clean = True
        other = tmp_path / "uncached"
        other.write_bytes(b"other")
        before = len(jobs.starts)
        with pytest.raises(IntegrityError, match="partial workflow trace"):
            ex.execute_target("crdemo.lazy:partial", lazy.partial, {"raw": File.from_path(other)})
        assert len(jobs.starts) == before
        workflow = ex.execute_target("crdemo.lazy:load", lazy.load, {})
        assert workflow.result.stage_meta["result"]["__val__"] == "new"
        ex.clean = False
        assert len(gcs.list_objects(target.bucket, f"{target.cas_prefix}/ac/clean/")) == 4
        (pkg / "asset.js").write_bytes(b"dirty")
        (pkg / "asset.js").chmod(0o755)
        # The pinned tar stays identical even after a worktree edit.
        assert work.pack_git_dirty_bundle(
            repo, cas_client=cas, base_revision=base, committed_head=head, code_roots=("src",),
        ) == (spec.dirty_bundle_ref, spec.dirty_deleted_paths)
        dirty = ex.execute_target("crdemo.asset:read", asset, {})
        assert dirty.result.stage_meta["result"]["__val__"] == "dirty"
        assert len(gcs.list_objects(target.bucket, f"{target.cas_prefix}/ac/dirty/")) == 1
        ex.clean = True
        with pytest.raises(work.DirtyTreeError):
            ex.execute_target("crdemo.asset:read", asset, {})

        (repo / ".gitattributes").write_text("*.js text eol=crlf\n")
        (pkg / "asset.js").write_bytes(b"line\r\n")
        _commit(repo)
        before = len(jobs.starts)
        with pytest.raises(IntegrityError, match="committed data"):
            ex.execute_target("crdemo.asset:read", asset, {})
        assert len(jobs.starts) == before

        content = source.read_bytes()
        source.unlink()
        (repo / ".gitignore").write_text("__pycache__/\ns2.py\n")
        _commit(repo)
        source.write_bytes(content)
        with pytest.raises(IntegrityError, match="committed source"):
            ex.execute_target("crdemo.s2:transform", transform, {"mid": mid})

        (pkg / "asset.js").unlink()
        (repo / ".gitignore").write_text("__pycache__/\n*.js\n")
        _commit(repo)
        (pkg / "asset.js").write_bytes(b"new")
        with pytest.raises(IntegrityError, match="committed data"):
            ex.execute_target("crdemo.asset:read", asset, {})
        assert len(jobs.starts) == before


def test_python_data_includes_raw_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "dual_use.py"
    source.write_text("def read(): pass")
    monkeypatch.syspath_prepend(str(tmp_path))
    entry = importlib.import_module("dual_use")
    del sys.modules["dual_use"]
    digest = partial(work.stage_code_digest, entry.read, data_files=[source])
    before, _ = digest()
    source.write_text("def read(): pass  # new data")
    after, _ = digest()
    assert after != before
    source.chmod(0o755)
    if source.stat().st_mode & 0o111:
        assert digest()[0] != after


def test_deleted_package_is_not_a_namespace(tmp_path: Path) -> None:
    pkg = tmp_path / "app/plugins"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").touch()
    out = work.extract_dirty_overlay(pkg.parent, tmp_path / "out", deleted_paths=["plugins/__init__.py"])
    assert not (out / "plugins").exists()


def test_ignored_data_is_not_shippable(tmp_path: Path) -> None:
    from work.overlay import verify_committed_data

    repo = tmp_path / "repo"
    head = demo._init_demo_repo(repo)
    (repo / "assets").mkdir()
    (repo / "assets/ignored.tmp").touch()
    (repo / "assets/file").touch()
    _commit(repo)
    _assert_ineligible(repo, head, ("assets/ignored.tmp",))
    with pytest.raises(IntegrityError, match="committed data"):
        verify_committed_data(repo, head, {"assets"})


@pytest.mark.parametrize("changed", ["config/custom.toml", "config/lock.json", "platform.toml"])
def test_custom_config_change_is_dirty(tmp_path: Path, changed: str) -> None:
    repo = tmp_path / "repo"
    demo._init_demo_repo(repo)
    (repo / "config").mkdir()
    platform, lock = repo / "config/custom.toml", repo / "config/lock.json"
    if changed == "platform.toml":
        platform = repo / changed
        (repo / ".gitignore").write_text("platform.toml\n")
    platform.write_text("[envs.demo]\n")
    base = _commit(repo)
    if changed.endswith(".toml"):
        platform.write_text('[envs.demo]\nbase_abi = "new"')
        selected = work.EnvLock({"demo": work.EnvLockEntry("demo", "img", "key", "cpu", "deps",
                                                          image_revision=base)})
    else:
        work.write_env_lock(lock, "demo", image_revision=base, image_digest="sha256:" + "1" * 64,
                            base_abi="cpu", uv_lock_slice_hash="deps")
        selected = work.load_env_lock(lock)
    (repo / "crdemo/new.py").touch()
    _commit(repo)
    config = work.load_platform_config(platform)
    if changed == "platform.toml":
        platform.unlink()
    with pytest.raises(work.DirtyTreeError):
        work.validate_clean_env(config, "demo", repo_root=repo, env_lock=selected)


def test_namespace_parent_is_hashed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "pkg/plugins").mkdir(parents=True)
    (tmp_path / "pkg/__init__.py").write_text("VALUE = 1")
    (tmp_path / "namespace_entry.py").write_text(
        "def run():\n    import pkg.plugins, optional_namespace\n    return pkg.VALUE"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    entry = importlib.import_module("namespace_entry")
    del sys.modules["namespace_entry"]
    before, files = work.stage_code_digest(entry.run, project_roots=[tmp_path])
    stamp = tmp_path.stat()
    (tmp_path / "optional_namespace").mkdir()
    os.utime(tmp_path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert work.stage_code_digest(entry.run, project_roots=[tmp_path])[0] != before
    assert "pkg/__init__.py" in files


def test_import_binding_changes_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("left", "right"):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "helper.py").write_text(f"VALUE = {name!r}")
        monkeypatch.syspath_prepend(str(folder))
    monkeypatch.syspath_prepend(str(tmp_path))
    (tmp_path / "entry.py").write_text(
        "def run():\n    import left.helper, right.helper, helper\n    return helper.VALUE"
    )
    entry = importlib.import_module("entry")
    del sys.modules["entry"]
    digest = partial(work.stage_code_digest, entry.run, project_roots=[tmp_path])
    before, files = digest()
    monkeypatch.syspath_prepend(str(tmp_path / "left"))
    after, same_files = digest()
    assert files == same_files
    assert before != after


def test_image_repin_preserves_dependencies(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    demo._init_demo_repo(repo)
    pin = partial(work.write_env_lock, repo / "env.lock.json", "demo",
                  base_abi="cpu", uv_lock_slice_hash="deps")
    pin(image_digest="sha256:" + "1" * 64)
    base = _commit(repo)
    pin(image_digest="sha256:" + "2" * 64, image_revision=base)
    _commit(repo)
    ensure_clean_or_warn(repo_root=repo, image_revision=base, clean_required=True)
    _assert_ineligible(repo, base, ("env.lock.json",))
    pin(image_digest="sha256:" + "2" * 64, image_revision=base, cache_epoch=2)
    _commit(repo)
    _assert_ineligible(repo, base)


@pytest.mark.parametrize("setting", ['base_abi = "new"', 'uv_lock_group = "new"', "cache_epoch = 2"])
def test_environment_change_is_dirty(tmp_path: Path, setting: str) -> None:
    repo = tmp_path / "repo"
    demo._init_demo_repo(repo)
    platform = repo / "platform.toml"
    platform.write_text("[envs.demo]\n")
    base = _commit(repo)
    platform.write_text(f"[envs.demo]\n{setting}\n")
    _commit(repo)
    _assert_ineligible(repo, base)


@pytest.mark.parametrize("path", [
    "worker/env.lock", "worker/Containerfile.work", "pyproject.toml",
    "deps/pins.txt", "platform.toml", "custom.txt",
])
def test_lock_changes_are_dirty(tmp_path: Path, path: str) -> None:
    repo = tmp_path / "repo"
    demo._init_demo_repo(repo)
    (repo / "platform.toml").write_text('[envs.demo]\nlockfiles = ["deps/pins.txt"]\n')
    base = _commit(repo)
    (repo / path).parent.mkdir(exist_ok=True)
    if path == "platform.toml":
        (repo / path).write_text('[envs.demo]\nlockfiles = ["other.txt"]\n')
    else:
        (repo / path).write_text("changed")
    _commit(repo)
    pins: tuple[str, ...] = ()
    if path == "custom.txt":
        # The same Git delta can be clean for one environment and pinned by another.
        ensure_clean_or_warn(repo_root=repo, image_revision=base, clean_required=True)
        pins = (path,)
    _assert_ineligible(repo, base, pins)


@pytest.mark.parametrize("state", ["untracked", "staged", "non-ancestor", "assume-unchanged"])
def test_ineligible_git_state(tmp_path: Path, state: str) -> None:
    repo = tmp_path / "repo"
    base = demo._init_demo_repo(repo)
    (repo / "crdemo/new.py").write_bytes(b"pass")
    git = ["git", "-C", str(repo)]
    if state == "assume-unchanged":
        _commit(repo)
        subprocess.run([*git, "update-index", "--assume-unchanged", "crdemo/new.py"], check=True)
        (repo / "crdemo/new.py").write_text("changed = True")
    if state == "staged":
        subprocess.run([*git, "add", "-A"], check=True)
    if state == "non-ancestor":
        head = _commit(repo)
        subprocess.run([*git, "switch", "--detach", base], check=True)
        base = head
    _assert_ineligible(repo, base)


def _assert_ineligible(repo: Path, base: str, pins: tuple[str, ...] = ()) -> None:
    check = partial(ensure_clean_or_warn, repo_root=repo, image_revision=base, lockfiles=pins)
    assert check(clean_required=False)[0]
    with pytest.raises(work.DirtyTreeError):
        check(clean_required=True)
