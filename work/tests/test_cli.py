"""Tests for the unified `work` CLI subcommands."""

from __future__ import annotations

import io
import sys
from pathlib import Path
from typing import Any

from work import LocalStore, cli


def _write_cli_demo_pkg(root: Path) -> None:
    pkg = root / "cli_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "step1.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage(gpu='6g')\n"
        "def prepare(raw: File[None], *, tag: str = 'v1') -> File[None]:\n"
        "    out = work.output_dir() / 'prepared.txt'\n"
        "    out.write_text(raw.path.read_text(encoding='utf-8') + ':' + tag, encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "step2.py").write_text(
        "import work\n"
        "from work import File, stage\n"
        "@stage\n"
        "def finalize(prep: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'final.txt'\n"
        "    out.write_text(prep.path.read_text(encoding='utf-8').upper(), encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "pipe.py").write_text(
        "from work import File, workflow\n"
        "from cli_demo.step1 import prepare\n"
        "from cli_demo.step2 import finalize\n"
        "@workflow\n"
        "def run_pipe(raw: File[None], *, tag: str = 'v1') -> File[None]:\n"
        "    mid = prepare.run(raw, tag=tag)\n"
        "    return finalize.run(mid)\n",
        encoding="utf-8",
    )


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = cli.main(argv, stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def _parse_pulled_views(stdout: str) -> dict[str, Path]:
    views: dict[str, Path] = {}
    for line in stdout.splitlines():
        if " -> " in line and not line.startswith(
            ("Registered ", "Copied ", "Exported ", "Pulling ")
        ):
            slot, raw_p = line.split(" -> ", 1)
            if slot.strip():
                views[slot.strip()] = Path(raw_p.strip())
    return views


def _parse_run_id(stdout: str) -> str:
    for line in stdout.splitlines():
        if line.startswith("run_id: "):
            return line.split("run_id: ", 1)[1].strip()
    raise AssertionError(f"Missing run_id in output:\n{stdout}")


def test_cli_plan_run_lineage_cache_explain_asset_env_lock_debug_smoke(tmp_path: Path) -> None:
    _write_cli_demo_pkg(tmp_path)
    cas_dir = tmp_path / "cas"
    src_file = tmp_path / "input.txt"
    src_file.write_text("hello", encoding="utf-8")

    sys.path.insert(0, str(tmp_path))
    try:
        # 1. work asset put / ls / get / rm
        rc, out, _ = _run_cli(
            ["asset", "put", str(src_file), "ref://demo/input.txt", "--cas-dir", str(cas_dir)]
        )
        assert rc == 0
        assert "Registered ref://demo/input.txt" in out

        rc, out, _ = _run_cli(["asset", "ls", "demo/", "--cas-dir", str(cas_dir)])
        assert rc == 0
        assert "ref://demo/input.txt" in out

        fetched = tmp_path / "fetched.txt"
        rc, out, _ = _run_cli(
            ["asset", "get", "ref://demo/input.txt", str(fetched), "--cas-dir", str(cas_dir)]
        )
        assert rc == 0
        assert fetched.read_text(encoding="utf-8") == "hello"
        assert fetched.stat().st_nlink == 1

        # 2. work plan — stateless preview, MUST NOT create plan.json!
        rc, out, _ = _run_cli(
            [
                "plan",
                "cli_demo.step1:prepare",
                "--input",
                "raw=ref://demo/input.txt",
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc == 0
        assert "MISS" in out
        assert not (tmp_path / "plan.json").exists()
        assert not (Path.cwd() / "plan.json").exists()

        # 3. work run (manifest-only) + work pull --all --export
        out_dir = tmp_path / "out_v1"
        rc, out, err = _run_cli(
            [
                "run",
                "cli_demo.pipe:run_pipe",
                "--input",
                "raw=ref://demo/input.txt",
                "--param",
                "tag=v1",
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc == 0, err
        run_id = _parse_run_id(out)
        rc, out, err = _run_cli(
            [
                "pull",
                run_id,
                "--all",
                "--export",
                str(out_dir),
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc == 0, err
        final_file = out_dir / "final.txt"
        assert final_file.read_text(encoding="utf-8") == "HELLO:V1"
        assert final_file.stat().st_nlink == 1

        # 4. work lineage <local_exported_file> recursively traces step2 -> step1!
        rc, out, _ = _run_cli(["lineage", str(final_file), "--cas-dir", str(cas_dir)])
        assert rc == 0
        assert "cli_demo__step2__finalize" in out
        assert "cli_demo__step1__prepare" in out

        # 5. Edit step1.py -> work cache explain pinpoints step1.py!
        (tmp_path / "cli_demo" / "step1.py").write_text(
            "import work\n"
            "from work import File, stage\n"
            "@stage(gpu='6g')\n"
            "def prepare(raw: File[None], *, tag: str = 'v1') -> File[None]:\n"
            "    out = work.output_dir() / 'prepared.txt'\n"
            "    text = raw.path.read_text(encoding='utf-8')\n"
            "    out.write_text(text + '::' + tag, encoding='utf-8')\n"
            "    return File.from_path(out)\n",
            encoding="utf-8",
        )
        rc, out, _ = _run_cli(
            ["cache", "explain", "cli_demo.step1:prepare", "--cas-dir", str(cas_dir)]
        )
        assert rc == 0
        assert "step1.py" in out

        # 6. work env lock writes env.lock.json without mutating platform.toml!
        plat = tmp_path / "platform.toml"
        plat_text = (
            '[project]\nname = "demo"\ndefault_env = "pose"\n'
            '[envs.pose]\nimage = "pose/deps"\nbase_abi = "cu130"\ncache_epoch = 1\n'
        )
        plat.write_text(plat_text, encoding="utf-8")
        lock_file = tmp_path / "env.lock.json"
        rc, out, _ = _run_cli(
            [
                "env",
                "lock",
                "pose",
                "--digest",
                "sha256:" + "a" * 64,
                "--revision",
                "abc1234",
                "--platform",
                str(plat),
                "--lock",
                str(lock_file),
            ]
        )
        assert rc == 0
        assert lock_file.is_file()
        assert plat.read_text(encoding="utf-8") == plat_text

        # 7. work debug --job <id> --in-container --pdb
        store = LocalStore(cas_dir)
        store.record_invocation("job_test123", {"op": "cli_demo__step1__prepare", "inputs": {}})
        rc, out, _ = _run_cli(
            ["debug", "--job", "job_test123", "--in-container", "--pdb", "--cas-dir", str(cas_dir)]
        )
        assert rc == 0
        assert "docker run" in out and "--pdb" in out

        # 8. work smoke
        rc, out, _ = _run_cli(
            [
                "smoke",
                "cli_demo.step2:finalize",
                "--input",
                f"prep={src_file}",
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc == 0
        assert "SMOKE PASS" in out

        # 9. work asset rm
        rc, out, _ = _run_cli(["asset", "rm", "ref://demo/input.txt", "--cas-dir", str(cas_dir)])
        assert rc == 0
        assert "Removed" in out
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "cli_demo" or name.startswith("cli_demo."):
                del sys.modules[name]


def test_cli_clean_dirty_conflict_manifest_ref_and_debug_quoting(tmp_path: Path) -> None:
    cas_dir = tmp_path / "cas"

    # 1. Conflicting --clean and --dirty MUST fail!
    rc, _, err = _run_cli(["run", "some.mod:fn", "--clean", "--dirty", "--cas-dir", str(cas_dir)])
    assert rc != 0
    assert "--clean" in err and "--dirty" in err

    # 2. Manifest ref:// resolves as Dir(kind="manifest") through real public `work run` / `plan`!
    pkg = tmp_path / "cli_dir_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "dir_stage.py").write_text(
        "import work\n"
        "from work import Dir, File, stage\n"
        "@stage(gpu='16g')\n"
        "def count_dir(views: Dir[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'count.txt'\n"
        "    out.write_text(str(len(list(views.path.iterdir()))), encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    folder = tmp_path / "views_dir"
    folder.mkdir()
    (folder / "a.txt").write_text("hi", encoding="utf-8")
    (folder / "b.txt").write_text("yo", encoding="utf-8")
    rc, _, _ = _run_cli(
        ["asset", "put", str(folder), "ref://demo/views", "--cas-dir", str(cas_dir)]
    )
    assert rc == 0

    sys.path.insert(0, str(tmp_path))
    try:
        # Local run of a 16g stage MUST succeed locally (no hardcoded fake 12 GB rejection)!
        rc, out, err = _run_cli(
            [
                "run",
                "cli_dir_demo.dir_stage:count_dir",
                "--input",
                "views=ref://demo/views",
                "--pull",
                "all",
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["count.txt"].read_text(encoding="utf-8") == "2"

        # Unknown --target fails clearly.
        rc, _, err = _run_cli(
            [
                "run",
                "cli_dir_demo.dir_stage:count_dir",
                "--target",
                "does-not-exist",
                "--input",
                "views=ref://demo/views",
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc != 0
        assert "Unknown target" in err
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "cli_dir_demo" or name.startswith("cli_dir_demo."):
                del sys.modules[name]

    # 3. debug --in-container shell-quotes untrusted job IDs and image names!
    store = LocalStore(cas_dir)
    bad_job = "j_1; echo pwned"
    store.record_invocation(bad_job, {"op": "demo__op", "inputs": {}})
    rc, out, _ = _run_cli(
        [
            "debug",
            "--job",
            bad_job,
            "--in-container",
            "--image",
            "img;id",
            "--cas-dir",
            str(cas_dir),
        ]
    )
    assert rc == 0
    assert "'j_1; echo pwned'" in out
    assert "'img;id'" in out


def test_cli_backing_cas_dir_models_root_and_plan_explain_miss(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import json

    from work.hashing import sha256_bytes

    pkg = tmp_path / "cloud_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "infer.py").write_text(
        "import work\n"
        "from work import File, Model, ModelRef, stage\n"
        "@stage(gpu='6g')\n"
        "def run_infer(\n"
        "    raw: File[None],\n"
        "    *, tag: str = 'v1',\n"
        "    weights: ModelRef = Model('tiny-net'),\n"
        ") -> File[None]:\n"
        "    out = work.output_dir() / 'pred.txt'\n"
        "    w = weights.path.read_text(encoding='utf-8')\n"
        "    out.write_text(f'{raw.path.read_text(\"utf-8\")}:{tag}:{w}', encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    weights_root = tmp_path / "weights"
    (weights_root / "tiny").mkdir(parents=True)
    w_bytes = b"weights-v1"
    (weights_root / "tiny" / "model.bin").write_bytes(w_bytes)
    models_lock = tmp_path / "models.lock.json"
    models_lock.write_text(
        json.dumps(
            {
                "tiny-net": {
                    "digest": sha256_bytes(w_bytes),
                    "size_bytes": len(w_bytes),
                    "kind": "blob",
                    "mount_path": "tiny/model.bin",
                    "source": "gcs://bucket/tiny/model.bin",
                }
            }
        ),
        encoding="utf-8",
    )

    src = tmp_path / "sample.txt"
    src.write_text("img0", encoding="utf-8")
    scratch1, scratch2, backing = tmp_path / "s1", tmp_path / "s2", tmp_path / "gcs_cas"

    sys.path.insert(0, str(tmp_path))
    try:
        # 1. Run with --backing-cas-dir + --models-lock + --models-root!
        rc, out, err = _run_cli(
            [
                "run",
                "cloud_demo.infer:run_infer",
                "--local",
                "--cas-dir",
                str(scratch1),
                "--backing-cas-dir",
                str(backing),
                "--models-lock",
                str(models_lock),
                "--models-root",
                str(weights_root),
                "--input",
                f"raw={src}",
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["pred.txt"].read_text(encoding="utf-8") == (
            "img0:v1:weights-v1"
        )

        # 2. Fresh scratch2 using WORK_BACKING_CAS_DIR + MODELS_ROOT env vars sees HIT in plan!
        monkeypatch.setenv("WORK_BACKING_CAS_DIR", str(backing))
        monkeypatch.setenv("MODELS_ROOT", str(weights_root))
        rc, out, err = _run_cli(
            [
                "plan",
                "cloud_demo.infer:run_infer",
                "--cas-dir",
                str(scratch2),
                "--models-lock",
                str(models_lock),
                "--input",
                f"raw={src}",
            ]
        )
        assert rc == 0, err
        assert "HIT" in out

        # 3. work plan --explain-miss on changed param shows exact param diff!
        rc, out, err = _run_cli(
            [
                "plan",
                "cloud_demo.infer:run_infer",
                "--cas-dir",
                str(scratch1),
                "--models-lock",
                str(models_lock),
                "--input",
                f"raw={src}",
                "--param",
                "tag=v2",
                "--explain-miss",
            ]
        )
        assert rc == 0, err
        assert "MISS" in out
        assert "semantic_params.tag" in out and "'v1' -> 'v2'" in out

        # 4. Edit infer.py -> work plan --explain-miss pinpoints infer.py right beneath MISS!
        (pkg / "infer.py").write_text(
            "import work\n"
            "from work import File, Model, ModelRef, stage\n"
            "@stage(gpu='6g')\n"
            "def run_infer(\n"
            "    raw: File[None],\n"
            "    *, tag: str = 'v1',\n"
            "    weights: ModelRef = Model('tiny-net'),\n"
            ") -> File[None]:\n"
            "    out = work.output_dir() / 'pred.txt'\n"
            "    w = weights.path.read_text(encoding='utf-8')\n"
            "    out.write_text(f'{raw.path.read_text(\"utf-8\")}::{tag}::{w}', encoding='utf-8')\n"
            "    return File.from_path(out)\n",
            encoding="utf-8",
        )
        rc, out, err = _run_cli(
            [
                "plan",
                "cloud_demo.infer:run_infer",
                "--cas-dir",
                str(scratch1),
                "--models-lock",
                str(models_lock),
                "--input",
                f"raw={src}",
                "--explain-miss",
            ]
        )
        assert rc == 0, err
        assert "MISS" in out
        assert "cloud_demo/infer.py" in out
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "cloud_demo" or name.startswith("cloud_demo."):
                del sys.modules[name]


def test_cli_dataclass_param_coercion_and_validation(tmp_path: Path) -> None:
    pkg = tmp_path / "dc_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "cfg_stage.py").write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "from decimal import Decimal\n"
        "from pathlib import Path\n"
        "from typing import Literal\n"
        "import work\n"
        "from work import File, stage, workflow\n"
        "@dataclass(frozen=True)\n"
        "class SubCfg:\n"
        "    scale: Decimal = Decimal('1.0')\n"
        "    out_rel: Path = Path('out')\n"
        "@dataclass(frozen=True)\n"
        "class RoomCfg:\n"
        "    mapper: Literal['global', 'incremental'] = 'incremental'\n"
        "    tags: tuple[str, ...] = ()\n"
        "    sub: SubCfg = SubCfg()\n"
        "    fast: bool = False\n"
        "@stage\n"
        "def run_cfg(\n"
        "    inp: File[None],\n"
        "    *, cfg: RoomCfg | None = None,\n"
        "    extra=None,\n"
        ") -> File[None]:\n"
        "    out = work.output_dir() / 'cfg.txt'\n"
        "    if cfg is None:\n"
        "        body = f'none:{extra}'\n"
        "    else:\n"
        "        assert isinstance(cfg, RoomCfg)\n"
        "        assert isinstance(cfg.tags, tuple)\n"
        "        assert isinstance(cfg.sub, SubCfg)\n"
        "        assert isinstance(cfg.sub.scale, Decimal)\n"
        "        assert isinstance(cfg.sub.out_rel, Path)\n"
        "        body = (\n"
        "            f'{cfg.mapper}|{list(cfg.tags)}|{cfg.sub.scale}|'\n"
        "            f'{cfg.sub.out_rel.as_posix()}|{cfg.fast}|{extra}'\n"
        "        )\n"
        "    out.write_text(body, encoding='utf-8')\n"
        "    return File.from_path(out)\n"
        "@workflow\n"
        "def run_wf(inp: File[None], *, cfg: RoomCfg | None = None) -> File[None]:\n"
        "    return run_cfg.run(inp, cfg=cfg)\n",
        encoding="utf-8",
    )

    cas_dir = tmp_path / "cas"
    src = tmp_path / "in.txt"
    src.write_text("x", encoding="utf-8")
    cfg_json = (
        '{"mapper":"global","tags":["a","b"],'
        '"sub":{"scale":"2.5","out_rel":"mesh/v1"},"fast":true}'
    )

    sys.path.insert(0, str(tmp_path))
    try:
        # 1. work plan + work run on @stage with nested dataclass JSON + untyped param!
        rc, out, err = _run_cli(
            [
                "plan",
                "dc_demo.cfg_stage:run_cfg",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--param",
                f"cfg={cfg_json}",
                "--param",
                'extra={"raw":1}',
            ]
        )
        assert rc == 0, err
        assert "MISS" in out

        rc, out, err = _run_cli(
            [
                "run",
                "dc_demo.cfg_stage:run_cfg",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--param",
                f"cfg={cfg_json}",
                "--param",
                'extra={"raw":1}',
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["cfg.txt"].read_text(encoding="utf-8") == (
            "global|['a', 'b']|2.5|mesh/v1|True|{'raw': 1}"
        )

        # 2. @workflow also coerces dataclass param cleanly!
        rc, out, err = _run_cli(
            [
                "run",
                "dc_demo.cfg_stage:run_wf",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--param",
                'cfg={"mapper":"global"}',
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["cfg.txt"].read_text(encoding="utf-8").startswith(
            "global|[]|1.0|out"
        )

        # 3. Unknown dataclass field rejected clearly!
        rc, _, err = _run_cli(
            [
                "run",
                "dc_demo.cfg_stage:run_cfg",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--param",
                'cfg={"mapper":"global","unknown_knob":1}',
            ]
        )
        assert rc != 0
        assert "Unknown field(s) for RoomCfg: unknown_knob" in err

        # 4. null coerces cleanly to None!
        rc, out, err = _run_cli(
            [
                "run",
                "dc_demo.cfg_stage:run_cfg",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--param",
                "cfg=null",
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["cfg.txt"].read_text(encoding="utf-8") == "none:None"
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "dc_demo" or name.startswith("dc_demo."):
                del sys.modules[name]


def test_cli_local_autoloads_models_lock_pose_inputs_and_probes_hw(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import json
    import subprocess

    from work.hashing import sha256_bytes

    pkg = tmp_path / "local_conv_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "use_model.py").write_text(
        "import work\n"
        "from work import File, Model, ModelRef, stage\n"
        "@stage(gpu='6g')\n"
        "def run_m(inp: File[None], *, m: ModelRef = Model('demo-m')) -> File[None]:\n"
        "    out = work.output_dir() / 'm.txt'\n"
        "    out.write_text(m.path.read_text(encoding='utf-8'), encoding='utf-8')\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )

    pose_inputs = tmp_path / "pose_inputs"
    (pose_inputs / "ckpts").mkdir(parents=True)
    w_bytes = b"from-pose-inputs"
    (pose_inputs / "ckpts" / "demo.pt").write_bytes(w_bytes)
    (tmp_path / "models.lock.json").write_text(
        json.dumps(
            {
                "demo-m": {
                    "digest": sha256_bytes(w_bytes),
                    "size_bytes": len(w_bytes),
                    "kind": "blob",
                    "mount_path": "ckpts/demo.pt",
                    "source": "gcs://b/ckpts/demo.pt",
                }
            }
        ),
        encoding="utf-8",
    )
    src = tmp_path / "in.txt"
    src.write_text("hi", encoding="utf-8")
    cas_dir = tmp_path / "cas"

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("MODELS_ROOT", raising=False)
    monkeypatch.setenv("POSE_INPUTS", str(pose_inputs))

    # Mock nvidia-smi returning 16384 MiB so local plan probes real GPU VRAM!
    def _fake_run(*_a: Any, **_kw: Any) -> Any:
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="16384\n", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    probed = cli._probe_local_target()
    assert probed.vram_mb == 16384
    assert probed.ram_mb > 0

    sys.path.insert(0, str(tmp_path))
    try:
        # Omit BOTH --models-lock AND --models-root: auto-loads ./models.lock.json & POSE_INPUTS!
        rc, out, err = _run_cli(
            [
                "run",
                "local_conv_demo.use_model:run_m",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["m.txt"].read_text(encoding="utf-8") == "from-pose-inputs"

        rc, out, err = _run_cli(
            [
                "plan",
                "local_conv_demo.use_model:run_m",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
            ]
        )
        assert rc == 0, err
        assert "HIT" in out and "-> local ($0.00)" in out
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "local_conv_demo" or name.startswith("local_conv_demo."):
                del sys.modules[name]


def test_cli_env_lock_preserves_image_ref_and_hashes_pip_lockfiles(tmp_path: Path) -> None:
    from work import hash_lockfiles, load_env_lock

    plat = tmp_path / "platform.toml"
    plat.write_text(
        '[project]\nname = "pose"\ndefault_env = "pose"\n'
        '[envs.pose]\n'
        'image = "us-east4-docker.pkg.dev/demo/work/pose"\n'
        'base_abi = "cu130"\n'
        'uv_lock_group = "pose"\n'
        'cache_epoch = 2\n',
        encoding="utf-8",
    )
    lock_a = tmp_path / "geometry-linux.lock"
    lock_b = tmp_path / "clip-linux.lock"
    lock_a.write_bytes(b"numpy==2.1.0\r\ntorch==2.6.0\r\n")
    lock_b.write_bytes(b"open-clip-torch==2.29.0\n")

    # Order- and CRLF-independent pip lockfile hashing!
    h_ab = hash_lockfiles([lock_a, lock_b], "pose")
    h_ba = hash_lockfiles([lock_b, lock_a], "pose")
    assert h_ab == h_ba

    env_lock = tmp_path / "env.lock.json"
    d1 = "sha256:" + "a" * 64
    d2 = "sha256:" + "b" * 64
    rc, _, err = _run_cli(
        [
            "env",
            "lock",
            "pose",
            "--digest",
            d1,
            "--revision",
            "a1b2c3d",
            "--platform",
            str(plat),
            "--lock",
            str(env_lock),
            "--lockfile",
            str(lock_a),
            "--lockfile",
            str(lock_b),
        ]
    )
    assert rc == 0, err
    e1 = load_env_lock(env_lock).envs["pose"]
    assert e1.image_ref == f"us-east4-docker.pkg.dev/demo/work/pose@{d1}"
    assert e1.uv_lock_slice_hash == h_ab

    custom = tmp_path / "pins.txt"
    custom.write_text("numpy==2.1.0")
    args = ["env", "lock", "pose", "--digest", d1, "--platform", str(plat),
            "--lock", str(tmp_path / "custom.json"), "--lockfile", str(custom)]
    rc, _, err = _run_cli(args)
    assert rc != 0 and "lockfiles" in err
    plat.write_text(plat.read_text() + 'lockfiles = ["pins.txt"]\n')
    assert _run_cli(args)[0] == 0

    # Re-locking with ONLY --digest MUST preserve image_ref prefix AND uv_lock_slice_hash!
    rc, _, err = _run_cli(
        [
            "env",
            "lock",
            "pose",
            "--digest",
            d2,
            "--platform",
            str(plat),
            "--lock",
            str(env_lock),
        ]
    )
    assert rc == 0, err
    e2 = load_env_lock(env_lock).envs["pose"]
    assert e2.image_ref == f"us-east4-docker.pkg.dev/demo/work/pose@{d2}"
    assert e2.uv_lock_slice_hash == h_ab
    assert e2.env_compat_key == e1.env_compat_key

    # Explicit --image-ref overrides registry path cleanly.
    rc, _, err = _run_cli(
        [
            "env",
            "lock",
            "pose",
            "--digest",
            d2,
            "--image-ref",
            "gcr.io/custom/pose",
            "--platform",
            str(plat),
            "--lock",
            str(env_lock),
        ]
    )
    assert rc == 0, err
    assert load_env_lock(env_lock).envs["pose"].image_ref == f"gcr.io/custom/pose@{d2}"


def test_cli_repeated_sequence_and_mapping_inputs(tmp_path: Path) -> None:
    pkg = tmp_path / "multi_in_demo"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "from __future__ import annotations\n"
        "from collections.abc import Mapping\n"
        "import work\n"
        "from work import Dir, File, stage\n"
        "@stage\n"
        "def merge_videos(videos: tuple[File[None], ...]) -> File[None]:\n"
        "    assert isinstance(videos, tuple)\n"
        "    out = work.output_dir() / 'merged.txt'\n"
        "    body = ','.join(v.path.read_text(encoding='utf-8') for v in videos)\n"
        "    out.write_text(body, encoding='utf-8')\n"
        "    return File.from_path(out)\n"
        "@stage\n"
        "def bench_sweep(presets: Mapping[str, Dir[None]]) -> File[None]:\n"
        "    out = work.output_dir() / 'sweep.txt'\n"
        "    parts = [\n"
        "        f'{k}:{(d / \"val.txt\").read_text(encoding=\"utf-8\")}'\n"
        "        for k, d in sorted(presets.items())\n"
        "    ]\n"
        "    out.write_text('|'.join(parts), encoding='utf-8')\n"
        "    return File.from_path(out)\n"
        "@stage\n"
        "def single_file(raw: File[None]) -> File[None]:\n"
        "    return raw\n",
        encoding="utf-8",
    )

    v1, v2 = tmp_path / "a.txt", tmp_path / "b.txt"
    v1.write_text("vidA", encoding="utf-8")
    v2.write_text("vidB", encoding="utf-8")
    d1, d2 = tmp_path / "dir_a", tmp_path / "dir_b"
    d1.mkdir()
    d2.mkdir()
    (d1 / "val.txt").write_text("10", encoding="utf-8")
    (d2 / "val.txt").write_text("20", encoding="utf-8")
    cas_dir = tmp_path / "cas"

    sys.path.insert(0, str(tmp_path))
    try:
        # 1. Repeated --input videos=... preserves ALL entries as a tuple!
        rc, out, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:merge_videos",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"videos={v1}",
                "--input",
                f"videos={v2}",
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["merged.txt"].read_text(encoding="utf-8") == "vidA,vidB"

        # Single --input for tuple[File[None], ...] also wraps into 1-tuple!
        rc, out, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:merge_videos",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"videos={v1}",
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["merged.txt"].read_text(encoding="utf-8") == "vidA"

        # 2. Dotted mapping --input presets.room_a=... --input presets.room_b=...
        rc, out, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:bench_sweep",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"presets.room_a={d1}",
                "--input",
                f"presets.room_b={d2}",
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["sweep.txt"].read_text(encoding="utf-8") == (
            "room_a:10|room_b:20"
        )

        # 3. Bracket mapping --input presets[room_a]=... --input presets[room_b]=...
        rc, out, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:bench_sweep",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"presets[room_a]={d1}",
                "--input",
                f"presets[room_b]={d2}",
                "--pull",
                "all",
            ]
        )
        assert rc == 0, err
        assert _parse_pulled_views(out)["sweep.txt"].read_text(encoding="utf-8") == (
            "room_a:10|room_b:20"
        )

        # 4. Duplicate --input on scalar File[None] fails loudly instead of silently dropping!
        rc, _, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:single_file",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"raw={v1}",
                "--input",
                f"raw={v2}",
            ]
        )
        assert rc != 0
        assert "Duplicate --input" in err
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "multi_in_demo" or name.startswith("multi_in_demo."):
                del sys.modules[name]


def test_cli_workflow_auto_per_stage_routing_plan_run_pinned_and_local_modes(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import shutil
    import subprocess
    from collections.abc import Mapping
    from decimal import Decimal

    from work import (
        CloudRunPushExecutor,
        CloudRunTargetSpec,
        ExecutionStatus,
        GcsCasClient,
        TargetSpec,
        execute_run_spec,
        write_env_lock,
    )

    class _CliGcsTransport:
        def __init__(self, root: Path) -> None:
            self.root = root

        def _p(self, bucket: str, obj: str) -> Path:
            return self.root / bucket / Path(*obj.strip("/").split("/"))

        def exists(self, bucket: str, object_path: str) -> bool:
            return self._p(bucket, object_path).is_file()

        def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
            p = self._p(bucket, object_path)
            return p.read_bytes() if p.is_file() else None

        def write_bytes(
            self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return True

        def upload_file(
            self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, p)
            return True

        def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
            p = self._p(bucket, object_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)

        def list_objects(self, bucket: str, prefix: str) -> list[str]:
            broot = self.root / bucket
            if not broot.is_dir():
                return []
            norm = prefix.lstrip("/")
            return sorted(
                rel for fp in broot.rglob("*")
                if fp.is_file() and (rel := fp.relative_to(broot).as_posix()).startswith(norm)
            )

    class _CliJobTransport:
        def __init__(self, gcs: _CliGcsTransport, scratch: Path, app_src: Path) -> None:
            self.gcs = gcs
            self.scratch = scratch
            self.app_src = app_src
            self.starts: list[dict[str, Any]] = []
            self._st: dict[str, ExecutionStatus] = {}

        def start_execution(
            self,
            target: CloudRunTargetSpec,
            *,
            env_vars: Mapping[str, str],
            task_timeout_s: int,
        ) -> str:
            idx = len(self.starts) + 1
            name = f"{target.job}-exec-{idx:03d}"
            self.starts.append(
                {"name": name, "target": target.name, "timeout_s": task_timeout_s}
            )
            mount = target.gcs_cas_mount.rstrip("/") + "/"
            rel = env_vars["WORK_RUN_SPEC"][len(mount):]
            backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
            execute_run_spec(
                backing / Path(*rel.split("/")),
                cas_dir=self.scratch / f"c_{idx:03d}",
                backing_dir=backing,
                app_src=self.app_src,
            )
            self._st[name] = ExecutionStatus("succeeded")
            return name

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            return self._st[execution_name]

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            self._st[execution_name] = ExecutionStatus("cancelled", "cancelled")

    repo = tmp_path / "cli_het_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "clihet"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "stages.py").write_text(
        "from dataclasses import dataclass\n"
        "import work\n"
        "from work import Dir, File, Resources, stage, workflow\n"
        "@stage(resources=Resources(min_ram_mb=1024, gpu='none'))\n"
        "def s_a(raw: File[None]) -> Dir[None]:\n"
        "    out = work.output_dir() / 'a'\n"
        "    out.mkdir()\n"
        "    (out / 'a.txt').write_bytes(b'A:' + raw.path.read_bytes())\n"
        "    return Dir.from_path(out, filename='a_dir')\n"
        "@stage(resources=Resources(min_ram_mb=2048, gpu='required', min_vram_mb=16384))\n"
        "def s_b(a: Dir[None]) -> Dir[None]:\n"
        "    out = work.output_dir() / 'b'\n"
        "    out.mkdir()\n"
        "    (out / 'b.txt').write_bytes((a / 'a.txt').read_bytes() + b'->B_L4')\n"
        "    return Dir.from_path(out, filename='b_dir')\n"
        "@stage(\n"
        "    env='upscale',\n"
        "    resources=Resources(min_ram_mb=4096, gpu='required', min_vram_mb=48000),\n"
        ")\n"
        "def s_c(b: Dir[None]) -> Dir[None]:\n"
        "    out = work.output_dir() / 'c'\n"
        "    out.mkdir()\n"
        "    (out / 'c.txt').write_bytes((b / 'b.txt').read_bytes() + b'->C_BW')\n"
        "    return Dir.from_path(out, filename='c_dir')\n"
        "@stage(resources=Resources(min_ram_mb=1024, gpu='none'))\n"
        "def s_d(c: Dir[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'd.txt'\n"
        "    out.write_bytes((c / 'c.txt').read_bytes() + b'->D_LOCAL')\n"
        "    return File.from_path(out)\n"
        "@dataclass(frozen=True)\n"
        "class BundleOut:\n"
        "    cloud_c: Dir[None]\n"
        "    local_d: File[None]\n"
        "@workflow\n"
        "def run_all(raw: File[None]) -> BundleOut:\n"
        "    a = s_a.run(raw)\n"
        "    b = s_b.run(a)\n"
        "    c = s_c.run(b)\n"
        "    d = s_d.run(c)\n"
        "    return BundleOut(cloud_c=c, local_d=d)\n"
        "@stage(resources=Resources(min_ram_mb=4096, gpu='required', min_vram_mb=48000))\n"
        "def s_c_same_env(b: Dir[None]) -> Dir[None]:\n"
        "    out = work.output_dir() / 'c_pose'\n"
        "    out.mkdir()\n"
        "    (out / 'c.txt').write_bytes((b / 'b.txt').read_bytes() + b'->C_POSE_BW')\n"
        "    return Dir.from_path(out, filename='c_pose_dir')\n"
        "@workflow\n"
        "def run_single_env(raw: File[None]) -> File[None]:\n"
        "    a = s_a.run(raw)\n"
        "    b = s_b.run(a)\n"
        "    c = s_c_same_env.run(b)\n"
        "    return s_d.run(c)\n",
        encoding="utf-8",
    )
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "clihet"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["clihet"]\n'
        '[envs.upscale]\nimage = "pose/up"\nbase_abi = "cu130"\ncode_roots = ["clihet"]\n'
        '[targets.cloudrun-l4]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-east4"\n'
        'job = "pose-stage"\nbucket = "bucket-e4"\n'
        'vram_mb = 22528\nram_mb = 32768\ncost_usd_per_hour = "1.42"\nmax_timeout_s = 10800\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "bucket-bw"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "v1"], check=True, capture_output=True
    )
    rev1 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    gcs = _CliGcsTransport(tmp_path / "gcs_cli_het")
    jobs = _CliJobTransport(gcs, tmp_path / "scratch_cli_het", repo)
    monkeypatch.setattr(
        cli,
        "_probe_local_target",
        lambda: TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768),
    )
    monkeypatch.setattr(
        cli,
        "_make_cloudrun_executor",
        lambda cr_target, platform, args, *, local_store, stderr: CloudRunPushExecutor(
            cr_target,
            platform,
            env_lock=cli._load_env_lock_for_cli(args, repo_root=repo),
            repo_root=repo,
            dirty=True if args.dirty else (False if args.clean else None),
            clean=bool(args.clean),
            budget_usd=Decimal(args.budget),
            cas_client=GcsCasClient(cr_target.bucket, cr_target.cas_prefix, transport=gcs),
            job_transport=jobs,
            local_store=local_store,
            poll_interval_s=0.0,
            stderr=stderr,
        ),
    )

    src = tmp_path / "scan.bin"
    src.write_bytes(b"ROOM42")

    sys.path.insert(0, str(repo))
    try:
        # 1. `work plan` under default `--target auto`:
        #    - fails closed at --budget 0.00 while printing full per-stage routing table!
        rc, out, err = _run_cli(
            ["plan", "clihet.stages:run_all", "--platform", str(plat), "--budget", "0.00"]
        )
        assert rc != 0 and "exceed budget $0.00" in err
        assert "clihet__stages__s_a" in out and "-> local ($0.00)" in out
        assert "clihet__stages__s_b" in out and "BLOCKED" in out
        assert "clihet__stages__s_c" in out and "BLOCKED" in out

        #    - succeeds at --budget 2.00 and shows exact local -> L4 -> Blackwell -> local routing!
        rc, out, err = _run_cli(
            ["plan", "clihet.stages:run_all", "--platform", str(plat), "--budget", "2.00"]
        )
        assert rc == 0, err
        assert "auto per-stage routing" in out
        assert "clihet__stages__s_a" in out and "-> local ($0.00)" in out
        assert "clihet__stages__s_b" in out and (
            "-> cloudrun-l4 (est UNKNOWN; max <=$2.00; $1.42/hr; timeout<=" in out
        )
        assert "clihet__stages__s_c" in out and (
            "-> cloudrun-blackwell (est UNKNOWN; max <=$2.00; $3.19/hr; timeout<=" in out
        )
        assert "clihet__stages__s_d" in out and (
            "-> local (UNKNOWN)" in out and "[xfer: UNKNOWN/UNKNOWN]" in out
        )

        #    - `work plan --clean` fails closed when secondary stage env `upscale` is unlocked!
        partial_lock = tmp_path / "partial.lock.json"
        write_env_lock(
            partial_lock, "pose", image_digest="sha256:" + "1" * 64,
            base_abi="cu130", uv_lock_slice_hash="sha256:" + "2" * 64, image_revision=rev1,
        )
        rc, _, err = _run_cli(
            [
                "plan", "clihet.stages:run_all", "--platform", str(plat),
                "--budget", "2.00", "--clean", "--env-lock", str(partial_lock),
            ]
        )
        assert rc != 0 and "upscale" in err

        write_env_lock(
            partial_lock, "upscale", image_digest="sha256:" + "3" * 64,
            base_abi="cu130", uv_lock_slice_hash="sha256:" + "4" * 64, image_revision=rev1,
        )
        rc, _, err = _run_cli(
            [
                "plan", "clihet.stages:run_all", "--platform", str(plat),
                "--budget", "2.00", "--clean", "--env-lock", str(partial_lock),
            ]
        )
        assert rc == 0, err

        # 2. `work run` under default `--target auto`: routes B -> L4, C -> BW, A & D -> local,
        #    and pulls BOTH Cloud Run Dir `cloud_c` and local File `local_d` into local CAS views!
        cas_auto = tmp_path / "cas_auto"
        rc, out, err = _run_cli(
            [
                "run", "clihet.stages:run_all", "--platform", str(plat),
                "--budget", "2.00", "--clean", "--env-lock", str(partial_lock),
                "--cas-dir", str(cas_auto), "--input", f"raw={src}", "--pull", "all",
            ]
        )
        assert rc == 0, err
        assert [s["target"] for s in jobs.starts] == ["cloudrun-l4", "cloudrun-blackwell"]
        views_auto = _parse_pulled_views(out)
        assert views_auto["local_d"].read_bytes() == b"A:ROOM42->B_L4->C_BW->D_LOCAL"
        assert (views_auto["cloud_c"] / "c.txt").read_bytes() == b"A:ROOM42->B_L4->C_BW"

        # Invalidate ONLY downstream local `s_d` in `cas_auto` so `s_d` is a cold MISS while
        # upstream `s_a` (local) + `s_b` (L4 GCS AC) + `s_c` (Blackwell GCS AC) are cached:
        # `work plan --budget 0.00` SUCCEEDS (`rc == 0`), reporting HIT ($0.00) on L4 & BW and
        # MISS -> local ($0.00) on `s_d`!
        with LocalStore(cas_auto) as st_inv:
            for ak_d, _ in st_inv.ac_get_history("clihet__stages__s_d", limit=4):
                st_inv.ac_invalidate(ak_d, dirty=False)
        rc, out_p0, err = _run_cli(
            [
                "plan", "clihet.stages:run_all", "--platform", str(plat),
                "--budget", "0.00", "--clean", "--env-lock", str(partial_lock),
                "--cas-dir", str(cas_auto), "--input", f"raw={src}",
            ]
        )
        assert rc == 0, err
        assert "-> cloudrun-l4 ($0.00)" in out_p0
        assert "-> cloudrun-blackwell ($0.00)" in out_p0
        assert "clihet__stages__s_d" in out_p0 and "MISS" in out_p0

        # And `work run --budget 0.00` SUCCEEDS even in a 100% cold `cas_cold_local` (running
        # BOTH local `s_a` and local `s_d` cold for $0.00 while hitting L4 & BW GCS AC for $0.00)!
        cas_cold_local = tmp_path / "cas_cold_local"
        rc, out_auto2, err = _run_cli(
            [
                "run", "clihet.stages:run_all", "--platform", str(plat),
                "--budget", "0.00", "--clean", "--env-lock", str(partial_lock),
                "--cas-dir", str(cas_cold_local), "--input", f"raw={src}", "--pull", "local_d",
            ]
        )
        assert rc == 0, err
        assert len(jobs.starts) == 2
        assert _parse_pulled_views(out_auto2)["local_d"].read_bytes() == (
            b"A:ROOM42->B_L4->C_BW->D_LOCAL"
        )

        # 3. Explicit `--target local` runs all 4 stages locally with ZERO Cloud Run launches!
        rc, out_local, err = _run_cli(
            [
                "run", "clihet.stages:run_all", "--platform", str(plat), "--target", "local",
                "--cas-dir", str(tmp_path / "cas_loc"), "--input", f"raw={src}",
                "--pull", "local_d",
            ]
        )
        assert rc == 0, err
        assert len(jobs.starts) == 2
        assert _parse_pulled_views(out_local)["local_d"].read_bytes() == (
            b"A:ROOM42->B_L4->C_BW->D_LOCAL"
        )

        # 4a. Multi-env workflow (`pose` + `upscale`) pinned to single-container
        #     `--target cloudrun-blackwell` fails closed BEFORE launch in BOTH `plan` & `run`!
        rc, _, err = _run_cli(
            [
                "plan", "clihet.stages:run_all", "--platform", str(plat),
                "--target", "cloudrun-blackwell", "--budget", "2.00",
                "--clean", "--env-lock", str(partial_lock),
                "--cas-dir", str(tmp_path / "cas_pin_bad"), "--input", f"raw={src}",
            ]
        )
        assert rc != 0 and "use --target auto" in err
        assert len(jobs.starts) == 2

        rc, _, err = _run_cli(
            [
                "run", "clihet.stages:run_all", "--platform", str(plat),
                "--target", "cloudrun-blackwell", "--budget", "2.00",
                "--clean", "--env-lock", str(partial_lock),
                "--cas-dir", str(tmp_path / "cas_pin_bad"), "--input", f"raw={src}",
            ]
        )
        assert rc != 0 and "use --target auto" in err
        assert len(jobs.starts) == 2

        # 4b. Single-env 4-stage workflow pinned to `--target cloudrun-blackwell` executes in 1 job!
        rc, out_pin, err = _run_cli(
            [
                "run", "clihet.stages:run_single_env", "--platform", str(plat),
                "--target", "cloudrun-blackwell", "--budget", "2.00",
                "--clean", "--env-lock", str(partial_lock),
                "--cas-dir", str(tmp_path / "cas_pin"), "--input", f"raw={src}",
                "--pull", "all",
            ]
        )
        assert rc == 0, err
        assert len(jobs.starts) == 3 and jobs.starts[-1]["target"] == "cloudrun-blackwell"
        assert _parse_pulled_views(out_pin)["d.txt"].read_bytes() == (
            b"A:ROOM42->B_L4->C_POSE_BW->D_LOCAL"
        )
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "clihet" or name.startswith("clihet."):
                del sys.modules[name]


def test_cli_reviewer_comprehension_helper_clean_and_workflow_body_resource_override(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import shutil
    import subprocess
    from collections.abc import Mapping
    from decimal import Decimal

    from work import (
        CloudRunPushExecutor,
        CloudRunTargetSpec,
        ExecutionStatus,
        GcsCasClient,
        TargetSpec,
        execute_run_spec,
        write_env_lock,
    )

    class _SimGcs:
        def __init__(self, root: Path) -> None:
            self.root = root

        def _p(self, bucket: str, obj: str) -> Path:
            return self.root / bucket / Path(*obj.strip("/").split("/"))

        def exists(self, bucket: str, object_path: str) -> bool:
            return self._p(bucket, object_path).is_file()

        def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
            p = self._p(bucket, object_path)
            return p.read_bytes() if p.is_file() else None

        def write_bytes(
            self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return True

        def upload_file(
            self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, p)
            return True

        def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
            p = self._p(bucket, object_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)

        def list_objects(self, bucket: str, prefix: str) -> list[str]:
            broot = self.root / bucket
            if not broot.is_dir():
                return []
            norm = prefix.lstrip("/")
            return sorted(
                rel for fp in broot.rglob("*")
                if fp.is_file() and (rel := fp.relative_to(broot).as_posix()).startswith(norm)
            )

    class _SimJobs:
        def __init__(self, gcs: _SimGcs, scratch: Path, app_src: Path) -> None:
            self.gcs = gcs
            self.scratch = scratch
            self.app_src = app_src
            self.count = 0

        def start_execution(
            self,
            target: CloudRunTargetSpec,
            *,
            env_vars: Mapping[str, str],
            task_timeout_s: int,
        ) -> str:
            self.count += 1
            mount = target.gcs_cas_mount.rstrip("/") + "/"
            rel = env_vars["WORK_RUN_SPEC"][len(mount):]
            backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
            execute_run_spec(
                backing / Path(*rel.split("/")),
                cas_dir=self.scratch / f"c_{self.count:03d}",
                backing_dir=backing,
                app_src=self.app_src,
            )
            return f"{target.job}-{self.count}"

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            return ExecutionStatus("succeeded")

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            return None

    repo = tmp_path / "rev_cli_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "revpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    # Secondary env stage defined in leaf_mod.py, invoked ONLY via a cross-module helper
    # AND inside a list comprehension in wf_mod.py!
    (pkg / "leaf_mod.py").write_text(
        "import work\n"
        "from work import File, Resources, stage\n"
        "def _adaptive_res(*, big_gpu: bool = False) -> Resources:\n"
        "    if big_gpu:\n"
        "        return Resources(min_ram_mb=8192, gpu='required', min_vram_mb=49152)\n"
        "    return Resources(min_ram_mb=1024, gpu='required', min_vram_mb=4096)\n"
        "@stage(resources=_adaptive_res)\n"
        "def adaptive_stage(inp: File[None], *, big_gpu: bool = False) -> File[None]:\n"
        "    return inp\n"
        "@stage(env='upscale', resources=Resources(min_ram_mb=1024, gpu='none'))\n"
        "def secondary_stage(inp: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'sec.txt'\n"
        "    out.write_bytes(b'SEC:' + inp.path.read_bytes())\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    (pkg / "helper_mod.py").write_text(
        "from work import File\n"
        "from revpkg.leaf_mod import secondary_stage\n"
        "def dispatch_via_helper(item: File[None]) -> File[None]:\n"
        "    return secondary_stage.run(item)\n",
        encoding="utf-8",
    )
    (pkg / "wf_mod.py").write_text(
        "from work import File, workflow\n"
        "from revpkg.helper_mod import dispatch_via_helper\n"
        "from revpkg.leaf_mod import adaptive_stage\n"
        "@workflow\n"
        "def run_hidden_env_comp(raw: File[None]) -> File[None]:\n"
        "    outs = [dispatch_via_helper(x) for x in (raw,)]\n"
        "    return outs[0]\n"
        "@workflow\n"
        "def run_override_big_gpu(raw: File[None]) -> File[None]:\n"
        "    return adaptive_stage.run(raw, big_gpu=True)\n",
        encoding="utf-8",
    )
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "rev"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["revpkg"]\n'
        '[envs.upscale]\nimage = "pose/up"\nbase_abi = "cu130"\ncode_roots = ["revpkg"]\n'
        '[targets.cloudrun-l4]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-east4"\n'
        'job = "pose-stage"\nbucket = "demo-bucket"\n'
        'vram_mb = 22528\nram_mb = 32768\ncost_usd_per_hour = "1.42"\nmax_timeout_s = 10800\n'
        '[targets.cloudrun-blackwell]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-central1"\n'
        'job = "pose-stage-blackwell"\nbucket = "demo-bucket"\n'
        'vram_mb = 91136\nram_mb = 81920\ncost_usd_per_hour = "3.19"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "c1"], check=True, capture_output=True
    )
    rev1 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "c2"], check=True, capture_output=True
    )
    rev2 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    # Lock `pose` to rev2 (HEAD), leave `upscale` unlocked (and then stale at rev1)!
    lock_p = tmp_path / "env.lock.json"
    write_env_lock(
        lock_p, "pose", image_digest="sha256:" + "1" * 64,
        base_abi="cu130", uv_lock_slice_hash="sha256:" + "2" * 64, image_revision=rev2,
    )
    src = tmp_path / "in.bin"
    src.write_bytes(b"IN")

    sim_gcs = _SimGcs(tmp_path / "sim_gcs_rev")
    sim_jobs = _SimJobs(sim_gcs, tmp_path / "sim_scratch_rev", repo)
    monkeypatch.setattr(
        cli,
        "_probe_local_target",
        lambda: TargetSpec("local", "local", "local", vram_mb=16384, ram_mb=32768),
    )
    monkeypatch.setattr(
        cli,
        "_make_cloudrun_executor",
        lambda cr_target, platform, args, *, local_store, stderr: CloudRunPushExecutor(
            cr_target,
            platform,
            env_lock=cli._load_env_lock_for_cli(args, repo_root=repo),
            repo_root=repo,
            dirty=True if args.dirty else (False if args.clean else None),
            clean=bool(args.clean),
            budget_usd=Decimal(args.budget),
            cas_client=GcsCasClient(cr_target.bucket, cr_target.cas_prefix, transport=sim_gcs),
            job_transport=sim_jobs,
            local_store=local_store,
            poll_interval_s=0.0,
            stderr=stderr,
        ),
    )

    sys.path.insert(0, str(repo))
    try:
        # 1. Secondary env inside comprehension + cross-module helper fails closed on `--clean`
        #    for BOTH `--target cloudrun-blackwell`, `--target local`, and `--target auto`!
        for subcmd in ("run", "plan"):
            for tgt_args in (
                ["--target", "cloudrun-blackwell", "--budget", "2.00"],
                ["--target", "local"],
                ["--target", "auto", "--budget", "2.00"],
            ):
                rc, _, err = _run_cli(
                    [
                        subcmd, "revpkg.wf_mod:run_hidden_env_comp", "--platform", str(plat),
                        "--clean", "--env-lock", str(lock_p),
                        "--cas-dir", str(tmp_path / "cas_c"), "--input", f"raw={src}",
                        *tgt_args,
                    ]
                )
                assert rc != 0 and "upscale" in err, (subcmd, tgt_args, err)

        # Lock `upscale` to STALE `rev1` -> STILL fails closed on revision mismatch in local/auto
        # and plan, and fails closed via container `pinned_env` on pinned cloudrun-blackwell run!
        write_env_lock(
            lock_p, "upscale", image_digest="sha256:" + "3" * 64,
            base_abi="cu130", uv_lock_slice_hash="sha256:" + "4" * 64, image_revision=rev1,
        )
        for subcmd, tgt_args, expected_msg in (
            ("plan", ["--target", "cloudrun-blackwell", "--budget", "2.00"], "image revision"),
            ("plan", ["--target", "local"], "image revision"),
            ("run", ["--target", "local"], "image revision"),
            ("run", ["--target", "auto", "--budget", "2.00"], "image revision"),
            ("run", ["--target", "cloudrun-blackwell", "--budget", "2.00"], "use --target auto"),
        ):
            rc, _, err = _run_cli(
                [
                    subcmd, "revpkg.wf_mod:run_hidden_env_comp", "--platform", str(plat),
                    "--clean", "--env-lock", str(lock_p),
                    "--cas-dir", str(tmp_path / "cas_c2"), "--input", f"raw={src}",
                    *tgt_args,
                ]
            )
            assert rc != 0 and expected_msg in err, (subcmd, tgt_args, err)

        # Lock `upscale` to `rev2` (HEAD) -> `--target local --clean` now succeeds!
        write_env_lock(
            lock_p, "upscale", image_digest="sha256:" + "3" * 64,
            base_abi="cu130", uv_lock_slice_hash="sha256:" + "4" * 64, image_revision=rev2,
        )
        rc, _, err = _run_cli(
            [
                "run", "revpkg.wf_mod:run_hidden_env_comp", "--platform", str(plat),
                "--target", "local", "--clean", "--env-lock", str(lock_p),
                "--cas-dir", str(tmp_path / "cas_ok"), "--input", f"raw={src}",
            ]
        )
        assert rc == 0, err

        # 2. Workflow body overriding `adaptive_stage.run(raw, big_gpu=True)` (48 GiB > 16 GiB
        #    local & 22 GiB L4, vs default `big_gpu=False` = 4 GiB) is planned accurately by
        #    DryRunPlanExecutor -> routes to `cloudrun-blackwell` (and blocks at $0.00)!
        rc, out0, err0 = _run_cli(
            [
                "plan", "revpkg.wf_mod:run_override_big_gpu",
                "--platform", str(plat), "--budget", "0.00",
            ]
        )
        assert rc != 0 and "exceed budget $0.00" in err0
        assert "vram>=49152MB" in out0 and "BLOCKED" in out0

        rc, out2, err2 = _run_cli(
            [
                "plan", "revpkg.wf_mod:run_override_big_gpu",
                "--platform", str(plat), "--budget", "2.00",
            ]
        )
        assert rc == 0, err2
        assert "vram>=49152MB" in out2 and "-> cloudrun-blackwell" in out2
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "revpkg" or name.startswith("revpkg."):
                del sys.modules[name]


def test_cli_dynamic_workflow_validated_dataclass_indexing_meta_and_non_default_env_clean(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import shutil
    import subprocess
    from collections.abc import Mapping
    from decimal import Decimal

    from work import (
        CloudRunPushExecutor,
        CloudRunTargetSpec,
        ExecutionStatus,
        GcsCasClient,
        TargetSpec,
        execute_run_spec,
        write_env_lock,
    )

    class _DynGcs:
        def __init__(self, root: Path) -> None:
            self.root = root

        def _p(self, bucket: str, obj: str) -> Path:
            return self.root / bucket / Path(*obj.strip("/").split("/"))

        def exists(self, bucket: str, object_path: str) -> bool:
            return self._p(bucket, object_path).is_file()

        def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
            p = self._p(bucket, object_path)
            return p.read_bytes() if p.is_file() else None

        def write_bytes(
            self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return True

        def upload_file(
            self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, p)
            return True

        def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
            p = self._p(bucket, object_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)

        def list_objects(self, bucket: str, prefix: str) -> list[str]:
            broot = self.root / bucket
            if not broot.is_dir():
                return []
            norm = prefix.lstrip("/")
            return sorted(
                rel for fp in broot.rglob("*")
                if fp.is_file() and (rel := fp.relative_to(broot).as_posix()).startswith(norm)
            )

    class _DynJobs:
        def __init__(self, gcs: _DynGcs, scratch: Path, app_src: Path) -> None:
            self.gcs = gcs
            self.scratch = scratch
            self.app_src = app_src
            self.count = 0

        def start_execution(
            self,
            target: CloudRunTargetSpec,
            *,
            env_vars: Mapping[str, str],
            task_timeout_s: int,
        ) -> str:
            self.count += 1
            mount = target.gcs_cas_mount.rstrip("/") + "/"
            rel = env_vars["WORK_RUN_SPEC"][len(mount):]
            backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
            execute_run_spec(
                backing / Path(*rel.split("/")),
                cas_dir=self.scratch / f"c_{self.count:03d}",
                backing_dir=backing,
                app_src=self.app_src,
            )
            return f"{target.job}-{self.count}"

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            return ExecutionStatus("succeeded")

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            return None

    repo = tmp_path / "dyn_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "dynpkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "pipe.py").write_text(
        "from dataclasses import dataclass\n"
        "import work\n"
        "from work import File, Resources, stage, workflow\n"
        "@dataclass(frozen=True)\n"
        "class ClipMeta:\n"
        "    fps: int\n"
        "    tag: str\n"
        "    def __post_init__(self) -> None:\n"
        "        if self.fps <= 0 or not self.tag:\n"
        "            raise ValueError('fps must be > 0 and tag non-empty')\n"
        "@dataclass(frozen=True)\n"
        "class ValidatedSummary:\n"
        "    count: int\n"
        "    first_file: File[ClipMeta]\n"
        "    def __post_init__(self) -> None:\n"
        "        if self.count < 1:\n"
        "            raise ValueError('count must be >= 1')\n"
        "@stage(resources=Resources(min_ram_mb=512, gpu='none'))\n"
        "def split_chunks(raw: File[None]) -> list[File[ClipMeta]]:\n"
        "    out0 = work.output_dir() / 'c0.bin'\n"
        "    out1 = work.output_dir() / 'c1.bin'\n"
        "    data = raw.path.read_bytes()\n"
        "    out0.write_bytes(data + b':0')\n"
        "    out1.write_bytes(data + b':1')\n"
        "    return [\n"
        "        File.from_path(out0, meta=ClipMeta(fps=60, tag='hi')),\n"
        "        File.from_path(out1, meta=ClipMeta(fps=30, tag='lo')),\n"
        "    ]\n"
        "@stage(resources=Resources(min_ram_mb=512, gpu='none'))\n"
        "def make_summary(raw: File[None]) -> ValidatedSummary:\n"
        "    out = work.output_dir() / 'sum.bin'\n"
        "    out.write_bytes(raw.path.read_bytes() + b':SUM')\n"
        "    return ValidatedSummary(\n"
        "        count=2, first_file=File.from_path(out, meta=ClipMeta(fps=48, tag='s'))\n"
        "    )\n"
        "@stage(resources=Resources(min_ram_mb=2048, gpu='required', min_vram_mb=16384))\n"
        "def refine_gpu(clip: File[ClipMeta], *, fps: int) -> File[None]:\n"
        "    out = work.output_dir() / 'final.bin'\n"
        "    out.write_bytes(clip.path.read_bytes() + f':GPU@{fps}'.encode())\n"
        "    return File.from_path(out)\n"
        "@stage(env='upscale', resources=Resources(min_ram_mb=512, gpu='none'))\n"
        "def upscale_only_stage(raw: File[None]) -> File[None]:\n"
        "    out = work.output_dir() / 'up_only.bin'\n"
        "    out.write_bytes(b'UP_ONLY:' + raw.path.read_bytes())\n"
        "    return File.from_path(out)\n"
        "@workflow\n"
        "def wf_chunks_and_meta(raw: File[None]) -> File[None]:\n"
        "    chunks = split_chunks.run(raw)\n"
        "    first = chunks[0]\n"
        "    fps = first.meta.fps if first.meta is not None else 0\n"
        "    return refine_gpu.run(first, fps=fps)\n"
        "@workflow\n"
        "def wf_validated_dc(raw: File[None]) -> File[None]:\n"
        "    summary = make_summary.run(raw)\n"
        "    assert summary.count >= 1\n"
        "    fps = summary.first_file.meta.fps if summary.first_file.meta is not None else 0\n"
        "    return refine_gpu.run(summary.first_file, fps=fps)\n"
        "@workflow\n"
        "def wf_upscale_only(raw: File[None]) -> File[None]:\n"
        "    return upscale_only_stage.run(raw)\n"
        "@workflow\n"
        "def wf_empty(raw: File[None]) -> File[None]:\n"
        "    return raw\n",
        encoding="utf-8",
    )
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "dyn"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["dynpkg"]\n'
        '[envs.upscale]\nimage = "pose/up"\nbase_abi = "cu130"\ncode_roots = ["dynpkg"]\n'
        '[targets.cloudrun-l4]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-east4"\n'
        'job = "pose-stage"\nbucket = "demo-bucket"\n'
        'vram_mb = 22528\nram_mb = 32768\ncost_usd_per_hour = "1.42"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "c1"], check=True, capture_output=True
    )
    rev1 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "c2"], check=True, capture_output=True
    )
    rev2 = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    full_lock = tmp_path / "full.lock.json"
    write_env_lock(
        full_lock, "pose", image_digest="sha256:" + "1" * 64,
        base_abi="cu130", uv_lock_slice_hash="sha256:" + "2" * 64, image_revision=rev2,
    )
    write_env_lock(
        full_lock, "upscale", image_digest="sha256:" + "3" * 64,
        base_abi="cu130", uv_lock_slice_hash="sha256:" + "4" * 64, image_revision=rev2,
    )

    # Lock ONLY `upscale` to rev2, leave `pose` (default_env) STALE at rev1!
    upscale_only_lock = tmp_path / "upscale_only.lock.json"
    write_env_lock(
        upscale_only_lock, "pose", image_digest="sha256:" + "1" * 64,
        base_abi="cu130", uv_lock_slice_hash="sha256:" + "2" * 64, image_revision=rev1,
    )
    write_env_lock(
        upscale_only_lock, "upscale", image_digest="sha256:" + "3" * 64,
        base_abi="cu130", uv_lock_slice_hash="sha256:" + "4" * 64, image_revision=rev2,
    )

    gcs = _DynGcs(tmp_path / "gcs_dyn")
    jobs = _DynJobs(gcs, tmp_path / "scratch_dyn", repo)
    monkeypatch.setattr(
        cli,
        "_probe_local_target",
        lambda: TargetSpec("local", "local", "local", vram_mb=8192, ram_mb=32768),
    )
    monkeypatch.setattr(
        cli,
        "_make_cloudrun_executor",
        lambda cr_target, platform, args, *, local_store, stderr: CloudRunPushExecutor(
            cr_target,
            platform,
            env_lock=cli._load_env_lock_for_cli(args, repo_root=repo),
            repo_root=repo,
            dirty=True if args.dirty else (False if args.clean else None),
            clean=bool(args.clean),
            budget_usd=Decimal(args.budget),
            cas_client=GcsCasClient(cr_target.bucket, cr_target.cas_prefix, transport=gcs),
            job_transport=jobs,
            local_store=local_store,
            poll_interval_s=0.0,
            stderr=stderr,
        ),
    )

    src = tmp_path / "clip.bin"
    src.write_bytes(b"VID")

    sys.path.insert(0, str(repo))
    try:
        # 1. Cold `work plan` on dynamic `@workflow`s indexing `chunks[0]`, reading `out.meta.fps`,
        #    and returning `__post_init__`-validated dataclass `ValidatedSummary` succeeds cleanly
        #    (no ValueError/IndexError/AttributeError) and marks partial trace!
        for wf_ref in ("dynpkg.pipe:wf_chunks_and_meta", "dynpkg.pipe:wf_validated_dc"):
            for tgt_args in (
                ["--target", "auto", "--budget", "2.00"],
                ["--target", "local"],
                ["--target", "cloudrun-l4", "--budget", "2.00"],
            ):
                rc, out, err = _run_cli(
                    [
                        "plan", wf_ref, "--platform", str(plat), "--clean",
                        "--env-lock", str(full_lock),
                        "--cas-dir", str(tmp_path / "cas_cold_plan"),
                        "--input", f"raw={src}", *tgt_args,
                    ]
                )
                assert rc == 0, (wf_ref, tgt_args, err)
                assert "dynamic branch depends on uncached stage output" in out

        # 2. Cold `work run --clean` works NATIVELY for dynamic `@workflow`s under `--target auto`,
        #    `--target local`, AND pinned `--target cloudrun-l4`!
        cas_run = tmp_path / "cas_dyn_run"
        for wf_ref, expected in (
            ("dynpkg.pipe:wf_chunks_and_meta", b"VID:0:GPU@60"),
            ("dynpkg.pipe:wf_validated_dc", b"VID:SUM:GPU@48"),
        ):
            for tgt_args in (
                ["--target", "auto", "--budget", "2.00"],
                ["--target", "cloudrun-l4", "--budget", "2.00"],
                ["--target", "local"],
            ):
                rc, out_dyn, err = _run_cli(
                    [
                        "run", wf_ref, "--platform", str(plat), "--clean",
                        "--env-lock", str(full_lock),
                        "--cas-dir", str(cas_run), "--input", f"raw={src}",
                        "--pull", "all", *tgt_args,
                    ]
                )
                assert rc == 0, (wf_ref, tgt_args, err)
                assert _parse_pulled_views(out_dyn)["final.bin"].read_bytes() == expected

        # 3. Warm `work plan` hits cache on upstream stage (never builds symbolic proxy on HIT!)
        #    and traces all the way through `refine_gpu` completely!
        for wf_ref in ("dynpkg.pipe:wf_chunks_and_meta", "dynpkg.pipe:wf_validated_dc"):
            rc, out_warm, err = _run_cli(
                [
                    "plan", wf_ref, "--platform", str(plat), "--clean",
                    "--env-lock", str(full_lock), "--budget", "0.00",
                    "--cas-dir", str(cas_run), "--input", f"raw={src}",
                ]
            )
            assert rc == 0, (wf_ref, err)
            assert "refine_gpu" in out_warm
            assert "dynamic branch" not in out_warm

        # 4. Non-default-env-only `@workflow` (`upscale`) under `--clean` succeeds even when
        #    `default_env` (`pose`) is STALE at rev1 (no spurious default_env check)!
        for subcmd in ("plan", "run"):
            for tgt_args in (["--target", "local"], ["--target", "auto", "--budget", "2.00"]):
                rc, _, err = _run_cli(
                    [
                        subcmd, "dynpkg.pipe:wf_upscale_only", "--platform", str(plat),
                        "--clean", "--env-lock", str(upscale_only_lock),
                        "--cas-dir", str(tmp_path / "cas_up"), "--input", f"raw={src}",
                        *tgt_args,
                    ]
                )
                assert rc == 0, (subcmd, tgt_args, err)

        # 5. Empty 0-stage `@workflow` under `--clean` STILL validates `default_env` (`pose`)!
        for subcmd in ("plan", "run"):
            for tgt_args in (
                ["--target", "local"],
                ["--target", "auto", "--budget", "2.00"],
                ["--target", "cloudrun-l4", "--budget", "2.00"],
            ):
                rc, _, err = _run_cli(
                    [
                        subcmd, "dynpkg.pipe:wf_empty", "--platform", str(plat),
                        "--clean", "--env-lock", str(upscale_only_lock),
                        "--cas-dir", str(tmp_path / "cas_emp"), "--input", f"raw={src}",
                        *tgt_args,
                    ]
                )
                assert rc != 0 and "image revision" in err, (subcmd, tgt_args, err)
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "dynpkg" or name.startswith("dynpkg."):
                del sys.modules[name]


def test_cli_r3_single_stage_auto_hits_local_store_at_zero_budget_and_explain_miss(
    tmp_path: Path, monkeypatch: Any
) -> None:
    import importlib
    import shutil
    import subprocess
    from collections.abc import Mapping
    from decimal import Decimal

    from work import (
        CloudRunPushExecutor,
        CloudRunTargetSpec,
        ExecutionStatus,
        File,
        GcsCasClient,
        LocalInProcExecutor,
        LocalStore,
        TargetSpec,
        execute_run_spec,
        use_executor,
    )
    from work.hashing import sha256_bytes

    class _Gcs:
        def __init__(self, root: Path) -> None:
            self.root = root

        def _p(self, bucket: str, obj: str) -> Path:
            return self.root / bucket / Path(*obj.strip("/").split("/"))

        def exists(self, bucket: str, object_path: str) -> bool:
            return self._p(bucket, object_path).is_file()

        def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
            p = self._p(bucket, object_path)
            return p.read_bytes() if p.is_file() else None

        def write_bytes(
            self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            return True

        def upload_file(
            self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
        ) -> bool:
            p = self._p(bucket, object_path)
            if if_not_exists and p.is_file():
                return False
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, p)
            return True

        def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
            p = self._p(bucket, object_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dest)

        def list_objects(self, bucket: str, prefix: str) -> list[str]:
            broot = self.root / bucket
            if not broot.is_dir():
                return []
            norm = prefix.lstrip("/")
            return sorted(
                rel for fp in broot.rglob("*")
                if fp.is_file() and (rel := fp.relative_to(broot).as_posix()).startswith(norm)
            )

    class _Jobs:
        def __init__(self, gcs: _Gcs, scratch: Path, app_src: Path) -> None:
            self.gcs = gcs
            self.scratch = scratch
            self.app_src = app_src
            self.starts: list[str] = []

        def start_execution(
            self,
            target: CloudRunTargetSpec,
            *,
            env_vars: Mapping[str, str],
            task_timeout_s: int,
        ) -> str:
            self.starts.append(target.name)
            mount = target.gcs_cas_mount.rstrip("/") + "/"
            rel = env_vars["WORK_RUN_SPEC"][len(mount):]
            backing = self.gcs.root / target.bucket / Path(*target.cas_prefix.split("/"))
            execute_run_spec(
                backing / Path(*rel.split("/")),
                cas_dir=self.scratch / f"c_{len(self.starts)}",
                backing_dir=backing,
                app_src=self.app_src,
            )
            return f"{target.job}-{len(self.starts)}"

        def poll_execution(
            self, target: CloudRunTargetSpec, execution_name: str
        ) -> ExecutionStatus:
            return ExecutionStatus("succeeded")

        def cancel_execution(self, target: CloudRunTargetSpec, execution_name: str) -> None:
            return None

    repo = tmp_path / "r3_single_repo"
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    pkg = repo / "r3single"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "gpu_op.py").write_text(
        "import work\n"
        "from work import File, Resources, stage\n"
        "@stage(resources=Resources(min_ram_mb=2048, gpu='required', min_vram_mb=16384))\n"
        "def scale_gpu(raw: File[None], *, scale: int = 1) -> File[None]:\n"
        "    out = work.output_dir() / 'scaled.bin'\n"
        "    out.write_bytes(raw.path.read_bytes() + f':x{scale}'.encode())\n"
        "    return File.from_path(out)\n",
        encoding="utf-8",
    )
    plat = repo / "platform.toml"
    plat.write_text(
        '[project]\nname = "r3s"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/work"\nbase_abi = "cu130"\ncode_roots = ["r3single"]\n'
        '[targets.cloudrun-l4]\n'
        'kind = "cloudrun"\nproject = "demo-proj"\nregion = "us-east4"\n'
        'job = "pose-stage"\nbucket = "demo-bucket"\n'
        'vram_mb = 22528\nram_mb = 32768\ncost_usd_per_hour = "1.42"\nmax_timeout_s = 10800\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    gcs = _Gcs(tmp_path / "gcs_r3s")
    jobs = _Jobs(gcs, tmp_path / "scratch_r3s", repo)
    probe_calls = 0

    def _probe_once() -> TargetSpec:
        nonlocal probe_calls
        probe_calls += 1
        return TargetSpec("local", "local", "local", vram_mb=4096, ram_mb=32768)

    monkeypatch.setattr(cli, "_probe_local_target", _probe_once)
    monkeypatch.setattr(
        cli,
        "_make_cloudrun_executor",
        lambda cr_target, platform, args, *, local_store, stderr: CloudRunPushExecutor(
            cr_target,
            platform,
            env_lock=cli._load_env_lock_for_cli(args, repo_root=repo),
            repo_root=repo,
            dirty=True if args.dirty else (False if args.clean else None),
            clean=bool(args.clean),
            budget_usd=Decimal(args.budget),
            cas_client=GcsCasClient(cr_target.bucket, cr_target.cas_prefix, transport=gcs),
            job_transport=jobs,
            local_store=local_store,
            poll_interval_s=0.0,
            stderr=stderr,
        ),
    )

    src = tmp_path / "in.bin"
    src.write_bytes(b"IMG")
    cas_dir = tmp_path / "local_cas_r3s"

    sys.path.insert(0, str(repo))
    try:
        mod = importlib.import_module("r3single.gpu_op")
        # Pre-seed ONLY `local_store` (GCS is 100% empty!) under the same env_compat_key.
        compat_key = sha256_bytes(b"cu130:1")
        with LocalStore(cas_dir) as st:
            ex_seed = LocalInProcExecutor(
                st,
                env_compat_key=compat_key,
                project_roots=[repo],
                dirty=False,
                gpu_lock_path=tmp_path / "seed.lock",
            )
            with use_executor(ex_seed):
                mod.scale_gpu.run(File.from_path(src), scale=1)

        # 1. Single-stage `--target auto --budget 0.00` hits `local_store` (0 Cloud Run launches,
        #    1 hardware probe!) and returns canonical CAS view via `--pull all`!
        probe_calls = 0
        rc, out_hit, err = _run_cli(
            [
                "run", "r3single.gpu_op:scale_gpu", "--platform", str(plat),
                "--budget", "0.00", "--cas-dir", str(cas_dir),
                "--input", f"raw={src}", "--param", "scale=1", "--pull", "all",
            ]
        )
        assert rc == 0, err
        assert jobs.starts == []
        assert probe_calls == 1
        assert _parse_pulled_views(out_hit)["scaled.bin"].read_bytes() == b"IMG:x1"

        # 2. Changing `scale=2` with `--explain-miss --budget 2.00` emits `[miss ...]` diff on
        #    stderr, launches Cloud Run ONCE, and hydrates & prints CAS view via `--pull all`!
        probe_calls = 0
        rc, out_miss, err = _run_cli(
            [
                "run", "r3single.gpu_op:scale_gpu", "--platform", str(plat),
                "--budget", "2.00", "--explain-miss", "--cas-dir", str(cas_dir),
                "--input", f"raw={src}", "--param", "scale=2", "--pull", "all",
            ]
        )
        assert rc == 0, err
        assert "[miss r3single__gpu_op__scale_gpu]" in err
        assert "scale" in err
        assert jobs.starts == ["cloudrun-l4"]
        assert probe_calls == 1
        assert _parse_pulled_views(out_miss)["scaled.bin"].read_bytes() == b"IMG:x2"
    finally:
        sys.path.remove(str(repo))
        for name in list(sys.modules):
            if name == "r3single" or name.startswith("r3single."):
                del sys.modules[name]
