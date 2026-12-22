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

        # 3. work run --out
        out_dir = tmp_path / "out_v1"
        rc, out, _ = _run_cli(
            [
                "run",
                "cli_demo.pipe:run_pipe",
                "--input",
                "raw=ref://demo/input.txt",
                "--param",
                "tag=v1",
                "--out",
                str(out_dir),
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc == 0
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
                "abc123",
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
        out_dir = tmp_path / "dir_out"
        rc, out, err = _run_cli(
            [
                "run",
                "cli_dir_demo.dir_stage:count_dir",
                "--input",
                "views=ref://demo/views",
                "--out",
                str(out_dir),
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc == 0, err
        assert (out_dir / "count.txt").read_text(encoding="utf-8") == "2"

        # --no-local without configured remote plane fails clearly.
        rc, _, err = _run_cli(
            [
                "run",
                "cli_dir_demo.dir_stage:count_dir",
                "--no-local",
                "--input",
                "views=ref://demo/views",
                "--cas-dir",
                str(cas_dir),
            ]
        )
        assert rc != 0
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


def test_cli_remote_plan_and_run_via_dispatch_plane(tmp_path: Path, monkeypatch: Any) -> None:
    from test_remote_and_worker import FakeCasClient, FakePlaneClient

    _write_cli_demo_pkg(tmp_path)
    src_file = tmp_path / "in.txt"
    src_file.write_text("remote-hi", encoding="utf-8")
    cred_file = tmp_path / "cred.json"
    cred_file.write_text("{}", encoding="utf-8")
    plat = tmp_path / "platform.toml"
    plat.write_text(
        '[project]\nname = "demo"\ndefault_env = "pose"\n'
        '[envs.pose]\nimage = "pose/deps"\nbase_abi = "cu130"\ncache_epoch = 1\n',
        encoding="utf-8",
    )

    cas = FakeCasClient()
    plane = FakePlaneClient(cas)
    plane.fleet_runners = [
        {
            "node": "bigboi",
            "lanes": ["gpu"],
            "online": True,
            "running_jobs": 0,
            "vram_free_mb": 8192,
            "ram_free_mb": 32768,
        }
    ]
    out_digest = cas.put(b"REMOTE-HI:V1")
    plane.wait_handler = lambda _jid, _job: {
        "state": "PERSISTING",
        "action_result": {
            "kind": "action_result/v0",
            "outputs": {
                "out": {
                    "address": out_digest,
                    "size": len(b"REMOTE-HI:V1"),
                    "kind": "blob",
                    "filename": "prepared.txt",
                }
            },
            "metrics": {"wall_s": 1},
            "runner": {"node": "bigboi", "version": "0.11"},
        },
    }
    monkeypatch.setattr(cli, "_connect_remote_clients", lambda _a, _c, _p: (plane, cas, "ab" * 32))

    sys.path.insert(0, str(tmp_path))
    try:
        rc, out, err = _run_cli(
            [
                "plan",
                "cli_demo.step1:prepare",
                "--no-local",
                "--dirty",
                "--addr",
                "127.0.0.1:7700",
                "--cas-url",
                "http://127.0.0.1:8080",
                "--credential",
                str(cred_file),
                "--platform",
                str(plat),
                "--cas-dir",
                str(tmp_path / "stage"),
                "--input",
                f"raw={src_file}",
            ]
        )
        assert rc == 0, err
        assert "MISS" in out and "bigboi" in out

        out_dir = tmp_path / "remote_out"
        rc, out, err = _run_cli(
            [
                "run",
                "cli_demo.step1:prepare",
                "--no-local",
                "--dirty",
                "--addr",
                "127.0.0.1:7700",
                "--cas-url",
                "http://127.0.0.1:8080",
                "--credential",
                str(cred_file),
                "--platform",
                str(plat),
                "--cas-dir",
                str(tmp_path / "stage"),
                "--input",
                f"raw={src_file}",
                "--out",
                str(out_dir),
            ]
        )
        assert rc == 0, err
        assert (out_dir / "prepared.txt").read_text(encoding="utf-8") == "REMOTE-HI:V1"
        assert len(plane.enqueued) == 1
        assert len(plane.acks) == 1

        # Second remote plan sees HIT in /ac/dirty/!
        rc, out, err = _run_cli(
            [
                "plan",
                "cli_demo.step1:prepare",
                "--no-local",
                "--dirty",
                "--addr",
                "127.0.0.1:7700",
                "--cas-url",
                "http://127.0.0.1:8080",
                "--credential",
                str(cred_file),
                "--platform",
                str(plat),
                "--cas-dir",
                str(tmp_path / "stage"),
                "--input",
                f"raw={src_file}",
            ]
        )
        assert rc == 0, err
        assert "HIT" in out
    finally:
        sys.path.remove(str(tmp_path))
        for name in list(sys.modules):
            if name == "cli_demo" or name.startswith("cli_demo."):
                del sys.modules[name]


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
        out_dir = tmp_path / "out1"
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
                "--out",
                str(out_dir),
            ]
        )
        assert rc == 0, err
        assert (out_dir / "pred.txt").read_text(encoding="utf-8") == "img0:v1:weights-v1"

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

        out_dir = tmp_path / "out_dc"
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
                "--out",
                str(out_dir),
            ]
        )
        assert rc == 0, err
        assert (out_dir / "cfg.txt").read_text(encoding="utf-8") == (
            "global|['a', 'b']|2.5|mesh/v1|True|{'raw': 1}"
        )

        # 2. @workflow also coerces dataclass param cleanly!
        out_wf = tmp_path / "out_wf"
        rc, _, err = _run_cli(
            [
                "run",
                "dc_demo.cfg_stage:run_wf",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--param",
                'cfg={"mapper":"global"}',
                "--out",
                str(out_wf),
            ]
        )
        assert rc == 0, err
        assert (out_wf / "cfg.txt").read_text(encoding="utf-8").startswith("global|[]|1.0|out")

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
        out_null = tmp_path / "out_null"
        rc, _, err = _run_cli(
            [
                "run",
                "dc_demo.cfg_stage:run_cfg",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--param",
                "cfg=null",
                "--out",
                str(out_null),
            ]
        )
        assert rc == 0, err
        assert (out_null / "cfg.txt").read_text(encoding="utf-8") == "none:None"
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
        out_dir = tmp_path / "out_m"
        rc, _, err = _run_cli(
            [
                "run",
                "local_conv_demo.use_model:run_m",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"inp={src}",
                "--out",
                str(out_dir),
            ]
        )
        assert rc == 0, err
        assert (out_dir / "m.txt").read_text(encoding="utf-8") == "from-pose-inputs"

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
            "rev1",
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
        out_seq = tmp_path / "out_seq"
        rc, _, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:merge_videos",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"videos={v1}",
                "--input",
                f"videos={v2}",
                "--out",
                str(out_seq),
            ]
        )
        assert rc == 0, err
        assert (out_seq / "merged.txt").read_text(encoding="utf-8") == "vidA,vidB"

        # Single --input for tuple[File[None], ...] also wraps into 1-tuple!
        out_one = tmp_path / "out_one"
        rc, _, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:merge_videos",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"videos={v1}",
                "--out",
                str(out_one),
            ]
        )
        assert rc == 0, err
        assert (out_one / "merged.txt").read_text(encoding="utf-8") == "vidA"

        # 2. Dotted mapping --input presets.room_a=... --input presets.room_b=...
        out_map = tmp_path / "out_map"
        rc, _, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:bench_sweep",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"presets.room_a={d1}",
                "--input",
                f"presets.room_b={d2}",
                "--out",
                str(out_map),
            ]
        )
        assert rc == 0, err
        assert (out_map / "sweep.txt").read_text(encoding="utf-8") == "room_a:10|room_b:20"

        # 3. Bracket mapping --input presets[room_a]=... --input presets[room_b]=...
        out_br = tmp_path / "out_br"
        rc, _, err = _run_cli(
            [
                "run",
                "multi_in_demo.stages:bench_sweep",
                "--cas-dir",
                str(cas_dir),
                "--input",
                f"presets[room_a]={d1}",
                "--input",
                f"presets[room_b]={d2}",
                "--out",
                str(out_br),
            ]
        )
        assert rc == 0, err
        assert (out_br / "sweep.txt").read_text(encoding="utf-8") == "room_a:10|room_b:20"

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
