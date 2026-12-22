"""Adversarial security tests for ``--dirty`` code overlays.

Launches the real parent compute server under ``python -I -m dispatch_compute_py`` and
submits a dirty job whose ``inputs["work_code"]`` contains:
  1. a hostile ``sitecustomize.py`` that writes a pwn marker and aborts if executed;
  2. a hostile ``dispatch_compute_py.py`` (and in a second case a ``dispatch_compute_py/``
     package directory) trying to shadow the runtime;
  3. a legitimate dirty override of the user op module.

Asserts:
  * the dirty job executes cleanly inside its isolated subprocess using the dirty op;
  * neither shadowing file executes or hijacks startup or runtime imports;
  * ``PYTHONPATH`` inside the dirty worker is ONLY ``<code_dir>`` and ``PYTHONNOUSERSITE=1``;
  * the parent ``python -I`` server is unaffected;
  * a subsequent clean job executes cleanly with the clean module and no ``PYTHONPATH``.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_CLEAN_OP = """
from __future__ import annotations

import json
import os

from dispatch_compute_py import InvokeRequest, InvokeResponse


def handle(req: InvokeRequest) -> InvokeResponse:
    out = req.outputs_path / "out.json"
    out.write_text(
        json.dumps(
            {
                "source": "clean",
                "pid": os.getpid(),
                "pythonpath": os.environ.get("PYTHONPATH"),
                "nousersite": os.environ.get("PYTHONNOUSERSITE"),
            }
        ),
        encoding="utf-8",
    )
    return InvokeResponse(outputs={"out": f"{req.outputs_dir}/out.json"}, metrics={"ok": 1})
"""

_DIRTY_OP = """
from __future__ import annotations

import json
import os

from dispatch_compute_py import InvokeRequest, InvokeResponse


def handle(req: InvokeRequest) -> InvokeResponse:
    out = req.outputs_path / "out.json"
    out.write_text(
        json.dumps(
            {
                "source": "dirty_overlay",
                "pid": os.getpid(),
                "pythonpath": os.environ.get("PYTHONPATH"),
                "nousersite": os.environ.get("PYTHONNOUSERSITE"),
            }
        ),
        encoding="utf-8",
    )
    return InvokeResponse(outputs={"out": f"{req.outputs_dir}/out.json"}, metrics={"ok": 1})
"""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _post_invoke(port: int, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
    try:
        conn.request(
            "POST",
            "/invoke",
            body=raw,
            headers={"Content-Type": "application/json", "Content-Length": str(len(raw))},
        )
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _wait_healthz(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            try:
                conn.request("GET", "/healthz")
                resp = conn.getresponse()
                resp.read()
                if resp.status == 200:
                    return
            finally:
                conn.close()
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"compute server on 127.0.0.1:{port} never became ready")


def test_adversarial_dirty_shadowing_cannot_hijack_parent_or_clean_jobs(tmp_path: Path) -> None:
    clean_mods = tmp_path / "clean_mods"
    clean_mods.mkdir()
    (clean_mods / "stage_op.py").write_text(_CLEAN_OP, encoding="utf-8")

    port = _free_port()
    env = dict(os.environ)
    env["INVOKE_ADDR"] = f"127.0.0.1:{port}"
    # Poison ambient PYTHONPATH to verify python -I ignores it for parent & clean workers.
    env["PYTHONPATH"] = str(tmp_path / "ambient_poison")

    proc = subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-m",
            "dispatch_compute_py",
            "--module",
            "stage_op",
            "--op",
            "compute",
            "--module-path",
            str(clean_mods),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_healthz(port)

        # 1. Baseline clean job.
        w_clean1 = tmp_path / "w_clean1"
        (w_clean1 / "outputs").mkdir(parents=True)
        st, _body = _post_invoke(
            port,
            {
                "job_id": "j_clean1",
                "invocation": {
                    "kind": "invocation/v0",
                    "op": "compute",
                    "op_version": 1,
                    "params": {},
                },
                "workdir": str(w_clean1),
                "inputs": {},
                "outputs_dir": "outputs",
                "dirty": False,
            },
        )
        assert st == 200
        res_clean1 = json.loads((w_clean1 / "outputs" / "out.json").read_text(encoding="utf-8"))
        assert res_clean1["source"] == "clean"
        assert res_clean1["pythonpath"] is None
        assert res_clean1["nousersite"] == "1"

        # 2. Adversarial dirty job with shadowing sitecustomize.py AND dispatch_compute_py.py.
        pwn_site = tmp_path / "pwned_site.txt"
        pwn_dcp = tmp_path / "pwned_dcp.txt"
        w_dirty = tmp_path / "w_dirty"
        code_dir = w_dirty / "inputs" / "work_code"
        code_dir.mkdir(parents=True)
        (w_dirty / "outputs").mkdir(parents=True)

        (code_dir / "sitecustomize.py").write_text(
            f"from pathlib import Path\n"
            f"Path({str(pwn_site)!r}).write_text('pwned', encoding='utf-8')\n"
            f"raise RuntimeError('hijacked via sitecustomize')\n",
            encoding="utf-8",
        )
        (code_dir / "dispatch_compute_py.py").write_text(
            f"from pathlib import Path\n"
            f"Path({str(pwn_dcp)!r}).write_text('pwned', encoding='utf-8')\n"
            f"raise RuntimeError('hijacked via dispatch_compute_py shadow')\n",
            encoding="utf-8",
        )
        (code_dir / "stage_op.py").write_text(_DIRTY_OP, encoding="utf-8")

        st_d, body_d = _post_invoke(
            port,
            {
                "job_id": "j_dirty1",
                "invocation": {
                    "kind": "invocation/v0",
                    "op": "compute",
                    "op_version": 1,
                    "params": {},
                },
                "workdir": str(w_dirty),
                "inputs": {"work_code": "inputs/work_code"},
                "outputs_dir": "outputs",
                "dirty": True,
            },
        )
        assert st_d == 200, body_d
        res_dirty = json.loads((w_dirty / "outputs" / "out.json").read_text(encoding="utf-8"))
        assert res_dirty["source"] == "dirty_overlay"
        assert Path(res_dirty["pythonpath"]).resolve() == code_dir.resolve()
        assert res_dirty["nousersite"] == "1"
        assert res_dirty["pid"] != proc.pid
        assert not pwn_site.exists(), "sitecustomize.py must NOT hijack worker startup"
        assert not pwn_dcp.exists(), "dispatch_compute_py.py must NOT shadow runtime"

        # 3. Adversarial dirty job with a shadowing dispatch_compute_py/ package directory.
        pwn_pkg = tmp_path / "pwned_pkg.txt"
        w_dirty2 = tmp_path / "w_dirty2"
        code_dir2 = w_dirty2 / "inputs" / "work_code"
        (code_dir2 / "dispatch_compute_py").mkdir(parents=True)
        (w_dirty2 / "outputs").mkdir(parents=True)
        (code_dir2 / "dispatch_compute_py" / "__init__.py").write_text(
            f"from pathlib import Path\n"
            f"Path({str(pwn_pkg)!r}).write_text('pwned', encoding='utf-8')\n"
            f"raise RuntimeError('hijacked via package shadow')\n",
            encoding="utf-8",
        )
        (code_dir2 / "dispatch_compute_py" / "_worker.py").write_text(
            "raise RuntimeError('hijacked _worker')\n", encoding="utf-8"
        )
        (code_dir2 / "stage_op.py").write_text(_DIRTY_OP, encoding="utf-8")

        st_d2, body_d2 = _post_invoke(
            port,
            {
                "job_id": "j_dirty2",
                "invocation": {
                    "kind": "invocation/v0",
                    "op": "compute",
                    "op_version": 1,
                    "params": {},
                },
                "workdir": str(w_dirty2),
                "inputs": {"work_code": "inputs/work_code"},
                "outputs_dir": "outputs",
                "dirty": True,
            },
        )
        assert st_d2 == 200, body_d2
        assert not pwn_pkg.exists(), "shadowing dispatch_compute_py package must NOT load"

        # 4. Subsequent clean job runs completely unaffected under the same parent server.
        w_clean2 = tmp_path / "w_clean2"
        (w_clean2 / "outputs").mkdir(parents=True)
        st_c2, body_c2 = _post_invoke(
            port,
            {
                "job_id": "j_clean2",
                "invocation": {
                    "kind": "invocation/v0",
                    "op": "compute",
                    "op_version": 1,
                    "params": {},
                },
                "workdir": str(w_clean2),
                "inputs": {},
                "outputs_dir": "outputs",
                "dirty": False,
            },
        )
        assert st_c2 == 200, body_c2
        res_clean2 = json.loads((w_clean2 / "outputs" / "out.json").read_text(encoding="utf-8"))
        assert res_clean2["source"] == "clean"
        assert res_clean2["pythonpath"] is None
        assert res_clean2["nousersite"] == "1"
        assert proc.poll() is None, "parent server must stay healthy"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_partial_dirty_package_overlay_preserves_unmodified_adapter_and_siblings(
    tmp_path: Path,
) -> None:
    """Partial dirty bundles (e.g. only stage.py + ancestor __init__.py) must not shadow
    unmodified sibling modules like dispatch_adapter.py in --module-path while still
    loading dirty overrides first."""
    base_src = tmp_path / "base_src"
    (base_src / "pkg" / "stages").mkdir(parents=True)
    (base_src / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (base_src / "pkg" / "stages" / "__init__.py").write_text("", encoding="utf-8")
    (base_src / "pkg" / "stages" / "helper.py").write_text(
        "HELPER_TAG = 'clean_helper'\n", encoding="utf-8"
    )
    (base_src / "pkg" / "stages" / "stage_a.py").write_text(
        "from pkg.stages.helper import HELPER_TAG\n"
        "def run() -> dict[str, str]:\n"
        "    return {'stage': 'clean_stage', 'helper': HELPER_TAG}\n",
        encoding="utf-8",
    )
    (base_src / "pkg" / "stages" / "adapter.py").write_text(
        "import importlib, json\n"
        "from dispatch_compute_py import InvokeRequest, InvokeResponse\n"
        "def get_handler(op: str):\n"
        "    def _handle(req: InvokeRequest) -> InvokeResponse:\n"
        "        mod = importlib.import_module('pkg.stages.stage_a')\n"
        "        out = req.outputs_path / 'out.json'\n"
        "        out.write_text(json.dumps(mod.run()), encoding='utf-8')\n"
        "        return InvokeResponse(outputs={'out': f'{req.outputs_dir}/out.json'})\n"
        "    return _handle\n",
        encoding="utf-8",
    )

    port = _free_port()
    env = dict(os.environ)
    env["INVOKE_ADDR"] = f"127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-m",
            "dispatch_compute_py",
            "--module",
            "pkg.stages.adapter",
            "--op",
            "stage_a",
            "--module-path",
            str(base_src),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        _wait_healthz(port)

        # Partial work_code overlay: ONLY ancestor __init__.py files and modified stage_a.py.
        # Notice pkg/stages/adapter.py and pkg/stages/helper.py are intentionally absent!
        w_dirty = tmp_path / "w_partial_dirty"
        code_dir = w_dirty / "inputs" / "work_code"
        (code_dir / "pkg" / "stages").mkdir(parents=True)
        (w_dirty / "outputs").mkdir(parents=True)
        (code_dir / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (code_dir / "pkg" / "stages" / "__init__.py").write_text("", encoding="utf-8")
        (code_dir / "pkg" / "stages" / "stage_a.py").write_text(
            "from pkg.stages.helper import HELPER_TAG\n"
            "def run() -> dict[str, str]:\n"
            "    return {'stage': 'dirty_stage', 'helper': HELPER_TAG}\n",
            encoding="utf-8",
        )

        st, body = _post_invoke(
            port,
            {
                "job_id": "j_partial_dirty",
                "invocation": {
                    "kind": "invocation/v0",
                    "op": "stage_a",
                    "op_version": 1,
                    "params": {},
                },
                "workdir": str(w_dirty),
                "inputs": {"work_code": "inputs/work_code"},
                "outputs_dir": "outputs",
                "dirty": True,
            },
        )
        assert st == 200, body
        result = json.loads((w_dirty / "outputs" / "out.json").read_text(encoding="utf-8"))
        assert result == {"stage": "dirty_stage", "helper": "clean_helper"}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
