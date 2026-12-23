"""Pytest session configuration for `work` unit tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from work import executor as executor_mod
from work.config import ClientConfig

os.environ.setdefault("WORK_ALLOW_EPHEMERAL_CAS", "1")


@pytest.fixture(autouse=True)
def _isolate_test_gpu_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep mock `@stage(gpu=...)` unit tests off the host's live `~/.cache/work-cas/gpu.lock`."""
    isolated = ClientConfig(local_cas_dir=tmp_path / "_test_gpu_lock_cas")
    monkeypatch.setattr(executor_mod, "load_client_config", lambda: isolated)
