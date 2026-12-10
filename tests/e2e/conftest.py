from __future__ import annotations

import shutil

import pytest

from tests.conftest import FIXTURES_ROOT


@pytest.fixture
def e2e_data_dir(tmp_path, monkeypatch):
    data_dir = tmp_path / "cra-mcp-data"
    data_dir.mkdir()
    monkeypatch.setenv("CRA_MCP_DATA_DIR", str(data_dir))
    return data_dir


@pytest.fixture
def e2e_workspace(tmp_path):
    workspace = tmp_path / "cra-mcp-fixture-workspace"
    shutil.copytree(FIXTURES_ROOT / "missing_security", workspace)
    return workspace
