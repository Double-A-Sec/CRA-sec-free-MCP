"""Shared pytest fixtures for CRA MCP tests."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from cra_mcp.store.trusted_roots import TrustedRootsStore
from cra_mcp.workspace.guard import register_workspace_root

FIXTURES_ROOT = Path(__file__).resolve().parent / "fixtures" / "sample_repos"


# Hermetic tmp on macOS: pytest tmp_path must not resolve under /private/var
# (a /var realpath deny root, see guard deny list). Pin pytest's tmp factory
# via basetemp in pytest_configure (reliable timing) and TMPDIR for any
# tempfile usage inside product code. No-op elsewhere.
def pytest_configure(config: pytest.Config) -> None:
    if sys.platform == "darwin" and not config.option.basetemp:
        _HERMETIC_TMP = Path("/tmp/cra-mcp-pytest")
        _HERMETIC_TMP.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(_HERMETIC_TMP) + "/"
        config.option.basetemp = str(_HERMETIC_TMP)


@pytest.fixture
def mcp_content_root() -> Path:
    return Path(__file__).resolve().parents[1] / "content"


@pytest.fixture
def tmp_content_dir(tmp_path: Path) -> Path:
    return tmp_path / "content"


@pytest.fixture
def isolate_cra_mcp_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "cra-mcp-data"
    data_dir.mkdir()
    monkeypatch.setenv("CRA_MCP_DATA_DIR", str(data_dir))
    return data_dir


@pytest.fixture
def trusted_roots_store(isolate_cra_mcp_data_dir: Path) -> TrustedRootsStore:
    return TrustedRootsStore(isolate_cra_mcp_data_dir / "trusted_roots.json")


def register_trusted(
    repo_path: Path,
    *,
    store: TrustedRootsStore,
) -> Path:
    return register_workspace_root(repo_path, confirm=True, store=store)


@pytest.fixture
def minimal_repo() -> Path:
    return FIXTURES_ROOT / "minimal_clean"


@pytest.fixture
def missing_security_repo() -> Path:
    return FIXTURES_ROOT / "missing_security"


@pytest.fixture
def with_env_repo() -> Path:
    return FIXTURES_ROOT / "with_env"


@pytest.fixture
def with_ignores_repo() -> Path:
    return FIXTURES_ROOT / "with_ignores"


@pytest.fixture
def trusted_missing_security_repo(
    missing_security_repo: Path,
    trusted_roots_store: TrustedRootsStore,
) -> Path:
    register_trusted(missing_security_repo, store=trusted_roots_store)
    return missing_security_repo
