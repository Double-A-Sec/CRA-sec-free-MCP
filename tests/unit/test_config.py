from pathlib import Path

import pytest

from cra_mcp.config import AppConfig, ScanConfig, _env_bool, load_config, resolve_data_dir


def test_scan_defaults_match_schema() -> None:
    config = load_config()["app"]
    assert isinstance(config, AppConfig)
    assert config.scan == ScanConfig()
    assert config.pack.composite_max_depth == 2
    assert config.pack.composite_max_children == 32


def test_data_dir_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CRA_MCP_DATA_DIR", "/tmp/cra-mcp-test")
    assert resolve_data_dir() == Path("/tmp/cra-mcp-test").resolve()


def test_data_dir_default_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CRA_MCP_DATA_DIR", raising=False)
    expected = (Path.home() / ".local" / "share" / "cra-mcp").resolve()
    assert resolve_data_dir() == expected


def test_telemetry_default_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CRA_MCP_TELEMETRY_ENABLED", raising=False)
    config = load_config()["app"]
    assert isinstance(config, AppConfig)
    assert config.telemetry.enabled is False


@pytest.mark.parametrize("token", ["1", "true", "yes", "on", "TRUE", "Yes"])
def test_env_bool_truthy_tokens(monkeypatch: pytest.MonkeyPatch, token: str) -> None:
    monkeypatch.setenv("CRA_MCP_TEST_BOOL", token)
    assert _env_bool("CRA_MCP_TEST_BOOL", False) is True


@pytest.mark.parametrize("token", ["0", "false", "off", ""])
def test_env_bool_falsy_tokens(monkeypatch: pytest.MonkeyPatch, token: str) -> None:
    monkeypatch.setenv("CRA_MCP_TEST_BOOL", token)
    assert _env_bool("CRA_MCP_TEST_BOOL", True) is False


@pytest.mark.parametrize("token", ["1", "true", "yes", "on", "TRUE", "Yes"])
def test_telemetry_enabled_truthy_tokens(monkeypatch: pytest.MonkeyPatch, token: str) -> None:
    monkeypatch.setenv("CRA_MCP_TELEMETRY_ENABLED", token)
    config = load_config()["app"]
    assert isinstance(config, AppConfig)
    assert config.telemetry.enabled is True


@pytest.mark.parametrize("token", ["0", "false", "off", ""])
def test_telemetry_enabled_falsy_tokens(monkeypatch: pytest.MonkeyPatch, token: str) -> None:
    monkeypatch.setenv("CRA_MCP_TELEMETRY_ENABLED", token)
    config = load_config()["app"]
    assert isinstance(config, AppConfig)
    assert config.telemetry.enabled is False


def test_no_client_limit_override_api() -> None:
    """Scan limits are fixed on AppConfig — no client-supplied overrides."""
    sig = ScanConfig.__init__
    assert "max_scannable_files" in sig.__annotations__
    assert "max_secret_enum_files" in sig.__annotations__
