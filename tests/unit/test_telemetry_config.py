import pytest

from cra_mcp.config import TelemetryConfig, load_config


def test_telemetry_default_off():
    loaded = load_config()
    config = loaded["app"]
    assert config.telemetry.enabled is False


def test_telemetry_default_emit_timeout():
    loaded = load_config()
    config = loaded["app"]
    assert config.telemetry.emit_timeout_seconds == 10


def test_telemetry_enabled_via_env(monkeypatch):
    monkeypatch.setenv("CRA_MCP_TELEMETRY_ENABLED", "true")
    loaded = load_config()
    config = loaded["app"]
    assert config.telemetry.enabled is True


def test_telemetry_disabled_via_env(monkeypatch):
    monkeypatch.setenv("CRA_MCP_TELEMETRY_ENABLED", "false")
    loaded = load_config()
    config = loaded["app"]
    assert config.telemetry.enabled is False


def test_telemetry_emit_urls_from_env(monkeypatch):
    monkeypatch.setenv("CRA_MCP_TELEMETRY_EMIT_URLS", "https://example.com/a,https://example.com/b")
    loaded = load_config()
    config = loaded["app"]
    assert config.telemetry.emit_urls == ("https://example.com/a", "https://example.com/b")


def test_telemetry_emit_urls_reject_non_https(monkeypatch):
    monkeypatch.setenv("CRA_MCP_TELEMETRY_EMIT_URLS", "http://example.com/a")
    with pytest.raises(ValueError, match="HTTPS"):
        load_config()


def test_allowed_events_fixed():
    config = TelemetryConfig()
    assert config.allowed_events == frozenset({"server_started", "assessment_completed"})
