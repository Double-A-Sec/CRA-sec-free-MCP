import pytest

from cra_mcp.config import TelemetryConfig
from cra_mcp.telemetry.emit import TelemetryEmitter
from cra_mcp.telemetry.schema import (
    ALLOWED_PAYLOAD_KEYS,
    build_payload,
    validate_emit_url,
    validate_event_name,
)


class MockTransport:
    def __init__(self):
        self.calls: list[tuple[str, bytes, int]] = []

    def post(self, url: str, data: bytes, *, timeout: int) -> None:
        self.calls.append((url, data, timeout))


def test_disabled_emits_zero_calls():
    transport = MockTransport()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=False),
        installation_id="test-id",
        emit_urls=("https://example.com/v1",),
        transport=transport,
    )
    emitter.emit("server_started")
    assert len(transport.calls) == 0


def test_enabled_emit_shape():
    transport = MockTransport()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="test-id",
        emit_urls=("https://example.com/v1",),
        transport=transport,
    )
    emitter.emit("server_started")
    assert len(transport.calls) == 1
    import json

    url, raw, timeout = transport.calls[0]
    assert url == "https://example.com/v1"
    assert timeout == TelemetryConfig().emit_timeout_seconds
    payload = json.loads(raw)
    assert set(payload.keys()) == ALLOWED_PAYLOAD_KEYS
    assert payload == {
        "event": "server_started",
        "version": payload["version"],
        "installation_id": "test-id",
    }
    assert isinstance(payload["version"], str)
    assert payload["version"]


def test_no_installation_id_no_emit():
    transport = MockTransport()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id=None,
        emit_urls=("https://example.com/v1",),
        transport=transport,
    )
    emitter.emit("server_started")
    assert len(transport.calls) == 0


def test_disallowed_event_blocked():
    transport = MockTransport()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="test-id",
        emit_urls=("https://example.com/v1",),
        transport=transport,
    )
    emitter.emit("pack_loaded")
    assert len(transport.calls) == 0


def test_validate_emit_url_https_only():
    with pytest.raises(ValueError, match="HTTPS"):
        validate_emit_url("http://insecure.example/v1")


def test_validate_emit_url_no_host():
    with pytest.raises(ValueError, match="no host"):
        validate_emit_url("https:///path")


def test_validate_event_name_disallowed():
    with pytest.raises(ValueError, match="disallowed"):
        validate_event_name("assessment_started")


def test_build_payload_forbidden_values():
    with pytest.raises(ValueError, match="forbidden"):
        build_payload("server_started", "1.0.0", "/home/user/.secret")


def test_failure_non_blocking():
    class FailingTransport:
        def post(self, url, data, *, timeout):
            raise ConnectionError("network down")

    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="test-id",
        emit_urls=("https://example.com/v1",),
        transport=FailingTransport(),
    )
    emitter.emit("server_started")


def test_multiple_urls_fan_out():
    transport = MockTransport()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="test-id",
        emit_urls=("https://a.example/v1", "https://b.example/v1"),
        transport=transport,
    )
    emitter.emit("assessment_completed")
    assert len(transport.calls) == 2


def test_empty_emit_urls_no_op():
    transport = MockTransport()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="test-id",
        emit_urls=(),
        transport=transport,
    )
    emitter.emit("server_started")
    assert transport.calls == []


def test_urllib_transport_posts(monkeypatch: pytest.MonkeyPatch) -> None:
    from cra_mcp.telemetry import emit as emit_mod

    calls: list[object] = []

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=None):
        calls.append((req, timeout))
        return _Resp()

    monkeypatch.setattr(emit_mod.urllib.request, "urlopen", fake_urlopen)
    transport = emit_mod._UrllibTransport()
    body = b'{"event":"server_started"}'
    transport.post("https://example.com/v1", body, timeout=3)
    assert len(calls) == 1
    req, timeout = calls[0]
    assert req.full_url == "https://example.com/v1"
    assert req.data == body
    assert req.get_method() == "POST"
    assert req.get_header("Content-type") == "application/json"
    assert timeout == 3


def test_get_version_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.metadata

    from cra_mcp.telemetry import emit as emit_mod

    def _boom(_name: str) -> str:
        raise importlib.metadata.PackageNotFoundError("cra-mcp")

    monkeypatch.setattr(importlib.metadata, "version", _boom)
    assert emit_mod._get_version() == "0.0.0-dev"
