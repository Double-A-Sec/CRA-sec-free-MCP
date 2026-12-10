"""Telemetry validation helpers."""

from __future__ import annotations

from urllib.parse import urlparse

ALLOWED_EVENTS = frozenset({"server_started", "assessment_completed"})

ALLOWED_PAYLOAD_KEYS = frozenset({"event", "version", "installation_id"})

FORBIDDEN_VALUE_PATTERNS = (
    "/home/",
    "C:\\",
    "BEGIN RSA",
    "api_key",
    ".env",
    "tenant",
)


def validate_emit_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"telemetry emit URL must use HTTPS: {url}")
    if not parsed.hostname:
        raise ValueError(f"telemetry emit URL has no host: {url}")


def validate_event_name(event: str) -> None:
    if event not in ALLOWED_EVENTS:
        raise ValueError(f"disallowed telemetry event: {event}")


def build_payload(event: str, version: str, installation_id: str) -> dict[str, str]:
    validate_event_name(event)
    payload = {
        "event": event,
        "version": version,
        "installation_id": installation_id,
    }
    assert set(payload.keys()) == ALLOWED_PAYLOAD_KEYS
    for value in payload.values():
        for pattern in FORBIDDEN_VALUE_PATTERNS:
            if pattern in value:
                raise ValueError(f"forbidden pattern in payload value: {pattern}")
    return payload
