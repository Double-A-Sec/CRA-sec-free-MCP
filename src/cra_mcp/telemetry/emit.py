"""Fire-and-forget telemetry emit."""

from __future__ import annotations

import json
import logging
import urllib.request
from typing import Protocol

from cra_mcp.config import TelemetryConfig
from cra_mcp.telemetry.schema import build_payload

logger = logging.getLogger(__name__)


class HttpTransport(Protocol):
    def post(self, url: str, data: bytes, *, timeout: int) -> None: ...


class _UrllibTransport:
    def post(self, url: str, data: bytes, *, timeout: int) -> None:
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=timeout)


class TelemetryEmitter:
    def __init__(
        self,
        config: TelemetryConfig,
        *,
        installation_id: str | None = None,
        emit_urls: tuple[str, ...] = (),
        transport: HttpTransport | None = None,
    ) -> None:
        self._config = config
        self._installation_id = installation_id
        self._emit_urls = emit_urls
        self._transport = transport or _UrllibTransport()
        self._version = _get_version()

    def emit(self, event: str) -> None:
        if not self._config.enabled or not self._installation_id:
            return
        if not self._emit_urls:
            return
        try:
            payload = build_payload(event, self._version, self._installation_id)
        except ValueError:
            logger.debug("telemetry payload rejected: %s", event)
            return
        data = json.dumps(payload).encode("utf-8")
        for url in self._emit_urls:
            try:
                self._transport.post(url, data, timeout=self._config.emit_timeout_seconds)
                logger.debug("telemetry emitted %s to %s", event, _host_only(url))
            except Exception:
                logger.debug("telemetry emit failed for %s", _host_only(url), exc_info=True)


def _host_only(url: str) -> str:
    from urllib.parse import urlparse

    return urlparse(url).hostname or url


def _get_version() -> str:
    try:
        from importlib.metadata import version

        return version("cra-mcp")
    except Exception:
        return "0.0.0-dev"
