"""Log1.8: the consented MCP telemetry adapter boundary.

Runs the emitter in a fresh interpreter with a socket-rejecting audit hook and
checks, as a decision table over the consent state, which posts and local
diagnostics the adapter produces and that it never opens a socket itself.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_SOCKET_OBSERVER = """
import json
import sys

socket_attempts = []

def reject_socket_operation(event, _args):
    if event.startswith("socket."):
        socket_attempts.append(event)
        raise RuntimeError("Diagnostic attempted a socket operation")

sys.addaudithook(reject_socket_operation)
"""

_MCP_OBSERVATION = """
import logging

from cra_mcp.config import TelemetryConfig
from cra_mcp.telemetry.emit import TelemetryEmitter, logger

class DiagnosticObserver(logging.Handler):
    def emit(self, record):
        diagnostics.append([record.levelname, record.getMessage()])

class FailingTransport:
    def post(self, url, _data, *, timeout):
        posts.append(url)
        raise OSError("Fixture telemetry unavailable")

diagnostics = []
posts = []
logger.addHandler(DiagnosticObserver())
logger.setLevel(logging.DEBUG)

def observe(config):
    diagnostics.clear()
    posts.clear()
    TelemetryEmitter(
        config,
        installation_id="fixture-installation",
        emit_urls=("https://telemetry.fixture.invalid/events",),
        transport=FailingTransport(),
    ).emit("server_started")
    return {
        "diagnostics": list(diagnostics),
        "posts": list(posts),
        "socket_attempts": list(socket_attempts),
    }

print(json.dumps({
    "default": observe(TelemetryConfig()),
    "opted_in": observe(TelemetryConfig(enabled=True)),
}))
"""


def _observe_runtime(source: str) -> dict[str, Any]:
    src_root = Path(__file__).resolve().parents[2] / "src"
    result = subprocess.run(  # noqa: S603 - fixed interpreter and test source
        [sys.executable, "-S", "-B", "-c", _SOCKET_OBSERVER + source],
        cwd=src_root,
        env={},
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def mcp_diagnostics() -> dict[str, Any]:
    return _observe_runtime(_MCP_OBSERVATION)


@pytest.mark.parametrize(
    "mode, posts, diagnostics",
    [
        pytest.param("default", [], [], id="telemetry-default-off"),
        pytest.param(
            "opted_in",
            ["https://telemetry.fixture.invalid/events"],
            [["DEBUG", "telemetry emit failed for telemetry.fixture.invalid"]],
            id="opted-in-adapter-failure",
        ),
    ],
)
def test_mcp_telemetry_diagnostic_preserves_boundary(
    mcp_diagnostics: dict[str, Any],
    mode: str,
    posts: list[str],
    diagnostics: list[list[str]],
) -> None:
    assert mcp_diagnostics[mode] == {
        "diagnostics": diagnostics,
        "posts": posts,
        "socket_attempts": [],
    }
