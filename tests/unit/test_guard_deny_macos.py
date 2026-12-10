"""macOS guard deny-root boundary pins.

On macOS, /var is a symlink to /private/var and the guard resolves deny roots,
so a workspace under /private/var (including /var/tmp/... and the per-user
pytest temp) is rejected with MCP_WORKSPACE_NOT_ALLOWED. These tests pin the
current fail-closed behavior so the invariant cannot be silently loosened; a
future product change (allowing macOS temp) must consciously update them.

Skipped entirely on non-darwin platforms.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

from cra_mcp.config import DEFAULT_DENY_ROOTS
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.workspace.guard import register_workspace_root

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin", reason="macOS /private/var deny-root collision"
)


def _deny_roots_real() -> list[Path]:
    return [root.resolve() for root in DEFAULT_DENY_ROOTS]


def test_private_var_is_denied_on_macos() -> None:
    """F1 pin: /private/var/tmp subworkspace is fail-closed denied."""
    private_var = Path("/private/var")
    assert any(private_var == deny or private_var in deny.parents for deny in _deny_roots_real()), (
        "precondition: /private/var must resolve under a deny root on macOS"
    )

    ws = Path("/var/tmp/cra-mcp-expl-b13-pin")
    ws.mkdir(parents=True, exist_ok=True)
    try:
        with pytest.raises(GuardError) as exc:
            register_workspace_root(ws, confirm=True, store=None)
        assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED
        assert exc.value.message == "workspace path is not allowed"
    finally:
        shutil.rmtree(ws, ignore_errors=True)


def test_tmp_outside_deny_roots_is_registerable_on_macos() -> None:
    """Companion: a workspace under /tmp is registerable (deny list boundary)."""
    ws_root = Path("/tmp/cra-mcp-expl-b13-allowed")
    ws = ws_root / "repo"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "f.py").write_text("x = 1\n", encoding="utf-8")
    resolved = register_workspace_root(ws, confirm=True, store=None)
    assert Path(resolved) == ws.resolve()
    shutil.rmtree(ws_root, ignore_errors=True)
