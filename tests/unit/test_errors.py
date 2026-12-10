"""McpError contract — message attribute and str() formatting."""

from __future__ import annotations

from cra_mcp.errors import McpError, McpErrorCode


def test_mcp_error_stores_message_and_formats_str() -> None:
    message = "workspace root is not trusted"
    err = McpError(McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED, message)
    assert err.message == message
    assert err.code == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED
    text = str(err)
    assert McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED.value in text
    assert message in text
    assert text == f"{McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED.value}: {message}"
