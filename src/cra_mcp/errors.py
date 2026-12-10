"""Machine-readable MCP error codes (mechanics §6)."""

from __future__ import annotations

from enum import StrEnum


class McpErrorCode(StrEnum):
    MCP_WORKSPACE_NOT_TRUSTED = "MCP_WORKSPACE_NOT_TRUSTED"
    MCP_WORKSPACE_NOT_ALLOWED = "MCP_WORKSPACE_NOT_ALLOWED"
    MCP_PATH_TRAVERSAL = "MCP_PATH_TRAVERSAL"
    MCP_CONFIRM_REQUIRED = "MCP_CONFIRM_REQUIRED"
    MCP_READ_LIMIT_EXCEEDED = "MCP_READ_LIMIT_EXCEEDED"
    MCP_PACK_INVALID = "MCP_PACK_INVALID"
    MCP_SESSION_NOT_FOUND = "MCP_SESSION_NOT_FOUND"
    MCP_SESSION_NOT_COMPLETED = "MCP_SESSION_NOT_COMPLETED"
    MCP_SCAN_TIMEOUT = "MCP_SCAN_TIMEOUT"
    MCP_IDEMPOTENCY_REPLAY = "MCP_IDEMPOTENCY_REPLAY"


class McpError(Exception):
    """Base MCP error with machine-readable code."""

    def __init__(self, code: McpErrorCode, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code.value}: {message}")


class PackLoadError(McpError):
    """Rules Pack failed validation at load time."""


class GuardError(McpError):
    """Workspace trust boundary violation."""
