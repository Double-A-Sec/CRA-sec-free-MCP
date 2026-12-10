"""MCP tool error envelope."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from typing import Any

from cra_mcp.errors import GuardError, McpError, PackLoadError


def error_envelope(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


def handle_tool_errors(func: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except (GuardError, PackLoadError, McpError) as exc:
            return {"error": error_envelope(exc.code.value, exc.message)}

    return wrapper
