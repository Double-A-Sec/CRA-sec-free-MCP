"""Workspace trust MCP tools."""

from __future__ import annotations

from cra_mcp.app_context import AppContext
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.tools.errors import handle_tool_errors
from cra_mcp.workspace.guard import assert_allowed_path, resolve_path_under_root, resolve_realpath


@handle_tool_errors
def register_workspace_root(ctx: AppContext, arguments: dict) -> dict:
    workspace_root = str(arguments["workspace_root"])
    confirm = bool(arguments.get("confirm", False))
    resolved = assert_allowed_path(workspace_root)
    resolve_path_under_root(resolved, ".")
    target = str(resolve_realpath(workspace_root))

    if ctx.trusted_roots.is_trusted(target):
        roots = ctx.trusted_roots.list_roots()
        registered_at = next(
            item["registered_at"] for item in roots if item["workspace_root"] == target
        )
        return {
            "workspace_root": target,
            "registered_at": registered_at,
            "already_registered": True,
        }

    if not confirm:
        raise GuardError(McpErrorCode.MCP_CONFIRM_REQUIRED, "confirm=true required")

    registered_at, already = ctx.trusted_roots.register(target)
    return {
        "workspace_root": target,
        "registered_at": registered_at,
        "already_registered": already,
    }


@handle_tool_errors
def revoke_workspace_root(ctx: AppContext, arguments: dict) -> dict:
    target = str(resolve_realpath(str(arguments["workspace_root"])))
    if not ctx.trusted_roots.is_trusted(target):
        raise GuardError(McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED, "workspace is not trusted")
    ctx.trusted_roots.revoke(target)
    return {"workspace_root": target, "revoked": True}


@handle_tool_errors
def list_trusted_roots(ctx: AppContext, _arguments: dict) -> dict:
    return {"roots": ctx.trusted_roots.list_roots()}
