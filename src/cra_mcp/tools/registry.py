"""MCP tool registry for CRA MCP v1."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import mcp_types as types

from cra_mcp.app_context import AppContext
from cra_mcp.tools import assessment_tools, pack_tools, session_tools, trust_tools

TOOL_NAMES = [
    "cra_mcp_register_workspace_root",
    "cra_mcp_revoke_workspace_root",
    "cra_mcp_list_trusted_roots",
    "cra_mcp_list_rules_pack",
    "cra_mcp_start_session",
    "cra_mcp_run_assessment",
    "cra_mcp_get_session",
    "cra_mcp_list_findings",
    "cra_mcp_get_finding",
    "cra_mcp_dismiss_finding",
    "cra_mcp_get_journey_hints",
]


def list_tool_definitions() -> list[types.Tool]:
    return [
        types.Tool(name=name, description=f"CRA MCP tool {name}", inputSchema={"type": "object"})
        for name in TOOL_NAMES
    ]


def build_handlers(ctx: AppContext) -> dict[str, Callable[[dict[str, Any]], Any]]:
    return {
        "cra_mcp_register_workspace_root": lambda args: trust_tools.register_workspace_root(
            ctx, args
        ),
        "cra_mcp_revoke_workspace_root": lambda args: trust_tools.revoke_workspace_root(ctx, args),
        "cra_mcp_list_trusted_roots": lambda args: trust_tools.list_trusted_roots(ctx, args),
        "cra_mcp_list_rules_pack": pack_tools.list_rules_pack,
        "cra_mcp_start_session": lambda args: session_tools.start_session(ctx, args),
        "cra_mcp_run_assessment": lambda args: assessment_tools.run_assessment(ctx, args),
        "cra_mcp_get_session": lambda args: session_tools.get_session(ctx, args),
        "cra_mcp_list_findings": lambda args: assessment_tools.list_findings(ctx, args),
        "cra_mcp_get_finding": lambda args: assessment_tools.get_finding(ctx, args),
        "cra_mcp_dismiss_finding": lambda args: assessment_tools.dismiss_finding(ctx, args),
        "cra_mcp_get_journey_hints": lambda args: assessment_tools.get_journey_hints(ctx, args),
    }
