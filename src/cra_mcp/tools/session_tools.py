"""Session MCP tools."""

from __future__ import annotations

from cra_mcp.app_context import AppContext
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.errors import handle_tool_errors


@handle_tool_errors
def start_session(ctx: AppContext, arguments: dict) -> dict:
    service = AssessmentService(ctx)
    return service.start_session(str(arguments["workspace_root"]))


@handle_tool_errors
def get_session(ctx: AppContext, arguments: dict) -> dict:
    service = AssessmentService(ctx)
    return service.get_session(str(arguments["session_id"]))
