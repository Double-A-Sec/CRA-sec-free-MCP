import pytest

from cra_mcp.errors import McpErrorCode
from tests.e2e.mcp_client_harness import call_tool, mcp_client


@pytest.mark.asyncio
async def test_confirm_required_e2e(e2e_data_dir, e2e_workspace):
    repo_path = str(e2e_workspace.resolve())
    async with mcp_client(e2e_data_dir) as session:
        result = await call_tool(
            session,
            "cra_mcp_register_workspace_root",
            {"workspace_root": repo_path, "confirm": False},
        )
        assert result["error"]["code"] == McpErrorCode.MCP_CONFIRM_REQUIRED.value


@pytest.mark.asyncio
async def test_session_not_found_e2e(e2e_data_dir):
    async with mcp_client(e2e_data_dir) as session:
        result = await call_tool(
            session,
            "cra_mcp_get_session",
            {"session_id": "00000000-0000-0000-0000-000000000000"},
        )
        assert result["error"]["code"] == McpErrorCode.MCP_SESSION_NOT_FOUND.value


@pytest.mark.asyncio
async def test_journey_hints_not_completed_e2e(e2e_data_dir, e2e_workspace):
    repo_path = str(e2e_workspace.resolve())
    async with mcp_client(e2e_data_dir) as session:
        await call_tool(
            session,
            "cra_mcp_register_workspace_root",
            {"workspace_root": repo_path, "confirm": True},
        )
        started = await call_tool(session, "cra_mcp_start_session", {"workspace_root": repo_path})
        result = await call_tool(
            session,
            "cra_mcp_get_journey_hints",
            {"session_id": started["session_id"]},
        )
        assert result["error"]["code"] == McpErrorCode.MCP_SESSION_NOT_COMPLETED.value
