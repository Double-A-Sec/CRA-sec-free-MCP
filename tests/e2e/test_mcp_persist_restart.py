import pytest

from tests.e2e.mcp_client_harness import call_tool, mcp_client


@pytest.mark.asyncio
async def test_persist_across_restart(e2e_data_dir, e2e_workspace):
    repo_path = str(e2e_workspace.resolve())
    session_id = None
    finding_id = None

    async with mcp_client(e2e_data_dir) as session:
        await call_tool(
            session,
            "cra_mcp_register_workspace_root",
            {"workspace_root": repo_path, "confirm": True},
        )
        started = await call_tool(session, "cra_mcp_start_session", {"workspace_root": repo_path})
        session_id = started["session_id"]
        await call_tool(session, "cra_mcp_run_assessment", {"session_id": session_id})
        listed = await call_tool(session, "cra_mcp_list_findings", {"session_id": session_id})
        finding_id = listed["findings"][0]["finding_id"]

    async with mcp_client(e2e_data_dir) as session:
        loaded = await call_tool(session, "cra_mcp_get_session", {"session_id": session_id})
        assert loaded["session_id"] == session_id
        listed = await call_tool(session, "cra_mcp_list_findings", {"session_id": session_id})
        assert any(item["finding_id"] == finding_id for item in listed["findings"])
