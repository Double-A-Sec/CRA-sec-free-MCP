import pytest

from tests.e2e.mcp_client_harness import call_tool, mcp_client


@pytest.mark.asyncio
async def test_journey_hints_e2e(e2e_data_dir, e2e_workspace):
    repo_path = str(e2e_workspace.resolve())
    async with mcp_client(e2e_data_dir) as session:
        await call_tool(
            session,
            "cra_mcp_register_workspace_root",
            {"workspace_root": repo_path, "confirm": True},
        )
        started = await call_tool(session, "cra_mcp_start_session", {"workspace_root": repo_path})
        session_id = started["session_id"]
        await call_tool(session, "cra_mcp_run_assessment", {"session_id": session_id})

        first = await call_tool(session, "cra_mcp_get_journey_hints", {"session_id": session_id})
        assert len(first["hints"]) == 1
        assert first["primary_hint_eligible"] is True

        second = await call_tool(session, "cra_mcp_get_journey_hints", {"session_id": session_id})
        assert second["hints"] == []
        assert second["primary_hint_eligible"] is False
