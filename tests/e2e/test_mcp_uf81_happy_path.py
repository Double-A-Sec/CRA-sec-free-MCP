import pytest

from tests.e2e.mcp_client_harness import call_tool, mcp_client


@pytest.mark.asyncio
async def test_uf81_happy_path(e2e_data_dir, e2e_workspace):
    repo_path = str(e2e_workspace.resolve())
    async with mcp_client(e2e_data_dir) as session:
        registered = await call_tool(
            session,
            "cra_mcp_register_workspace_root",
            {"workspace_root": repo_path, "confirm": True},
        )
        assert registered["already_registered"] is False

        started = await call_tool(session, "cra_mcp_start_session", {"workspace_root": repo_path})
        session_id = started["session_id"]

        run = await call_tool(session, "cra_mcp_run_assessment", {"session_id": session_id})
        assert run["status"] == "completed"
        assert "findings" not in run

        listed = await call_tool(session, "cra_mcp_list_findings", {"session_id": session_id})
        assert listed["findings"]
        finding_id = listed["findings"][0]["finding_id"]

        detail = await call_tool(
            session,
            "cra_mcp_get_finding",
            {"session_id": session_id, "finding_id": finding_id},
        )
        assert detail["check_id"]

        dismissed = await call_tool(
            session,
            "cra_mcp_dismiss_finding",
            {"session_id": session_id, "finding_id": finding_id},
        )
        assert dismissed["status"] == "dismissed"

        revoked = await call_tool(
            session,
            "cra_mcp_revoke_workspace_root",
            {"workspace_root": repo_path},
        )
        assert revoked["revoked"] is True
