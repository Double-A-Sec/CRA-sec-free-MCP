"""Comprehensive E2E: trust → session → assess → findings → dismiss → hints → revoke."""

from __future__ import annotations

import pytest

from cra_mcp.errors import McpErrorCode
from tests.e2e.mcp_client_harness import call_tool, mcp_client


@pytest.mark.asyncio
async def test_full_assessment_journey_e2e(e2e_data_dir, e2e_workspace):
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
        assert started["status"] == "started"

        run = await call_tool(session, "cra_mcp_run_assessment", {"session_id": session_id})
        assert run["status"] == "completed"
        assert run["run_index"] >= 1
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
        assert detail["finding_id"] == finding_id

        dismissed = await call_tool(
            session,
            "cra_mcp_dismiss_finding",
            {"session_id": session_id, "finding_id": finding_id},
        )
        assert dismissed["status"] == "dismissed"

        # Effect: dismissed finding must leave the default open listing.
        listed_open = await call_tool(
            session,
            "cra_mcp_list_findings",
            {"session_id": session_id},
        )
        open_ids = {item["finding_id"] for item in listed_open["findings"]}
        assert finding_id not in open_ids

        listed_all = await call_tool(
            session,
            "cra_mcp_list_findings",
            {"session_id": session_id, "status_filter": "all"},
        )
        all_by_id = {item["finding_id"]: item for item in listed_all["findings"]}
        assert finding_id in all_by_id
        assert all_by_id[finding_id]["status"] == "dismissed"

        hints = await call_tool(
            session,
            "cra_mcp_get_journey_hints",
            {"session_id": session_id},
        )
        assert "hints" in hints
        assert hints["primary_hint_eligible"] is True
        assert len(hints["hints"]) == 1

        revoked = await call_tool(
            session,
            "cra_mcp_revoke_workspace_root",
            {"workspace_root": repo_path},
        )
        assert revoked["revoked"] is True

        # Negative: assessment after revoke must fail trust check.
        negative = await call_tool(
            session,
            "cra_mcp_run_assessment",
            {"session_id": session_id},
        )
        assert negative["error"]["code"] == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED.value
