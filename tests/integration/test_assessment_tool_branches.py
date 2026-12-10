"""Assessment tool payload branches."""

from __future__ import annotations

from cra_mcp.app_context import AppContext
from cra_mcp.errors import McpErrorCode
from cra_mcp.tools.assessment_tools import get_finding, run_assessment
from cra_mcp.tools.session_tools import start_session
from cra_mcp.tools.trust_tools import register_workspace_root


def test_run_assessment_includes_replay_code(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    first = run_assessment(ctx, {"session_id": session_id})
    assert "error" not in first
    assert "replay_code" not in first

    second = run_assessment(ctx, {"session_id": session_id})
    assert second["cached"] is True
    assert second["replay_code"] == McpErrorCode.MCP_IDEMPOTENCY_REPLAY.value


def test_get_finding_missing_returns_error(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})
    result = get_finding(ctx, {"session_id": session_id, "finding_id": "does-not-exist"})
    assert result["error"]["code"] == McpErrorCode.MCP_SESSION_NOT_FOUND.value
