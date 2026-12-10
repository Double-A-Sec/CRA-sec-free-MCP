from cra_mcp.app_context import AppContext
from cra_mcp.contracts import SessionStatus
from cra_mcp.errors import McpErrorCode
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.assessment_tools import get_journey_hints
from cra_mcp.tools.trust_tools import register_workspace_root


def test_idempotent_replay_no_duplicate_rows(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_id)
    count_after_first = ctx.findings.count_findings(session_id, first.run_index)
    second = service.run_assessment(session_id, force_rescan=False)
    assert second.cached is True
    assert second.replay_code == McpErrorCode.MCP_IDEMPOTENCY_REPLAY.value
    assert ctx.findings.count_findings(session_id, first.run_index) == count_after_first
    record = ctx.sessions.get_session(session_id)
    assert record is not None
    assert record.status == SessionStatus.completed
    hints = get_journey_hints(ctx, {"session_id": session_id})
    assert "error" not in hints
    assert len(hints["hints"]) == 1
