from cra_mcp.app_context import AppContext
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.trust_tools import register_workspace_root


def test_finding_persistence_and_list(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    started = service.start_session(repo_path)
    session_id = started["session_id"]
    result = service.run_assessment(session_id)
    assert result.run_index == 1
    findings, _ = ctx.findings.list_findings(session_id)
    assert len(findings) >= 1
    assert "check_id" in findings[0]


def test_idempotent_replay(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_id)
    count_after_first = ctx.findings.count_findings(session_id, first.run_index)
    second = service.run_assessment(session_id, force_rescan=False)
    assert second.cached is True
    assert ctx.findings.count_findings(session_id, first.run_index) == count_after_first
