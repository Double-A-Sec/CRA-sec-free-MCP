from cra_mcp.app_context import AppContext
from cra_mcp.contracts import FindingStatus
from cra_mcp.tools.assessment_tools import (
    dismiss_finding,
    get_finding,
    list_findings,
    run_assessment,
)
from cra_mcp.tools.session_tools import start_session
from cra_mcp.tools.trust_tools import register_workspace_root


def _prepare_session(ctx: AppContext, repo_path: str) -> str:
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})
    return session_id


def test_list_and_get_finding(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    session_id = _prepare_session(ctx, repo_path)
    listed = list_findings(ctx, {"session_id": session_id})
    assert listed["findings"]
    finding_id = listed["findings"][0]["finding_id"]
    detail = get_finding(ctx, {"session_id": session_id, "finding_id": finding_id})
    assert detail["check_id"]
    assert detail["severity"]
    assert detail["basis"]


def test_dismiss_finding(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    session_id = _prepare_session(ctx, repo_path)
    finding_id = list_findings(ctx, {"session_id": session_id})["findings"][0]["finding_id"]
    dismissed = dismiss_finding(ctx, {"session_id": session_id, "finding_id": finding_id})
    assert dismissed["status"] == FindingStatus.dismissed.value
