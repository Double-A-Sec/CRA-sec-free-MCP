import shutil

from cra_mcp.app_context import AppContext
from cra_mcp.contracts import FindingStatus
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.trust_tools import register_workspace_root


def test_supersession_on_fingerprint_change(
    isolate_cra_mcp_data_dir, missing_security_repo, tmp_path
):
    workspace = tmp_path / "workspace"
    shutil.copytree(missing_security_repo, workspace)
    repo_path = str(workspace.resolve())

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_id)
    first_finding_id = ctx.findings.list_findings(session_id)[0][0]["finding_id"]

    (workspace / "new_secret.txt").write_text("token=abc", encoding="utf-8")
    second = service.run_assessment(session_id, force_rescan=True)
    assert second.run_index == first.run_index + 1
    assert ctx.findings.get_overlay_status(first_finding_id) == FindingStatus.superseded
