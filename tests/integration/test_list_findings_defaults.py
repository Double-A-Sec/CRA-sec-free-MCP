from cra_mcp.app_context import AppContext
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.assessment_tools import list_findings
from cra_mcp.tools.trust_tools import register_workspace_root


def _write_clean_repo(repo) -> None:
    """Repo that clears the current Rules Pack presence/signal checks."""
    repo.mkdir()
    (repo / "README.md").write_text("# Clean\n", encoding="utf-8")
    (repo / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    (repo / "SECURITY.md").write_text(
        "Security Contact: security@example.com\nUse coordinated disclosure for vulnerabilities.\n",
        encoding="utf-8",
    )
    (repo / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
    (repo / "CODE_OF_CONDUCT.md").write_text("# Conduct\n", encoding="utf-8")
    (repo / "SUPPORT.md").write_text("# Support\n", encoding="utf-8")
    (repo / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
    (repo / "bom.json").write_text("{}\n", encoding="utf-8")
    (repo / "uv.lock").write_text("# lock\n", encoding="utf-8")
    (repo / "CODEOWNERS").write_text("* @team\n", encoding="utf-8")
    (repo / "RELEASE.md").write_text("# Release\n", encoding="utf-8")
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    (repo / ".github" / "dependabot.yml").write_text("version: 2\n", encoding="utf-8")


def test_list_findings_defaults_to_snapshot_run_index(isolate_cra_mcp_data_dir, tmp_path):
    repo = tmp_path / "clean"
    _write_clean_repo(repo)

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    result = service.run_assessment(session_id)
    assert result.run_index == 1
    assert ctx.findings.count_findings(session_id, result.run_index) == 0

    listed = list_findings(ctx, {"session_id": session_id})
    assert listed["findings"] == []
    assert listed["next_cursor"] is None
    assert service.get_session(session_id)["latest_run_index"] == 1
