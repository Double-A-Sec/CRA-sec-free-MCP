import os
from pathlib import Path

import pytest

from cra_mcp.app_context import AppContext
from cra_mcp.contracts import FindingStatus, SessionStatus
from cra_mcp.errors import McpErrorCode
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.trust_tools import register_workspace_root


def test_cross_session_cache_reuse(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)

    session_a = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_a)
    count_a = ctx.findings.count_findings(session_a, first.run_index)

    session_b = service.start_session(repo_path)["session_id"]
    second = service.run_assessment(session_b, force_rescan=False)
    assert second.cached is True
    assert second.replay_code == McpErrorCode.MCP_IDEMPOTENCY_REPLAY.value
    assert ctx.findings.count_findings(session_b, second.run_index) == count_a

    record = ctx.sessions.get_session(session_b)
    assert record is not None
    assert record.status == SessionStatus.completed
    assert record.facts_fingerprint == first.facts_fingerprint


def test_cross_session_cache_supersedes_prior_run(
    isolate_cra_mcp_data_dir, missing_security_repo, tmp_path
):
    import shutil

    workspace = tmp_path / "workspace"
    shutil.copytree(missing_security_repo, workspace)
    repo_path = str(workspace.resolve())

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)

    session_a = service.start_session(repo_path)["session_id"]
    service.run_assessment(session_a)

    session_b = service.start_session(repo_path)["session_id"]
    cached = service.run_assessment(session_b, force_rescan=False)
    assert cached.cached is True
    run1_finding_id = ctx.findings.list_findings(session_b)[0][0]["finding_id"]

    (workspace / "new_secret.txt").write_text("token=abc", encoding="utf-8")
    second = service.run_assessment(session_b, force_rescan=True)
    assert ctx.findings.get_overlay_status(run1_finding_id) == FindingStatus.superseded
    run2_findings, _ = ctx.findings.list_findings(
        session_b, run_index=second.run_index, status_filter="all"
    )
    run2_finding_id = run2_findings[0]["finding_id"]

    (workspace / "new_secret.txt").unlink()
    replay = service.run_assessment(session_b, force_rescan=False)
    assert replay.cached is True
    assert replay.run_index == 3
    assert ctx.findings.get_overlay_status(run2_finding_id) == FindingStatus.superseded


def test_same_session_fingerprint_revert_creates_new_run(
    isolate_cra_mcp_data_dir, missing_security_repo, tmp_path
):
    """Fingerprint change then revert must allocate a new run_index."""
    import shutil

    workspace = tmp_path / "single"
    shutil.copytree(missing_security_repo, workspace)
    repo_path = str(workspace.resolve())

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)

    session_id = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_id)
    assert first.run_index == 1
    run1_finding_id = ctx.findings.list_findings(session_id)[0][0]["finding_id"]

    (workspace / "extra.txt").write_text("changed", encoding="utf-8")
    second = service.run_assessment(session_id, force_rescan=True)
    assert second.run_index == 2
    assert second.cached is False
    assert ctx.findings.get_overlay_status(run1_finding_id) == FindingStatus.superseded
    run2_findings, _ = ctx.findings.list_findings(
        session_id, run_index=second.run_index, status_filter="all"
    )
    run2_finding_id = run2_findings[0]["finding_id"]

    (workspace / "extra.txt").unlink()
    replay = service.run_assessment(session_id, force_rescan=False)
    assert replay.cached is True
    assert replay.run_index == 3
    assert service.get_session(session_id)["latest_run_index"] == 3
    assert replay.next_steps["list_findings"]["run_index"] == 3
    assert ctx.findings.get_overlay_status(run2_finding_id) == FindingStatus.superseded


@pytest.mark.skipif(os.name == "nt", reason="symlink tests require Unix")
def test_symlink_alias_to_env_is_not_text_read(tmp_path: Path):
    from cra_mcp.workspace.scanner import scan_workspace

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_text("SPDX-License-Identifier: MIT\nSECRET=1\n", encoding="utf-8")
    (repo / "README.md").symlink_to(".env")
    result = scan_workspace(repo)
    assert "spdx_identifier" not in result.facts.text_signal_hits


@pytest.mark.skipif(os.name == "nt", reason="hardlink tests require Unix")
def test_hardlink_to_ignored_secret_is_not_text_read(tmp_path: Path):
    from cra_mcp.workspace.scanner import scan_workspace

    repo = tmp_path / "repo"
    repo.mkdir()
    secret = repo / "node_modules" / "pkg" / ".env"
    secret.parent.mkdir(parents=True)
    secret.write_text("SPDX-License-Identifier: MIT\nSECRET=1\n", encoding="utf-8")
    os.link(secret, repo / "README.md")
    result = scan_workspace(repo)
    assert "spdx_identifier" not in result.facts.text_signal_hits


@pytest.mark.skipif(os.name == "nt", reason="hardlink tests require Unix")
def test_hardlink_alias_to_env_is_not_text_read(tmp_path: Path):
    from cra_mcp.workspace.scanner import scan_workspace

    repo = tmp_path / "repo"
    repo.mkdir()
    secret = repo / "nested" / ".env"
    secret.parent.mkdir()
    secret.write_text("SPDX-License-Identifier: MIT\nSECRET=1\n", encoding="utf-8")
    os.link(secret, repo / "README.md")
    result = scan_workspace(repo)
    assert "spdx_identifier" not in result.facts.text_signal_hits
