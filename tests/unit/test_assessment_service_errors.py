"""AssessmentService error-path coverage."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from cra_mcp.app_context import AppContext
from cra_mcp.contracts import SessionStatus
from cra_mcp.errors import GuardError, McpErrorCode, PackLoadError
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.trust_tools import register_workspace_root, revoke_workspace_root


def test_run_assessment_rejects_failed_session(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    ctx.sessions.mark_failed(session_id, "INTERNAL_ERROR")

    with pytest.raises(GuardError) as exc:
        service.run_assessment(session_id)
    assert exc.value.code == McpErrorCode.MCP_SESSION_NOT_FOUND
    assert exc.value.message == "session not runnable"


def test_run_assessment_rejects_untrusted_workspace(
    isolate_cra_mcp_data_dir, missing_security_repo
):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    revoke_workspace_root(ctx, {"workspace_root": repo_path})

    with pytest.raises(GuardError) as exc:
        service.run_assessment(session_id)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED
    assert exc.value.message == "workspace is not trusted"


def test_run_assessment_marks_failed_on_pack_load_error(
    isolate_cra_mcp_data_dir, missing_security_repo
):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]

    with patch(
        "cra_mcp.services.assessment_service.run_scan_phase",
        side_effect=PackLoadError(McpErrorCode.MCP_PACK_INVALID, "bad pack"),
    ):
        with pytest.raises(PackLoadError):
            service.run_assessment(session_id)

    record = ctx.sessions.require_session(session_id)
    assert record.status == SessionStatus.failed
    assert record.failure_code == McpErrorCode.MCP_PACK_INVALID.value
    assert record.completed_at is not None
    assert record.completed_at.tzinfo is not None
    completed = record.completed_at.isoformat()
    assert "+00:00" in completed or completed.endswith("Z")


def test_run_assessment_marks_failed_on_unexpected_error(
    isolate_cra_mcp_data_dir, missing_security_repo
):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]

    with patch(
        "cra_mcp.services.assessment_service.run_scan_phase",
        side_effect=RuntimeError("unexpected"),
    ):
        with pytest.raises(RuntimeError, match="unexpected"):
            service.run_assessment(session_id)

    record = ctx.sessions.require_session(session_id)
    assert record.status == SessionStatus.failed
    assert record.failure_code == "INTERNAL_ERROR"
    assert record.completed_at is not None
    assert record.completed_at.tzinfo is not None


def test_run_assessment_marks_failed_on_guard_error(
    isolate_cra_mcp_data_dir, missing_security_repo
):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]

    with patch(
        "cra_mcp.services.assessment_service.run_scan_phase",
        side_effect=GuardError(McpErrorCode.MCP_READ_LIMIT_EXCEEDED, "too many files"),
    ):
        with pytest.raises(GuardError) as exc:
            service.run_assessment(session_id)
    assert exc.value.message == "too many files"

    record = ctx.sessions.require_session(session_id)
    assert record.status == SessionStatus.failed
    assert record.failure_code == McpErrorCode.MCP_READ_LIMIT_EXCEEDED.value
