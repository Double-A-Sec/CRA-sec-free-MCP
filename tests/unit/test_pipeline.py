import pytest

from cra_mcp.contracts import AssessmentSessionId
from cra_mcp.engine.pipeline import PipelineContext, PipelineSession, run_pipeline
from cra_mcp.errors import GuardError, McpErrorCode


def test_untrusted_rejected_stage1(tmp_path, trusted_roots_store) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    session = PipelineSession(
        context=PipelineContext(
            session_id=AssessmentSessionId("sess-1"),
            workspace_root=repo,
        )
    )
    with pytest.raises(GuardError) as exc:
        run_pipeline(session)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED


def test_run_index_increments(trusted_missing_security_repo, trusted_roots_store) -> None:
    session = PipelineSession(
        context=PipelineContext(
            session_id=AssessmentSessionId("sess-1"),
            workspace_root=trusted_missing_security_repo,
            run_index=1,
        )
    )
    first = run_pipeline(session)
    assert first.findings[0].run_index == 1
    session.context.run_index = session.next_run_index
    second = run_pipeline(session)
    assert second.findings[0].run_index == 2


def test_pipeline_returns_findings(trusted_missing_security_repo) -> None:
    session = PipelineSession(
        context=PipelineContext(
            session_id=AssessmentSessionId("sess-1"),
            workspace_root=trusted_missing_security_repo,
        )
    )
    result = run_pipeline(session)
    assert result.snapshot.facts_fingerprint
    assert len(result.findings) >= 1
    assert result.snapshot.summary.total_findings >= 1
