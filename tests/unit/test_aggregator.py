from cra_mcp.contracts import McpFindingSeverity, McpSessionFinding, SessionSummary
from cra_mcp.engine.aggregator import aggregate_summary


def test_aggregate_summary_counts() -> None:
    from datetime import UTC, datetime

    from cra_mcp.contracts import AssessmentSessionId, MissingPathBasis

    finding = McpSessionFinding(
        id="f-1",
        session_id=AssessmentSessionId("s-1"),
        check_id="cra.contact.security_md",
        severity=McpFindingSeverity.medium,
        summary="No SECURITY.md at repository root",
        basis=MissingPathBasis(relative_path="SECURITY.md"),
        rules_pack_version="2026.08.0",
        run_index=1,
        created_at=datetime.now(tz=UTC),
    )
    summary = aggregate_summary((finding,))
    assert isinstance(summary, SessionSummary)
    assert summary.total_findings == 1
    assert summary.by_severity["medium"] == 1
