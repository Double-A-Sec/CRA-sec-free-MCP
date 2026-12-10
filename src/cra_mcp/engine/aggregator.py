"""Severity aggregation for pipeline stage 5."""

from __future__ import annotations

from cra_mcp.contracts import McpFindingSeverity, McpSessionFinding, SessionSummary

__all__ = ["aggregate_summary"]


def aggregate_summary(findings: tuple[McpSessionFinding, ...]) -> SessionSummary:
    by_severity: dict[str, int] = {severity.value: 0 for severity in McpFindingSeverity}
    for finding in findings:
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
    return SessionSummary(total_findings=len(findings), by_severity=by_severity)
