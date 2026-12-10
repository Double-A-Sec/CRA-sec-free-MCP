"""JSON helpers for SQLite persistence."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from cra_mcp.contracts import (
    FindingBasis,
    FindingStatus,
    McpFindingSeverity,
    McpSessionFinding,
    SessionSummary,
    basis_to_dict,
)


def dt_to_str(value: datetime) -> str:
    return value.isoformat()


def dt_from_str(value: str) -> datetime:
    return datetime.fromisoformat(value)


def summary_to_json(summary: SessionSummary) -> str:
    return json.dumps(
        {"total_findings": summary.total_findings, "by_severity": summary.by_severity}
    )


def summary_from_json(raw: str) -> SessionSummary:
    data = json.loads(raw)
    return SessionSummary(
        total_findings=int(data["total_findings"]),
        by_severity=dict(data.get("by_severity", {})),
    )


def basis_from_json(raw: str) -> FindingBasis:
    data = json.loads(raw)
    kind = data["kind"]
    if kind == "missing_path":
        from cra_mcp.contracts import MissingPathBasis

        return MissingPathBasis(relative_path=data["relative_path"])
    if kind == "path_pattern_match":
        from cra_mcp.contracts import PathPatternMatchBasis

        return PathPatternMatchBasis(
            relative_path=data["relative_path"],
            pattern_id=data["pattern_id"],
        )
    if kind == "text_signal":
        from cra_mcp.contracts import TextSignalBasis

        return TextSignalBasis(relative_path=data["relative_path"], signal_id=data["signal_id"])
    if kind == "metadata_signal":
        from cra_mcp.contracts import MetadataSignalBasis

        return MetadataSignalBasis(
            signal_name=data["signal_name"],
            relative_path=data.get("relative_path"),
        )
    from cra_mcp.contracts import CheckSpecificBasis

    return CheckSpecificBasis(fields=dict(data.get("fields", {})))


def finding_to_row(finding: McpSessionFinding) -> dict[str, Any]:
    return {
        "finding_id": finding.id,
        "session_id": finding.session_id.value,
        "check_id": finding.check_id,
        "severity": finding.severity.value,
        "summary": finding.summary,
        "basis_json": json.dumps(basis_to_dict(finding.basis)),
        "rules_pack_version": finding.rules_pack_version,
        "run_index": finding.run_index,
        "created_at": dt_to_str(finding.created_at),
    }


def finding_from_row(row, *, status: FindingStatus = FindingStatus.open) -> McpSessionFinding:
    from cra_mcp.contracts import AssessmentSessionId

    return McpSessionFinding(
        id=str(row["finding_id"]),
        session_id=AssessmentSessionId(str(row["session_id"])),
        check_id=str(row["check_id"]),
        severity=McpFindingSeverity(str(row["severity"])),
        summary=str(row["summary"]),
        basis=basis_from_json(str(row["basis_json"])),
        rules_pack_version=str(row["rules_pack_version"]),
        run_index=int(row["run_index"]),
        created_at=dt_from_str(str(row["created_at"])),
    )
