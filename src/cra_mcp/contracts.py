"""Domain contracts for CRA MCP (architecture §5)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

__all__ = [
    "AssessmentResult",
    "AssessmentSessionId",
    "AssessmentSessionIdentity",
    "AssessmentSessionRecord",
    "AssessmentSessionSnapshot",
    "FindingBasis",
    "FindingStatus",
    "FindingStatusOverlay",
    "McpFindingSeverity",
    "McpSessionFinding",
    "SessionStatus",
    "SessionSummary",
]


class SessionStatus(StrEnum):
    started = "started"
    analyzing = "analyzing"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class McpFindingSeverity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class FindingStatus(StrEnum):
    open = "open"
    dismissed = "dismissed"
    remediated = "remediated"
    superseded = "superseded"


@dataclass(frozen=True)
class AssessmentSessionId:
    value: str


@dataclass(frozen=True)
class AssessmentSessionIdentity:
    id: AssessmentSessionId
    workspace_root: str
    rules_pack_version: str
    started_at: datetime


@dataclass(frozen=True)
class SessionSummary:
    total_findings: int
    by_severity: dict[str, int] = field(default_factory=dict)


@dataclass
class AssessmentSessionRecord:
    identity: AssessmentSessionIdentity
    status: SessionStatus
    completed_at: datetime | None = None
    facts_fingerprint: str | None = None
    summary: SessionSummary | None = None
    failure_code: str | None = None


@dataclass(frozen=True)
class AssessmentSessionSnapshot:
    identity: AssessmentSessionIdentity
    completed_at: datetime
    facts_fingerprint: str
    summary: SessionSummary
    run_index: int


@dataclass(frozen=True)
class MissingPathBasis:
    kind: Literal["missing_path"] = "missing_path"
    relative_path: str = ""


@dataclass(frozen=True)
class PathPatternMatchBasis:
    kind: Literal["path_pattern_match"] = "path_pattern_match"
    relative_path: str = ""
    pattern_id: str = ""


@dataclass(frozen=True)
class TextSignalBasis:
    kind: Literal["text_signal"] = "text_signal"
    relative_path: str = ""
    signal_id: str = ""


@dataclass(frozen=True)
class MetadataSignalBasis:
    kind: Literal["metadata_signal"] = "metadata_signal"
    signal_name: str = ""
    relative_path: str | None = None


@dataclass(frozen=True)
class CheckSpecificBasis:
    """Check-defined allowlisted keys only — no secret file bodies."""

    kind: Literal["check_specific"] = "check_specific"
    fields: dict[str, str] = field(default_factory=dict)


FindingBasis = (
    MissingPathBasis
    | PathPatternMatchBasis
    | TextSignalBasis
    | MetadataSignalBasis
    | CheckSpecificBasis
)


@dataclass(frozen=True)
class McpSessionFinding:
    id: str
    session_id: AssessmentSessionId
    check_id: str
    severity: McpFindingSeverity
    summary: str
    basis: FindingBasis
    rules_pack_version: str
    run_index: int
    created_at: datetime


@dataclass
class FindingStatusOverlay:
    finding_id: str
    status: FindingStatus
    updated_at: datetime


@dataclass(frozen=True)
class AssessmentResult:
    snapshot: AssessmentSessionSnapshot
    findings: tuple[McpSessionFinding, ...]


def basis_to_dict(basis: FindingBasis) -> dict[str, Any]:
    data = asdict(basis)
    return {key: value for key, value in data.items() if value is not None}


def finding_to_dict(finding: McpSessionFinding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "session_id": finding.session_id.value,
        "check_id": finding.check_id,
        "severity": finding.severity.value,
        "summary": finding.summary,
        "basis": basis_to_dict(finding.basis),
        "rules_pack_version": finding.rules_pack_version,
        "run_index": finding.run_index,
        "created_at": finding.created_at.isoformat(),
    }
