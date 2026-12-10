from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

import pytest

from cra_mcp.contracts import (
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionRecord,
    CheckSpecificBasis,
    McpFindingSeverity,
    McpSessionFinding,
    MetadataSignalBasis,
    MissingPathBasis,
    PathPatternMatchBasis,
    SessionStatus,
    TextSignalBasis,
    basis_to_dict,
    finding_to_dict,
)

_FINDING_KEYS = {
    "id",
    "session_id",
    "check_id",
    "severity",
    "summary",
    "basis",
    "rules_pack_version",
    "run_index",
    "created_at",
}


def test_frozen_identity() -> None:
    identity = AssessmentSessionIdentity(
        id=AssessmentSessionId("sess-1"),
        workspace_root="/tmp/ws",
        rules_pack_version="2026.08.0",
        started_at=datetime.now(tz=UTC),
    )
    with pytest.raises(FrozenInstanceError):
        identity.workspace_root = "/other"  # type: ignore[misc]


def test_session_and_severity_enums() -> None:
    assert set(SessionStatus) == {
        SessionStatus.started,
        SessionStatus.analyzing,
        SessionStatus.completed,
        SessionStatus.failed,
        SessionStatus.cancelled,
    }
    assert set(McpFindingSeverity) == {
        McpFindingSeverity.critical,
        McpFindingSeverity.high,
        McpFindingSeverity.medium,
        McpFindingSeverity.low,
        McpFindingSeverity.info,
    }


def test_finding_basis_union() -> None:
    finding = McpSessionFinding(
        id="f-1",
        session_id=AssessmentSessionId("sess-1"),
        check_id="cra.license.spdx_signal",
        severity=McpFindingSeverity.low,
        summary="No SPDX license identifier signal detected",
        basis=TextSignalBasis(relative_path="LICENSE", signal_id="spdx_identifier"),
        rules_pack_version="2026.08.0",
        run_index=1,
        created_at=datetime.now(tz=UTC),
    )
    payload = finding_to_dict(finding)
    assert payload["basis"] == {
        "kind": "text_signal",
        "relative_path": "LICENSE",
        "signal_id": "spdx_identifier",
    }
    assert "matched_text" not in payload["basis"]


def test_finding_to_dict_exact_keys_and_values() -> None:
    created = datetime(2026, 8, 11, 12, 0, 0, tzinfo=UTC)
    finding = McpSessionFinding(
        id="f-exact",
        session_id=AssessmentSessionId("sess-exact"),
        check_id="cra.contact.security_md",
        severity=McpFindingSeverity.high,
        summary="SECURITY.md is missing",
        basis=MissingPathBasis(relative_path="SECURITY.md"),
        rules_pack_version="2026.08.0",
        run_index=3,
        created_at=created,
    )
    payload = finding_to_dict(finding)
    assert set(payload) == _FINDING_KEYS
    assert payload == {
        "id": "f-exact",
        "session_id": "sess-exact",
        "check_id": "cra.contact.security_md",
        "severity": "high",
        "summary": "SECURITY.md is missing",
        "basis": {
            "kind": "missing_path",
            "relative_path": "SECURITY.md",
        },
        "rules_pack_version": "2026.08.0",
        "run_index": 3,
        "created_at": created.isoformat(),
    }


def test_basis_to_dict_missing_path_exact_keys() -> None:
    payload = basis_to_dict(MissingPathBasis(relative_path="SECURITY.md"))
    assert set(payload) == {"kind", "relative_path"}
    assert payload == {"kind": "missing_path", "relative_path": "SECURITY.md"}


def test_basis_to_dict_path_pattern_match_exact_keys() -> None:
    payload = basis_to_dict(
        PathPatternMatchBasis(relative_path=".env", pattern_id="cra.hygiene.env_filename")
    )
    assert set(payload) == {"kind", "relative_path", "pattern_id"}
    assert payload == {
        "kind": "path_pattern_match",
        "relative_path": ".env",
        "pattern_id": "cra.hygiene.env_filename",
    }


def test_basis_to_dict_text_signal_exact_keys() -> None:
    payload = basis_to_dict(TextSignalBasis(relative_path="LICENSE", signal_id="spdx_identifier"))
    assert set(payload) == {"kind", "relative_path", "signal_id"}
    assert payload == {
        "kind": "text_signal",
        "relative_path": "LICENSE",
        "signal_id": "spdx_identifier",
    }


def test_basis_to_dict_metadata_signal_with_path_exact_keys() -> None:
    payload = basis_to_dict(
        MetadataSignalBasis(signal_name="cra.manifest.pkg", relative_path="package.json")
    )
    assert set(payload) == {"kind", "signal_name", "relative_path"}
    assert payload == {
        "kind": "metadata_signal",
        "signal_name": "cra.manifest.pkg",
        "relative_path": "package.json",
    }


def test_basis_to_dict_metadata_signal_omits_none_path() -> None:
    payload = basis_to_dict(MetadataSignalBasis(signal_name="cra.composite.min"))
    assert set(payload) == {"kind", "signal_name"}
    assert payload == {"kind": "metadata_signal", "signal_name": "cra.composite.min"}
    assert "relative_path" not in payload


def test_basis_to_dict_check_specific_exact_keys() -> None:
    payload = basis_to_dict(CheckSpecificBasis(fields={"reason": "custom"}))
    assert set(payload) == {"kind", "fields"}
    assert payload == {"kind": "check_specific", "fields": {"reason": "custom"}}


def test_mutable_session_record_status() -> None:
    identity = AssessmentSessionIdentity(
        id=AssessmentSessionId("sess-1"),
        workspace_root="/tmp/ws",
        rules_pack_version="2026.08.0",
        started_at=datetime.now(tz=UTC),
    )
    record = AssessmentSessionRecord(identity=identity, status=SessionStatus.started)
    record.status = SessionStatus.analyzing
    assert record.status == SessionStatus.analyzing


def test_missing_path_basis() -> None:
    basis = MissingPathBasis(relative_path="SECURITY.md")
    assert basis.kind == "missing_path"
