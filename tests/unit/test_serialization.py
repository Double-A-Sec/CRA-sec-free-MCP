"""Serialization helpers for finding basis variants and summary roundtrips."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from cra_mcp.contracts import (
    AssessmentSessionId,
    CheckSpecificBasis,
    McpFindingSeverity,
    McpSessionFinding,
    MetadataSignalBasis,
    MissingPathBasis,
    PathPatternMatchBasis,
    SessionSummary,
    TextSignalBasis,
)
from cra_mcp.store.serialization import (
    basis_from_json,
    finding_from_row,
    finding_to_row,
    summary_from_json,
    summary_to_json,
)


def test_basis_from_json_path_pattern_match() -> None:
    raw = json.dumps(
        {
            "kind": "path_pattern_match",
            "relative_path": ".env",
            "pattern_id": "env_filename",
        }
    )
    basis = basis_from_json(raw)
    assert isinstance(basis, PathPatternMatchBasis)
    assert basis.relative_path == ".env"
    assert basis.pattern_id == "env_filename"


def test_basis_from_json_missing_path_exact() -> None:
    raw = json.dumps({"kind": "missing_path", "relative_path": "SECURITY.md"})
    basis = basis_from_json(raw)
    assert isinstance(basis, MissingPathBasis)
    assert basis.kind == "missing_path"
    assert basis.relative_path == "SECURITY.md"


def test_basis_from_json_text_signal_exact() -> None:
    raw = json.dumps(
        {
            "kind": "text_signal",
            "relative_path": "LICENSE",
            "signal_id": "spdx_identifier",
        }
    )
    basis = basis_from_json(raw)
    assert isinstance(basis, TextSignalBasis)
    assert basis.relative_path == "LICENSE"
    assert basis.signal_id == "spdx_identifier"


def test_basis_from_json_metadata_signal_preserves_optional_path() -> None:
    raw = json.dumps(
        {
            "kind": "metadata_signal",
            "signal_name": "has_lockfile",
            "relative_path": "uv.lock",
        }
    )
    basis = basis_from_json(raw)
    assert isinstance(basis, MetadataSignalBasis)
    assert basis.signal_name == "has_lockfile"
    assert basis.relative_path == "uv.lock"

    without_path = basis_from_json(
        json.dumps({"kind": "metadata_signal", "signal_name": "has_lockfile"})
    )
    assert isinstance(without_path, MetadataSignalBasis)
    assert without_path.relative_path is None


def test_basis_from_json_check_specific_fallback() -> None:
    raw = json.dumps({"kind": "check_specific", "fields": {"detail": "x"}})
    basis = basis_from_json(raw)
    assert isinstance(basis, CheckSpecificBasis)
    assert basis.fields == {"detail": "x"}


def test_basis_from_json_check_specific_missing_fields_defaults_empty() -> None:
    basis = basis_from_json(json.dumps({"kind": "unknown_kind"}))
    assert isinstance(basis, CheckSpecificBasis)
    assert basis.fields == {}


def test_summary_json_roundtrip_exact_keys() -> None:
    summary = SessionSummary(total_findings=3, by_severity={"high": 2, "low": 1})
    raw = summary_to_json(summary)
    payload = json.loads(raw)
    assert payload == {"total_findings": 3, "by_severity": {"high": 2, "low": 1}}
    assert set(payload) == {"total_findings", "by_severity"}

    loaded = summary_from_json(raw)
    assert loaded.total_findings == 3
    assert loaded.by_severity == {"high": 2, "low": 1}


def test_summary_from_json_omitted_by_severity_defaults_empty() -> None:
    loaded = summary_from_json('{"total_findings": 0}')
    assert loaded.total_findings == 0
    assert loaded.by_severity == {}


def test_finding_row_roundtrip_exact_fields() -> None:
    created = datetime(2026, 8, 11, 12, 0, 0, tzinfo=UTC)
    finding = McpSessionFinding(
        id="f-1",
        session_id=AssessmentSessionId("sess-1"),
        check_id="cra.contact.security_md",
        severity=McpFindingSeverity.high,
        summary="SECURITY.md is missing",
        basis=MissingPathBasis(relative_path="SECURITY.md"),
        rules_pack_version="2026.08.0",
        run_index=2,
        created_at=created,
    )
    row = finding_to_row(finding)
    assert row["finding_id"] == "f-1"
    assert row["session_id"] == "sess-1"
    assert row["check_id"] == "cra.contact.security_md"
    assert row["severity"] == "high"
    assert row["summary"] == "SECURITY.md is missing"
    assert row["rules_pack_version"] == "2026.08.0"
    assert row["run_index"] == 2
    assert row["created_at"] == created.isoformat()
    assert json.loads(row["basis_json"]) == {
        "kind": "missing_path",
        "relative_path": "SECURITY.md",
    }

    restored = finding_from_row(row)
    assert restored.id == "f-1"
    assert restored.session_id.value == "sess-1"
    assert restored.check_id == "cra.contact.security_md"
    assert restored.severity == McpFindingSeverity.high
    assert restored.summary == "SECURITY.md is missing"
    assert isinstance(restored.basis, MissingPathBasis)
    assert restored.basis.relative_path == "SECURITY.md"
    assert restored.rules_pack_version == "2026.08.0"
    assert restored.run_index == 2
    assert restored.created_at == created
