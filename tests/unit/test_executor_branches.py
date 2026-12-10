"""Executor branch coverage for validation and composite edge cases."""

from __future__ import annotations

import pytest

from cra_mcp.contracts import (
    AssessmentSessionId,
    McpFindingSeverity,
    MetadataSignalBasis,
    TextSignalBasis,
)
from cra_mcp.engine.executor import execute_check, execute_checks
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.models import CheckDefinition, RulesPack


def _facts(**overrides) -> WorkspaceFacts:
    base = {
        "workspace_root": "/demo",
        "workspace_root_realpath": "/demo",
        "existing_relative_paths": frozenset({"README.md"}),
        "path_pattern_hits": {},
        "text_signal_hits": {},
        "scannable_file_count": 1,
    }
    base.update(overrides)
    return WorkspaceFacts(**base)


def _check(**kwargs) -> CheckDefinition:
    defaults = {
        "id": "demo.check",
        "severity": McpFindingSeverity.info,
        "summary": "Demo",
        "kind": "file_exists",
        "params": {},
    }
    defaults.update(kwargs)
    return CheckDefinition(**defaults)


def test_file_exists_requires_relative_path() -> None:
    with pytest.raises(ValueError, match="relative_path"):
        execute_check(
            _check(kind="file_exists", params={}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )


def test_path_pattern_requires_pattern_and_valid_expect() -> None:
    with pytest.raises(ValueError, match="pattern"):
        execute_check(
            _check(kind="path_pattern", params={}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )
    with pytest.raises(ValueError, match="expect"):
        execute_check(
            _check(kind="path_pattern", params={"pattern": "**/.env", "expect": "maybe"}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )


def test_text_signal_clears_when_hits_exist_without_candidates() -> None:
    check = _check(kind="text_signal", params={"signal_id": "security_contact"})
    finding = execute_check(
        check,
        _facts(text_signal_hits={"security_contact": frozenset({"SECURITY.md"})}),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


def test_text_signal_finding_when_candidates_miss() -> None:
    check = _check(
        kind="text_signal",
        params={"signal_id": "security_contact", "relative_paths": ["SECURITY.md"]},
    )
    finding = execute_check(
        check,
        _facts(text_signal_hits={"security_contact": frozenset({"README.md"})}),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is not None
    assert isinstance(finding.basis, TextSignalBasis)
    assert finding.basis.relative_path == "SECURITY.md"


def test_manifest_signal_requires_files_and_valid_operator() -> None:
    with pytest.raises(ValueError, match="files or manifests"):
        execute_check(
            _check(kind="manifest_signal", params={}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )
    with pytest.raises(ValueError, match="operator"):
        execute_check(
            _check(
                kind="manifest_signal",
                params={"files": ["a.json"], "operator": "xor"},
            ),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )


def test_manifest_signal_all_present_returns_none() -> None:
    check = _check(
        kind="manifest_signal",
        params={"operator": "all", "files": ["README.md", "LICENSE"]},
    )
    finding = execute_check(
        check,
        _facts(existing_relative_paths=frozenset({"README.md", "LICENSE"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


def test_composite_or_and_unknown_operator() -> None:
    child = {
        "id": "child.missing",
        "severity": "info",
        "summary": "Missing",
        "kind": "file_exists",
        "params": {"relative_path": "SECURITY.md"},
    }
    or_check = _check(
        id="comp.or",
        kind="composite",
        params={"operator": "or", "children": [child]},
    )
    or_finding = execute_check(
        or_check,
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert or_finding is not None
    assert isinstance(or_finding.basis, MetadataSignalBasis)

    other = _check(
        id="comp.other",
        kind="composite",
        params={"operator": "xor", "children": [child]},
    )
    other_finding = execute_check(
        other,
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert other_finding is not None


def test_unsupported_check_kind() -> None:
    with pytest.raises(ValueError, match="unsupported check kind"):
        execute_check(
            _check(kind="not_a_real_kind", params={}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )


def test_execute_checks_skips_unknown_ids_and_dedupes_emitted() -> None:
    child_a = _check(
        id="child.a",
        kind="file_exists",
        params={"relative_path": "SECURITY.md"},
    )
    child_b = _check(
        id="child.b",
        kind="file_exists",
        params={"relative_path": "CODEOWNERS"},
    )
    composite = _check(
        id="comp.and",
        kind="composite",
        params={
            "operator": "and",
            "children": [
                {
                    "id": child_a.id,
                    "severity": child_a.severity.value,
                    "summary": child_a.summary,
                    "kind": child_a.kind,
                    "params": child_a.params,
                },
                {
                    "id": child_b.id,
                    "severity": child_b.severity.value,
                    "summary": child_b.summary,
                    "kind": child_b.kind,
                    "params": child_b.params,
                },
            ],
        },
    )
    pack = RulesPack(
        pack_version="t",
        schema_version=1,
        checks=(child_a, child_b, composite),
    )
    # Only select composite: children emit first, then composite; unknown id skipped.
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("s"),
        check_ids=["missing.id", "comp.and", "child.a"],
    )
    ids = [f.check_id for f in findings]
    assert "child.a" in ids
    assert "child.b" in ids
    assert "comp.and" in ids
    # child.a must not be double-emitted when revisited as a top-level id.
    assert ids.count("child.a") == 1


def test_execute_checks_skips_already_emitted_non_composite() -> None:
    """Selecting the same non-composite id twice must not emit twice."""
    check = _check(
        id="once",
        kind="file_exists",
        params={"relative_path": "SECURITY.md"},
    )
    # Pack lists the check once; selected list repeats the id to hit the
    # emitted_check_ids short-circuit for non-composite checks.
    pack = RulesPack(pack_version="t", schema_version=1, checks=(check,))
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("s"),
        check_ids=["once", "once"],
    )
    assert [f.check_id for f in findings] == ["once"]
