from cra_mcp.contracts import (
    AssessmentSessionId,
    McpFindingSeverity,
    MetadataSignalBasis,
    MissingPathBasis,
    PathPatternMatchBasis,
)
from cra_mcp.engine.executor import execute_check, execute_checks
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.pack.models import CheckDefinition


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


def test_file_exists_missing_security_md(mcp_content_root) -> None:
    pack = load_rules_pack(mcp_content_root)
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("sess-1"),
    )
    ids = {finding.check_id for finding in findings}
    assert "cra.contact.security_md" in ids


def test_env_pattern_no_body(mcp_content_root) -> None:
    pack = load_rules_pack(mcp_content_root)
    facts = _facts(existing_relative_paths=frozenset({"README.md", ".env"}))
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-1"),
        check_ids=["cra.hygiene.env_filename"],
    )
    assert len(findings) == 1
    assert isinstance(findings[0].basis, PathPatternMatchBasis)
    assert "API_KEY" not in findings[0].summary


def test_path_pattern_expect_present_missing() -> None:
    check = CheckDefinition(
        id="demo.codeowners",
        severity=McpFindingSeverity.medium,
        summary="No CODEOWNERS file found",
        kind="path_pattern",
        params={"pattern": "**/CODEOWNERS", "expect": "present"},
    )
    finding = execute_check(
        check,
        _facts(),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version="test",
    )
    assert finding is not None
    assert isinstance(finding.basis, MissingPathBasis)


def test_execute_check_default_run_index_is_one() -> None:
    check = CheckDefinition(
        id="demo.security_md",
        severity=McpFindingSeverity.high,
        summary="SECURITY.md is missing",
        kind="file_exists",
        params={"relative_path": "SECURITY.md"},
    )
    finding = execute_check(
        check,
        _facts(),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version="test",
    )
    assert finding is not None
    assert finding.run_index == 1


def test_path_pattern_expect_present_found() -> None:
    check = CheckDefinition(
        id="demo.codeowners",
        severity=McpFindingSeverity.medium,
        summary="No CODEOWNERS file found",
        kind="path_pattern",
        params={"pattern": "**/CODEOWNERS", "expect": "present"},
    )
    finding = execute_check(
        check,
        _facts(existing_relative_paths=frozenset({"README.md", ".github/CODEOWNERS"})),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version="test",
    )
    assert finding is None


def test_manifest_signal_any_glob_hit() -> None:
    check = CheckDefinition(
        id="demo.sbom",
        severity=McpFindingSeverity.medium,
        summary="No SBOM-like inventory file found",
        kind="manifest_signal",
        params={
            "operator": "any",
            "files": ["**/bom.json", "**/cyclonedx*.json", "**/sbom*.json"],
        },
    )
    finding = execute_check(
        check,
        _facts(existing_relative_paths=frozenset({"README.md", "dist/cyclonedx-sbom.json"})),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version="test",
    )
    assert finding is None


def test_manifest_signal_any_miss() -> None:
    check = CheckDefinition(
        id="demo.sbom",
        severity=McpFindingSeverity.medium,
        summary="No SBOM-like inventory file found",
        kind="manifest_signal",
        params={
            "operator": "any",
            "files": ["**/bom.json", "**/cyclonedx*.json"],
        },
    )
    finding = execute_check(
        check,
        _facts(),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version="test",
    )
    assert finding is not None
    assert isinstance(finding.basis, MetadataSignalBasis)


def test_manifest_signal_all_exact_backward_compat() -> None:
    check = CheckDefinition(
        id="demo.pair",
        severity=McpFindingSeverity.low,
        summary="Required manifests missing",
        kind="manifest_signal",
        params={"files": ["a.json", "b.json"]},
    )
    finding = execute_check(
        check,
        _facts(existing_relative_paths=frozenset({"a.json"})),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version="test",
    )
    assert finding is not None
    assert finding.basis.relative_path == "b.json"


def test_composite_emits_when_children_also_top_level(mcp_content_root) -> None:
    """AND composite must emit even when both children are selected top-level."""
    from cra_mcp.pack.models import RulesPack

    child_a = CheckDefinition(
        id="demo.child.a",
        severity=McpFindingSeverity.medium,
        summary="Missing SECURITY.md",
        kind="file_exists",
        params={"relative_path": "SECURITY.md"},
    )
    child_b = CheckDefinition(
        id="demo.child.b",
        severity=McpFindingSeverity.high,
        summary=".env present",
        kind="path_pattern",
        params={"pattern": "**/.env", "expect": "absent"},
    )
    composite = CheckDefinition(
        id="demo.composite.and",
        severity=McpFindingSeverity.medium,
        summary="Both hygiene gaps present",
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
        pack_version="test",
        schema_version=1,
        checks=(child_a, child_b, composite),
    )
    facts = _facts(existing_relative_paths=frozenset({"README.md", ".env"}))
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-1"),
        check_ids=["demo.child.a", "demo.child.b", "demo.composite.and"],
    )
    ids = [f.check_id for f in findings]
    assert ids.count("demo.child.a") == 1
    assert ids.count("demo.child.b") == 1
    assert ids.count("demo.composite.and") == 1


def test_bundled_composite_minimum_emits(mcp_content_root) -> None:
    pack = load_rules_pack(mcp_content_root)
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("sess-1"),
        check_ids=[
            "cra.contact.security_policy",
            "cra.contact.vuln_disclosure_signal",
            "cra.contact.composite_minimum",
        ],
    )
    ids = {f.check_id for f in findings}
    assert "cra.contact.security_policy" in ids
    assert "cra.contact.vuln_disclosure_signal" in ids
    assert "cra.contact.composite_minimum" in ids
