"""Kill previously over-ledgered behavioral mutants (self-review P0)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

from cra_mcp.app_context import AppContext
from cra_mcp.contracts import (
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionSnapshot,
    McpFindingSeverity,
    MetadataSignalBasis,
    SessionSummary,
)
from cra_mcp.engine.executor import execute_check, execute_checks
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.models import CheckDefinition, RulesPack
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.trust_tools import register_workspace_root


def _facts(**overrides) -> WorkspaceFacts:
    base = {
        "workspace_root": "/demo",
        "workspace_root_realpath": "/demo",
        "existing_relative_paths": frozenset({"README.md", "dir/config.json"}),
        "path_pattern_hits": {},
        "text_signal_hits": {},
        "scannable_file_count": 2,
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


def test_manifest_signal_miss_preserves_session_pack_run_and_signal_name() -> None:
    """Kill session_id/rules_pack_version/run_index/signal_name=None on miss branch."""
    finding = execute_check(
        _check(
            id="manifest.missing",
            kind="manifest_signal",
            params={"files": ["GONE.md"], "operator": "all"},
        ),
        _facts(),
        session_id=AssessmentSessionId("sess-m"),
        rules_pack_version="pack-m",
        run_index=7,
    )
    assert finding is not None
    assert finding.session_id.value == "sess-m"
    assert finding.rules_pack_version == "pack-m"
    assert finding.run_index == 7
    assert isinstance(finding.basis, MetadataSignalBasis)
    assert finding.basis.signal_name == "manifest.missing"
    assert finding.basis.relative_path == "GONE.md"


def test_manifest_signal_any_miss_preserves_fields() -> None:
    finding = execute_check(
        _check(
            id="manifest.any-miss",
            kind="manifest_signal",
            params={"files": ["A.md", "B.md"], "operator": "any"},
        ),
        _facts(),
        session_id=AssessmentSessionId("sess-any"),
        rules_pack_version="pack-any",
        run_index=3,
    )
    assert finding is not None
    assert finding.session_id.value == "sess-any"
    assert finding.rules_pack_version == "pack-any"
    assert finding.run_index == 3
    assert isinstance(finding.basis, MetadataSignalBasis)
    assert finding.basis.signal_name == "manifest.any-miss"


def test_manifest_question_only_glob_vs_exact_match() -> None:
    """`?` alone must use path-pattern matching, not exact membership."""
    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["?.json"], "operator": "any"},
        ),
        _facts(existing_relative_paths=frozenset({"a.json"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="p",
    )
    # Hit via single-char glob → no finding for operator any.
    assert finding is None


def test_manifest_question_glob_miss_when_name_too_long() -> None:
    """Exact `in` would also miss; pattern path must not false-hit longer names."""
    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["?.json"], "operator": "any"},
        ),
        _facts(existing_relative_paths=frozenset({"ab.json"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="p",
    )
    assert finding is not None


def test_manifest_bracket_glob_uses_pattern_path() -> None:
    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["[Rr]EADME.md"], "operator": "any"},
        ),
        _facts(existing_relative_paths=frozenset({"README.md"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="p",
    )
    assert finding is None


def test_composite_child_finding_preserves_session_and_pack() -> None:
    finding = execute_check(
        _check(
            id="composite.parent",
            kind="composite",
            params={
                "operator": "or",
                "children": [
                    {
                        "id": "child.missing",
                        "severity": "info",
                        "summary": "gone",
                        "kind": "file_exists",
                        "params": {"relative_path": "NOPE.md"},
                    }
                ],
            },
        ),
        _facts(),
        session_id=AssessmentSessionId("sess-c"),
        rules_pack_version="pack-c",
        run_index=4,
    )
    assert finding is not None
    assert finding.session_id.value == "sess-c"
    assert finding.rules_pack_version == "pack-c"
    assert finding.run_index == 4
    assert isinstance(finding.basis, MetadataSignalBasis)
    assert finding.basis.signal_name == "composite.parent"
    assert finding.basis.relative_path == "child.missing"


def test_execute_checks_composite_child_emits_with_pack_session() -> None:
    pack = RulesPack(
        pack_version="pv",
        schema_version=1,
        checks=(
            _check(
                id="top.composite",
                kind="composite",
                params={
                    "operator": "or",
                    "children": [
                        {
                            "id": "nested.file",
                            "severity": "info",
                            "summary": "n",
                            "kind": "file_exists",
                            "params": {"relative_path": "MISSING.md"},
                        }
                    ],
                },
            ),
        ),
    )
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("sess-ex"),
        run_index=9,
    )
    assert findings
    for finding in findings:
        assert finding.session_id.value == "sess-ex"
        assert finding.rules_pack_version == "pv"
        assert finding.run_index == 9


def test_lookup_cached_snapshot_invokes_find_by_fingerprint(
    isolate_cra_mcp_data_dir: Path, missing_security_repo: Path
) -> None:
    """Deleting the same-session fingerprint lookup must fail this spy."""
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_id)
    assert first.cached is False

    calls: list[tuple] = []
    real = ctx.sessions.find_snapshot_by_fingerprint

    def spy(sid, fingerprint, *, rules_pack_version=None):
        calls.append((sid, fingerprint, rules_pack_version))
        return real(sid, fingerprint, rules_pack_version=rules_pack_version)

    ctx.sessions.find_snapshot_by_fingerprint = spy  # type: ignore[method-assign]
    second = service.run_assessment(session_id)
    assert second.cached is True
    assert calls, "same-session fingerprint lookup must run"
    assert calls[0][0] == session_id
    assert calls[0][1] == first.facts_fingerprint
    assert calls[0][2] == first.rules_pack_version


def test_lookup_cached_snapshot_unit_requires_session_fingerprint_pack() -> None:
    """Direct unit: None session/fingerprint/pack must not return a same-session hit."""
    sessions = MagicMock()
    snap = AssessmentSessionSnapshot(
        identity=AssessmentSessionIdentity(
            id=AssessmentSessionId("s1"),
            workspace_root="/ws",
            rules_pack_version="pv",
            started_at=datetime.now(tz=UTC),
        ),
        completed_at=datetime.now(tz=UTC),
        facts_fingerprint="fp",
        summary=SessionSummary(total_findings=0, by_severity={}),
        run_index=1,
    )
    sessions.find_snapshot_by_fingerprint.return_value = snap
    sessions.get_latest_run_index.return_value = 1
    sessions.find_workspace_snapshot_by_fingerprint.return_value = None

    ctx = MagicMock()
    ctx.sessions = sessions
    service = AssessmentService(ctx)

    hit = service._lookup_cached_snapshot("s1", "/ws", "fp", "pv")
    assert hit is snap
    sessions.find_snapshot_by_fingerprint.assert_called_once_with(
        "s1", "fp", rules_pack_version="pv"
    )

    sessions.find_snapshot_by_fingerprint.reset_mock()
    sessions.find_snapshot_by_fingerprint.return_value = None
    miss = service._lookup_cached_snapshot("s1", "/ws", "fp", "pv")
    assert miss is None
    sessions.find_workspace_snapshot_by_fingerprint.assert_called()
