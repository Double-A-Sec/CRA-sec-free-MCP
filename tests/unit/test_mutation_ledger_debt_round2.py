"""Kill remaining over-ledgered behavioral mutants (ledger debt round 2)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

from cra_mcp.app_context import AppContext
from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig
from cra_mcp.contracts import (
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionSnapshot,
    FindingStatus,
    McpFindingSeverity,
    MetadataSignalBasis,
    MissingPathBasis,
    SessionSummary,
)
from cra_mcp.engine.executor import execute_check, execute_checks
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.models import CheckDefinition, RulesPack
from cra_mcp.pack.scan_policy import ScanPolicy
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.store.finding_repository import FindingRepository
from cra_mcp.store.hint_repository import HintRepository
from cra_mcp.store.session_repository import SessionRepository
from cra_mcp.store.sqlite_store import SqliteStore
from cra_mcp.tools.trust_tools import register_workspace_root
from cra_mcp.workspace.scanner import scan_workspace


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


def _child(missing: str = "GONE.md") -> dict:
    return {
        "id": "child.missing",
        "severity": "info",
        "summary": "gone",
        "kind": "file_exists",
        "params": {"relative_path": missing},
    }


# --- executor: composite parent emission + useful operator smoke ---


def test_composite_parent_finding_preserves_session_pack_run() -> None:
    """Composite parent _finding keeps caller session/pack/run (not child-recursion sites)."""
    finding = execute_check(
        _check(
            id="comp.parent",
            kind="composite",
            params={"operator": "or", "children": [_child()]},
        ),
        _facts(),
        session_id=AssessmentSessionId("sess-rec"),
        rules_pack_version="pack-rec",
        run_index=11,
    )
    assert finding is not None
    assert finding.session_id.value == "sess-rec"
    assert finding.rules_pack_version == "pack-rec"
    assert finding.run_index == 11
    assert isinstance(finding.basis, MetadataSignalBasis)
    assert finding.basis.signal_name == "comp.parent"
    assert finding.basis.relative_path == "child.missing"


def test_composite_and_all_passing_children_emits_nothing() -> None:
    """AND composite with no failing children returns None (behavioral smoke)."""
    finding = execute_check(
        _check(
            id="comp.ok",
            kind="composite",
            params={
                "operator": "and",
                "children": [
                    {
                        "id": "child.ok",
                        "severity": "info",
                        "summary": "ok",
                        "kind": "file_exists",
                        "params": {"relative_path": "README.md"},
                    }
                ],
            },
        ),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="p",
    )
    assert finding is None


def test_composite_or_triggers_when_any_child_fails() -> None:
    """OR composite emits when at least one child fails (behavioral smoke)."""
    finding = execute_check(
        _check(
            kind="composite",
            params={
                "operator": "or",
                "children": [
                    _child(),
                    {
                        "id": "child.ok",
                        "severity": "info",
                        "summary": "ok",
                        "kind": "file_exists",
                        "params": {"relative_path": "README.md"},
                    },
                ],
            },
        ),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="p",
        run_index=2,
    )
    assert finding is not None
    assert finding.run_index == 2


def test_path_pattern_present_miss_preserves_rules_pack_version() -> None:
    finding = execute_check(
        _check(
            kind="path_pattern",
            params={"pattern": "**/.env", "expect": "present"},
        ),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="pack-present",
        run_index=5,
    )
    assert finding is not None
    assert finding.rules_pack_version == "pack-present"
    assert isinstance(finding.basis, MissingPathBasis)


def test_manifest_question_mark_glob_is_not_exact_membership() -> None:
    """'?' in a manifest spec must use glob match, not exact path membership."""
    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["?.json"], "operator": "any"},
        ),
        _facts(existing_relative_paths=frozenset({"a.json"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="p",
    )
    # File matches ?.json via glob → any-operator satisfied → no finding
    assert finding is None


def test_manifest_bracket_glob_is_not_exact_membership() -> None:
    """'[' in a manifest spec must use glob match, not exact path membership."""
    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["[ab].txt"], "operator": "any"},
        ),
        _facts(existing_relative_paths=frozenset({"a.txt"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="p",
    )
    assert finding is None


# --- execute_checks bookkeeping ---


def test_execute_checks_skips_top_level_child_with_or_not_and() -> None:
    """Shared nested child across two composites: `or` dedupes via emitted set."""
    pack = RulesPack(
        pack_version="pv",
        schema_version=1,
        checks=(
            _check(
                id="comp.a",
                kind="composite",
                params={"operator": "or", "children": [_child("SHARED.md")]},
            ),
            _check(
                id="comp.b",
                kind="composite",
                params={"operator": "or", "children": [_child("SHARED.md")]},
            ),
        ),
    )
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("sess"),
        run_index=3,
        check_ids=["comp.a", "comp.b"],
    )
    ids = [f.check_id for f in findings]
    # Nested child id emitted once; `and` would re-emit from the second composite.
    assert ids.count("child.missing") == 1


def test_execute_checks_emitted_ids_prevent_duplicate_after_composite() -> None:
    pack = RulesPack(
        pack_version="pv",
        schema_version=1,
        checks=(
            _check(
                id="c1",
                kind="composite",
                params={"operator": "or", "children": [_child("A.md")]},
            ),
            _check(
                id="later",
                kind="file_exists",
                params={"relative_path": "B.md"},
            ),
        ),
    )
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("s"),
        run_index=1,
        check_ids=["c1", "later"],
    )
    check_ids = [f.check_id for f in findings]
    assert "later" in check_ids  # continue not break after composite
    assert all(f.session_id.value == "s" for f in findings)
    assert all(f.rules_pack_version == "pv" for f in findings)


def test_execute_checks_does_not_add_none_to_emitted_set() -> None:
    """emitted_check_ids.add(None) fails to dedupe duplicate selected ids."""
    pack = RulesPack(
        pack_version="pv",
        schema_version=1,
        checks=(
            _check(id="miss", kind="file_exists", params={"relative_path": "NOPE.md"}),
            _check(
                id="comp",
                kind="composite",
                params={"operator": "or", "children": [_child("GONE2.md")]},
            ),
            _check(id="tail", kind="file_exists", params={"relative_path": "ALSO.md"}),
        ),
    )
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("s"),
        run_index=1,
        check_ids=["miss", "miss", "comp", "comp", "tail"],
    )
    ids = [f.check_id for f in findings]
    assert ids.count("miss") == 1
    assert ids.count("comp") == 1
    assert "tail" in ids


def test_execute_checks_continue_not_break_on_already_emitted() -> None:
    """Duplicate selected ids: continue skips the dup; break would drop later checks."""
    pack = RulesPack(
        pack_version="pv",
        schema_version=1,
        checks=(
            _check(id="miss", kind="file_exists", params={"relative_path": "NOPE.md"}),
            _check(id="tail", kind="file_exists", params={"relative_path": "ALSO.md"}),
        ),
    )
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("s"),
        run_index=1,
        check_ids=["miss", "miss", "tail"],
    )
    ids = [f.check_id for f in findings]
    assert "miss" in ids
    assert "tail" in ids


# --- assessment service ---


def test_lookup_uses_session_id_for_latest_run_not_none(
    isolate_cra_mcp_data_dir: Path, missing_security_repo: Path
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo, "confirm": True})
    service = AssessmentService(ctx)
    sid = service.start_session(repo)["session_id"]
    first = service.run_assessment(sid)
    assert first.cached is False

    calls: list[object] = []
    real = ctx.sessions.get_latest_run_index

    def spy(session_id):
        calls.append(session_id)
        return real(session_id)

    ctx.sessions.get_latest_run_index = spy  # type: ignore[method-assign]
    second = service.run_assessment(sid)
    assert second.cached is True
    assert sid in calls
    assert None not in calls
    assert second.rules_pack_version == first.rules_pack_version
    assert second.rules_pack_version not in {None, "None"}
    assert second.facts_fingerprint == first.facts_fingerprint
    assert second.facts_fingerprint not in {None, "None"}


def test_lookup_same_session_latest_uses_equality_not_inequality() -> None:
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
        run_index=2,
    )
    sessions.find_snapshot_by_fingerprint.return_value = snap
    sessions.get_latest_run_index.return_value = 2
    sessions.find_workspace_snapshot_by_fingerprint.return_value = None
    ctx = MagicMock()
    ctx.sessions = sessions
    service = AssessmentService(ctx)
    assert service._lookup_cached_snapshot("s1", "/ws", "fp", "pv") is snap

    sessions.get_latest_run_index.return_value = 3  # stale same-session snap
    sessions.find_workspace_snapshot_by_fingerprint.return_value = None
    assert service._lookup_cached_snapshot("s1", "/ws", "fp", "pv") is None


def test_first_assessment_response_fields_exact(
    isolate_cra_mcp_data_dir: Path, missing_security_repo: Path
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo, "confirm": True})
    service = AssessmentService(ctx)
    sid = service.start_session(repo)["session_id"]

    status_calls: list[object] = []
    real_update = ctx.sessions.update_status

    def spy_status(session_id, status, **kwargs):
        status_calls.append(session_id)
        return real_update(session_id, status, **kwargs)

    ctx.sessions.update_status = spy_status  # type: ignore[method-assign]

    resp = service.run_assessment(sid)
    assert resp.cached is False
    assert resp.replay_code is None
    assert resp.run_index == 1
    assert resp.rules_pack_version
    assert resp.rules_pack_version != "None"
    assert resp.facts_fingerprint
    assert resp.facts_fingerprint != "None"
    assert sid in status_calls
    assert None not in status_calls


def test_force_rescan_allocates_next_run_index(
    isolate_cra_mcp_data_dir: Path, missing_security_repo: Path
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo, "confirm": True})
    service = AssessmentService(ctx)
    sid = service.start_session(repo)["session_id"]
    first = service.run_assessment(sid)
    second = service.run_assessment(sid, force_rescan=True)
    assert second.cached is False
    assert second.run_index == first.run_index + 1
    assert second.run_index is not None


# --- store ---


def _store_finding(*, finding_id: str, session_id: str, run_index: int = 1):
    from cra_mcp.contracts import McpSessionFinding

    return McpSessionFinding(
        id=finding_id,
        session_id=AssessmentSessionId(session_id),
        check_id="c1",
        severity=McpFindingSeverity.info,
        summary="s",
        basis=MissingPathBasis(relative_path="x"),
        rules_pack_version="2026.08.0",
        run_index=run_index,
        created_at=datetime.now(tz=UTC),
    )


def test_list_findings_page_status_comes_from_effective_status(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    """Page dict status must be effective overlay/coalesce value (not unused finding_from_row kw)."""
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    sid = sessions.create_session("/ws", "2026.08.0").identity.id.value
    findings.insert_findings((_store_finding(finding_id="f-1", session_id=sid),))
    page, _ = findings.list_findings(sid, run_index=1, status_filter="open")
    assert page[0]["status"] == "open"
    findings.set_overlay("f-1", FindingStatus.dismissed)
    dismissed, _ = findings.list_findings(sid, run_index=1, status_filter="dismissed")
    assert dismissed[0]["status"] == "dismissed"
    store.close()


def test_session_create_and_restore_preserve_pack_and_root(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    record = sessions.create_session("/tmp/ws-ledger", "2099.01.0")
    assert record.identity.workspace_root == "/tmp/ws-ledger"
    assert record.identity.rules_pack_version == "2099.01.0"
    assert record.identity.started_at is not None
    assert record.identity.started_at.tzinfo is not None

    snap = AssessmentSessionSnapshot(
        identity=record.identity,
        completed_at=datetime.now(tz=UTC),
        facts_fingerprint="fp-ledger",
        summary=SessionSummary(total_findings=0, by_severity={}),
        run_index=1,
    )
    sessions.append_snapshot(snap)
    sessions.restore_completed_from_snapshot(record.identity.id.value, snap)
    loaded = sessions.require_session(record.identity.id.value)
    assert loaded.identity.workspace_root == "/tmp/ws-ledger"
    assert loaded.identity.rules_pack_version == "2099.01.0"
    assert loaded.summary is not None
    assert loaded.completed_at is not None
    # Snapshot reload path (kills _snapshot_from_row None/str(None) mutants)
    reloaded = sessions.find_snapshot_by_fingerprint(
        record.identity.id.value, "fp-ledger", rules_pack_version="2099.01.0"
    )
    assert reloaded is not None
    assert reloaded.identity.workspace_root == "/tmp/ws-ledger"
    assert reloaded.identity.rules_pack_version == "2099.01.0"
    assert reloaded.identity.workspace_root != "None"
    assert reloaded.identity.rules_pack_version != "None"
    store.close()


def test_hint_shown_timestamp_is_timezone_aware(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    hints = HintRepository(store)
    hints.mark_hint_shown("install-1", "hint-a")
    assert hints.was_hint_shown("install-1", "hint-a") is True
    with store.connection() as conn:
        row = conn.execute(
            "SELECT shown_at FROM journey_hint_shown WHERE hint_id = ?",
            ("hint-a",),
        ).fetchone()
    assert row is not None
    shown_at = datetime.fromisoformat(str(row["shown_at"]))
    assert shown_at.tzinfo is not None
    store.close()


def test_ensure_installation_id_applies_umask_077(tmp_path: Path, monkeypatch) -> None:
    """Creation-time umask must be 0o077 even though chmod follows (security window)."""
    import os

    from cra_mcp.telemetry.consent import ensure_installation_id

    seen: list[int] = []
    real_umask = os.umask

    def spy_umask(mask: int) -> int:
        seen.append(mask)
        return real_umask(mask)

    monkeypatch.setattr(os, "umask", spy_umask)
    data_dir = tmp_path / "consent-umask"
    ensure_installation_id(data_dir, enabled=True)
    assert 0o077 in seen


def test_scan_workspace_topdown_prune_avoids_ignored_depth_limit(tmp_path: Path) -> None:
    """topdown=True must prune ignored dirs before depth checks descend into them."""
    repo = tmp_path / "deep-ignore"
    deep = repo / "node_modules" / "a" / "b" / "c" / "d"
    deep.mkdir(parents=True)
    (deep / "leaf.txt").write_text("x\n", encoding="utf-8")
    (repo / "README.md").write_text("ok\n", encoding="utf-8")
    cfg = AppConfig(
        scan=ScanConfig(max_depth=2, max_secret_enum_files=50),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env",),
    )
    policy = ScanPolicy(version=1, ignore_globs=("node_modules", "node_modules/**"))
    # With prune: ignored tree is not walked for depth. Without prune: depth>2 raises.
    facts = scan_workspace(repo, policy=policy, config=cfg).facts
    assert "README.md" in facts.existing_relative_paths
    assert "node_modules/a/b/c/d/leaf.txt" not in facts.existing_relative_paths


def test_open_status_filter_uses_lowercase_open_behaviorally(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    """No-overlay findings must match status_filter=open (COALESCE default 'open')."""
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    sid = sessions.create_session("/ws", "2026.08.0").identity.id.value
    findings.insert_findings((_store_finding(finding_id="open-1", session_id=sid),))
    findings.set_overlay("open-1", FindingStatus.dismissed)

    open_page, _ = findings.list_findings(sid, run_index=1, status_filter="open")
    assert all(item["finding_id"] != "open-1" for item in open_page)

    findings.insert_findings((_store_finding(finding_id="open-2", session_id=sid),))
    open_page2, _ = findings.list_findings(sid, run_index=1, status_filter="open")
    assert any(item["finding_id"] == "open-2" for item in open_page2)
    assert all(item["status"] == "open" for item in open_page2 if item["finding_id"] == "open-2")
    store.close()


def test_ignored_dir_secret_pattern_hits_use_real_rel_and_pattern(tmp_path: Path) -> None:
    """Kill ignored-secret pattern_hits.add(None) / setdefault(None) mutants."""
    repo = tmp_path / "ignored-secret"
    nested = repo / "node_modules" / "pkg"
    nested.mkdir(parents=True)
    (nested / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (repo / "README.md").write_text("ok\n", encoding="utf-8")
    cfg = AppConfig(
        scan=ScanConfig(max_secret_enum_files=50),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env",),
    )
    policy = ScanPolicy(version=1, ignore_globs=("node_modules", "node_modules/**"))
    facts = scan_workspace(repo, policy=policy, config=cfg).facts
    assert facts.path_pattern_hits
    assert None not in facts.path_pattern_hits
    for pattern, hits in facts.path_pattern_hits.items():
        assert isinstance(pattern, str)
        assert None not in hits
        assert "node_modules/pkg/.env" in hits


def test_sqlite_store_uses_explicit_data_dir_not_resolve_default(
    isolate_cra_mcp_data_dir: Path, monkeypatch
) -> None:
    """`data_dir or resolve()` must keep the provided path (`and` would replace it)."""
    sentinel = isolate_cra_mcp_data_dir / "explicit-store"
    sentinel.mkdir()
    monkeypatch.setattr(
        "cra_mcp.store.sqlite_store.resolve_data_dir",
        lambda: isolate_cra_mcp_data_dir / "WRONG-DEFAULT",
    )
    store = SqliteStore(sentinel)
    assert store.data_dir == sentinel.resolve()
    assert "WRONG-DEFAULT" not in str(store.data_dir)
    store.close()


def test_walk_secret_inode_stat_oserror_continues_to_next_file(tmp_path: Path, monkeypatch) -> None:
    """OSError on one secret file must continue the filenames loop, not break it."""
    import os

    from cra_mcp.workspace.scanner import _walk_ignored_secret_paths_and_inodes

    root = tmp_path / "root"
    ignored = root / "node_modules"
    ignored.mkdir(parents=True)
    first = ignored / "aa.env"
    second = ignored / "zz.env"
    first.write_text("x=1\n", encoding="utf-8")
    second.write_text("y=1\n", encoding="utf-8")
    cfg = AppConfig(
        scan=ScanConfig(max_secret_enum_files=20),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/*.env",),
    )

    def ordered_walk(path, topdown=True):  # noqa: ARG001
        yield str(ignored), [], ["aa.env", "zz.env"]

    real_stat = Path.stat

    def flaky_stat(self, *args, **kwargs):
        if self.name == "aa.env":
            raise OSError("simulated stat failure")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(os, "walk", ordered_walk)
    monkeypatch.setattr(Path, "stat", flaky_stat)
    _inodes, paths = _walk_ignored_secret_paths_and_inodes(root, cfg, [ignored])
    assert "node_modules/aa.env" in paths
    assert "node_modules/zz.env" in paths
