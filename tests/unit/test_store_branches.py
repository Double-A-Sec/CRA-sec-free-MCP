"""Branch coverage for SQLite store helpers and repositories."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cra_mcp.contracts import (
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionSnapshot,
    FindingStatus,
    McpFindingSeverity,
    McpSessionFinding,
    MissingPathBasis,
    SessionSummary,
)
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.store.finding_repository import FindingRepository
from cra_mcp.store.session_repository import SessionRepository
from cra_mcp.store.sqlite_store import SqliteStore
from cra_mcp.store.trusted_roots import TrustedRootsStore


def _finding(
    *,
    finding_id: str,
    session_id: str,
    run_index: int = 1,
    check_id: str = "cra.contact.security_md",
    summary: str = "SECURITY.md is missing",
) -> McpSessionFinding:
    return McpSessionFinding(
        id=finding_id,
        session_id=AssessmentSessionId(session_id),
        check_id=check_id,
        severity=McpFindingSeverity.high,
        summary=summary,
        basis=MissingPathBasis(relative_path="SECURITY.md"),
        rules_pack_version="2026.08.0",
        run_index=run_index,
        created_at=datetime(2026, 8, 11, 12, 0, 0, tzinfo=UTC),
    )


def test_connection_auto_initializes(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    with store.connection() as conn:
        row = conn.execute("SELECT 1 AS ok").fetchone()
    assert row["ok"] == 1
    store.close()


def test_schema_version_falls_back_to_pragma(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    with store.connection() as conn:
        conn.execute("DELETE FROM schema_metadata WHERE key = 'schema_version'")
        conn.commit()
    assert store.schema_version() == 1
    store.close()


def test_get_latest_snapshot_roundtrip(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    record = sessions.create_session("/tmp/ws", "2026.08.0")
    session_id = record.identity.id.value
    assert sessions.get_latest_snapshot(session_id) is None
    assert sessions.get_latest_run_index(session_id) == 0

    started = datetime(2026, 8, 11, 10, 0, 0, tzinfo=UTC)
    completed = datetime(2026, 8, 11, 10, 1, 0, tzinfo=UTC)
    snapshot = AssessmentSessionSnapshot(
        identity=AssessmentSessionIdentity(
            id=AssessmentSessionId(session_id),
            workspace_root="/tmp/ws",
            rules_pack_version="2026.08.0",
            started_at=started,
        ),
        completed_at=completed,
        facts_fingerprint="fp-1",
        summary=SessionSummary(total_findings=2, by_severity={"high": 2}),
        run_index=1,
    )
    sessions.append_snapshot(snapshot)
    loaded = sessions.get_latest_snapshot(session_id)
    assert loaded is not None
    assert loaded.identity.id.value == session_id
    assert loaded.identity.workspace_root == "/tmp/ws"
    assert loaded.identity.rules_pack_version == "2026.08.0"
    assert loaded.identity.started_at == started
    assert loaded.completed_at == completed
    assert loaded.run_index == 1
    assert loaded.facts_fingerprint == "fp-1"
    assert loaded.summary.total_findings == 2
    assert loaded.summary.by_severity == {"high": 2}

    by_fp = sessions.find_snapshot_by_fingerprint(
        session_id, "fp-1", rules_pack_version="2026.08.0"
    )
    assert by_fp is not None
    assert by_fp.identity.started_at == started
    assert by_fp.facts_fingerprint == "fp-1"
    assert by_fp.summary.by_severity == {"high": 2}
    assert (
        sessions.find_snapshot_by_fingerprint(session_id, "fp-1", rules_pack_version="other")
        is None
    )

    cross = sessions.find_workspace_snapshot_by_fingerprint(
        "/tmp/ws", "fp-1", rules_pack_version="2026.08.0"
    )
    assert cross is not None
    assert cross.identity.id.value == session_id
    store.close()


def test_require_session_exact_message(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    with pytest.raises(GuardError) as exc:
        sessions.require_session("missing-session")
    assert exc.value.code == McpErrorCode.MCP_SESSION_NOT_FOUND
    assert exc.value.message == "session not found"
    store.close()


def test_get_session_roundtrip_fields(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    record = sessions.create_session("/tmp/ws-exact", "2026.08.0")
    session_id = record.identity.id.value
    loaded = sessions.get_session(session_id)
    assert loaded is not None
    assert loaded.identity.id.value == session_id
    assert loaded.identity.workspace_root == "/tmp/ws-exact"
    assert loaded.identity.rules_pack_version == "2026.08.0"
    assert loaded.identity.started_at.tzinfo is not None
    assert loaded.status.value == "started"
    assert loaded.summary is None
    assert loaded.completed_at is None
    assert loaded.facts_fingerprint is None
    store.close()


def test_finding_missing_and_invalid_cursor(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    findings = FindingRepository(store)
    assert findings.get_finding("missing-session", "missing-finding") is None
    with pytest.raises(GuardError) as exc:
        findings.require_finding("missing-session", "missing-finding")
    assert exc.value.code == McpErrorCode.MCP_SESSION_NOT_FOUND
    assert exc.value.message == "finding not found"

    with pytest.raises(GuardError) as exc:
        findings.list_findings("missing-session", cursor="not-an-int")
    assert exc.value.code == McpErrorCode.MCP_SESSION_NOT_FOUND
    assert exc.value.message == "invalid pagination cursor"
    store.close()


def test_list_findings_keys_pagination_and_superseded(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value

    sig = inspect.signature(FindingRepository.list_findings)
    assert sig.parameters["include_superseded"].default is False
    assert sig.parameters["limit"].default == 50
    assert sig.parameters["status_filter"].default == "open"

    # No snapshots → latest_run defaults to 0; findings at run 0 are listed.
    findings.insert_findings(
        (
            _finding(finding_id="f-run0", session_id=session_id, run_index=0),
            _finding(finding_id="f-run1", session_id=session_id, run_index=1),
        )
    )
    listed_default, cursor_default = findings.list_findings(session_id)
    assert [item["finding_id"] for item in listed_default] == ["f-run0"]
    assert cursor_default is None

    started = datetime.now(tz=UTC)
    sessions.append_snapshot(
        AssessmentSessionSnapshot(
            identity=AssessmentSessionIdentity(
                id=AssessmentSessionId(session_id),
                workspace_root="/tmp/ws",
                rules_pack_version="2026.08.0",
                started_at=started,
            ),
            completed_at=started,
            facts_fingerprint="fp",
            summary=SessionSummary(total_findings=1, by_severity={"high": 1}),
            run_index=1,
        )
    )

    page, next_cursor = findings.list_findings(session_id, run_index=1)
    assert len(page) == 1
    assert next_cursor is None
    assert set(page[0]) == {
        "finding_id",
        "check_id",
        "severity",
        "summary",
        "status",
        "run_index",
        "basis",
    }
    assert page[0]["finding_id"] == "f-run1"
    assert page[0]["check_id"] == "cra.contact.security_md"
    assert page[0]["severity"] == "high"
    assert page[0]["summary"] == "SECURITY.md is missing"
    assert page[0]["status"] == "open"
    assert page[0]["run_index"] == 1
    assert page[0]["basis"] == {
        "kind": "missing_path",
        "relative_path": "SECURITY.md",
    }

    # Explicit run_index must not be overwritten by latest-snapshot lookup.
    empty, _ = findings.list_findings(session_id, run_index=99)
    assert empty == []

    findings.supersede_run(session_id, 1)
    open_only, _ = findings.list_findings(session_id, run_index=1, status_filter="all")
    assert open_only == []
    with_superseded, _ = findings.list_findings(
        session_id, run_index=1, status_filter="all", include_superseded=True
    )
    assert [item["finding_id"] for item in with_superseded] == ["f-run1"]
    assert with_superseded[0]["status"] == "superseded"
    store.close()


def test_list_findings_cursor_and_default_limit(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value

    batch = tuple(
        _finding(
            finding_id=f"f-{index:03d}",
            session_id=session_id,
            run_index=1,
            summary=f"finding {index}",
        )
        for index in range(51)
    )
    findings.insert_findings(batch)

    first_page, cursor = findings.list_findings(session_id, run_index=1)
    assert len(first_page) == 50
    assert cursor == "50"
    assert first_page[0]["finding_id"] == "f-000"
    assert first_page[-1]["finding_id"] == "f-049"

    second_page, second_cursor = findings.list_findings(session_id, run_index=1, cursor=cursor)
    assert [item["finding_id"] for item in second_page] == ["f-050"]
    assert second_cursor is None

    # Default limit must remain 50 (not 51).
    default_page, default_cursor = findings.list_findings(session_id, run_index=1)
    assert len(default_page) == 50
    assert default_cursor == "50"
    store.close()


def test_copy_findings_preserves_check_id_and_summary(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    source = sessions.create_session("/tmp/a", "2026.08.0").identity.id.value
    target = sessions.create_session("/tmp/b", "2026.08.0").identity.id.value
    findings.insert_findings(
        (
            _finding(
                finding_id="src-1",
                session_id=source,
                run_index=1,
                check_id="cra.hygiene.env_filename",
                summary="env file present",
            ),
        )
    )
    findings.copy_findings_from_run(source, 1, target, 2)
    copied, _ = findings.list_findings(target, run_index=2, status_filter="all")
    assert len(copied) == 1
    assert copied[0]["check_id"] == "cra.hygiene.env_filename"
    assert copied[0]["summary"] == "env file present"
    assert copied[0]["run_index"] == 2
    assert copied[0]["finding_id"] != "src-1"
    assert findings.count_findings(target, 2) == 1
    store.close()


def test_mark_failed_persists_failure_code_and_utc_completed_at(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    sessions.mark_failed(session_id, "MCP_PACK_INVALID")
    loaded = sessions.get_session(session_id)
    assert loaded is not None
    assert loaded.status.value == "failed"
    assert loaded.failure_code == "MCP_PACK_INVALID"
    assert loaded.completed_at is not None
    stamp = loaded.completed_at.isoformat()
    assert "+00:00" in stamp or stamp.endswith("Z")
    store.close()


def test_dismiss_and_supersede_overlay_timestamps_are_utc(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    findings.insert_findings(
        (
            _finding(finding_id="f-dismiss", session_id=session_id, run_index=1),
            _finding(finding_id="f-super", session_id=session_id, run_index=2),
        )
    )
    findings.set_overlay("f-dismiss", FindingStatus.dismissed)
    findings.supersede_run(session_id, 2)
    with store.connection() as conn:
        rows = conn.execute(
            "SELECT finding_id, status, updated_at FROM finding_status_overlays"
        ).fetchall()
    by_id = {str(row["finding_id"]): row for row in rows}
    for finding_id in ("f-dismiss", "f-super"):
        stamp = str(by_id[finding_id]["updated_at"])
        assert "+00:00" in stamp or stamp.endswith("Z"), stamp
    assert by_id["f-dismiss"]["status"] == FindingStatus.dismissed.value
    assert by_id["f-super"]["status"] == FindingStatus.superseded.value
    store.close()


def test_list_findings_omitted_kwargs_use_defaults(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value

    batch = tuple(
        _finding(finding_id=f"f-{index:03d}", session_id=session_id, run_index=1)
        for index in range(50)
    )
    findings.insert_findings(batch)
    findings.set_overlay("f-000", FindingStatus.superseded)

    # Call without include_superseded/limit — defaults False / 50.
    page, cursor = findings.list_findings(session_id, run_index=1)
    assert len(page) == 49  # superseded excluded by default
    assert cursor is None
    assert all(item["status"] != "superseded" for item in page)

    # Exactly 50 open findings → no next cursor (kills >= vs >).
    session2 = sessions.create_session("/tmp/ws2", "2026.08.0").identity.id.value
    findings.insert_findings(
        tuple(
            _finding(finding_id=f"g-{index:03d}", session_id=session2, run_index=1)
            for index in range(50)
        )
    )
    exact, exact_cursor = findings.list_findings(session2, run_index=1)
    assert len(exact) == 50
    assert exact_cursor is None
    store.close()


def test_trusted_roots_non_list_and_idempotent_register(
    isolate_cra_mcp_data_dir: Path, tmp_path: Path
) -> None:
    path = isolate_cra_mcp_data_dir / "trusted_roots.json"
    path.write_text('{"not": "a-list"}', encoding="utf-8")
    store = TrustedRootsStore(path)
    assert store.list_entries() == ()

    repo = tmp_path / "repo"
    repo.mkdir()
    store.register(repo.resolve())
    first = store.list_entries()
    assert len(first) == 1
    store.register(repo.resolve())
    assert store.list_entries() == first
