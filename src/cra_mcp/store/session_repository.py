"""Assessment session and snapshot persistence."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from cra_mcp.contracts import (
    AssessmentResult,
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionRecord,
    AssessmentSessionSnapshot,
    SessionStatus,
)
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.store.serialization import dt_from_str, dt_to_str, summary_from_json, summary_to_json
from cra_mcp.store.sqlite_store import SqliteStore


class SessionRepository:
    def __init__(self, store: SqliteStore) -> None:
        self._store = store

    def create_session(
        self, workspace_root: str, rules_pack_version: str
    ) -> AssessmentSessionRecord:
        session_id = AssessmentSessionId(str(uuid4()))
        started_at = datetime.now(tz=UTC)
        identity = AssessmentSessionIdentity(
            id=session_id,
            workspace_root=workspace_root,
            rules_pack_version=rules_pack_version,
            started_at=started_at,
        )
        record = AssessmentSessionRecord(identity=identity, status=SessionStatus.started)
        with self._store.connection() as conn:
            conn.execute(
                """
                INSERT INTO assessment_sessions (
                    session_id, workspace_root, rules_pack_version, status,
                    started_at, completed_at, facts_fingerprint, summary_json, failure_code
                ) VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)
                """,
                (
                    session_id.value,
                    workspace_root,
                    rules_pack_version,
                    SessionStatus.started.value,
                    dt_to_str(started_at),
                ),
            )
            conn.commit()
        return record

    def get_session(self, session_id: str) -> AssessmentSessionRecord | None:
        with self._store.connection() as conn:
            row = conn.execute(
                "SELECT * FROM assessment_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        identity = AssessmentSessionIdentity(
            id=AssessmentSessionId(str(row["session_id"])),
            workspace_root=str(row["workspace_root"]),
            rules_pack_version=str(row["rules_pack_version"]),
            started_at=dt_from_str(str(row["started_at"])),
        )
        summary = summary_from_json(str(row["summary_json"])) if row["summary_json"] else None
        status = SessionStatus(str(row["status"]))
        completed_at = dt_from_str(str(row["completed_at"])) if row["completed_at"] else None
        return AssessmentSessionRecord(
            identity=identity,
            status=status,
            completed_at=completed_at,
            facts_fingerprint=row["facts_fingerprint"],
            summary=summary,
            failure_code=row["failure_code"],
        )

    def update_status(
        self,
        session_id: str,
        status: SessionStatus,
        *,
        facts_fingerprint: str | None = None,
        summary_json: str | None = None,
        failure_code: str | None = None,
        completed_at: datetime | None = None,
    ) -> None:
        with self._store.connection() as conn:
            conn.execute(
                """
                UPDATE assessment_sessions
                SET status = ?, facts_fingerprint = COALESCE(?, facts_fingerprint),
                    summary_json = COALESCE(?, summary_json),
                    failure_code = COALESCE(?, failure_code),
                    completed_at = COALESCE(?, completed_at)
                WHERE session_id = ?
                """,
                (
                    status.value,
                    facts_fingerprint,
                    summary_json,
                    failure_code,
                    dt_to_str(completed_at) if completed_at else None,
                    session_id,
                ),
            )
            conn.commit()

    def get_latest_run_index(self, session_id: str) -> int:
        with self._store.connection() as conn:
            row = conn.execute(
                "SELECT MAX(run_index) AS max_run FROM assessment_session_snapshots WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None or row["max_run"] is None:
            return 0
        return int(row["max_run"])

    def append_snapshot(self, snapshot: AssessmentSessionSnapshot) -> None:
        with self._store.connection() as conn:
            conn.execute(
                """
                INSERT INTO assessment_session_snapshots (
                    session_id, completed_at, facts_fingerprint, summary_json,
                    run_index, rules_pack_version, workspace_root, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.identity.id.value,
                    dt_to_str(snapshot.completed_at),
                    snapshot.facts_fingerprint,
                    summary_to_json(snapshot.summary),
                    snapshot.run_index,
                    snapshot.identity.rules_pack_version,
                    snapshot.identity.workspace_root,
                    dt_to_str(snapshot.identity.started_at),
                ),
            )
            conn.commit()

    def get_latest_snapshot(self, session_id: str) -> AssessmentSessionSnapshot | None:
        with self._store.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM assessment_session_snapshots
                WHERE session_id = ?
                ORDER BY run_index DESC
                LIMIT 1
                """,
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        identity = AssessmentSessionIdentity(
            id=AssessmentSessionId(str(row["session_id"])),
            workspace_root=str(row["workspace_root"]),
            rules_pack_version=str(row["rules_pack_version"]),
            started_at=dt_from_str(str(row["started_at"])),
        )
        return AssessmentSessionSnapshot(
            identity=identity,
            completed_at=dt_from_str(str(row["completed_at"])),
            facts_fingerprint=str(row["facts_fingerprint"]),
            summary=summary_from_json(str(row["summary_json"])),
            run_index=int(row["run_index"]),
        )

    def _snapshot_from_row(self, row) -> AssessmentSessionSnapshot:
        identity = AssessmentSessionIdentity(
            id=AssessmentSessionId(str(row["session_id"])),
            workspace_root=str(row["workspace_root"]),
            rules_pack_version=str(row["rules_pack_version"]),
            started_at=dt_from_str(str(row["started_at"])),
        )
        return AssessmentSessionSnapshot(
            identity=identity,
            completed_at=dt_from_str(str(row["completed_at"])),
            facts_fingerprint=str(row["facts_fingerprint"]),
            summary=summary_from_json(str(row["summary_json"])),
            run_index=int(row["run_index"]),
        )

    def find_snapshot_by_fingerprint(
        self,
        session_id: str,
        fingerprint: str,
        *,
        rules_pack_version: str,
    ) -> AssessmentSessionSnapshot | None:
        with self._store.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM assessment_session_snapshots
                WHERE session_id = ? AND facts_fingerprint = ? AND rules_pack_version = ?
                ORDER BY run_index DESC
                LIMIT 1
                """,
                (session_id, fingerprint, rules_pack_version),
            ).fetchone()
        if row is None:
            return None
        return self._snapshot_from_row(row)

    def find_workspace_snapshot_by_fingerprint(
        self,
        workspace_root: str,
        fingerprint: str,
        *,
        rules_pack_version: str,
    ) -> AssessmentSessionSnapshot | None:
        """Cross-session cache lookup."""
        with self._store.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM assessment_session_snapshots
                WHERE workspace_root = ? AND facts_fingerprint = ? AND rules_pack_version = ?
                ORDER BY completed_at DESC
                LIMIT 1
                """,
                (workspace_root, fingerprint, rules_pack_version),
            ).fetchone()
        if row is None:
            return None
        return self._snapshot_from_row(row)

    def restore_completed_from_snapshot(
        self,
        session_id: str,
        snapshot: AssessmentSessionSnapshot,
    ) -> None:
        self.update_status(
            session_id,
            SessionStatus.completed,
            facts_fingerprint=snapshot.facts_fingerprint,
            summary_json=summary_to_json(snapshot.summary),
            completed_at=snapshot.completed_at,
        )

    def persist_completed_result(self, result: AssessmentResult) -> None:
        snapshot = result.snapshot
        session_id = snapshot.identity.id.value
        self.append_snapshot(snapshot)
        self.update_status(
            session_id,
            SessionStatus.completed,
            facts_fingerprint=snapshot.facts_fingerprint,
            summary_json=summary_to_json(snapshot.summary),
            completed_at=snapshot.completed_at,
        )

    def mark_failed(self, session_id: str, failure_code: str) -> None:
        self.update_status(
            session_id,
            SessionStatus.failed,
            failure_code=failure_code,
            completed_at=datetime.now(tz=UTC),
        )

    def require_session(self, session_id: str) -> AssessmentSessionRecord:
        record = self.get_session(session_id)
        if record is None:
            raise GuardError(McpErrorCode.MCP_SESSION_NOT_FOUND, "session not found")
        return record
