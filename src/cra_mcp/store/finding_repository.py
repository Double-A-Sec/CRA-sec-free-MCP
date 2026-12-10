"""MCP Session Finding persistence and overlays."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from cra_mcp.contracts import FindingStatus, McpSessionFinding
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.store.serialization import finding_from_row, finding_to_row
from cra_mcp.store.sqlite_store import SqliteStore


class FindingRepository:
    def __init__(self, store: SqliteStore) -> None:
        self._store = store

    def insert_findings(self, findings: tuple[McpSessionFinding, ...]) -> None:
        if not findings:
            return
        with self._store.connection() as conn:
            for finding in findings:
                row = finding_to_row(finding)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO mcp_session_findings (
                        finding_id, session_id, check_id, severity, summary,
                        basis_json, rules_pack_version, run_index, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["finding_id"],
                        row["session_id"],
                        row["check_id"],
                        row["severity"],
                        row["summary"],
                        row["basis_json"],
                        row["rules_pack_version"],
                        row["run_index"],
                        row["created_at"],
                    ),
                )
            conn.commit()

    def get_overlay_status(self, finding_id: str) -> FindingStatus:
        with self._store.connection() as conn:
            row = conn.execute(
                "SELECT status FROM finding_status_overlays WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
        if row is None:
            return FindingStatus.open
        return FindingStatus(str(row["status"]))

    def set_overlay(self, finding_id: str, status: FindingStatus) -> None:
        with self._store.connection() as conn:
            conn.execute(
                """
                INSERT INTO finding_status_overlays (finding_id, status, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at
                """,
                (finding_id, status.value, datetime.now(tz=UTC).isoformat()),
            )
            conn.commit()

    def supersede_run(self, session_id: str, run_index: int) -> None:
        with self._store.connection() as conn:
            rows = conn.execute(
                """
                SELECT finding_id FROM mcp_session_findings
                WHERE session_id = ? AND run_index = ?
                """,
                (session_id, run_index),
            ).fetchall()
            for row in rows:
                finding_id = str(row["finding_id"])
                conn.execute(
                    """
                    INSERT INTO finding_status_overlays (finding_id, status, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(finding_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at
                    """,
                    (finding_id, FindingStatus.superseded.value, datetime.now(tz=UTC).isoformat()),
                )
            conn.commit()

    def get_finding(self, session_id: str, finding_id: str) -> McpSessionFinding | None:
        with self._store.connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM mcp_session_findings
                WHERE session_id = ? AND finding_id = ?
                """,
                (session_id, finding_id),
            ).fetchone()
        if row is None:
            return None
        return finding_from_row(row, status=self.get_overlay_status(finding_id))

    def copy_findings_from_run(
        self,
        source_session_id: str,
        source_run_index: int,
        target_session_id: str,
        target_run_index: int,
    ) -> None:
        """Copy finding rows for cross-session cache reuse."""
        with self._store.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM mcp_session_findings
                WHERE session_id = ? AND run_index = ?
                ORDER BY created_at, finding_id
                """,
                (source_session_id, source_run_index),
            ).fetchall()
            for row in rows:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO mcp_session_findings (
                        finding_id, session_id, check_id, severity, summary,
                        basis_json, rules_pack_version, run_index, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid4()),
                        target_session_id,
                        str(row["check_id"]),
                        str(row["severity"]),
                        str(row["summary"]),
                        str(row["basis_json"]),
                        str(row["rules_pack_version"]),
                        target_run_index,
                        str(row["created_at"]),
                    ),
                )
            conn.commit()

    def list_findings(
        self,
        session_id: str,
        *,
        run_index: int | None = None,
        status_filter: str = "open",
        include_superseded: bool = False,
        limit: int = 50,
        cursor: str | None = None,
    ) -> tuple[list[dict], str | None]:
        latest_run = run_index
        if latest_run is None:
            with self._store.connection() as conn:
                row = conn.execute(
                    """
                    SELECT MAX(run_index) AS max_run
                    FROM assessment_session_snapshots
                    WHERE session_id = ?
                    """,
                    (session_id,),
                ).fetchone()
            latest_run = int(row["max_run"]) if row and row["max_run"] is not None else 0

        try:
            offset = int(cursor or 0)
        except ValueError as exc:
            raise GuardError(
                McpErrorCode.MCP_SESSION_NOT_FOUND, "invalid pagination cursor"
            ) from exc

        filters = ["f.session_id = ?", "f.run_index = ?"]
        params: list[object] = [session_id, latest_run]
        if not include_superseded:
            filters.append("COALESCE(o.status, 'open') != ?")
            params.append(FindingStatus.superseded.value)
        if status_filter != "all":
            filters.append("COALESCE(o.status, 'open') = ?")
            params.append(status_filter)

        where = " AND ".join(filters)
        with self._store.connection() as conn:
            rows = conn.execute(
                f"""
                SELECT f.*, COALESCE(o.status, 'open') AS effective_status
                FROM mcp_session_findings f
                LEFT JOIN finding_status_overlays o ON o.finding_id = f.finding_id
                WHERE {where}
                ORDER BY f.created_at, f.finding_id
                LIMIT ? OFFSET ?
                """,
                (*params, limit + 1, offset),
            ).fetchall()

        results: list[dict] = []
        for row in rows[:limit]:
            status = str(row["effective_status"])
            finding = finding_from_row(row, status=FindingStatus(status))
            from cra_mcp.contracts import basis_to_dict

            results.append(
                {
                    "finding_id": finding.id,
                    "check_id": finding.check_id,
                    "severity": finding.severity.value,
                    "summary": finding.summary,
                    "status": status,
                    "run_index": finding.run_index,
                    "basis": basis_to_dict(finding.basis),
                }
            )

        next_cursor = str(offset + limit) if len(rows) > limit else None
        return results, next_cursor

    def count_findings(self, session_id: str, run_index: int) -> int:
        with self._store.connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS count FROM mcp_session_findings WHERE session_id = ? AND run_index = ?",
                (session_id, run_index),
            ).fetchone()
        return int(row["count"])

    def require_finding(self, session_id: str, finding_id: str) -> McpSessionFinding:
        finding = self.get_finding(session_id, finding_id)
        if finding is None:
            raise GuardError(McpErrorCode.MCP_SESSION_NOT_FOUND, "finding not found")
        return finding
