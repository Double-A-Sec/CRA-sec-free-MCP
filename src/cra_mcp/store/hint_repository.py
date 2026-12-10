"""Journey hint dedupe persistence."""

from __future__ import annotations

from datetime import UTC, datetime

from cra_mcp.store.sqlite_store import SqliteStore


class HintRepository:
    def __init__(self, store: SqliteStore) -> None:
        self._store = store

    def was_hint_shown(self, installation_scope: str, hint_id: str) -> bool:
        with self._store.connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM journey_hint_shown WHERE installation_scope = ? AND hint_id = ?",
                (installation_scope, hint_id),
            ).fetchone()
        return row is not None

    def mark_hint_shown(self, installation_scope: str, hint_id: str) -> None:
        with self._store.connection() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO journey_hint_shown (installation_scope, hint_id, shown_at)
                VALUES (?, ?, ?)
                """,
                (installation_scope, hint_id, datetime.now(tz=UTC).isoformat()),
            )
            conn.commit()
