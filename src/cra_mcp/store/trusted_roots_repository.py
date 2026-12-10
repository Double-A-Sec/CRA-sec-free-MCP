"""SQLite-backed trusted workspace roots."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from cra_mcp.store.sqlite_store import SqliteStore


class SqliteTrustedRootsRepository:
    def __init__(self, store: SqliteStore) -> None:
        self._store = store

    def is_trusted(self, resolved_path: str | Path) -> bool:
        target = str(resolved_path)
        with self._store.connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM trusted_roots WHERE workspace_root = ?",
                (target,),
            ).fetchone()
        return row is not None

    def register(self, resolved_path: str | Path) -> tuple[str, bool]:
        resolved_path = str(resolved_path)
        with self._store.connection() as conn:
            existing = conn.execute(
                "SELECT registered_at FROM trusted_roots WHERE workspace_root = ?",
                (resolved_path,),
            ).fetchone()
            if existing is not None:
                return str(existing["registered_at"]), True
            registered_at = datetime.now(tz=UTC).isoformat()
            conn.execute(
                "INSERT INTO trusted_roots (workspace_root, registered_at) VALUES (?, ?)",
                (resolved_path, registered_at),
            )
            conn.commit()
            return registered_at, False

    def revoke(self, resolved_path: str | Path) -> bool:
        resolved_path = str(resolved_path)
        with self._store.connection() as conn:
            cursor = conn.execute(
                "DELETE FROM trusted_roots WHERE workspace_root = ?",
                (resolved_path,),
            )
            conn.commit()
            return cursor.rowcount > 0

    def list_roots(self) -> list[dict[str, str]]:
        with self._store.connection() as conn:
            rows = conn.execute(
                "SELECT workspace_root, registered_at FROM trusted_roots ORDER BY registered_at"
            ).fetchall()
        return [
            {
                "workspace_root": str(row["workspace_root"]),
                "registered_at": str(row["registered_at"]),
            }
            for row in rows
        ]
