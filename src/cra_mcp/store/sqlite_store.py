"""SQLite persistence for CRA MCP."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from cra_mcp.config import resolve_data_dir
from cra_mcp.store.migrations import apply_migrations

_DB_FILENAME = "cra_mcp.db"
_DB_MODE = 0o600


def _dict_row_factory(cursor: sqlite3.Cursor, row: tuple) -> dict[str, object]:
    """Case-sensitive mapping row factory (unlike sqlite3.Row).

    Keeps column lookups exact so mutations like ``row["status"]`` →
    ``row["STATUS"]`` fail closed instead of being silently equivalent.

    Note: duplicate column names keep the *last* value (dict overwrite).
    Prefer explicit column lists / aliases in JOINs — do not ``SELECT *``
    from multiple tables that share a name.
    """
    return {column[0]: row[index] for index, column in enumerate(cursor.description)}


class SqliteStore:
    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = (data_dir or resolve_data_dir()).resolve()
        self._db_path = self._data_dir / _DB_FILENAME
        self._connection: sqlite3.Connection | None = None

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def initialize(self) -> None:
        self._data_dir.mkdir(parents=True, exist_ok=True)
        previous_umask = os.umask(0o077)
        try:
            connection = sqlite3.connect(self._db_path)
            connection.row_factory = _dict_row_factory
            apply_migrations(connection)
            connection.close()
            self._db_path.chmod(_DB_MODE)
        finally:
            os.umask(previous_umask)
        self._connection = sqlite3.connect(self._db_path)
        self._connection.row_factory = _dict_row_factory

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    @contextmanager
    def connection(self):
        if self._connection is None:
            self.initialize()
        assert self._connection is not None
        yield self._connection

    def schema_version(self) -> int:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT value FROM schema_metadata WHERE key = 'schema_version'"
            ).fetchone()
            if row is not None:
                return int(row["value"])
            return int(conn.execute("PRAGMA user_version").fetchone()["user_version"])

    def table_names(self) -> set[str]:
        with self.connection() as conn:
            rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        return {str(row["name"]) for row in rows}
