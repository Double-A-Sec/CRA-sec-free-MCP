"""SQLite schema migrations for CRA MCP store."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_VERSION = 1


def apply_migrations(connection: sqlite3.Connection) -> None:
    current = int(connection.execute("PRAGMA user_version").fetchone()["user_version"])
    if current >= SCHEMA_VERSION:
        return

    schema_path = Path(__file__).resolve().parent / "schema.sql"
    ddl = schema_path.read_text(encoding="utf-8")
    connection.executescript(ddl)
    connection.execute(
        "INSERT OR REPLACE INTO schema_metadata(key, value) VALUES (?, ?)",
        ("schema_version", str(SCHEMA_VERSION)),
    )
    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    connection.commit()
