from pathlib import Path

from cra_mcp.store.migrations import SCHEMA_VERSION
from cra_mcp.store.sqlite_store import SqliteStore

EXPECTED_TABLES = {
    "trusted_roots",
    "assessment_sessions",
    "assessment_session_snapshots",
    "mcp_session_findings",
    "finding_status_overlays",
    "journey_hint_shown",
    "schema_metadata",
}


def test_open_store_creates_database(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    assert store.db_path.is_file()


def test_all_tables_exist(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    assert EXPECTED_TABLES.issubset(store.table_names())


def test_schema_version_is_one(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    assert store.schema_version() == SCHEMA_VERSION


def test_reopen_existing_store(isolate_cra_mcp_data_dir: Path) -> None:
    first = SqliteStore(isolate_cra_mcp_data_dir)
    first.initialize()
    first.close()
    second = SqliteStore(isolate_cra_mcp_data_dir)
    second.initialize()
    assert second.schema_version() == SCHEMA_VERSION
