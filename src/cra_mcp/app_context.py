"""Application wiring for CRA MCP server."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cra_mcp.config import load_config
from cra_mcp.errors import GuardError
from cra_mcp.store.finding_repository import FindingRepository
from cra_mcp.store.hint_repository import HintRepository
from cra_mcp.store.session_repository import SessionRepository
from cra_mcp.store.sqlite_store import SqliteStore
from cra_mcp.store.trusted_roots import TrustedRootsStore
from cra_mcp.store.trusted_roots_repository import SqliteTrustedRootsRepository
from cra_mcp.telemetry.consent import ensure_installation_id
from cra_mcp.telemetry.emit import TelemetryEmitter
from cra_mcp.workspace.guard import assert_allowed_path


def _migrate_json_trusted_roots(
    data_dir: Path, trusted_roots: SqliteTrustedRootsRepository
) -> None:
    """Import S2 JSON trusted roots into SQLite once (T-S3-05)."""
    json_path = data_dir / "trusted_roots.json"
    migrated_marker = data_dir / "trusted_roots.json.migrated"
    if migrated_marker.is_file() or not json_path.is_file():
        return
    legacy = TrustedRootsStore(json_path)
    for entry in legacy.list_entries():
        try:
            resolved = str(assert_allowed_path(entry.path))
        except GuardError:
            continue
        if not trusted_roots.is_trusted(resolved):
            trusted_roots.register(resolved)
    json_path.rename(migrated_marker)


@dataclass
class AppContext:
    store: SqliteStore
    sessions: SessionRepository
    findings: FindingRepository
    trusted_roots: SqliteTrustedRootsRepository
    hints: HintRepository
    emitter: TelemetryEmitter

    @classmethod
    def open(cls, data_dir: Path | None = None) -> AppContext:
        store = SqliteStore(data_dir)
        store.initialize()
        trusted_roots = SqliteTrustedRootsRepository(store)
        _migrate_json_trusted_roots(store.data_dir, trusted_roots)
        loaded = load_config()
        app_config = loaded["app"]
        telemetry_config = app_config.telemetry  # type: ignore[union-attr]
        installation_id = ensure_installation_id(store.data_dir, enabled=telemetry_config.enabled)
        emitter = TelemetryEmitter(
            telemetry_config,
            installation_id=installation_id,
            emit_urls=telemetry_config.emit_urls,
        )
        return cls(
            store=store,
            sessions=SessionRepository(store),
            findings=FindingRepository(store),
            trusted_roots=trusted_roots,
            hints=HintRepository(store),
            emitter=emitter,
        )

    def close(self) -> None:
        self.store.close()
