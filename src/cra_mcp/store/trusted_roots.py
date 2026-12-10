"""Append-only trusted workspace roots persistence."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cra_mcp.config import resolve_data_dir

_TRUSTED_ROOTS_MODE = 0o600


@dataclass(frozen=True)
class TrustedRootEntry:
    path: str
    registered_at: str


class TrustedRootsStore:
    def __init__(self, path: Path | None = None) -> None:
        self._path = path or (resolve_data_dir() / "trusted_roots.json")

    @property
    def path(self) -> Path:
        return self._path

    def list_entries(self) -> tuple[TrustedRootEntry, ...]:
        if not self._path.is_file():
            return ()
        raw = json.loads(self._path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return ()
        entries: list[TrustedRootEntry] = []
        for item in raw:
            if isinstance(item, dict) and "path" in item and "registered_at" in item:
                entries.append(
                    TrustedRootEntry(
                        path=str(item["path"]), registered_at=str(item["registered_at"])
                    )
                )
        return tuple(entries)

    def is_trusted(self, resolved_path: Path) -> bool:
        target = str(resolved_path)
        return any(entry.path == target for entry in self.list_entries())

    def register(self, resolved_path: Path) -> None:
        target = str(resolved_path)
        if self.is_trusted(resolved_path):
            return
        entries = list(self.list_entries())
        entries.append(
            TrustedRootEntry(
                path=target,
                registered_at=datetime.now(tz=UTC).isoformat(),
            )
        )
        self._write(entries)

    def revoke(self, resolved_path: Path) -> None:
        target = str(resolved_path)
        entries = [entry for entry in self.list_entries() if entry.path != target]
        self._write(entries)

    def _write(self, entries: list[TrustedRootEntry]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = [{"path": entry.path, "registered_at": entry.registered_at} for entry in entries]
        self._path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        self._path.chmod(_TRUSTED_ROOTS_MODE)
