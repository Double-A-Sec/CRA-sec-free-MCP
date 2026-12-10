"""Telemetry consent and installation_id persistence."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

_INSTALLATION_ID_FILE = "installation_id"
_FILE_MODE = 0o600


def ensure_installation_id(data_dir: Path, *, enabled: bool) -> str | None:
    if not enabled:
        return None
    id_path = data_dir / _INSTALLATION_ID_FILE
    if id_path.is_file():
        value = id_path.read_text(encoding="utf-8").strip()
        try:
            uuid.UUID(value)
        except ValueError:
            pass
        else:
            return value
    new_id = str(uuid.uuid4())
    data_dir.mkdir(parents=True, exist_ok=True)
    previous_umask = os.umask(0o077)
    try:
        id_path.write_text(new_id, encoding="utf-8")
        id_path.chmod(_FILE_MODE)
    finally:
        os.umask(previous_umask)
    return new_id
