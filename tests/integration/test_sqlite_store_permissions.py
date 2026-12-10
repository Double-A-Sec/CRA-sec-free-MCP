import os
from pathlib import Path

import pytest

from cra_mcp.store.sqlite_store import SqliteStore


@pytest.mark.skipif(os.name == "nt", reason="Unix file mode assertions")
def test_database_file_mode_0600(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    assert store.db_path.stat().st_mode & 0o777 == 0o600
