import uuid

from cra_mcp.telemetry.consent import ensure_installation_id


def test_disabled_returns_none(tmp_path):
    result = ensure_installation_id(tmp_path, enabled=False)
    assert result is None
    assert not (tmp_path / "installation_id").exists()


def test_enabled_creates_uuid(tmp_path):
    result = ensure_installation_id(tmp_path, enabled=True)
    assert result is not None
    uuid.UUID(result)
    assert (tmp_path / "installation_id").is_file()


def test_enabled_file_mode_0600(tmp_path):
    ensure_installation_id(tmp_path, enabled=True)
    mode = (tmp_path / "installation_id").stat().st_mode & 0o777
    assert mode == 0o600


def test_idempotent_id(tmp_path):
    first = ensure_installation_id(tmp_path, enabled=True)
    second = ensure_installation_id(tmp_path, enabled=True)
    assert first == second


def test_disable_does_not_delete(tmp_path):
    first = ensure_installation_id(tmp_path, enabled=True)
    second = ensure_installation_id(tmp_path, enabled=False)
    assert second is None
    assert (tmp_path / "installation_id").is_file()
    content = (tmp_path / "installation_id").read_text().strip()
    assert content == first


def test_invalid_installation_id_regenerated(tmp_path):
    id_path = tmp_path / "installation_id"
    id_path.write_text("not-a-uuid\n", encoding="utf-8")
    result = ensure_installation_id(tmp_path, enabled=True)
    assert result is not None
    uuid.UUID(result)
    assert result != "not-a-uuid"
    assert id_path.read_text(encoding="utf-8").strip() == result
