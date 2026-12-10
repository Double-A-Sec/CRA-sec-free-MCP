from pathlib import Path


def test_missing_security_fixture_has_no_security_md(missing_security_repo: Path) -> None:
    assert (missing_security_repo / "README.md").is_file()
    assert not (missing_security_repo / "SECURITY.md").is_file()


def test_with_env_fixture_has_env_file(with_env_repo: Path) -> None:
    content = (with_env_repo / ".env").read_text(encoding="utf-8")
    assert "Dummy placeholder" in content
    assert "API_KEY" not in content


def test_with_ignores_has_node_modules(with_ignores_repo: Path) -> None:
    assert (with_ignores_repo / "node_modules/pkg/index.js").is_file()
