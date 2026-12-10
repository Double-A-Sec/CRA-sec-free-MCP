from pathlib import Path

MCP_ROOT = Path(__file__).resolve().parents[2]


def test_dockerfile_exists():
    assert (MCP_ROOT / "Dockerfile").is_file()


def test_docker_compose_exists():
    content = (MCP_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "cra-mcp:" in content
    assert "CRA_MCP_DATA_DIR" in content


def test_dockerfile_entrypoint():
    dockerfile = (MCP_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert 'ENTRYPOINT ["cra-mcp"]' in dockerfile
