import importlib.metadata

import cra_mcp


def test_import_cra_mcp() -> None:
    assert cra_mcp.__version__


def test_version_string() -> None:
    dist_version = importlib.metadata.version("cra-mcp")
    assert cra_mcp.__version__ == dist_version


def test_package_data_path_exists() -> None:
    from pathlib import Path

    content = Path(__file__).resolve().parents[2] / "content"
    assert content.is_dir()
