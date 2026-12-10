"""Bundled content path resolution."""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path


def content_root() -> Path:
    """Return the root directory for bundled YAML content."""
    dev_root = Path(__file__).resolve().parents[2] / "content"
    if dev_root.is_dir():
        return dev_root

    pkg_content = Path(str(files("cra_mcp").joinpath("content")))
    if pkg_content.is_dir():
        return pkg_content

    raise FileNotFoundError("CRA MCP bundled content directory not found")
