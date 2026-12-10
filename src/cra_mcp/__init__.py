"""CRA MCP — FOSS early Assessment server."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("cra-mcp")
except PackageNotFoundError:
    __version__ = "0.1.0-dev"

__all__ = ["__version__"]
