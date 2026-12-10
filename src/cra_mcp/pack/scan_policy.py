"""Bundled scan policy loader."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

import yaml

from cra_mcp._content_paths import content_root
from cra_mcp.errors import McpErrorCode, PackLoadError

__all__ = ["ScanPolicy", "load_scan_policy", "is_ignored"]


@dataclass(frozen=True)
class ScanPolicy:
    version: str
    ignore_globs: tuple[str, ...]


def _normalize_relative_path(path: str) -> str:
    return path.replace("\\", "/")


def load_scan_policy(root: Path | None = None) -> ScanPolicy:
    policy_path = (root or content_root()) / "scan_policy.yaml"
    if not policy_path.is_file():
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "scan policy file missing")

    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "scan policy must be a mapping")

    version = raw.get("scan_policy_version")
    globs = raw.get("ignore_globs")
    if not version or not isinstance(version, str):
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "scan_policy_version required")
    if not globs or not isinstance(globs, list):
        raise PackLoadError(McpErrorCode.MCP_PACK_INVALID, "ignore_globs required")

    return ScanPolicy(version=version, ignore_globs=tuple(str(item) for item in globs))


def is_ignored(relative_posix_path: str, policy: ScanPolicy) -> bool:
    normalized = _normalize_relative_path(relative_posix_path)
    path = PurePosixPath(normalized)
    parts = path.parts

    for pattern in policy.ignore_globs:
        if path.match(pattern, case_sensitive=True):
            return True
        if fnmatch(normalized, pattern):
            return True

        core = pattern.strip("*").strip("/")
        if core and core in parts:
            return True
        if core and normalized.startswith(f"{core}/"):
            return True

    return False
