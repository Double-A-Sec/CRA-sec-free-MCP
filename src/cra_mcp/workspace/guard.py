"""Workspace trust registration and path safety (architecture §4.1)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

from cra_mcp.config import AppConfig, load_config
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.store.trusted_roots import TrustedRootsStore


class TrustedRootsReader(Protocol):
    def is_trusted(self, resolved_path: str | Path) -> bool: ...


__all__ = [
    "register_workspace_root",
    "revoke_workspace_root",
    "is_trusted",
    "validate_for_assessment",
    "resolve_scannable_path",
    "resolve_realpath",
]


def _app_config() -> AppConfig:
    loaded = load_config()
    app = loaded["app"]
    assert isinstance(app, AppConfig)
    return app


def _reader(store: TrustedRootsReader | None = None) -> TrustedRootsReader:
    return store or TrustedRootsStore()


def resolve_realpath(path: str | Path) -> Path:
    return Path(os.path.realpath(Path(path).expanduser()))


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _is_denied(resolved: Path, config: AppConfig) -> bool:
    home = Path.home().resolve()
    if resolved == home:
        return True
    for deny_root in config.default_deny_roots:
        deny = deny_root.resolve()
        if resolved == deny or _is_relative_to(resolved, deny):
            return True
    return False


def is_trusted(path: str | Path, *, store: TrustedRootsReader | None = None) -> bool:
    resolved = resolve_realpath(path)
    return _reader(store).is_trusted(resolved)


def register_workspace_root(
    path: str | Path,
    *,
    confirm: bool,
    store: TrustedRootsReader | None = None,
) -> Path:
    config = _app_config()
    resolved = resolve_realpath(path)
    if _is_denied(resolved, config):
        raise GuardError(McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED, "workspace path is not allowed")

    trusted_store = _reader(store)
    if not isinstance(trusted_store, TrustedRootsStore):
        raise TypeError("register_workspace_root requires TrustedRootsStore for writes")
    if trusted_store.is_trusted(resolved):
        return resolved

    if not confirm:
        raise GuardError(
            McpErrorCode.MCP_CONFIRM_REQUIRED, "confirm=true required for registration"
        )

    trusted_store.register(resolved)
    return resolved


def revoke_workspace_root(path: str | Path, *, store: TrustedRootsReader | None = None) -> None:
    resolved = resolve_realpath(path)
    trusted_store = _reader(store)
    if not isinstance(trusted_store, TrustedRootsStore):
        raise TypeError("revoke_workspace_root requires TrustedRootsStore for writes")
    trusted_store.revoke(resolved)


def validate_for_assessment(
    path: str | Path,
    *,
    store: TrustedRootsReader | None = None,
) -> Path:
    resolved = resolve_realpath(path)
    if not _reader(store).is_trusted(resolved):
        raise GuardError(McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED, "workspace is not trusted")
    return resolved


def assert_allowed_path(path: str | Path) -> Path:
    config = _app_config()
    resolved = resolve_realpath(path)
    if _is_denied(resolved, config):
        raise GuardError(McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED, "workspace path is not allowed")
    return resolved


def resolve_path_under_root(workspace_root: Path, relative: str) -> Path:
    """Resolve a relative path and ensure it stays under workspace_root."""
    root = resolve_realpath(workspace_root)
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise GuardError(McpErrorCode.MCP_PATH_TRAVERSAL, "relative path escapes workspace")

    joined = root / candidate
    resolved = Path(os.path.realpath(joined))
    if not _is_relative_to(resolved, root):
        raise GuardError(McpErrorCode.MCP_PATH_TRAVERSAL, "path escapes registered workspace root")
    return resolved


def resolve_scannable_path(workspace_root: Path, relative: str) -> Path:
    root = resolve_realpath(workspace_root)
    if not is_trusted(root):
        raise GuardError(McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED, "workspace is not trusted")
    return resolve_path_under_root(root, relative)
