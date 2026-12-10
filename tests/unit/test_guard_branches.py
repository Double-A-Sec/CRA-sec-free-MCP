"""Guard branch coverage for trust helpers and path safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.store.trusted_roots import TrustedRootsStore
from cra_mcp.workspace.guard import (
    assert_allowed_path,
    is_trusted,
    register_workspace_root,
    resolve_path_under_root,
    resolve_scannable_path,
    revoke_workspace_root,
    validate_for_assessment,
)


class _ReadOnlyRoots:
    def is_trusted(self, resolved_path: str | Path) -> bool:
        return False


def test_home_directory_denied(trusted_roots_store: TrustedRootsStore) -> None:
    with pytest.raises(GuardError) as exc:
        register_workspace_root(Path.home(), confirm=True, store=trusted_roots_store)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED
    assert exc.value.message == "workspace path is not allowed"


def test_deny_root_subdirectory_rejected(trusted_roots_store: TrustedRootsStore) -> None:
    """Paths under a deny root (not equal to the root) must still be denied."""
    with pytest.raises(GuardError) as exc:
        register_workspace_root("/etc/ssl", confirm=True, store=trusted_roots_store)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED
    assert exc.value.message == "workspace path is not allowed"

    with pytest.raises(GuardError) as exc:
        assert_allowed_path("/etc/passwd")
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED
    assert exc.value.message == "workspace path is not allowed"


def test_is_trusted_uses_provided_store(tmp_path: Path, isolate_cra_mcp_data_dir: Path) -> None:
    other = TrustedRootsStore(tmp_path / "other-roots.json")
    default_store = TrustedRootsStore(isolate_cra_mcp_data_dir / "trusted_roots.json")
    repo = tmp_path / "repo"
    repo.mkdir()
    register_workspace_root(repo, confirm=True, store=other)
    assert is_trusted(repo, store=other) is True
    assert is_trusted(repo, store=default_store) is False


def test_is_trusted_helper(tmp_path: Path, trusted_roots_store: TrustedRootsStore) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert is_trusted(repo, store=trusted_roots_store) is False
    register_workspace_root(repo, confirm=True, store=trusted_roots_store)
    assert is_trusted(repo, store=trusted_roots_store) is True


def test_register_requires_trusted_roots_store(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(
        TypeError, match="register_workspace_root requires TrustedRootsStore for writes"
    ):
        register_workspace_root(repo, confirm=True, store=_ReadOnlyRoots())


def test_register_idempotent_without_confirm(
    tmp_path: Path, trusted_roots_store: TrustedRootsStore
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    first = register_workspace_root(repo, confirm=True, store=trusted_roots_store)
    second = register_workspace_root(repo, confirm=False, store=trusted_roots_store)
    assert first == second


def test_revoke_requires_trusted_roots_store(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(
        TypeError, match="revoke_workspace_root requires TrustedRootsStore for writes"
    ):
        revoke_workspace_root(repo, store=_ReadOnlyRoots())


def test_validate_for_assessment_exact_message(
    tmp_path: Path, trusted_roots_store: TrustedRootsStore
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(GuardError) as exc:
        validate_for_assessment(repo, store=trusted_roots_store)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED
    assert exc.value.message == "workspace is not trusted"


def test_resolve_path_rejects_absolute_and_dotdot(tmp_path: Path) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    with pytest.raises(GuardError) as exc:
        resolve_path_under_root(root, "/etc/passwd")
    assert exc.value.code == McpErrorCode.MCP_PATH_TRAVERSAL
    assert exc.value.message == "relative path escapes workspace"
    with pytest.raises(GuardError) as exc:
        resolve_path_under_root(root, "../outside")
    assert exc.value.code == McpErrorCode.MCP_PATH_TRAVERSAL
    assert exc.value.message == "relative path escapes workspace"
    # Absolute without ".." and ".." without absolute must each be rejected alone.
    with pytest.raises(GuardError) as exc:
        resolve_path_under_root(root, "/tmp/alone")
    assert exc.value.message == "relative path escapes workspace"
    with pytest.raises(GuardError) as exc:
        resolve_path_under_root(root, "ok/../../etc")
    assert exc.value.message == "relative path escapes workspace"


def test_resolve_path_symlink_escape_exact_message(tmp_path: Path) -> None:
    import os

    if os.name == "nt":
        pytest.skip("symlink escape test requires Unix")
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    (root / "link.txt").symlink_to(outside)
    with pytest.raises(GuardError) as exc:
        resolve_path_under_root(root, "link.txt")
    assert exc.value.code == McpErrorCode.MCP_PATH_TRAVERSAL
    assert exc.value.message == "path escapes registered workspace root"


def test_resolve_scannable_path_requires_trust(
    tmp_path: Path, trusted_roots_store: TrustedRootsStore
) -> None:
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "README.md").write_text("x", encoding="utf-8")
    with pytest.raises(GuardError) as exc:
        resolve_scannable_path(root, "README.md")
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED
    assert exc.value.message == "workspace is not trusted"

    register_workspace_root(root, confirm=True, store=trusted_roots_store)
    from cra_mcp.workspace.guard import resolve_realpath

    default_store = TrustedRootsStore()
    register_workspace_root(root, confirm=True, store=default_store)
    resolved = resolve_scannable_path(root, "README.md")
    assert resolved == resolve_realpath(root / "README.md")
