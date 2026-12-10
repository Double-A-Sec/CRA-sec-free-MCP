import pytest

from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.store.trusted_roots import TrustedRootsStore
from cra_mcp.workspace.guard import (
    register_workspace_root,
    resolve_path_under_root,
    revoke_workspace_root,
    validate_for_assessment,
)


def test_confirm_required(tmp_path, trusted_roots_store: TrustedRootsStore) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(GuardError) as exc:
        register_workspace_root(repo, confirm=False, store=trusted_roots_store)
    assert exc.value.code == McpErrorCode.MCP_CONFIRM_REQUIRED
    assert trusted_roots_store.list_entries() == ()


def test_register_sets_mode_0600(tmp_path, trusted_roots_store: TrustedRootsStore) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    register_workspace_root(repo, confirm=True, store=trusted_roots_store)
    assert trusted_roots_store.path.stat().st_mode & 0o777 == 0o600


def test_untrusted_rejected(tmp_path, trusted_roots_store: TrustedRootsStore) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(GuardError) as exc:
        validate_for_assessment(repo, store=trusted_roots_store)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED
    assert exc.value.message == "workspace is not trusted"


def test_deny_list_rejected(trusted_roots_store: TrustedRootsStore) -> None:
    with pytest.raises(GuardError) as exc:
        register_workspace_root("/etc", confirm=True, store=trusted_roots_store)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED
    assert exc.value.message == "workspace path is not allowed"


def test_symlink_escape_rejected(tmp_path) -> None:
    import os

    if os.name == "nt":
        pytest.skip("symlink escape test requires Unix")
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = root / "link.txt"
    link.symlink_to(outside)
    with pytest.raises(GuardError) as exc:
        resolve_path_under_root(root, "link.txt")
    assert exc.value.code == McpErrorCode.MCP_PATH_TRAVERSAL
    assert exc.value.message == "path escapes registered workspace root"


def test_revoke_removes_trust(tmp_path, trusted_roots_store: TrustedRootsStore) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    register_workspace_root(repo, confirm=True, store=trusted_roots_store)
    revoke_workspace_root(repo, store=trusted_roots_store)
    with pytest.raises(GuardError):
        validate_for_assessment(repo, store=trusted_roots_store)
