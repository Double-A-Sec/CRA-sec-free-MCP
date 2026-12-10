from cra_mcp.app_context import AppContext
from cra_mcp.errors import McpErrorCode
from cra_mcp.tools.trust_tools import (
    list_trusted_roots,
    register_workspace_root,
    revoke_workspace_root,
)


def test_register_confirm_true(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    result = register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    assert result["workspace_root"] == repo_path
    assert result["registered_at"]
    assert result["already_registered"] is False


def test_register_confirm_false(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    result = register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": False})
    assert result["error"]["code"] == McpErrorCode.MCP_CONFIRM_REQUIRED.value


def test_register_already_registered(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    first = register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    second = register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": False})
    assert second["already_registered"] is True
    assert second["registered_at"] == first["registered_at"]


def test_list_and_revoke(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    listed = list_trusted_roots(ctx, {})
    assert any(item["workspace_root"] == repo_path for item in listed["roots"])
    revoked = revoke_workspace_root(ctx, {"workspace_root": repo_path})
    assert revoked["revoked"] is True


def test_revoke_unknown(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    result = revoke_workspace_root(ctx, {"workspace_root": repo_path})
    assert result["error"]["code"] == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED.value


def test_deny_list_rejected(isolate_cra_mcp_data_dir):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    result = register_workspace_root(ctx, {"workspace_root": "/etc", "confirm": True})
    assert result["error"]["code"] == McpErrorCode.MCP_WORKSPACE_NOT_ALLOWED.value
