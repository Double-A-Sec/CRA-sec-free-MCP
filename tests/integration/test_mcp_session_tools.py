from cra_mcp.app_context import AppContext
from cra_mcp.errors import McpErrorCode
from cra_mcp.tools.session_tools import get_session, start_session
from cra_mcp.tools.trust_tools import register_workspace_root, revoke_workspace_root


def test_start_session_untrusted(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    result = start_session(ctx, {"workspace_root": repo_path})
    assert result["error"]["code"] == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED.value


def test_start_and_get_session(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    started = start_session(ctx, {"workspace_root": repo_path})
    assert started["status"] == "started"
    assert started["session_id"]
    assert started["rules_pack_version"]

    loaded = get_session(ctx, {"session_id": started["session_id"]})
    assert loaded["session_id"] == started["session_id"]
    assert "findings" not in loaded


def test_get_session_unknown(isolate_cra_mcp_data_dir):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    result = get_session(ctx, {"session_id": "00000000-0000-0000-0000-000000000000"})
    assert result["error"]["code"] == McpErrorCode.MCP_SESSION_NOT_FOUND.value


def test_revoke_blocks_new_session_but_keeps_history(
    isolate_cra_mcp_data_dir, missing_security_repo
):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    started = start_session(ctx, {"workspace_root": repo_path})
    session_id = started["session_id"]
    revoke_workspace_root(ctx, {"workspace_root": repo_path})

    still_readable = get_session(ctx, {"session_id": session_id})
    assert still_readable["session_id"] == session_id

    blocked = start_session(ctx, {"workspace_root": repo_path})
    assert blocked["error"]["code"] == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED.value
