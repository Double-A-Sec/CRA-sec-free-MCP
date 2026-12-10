from cra_mcp.contracts import SessionStatus
from cra_mcp.tools.trust_tools import register_workspace_root


def test_create_session_persists(isolate_cra_mcp_data_dir, missing_security_repo):
    from cra_mcp.app_context import AppContext

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    repo = ctx.sessions
    record = repo.create_session(repo_path, "2026.08.0")
    assert record.status == SessionStatus.started
    loaded = repo.get_session(record.identity.id.value)
    assert loaded is not None
    assert loaded.identity.rules_pack_version == "2026.08.0"


def test_session_restart_readability(isolate_cra_mcp_data_dir, missing_security_repo):
    from cra_mcp.app_context import AppContext

    repo_path = str(missing_security_repo.resolve())
    first = AppContext.open(isolate_cra_mcp_data_dir)
    register_workspace_root(first, {"workspace_root": repo_path, "confirm": True})
    record = first.sessions.create_session(repo_path, "2026.08.0")
    session_id = record.identity.id.value
    first.store.close()

    second = AppContext.open(isolate_cra_mcp_data_dir)
    loaded = second.sessions.get_session(session_id)
    assert loaded is not None
    assert loaded.status == SessionStatus.started
