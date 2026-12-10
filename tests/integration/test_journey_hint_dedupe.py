from cra_mcp.app_context import AppContext
from cra_mcp.journey.hints import resolve_hints
from cra_mcp.tools.assessment_tools import run_assessment
from cra_mcp.tools.session_tools import start_session
from cra_mcp.tools.trust_tools import register_workspace_root


def test_first_hint_then_deduped(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})

    record = ctx.sessions.require_session(session_id)
    first = resolve_hints(record, ctx.hints)
    assert len(first["hints"]) == 1
    assert first["primary_hint_eligible"] is True
    assert first["hints"][0]["kind"] == "informational"

    second = resolve_hints(record, ctx.hints)
    assert second["hints"] == []
    assert second["primary_hint_eligible"] is False


def test_dedupe_persists_across_restart(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})
    record = ctx.sessions.require_session(session_id)
    resolve_hints(record, ctx.hints)
    ctx.store.close()

    ctx2 = AppContext.open(isolate_cra_mcp_data_dir)
    record2 = ctx2.sessions.require_session(session_id)
    result = resolve_hints(record2, ctx2.hints)
    assert result["hints"] == []
    assert result["primary_hint_eligible"] is False
