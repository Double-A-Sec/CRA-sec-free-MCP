from cra_mcp.app_context import AppContext
from cra_mcp.errors import McpErrorCode
from cra_mcp.tools.assessment_tools import get_journey_hints, run_assessment
from cra_mcp.tools.session_tools import start_session
from cra_mcp.tools.trust_tools import register_workspace_root


def test_journey_hints_on_completed(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})

    from cra_mcp.journey import load_primary_hint

    expected = load_primary_hint()
    first = get_journey_hints(ctx, {"session_id": session_id})
    assert first["session_id"] == session_id
    assert len(first["hints"]) == 1
    hint = first["hints"][0]
    assert hint == {
        "id": expected.id,
        "kind": "informational",
        "title": expected.title,
        "body": expected.body,
        "learn_more_url": expected.learn_more_url,
        "presentation": "verbatim_preferred",
        "locale": "en",
    }
    assert first["primary_hint_eligible"] is True

    second = get_journey_hints(ctx, {"session_id": session_id})
    assert second == {
        "session_id": session_id,
        "hints": [],
        "primary_hint_eligible": False,
    }


def test_journey_hints_not_completed(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    result = get_journey_hints(ctx, {"session_id": session_id})
    assert result["error"]["code"] == McpErrorCode.MCP_SESSION_NOT_COMPLETED.value


def test_journey_hints_not_found(isolate_cra_mcp_data_dir):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    result = get_journey_hints(ctx, {"session_id": "00000000-0000-0000-0000-000000000000"})
    assert result["error"]["code"] == McpErrorCode.MCP_SESSION_NOT_FOUND.value


def test_run_assessment_has_no_hints(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    result = run_assessment(ctx, {"session_id": session_id})
    assert "hints" not in result
