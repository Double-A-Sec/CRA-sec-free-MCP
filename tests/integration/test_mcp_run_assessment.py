from cra_mcp.app_context import AppContext
from cra_mcp.tools.assessment_tools import run_assessment
from cra_mcp.tools.session_tools import start_session
from cra_mcp.tools.trust_tools import register_workspace_root


def test_run_assessment_summary_only(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    result = run_assessment(ctx, {"session_id": session_id})
    assert result["status"] == "completed"
    assert result["run_index"] == 1
    assert result["cached"] is False
    assert result["facts_fingerprint"]
    assert isinstance(result["summary"], dict)
    assert isinstance(result["summary"].get("duration_ms"), int)
    assert result["next_steps"] == {
        "list_findings": {"session_id": session_id, "run_index": 1},
        "get_journey_hints": {"session_id": session_id},
    }
    assert "findings" not in result
    assert "hints" not in result
    assert "replay_code" not in result
