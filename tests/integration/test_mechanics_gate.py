import json
import signal

import pytest

from cra_mcp.app_context import AppContext
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.assessment_tools import get_finding, list_findings, run_assessment
from cra_mcp.tools.session_tools import get_session, start_session
from cra_mcp.tools.trust_tools import register_workspace_root

N8_FORBIDDEN = (
    "compliant",
    "certified",
    "conformity",
    "conforms to cra",
    "ce mark",
    "certification",
)


def _collect_payload_strings(payload: object) -> str:
    return json.dumps(payload).lower()


def test_tool_payloads_avoid_conformity_language(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})

    started = start_session(ctx, {"workspace_root": repo_path})
    session_id = started["session_id"]
    payloads = [
        started,
        run_assessment(ctx, {"session_id": session_id}),
        get_session(ctx, {"session_id": session_id}),
    ]

    listed = list_findings(ctx, {"session_id": session_id})
    payloads.extend(listed["findings"])
    if listed["findings"]:
        payloads.append(
            get_finding(
                ctx,
                {"session_id": session_id, "finding_id": listed["findings"][0]["finding_id"]},
            )
        )

    combined = " ".join(_collect_payload_strings(item) for item in payloads)
    for phrase in N8_FORBIDDEN:
        assert phrase not in combined, f"N8 forbidden phrase '{phrase}' in tool payload"


@pytest.mark.skipif(not hasattr(signal, "SIGALRM"), reason="SIGALRM not available on this platform")
def test_wall_timeout_returns_mcp_scan_timeout(
    monkeypatch, isolate_cra_mcp_data_dir, missing_security_repo
):
    import cra_mcp.engine.pipeline as pipeline_mod

    original_scan = pipeline_mod.scan_workspace

    def slow_scan(*args, **kwargs):
        import time

        time.sleep(2)
        return original_scan(*args, **kwargs)

    monkeypatch.setattr(pipeline_mod, "scan_workspace", slow_scan)
    monkeypatch.setenv("MCP_SCAN_TIMEOUT", "1")

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]

    with pytest.raises(GuardError) as exc:
        service.run_assessment(session_id)
    assert exc.value.code == McpErrorCode.MCP_SCAN_TIMEOUT
