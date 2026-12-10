# telemetry integration tests

import json

from cra_mcp.app_context import AppContext
from cra_mcp.config import TelemetryConfig
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.telemetry.emit import TelemetryEmitter
from cra_mcp.tools.assessment_tools import get_journey_hints, run_assessment
from cra_mcp.tools.session_tools import start_session
from cra_mcp.tools.trust_tools import register_workspace_root
from tests.unit.test_telemetry_emit import MockTransport


def _ctx_with_mock_telemetry(data_dir, enabled=True):
    ctx = AppContext.open(data_dir)
    transport = MockTransport()
    ctx.emitter = TelemetryEmitter(
        TelemetryConfig(enabled=enabled),
        installation_id="test-uuid" if enabled else None,
        emit_urls=("https://mock.example/v1",) if enabled else (),
        transport=transport,
    )
    return ctx, transport


def test_no_telemetry_http_when_disabled(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx, transport = _ctx_with_mock_telemetry(isolate_cra_mcp_data_dir, enabled=False)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})
    get_journey_hints(ctx, {"session_id": session_id})
    assert len(transport.calls) == 0


def test_assessment_completed_emit_payload(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx, transport = _ctx_with_mock_telemetry(isolate_cra_mcp_data_dir, enabled=True)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})
    assert len(transport.calls) == 1
    payload = json.loads(transport.calls[0][1])
    assert set(payload.keys()) == {"event", "version", "installation_id"}
    assert payload["event"] == "assessment_completed"
    assert payload["installation_id"] == "test-uuid"


def test_emit_payload_forbidden_fields(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx, transport = _ctx_with_mock_telemetry(isolate_cra_mcp_data_dir, enabled=True)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})
    for _, data, _ in transport.calls:
        body = data.decode("utf-8")
        for forbidden in [repo_path, "severity", "basis", "BEGIN RSA", "tenant"]:
            assert forbidden not in body


def test_cached_run_no_second_emit(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx, transport = _ctx_with_mock_telemetry(isolate_cra_mcp_data_dir, enabled=True)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    service.run_assessment(session_id)
    assert len(transport.calls) == 1
    service.run_assessment(session_id, force_rescan=False)
    assert len(transport.calls) == 1


def test_tool_parity_telemetry_on_off(isolate_cra_mcp_data_dir, missing_security_repo, tmp_path):
    repo_path = str(missing_security_repo.resolve())

    data_off = tmp_path / "off"
    data_off.mkdir()
    ctx_off, _ = _ctx_with_mock_telemetry(data_off, enabled=False)
    register_workspace_root(ctx_off, {"workspace_root": repo_path, "confirm": True})
    sid_off = start_session(ctx_off, {"workspace_root": repo_path})["session_id"]
    result_off = run_assessment(ctx_off, {"session_id": sid_off})

    data_on = tmp_path / "on"
    data_on.mkdir()
    ctx_on, _ = _ctx_with_mock_telemetry(data_on, enabled=True)
    register_workspace_root(ctx_on, {"workspace_root": repo_path, "confirm": True})
    sid_on = start_session(ctx_on, {"workspace_root": repo_path})["session_id"]
    result_on = run_assessment(ctx_on, {"session_id": sid_on})

    assert result_off["status"] == result_on["status"]
    assert result_off["run_index"] == result_on["run_index"]
    assert result_off["facts_fingerprint"] == result_on["facts_fingerprint"]


def test_hints_available_telemetry_off(isolate_cra_mcp_data_dir, missing_security_repo):
    ctx, transport = _ctx_with_mock_telemetry(isolate_cra_mcp_data_dir, enabled=False)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    session_id = start_session(ctx, {"workspace_root": repo_path})["session_id"]
    run_assessment(ctx, {"session_id": session_id})
    hints = get_journey_hints(ctx, {"session_id": session_id})
    assert len(hints["hints"]) == 1
    assert len(transport.calls) == 0
