"""Exact-assertion tests aimed at mutmut survivors in targeted modules."""

from __future__ import annotations

import hashlib
import inspect
import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import mcp_types as types
import pytest
import yaml

from cra_mcp.app_context import AppContext, _migrate_json_trusted_roots
from cra_mcp.contracts import (
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionRecord,
    McpFindingSeverity,
    McpSessionFinding,
    MissingPathBasis,
    SessionStatus,
    SessionSummary,
)
from cra_mcp.engine.aggregator import aggregate_summary
from cra_mcp.engine.executor import execute_check, execute_checks, execute_checks_stub
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.engine.fingerprint import FingerprintInput, compute_facts_fingerprint
from cra_mcp.errors import GuardError, McpErrorCode, PackLoadError
from cra_mcp.journey import load_primary_hint
from cra_mcp.journey.hints import resolve_hints
from cra_mcp.pack.loader import load_rules_pack, validate_summary_static
from cra_mcp.pack.scan_policy import _normalize_relative_path, is_ignored, load_scan_policy
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.store.trusted_roots import TrustedRootsStore
from cra_mcp.tools.errors import error_envelope
from cra_mcp.tools.registry import TOOL_NAMES, build_handlers, list_tool_definitions
from cra_mcp.tools.trust_tools import register_workspace_root


def _demo_facts(**overrides) -> WorkspaceFacts:
    base = {
        "workspace_root": "/demo",
        "workspace_root_realpath": "/demo",
        "existing_relative_paths": frozenset({"README.md"}),
        "path_pattern_hits": {},
        "text_signal_hits": {},
        "scannable_file_count": 1,
    }
    base.update(overrides)
    return WorkspaceFacts(**base)


def test_execute_checks_run_index_default_is_one(mcp_content_root) -> None:
    pack = load_rules_pack(mcp_content_root)
    assert inspect.signature(execute_checks).parameters["run_index"].default == 1
    findings = execute_checks(
        pack,
        _demo_facts(existing_relative_paths=frozenset()),
        session_id=AssessmentSessionId("sess-default"),
        check_ids=["cra.contact.security_md"],
    )
    assert findings
    assert all(f.run_index == 1 for f in findings)


def test_execute_check_and_stub_run_index_defaults(mcp_content_root) -> None:
    pack = load_rules_pack(mcp_content_root)
    check = pack.get_check("cra.contact.security_md")
    assert check is not None
    assert inspect.signature(execute_check).parameters["run_index"].default == 1
    assert inspect.signature(execute_checks_stub).parameters["run_index"].default == 1

    finding = execute_check(
        check,
        _demo_facts(),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version=pack.pack_version,
    )
    assert finding is not None
    assert finding.run_index == 1

    stub = execute_checks_stub(
        pack,
        _demo_facts(existing_relative_paths=frozenset()),
        check_ids=["cra.contact.security_md"],
        session_id=AssessmentSessionId("sess-stub"),
    )
    assert stub[0].run_index == 1


def test_error_envelope_exact_keys() -> None:
    assert error_envelope("MCP_PACK_INVALID", "unknown tool x") == {
        "code": "MCP_PACK_INVALID",
        "message": "unknown tool x",
    }


def test_list_tool_definitions_exact_schema() -> None:
    tools = list_tool_definitions()
    assert [t.name for t in tools] == TOOL_NAMES
    for tool in tools:
        assert tool.description == f"CRA MCP tool {tool.name}"
        assert tool.input_schema == {"type": "object"}


def test_build_handlers_registers_every_tool_name(isolate_cra_mcp_data_dir) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    handlers = build_handlers(ctx)
    assert set(handlers) == set(TOOL_NAMES)
    assert callable(handlers["cra_mcp_list_rules_pack"])
    assert callable(handlers["cra_mcp_get_session"])
    assert callable(handlers["cra_mcp_list_trusted_roots"])


def test_aggregate_summary_zeros_and_counts() -> None:
    empty = aggregate_summary(())
    assert empty.total_findings == 0
    assert empty.by_severity == {severity.value: 0 for severity in McpFindingSeverity}

    finding = McpSessionFinding(
        id="f-1",
        session_id=AssessmentSessionId("s-1"),
        check_id="cra.contact.security_md",
        severity=McpFindingSeverity.high,
        summary="missing",
        basis=MissingPathBasis(relative_path="SECURITY.md"),
        rules_pack_version="2026.08.0",
        run_index=1,
        created_at=datetime.now(tz=UTC),
    )
    summary = aggregate_summary((finding, finding))
    assert summary.total_findings == 2
    assert summary.by_severity["high"] == 2
    assert summary.by_severity["medium"] == 0
    assert summary.by_severity["low"] == 0


def test_fingerprint_canonical_payload_keys() -> None:
    fp_input = FingerprintInput(
        rules_pack_version="2026.08.0",
        workspace_root_realpath="/tmp/ws",
        scan_policy_version="2026.08.0",
        relative_path_exists=("README.md",),
        text_signal_flags=(),
        path_pattern_flags=(),
    )
    expected_payload = {
        "pack_version": "2026.08.0",
        "workspace_root": "/tmp/ws",
        "scan_policy_version": "2026.08.0",
        "paths": ["README.md"],
        "text_signals": [],
        "path_patterns": [],
    }
    canonical = json.dumps(expected_payload, sort_keys=True, separators=(",", ":"))
    assert (
        compute_facts_fingerprint(fp_input) == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    )


def test_normalize_relative_path_backslash() -> None:
    assert _normalize_relative_path(r"src\vendor\pkg") == "src/vendor/pkg"
    policy = load_scan_policy()
    assert is_ignored(r".git\config", policy) is True


def test_validate_summary_static_exact_messages() -> None:
    with pytest.raises(PackLoadError) as exc:
        validate_summary_static("")
    assert exc.value.message == "summary must be non-empty"
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID


def test_start_session_error_message_and_keys(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    service = AssessmentService(ctx)
    repo_path = str(missing_security_repo.resolve())
    with pytest.raises(GuardError) as exc:
        service.start_session(repo_path)
    assert exc.value.code == McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED
    assert exc.value.message == "workspace is not trusted"

    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    started = service.start_session(repo_path)
    assert set(started) == {
        "session_id",
        "workspace_root",
        "status",
        "rules_pack_version",
    }
    assert started["workspace_root"] == repo_path
    assert started["status"] == SessionStatus.started.value
    assert started["rules_pack_version"]


def test_run_assessment_force_rescan_default_and_summary_only_shape(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    assert inspect.signature(service.run_assessment).parameters["force_rescan"].default is False

    first = service.run_assessment(session_id)
    second = service.run_assessment(session_id)
    assert first.cached is False
    assert first.run_index == 1
    assert second.cached is True
    # Same-session idempotent replay must keep run_index (kills get_latest_run_index(None)).
    assert second.run_index == first.run_index == 1
    assert second.replay_code == McpErrorCode.MCP_IDEMPOTENCY_REPLAY.value
    assert isinstance(second.summary.get("duration_ms"), int)
    assert second.next_steps == {
        "list_findings": {"session_id": session_id, "run_index": second.run_index},
        "get_journey_hints": {"session_id": session_id},
    }


def test_get_session_shape_before_and_after_run(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    before = service.get_session(session_id)
    assert before == {
        "session_id": session_id,
        "workspace_root": repo_path,
        "status": SessionStatus.started.value,
        "rules_pack_version": before["rules_pack_version"],
        "latest_run_index": 0,
        "summary": {},
        "facts_fingerprint": None,
    }
    service.run_assessment(session_id)
    after = service.get_session(session_id)
    assert after["status"] == SessionStatus.completed.value
    assert after["latest_run_index"] == 1
    assert isinstance(after["summary"], dict)
    assert after["facts_fingerprint"]


def test_resolve_hints_exact_body_and_keys() -> None:
    hint = load_primary_hint()
    hint_path = (
        Path(__file__).resolve().parents[2]
        / "content"
        / "journey_hints"
        / "early_vs_formal_compliance.yaml"
    )
    raw = yaml.safe_load(hint_path.read_text(encoding="utf-8"))
    assert hint.body == raw["body"]
    assert hint.body.startswith("This Assessment highlights security practices")

    identity = AssessmentSessionIdentity(
        id=AssessmentSessionId("11111111-1111-1111-1111-111111111111"),
        workspace_root="/tmp/ws",
        rules_pack_version="2026.08.0",
        started_at=datetime.now(tz=UTC),
    )
    incomplete = AssessmentSessionRecord(
        identity=identity,
        status=SessionStatus.started,
    )
    with pytest.raises(GuardError) as exc:
        resolve_hints(incomplete, MagicMock())
    assert exc.value.code == McpErrorCode.MCP_SESSION_NOT_COMPLETED
    assert exc.value.message == "session not completed"

    completed = AssessmentSessionRecord(
        identity=identity,
        status=SessionStatus.completed,
        summary=SessionSummary(total_findings=0, by_severity={}),
        facts_fingerprint="abc",
        completed_at=datetime.now(tz=UTC),
    )
    hints_repo = MagicMock()
    hints_repo.was_hint_shown.return_value = False
    first = resolve_hints(completed, hints_repo)
    assert first["session_id"] == identity.id.value
    assert first["primary_hint_eligible"] is True
    assert first["hints"] == [
        {
            "id": hint.id,
            "kind": hint.kind,
            "title": hint.title,
            "body": hint.body,
            "learn_more_url": hint.learn_more_url,
            "presentation": hint.presentation,
            "locale": hint.locale,
        }
    ]
    hints_repo.was_hint_shown.return_value = True
    second = resolve_hints(completed, hints_repo)
    assert second == {
        "session_id": identity.id.value,
        "hints": [],
        "primary_hint_eligible": False,
    }


def test_migrate_json_trusted_roots_one_shot_skips_deny_continues(
    isolate_cra_mcp_data_dir, missing_security_repo, tmp_path
) -> None:
    """Deny-listed entries are skipped (continue); valid roots still migrate."""
    allowed = str(missing_security_repo.resolve())
    other = tmp_path / "other_repo"
    other.mkdir()
    other_path = str(other.resolve())

    json_path = isolate_cra_mcp_data_dir / "trusted_roots.json"
    legacy = TrustedRootsStore(json_path)
    legacy.register(Path("/etc"))
    legacy.register(Path(allowed))
    legacy.register(Path(other_path))

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    assert not ctx.trusted_roots.is_trusted("/etc")
    assert ctx.trusted_roots.is_trusted(allowed)
    assert ctx.trusted_roots.is_trusted(other_path)
    assert not json_path.is_file()
    marker = isolate_cra_mcp_data_dir / "trusted_roots.json.migrated"
    assert marker.is_file()

    # Marker makes migration a no-op (one-shot).
    json_path.write_text("{}", encoding="utf-8")
    _migrate_json_trusted_roots(isolate_cra_mcp_data_dir, ctx.trusted_roots)
    assert json_path.is_file()


@pytest.mark.asyncio
async def test_server_unknown_tool_error_shape_exact() -> None:
    from cra_mcp.server import create_server

    with (
        patch("cra_mcp.server.build_handlers", return_value={}),
        patch("cra_mcp.server.list_tool_definitions", return_value=[]),
    ):
        server = create_server(MagicMock())
        call_entry = server._request_handlers["tools/call"]
        params = types.CallToolRequestParams(name="totally_unknown", arguments=None)
        result = await call_entry.handler(None, params)

    assert len(result.content) == 1
    content = result.content[0]
    assert isinstance(content, types.TextContent)
    assert content.type == "text"
    payload = json.loads(content.text)
    assert payload == {
        "error": {
            "code": "MCP_PACK_INVALID",
            "message": "unknown tool totally_unknown",
        }
    }


def test_demo_stub_uses_demo_workspace(capsys, mcp_content_root) -> None:
    from cra_mcp.tools import demo_stub

    captured: dict = {}
    real_facts = WorkspaceFacts

    def _capture(*args, **kwargs):
        captured.update(kwargs)
        return real_facts(*args, **kwargs)

    with patch("cra_mcp.tools.demo_stub.WorkspaceFacts", side_effect=_capture):
        demo_stub.main()
    assert captured["workspace_root"] == "/demo/workspace"
    assert captured["workspace_root_realpath"] == "/demo/workspace"
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["check_id"] == "cra.contact.security_md"
