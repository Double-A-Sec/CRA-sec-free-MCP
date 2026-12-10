"""Assessment and findings MCP tools."""

from __future__ import annotations

from cra_mcp.app_context import AppContext
from cra_mcp.contracts import FindingStatus
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.errors import handle_tool_errors


@handle_tool_errors
def run_assessment(ctx: AppContext, arguments: dict) -> dict:
    service = AssessmentService(ctx)
    response = service.run_assessment(
        str(arguments["session_id"]),
        force_rescan=bool(arguments.get("force_rescan", False)),
    )
    payload = {
        "session_id": response.session_id,
        "status": response.status,
        "run_index": response.run_index,
        "rules_pack_version": response.rules_pack_version,
        "facts_fingerprint": response.facts_fingerprint,
        "cached": response.cached,
        "summary": response.summary,
        "next_steps": response.next_steps,
    }
    if response.replay_code:
        payload["replay_code"] = response.replay_code
    return payload


@handle_tool_errors
def list_findings(ctx: AppContext, arguments: dict) -> dict:
    session_id = str(arguments["session_id"])
    ctx.sessions.require_session(session_id)
    findings, next_cursor = ctx.findings.list_findings(
        session_id,
        run_index=arguments.get("run_index"),
        status_filter=str(arguments.get("status_filter", "open")),
        include_superseded=bool(arguments.get("include_superseded", False)),
        limit=int(arguments.get("limit", 50)),
        cursor=arguments.get("cursor"),
    )
    return {"findings": findings, "next_cursor": next_cursor}


@handle_tool_errors
def get_finding(ctx: AppContext, arguments: dict) -> dict:
    session_id = str(arguments["session_id"])
    finding_id = str(arguments["finding_id"])
    finding = ctx.findings.get_finding(session_id, finding_id)
    if finding is None:
        raise GuardError(McpErrorCode.MCP_SESSION_NOT_FOUND, "finding not found")
    status = ctx.findings.get_overlay_status(finding_id)
    from cra_mcp.contracts import basis_to_dict

    return {
        "finding_id": finding.id,
        "check_id": finding.check_id,
        "severity": finding.severity.value,
        "summary": finding.summary,
        "status": status.value,
        "run_index": finding.run_index,
        "basis": basis_to_dict(finding.basis),
    }


@handle_tool_errors
def dismiss_finding(ctx: AppContext, arguments: dict) -> dict:
    session_id = str(arguments["session_id"])
    finding_id = str(arguments["finding_id"])
    ctx.findings.require_finding(session_id, finding_id)
    ctx.findings.set_overlay(finding_id, FindingStatus.dismissed)
    return {"finding_id": finding_id, "status": FindingStatus.dismissed.value}


@handle_tool_errors
def get_journey_hints(ctx: AppContext, arguments: dict) -> dict:
    from cra_mcp.journey.hints import resolve_hints

    session_id = str(arguments["session_id"])
    record = ctx.sessions.require_session(session_id)
    return resolve_hints(record, ctx.hints)
