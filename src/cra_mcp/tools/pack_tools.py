"""Rules pack MCP tool."""

from __future__ import annotations

from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.tools.errors import handle_tool_errors


@handle_tool_errors
def list_rules_pack(_arguments: dict) -> dict:
    pack = load_rules_pack()
    checks = [
        {
            "check_id": check.id,
            "severity": check.severity.value,
            "kind": check.kind,
        }
        for check in pack.checks
    ]
    return {
        "pack_version": pack.pack_version,
        "schema_version": pack.schema_version,
        "checks": checks,
    }
