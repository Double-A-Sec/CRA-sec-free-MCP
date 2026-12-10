"""Rules Pack in-memory models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cra_mcp.contracts import McpFindingSeverity


@dataclass(frozen=True)
class CheckDefinition:
    id: str
    severity: McpFindingSeverity
    summary: str
    kind: str
    params: Mapping[str, Any]


@dataclass(frozen=True)
class RulesPack:
    pack_version: str
    schema_version: int
    checks: tuple[CheckDefinition, ...]

    def list_check_ids(self) -> tuple[str, ...]:
        return tuple(check.id for check in self.checks)

    def get_check(self, check_id: str) -> CheckDefinition | None:
        for check in self.checks:
            if check.id == check_id:
                return check
        return None
