"""Check execution over scanned WorkspaceFacts (architecture §6.2)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any
from uuid import uuid4

from cra_mcp.contracts import (
    AssessmentSessionId,
    McpSessionFinding,
    MetadataSignalBasis,
    MissingPathBasis,
    PathPatternMatchBasis,
    TextSignalBasis,
)
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.models import CheckDefinition, RulesPack

__all__ = ["execute_check", "execute_checks", "execute_checks_stub"]


def _matches_pattern(relative_posix: str, pattern: str) -> bool:
    path = PurePosixPath(relative_posix)
    if path.match(pattern, case_sensitive=True):
        return True
    trimmed = pattern
    while trimmed.startswith("**/"):
        trimmed = trimmed[3:]
    return path.match(trimmed, case_sensitive=True) or path.name == trimmed


def _finding(
    check: CheckDefinition,
    *,
    session_id: AssessmentSessionId,
    rules_pack_version: str,
    run_index: int,
    basis: Any,
) -> McpSessionFinding:
    return McpSessionFinding(
        id=str(uuid4()),
        session_id=session_id,
        check_id=check.id,
        severity=check.severity,
        summary=check.summary,
        basis=basis,
        rules_pack_version=rules_pack_version,
        run_index=run_index,
        created_at=datetime.now(tz=UTC),
    )


def execute_check(
    check: CheckDefinition,
    facts: WorkspaceFacts,
    *,
    session_id: AssessmentSessionId,
    rules_pack_version: str,
    run_index: int = 1,
) -> McpSessionFinding | None:
    if check.kind == "file_exists":
        relative_path = str(check.params.get("relative_path", ""))
        if not relative_path:
            raise ValueError("file_exists check requires relative_path")
        if relative_path in facts.existing_relative_paths:
            return None
        return _finding(
            check,
            session_id=session_id,
            rules_pack_version=rules_pack_version,
            run_index=run_index,
            basis=MissingPathBasis(relative_path=relative_path),
        )

    if check.kind == "path_pattern":
        pattern = str(check.params.get("pattern", ""))
        if not pattern:
            raise ValueError("path_pattern check requires pattern")
        expect = str(check.params.get("expect", "absent")).lower()
        if expect not in {"absent", "present"}:
            raise ValueError("path_pattern expect must be 'absent' or 'present'")
        matches = [
            path for path in facts.existing_relative_paths if _matches_pattern(path, pattern)
        ]
        if expect == "absent":
            if not matches:
                return None
            return _finding(
                check,
                session_id=session_id,
                rules_pack_version=rules_pack_version,
                run_index=run_index,
                basis=PathPatternMatchBasis(relative_path=sorted(matches)[0], pattern_id=check.id),
            )
        # expect == "present": finding when no match exists
        if matches:
            return None
        return _finding(
            check,
            session_id=session_id,
            rules_pack_version=rules_pack_version,
            run_index=run_index,
            basis=MissingPathBasis(relative_path=pattern),
        )

    if check.kind == "text_signal":
        signal_id = str(check.params.get("signal_id", ""))
        hit_paths = facts.text_signal_hits.get(signal_id, frozenset())
        candidates = [str(p) for p in (check.params.get("relative_paths") or [])]
        if candidates:
            if any(path in hit_paths for path in candidates):
                return None
        elif hit_paths:
            return None
        relative_path = candidates[0] if candidates else ""
        return _finding(
            check,
            session_id=session_id,
            rules_pack_version=rules_pack_version,
            run_index=run_index,
            basis=TextSignalBasis(relative_path=relative_path, signal_id=signal_id),
        )

    if check.kind == "manifest_signal":
        manifests = check.params.get("files") or check.params.get("manifests") or []
        if not manifests:
            raise ValueError("manifest_signal check requires files or manifests")
        operator = str(check.params.get("operator", "all")).lower()
        if operator not in {"all", "any"}:
            raise ValueError("manifest_signal operator must be 'all' or 'any'")

        def _manifest_hit(spec: str) -> bool:
            if "*" in spec or "?" in spec or "[" in spec:
                return any(_matches_pattern(path, spec) for path in facts.existing_relative_paths)
            return spec in facts.existing_relative_paths

        hits = [(str(spec), _manifest_hit(str(spec))) for spec in manifests]
        if operator == "all":
            for spec, hit in hits:
                if not hit:
                    return _finding(
                        check,
                        session_id=session_id,
                        rules_pack_version=rules_pack_version,
                        run_index=run_index,
                        basis=MetadataSignalBasis(
                            signal_name=check.id,
                            relative_path=spec,
                        ),
                    )
            return None
        # operator == "any": finding when none of the specs match
        if any(hit for _, hit in hits):
            return None
        return _finding(
            check,
            session_id=session_id,
            rules_pack_version=rules_pack_version,
            run_index=run_index,
            basis=MetadataSignalBasis(
                signal_name=check.id,
                relative_path=str(manifests[0]),
            ),
        )

    if check.kind == "composite":
        children = check.params.get("children") or []
        child_defs = [_child_to_definition(child) for child in children]
        child_findings: list[McpSessionFinding] = []
        for child in child_defs:
            child_finding = execute_check(
                child,
                facts,
                session_id=session_id,
                rules_pack_version=rules_pack_version,
                run_index=run_index,
            )
            if child_finding is not None:
                child_findings.append(child_finding)
        operator = str(check.params.get("operator", "and")).lower()
        triggered = False
        if operator == "and":
            triggered = bool(child_findings) and len(child_findings) == len(child_defs)
        elif operator == "or":
            triggered = bool(child_findings)
        else:
            triggered = bool(child_findings)
        if not triggered:
            return None
        # Emit under the composite check id/summary (not a child finding).
        return _finding(
            check,
            session_id=session_id,
            rules_pack_version=rules_pack_version,
            run_index=run_index,
            basis=MetadataSignalBasis(
                signal_name=check.id,
                relative_path=child_findings[0].check_id,
            ),
        )

    raise ValueError(f"unsupported check kind: {check.kind}")


def _child_to_definition(raw: dict[str, Any]) -> CheckDefinition:
    from cra_mcp.contracts import McpFindingSeverity

    return CheckDefinition(
        id=str(raw["id"]),
        severity=McpFindingSeverity(str(raw["severity"])),
        summary=str(raw["summary"]),
        kind=str(raw["kind"]),
        params=raw.get("params") or {},
    )


def execute_checks(
    pack: RulesPack,
    facts: WorkspaceFacts,
    *,
    session_id: AssessmentSessionId,
    run_index: int = 1,
    check_ids: Sequence[str] | None = None,
) -> tuple[McpSessionFinding, ...]:
    selected = check_ids or pack.list_check_ids()
    top_level_ids = set(selected)
    findings: list[McpSessionFinding] = []
    emitted_check_ids: set[str] = set()
    for check_id in selected:
        check = pack.get_check(check_id)
        if check is None:
            continue
        if check.kind == "composite":
            children = check.params.get("children") or []
            for child in children:
                child_def = _child_to_definition(child)
                if child_def.id in top_level_ids or child_def.id in emitted_check_ids:
                    continue
                child_finding = execute_check(
                    child_def,
                    facts,
                    session_id=session_id,
                    rules_pack_version=pack.pack_version,
                    run_index=run_index,
                )
                if child_finding is not None:
                    findings.append(child_finding)
                    emitted_check_ids.add(child_def.id)
            # Always evaluate the composite itself so AND/OR summaries emit even
            # when every child is also listed as a top-level check.
            if check.id not in emitted_check_ids:
                composite_finding = execute_check(
                    check,
                    facts,
                    session_id=session_id,
                    rules_pack_version=pack.pack_version,
                    run_index=run_index,
                )
                if composite_finding is not None:
                    findings.append(composite_finding)
                    emitted_check_ids.add(check.id)
            continue
        if check.id in emitted_check_ids:
            continue
        finding = execute_check(
            check,
            facts,
            session_id=session_id,
            rules_pack_version=pack.pack_version,
            run_index=run_index,
        )
        if finding is not None:
            findings.append(finding)
            emitted_check_ids.add(check.id)
    return tuple(findings)


def execute_checks_stub(
    pack: RulesPack,
    facts: WorkspaceFacts,
    check_ids: Sequence[str] | None = None,
    *,
    session_id: AssessmentSessionId | None = None,
    run_index: int = 1,
) -> tuple[McpSessionFinding, ...]:
    sid = session_id or AssessmentSessionId(str(uuid4()))
    return execute_checks(pack, facts, session_id=sid, run_index=run_index, check_ids=check_ids)
