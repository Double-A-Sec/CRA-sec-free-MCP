"""Synchronous assessment pipeline stages 1–5 (architecture §7)."""

from __future__ import annotations

import concurrent.futures
import signal
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from cra_mcp.config import AppConfig, load_config
from cra_mcp.contracts import (
    AssessmentResult,
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionSnapshot,
)
from cra_mcp.engine.aggregator import aggregate_summary
from cra_mcp.engine.executor import execute_checks
from cra_mcp.engine.fingerprint import fingerprint_from_scan
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.pack.models import RulesPack
from cra_mcp.pack.scan_policy import ScanPolicy, load_scan_policy
from cra_mcp.workspace.guard import TrustedRootsReader, validate_for_assessment
from cra_mcp.workspace.scanner import ScanResult, scan_workspace

__all__ = [
    "PipelineContext",
    "PipelineSession",
    "ScanPhaseResult",
    "run_pipeline",
    "run_pipeline_for_workspace",
    "run_scan_phase",
    "complete_pipeline_from_scan",
]


@dataclass
class PipelineContext:
    session_id: AssessmentSessionId
    workspace_root: Path
    run_index: int = 1
    rules_pack_version: str | None = None
    trusted_roots: TrustedRootsReader | None = None


@dataclass
class PipelineSession:
    context: PipelineContext
    next_run_index: int = 1


@dataclass(frozen=True)
class ScanPhaseResult:
    validated_root: Path
    pack: RulesPack
    policy: ScanPolicy
    scan: ScanResult
    fingerprint: str


@contextmanager
def _wall_timeout(seconds: int):
    if seconds <= 0:
        yield
        return

    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def _handler(signum, frame):  # noqa: ARG001
        raise GuardError(McpErrorCode.MCP_SCAN_TIMEOUT, "pipeline wall timeout exceeded")

    previous = signal.signal(signal.SIGALRM, _handler)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def run_scan_phase(
    ctx: PipelineContext,
    *,
    config: AppConfig | None = None,
) -> ScanPhaseResult:
    """Stages 1–3: validate workspace, load pack, scan, fingerprint (cache lookup input)."""
    loaded = load_config()
    app_config = config or loaded["app"]
    assert isinstance(app_config, AppConfig)

    def _execute() -> ScanPhaseResult:
        validated_root = validate_for_assessment(ctx.workspace_root, store=ctx.trusted_roots)
        pack = load_rules_pack()
        ctx.rules_pack_version = pack.pack_version
        policy = load_scan_policy()
        scan = scan_workspace(validated_root, policy=policy, config=app_config)
        fingerprint = fingerprint_from_scan(pack=pack, policy=policy, facts=scan.facts)
        return ScanPhaseResult(
            validated_root=validated_root,
            pack=pack,
            policy=policy,
            scan=scan,
            fingerprint=fingerprint,
        )

    timeout = app_config.scan.wall_timeout_seconds
    if hasattr(signal, "SIGALRM"):
        with _wall_timeout(timeout):
            return _execute()

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_execute)
        try:
            return future.result(timeout=timeout if timeout > 0 else None)
        except concurrent.futures.TimeoutError as exc:
            raise GuardError(
                McpErrorCode.MCP_SCAN_TIMEOUT, "pipeline wall timeout exceeded"
            ) from exc


def complete_pipeline_from_scan(
    ctx: PipelineContext,
    phase: ScanPhaseResult,
    *,
    run_index: int | None = None,
) -> AssessmentResult:
    """Stages 4–5: execute checks and build snapshot (after cache miss)."""
    idx = run_index if run_index is not None else ctx.run_index
    findings = execute_checks(
        phase.pack,
        phase.scan.facts,
        session_id=ctx.session_id,
        run_index=idx,
    )
    summary = aggregate_summary(findings)

    identity = AssessmentSessionIdentity(
        id=ctx.session_id,
        workspace_root=str(phase.validated_root),
        rules_pack_version=phase.pack.pack_version,
        started_at=datetime.now(tz=UTC),
    )
    snapshot = AssessmentSessionSnapshot(
        identity=identity,
        completed_at=datetime.now(tz=UTC),
        facts_fingerprint=phase.fingerprint,
        summary=summary,
        run_index=idx,
    )
    return AssessmentResult(snapshot=snapshot, findings=findings)


def run_pipeline(session: PipelineSession) -> AssessmentResult:
    ctx = session.context
    loaded = load_config()
    config = loaded["app"]
    assert isinstance(config, AppConfig)

    phase = run_scan_phase(ctx, config=config)
    result = complete_pipeline_from_scan(ctx, phase)
    session.next_run_index = ctx.run_index + 1
    return result


def run_pipeline_for_workspace(
    workspace: Path,
    *,
    session_id: str | None = None,
    run_index: int | None = None,
    session: PipelineSession | None = None,
) -> AssessmentResult:
    if session is None:
        sid = AssessmentSessionId(session_id or str(uuid4()))
        session = PipelineSession(
            context=PipelineContext(session_id=sid, workspace_root=workspace, run_index=1)
        )
    if run_index is not None:
        session.context.run_index = run_index
    result = run_pipeline(session)
    session.context.run_index = session.next_run_index
    return result
