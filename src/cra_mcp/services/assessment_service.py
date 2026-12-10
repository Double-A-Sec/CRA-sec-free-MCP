"""Run assessment with persistence, idempotency, and supersession."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from cra_mcp.app_context import AppContext
from cra_mcp.contracts import AssessmentSessionId, AssessmentSessionSnapshot, SessionStatus
from cra_mcp.engine.pipeline import (
    PipelineContext,
    complete_pipeline_from_scan,
    run_scan_phase,
)
from cra_mcp.errors import GuardError, McpErrorCode, PackLoadError
from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.workspace.guard import assert_allowed_path, resolve_realpath


@dataclass(frozen=True)
class RunAssessmentResponse:
    session_id: str
    status: str
    run_index: int
    rules_pack_version: str
    facts_fingerprint: str
    cached: bool
    summary: dict
    next_steps: dict
    replay_code: str | None = None


class AssessmentService:
    def __init__(self, ctx: AppContext) -> None:
        self._ctx = ctx

    def start_session(self, workspace_root: str) -> dict:
        resolved = str(assert_allowed_path(workspace_root))
        if not self._ctx.trusted_roots.is_trusted(resolved):
            raise GuardError(McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED, "workspace is not trusted")
        pack = load_rules_pack()
        record = self._ctx.sessions.create_session(resolved, pack.pack_version)
        return {
            "session_id": record.identity.id.value,
            "workspace_root": resolved,
            "status": record.status.value,
            "rules_pack_version": pack.pack_version,
        }

    def get_session(self, session_id: str) -> dict:
        record = self._ctx.sessions.require_session(session_id)
        latest_run = self._ctx.sessions.get_latest_run_index(session_id)
        summary = record.summary.by_severity if record.summary else {}
        return {
            "session_id": session_id,
            "workspace_root": record.identity.workspace_root,
            "status": record.status.value,
            "rules_pack_version": record.identity.rules_pack_version,
            "latest_run_index": latest_run,
            "summary": summary,
            "facts_fingerprint": record.facts_fingerprint,
        }

    def run_assessment(
        self, session_id: str, *, force_rescan: bool = False
    ) -> RunAssessmentResponse:
        started = time.monotonic()
        record = self._ctx.sessions.require_session(session_id)
        if record.status not in {
            SessionStatus.started,
            SessionStatus.completed,
            SessionStatus.analyzing,
        }:
            raise GuardError(McpErrorCode.MCP_SESSION_NOT_FOUND, "session not runnable")

        workspace = Path(record.identity.workspace_root)
        if not self._ctx.trusted_roots.is_trusted(str(resolve_realpath(workspace))):
            raise GuardError(McpErrorCode.MCP_WORKSPACE_NOT_TRUSTED, "workspace is not trusted")
        self._ctx.sessions.update_status(session_id, SessionStatus.analyzing)

        next_run_index = self._ctx.sessions.get_latest_run_index(session_id) + 1
        pipeline_ctx = PipelineContext(
            session_id=AssessmentSessionId(session_id),
            workspace_root=workspace,
            run_index=next_run_index,
            trusted_roots=self._ctx.trusted_roots,
        )

        try:
            phase = run_scan_phase(pipeline_ctx)
            fingerprint = phase.fingerprint
            pack_version = phase.pack.pack_version
            cached = False
            replay_code = None
            run_index = next_run_index
            summary_counts: dict

            if not force_rescan:
                cached_snapshot = self._lookup_cached_snapshot(
                    session_id,
                    record.identity.workspace_root,
                    fingerprint,
                    pack_version,
                )
                if cached_snapshot is not None:
                    cached = True
                    replay_code = McpErrorCode.MCP_IDEMPOTENCY_REPLAY.value
                    run_index, summary_counts = self._apply_cached_snapshot(
                        session_id,
                        record,
                        cached_snapshot,
                        next_run_index,
                    )
                    duration_ms = int((time.monotonic() - started) * 1000)
                    summary_counts = dict(summary_counts)
                    summary_counts["duration_ms"] = duration_ms
                    return self._build_response(
                        session_id=session_id,
                        run_index=run_index,
                        pack_version=pack_version,
                        fingerprint=fingerprint,
                        cached=cached,
                        summary_counts=summary_counts,
                        replay_code=replay_code,
                    )

            result = complete_pipeline_from_scan(pipeline_ctx, phase, run_index=next_run_index)
            previous_run = self._ctx.sessions.get_latest_run_index(session_id)
            self._ctx.sessions.persist_completed_result(result)
            self._ctx.findings.insert_findings(result.findings)
            if previous_run > 0:
                self._ctx.findings.supersede_run(session_id, previous_run)
            self._ctx.emitter.emit("assessment_completed")

            run_index = result.snapshot.run_index
            summary_counts = dict(result.snapshot.summary.by_severity)
        except GuardError as exc:
            self._ctx.sessions.mark_failed(session_id, exc.code.value)
            raise
        except PackLoadError as exc:
            self._ctx.sessions.mark_failed(session_id, exc.code.value)
            raise
        except Exception:
            self._ctx.sessions.mark_failed(session_id, "INTERNAL_ERROR")
            raise

        duration_ms = int((time.monotonic() - started) * 1000)
        summary_counts["duration_ms"] = duration_ms
        return self._build_response(
            session_id=session_id,
            run_index=run_index,
            pack_version=pack_version,
            fingerprint=fingerprint,
            cached=False,
            summary_counts=summary_counts,
            replay_code=None,
        )

    def _lookup_cached_snapshot(
        self,
        session_id: str,
        workspace_root: str,
        fingerprint: str,
        pack_version: str,
    ) -> AssessmentSessionSnapshot | None:
        same_session = self._ctx.sessions.find_snapshot_by_fingerprint(
            session_id, fingerprint, rules_pack_version=pack_version
        )
        if same_session is not None:
            latest_run = self._ctx.sessions.get_latest_run_index(session_id)
            if same_session.run_index == latest_run:
                return same_session
        return self._ctx.sessions.find_workspace_snapshot_by_fingerprint(
            workspace_root, fingerprint, rules_pack_version=pack_version
        )

    def _apply_cached_snapshot(
        self,
        session_id: str,
        record,
        cached: AssessmentSessionSnapshot,
        next_run_index: int,
    ) -> tuple[int, dict]:
        # Idempotent replay only when the cached snap is still the latest run.
        # A same-session but stale run (fingerprint reverted after a newer run)
        # must allocate next_run_index like a cross-session cache hit.
        if cached.identity.id.value == session_id:
            latest_run = self._ctx.sessions.get_latest_run_index(session_id)
            if cached.run_index == latest_run:
                self._ctx.sessions.restore_completed_from_snapshot(session_id, cached)
                return cached.run_index, dict(cached.summary.by_severity)

        previous_run = self._ctx.sessions.get_latest_run_index(session_id)
        if previous_run > 0:
            self._ctx.findings.supersede_run(session_id, previous_run)

        snapshot = AssessmentSessionSnapshot(
            identity=record.identity,
            completed_at=cached.completed_at,
            facts_fingerprint=cached.facts_fingerprint,
            summary=cached.summary,
            run_index=next_run_index,
        )
        self._ctx.sessions.append_snapshot(snapshot)
        self._ctx.sessions.restore_completed_from_snapshot(session_id, snapshot)
        self._ctx.findings.copy_findings_from_run(
            cached.identity.id.value,
            cached.run_index,
            session_id,
            next_run_index,
        )
        return next_run_index, dict(cached.summary.by_severity)

    def _build_response(
        self,
        *,
        session_id: str,
        run_index: int,
        pack_version: str,
        fingerprint: str,
        cached: bool,
        summary_counts: dict,
        replay_code: str | None,
    ) -> RunAssessmentResponse:
        return RunAssessmentResponse(
            session_id=session_id,
            status=SessionStatus.completed.value,
            run_index=run_index,
            rules_pack_version=pack_version,
            facts_fingerprint=fingerprint,
            cached=cached,
            summary=summary_counts,
            next_steps={
                "list_findings": {"session_id": session_id, "run_index": run_index},
                "get_journey_hints": {"session_id": session_id},
            },
            replay_code=replay_code,
        )
