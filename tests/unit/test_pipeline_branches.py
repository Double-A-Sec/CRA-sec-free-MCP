"""Pipeline branch coverage for timeout fallbacks and run_index."""

from __future__ import annotations

import types
from concurrent.futures import TimeoutError as FuturesTimeout

import pytest

from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig
from cra_mcp.contracts import AssessmentSessionId
from cra_mcp.engine.pipeline import (
    PipelineContext,
    PipelineSession,
    _wall_timeout,
    run_pipeline_for_workspace,
    run_scan_phase,
)
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.workspace.guard import register_workspace_root


def test_wall_timeout_disabled_when_seconds_nonpositive() -> None:
    with _wall_timeout(0):
        pass
    with _wall_timeout(-1):
        pass


def test_wall_timeout_without_sigalrm(monkeypatch: pytest.MonkeyPatch) -> None:
    import cra_mcp.engine.pipeline as pipeline_mod

    fake_signal = types.SimpleNamespace()  # no SIGALRM
    monkeypatch.setattr(pipeline_mod, "signal", fake_signal)
    with _wall_timeout(5):
        pass


def test_run_scan_phase_threadpool_timeout(
    monkeypatch: pytest.MonkeyPatch, tmp_path, trusted_roots_store
) -> None:
    import cra_mcp.engine.pipeline as pipeline_mod

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("x", encoding="utf-8")
    register_workspace_root(repo, confirm=True, store=trusted_roots_store)

    fake_signal = types.SimpleNamespace()  # force ThreadPool path
    monkeypatch.setattr(pipeline_mod, "signal", fake_signal)

    class _Future:
        def result(self, timeout=None):
            raise FuturesTimeout()

    class _Pool:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def submit(self, fn):
            return _Future()

    monkeypatch.setattr(pipeline_mod.concurrent.futures, "ThreadPoolExecutor", _Pool)

    cfg = AppConfig(
        scan=ScanConfig(wall_timeout_seconds=1),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
    )
    ctx = PipelineContext(
        session_id=AssessmentSessionId("sess-1"),
        workspace_root=repo,
        trusted_roots=trusted_roots_store,
    )
    with pytest.raises(GuardError) as exc:
        run_scan_phase(ctx, config=cfg)
    assert exc.value.code == McpErrorCode.MCP_SCAN_TIMEOUT


def test_run_pipeline_for_workspace_honors_run_index(
    trusted_missing_security_repo, trusted_roots_store
) -> None:
    session = PipelineSession(
        context=PipelineContext(
            session_id=AssessmentSessionId("sess-ri"),
            workspace_root=trusted_missing_security_repo,
            run_index=1,
            trusted_roots=trusted_roots_store,
        )
    )
    result = run_pipeline_for_workspace(
        trusted_missing_security_repo,
        run_index=4,
        session=session,
    )
    assert result.snapshot.run_index == 4
    assert all(f.run_index == 4 for f in result.findings)
