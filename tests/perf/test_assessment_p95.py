# mechanics §12, architecture §7 quality scenario

import time

import pytest

from cra_mcp.app_context import AppContext
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.tools.trust_tools import register_workspace_root
from tests.fixtures.repos.generate_quality_500 import generate_fixture


@pytest.fixture(scope="module")
def quality_fixture():
    return generate_fixture()


@pytest.mark.perf
def test_assessment_p95_under_30s(quality_fixture, tmp_path, monkeypatch):
    monkeypatch.setenv("CRA_MCP_DATA_DIR", str(tmp_path / "data"))
    (tmp_path / "data").mkdir()
    ctx = AppContext.open(tmp_path / "data")
    repo_path = str(quality_fixture.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]

    N = 20
    durations: list[float] = []
    for _ in range(N):
        start = time.monotonic()
        service.run_assessment(session_id, force_rescan=True)
        durations.append(time.monotonic() - start)

    p95 = sorted(durations)[int(N * 0.95)]
    print(f"\np95 wall time: {p95:.2f}s (N={N})")
    assert p95 <= 30.0, f"p95 {p95:.2f}s exceeds 30s threshold"
