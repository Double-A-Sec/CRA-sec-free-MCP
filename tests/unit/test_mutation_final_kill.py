"""Behavioral tests targeting remaining mutmut survivors (final kill round)."""

from __future__ import annotations

import uuid
from datetime import UTC
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from cra_mcp.app_context import AppContext
from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig
from cra_mcp.contracts import (
    AssessmentSessionId,
    AssessmentSessionIdentity,
    AssessmentSessionSnapshot,
    FindingStatus,
    McpFindingSeverity,
    McpSessionFinding,
    MissingPathBasis,
    PathPatternMatchBasis,
    SessionSummary,
    TextSignalBasis,
)
from cra_mcp.engine.executor import (
    _child_to_definition,
    _matches_pattern,
    execute_check,
    execute_checks,
    execute_checks_stub,
)
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.engine.fingerprint import fingerprint_from_scan
from cra_mcp.engine.pipeline import (
    PipelineContext,
    PipelineSession,
    run_pipeline_for_workspace,
)
from cra_mcp.errors import GuardError
from cra_mcp.pack.models import CheckDefinition, RulesPack
from cra_mcp.pack.scan_policy import ScanPolicy, is_ignored
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.store.finding_repository import FindingRepository
from cra_mcp.store.session_repository import SessionRepository
from cra_mcp.store.sqlite_store import SqliteStore
from cra_mcp.tools.trust_tools import register_workspace_root
from cra_mcp.workspace.scanner import (
    _collect_secret_inodes,
    _ScannableFile,
    _walk_ignored_secret_paths_and_inodes,
    scan_workspace,
)
from cra_mcp.workspace.scanner import (
    _matches_pattern as scan_matches_pattern,
)


def _facts(**overrides) -> WorkspaceFacts:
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


def _check(**kwargs) -> CheckDefinition:
    defaults = {
        "id": "demo.check",
        "severity": McpFindingSeverity.info,
        "summary": "Demo",
        "kind": "file_exists",
        "params": {},
    }
    defaults.update(kwargs)
    return CheckDefinition(**defaults)


def _cfg(**scan_kwargs) -> AppConfig:
    return AppConfig(
        scan=ScanConfig(**scan_kwargs),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        text_signal_extensions=(".txt",),
    )


# --- EXECUTOR: _matches_pattern case sensitivity (behavioral, no monkeypatch) ---


def test_executor_matches_pattern_case_sensitive_first_call_site() -> None:
    """Direct path.match must stay case-sensitive (kills case_sensitive=False on first call)."""
    assert _matches_pattern("Docs/FOO.PEM", "**/*.pem") is False
    assert _matches_pattern("Docs/foo.pem", "**/*.pem") is True


def test_executor_matches_pattern_case_sensitive_trimmed_call_site() -> None:
    """Trimmed **/ prefix match must stay case-sensitive (second call site)."""
    assert _matches_pattern("readme.MD", "**/readme.md") is False
    assert _matches_pattern("readme.md", "**/readme.md") is True
    assert _matches_pattern("a/B", "**/b") is False


def test_scanner_matches_pattern_case_sensitive_behavioral() -> None:
    assert scan_matches_pattern("Docs/FOO.PEM", "**/*.pem") is False
    assert scan_matches_pattern("Docs/foo.pem", "**/*.pem") is True


# --- EXECUTOR: _finding metadata ---


def test_finding_created_at_is_timezone_aware_utc() -> None:
    finding = execute_check(
        _check(kind="file_exists", params={"relative_path": "MISSING.md"}),
        _facts(),
        session_id=AssessmentSessionId("sess-utc"),
        rules_pack_version="pack-1.0",
        run_index=3,
    )
    assert finding is not None
    assert finding.created_at.tzinfo is not None
    assert finding.created_at.tzinfo == UTC


def test_path_pattern_finding_carries_session_pack_run_and_pattern_id() -> None:
    check = _check(
        id="cra.hygiene.env_filename",
        kind="path_pattern",
        params={"pattern": "**/.env", "expect": "absent"},
    )
    finding = execute_check(
        check,
        _facts(existing_relative_paths=frozenset({"README.md", ".env"})),
        session_id=AssessmentSessionId("fixed-session"),
        rules_pack_version="2099.01.0",
        run_index=7,
    )
    assert finding is not None
    assert finding.session_id == AssessmentSessionId("fixed-session")
    assert finding.rules_pack_version == "2099.01.0"
    assert finding.run_index == 7
    assert isinstance(finding.basis, PathPatternMatchBasis)
    assert finding.basis.pattern_id == "cra.hygiene.env_filename"
    assert finding.basis.relative_path == ".env"


# --- EXECUTOR: text_signal ---


def test_text_signal_missing_signal_id_is_empty_string() -> None:
    finding = execute_check(
        _check(kind="text_signal", params={}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="pack-v",
    )
    assert finding is not None
    assert isinstance(finding.basis, TextSignalBasis)
    assert finding.basis.signal_id == ""
    assert finding.basis.signal_id != "None"
    assert finding.rules_pack_version == "pack-v"


# --- EXECUTOR: manifest_signal ---


def test_manifest_signal_uses_manifests_key_and_exact_error() -> None:
    with pytest.raises(ValueError) as exc:
        execute_check(
            _check(kind="manifest_signal", params={}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )
    assert str(exc.value) == "manifest_signal check requires files or manifests"

    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"manifests": ["GONE.md"], "operator": "any"},
        ),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is not None
    assert finding.basis.relative_path == "GONE.md"


def test_manifest_signal_files_none_uses_manifests_list() -> None:
    """Kills `or []` → `and []` when files is absent and manifests is a list."""
    check = _check(
        kind="manifest_signal",
        params={"files": None, "manifests": ["README.md"], "operator": "all"},
    )
    finding = execute_check(
        check,
        _facts(existing_relative_paths=frozenset({"README.md"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


def test_manifest_signal_operator_files_fallback() -> None:
    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["README.md"], "operator": "all"},
        ),
        _facts(existing_relative_paths=frozenset({"README.md"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


# --- EXECUTOR: execute_checks composite / dedupe / continue ---


def _composite_pack() -> RulesPack:
    child_a = _check(
        id="child.a",
        kind="file_exists",
        params={"relative_path": "SECURITY.md"},
    )
    child_b = _check(
        id="child.b",
        kind="file_exists",
        params={"relative_path": "CODEOWNERS"},
    )
    composite = _check(
        id="comp.and",
        kind="composite",
        params={
            "operator": "and",
            "children": [
                {
                    "id": child_a.id,
                    "severity": child_a.severity.value,
                    "summary": child_a.summary,
                    "kind": child_a.kind,
                    "params": child_a.params,
                },
                {
                    "id": child_b.id,
                    "severity": child_b.severity.value,
                    "summary": child_b.summary,
                    "kind": child_b.kind,
                    "params": child_b.params,
                },
            ],
        },
    )
    standalone = _check(
        id="standalone.miss",
        kind="file_exists",
        params={"relative_path": "LICENSE"},
    )
    return RulesPack(
        pack_version="2099.02.0",
        schema_version=1,
        checks=(child_a, child_b, composite, standalone),
    )


def test_execute_checks_composite_child_skip_uses_or_not_and() -> None:
    """Child listed top-level must skip composite inner emit (`or`, not `and`)."""
    pack = _composite_pack()
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("sess-or"),
        run_index=5,
        check_ids=["comp.and", "child.a"],
    )
    ids = [f.check_id for f in findings]
    assert ids.count("child.a") == 1
    assert all(f.session_id == AssessmentSessionId("sess-or") for f in findings)
    assert all(f.rules_pack_version == "2099.02.0" for f in findings)
    assert all(f.run_index == 5 for f in findings)


def test_execute_checks_composite_continue_processes_later_checks() -> None:
    """`continue` after composite must not `break` — later selected ids still run."""
    pack = _composite_pack()
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("sess-cont"),
        check_ids=["comp.and", "standalone.miss"],
    )
    ids = [f.check_id for f in findings]
    assert "standalone.miss" in ids
    assert "child.a" in ids
    assert "child.b" in ids


def test_execute_checks_no_duplicate_when_same_id_selected_twice() -> None:
    check = _check(
        id="once.only",
        kind="file_exists",
        params={"relative_path": "SECURITY.md"},
    )
    pack = RulesPack(pack_version="t", schema_version=1, checks=(check,))
    findings = execute_checks(
        pack,
        _facts(),
        session_id=AssessmentSessionId("sess-dedupe"),
        check_ids=["once.only", "once.only"],
    )
    assert [f.check_id for f in findings] == ["once.only"]


def test_execute_checks_composite_and_requires_all_children() -> None:
    """Composite AND: one missing child → no composite finding (`and` not `or`)."""
    children = [
        {
            "id": "c1",
            "severity": "info",
            "summary": "C1",
            "kind": "file_exists",
            "params": {"relative_path": "GONE.md"},
        },
        {
            "id": "c2",
            "severity": "info",
            "summary": "C2",
            "kind": "file_exists",
            "params": {"relative_path": "README.md"},
        },
    ]
    and_finding = execute_check(
        _check(kind="composite", params={"operator": "and", "children": children}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert and_finding is None

    or_finding = execute_check(
        _check(kind="composite", params={"operator": "or", "children": children}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert or_finding is not None


def test_child_to_definition_reads_severity_and_summary_from_raw() -> None:
    raw = {
        "id": "child.x",
        "severity": "high",
        "summary": "Child summary text",
        "kind": "file_exists",
        "params": {"relative_path": "X.md"},
    }
    child = _child_to_definition(raw)
    assert child.severity == McpFindingSeverity.high
    assert child.summary == "Child summary text"
    assert child.severity is not None
    assert child.summary is not None


def test_execute_checks_stub_session_id_is_uuid_not_none_string() -> None:
    pack = RulesPack(
        pack_version="t",
        schema_version=1,
        checks=(
            _check(
                id="stub.check",
                kind="file_exists",
                params={"relative_path": "MISSING.md"},
            ),
        ),
    )
    findings = execute_checks_stub(pack, _facts(), run_index=2)
    assert findings
    sid = findings[0].session_id.value
    assert sid != "None"
    assert sid is not None
    uuid.UUID(sid)
    assert all(f.run_index == 2 for f in findings)


# --- PIPELINE ---


def test_run_pipeline_for_workspace_preserves_fixed_session_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cra_mcp.engine.pipeline as pipeline_mod

    seen: dict[str, object] = {}

    def fake_run(session: PipelineSession):
        seen["session_id"] = session.context.session_id
        from cra_mcp.contracts import AssessmentResult, AssessmentSessionSnapshot

        identity = AssessmentSessionIdentity(
            id=session.context.session_id,
            workspace_root=str(tmp_path),
            rules_pack_version="2099.01.0",
            started_at=__import__("datetime").datetime.now(tz=UTC),
        )
        snap = AssessmentSessionSnapshot(
            identity=identity,
            completed_at=identity.started_at,
            facts_fingerprint="fp",
            summary=SessionSummary(total_findings=0, by_severity={}),
            run_index=session.context.run_index,
        )
        session.next_run_index = session.context.run_index + 1
        return AssessmentResult(snapshot=snap, findings=())

    monkeypatch.setattr(pipeline_mod, "run_pipeline", fake_run)
    fixed = "11111111-1111-1111-1111-111111111111"
    run_pipeline_for_workspace(tmp_path, session_id=fixed)
    assert seen["session_id"] == AssessmentSessionId(fixed)


def test_run_pipeline_for_workspace_none_session_id_generates_uuid(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cra_mcp.engine.pipeline as pipeline_mod

    seen: dict[str, object] = {}

    def fake_run(session: PipelineSession):
        seen["session_id"] = session.context.session_id
        from cra_mcp.contracts import AssessmentResult, AssessmentSessionSnapshot

        identity = AssessmentSessionIdentity(
            id=session.context.session_id,
            workspace_root=str(tmp_path),
            rules_pack_version="2099.01.0",
            started_at=__import__("datetime").datetime.now(tz=UTC),
        )
        snap = AssessmentSessionSnapshot(
            identity=identity,
            completed_at=identity.started_at,
            facts_fingerprint="fp",
            summary=SessionSummary(total_findings=0, by_severity={}),
            run_index=1,
        )
        session.next_run_index = 2
        return AssessmentResult(snapshot=snap, findings=())

    monkeypatch.setattr(pipeline_mod, "run_pipeline", fake_run)
    run_pipeline_for_workspace(tmp_path, session_id=None)
    sid = seen["session_id"]
    assert isinstance(sid, AssessmentSessionId)
    assert sid.value != "None"
    uuid.UUID(sid.value)


def test_run_pipeline_for_workspace_advances_context_run_index_to_next(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cra_mcp.engine.pipeline as pipeline_mod
    from cra_mcp.contracts import AssessmentResult, AssessmentSessionSnapshot

    def fake_run(session: PipelineSession) -> AssessmentResult:
        identity = AssessmentSessionIdentity(
            id=session.context.session_id,
            workspace_root=str(tmp_path),
            rules_pack_version="2099.01.0",
            started_at=__import__("datetime").datetime.now(tz=UTC),
        )
        snap = AssessmentSessionSnapshot(
            identity=identity,
            completed_at=identity.started_at,
            facts_fingerprint="fp",
            summary=SessionSummary(total_findings=0, by_severity={}),
            run_index=session.context.run_index,
        )
        session.next_run_index = session.context.run_index + 1
        return AssessmentResult(snapshot=snap, findings=())

    monkeypatch.setattr(pipeline_mod, "run_pipeline", fake_run)

    session = PipelineSession(
        context=PipelineContext(
            session_id=AssessmentSessionId("sess-ri"),
            workspace_root=tmp_path,
            run_index=1,
        )
    )
    run_pipeline_for_workspace(tmp_path, session=session)
    assert session.context.run_index == session.next_run_index
    assert session.context.run_index == 2
    assert session.next_run_index == 2


# --- SCANNER: exact GuardError messages and boundaries ---


def test_scanner_guard_messages_exact(tmp_path: Path) -> None:
    deep = tmp_path / "deep"
    current = deep
    for _ in range(5):
        current = current / "d"
    current.mkdir(parents=True)
    (current / "README.md").write_text("x", encoding="utf-8")
    with pytest.raises(GuardError) as exc:
        scan_workspace(deep, config=_cfg(max_depth=2))
    assert exc.value.message == "directory depth exceeded"

    repo = tmp_path / "many"
    repo.mkdir()
    (repo / "a.txt").write_text("a", encoding="utf-8")
    (repo / "b.txt").write_text("b", encoding="utf-8")
    with pytest.raises(GuardError) as exc:
        scan_workspace(repo, config=_cfg(max_scannable_files=1))
    assert exc.value.message == "scannable file limit exceeded"

    big = tmp_path / "big"
    big.mkdir()
    (big / "one.txt").write_text("x" * 150, encoding="utf-8")
    (big / "two.txt").write_text("y" * 150, encoding="utf-8")
    with pytest.raises(GuardError) as exc:
        scan_workspace(
            big,
            config=_cfg(max_file_read_bytes=150, max_total_text_read_bytes=200),
        )
    assert exc.value.message == "total text read limit exceeded"

    secret_root = tmp_path / "secrets"
    ignored = secret_root / "node_modules"
    ignored.mkdir(parents=True)
    (ignored / "a.env").write_text("x=1\n", encoding="utf-8")
    (ignored / "b.env").write_text("y=2\n", encoding="utf-8")
    cfg = _cfg(max_secret_enum_files=1)
    cfg = AppConfig(
        scan=ScanConfig(max_secret_enum_files=1),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env", ".env"),
    )
    with pytest.raises(GuardError) as exc:
        scan_workspace(secret_root, config=cfg)
    assert exc.value.message == "secret enumeration file limit exceeded"


def test_max_scannable_files_one_allows_exactly_one_file(tmp_path: Path) -> None:
    repo = tmp_path / "single"
    repo.mkdir()
    (repo / "only.txt").write_text("ok", encoding="utf-8")
    facts = scan_workspace(repo, config=_cfg(max_scannable_files=1)).facts
    assert facts.scannable_file_count == 1
    assert "only.txt" in facts.existing_relative_paths


def test_max_depth_boundary_is_strict_gt(tmp_path: Path) -> None:
    repo = tmp_path / "depth"
    (repo / "a" / "b").mkdir(parents=True)
    (repo / "a" / "b" / "leaf.txt").write_text("x", encoding="utf-8")
    # rel_dir depth for a/b is 2 → allowed when max_depth=2
    facts = scan_workspace(repo, config=_cfg(max_depth=2)).facts
    assert "a/b/leaf.txt" in facts.existing_relative_paths

    deep = tmp_path / "too_deep"
    (deep / "a" / "b" / "c").mkdir(parents=True)
    (deep / "a" / "b" / "c" / "leaf.txt").write_text("x", encoding="utf-8")
    with pytest.raises(GuardError):
        scan_workspace(deep, config=_cfg(max_depth=2))


def test_max_total_text_read_boundary_is_strict_gt(tmp_path: Path) -> None:
    repo = tmp_path / "text_budget"
    repo.mkdir()
    (repo / "one.txt").write_text("x" * 100, encoding="utf-8")
    (repo / "two.txt").write_text("y" * 100, encoding="utf-8")
    # Exactly 200 bytes total must succeed; 201st byte trips `>` not `>=`.
    facts = scan_workspace(
        repo,
        config=_cfg(max_file_read_bytes=100, max_total_text_read_bytes=200),
    ).facts
    assert facts.scannable_file_count == 2

    over = tmp_path / "text_over"
    over.mkdir()
    (over / "a.txt").write_text("x" * 120, encoding="utf-8")
    (over / "b.txt").write_text("y" * 120, encoding="utf-8")
    with pytest.raises(GuardError) as exc:
        scan_workspace(
            over,
            config=_cfg(max_file_read_bytes=120, max_total_text_read_bytes=200),
        )
    assert exc.value.message == "total text read limit exceeded"


def test_pattern_hits_use_real_relative_paths_as_keys(tmp_path: Path) -> None:
    repo = tmp_path / "patterns"
    repo.mkdir()
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    cfg = AppConfig(
        scan=ScanConfig(),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env", ".env"),
    )
    facts = scan_workspace(repo, config=cfg).facts
    assert facts.path_pattern_hits
    pattern_key = next(iter(facts.path_pattern_hits))
    assert isinstance(pattern_key, str)
    hits = facts.path_pattern_hits[pattern_key]
    assert None not in hits
    assert ".env" in hits
    assert all(isinstance(p, str) for p in hits)


def test_root_level_file_rel_has_no_leading_slash(tmp_path: Path) -> None:
    repo = tmp_path / "rootfile"
    repo.mkdir()
    (repo / "TOP.txt").write_text("x", encoding="utf-8")
    facts = scan_workspace(repo, config=_cfg()).facts
    assert "TOP.txt" in facts.existing_relative_paths
    assert not any(p.startswith("/") for p in facts.existing_relative_paths)


def test_walk_secrets_continues_past_nested_ignored_dirs(tmp_path: Path) -> None:
    root = tmp_path / "root"
    outer = root / "node_modules"
    inner = outer / "pkg" / "node_modules"
    inner.mkdir(parents=True)
    (inner / ".env").write_text("x=1\n", encoding="utf-8")
    cfg = AppConfig(
        scan=ScanConfig(max_secret_enum_files=10),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env",),
    )
    inodes, paths = _walk_ignored_secret_paths_and_inodes(root, cfg, [outer, inner])
    assert "node_modules/pkg/node_modules/.env" in paths
    assert inodes


def test_collect_secret_inodes_and_condition_not_or(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    readme = root / "README.md"
    readme.write_text("ok", encoding="utf-8")
    outside = tmp_path / "outside.env"
    outside.write_text("x=1\n", encoding="utf-8")
    files = [
        _ScannableFile(rel="README.md", entry_path=readme, safe_path=outside),
    ]
    cfg = AppConfig(
        scan=ScanConfig(),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env",),
    )
    inodes = _collect_secret_inodes(root, files, cfg)
    assert readme.stat().st_ino not in inodes


# --- SCAN_POLICY / is_ignored case sensitivity ---


def test_is_ignored_path_match_is_case_sensitive() -> None:
    policy = ScanPolicy(version="t", ignore_globs=("FOO/*",))
    assert is_ignored("foo/x", policy) is False
    assert is_ignored("FOO/x", policy) is True

    policy2 = ScanPolicy(version="t", ignore_globs=("foo/bar",))
    assert is_ignored("FOO/bar", policy2) is False
    assert is_ignored("foo/bar", policy2) is True


# --- FINGERPRINT ---


def test_fingerprint_from_scan_uses_pack_root_and_policy_version() -> None:
    pack_a = RulesPack(pack_version="2099.01.0", schema_version=1, checks=())
    pack_b = RulesPack(pack_version="2099.02.0", schema_version=1, checks=())
    policy_a = ScanPolicy(version="pol-a", ignore_globs=())
    policy_b = ScanPolicy(version="pol-b", ignore_globs=())
    facts_a = _facts(workspace_root_realpath="/real/a")
    facts_b = _facts(workspace_root_realpath="/real/b")

    baseline = fingerprint_from_scan(pack=pack_a, policy=policy_a, facts=facts_a)
    assert fingerprint_from_scan(pack=pack_b, policy=policy_a, facts=facts_a) != baseline
    assert fingerprint_from_scan(pack=pack_a, policy=policy_b, facts=facts_a) != baseline
    assert fingerprint_from_scan(pack=pack_a, policy=policy_a, facts=facts_b) != baseline


# --- ASSESSMENT SERVICE ---


def test_build_response_includes_session_id_and_rules_pack_version(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    result = service.run_assessment(session_id)
    assert result.session_id == session_id
    assert result.rules_pack_version
    assert result.rules_pack_version == service.get_session(session_id)["rules_pack_version"]


def test_lookup_cached_snapshot_same_session_latest_hit(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_id)
    record = ctx.sessions.require_session(session_id)
    hit = service._lookup_cached_snapshot(
        session_id,
        record.identity.workspace_root,
        first.facts_fingerprint,
        first.rules_pack_version,
    )
    assert hit is not None
    assert hit.run_index == ctx.sessions.get_latest_run_index(session_id)


def test_lookup_cached_snapshot_none_args_miss(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    first = service.run_assessment(session_id)
    record = ctx.sessions.require_session(session_id)
    assert (
        service._lookup_cached_snapshot(
            session_id,
            record.identity.workspace_root,
            first.facts_fingerprint,
            None,
        )
        is None
    )


def test_apply_cached_snapshot_supersedes_when_previous_run_is_one() -> None:
    """Cross-session cache apply with previous_run==1 must call supersede_run(1)."""
    ctx = MagicMock()
    ctx.sessions.get_latest_run_index.return_value = 1
    cached = AssessmentSessionSnapshot(
        identity=AssessmentSessionIdentity(
            id=AssessmentSessionId("source-session"),
            workspace_root="/tmp/ws",
            rules_pack_version="2026.08.0",
            started_at=__import__("datetime").datetime(2026, 8, 11, 10, 0, 0, tzinfo=UTC),
        ),
        completed_at=__import__("datetime").datetime(2026, 8, 11, 10, 1, 0, tzinfo=UTC),
        facts_fingerprint="fp",
        summary=SessionSummary(total_findings=1, by_severity={"high": 1}),
        run_index=1,
    )
    record = MagicMock()
    record.identity = AssessmentSessionIdentity(
        id=AssessmentSessionId("target-session"),
        workspace_root="/tmp/ws",
        rules_pack_version="2026.08.0",
        started_at=__import__("datetime").datetime(2026, 8, 11, 11, 0, 0, tzinfo=UTC),
    )
    service = AssessmentService(ctx)
    run_index, summary = service._apply_cached_snapshot(
        "target-session",
        record,
        cached,
        next_run_index=2,
    )
    assert run_index == 2
    ctx.findings.supersede_run.assert_called_once_with("target-session", 1)
    assert summary == {"high": 1}


# --- STORE ---


def _store_finding(
    *,
    finding_id: str,
    session_id: str,
    run_index: int = 1,
    rules_pack_version: str = "2026.08.0",
) -> McpSessionFinding:
    from datetime import datetime

    return McpSessionFinding(
        id=finding_id,
        session_id=AssessmentSessionId(session_id),
        check_id="cra.contact.security_md",
        severity=McpFindingSeverity.high,
        summary="SECURITY.md is missing",
        basis=MissingPathBasis(relative_path="SECURITY.md"),
        rules_pack_version=rules_pack_version,
        run_index=run_index,
        created_at=datetime(2026, 8, 11, 12, 0, 0, tzinfo=UTC),
    )


def test_session_workspace_and_pack_version_roundtrip(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    record = sessions.create_session("/tmp/ws-exact", "2026.08.0")
    loaded = sessions.get_session(record.identity.id.value)
    assert loaded is not None
    assert loaded.identity.workspace_root == "/tmp/ws-exact"
    assert loaded.identity.rules_pack_version == "2026.08.0"
    assert loaded.identity.workspace_root != "None"
    assert loaded.identity.rules_pack_version != "None"
    store.close()


def test_persist_restore_summary_and_completed_at_required(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    from cra_mcp.contracts import AssessmentResult

    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    started = __import__("datetime").datetime(2026, 8, 11, 10, 0, 0, tzinfo=UTC)
    completed = __import__("datetime").datetime(2026, 8, 11, 10, 5, 0, tzinfo=UTC)
    identity = AssessmentSessionIdentity(
        id=AssessmentSessionId(session_id),
        workspace_root="/tmp/ws",
        rules_pack_version="2026.08.0",
        started_at=started,
    )
    snapshot = AssessmentSessionSnapshot(
        identity=identity,
        completed_at=completed,
        facts_fingerprint="fp-test",
        summary=SessionSummary(total_findings=3, by_severity={"high": 3}),
        run_index=1,
    )
    result = AssessmentResult(snapshot=snapshot, findings=())
    sessions.persist_completed_result(result)
    loaded = sessions.get_session(session_id)
    assert loaded is not None
    assert loaded.summary is not None
    assert loaded.summary.total_findings == 3
    assert loaded.completed_at == completed

    sessions.restore_completed_from_snapshot(session_id, snapshot)
    restored = sessions.get_session(session_id)
    assert restored is not None
    assert restored.summary is not None
    assert restored.summary.by_severity == {"high": 3}
    store.close()


def test_get_finding_overlay_status(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    findings.insert_findings((_store_finding(finding_id="f-open", session_id=session_id),))
    assert findings.get_overlay_status("f-open") == FindingStatus.open
    findings.set_overlay("f-open", FindingStatus.dismissed)
    assert findings.get_overlay_status("f-open") == FindingStatus.dismissed
    loaded = findings.get_finding(session_id, "f-open")
    assert loaded is not None
    assert loaded.id == "f-open"
    store.close()


def test_list_findings_status_filter_open_lowercase(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    findings.insert_findings(
        (
            _store_finding(finding_id="f-open", session_id=session_id),
            _store_finding(finding_id="f-dismiss", session_id=session_id),
        )
    )
    findings.set_overlay("f-dismiss", FindingStatus.dismissed)
    open_only, _ = findings.list_findings(session_id, run_index=1, status_filter="open")
    assert [item["finding_id"] for item in open_only] == ["f-open"]
    assert all(item["status"] == "open" for item in open_only)


def test_list_findings_limit_plus_one_pagination(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    findings.insert_findings(
        (
            _store_finding(finding_id="f-1", session_id=session_id),
            _store_finding(finding_id="f-2", session_id=session_id),
        )
    )
    page, cursor = findings.list_findings(session_id, run_index=1, limit=1)
    assert len(page) == 1
    assert cursor == "1"
    assert page[0]["finding_id"] == "f-1"
    store.close()


def test_copy_findings_preserves_rules_pack_version(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    source = sessions.create_session("/tmp/a", "2026.08.0").identity.id.value
    target = sessions.create_session("/tmp/b", "2026.08.0").identity.id.value
    findings.insert_findings(
        (
            _store_finding(
                finding_id="src-1",
                session_id=source,
                rules_pack_version="2099.03.0",
            ),
        )
    )
    findings.copy_findings_from_run(source, 1, target, 2)
    page, _ = findings.list_findings(target, run_index=2)
    copied = findings.get_finding(target, page[0]["finding_id"])
    assert copied is not None
    assert copied.rules_pack_version == "2099.03.0"
    assert copied.rules_pack_version != "None"
    store.close()


def test_coalesce_open_not_uppercase_in_status_filter(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    """COALESCE default must be lowercase 'open' — uppercase would miss no-overlay rows."""
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    findings.insert_findings((_store_finding(finding_id="f-1", session_id=session_id),))
    page, _ = findings.list_findings(session_id, run_index=1, status_filter="open")
    assert page
    assert page[0]["finding_id"] == "f-1"
    assert page[0]["status"] == "open"
    store.close()
