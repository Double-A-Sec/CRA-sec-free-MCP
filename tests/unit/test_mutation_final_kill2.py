"""Additional behavioral tests for remaining mutmut survivors (surv5 round)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from cra_mcp.app_context import AppContext, _migrate_json_trusted_roots
from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig
from cra_mcp.contracts import (
    AssessmentSessionId,
    FindingStatus,
    MetadataSignalBasis,
    TextSignalBasis,
)
from cra_mcp.engine.executor import execute_check
from cra_mcp.engine.pipeline import (
    PipelineContext,
    run_scan_phase,
)
from cra_mcp.errors import GuardError, PackLoadError
from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.pack.scan_policy import load_scan_policy
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.store.finding_repository import FindingRepository
from cra_mcp.store.sqlite_store import SqliteStore
from cra_mcp.store.trusted_roots import TrustedRootEntry, TrustedRootsStore
from cra_mcp.store.trusted_roots_repository import SqliteTrustedRootsRepository
from cra_mcp.tools.trust_tools import register_workspace_root
from cra_mcp.workspace.scanner import (
    _walk_ignored_secret_paths_and_inodes,
    scan_workspace,
)
from tests.unit.test_mutation_final_kill import (
    _cfg,
    _check,
    _facts,
    _store_finding,
)


def _write_pack(
    tmp_path: Path,
    *,
    checks: dict[str, dict] | None = None,
    manifest: dict | None = None,
) -> Path:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    check_entries = []
    for name, body in (checks or {}).items():
        (checks_dir / name).write_text(yaml.dump(body), encoding="utf-8")
        check_entries.append({"id": body.get("id", name), "file": f"checks/{name}"})
    payload = manifest or {
        "pack_version": "2099.01.0",
        "schema_version": 1,
        "checks": check_entries,
    }
    (pack_root / "manifest.yaml").write_text(yaml.dump(payload), encoding="utf-8")
    return root


# --- Pack loader: exact messages and boundaries ---


def test_load_rules_pack_check_entry_must_be_mapping_exact(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": ["not-a-mapping"],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "check entry must be mapping"


def test_load_rules_pack_rejects_dotdot_file_ref(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        manifest={
            "pack_version": "2099.01.0",
            "schema_version": 1,
            "checks": [{"id": "evil", "file": "../secret.yaml"}],
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert "invalid check file path" in exc.value.message
    assert "../secret.yaml" in exc.value.message


def test_load_rules_pack_rejects_empty_pack_version(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "",
                "schema_version": 1,
                "checks": [
                    {
                        "id": "x",
                        "severity": "info",
                        "summary": "X",
                        "kind": "file_exists",
                        "params": {"relative_path": "A.md"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "pack_version required"


def test_composite_depth_at_max_is_allowed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import cra_mcp.pack.loader as loader_mod

    monkeypatch.setattr(
        loader_mod,
        "_app_config",
        lambda: AppConfig(
            scan=ScanConfig(),
            pack=PackConfig(composite_max_depth=2),
            telemetry=TelemetryConfig(),
        ),
    )
    root = _write_pack(
        tmp_path,
        checks={
            "nested.yaml": {
                "id": "nested.ok",
                "severity": "info",
                "summary": "Nested at max depth",
                "kind": "composite",
                "params": {
                    "operator": "and",
                    "children": [
                        {
                            "id": "inner",
                            "severity": "info",
                            "summary": "Inner composite",
                            "kind": "composite",
                            "params": {
                                "operator": "and",
                                "children": [
                                    {
                                        "id": "leaf",
                                        "severity": "info",
                                        "summary": "Leaf",
                                        "kind": "file_exists",
                                        "params": {"relative_path": "A.md"},
                                    }
                                ],
                            },
                        }
                    ],
                },
            }
        },
    )
    pack = load_rules_pack(root)
    assert pack.get_check("nested.ok") is not None


def test_composite_depth_child_increment_is_one_not_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """depth+2 would reject inner composite when max_depth=2; +1 allows it."""
    import cra_mcp.pack.loader as loader_mod

    monkeypatch.setattr(
        loader_mod,
        "_app_config",
        lambda: AppConfig(
            scan=ScanConfig(),
            pack=PackConfig(composite_max_depth=2),
            telemetry=TelemetryConfig(),
        ),
    )
    root = _write_pack(
        tmp_path / "incr",
        checks={
            "mid.yaml": {
                "id": "mid.comp",
                "severity": "info",
                "summary": "Mid",
                "kind": "composite",
                "params": {
                    "operator": "and",
                    "children": [
                        {
                            "id": "inner.comp",
                            "severity": "info",
                            "summary": "Inner",
                            "kind": "composite",
                            "params": {
                                "operator": "and",
                                "children": [
                                    {
                                        "id": "leaf",
                                        "severity": "info",
                                        "summary": "Leaf",
                                        "kind": "file_exists",
                                        "params": {"relative_path": "Z.md"},
                                    }
                                ],
                            },
                        }
                    ],
                },
            }
        },
    )
    assert load_rules_pack(root).get_check("mid.comp") is not None


# --- Scan policy: exact messages and empty version ---


def test_load_scan_policy_missing_file_exact(tmp_path: Path) -> None:
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert exc.value.message == "scan policy file missing"


def test_load_scan_policy_must_be_mapping_exact(tmp_path: Path) -> None:
    (tmp_path / "scan_policy.yaml").write_text("- not-a-mapping\n", encoding="utf-8")
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert exc.value.message == "scan policy must be a mapping"


def test_load_scan_policy_version_required_exact(tmp_path: Path) -> None:
    (tmp_path / "scan_policy.yaml").write_text(
        yaml.dump({"ignore_globs": [".git/**"]}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert exc.value.message == "scan_policy_version required"


def test_load_scan_policy_ignore_globs_required_exact(tmp_path: Path) -> None:
    (tmp_path / "scan_policy.yaml").write_text(
        yaml.dump({"scan_policy_version": "2099.01.0", "ignore_globs": []}),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert exc.value.message == "ignore_globs required"


def test_load_scan_policy_rejects_empty_string_version(tmp_path: Path) -> None:
    (tmp_path / "scan_policy.yaml").write_text(
        yaml.dump({"scan_policy_version": "", "ignore_globs": [".git/**"]}),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_scan_policy(tmp_path)
    assert exc.value.message == "scan_policy_version required"


# --- Executor: field identity and exact errors ---


def test_manifest_signal_invalid_operator_exact_message() -> None:
    with pytest.raises(ValueError) as exc:
        execute_check(
            _check(
                kind="manifest_signal",
                params={"files": ["README.md"], "operator": "xor"},
            ),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )
    assert str(exc.value) == "manifest_signal operator must be 'all' or 'any'"


def test_text_signal_empty_candidates_relative_path_and_signal_id() -> None:
    finding = execute_check(
        _check(kind="text_signal", params={"signal_id": "sig-42"}),
        _facts(text_signal_hits={}),
        session_id=AssessmentSessionId("sess-ts"),
        rules_pack_version="pack-9",
        run_index=4,
    )
    assert finding is not None
    assert isinstance(finding.basis, TextSignalBasis)
    assert finding.basis.relative_path == ""
    assert finding.basis.relative_path != "XXXX"
    assert finding.basis.signal_id == "sig-42"
    assert finding.session_id == AssessmentSessionId("sess-ts")
    assert finding.rules_pack_version == "pack-9"
    assert finding.run_index == 4


def test_metadata_signal_signal_name_is_check_id_not_relative_path() -> None:
    check = _check(
        id="cra.meta.check",
        kind="manifest_signal",
        params={"files": ["MISSING.md"], "operator": "all"},
    )
    finding = execute_check(
        check,
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is not None
    assert isinstance(finding.basis, MetadataSignalBasis)
    assert finding.basis.signal_name == "cra.meta.check"
    assert finding.basis.signal_name is not None
    assert finding.basis.relative_path == "MISSING.md"
    assert finding.basis.signal_name != finding.basis.relative_path


def test_composite_default_operator_and_not_xxandxx() -> None:
    """Missing operator key must default to AND (not unknown/XXandXX → else branch)."""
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
    finding = execute_check(
        _check(kind="composite", params={"children": children}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


def test_composite_no_children_not_triggered() -> None:
    finding = execute_check(
        _check(kind="composite", params={"operator": "and", "children": []}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


def test_composite_and_partial_children_not_emitted_when_triggered_mutated() -> None:
    """AND with one failing child must not emit composite (kills triggered=True default)."""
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
    finding = execute_check(
        _check(kind="composite", params={"operator": "and", "children": children}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


def test_manifest_signal_question_mark_glob_triggers_pattern_path() -> None:
    finding = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["*.md"], "operator": "all"},
        ),
        _facts(existing_relative_paths=frozenset({"README.md"})),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding is None


# --- Store ---


def test_get_finding_uses_overlay_status_for_finding_id(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    from cra_mcp.store.session_repository import SessionRepository

    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    findings.insert_findings((_store_finding(finding_id="f-dismiss", session_id=session_id),))
    findings.set_overlay("f-dismiss", FindingStatus.dismissed)

    overlay_calls: list[str] = []
    real_overlay = findings.get_overlay_status

    def spy_overlay(finding_id: str) -> FindingStatus:
        overlay_calls.append(finding_id)
        return real_overlay(finding_id)

    findings.get_overlay_status = spy_overlay  # type: ignore[method-assign]
    loaded = findings.get_finding(session_id, "f-dismiss")
    assert loaded is not None
    assert overlay_calls == ["f-dismiss"]
    assert real_overlay("f-dismiss") == FindingStatus.dismissed
    store.close()


def test_list_findings_has_more_with_limit_plus_one(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    from cra_mcp.store.session_repository import SessionRepository

    sessions = SessionRepository(store)
    findings = FindingRepository(store)
    session_id = sessions.create_session("/tmp/ws", "2026.08.0").identity.id.value
    findings.insert_findings(
        (
            _store_finding(finding_id="f-1", session_id=session_id),
            _store_finding(finding_id="f-2", session_id=session_id),
        )
    )
    page, next_cursor = findings.list_findings(session_id, run_index=1, limit=1)
    assert len(page) == 1
    assert next_cursor is not None
    assert next_cursor == "1"
    store.close()


def test_sqlite_trusted_roots_revoke_rowcount_semantics(isolate_cra_mcp_data_dir: Path) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    repo = SqliteTrustedRootsRepository(store)
    missing = "/tmp/not-registered-root"
    assert repo.revoke(missing) is False

    registered_at, existed = repo.register(missing)
    assert existed is False
    assert repo.revoke(missing) is True
    assert repo.revoke(missing) is False
    store.close()


def test_sqlite_trusted_roots_register_idempotent_returns_true(
    isolate_cra_mcp_data_dir: Path,
) -> None:
    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    repo = SqliteTrustedRootsRepository(store)
    path = "/tmp/idempotent-root"
    # register() returns (registered_at, existed) — True means row already present.
    first_at, first_existed = repo.register(path)
    second_at, second_existed = repo.register(path)
    assert first_existed is False
    assert second_existed is True
    assert second_at == first_at
    assert "+00:00" in second_at or second_at.endswith("Z")
    store.close()


def test_trusted_roots_list_entries_requires_both_path_and_registered_at(
    tmp_path: Path,
) -> None:
    path = tmp_path / "trusted_roots.json"
    path.write_text(
        json.dumps(
            [
                {"path": "/only-path"},
                {"registered_at": "2026-01-01T00:00:00+00:00"},
                {"path": "/ok", "registered_at": "2026-01-01T00:00:00+00:00"},
            ]
        ),
        encoding="utf-8",
    )
    store = TrustedRootsStore(path)
    entries = store.list_entries()
    assert len(entries) == 1
    assert entries[0].path == "/ok"
    assert entries[0].registered_at == "2026-01-01T00:00:00+00:00"
    assert entries[0].registered_at is not None


def test_trusted_roots_register_timestamp_is_timezone_aware(tmp_path: Path) -> None:
    store = TrustedRootsStore(tmp_path / "roots.json")
    repo = tmp_path / "repo"
    repo.mkdir()
    store.register(repo.resolve())
    entries = store.list_entries()
    assert len(entries) == 1
    ts = entries[0].registered_at
    assert "+00:00" in ts or ts.endswith("Z")
    assert ts is not None


# --- Scanner ---


def test_scan_workspace_root_paths_are_real_strings(tmp_path: Path) -> None:
    repo = tmp_path / "ws"
    repo.mkdir()
    (repo / "file.txt").write_text("x", encoding="utf-8")
    result = scan_workspace(repo, config=_cfg())
    assert result.facts.workspace_root == str(repo)
    assert result.facts.workspace_root_realpath == str(repo.resolve())
    assert result.facts.workspace_root is not None
    assert result.facts.workspace_root != "None"
    assert result.facts.workspace_root_realpath != "None"


def test_scan_workspace_max_depth_zero_allows_root_files(tmp_path: Path) -> None:
    """Root rel_dir depth is 0 — max_depth=0 must allow root-level files only."""
    repo = tmp_path / "shallow"
    repo.mkdir()
    (repo / "root.txt").write_text("x", encoding="utf-8")
    facts = scan_workspace(repo, config=_cfg(max_depth=0)).facts
    assert "root.txt" in facts.existing_relative_paths
    assert facts.scannable_file_count == 1


def test_walk_secrets_continue_collects_all_ignored_dirs(tmp_path: Path) -> None:
    root = tmp_path / "root"
    first = root / "node_modules"
    second = root / "vendor" / "node_modules"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    (first / ".env").write_text("a=1\n", encoding="utf-8")
    (second / ".env").write_text("b=2\n", encoding="utf-8")
    cfg = AppConfig(
        scan=ScanConfig(max_secret_enum_files=10),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env",),
    )
    inodes, paths = _walk_ignored_secret_paths_and_inodes(root, cfg, [first, second])
    assert "node_modules/.env" in paths
    assert "vendor/node_modules/.env" in paths
    assert len(paths) == 2
    assert inodes


# --- Pipeline timeout exact message ---


def test_run_scan_phase_timeout_message_exact(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, trusted_roots_store
) -> None:
    from concurrent.futures import TimeoutError as FuturesTimeout

    import cra_mcp.engine.pipeline as pipeline_mod

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("x", encoding="utf-8")
    from cra_mcp.workspace.guard import register_workspace_root

    register_workspace_root(repo, confirm=True, store=trusted_roots_store)

    fake_signal = type("Sig", (), {})()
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
        session_id=AssessmentSessionId("sess-timeout"),
        workspace_root=repo,
        trusted_roots=trusted_roots_store,
    )
    with pytest.raises(GuardError) as exc:
        run_scan_phase(ctx, config=cfg)
    assert exc.value.message == "pipeline wall timeout exceeded"


# --- Assessment service ---


def test_first_run_cached_false_replay_code_none(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]
    result = service.run_assessment(session_id)
    assert result.cached is False
    assert result.cached is not True
    assert result.replay_code is None
    assert result.replay_code != ""
    assert result.run_index == 1


def test_first_run_does_not_supersede_run_zero(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    register_workspace_root(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]

    calls: list[tuple[str, int]] = []
    real_supersede = ctx.findings.supersede_run

    def spy_supersede(sid: str, run_index: int) -> None:
        calls.append((sid, run_index))
        return real_supersede(sid, run_index)

    ctx.findings.supersede_run = spy_supersede  # type: ignore[method-assign]
    service.run_assessment(session_id)
    assert all(run != 0 for _, run in calls)


def test_lookup_cached_snapshot_fingerprint_none_misses(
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
            None,
            first.rules_pack_version,
        )
        is None
    )


# --- umask / data dir permissions ---


def test_sqlite_store_initialize_applies_umask_077(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """umask(0o077) during init — wrong umask(64) mutant changes the mask value."""
    import os

    seen: list[int] = []
    real_umask = os.umask

    def spy_umask(mask: int) -> int:
        seen.append(mask)
        return real_umask(mask)

    monkeypatch.setattr(os, "umask", spy_umask)
    data_dir = tmp_path / "umask-data"
    store = SqliteStore(data_dir)
    store.initialize()
    assert 0o077 in seen
    store.close()


# --- app_context migrate ---


def test_migrate_json_trusted_roots_uses_json_path_and_resolved_is_trusted(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    allowed = str(missing_security_repo.resolve())
    json_path = isolate_cra_mcp_data_dir / "trusted_roots.json"
    json_path.write_text(
        json.dumps([{"path": allowed, "registered_at": "2026-01-01T00:00:00+00:00"}]),
        encoding="utf-8",
    )
    sqlite_repo = MagicMock()
    sqlite_repo.is_trusted.return_value = False

    legacy_entries = (TrustedRootEntry(path=allowed, registered_at="2026-01-01T00:00:00+00:00"),)
    legacy_instance = MagicMock()
    legacy_instance.list_entries.return_value = legacy_entries

    with patch("cra_mcp.app_context.TrustedRootsStore") as legacy_cls:
        legacy_cls.return_value = legacy_instance
        _migrate_json_trusted_roots(isolate_cra_mcp_data_dir, sqlite_repo)

    legacy_cls.assert_called_once_with(json_path)
    sqlite_repo.is_trusted.assert_called_once_with(allowed)
    sqlite_repo.register.assert_called_once_with(allowed)
