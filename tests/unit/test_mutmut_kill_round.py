"""Exact-value tests aimed at remaining mutmut survivors (no ledger entries)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import mcp_types as types
import pytest
import yaml

from cra_mcp.app_context import AppContext
from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig
from cra_mcp.contracts import (
    AssessmentSessionId,
    McpFindingSeverity,
    MissingPathBasis,
)
from cra_mcp.engine.executor import _matches_pattern, execute_check
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.errors import GuardError, McpErrorCode, PackLoadError
from cra_mcp.journey import (
    MAX_BODY_LENGTH,
    JourneyHint,
    _hints_dir,
    _validate_hint,
    load_primary_hint,
)
from cra_mcp.pack.loader import _load_yaml, load_rules_pack
from cra_mcp.pack.models import CheckDefinition
from cra_mcp.services.assessment_service import AssessmentService
from cra_mcp.telemetry.emit import TelemetryEmitter, _UrllibTransport
from cra_mcp.tools.registry import TOOL_NAMES, build_handlers, list_tool_definitions
from cra_mcp.workspace import scanner as scanner_mod
from cra_mcp.workspace.guard import register_workspace_root, revoke_workspace_root
from cra_mcp.workspace.scanner import _is_secret_path, _read_file_snippet
from cra_mcp.workspace.scanner import _matches_pattern as scan_matches


def _write_pack(
    tmp_path: Path,
    *,
    checks: dict[str, dict] | None = None,
    manifest: dict | None = None,
    manifest_raw: str | None = None,
) -> Path:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    check_entries = []
    for name, body in (checks or {}).items():
        (checks_dir / name).write_text(yaml.dump(body), encoding="utf-8")
        check_entries.append({"id": body.get("id", name), "file": f"checks/{name}"})
    if manifest_raw is not None:
        (pack_root / "manifest.yaml").write_text(manifest_raw, encoding="utf-8")
    else:
        payload = manifest or {
            "pack_version": "2099.01.0",
            "schema_version": 1,
            "checks": check_entries,
        }
        (pack_root / "manifest.yaml").write_text(yaml.dump(payload), encoding="utf-8")
    return root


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


# --- pack loader: exact messages, encoding, defaults, boundaries ---


def test_load_yaml_encoding_is_lowercase_utf8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ok.yaml"
    path.write_text("a: 1\n", encoding="utf-8")
    seen: dict[str, object] = {}

    real_read = Path.read_text

    def spy_read(self, *args, **kwargs):
        if self == path:
            seen["encoding"] = kwargs.get("encoding", args[0] if args else "MISSING")
        return real_read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", spy_read)
    assert _load_yaml(path) == {"a": 1}
    assert seen["encoding"] == "utf-8"


def test_invalid_yaml_message_exact(tmp_path: Path) -> None:
    root = _write_pack(tmp_path, manifest_raw=":\n  - bad")
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.code == McpErrorCode.MCP_PACK_INVALID
    assert exc.value.message == "invalid YAML"


def test_check_id_required_message_exact(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "comp.yaml": {
                "id": "parent.comp",
                "severity": "info",
                "summary": "Parent",
                "kind": "composite",
                "params": {
                    "operator": "and",
                    "children": [
                        {
                            "id": "",
                            "severity": "info",
                            "summary": "Empty id",
                            "kind": "file_exists",
                            "params": {"relative_path": "A.md"},
                        }
                    ],
                },
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "check id required"


def test_duplicate_check_id_message_exact(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "a.yaml": {
                "id": "dup.id",
                "severity": "info",
                "summary": "First",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            },
            "b.yaml": {
                "id": "dup.id",
                "severity": "info",
                "summary": "Second",
                "kind": "file_exists",
                "params": {"relative_path": "B.md"},
            },
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "duplicate check id dup.id"


def test_unknown_kind_message_exact(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "bad.yaml": {
                "id": "bad.kind",
                "severity": "info",
                "summary": "Bad kind",
                "kind": "not_a_kind",
                "params": {},
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "unknown kind for bad.kind"


def test_default_severity_is_lowercase_info(tmp_path: Path) -> None:
    """Missing severity must default to exact 'info' (not INFO / XXinfoXX / None)."""
    root = _write_pack(
        tmp_path,
        checks={
            "sev.yaml": {
                "id": "sev.default",
                # no severity key
                "summary": "Default severity",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        },
    )
    pack = load_rules_pack(root)
    check = pack.get_check("sev.default")
    assert check is not None
    assert check.severity == McpFindingSeverity.info
    assert check.severity.value == "info"


def test_invalid_severity_includes_check_id(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "bad.yaml": {
                "id": "bad.sev",
                "severity": "extreme",
                "summary": "Bad severity",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "invalid severity for check bad.sev"


def test_composite_children_messages_exact(tmp_path: Path) -> None:
    root = _write_pack(
        tmp_path,
        checks={
            "comp.yaml": {
                "id": "bad.comp",
                "severity": "info",
                "summary": "No children",
                "kind": "composite",
                "params": {"operator": "and"},
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "composite children required"

    root2 = tmp_path / "c2"
    pack_root = root2 / "rules_pack" / "checks"
    pack_root.mkdir(parents=True)
    (pack_root / "comp.yaml").write_text(
        yaml.dump(
            {
                "id": "bad.child",
                "severity": "info",
                "summary": "Bad child",
                "kind": "composite",
                "params": {"operator": "and", "children": ["not-map"]},
            }
        ),
        encoding="utf-8",
    )
    (root2 / "rules_pack" / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "bad.child", "file": "checks/comp.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root2)
    assert exc.value.message == "composite child must be mapping"


def test_composite_max_children_boundary_is_strict_gt(tmp_path: Path, monkeypatch) -> None:
    import cra_mcp.pack.loader as loader_mod

    monkeypatch.setattr(
        loader_mod,
        "_app_config",
        lambda: AppConfig(
            scan=ScanConfig(),
            pack=PackConfig(composite_max_children=2),
            telemetry=TelemetryConfig(),
        ),
    )
    children = [
        {
            "id": f"c{i}",
            "severity": "info",
            "summary": f"Child {i}",
            "kind": "file_exists",
            "params": {"relative_path": f"{i}.md"},
        }
        for i in range(2)
    ]
    root_ok = _write_pack(
        tmp_path / "ok",
        checks={
            "comp.yaml": {
                "id": "at.limit",
                "severity": "info",
                "summary": "At limit",
                "kind": "composite",
                "params": {"operator": "and", "children": children},
            }
        },
    )
    assert load_rules_pack(root_ok).get_check("at.limit") is not None

    root_over = _write_pack(
        tmp_path / "over",
        checks={
            "comp.yaml": {
                "id": "over.limit",
                "severity": "info",
                "summary": "Over",
                "kind": "composite",
                "params": {
                    "operator": "and",
                    "children": children
                    + [
                        {
                            "id": "c2",
                            "severity": "info",
                            "summary": "Extra",
                            "kind": "file_exists",
                            "params": {"relative_path": "2.md"},
                        }
                    ],
                },
            }
        },
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root_over)
    assert exc.value.message == "composite children exceed 2"


def test_composite_depth_boundary_is_strict_gt(tmp_path: Path, monkeypatch) -> None:
    import cra_mcp.pack.loader as loader_mod

    monkeypatch.setattr(
        loader_mod,
        "_app_config",
        lambda: AppConfig(
            scan=ScanConfig(),
            pack=PackConfig(composite_max_depth=1),
            telemetry=TelemetryConfig(),
        ),
    )
    # depth starts at 1 for top-level; child composite is depth 2 → exceeds when max is 1
    root = _write_pack(
        tmp_path,
        checks={
            "deep.yaml": {
                "id": "deep",
                "severity": "info",
                "summary": "Deep",
                "kind": "composite",
                "params": {
                    "operator": "and",
                    "children": [
                        {
                            "id": "mid",
                            "severity": "info",
                            "summary": "Mid",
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
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "composite depth exceeds 1"


def test_manifest_messages_exact(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "manifest.yaml missing"

    (pack_root / "manifest.yaml").write_text(yaml.dump(["x"]), encoding="utf-8")
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "manifest must be a mapping"

    (pack_root / "manifest.yaml").write_text(
        yaml.dump({"schema_version": 1, "checks": [{"id": "x"}]}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "pack_version required"

    (pack_root / "manifest.yaml").write_text(
        yaml.dump({"pack_version": "1", "checks": [{"id": "x"}]}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "schema_version required"

    (pack_root / "manifest.yaml").write_text(
        yaml.dump({"pack_version": "1", "schema_version": 1, "checks": []}), encoding="utf-8"
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "checks list required"


def test_manifest_check_id_and_file_messages_exact(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "1",
                "schema_version": 1,
                "checks": [{"file": "checks/x.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "manifest check id required"

    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "1",
                "schema_version": 1,
                "checks": [{"id": "x", "file": 123}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackLoadError) as exc:
        load_rules_pack(root)
    assert exc.value.message == "check file must be string"


def test_check_file_setdefault_id_key_is_lowercase_id(tmp_path: Path) -> None:
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    checks_dir = pack_root / "checks"
    checks_dir.mkdir(parents=True)
    (checks_dir / "orphan.yaml").write_text(
        yaml.dump(
            {
                "severity": "info",
                "summary": "Inherited id",
                "kind": "file_exists",
                "params": {"relative_path": "A.md"},
            }
        ),
        encoding="utf-8",
    )
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "2099.01.0",
                "schema_version": 1,
                "checks": [{"id": "from.manifest", "file": "checks/orphan.yaml"}],
            }
        ),
        encoding="utf-8",
    )
    pack = load_rules_pack(root)
    assert pack.get_check("from.manifest") is not None
    assert pack.get_check("from.manifest").id == "from.manifest"


def test_or_vs_and_empty_check_id_in_manifest(tmp_path: Path) -> None:
    """Empty-string id is a str — `or not check_id` must reject it (`and` would not)."""
    root = tmp_path / "content"
    pack_root = root / "rules_pack"
    pack_root.mkdir(parents=True)
    (pack_root / "manifest.yaml").write_text(
        yaml.dump(
            {
                "pack_version": "1",
                "schema_version": 1,
                "checks": [
                    {
                        "id": "",
                        "severity": "info",
                        "summary": "x",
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
    assert exc.value.message == "manifest check id required"


# --- tools registry: handlers must call through with (ctx, args) ---


def test_build_handlers_invoke_underlying_tools_with_ctx_and_args(
    isolate_cra_mcp_data_dir,
) -> None:
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    args = {"probe": True}

    from cra_mcp.tools import pack_tools as pack_tools_mod

    with (
        patch(
            "cra_mcp.tools.registry.trust_tools.register_workspace_root", return_value={"ok": 1}
        ) as reg,
        patch(
            "cra_mcp.tools.registry.trust_tools.revoke_workspace_root", return_value={"ok": 2}
        ) as rev,
        patch(
            "cra_mcp.tools.registry.trust_tools.list_trusted_roots", return_value={"ok": 3}
        ) as lst,
        patch(
            "cra_mcp.tools.registry.session_tools.start_session", return_value={"ok": 4}
        ) as start,
        patch(
            "cra_mcp.tools.registry.assessment_tools.run_assessment", return_value={"ok": 5}
        ) as run,
        patch("cra_mcp.tools.registry.session_tools.get_session", return_value={"ok": 6}) as get_s,
        patch(
            "cra_mcp.tools.registry.assessment_tools.list_findings", return_value={"ok": 7}
        ) as list_f,
        patch(
            "cra_mcp.tools.registry.assessment_tools.get_finding", return_value={"ok": 8}
        ) as get_f,
        patch(
            "cra_mcp.tools.registry.assessment_tools.dismiss_finding", return_value={"ok": 9}
        ) as dis,
        patch(
            "cra_mcp.tools.registry.assessment_tools.get_journey_hints", return_value={"ok": 10}
        ) as hints,
    ):
        # Rebuild after patches so lambdas close over mocked callables.
        handlers = build_handlers(ctx)
        assert list(handlers) == TOOL_NAMES
        assert handlers["cra_mcp_register_workspace_root"](args) == {"ok": 1}
        assert handlers["cra_mcp_revoke_workspace_root"](args) == {"ok": 2}
        assert handlers["cra_mcp_list_trusted_roots"](args) == {"ok": 3}
        assert handlers["cra_mcp_start_session"](args) == {"ok": 4}
        assert handlers["cra_mcp_run_assessment"](args) == {"ok": 5}
        assert handlers["cra_mcp_get_session"](args) == {"ok": 6}
        assert handlers["cra_mcp_list_findings"](args) == {"ok": 7}
        assert handlers["cra_mcp_get_finding"](args) == {"ok": 8}
        assert handlers["cra_mcp_dismiss_finding"](args) == {"ok": 9}
        assert handlers["cra_mcp_get_journey_hints"](args) == {"ok": 10}
        assert handlers["cra_mcp_list_rules_pack"] is pack_tools_mod.list_rules_pack

        reg.assert_called_once_with(ctx, args)
        rev.assert_called_once_with(ctx, args)
        lst.assert_called_once_with(ctx, args)
        start.assert_called_once_with(ctx, args)
        run.assert_called_once_with(ctx, args)
        get_s.assert_called_once_with(ctx, args)
        list_f.assert_called_once_with(ctx, args)
        get_f.assert_called_once_with(ctx, args)
        dis.assert_called_once_with(ctx, args)
        hints.assert_called_once_with(ctx, args)


def test_list_tool_definitions_exact_names_and_schema() -> None:
    tools = list_tool_definitions()
    assert [t.name for t in tools] == TOOL_NAMES
    for tool, name in zip(tools, TOOL_NAMES, strict=True):
        assert tool.description == f"CRA MCP tool {name}"
        assert tool.input_schema == {"type": "object"}


# --- telemetry: POST method attr, Content-Type key case, utf-8 encode, log fmt ---


def test_urllib_transport_explicit_post_and_content_type_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=None):
        captured["req"] = req
        captured["timeout"] = timeout
        return _Resp()

    monkeypatch.setattr("cra_mcp.telemetry.emit.urllib.request.urlopen", fake_urlopen)

    real_request = __import__("urllib.request", fromlist=["Request"]).Request

    def spy_request(*args, **kwargs):
        captured["request_kwargs"] = dict(kwargs)
        return real_request(*args, **kwargs)

    monkeypatch.setattr("cra_mcp.telemetry.emit.urllib.request.Request", spy_request)
    _UrllibTransport().post("https://example.com/v1", b'{"e":1}', timeout=2)
    assert captured["request_kwargs"]["method"] == "POST"
    assert captured["request_kwargs"]["headers"] == {"Content-Type": "application/json"}
    req = captured["req"]
    assert req.method == "POST"
    assert req.get_method() == "POST"


def test_emit_encodes_payload_with_lowercase_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = MagicMock()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="11111111-1111-1111-1111-111111111111",
        emit_urls=("https://example.com/v1",),
        transport=transport,
    )
    seen: dict[str, object] = {}

    class _TrackingStr(str):
        def encode(self, encoding="utf-8", errors="strict"):  # type: ignore[override]
            seen["encoding"] = encoding
            return super().encode(encoding, errors)

    real_dumps = json.dumps

    def spy_dumps(obj, *args, **kwargs):
        return _TrackingStr(real_dumps(obj, *args, **kwargs))

    monkeypatch.setattr("cra_mcp.telemetry.emit.json.dumps", spy_dumps)
    emitter.emit("server_started")
    assert transport.post.called
    assert seen["encoding"] == "utf-8"
    raw = transport.post.call_args.args[1]
    assert isinstance(raw, bytes)
    payload = json.loads(raw.decode("utf-8"))
    assert set(payload) == {"event", "version", "installation_id"}
    assert payload["event"] == "server_started"
    assert payload["installation_id"] == "11111111-1111-1111-1111-111111111111"


def test_emit_rejected_event_logs_exact_debug_format(caplog: pytest.LogCaptureFixture) -> None:
    transport = MagicMock()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="11111111-1111-1111-1111-111111111111",
        emit_urls=("https://example.com/v1",),
        transport=transport,
    )
    with caplog.at_level(logging.DEBUG, logger="cra_mcp.telemetry.emit"):
        emitter.emit("not_an_allowed_event")
    assert transport.post.call_count == 0
    assert any(
        r.message == "telemetry payload rejected: not_an_allowed_event" for r in caplog.records
    )


def test_emit_success_logs_exact_debug_format(caplog: pytest.LogCaptureFixture) -> None:
    transport = MagicMock()
    emitter = TelemetryEmitter(
        TelemetryConfig(enabled=True),
        installation_id="11111111-1111-1111-1111-111111111111",
        emit_urls=("https://example.com/v1",),
        transport=transport,
    )
    with caplog.at_level(logging.DEBUG, logger="cra_mcp.telemetry.emit"):
        emitter.emit("server_started")
    assert any(
        r.message == "telemetry emitted server_started to example.com" for r in caplog.records
    )


# --- server: name, TextContent type kwarg, unknown envelope, stdio/main wiring ---


@pytest.mark.asyncio
async def test_create_server_name_and_textcontent_type_kwarg(isolate_cra_mcp_data_dir) -> None:
    from cra_mcp.server import create_server

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    try:
        with patch("cra_mcp.server.types.TextContent", wraps=types.TextContent) as tc:
            server = create_server(ctx)
            assert server.name == "cra-mcp"
            call_entry = server._request_handlers["tools/call"]
            params = types.CallToolRequestParams(name="nope_tool", arguments=None)
            result = await call_entry.handler(None, params)
        tc.assert_called()
        kwargs = tc.call_args.kwargs
        assert kwargs.get("type") == "text"
        assert "text" in kwargs
        payload = json.loads(result.content[0].text)
        assert payload == {
            "error": {"code": "MCP_PACK_INVALID", "message": "unknown tool nope_tool"}
        }
    finally:
        ctx.close()


@pytest.mark.asyncio
async def test_create_server_passes_ctx_into_build_handlers(isolate_cra_mcp_data_dir) -> None:
    from cra_mcp.server import create_server

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    try:
        with patch("cra_mcp.server.build_handlers", wraps=build_handlers) as bh:
            server = create_server(ctx)
            bh.assert_called_once_with(ctx)
            assert server.name == "cra-mcp"
    finally:
        ctx.close()


@pytest.mark.asyncio
async def test_run_stdio_passes_both_streams() -> None:
    from cra_mcp.server import run_stdio

    ctx = MagicMock()
    fake_server = MagicMock()
    fake_server.create_initialization_options.return_value = {"init": True}
    read_stream, write_stream = MagicMock(name="read"), MagicMock(name="write")

    class _Stdio:
        async def __aenter__(self):
            return (read_stream, write_stream)

        async def __aexit__(self, *args):
            return None

    async def fake_run(r, w, init):
        assert r is read_stream
        assert w is write_stream
        assert init == {"init": True}

    fake_server.run = fake_run

    with (
        patch("cra_mcp.server.create_server", return_value=fake_server) as create,
        patch("cra_mcp.server.stdio_server", return_value=_Stdio()),
    ):
        await run_stdio(ctx)
    create.assert_called_once_with(ctx)


def test_main_runs_run_stdio_coroutine() -> None:
    from cra_mcp.server import main

    ctx = MagicMock()
    calls: list[object] = []

    def fake_run_stdio(c):
        calls.append(c)
        return "CORO_SENTINEL"

    with (
        patch("cra_mcp.server.AppContext.open", return_value=ctx),
        patch("cra_mcp.server.asyncio.run") as run_async,
        patch("cra_mcp.server.run_stdio", new=fake_run_stdio),
    ):
        main()
    assert calls == [ctx]
    run_async.assert_called_once_with("CORO_SENTINEL")
    ctx.emitter.emit.assert_called_once_with("server_started")
    ctx.close.assert_called_once_with()


# --- journey: reset cache, exact YAML fields, encoding, body boundary ---


def test_hints_dir_resets_and_uses_exact_subdir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cra_mcp.journey as journey_mod

    hints = tmp_path / "journey_hints"
    hints.mkdir()
    monkeypatch.setattr(journey_mod, "_HINTS_DIR", None)
    monkeypatch.setattr(journey_mod, "content_root", lambda: tmp_path)
    assert _hints_dir() == hints
    assert journey_mod._HINTS_DIR == hints
    # second call returns cached path (must not require re-set when already set)
    assert _hints_dir() == hints


def test_validate_hint_allows_exactly_max_body_length() -> None:
    hint = JourneyHint(
        id="test",
        kind="informational",
        title="T",
        body="x" * MAX_BODY_LENGTH,
        learn_more_url="https://example.com",
        presentation="verbatim_preferred",
        locale="en",
    )
    _validate_hint(hint)  # must not raise at equality (kills >= mutant)


def test_load_primary_hint_encoding_and_exact_yaml_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import cra_mcp.journey as journey_mod

    monkeypatch.setattr(journey_mod, "_HINTS_DIR", None)
    hint_path = (
        Path(__file__).resolve().parents[2]
        / "content"
        / "journey_hints"
        / "early_vs_formal_compliance.yaml"
    )
    raw = yaml.safe_load(hint_path.read_text(encoding="utf-8"))
    seen: dict[str, object] = {}
    real_read = Path.read_text

    def spy_read(self, *args, **kwargs):
        if self.name == "early_vs_formal_compliance.yaml":
            seen["encoding"] = kwargs.get("encoding", args[0] if args else "MISSING")
        return real_read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", spy_read)
    hint = load_primary_hint()
    assert seen["encoding"] == "utf-8"
    assert hint.id == raw["id"]
    assert hint.kind == raw["kind"]
    assert hint.title == raw["title"]
    assert hint.title is not None
    assert hint.body == raw["body"]
    assert hint.learn_more_url == raw["learn_more_url"]
    assert hint.presentation == raw["presentation"]
    assert hint.locale == raw["locale"]


# --- workspace: O_NOFOLLOW flags, decode utf-8, case_sensitive=True ---


def test_read_file_snippet_decode_encoding_kwarg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "f.txt"
    path.write_text("hi", encoding="utf-8")
    monkeypatch.setattr(scanner_mod, "_O_RDONLY", 0)
    monkeypatch.setattr(scanner_mod, "_O_NOFOLLOW", 0)
    monkeypatch.setattr(scanner_mod.os, "open", lambda *a, **k: 7)
    monkeypatch.setattr(scanner_mod.os, "close", lambda fd: None)
    seen: dict[str, object] = {}

    class _TrackingBytes(bytes):
        def decode(self, encoding="utf-8", errors="strict"):  # type: ignore[override]
            seen["encoding"] = encoding
            seen["errors"] = errors
            return super().decode(encoding, errors)

    monkeypatch.setattr(scanner_mod.os, "read", lambda fd, n: _TrackingBytes(b"hi"))
    assert _read_file_snippet(path, max_bytes=8) == "hi"
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "ignore"


def test_read_file_snippet_requires_o_nofollow_bit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "f.txt"
    path.write_text("x", encoding="utf-8")
    monkeypatch.setattr(scanner_mod, "_O_RDONLY", 0o1)
    monkeypatch.setattr(scanner_mod, "_O_NOFOLLOW", 0o2)
    opened: dict[str, int] = {}

    def fake_open(p, flags, *a, **k):
        opened["flags"] = flags
        return 3

    monkeypatch.setattr(scanner_mod.os, "open", fake_open)
    monkeypatch.setattr(scanner_mod.os, "read", lambda fd, n: b"x")
    monkeypatch.setattr(scanner_mod.os, "close", lambda fd: None)
    _read_file_snippet(path, max_bytes=4)
    assert opened["flags"] == 0o1 | 0o2


def test_secret_and_scan_match_pass_case_sensitive_true(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict] = []

    class FakePath:
        def __init__(self, value: str):
            self.value = value

        def match(self, pattern, case_sensitive=None):
            calls.append({"pattern": pattern, "case_sensitive": case_sensitive})
            return False

    monkeypatch.setattr(scanner_mod, "PurePosixPath", FakePath)
    cfg = AppConfig(
        scan=ScanConfig(),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.ENV",),
    )
    _is_secret_path("foo/.ENV", cfg)
    assert any(c["case_sensitive"] is True for c in calls)

    calls.clear()
    scan_matches("README.MD", "readme.md")
    assert calls and calls[0]["case_sensitive"] is True


def test_is_secret_path_core_strip_uses_star(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = AppConfig(
        scan=ScanConfig(),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env",),
    )

    class NeverMatch:
        def __init__(self, value: str):
            self.value = value

        def match(self, pattern, case_sensitive=True):
            return False

    monkeypatch.setattr(scanner_mod, "PurePosixPath", NeverMatch)
    assert _is_secret_path("config/.env", cfg) is True
    assert _is_secret_path("config/other", cfg) is False


# --- guard exact messages ---


def test_register_confirm_message_exact(tmp_path: Path, trusted_roots_store) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(GuardError) as exc:
        register_workspace_root(repo, confirm=False, store=trusted_roots_store)
    assert exc.value.code == McpErrorCode.MCP_CONFIRM_REQUIRED
    assert exc.value.message == "confirm=true required for registration"


def test_register_and_revoke_typeerror_messages_exact(tmp_path: Path) -> None:
    class _RO:
        def is_trusted(self, resolved_path):
            return False

    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(TypeError) as exc:
        register_workspace_root(repo, confirm=True, store=_RO())
    assert str(exc.value) == "register_workspace_root requires TrustedRootsStore for writes"
    with pytest.raises(TypeError) as exc:
        revoke_workspace_root(repo, store=_RO())
    assert str(exc.value) == "revoke_workspace_root requires TrustedRootsStore for writes"


# --- executor: exact errors, case_sensitive, rules_pack_version, operators ---


def test_executor_file_exists_errors_and_version_exact() -> None:
    with pytest.raises(ValueError) as exc:
        execute_check(
            _check(kind="file_exists", params={}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="pack-v",
        )
    assert str(exc.value) == "file_exists check requires relative_path"

    finding = execute_check(
        _check(kind="file_exists", params={"relative_path": "MISSING.md"}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="pack-v",
    )
    assert finding is not None
    assert finding.rules_pack_version == "pack-v"
    assert isinstance(finding.basis, MissingPathBasis)
    assert finding.basis.relative_path == "MISSING.md"


def test_executor_path_pattern_errors_exact() -> None:
    with pytest.raises(ValueError) as exc:
        execute_check(
            _check(kind="path_pattern", params={}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )
    assert str(exc.value) == "path_pattern check requires pattern"
    with pytest.raises(ValueError) as exc:
        execute_check(
            _check(kind="path_pattern", params={"pattern": "**/.env", "expect": "maybe"}),
            _facts(),
            session_id=AssessmentSessionId("s"),
            rules_pack_version="t",
        )
    assert str(exc.value) == "path_pattern expect must be 'absent' or 'present'"


def test_executor_matches_pattern_passes_case_sensitive_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import cra_mcp.engine.executor as ex

    calls: list[object] = []

    class FakePath:
        def __init__(self, value: str):
            self.value = value
            self.name = value.rsplit("/", 1)[-1]

        def match(self, pattern, case_sensitive=None):
            calls.append(case_sensitive)
            return False

    monkeypatch.setattr(ex, "PurePosixPath", FakePath)
    assert _matches_pattern("a/B", "**/b") is False
    assert True in calls


def test_manifest_operator_all_vs_any_branches() -> None:
    # operator all: missing one → finding on that spec
    finding_all = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["README.md", "GONE.md"], "operator": "all"},
        ),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding_all is not None
    assert finding_all.basis.relative_path == "GONE.md"

    # operator any: at least one hit → no finding
    finding_any = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["README.md", "GONE.md"], "operator": "any"},
        ),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding_any is None

    # operator any with none → finding
    finding_none = execute_check(
        _check(
            kind="manifest_signal",
            params={"files": ["GONE.md", "ALSO.md"], "operator": "any"},
        ),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert finding_none is not None
    assert finding_none.basis.relative_path == "GONE.md"


def test_composite_operator_and_vs_or() -> None:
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
    # and: only one child fires → composite not triggered
    and_finding = execute_check(
        _check(kind="composite", params={"operator": "and", "children": children}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert and_finding is None

    # or: one child fires → composite triggered
    or_finding = execute_check(
        _check(kind="composite", params={"operator": "or", "children": children}),
        _facts(),
        session_id=AssessmentSessionId("s"),
        rules_pack_version="t",
    )
    assert or_finding is not None
    assert or_finding.check_id == "demo.check"


# --- store SQL exact strings + pipeline UTC / config / run_index ---


def test_session_repository_sql_casing_exact(isolate_cra_mcp_data_dir) -> None:
    from cra_mcp.store.session_repository import SessionRepository
    from cra_mcp.store.sqlite_store import SqliteStore

    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    repo = SessionRepository(store)
    sqls: list[str] = []
    real_conn = store.connection

    class _ConnProxy:
        def __init__(self, conn):
            self._conn = conn

        def execute(self, sql, params=None):
            sqls.append(sql if isinstance(sql, str) else str(sql))
            if params is None:
                return self._conn.execute(sql)
            return self._conn.execute(sql, params)

        def commit(self):
            return self._conn.commit()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self._conn.__exit__(*args)

    class _Ctx:
        def __enter__(self):
            return _ConnProxy(real_conn().__enter__())

        def __exit__(self, *args):
            return False

    # Patch connection context to capture SQL while still executing.
    original = store.connection

    def wrapped():
        ctx = original()
        conn = ctx.__enter__()

        class _Wrap:
            def __enter__(self_inner):
                return _ConnProxy(conn)

            def __exit__(self_inner, *a):
                return ctx.__exit__(*a)

        return _Wrap()

    store.connection = wrapped  # type: ignore[method-assign]
    record = repo.create_session("/tmp/ws", "2099.01.0")
    assert record.identity.workspace_root == "/tmp/ws"
    assert any("INSERT INTO assessment_sessions" in s for s in sqls)
    sid = record.identity.id.value
    assert repo.get_session(sid) is not None
    assert any(s == "SELECT * FROM assessment_sessions WHERE session_id = ?" for s in sqls)
    assert repo.get_latest_run_index(sid) == 0
    assert any(
        s
        == "SELECT MAX(run_index) AS max_run FROM assessment_session_snapshots WHERE session_id = ?"
        for s in sqls
    )


def test_complete_pipeline_uses_utc_and_run_index(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import datetime

    import cra_mcp.engine.pipeline as pipeline_mod
    from cra_mcp.engine.facts import WorkspaceFacts
    from cra_mcp.engine.pipeline import (
        PipelineContext,
        ScanPhaseResult,
        complete_pipeline_from_scan,
    )
    from cra_mcp.pack.models import RulesPack
    from cra_mcp.pack.scan_policy import ScanPolicy
    from cra_mcp.workspace.scanner import ScanResult

    tz_args: list[object] = []
    real_now = datetime.now

    def spy_now(*, tz=None):
        tz_args.append(tz)
        return real_now(tz=tz)

    monkeypatch.setattr(pipeline_mod, "datetime", type(pipeline_mod.datetime))

    # Patch datetime.now on the module's datetime class carefully
    class _DT:
        UTC = pipeline_mod.UTC

        @staticmethod
        def now(tz=None):
            tz_args.append(tz)
            return real_now(tz=tz if tz is not None else pipeline_mod.UTC)

    monkeypatch.setattr(pipeline_mod, "datetime", _DT)

    pack = RulesPack(pack_version="2099.01.0", schema_version=1, checks=())
    facts = WorkspaceFacts(
        workspace_root="/demo",
        workspace_root_realpath="/demo",
        existing_relative_paths=frozenset(),
        path_pattern_hits={},
        text_signal_hits={},
        scannable_file_count=0,
    )
    phase = ScanPhaseResult(
        validated_root=Path("/demo"),
        pack=pack,
        policy=ScanPolicy(version="1", ignore_globs=()),
        scan=ScanResult(facts=facts),
        fingerprint="fp",
    )
    ctx = PipelineContext(
        session_id=AssessmentSessionId("11111111-1111-1111-1111-111111111111"),
        workspace_root=Path("/demo"),
        run_index=1,
    )
    result = complete_pipeline_from_scan(ctx, phase, run_index=7)
    assert result.snapshot.run_index == 7
    assert all(tz is pipeline_mod.UTC for tz in tz_args)
    assert result.snapshot.identity.started_at.tzinfo is not None
    assert result.snapshot.completed_at.tzinfo is not None


def test_run_pipeline_forwards_config_kwarg(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cra_mcp.engine.pipeline as pipeline_mod
    from cra_mcp.engine.pipeline import PipelineContext, PipelineSession, run_pipeline

    seen: dict[str, object] = {}

    def fake_scan(ctx, *, config=None):
        seen["config"] = config
        pack = MagicMock()
        pack.pack_version = "2099.01.0"
        phase = MagicMock()
        phase.pack = pack
        phase.validated_root = tmp_path
        phase.fingerprint = "fp"
        phase.scan.facts = _facts(existing_relative_paths=frozenset())
        return phase

    def fake_complete(ctx, phase, *, run_index=None):
        from cra_mcp.contracts import (
            AssessmentResult,
            AssessmentSessionIdentity,
            AssessmentSessionSnapshot,
            SessionSummary,
        )

        identity = AssessmentSessionIdentity(
            id=ctx.session_id,
            workspace_root=str(tmp_path),
            rules_pack_version="2099.01.0",
            started_at=__import__("datetime").datetime.now(tz=__import__("datetime").UTC),
        )
        snap = AssessmentSessionSnapshot(
            identity=identity,
            completed_at=identity.started_at,
            facts_fingerprint="fp",
            summary=SessionSummary(total_findings=0, by_severity={}),
            run_index=ctx.run_index,
        )
        return AssessmentResult(snapshot=snap, findings=())

    monkeypatch.setattr(pipeline_mod, "run_scan_phase", fake_scan)
    monkeypatch.setattr(pipeline_mod, "complete_pipeline_from_scan", fake_complete)
    session = PipelineSession(
        context=PipelineContext(
            session_id=AssessmentSessionId("11111111-1111-1111-1111-111111111111"),
            workspace_root=tmp_path,
        )
    )
    run_pipeline(session)
    assert seen["config"] is not None
    assert isinstance(seen["config"], AppConfig)


def test_walk_secret_enum_visited_starts_at_zero(tmp_path: Path) -> None:
    """visited=0 so the first file counts as 1; visited=1 mutant trips budget=1 early."""
    from cra_mcp.workspace.scanner import _walk_ignored_secret_paths_and_inodes

    root = tmp_path / "root"
    ignored = root / "node_modules"
    ignored.mkdir(parents=True)
    (ignored / ".env").write_text("x=1\n", encoding="utf-8")
    cfg = AppConfig(
        scan=ScanConfig(max_secret_enum_files=1),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env", ".env"),
    )
    inodes, paths = _walk_ignored_secret_paths_and_inodes(root, cfg, [ignored])
    assert "node_modules/.env" in paths
    assert inodes


def test_collect_secret_inodes_and_not_or(tmp_path: Path) -> None:
    """Same rel path that is not secret must not record inode via `or` mutant."""
    from cra_mcp.workspace.scanner import _collect_secret_inodes, _ScannableFile

    root = tmp_path / "root"
    root.mkdir()
    readme = root / "README.md"
    readme.write_text("ok", encoding="utf-8")
    files = [
        _ScannableFile(rel="README.md", entry_path=readme, safe_path=readme),
    ]
    cfg = AppConfig(
        scan=ScanConfig(),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
        secret_path_globs=("**/.env",),
    )
    inodes = _collect_secret_inodes(root, files, cfg)
    assert readme.stat().st_ino not in inodes


def test_demo_stub_facts_exact_fields(capsys, mcp_content_root) -> None:
    from cra_mcp.tools import demo_stub

    captured: dict = {}
    real = WorkspaceFacts

    def _capture(*args, **kwargs):
        captured.update(kwargs)
        if args:
            # positional unused
            pass
        return real(**kwargs)

    with patch("cra_mcp.tools.demo_stub.WorkspaceFacts", side_effect=_capture):
        demo_stub.main()
    assert captured == {
        "workspace_root": "/demo/workspace",
        "workspace_root_realpath": "/demo/workspace",
        "existing_relative_paths": frozenset({"README.md"}),
        "path_pattern_hits": {},
        "text_signal_hits": {},
        "scannable_file_count": 1,
    }
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["check_id"] == "cra.contact.security_md"
    assert payload[0]["basis"]["relative_path"] == "SECURITY.md"


def test_execute_checks_stub_default_session_and_run_index(mcp_content_root) -> None:
    import inspect

    from cra_mcp.engine.executor import execute_checks_stub

    pack = load_rules_pack(mcp_content_root)
    assert inspect.signature(execute_checks_stub).parameters["run_index"].default == 1
    findings = execute_checks_stub(
        pack,
        _facts(existing_relative_paths=frozenset()),
        check_ids=["cra.contact.security_md"],
    )
    assert findings
    assert all(f.run_index == 1 for f in findings)
    assert all(isinstance(f.session_id, AssessmentSessionId) for f in findings)


def test_run_pipeline_for_workspace_creates_session_with_run_index_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import cra_mcp.engine.pipeline as pipeline_mod
    from cra_mcp.engine.pipeline import run_pipeline_for_workspace

    seen: dict[str, object] = {}

    def fake_run(session):
        seen["session_id"] = session.context.session_id
        seen["run_index"] = session.context.run_index
        seen["workspace"] = session.context.workspace_root
        from datetime import UTC, datetime

        from cra_mcp.contracts import (
            AssessmentResult,
            AssessmentSessionIdentity,
            AssessmentSessionSnapshot,
            SessionSummary,
        )

        identity = AssessmentSessionIdentity(
            id=session.context.session_id,
            workspace_root=str(tmp_path),
            rules_pack_version="2099.01.0",
            started_at=datetime.now(tz=UTC),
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
    result = run_pipeline_for_workspace(tmp_path)
    assert isinstance(seen["session_id"], AssessmentSessionId)
    assert seen["run_index"] == 1
    assert seen["workspace"] == tmp_path
    assert result.snapshot.run_index == 1


def test_trusted_roots_write_encoding_utf8(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from cra_mcp.store.trusted_roots import TrustedRootsStore

    path = tmp_path / "trusted_roots.json"
    store = TrustedRootsStore(path)
    seen: dict[str, object] = {}
    real_write = Path.write_text

    def spy_write(self, data, *args, **kwargs):
        if self == path:
            seen["encoding"] = kwargs.get("encoding", args[1] if len(args) > 1 else "MISSING")
            seen["indent_payload"] = data
        return real_write(self, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", spy_write)
    store.register(tmp_path / "repo")
    assert seen["encoding"] == "utf-8"
    assert '"path"' in seen["indent_payload"]


def test_sqlite_store_close_only_when_open(isolate_cra_mcp_data_dir) -> None:
    from cra_mcp.store.sqlite_store import SqliteStore

    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    assert store._connection is not None
    store.close()
    assert store._connection is None
    store.close()  # idempotent when already None
    assert store._connection is None


def test_list_findings_sql_uses_lowercase_aliases(isolate_cra_mcp_data_dir) -> None:
    from cra_mcp.store.finding_repository import FindingRepository
    from cra_mcp.store.sqlite_store import SqliteStore

    store = SqliteStore(isolate_cra_mcp_data_dir)
    store.initialize()
    repo = FindingRepository(store)
    sqls: list[str] = []
    original = store.connection

    def wrapped():
        ctx = original()
        conn = ctx.__enter__()

        class _Proxy:
            def execute(self, sql, params=None):
                sqls.append(sql if isinstance(sql, str) else str(sql))
                return conn.execute(sql, params) if params is not None else conn.execute(sql)

            def commit(self):
                return conn.commit()

        class _Wrap:
            def __enter__(self):
                return _Proxy()

            def __exit__(self, *a):
                return ctx.__exit__(*a)

        return _Wrap()

    store.connection = wrapped  # type: ignore[method-assign]
    repo.list_findings("sess", run_index=1)
    joined = "\n".join(sqls)
    assert "f.session_id = ?" in joined
    assert "f.run_index = ?" in joined
    assert "F.SESSION_ID" not in joined


def test_apply_cached_snapshot_skips_supersede_when_previous_run_zero(
    isolate_cra_mcp_data_dir, missing_security_repo
) -> None:
    """previous_run > 0 (not >=): first cache apply must not call supersede_run(0)."""
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    repo_path = str(missing_security_repo.resolve())
    from cra_mcp.tools.trust_tools import register_workspace_root as tool_register

    tool_register(ctx, {"workspace_root": repo_path, "confirm": True})
    service = AssessmentService(ctx)
    session_id = service.start_session(repo_path)["session_id"]

    calls: list[tuple] = []
    real_supersede = ctx.findings.supersede_run

    def spy_supersede(sid, run_index):
        calls.append((sid, run_index))
        return real_supersede(sid, run_index)

    ctx.findings.supersede_run = spy_supersede  # type: ignore[method-assign]
    # Force-rescan path not needed: cross-session style — run once, then new session cache hit
    first = service.run_assessment(session_id)
    assert first.run_index == 1
    # New session on same workspace should cache-hit and may supersede previous in that session only
    session2 = service.start_session(repo_path)["session_id"]
    calls.clear()
    second = service.run_assessment(session2)
    assert second.cached is True
    # When previous_run for the *new* session is 0, supersede must not be invoked with 0
    assert all(run != 0 for _, run in calls)
