"""Unit tests for cra_mcp.server entrypoint (create_server / main)."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import mcp_types as types
import pytest

from cra_mcp.server import create_server, main, run_stdio


@pytest.mark.asyncio
async def test_create_server_list_and_call_tool(isolate_cra_mcp_data_dir) -> None:
    from cra_mcp.app_context import AppContext

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    try:
        server = create_server(ctx)
        assert server.name == "cra-mcp"

        list_entry = server._request_handlers["tools/list"]
        listed = await list_entry.handler(None, None)
        names = {tool.name for tool in listed.tools}
        assert "cra_mcp_list_rules_pack" in names
        assert "cra_mcp_run_assessment" in names

        call_entry = server._request_handlers["tools/call"]
        params = types.CallToolRequestParams(name="cra_mcp_list_rules_pack", arguments={})
        result = await call_entry.handler(None, params)
        payload = json.loads(result.content[0].text)
        assert "pack_version" in payload
        assert "error" not in payload
    finally:
        ctx.close()


@pytest.mark.asyncio
async def test_create_server_unknown_tool() -> None:
    fake_handlers = {"known_tool": lambda args: {"ok": True}}
    with (
        patch("cra_mcp.server.build_handlers", return_value=fake_handlers),
        patch(
            "cra_mcp.server.list_tool_definitions",
            return_value=[types.Tool(name="known_tool", description="d", inputSchema={})],
        ),
    ):
        server = create_server(MagicMock())
        call_entry = server._request_handlers["tools/call"]
        params = types.CallToolRequestParams(name="totally_unknown", arguments=None)
        result = await call_entry.handler(None, params)
        content = result.content[0]
        assert content.type == "text"
        payload = json.loads(content.text)
        assert payload == {
            "error": {
                "code": "MCP_PACK_INVALID",
                "message": "unknown tool totally_unknown",
            }
        }


@pytest.mark.asyncio
async def test_create_server_handler_with_none_arguments() -> None:
    fake_handlers = {"known_tool": lambda args: {"args": args}}
    with (
        patch("cra_mcp.server.build_handlers", return_value=fake_handlers),
        patch("cra_mcp.server.list_tool_definitions", return_value=[]),
    ):
        server = create_server(MagicMock())
        call_entry = server._request_handlers["tools/call"]
        params = types.CallToolRequestParams(name="known_tool", arguments=None)
        result = await call_entry.handler(None, params)
        payload = json.loads(result.content[0].text)
        assert payload == {"args": {}}


@pytest.mark.asyncio
async def test_run_stdio_wires_server() -> None:
    ctx = MagicMock()
    fake_server = MagicMock()
    fake_server.create_initialization_options.return_value = {"init": True}
    fake_server.run = AsyncMock()

    class _Stdio:
        async def __aenter__(self):
            return (MagicMock(), MagicMock())

        async def __aexit__(self, *args):
            return None

    with (
        patch("cra_mcp.server.create_server", return_value=fake_server) as create,
        patch("cra_mcp.server.stdio_server", return_value=_Stdio()),
    ):
        await run_stdio(ctx)
    create.assert_called_once_with(ctx)
    fake_server.run.assert_awaited_once()


def test_main_opens_context_emits_and_closes() -> None:
    ctx = MagicMock()

    with (
        patch("cra_mcp.server.AppContext.open", return_value=ctx) as open_ctx,
        patch("cra_mcp.server.asyncio.run") as run_async,
    ):
        main()

    open_ctx.assert_called_once_with()
    ctx.emitter.emit.assert_called_once_with("server_started")
    run_async.assert_called_once()
    ctx.close.assert_called_once_with()


def test_main_closes_context_when_run_raises() -> None:
    ctx = MagicMock()

    with (
        patch("cra_mcp.server.AppContext.open", return_value=ctx),
        patch("cra_mcp.server.asyncio.run", side_effect=RuntimeError("boom")),
    ):
        with pytest.raises(RuntimeError, match="boom"):
            main()

    ctx.close.assert_called_once_with()
