"""CRA MCP stdio server entrypoint."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import mcp_types as types
from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server

from cra_mcp.app_context import AppContext
from cra_mcp.tools.registry import build_handlers, list_tool_definitions


def serve_tools(
    name: str,
    tools: list[types.Tool],
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    unknown_tool: Callable[[str], dict[str, Any]],
) -> Server:
    async def handle_list_tools(_ctx, _params) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tools)

    async def handle_call_tool(_ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        handler = handlers.get(params.name)
        payload = unknown_tool(params.name) if handler is None else handler(params.arguments or {})
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload))],
        )

    return Server(name, on_list_tools=handle_list_tools, on_call_tool=handle_call_tool)


def create_server(ctx: AppContext) -> Server:
    return serve_tools(
        "cra-mcp",
        list_tool_definitions(),
        build_handlers(ctx),
        lambda name: {"error": {"code": "MCP_PACK_INVALID", "message": f"unknown tool {name}"}},
    )


async def run_stdio(ctx: AppContext) -> None:
    await run_server(create_server(ctx))


async def run_server(server: Server) -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    ctx = AppContext.open()
    ctx.emitter.emit("server_started")
    try:
        asyncio.run(run_stdio(ctx))
    finally:
        ctx.close()


if __name__ == "__main__":
    main()
