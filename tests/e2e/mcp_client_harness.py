"""Thin MCP stdio client for E2E tests."""

from __future__ import annotations

import json
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@asynccontextmanager
async def mcp_client(data_dir: Path):
    env = os.environ.copy()
    env["CRA_MCP_DATA_DIR"] = str(data_dir)
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "cra_mcp.server"],
        env=env,
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            yield session


async def call_tool(session: ClientSession, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    result = await session.call_tool(name, arguments)
    text = result.content[0].text
    assert text is not None
    return json.loads(text)
