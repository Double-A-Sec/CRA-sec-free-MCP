from cra_mcp.app_context import AppContext
from cra_mcp.tools.registry import TOOL_NAMES, build_handlers, list_tool_definitions


def test_list_tools_count():
    tools = list_tool_definitions()
    assert len(tools) == 11
    assert [tool.name for tool in tools] == TOOL_NAMES
    assert all(tool.input_schema == {"type": "object"} for tool in tools)
    assert all(tool.description == f"CRA MCP tool {tool.name}" for tool in tools)


def test_build_handlers_keys_match_tool_names(isolate_cra_mcp_data_dir):
    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    handlers = build_handlers(ctx)
    assert list(handlers) == TOOL_NAMES
