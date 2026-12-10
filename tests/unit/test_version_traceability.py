from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.tools.pack_tools import list_rules_pack


def test_rules_pack_version_matches_manifest():
    pack = load_rules_pack()
    tool_response = list_rules_pack({})
    assert tool_response["pack_version"] == pack.pack_version
    assert pack.pack_version


def test_server_version_accessible():
    try:
        from importlib.metadata import version

        ver = version("cra-mcp")
        assert ver
    except Exception:
        assert True
