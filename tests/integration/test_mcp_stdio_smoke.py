from cra_mcp.tools import pack_tools


def test_list_rules_pack_shape():
    payload = pack_tools.list_rules_pack({})
    assert "error" not in payload
    assert payload["pack_version"]
    assert payload["schema_version"] == 1
    assert len(payload["checks"]) >= 3
