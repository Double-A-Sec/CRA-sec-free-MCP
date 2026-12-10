import json

from cra_mcp.contracts import AssessmentSessionId, MissingPathBasis
from cra_mcp.engine.executor import execute_check, execute_checks_stub
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.loader import load_rules_pack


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


def test_stub_security_md_missing(mcp_content_root) -> None:
    pack = load_rules_pack(mcp_content_root)
    check = pack.get_check("cra.contact.security_md")
    assert check is not None
    finding = execute_check(
        check,
        _facts(),
        session_id=AssessmentSessionId("sess-1"),
        rules_pack_version=pack.pack_version,
        run_index=1,
    )
    assert finding is not None
    assert finding.summary == check.summary
    assert isinstance(finding.basis, MissingPathBasis)
    assert finding.basis.relative_path == "SECURITY.md"


def test_execute_checks_stub_filters(mcp_content_root) -> None:
    pack = load_rules_pack(mcp_content_root)
    facts = _facts(existing_relative_paths=frozenset())
    findings = execute_checks_stub(
        pack,
        facts,
        check_ids=["cra.contact.security_md"],
        session_id=AssessmentSessionId("sess-1"),
    )
    assert len(findings) == 1


def test_demo_stub_json(capsys, mcp_content_root) -> None:
    from cra_mcp.tools import demo_stub

    demo_stub.main()
    payload = json.loads(capsys.readouterr().out)
    assert len(payload) == 1
    assert payload[0]["basis"]["kind"] == "missing_path"


def test_demo_stub_main_entrypoint(capsys, mcp_content_root) -> None:
    import runpy

    runpy.run_module("cra_mcp.tools.demo_stub", run_name="__main__")
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["check_id"] == "cra.contact.security_md"
