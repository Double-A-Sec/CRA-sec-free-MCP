"""Optional demo CLI for S1 slice review."""

from __future__ import annotations

import json

from cra_mcp.contracts import finding_to_dict
from cra_mcp.engine.executor import execute_checks_stub
from cra_mcp.engine.facts import WorkspaceFacts
from cra_mcp.pack.loader import load_rules_pack


def main() -> None:
    pack = load_rules_pack()
    facts = WorkspaceFacts(
        workspace_root="/demo/workspace",
        workspace_root_realpath="/demo/workspace",
        existing_relative_paths=frozenset({"README.md"}),
        path_pattern_hits={},
        text_signal_hits={},
        scannable_file_count=1,
    )
    findings = execute_checks_stub(
        pack,
        facts,
        check_ids=["cra.contact.security_md"],
    )
    payload = [finding_to_dict(finding) for finding in findings]
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
