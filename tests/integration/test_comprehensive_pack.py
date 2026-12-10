"""Integration: multi-theme findings from a sparse fixture repo."""

from pathlib import Path

from cra_mcp.contracts import AssessmentSessionId
from cra_mcp.engine.executor import execute_checks
from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.workspace.scanner import scan_workspace


def test_sparse_repo_emits_multi_theme_findings(tmp_path: Path, mcp_content_root: Path) -> None:
    repo = tmp_path / "sparse"
    repo.mkdir()
    (repo / "README.md").write_text("# sparse demo\n", encoding="utf-8")

    pack = load_rules_pack(mcp_content_root)
    facts = scan_workspace(repo).facts
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-sparse"),
    )
    ids = {f.check_id for f in findings}
    assert "cra.contact.security_md" in ids
    assert "cra.sbom.any_present" in ids
    assert "cra.ownership.codeowners" in ids
    assert "cra.license.license_file" in ids


def test_hardened_repo_clears_security_and_spdx(tmp_path: Path, mcp_content_root: Path) -> None:
    repo = tmp_path / "hard"
    repo.mkdir()
    (repo / "README.md").write_text("# product\n", encoding="utf-8")
    (repo / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    (repo / "SECURITY.md").write_text(
        "Security Contact: security@example.com\nUse coordinated disclosure for vulnerabilities.\n",
        encoding="utf-8",
    )
    (repo / "bom.json").write_text("{}", encoding="utf-8")
    (repo / "uv.lock").write_text("# lock\n", encoding="utf-8")
    (repo / "CODEOWNERS").write_text("* @team\n", encoding="utf-8")
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    (repo / ".github" / "dependabot.yml").write_text("version: 2\n", encoding="utf-8")

    pack = load_rules_pack(mcp_content_root)
    facts = scan_workspace(repo).facts
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-hard"),
    )
    ids = {f.check_id for f in findings}
    assert "cra.contact.security_md" not in ids
    assert "cra.contact.security_policy" not in ids
    assert "cra.contact.security_contact_signal" not in ids
    assert "cra.contact.vuln_disclosure_signal" not in ids
    assert "cra.license.spdx_signal" not in ids
    assert "cra.license.license_file" not in ids
    assert "cra.sbom.any_present" not in ids
    assert "cra.inventory.lockfile_any" not in ids
    assert "cra.ownership.codeowners" not in ids
    assert "cra.ci.github_workflows" not in ids
    assert "cra.ci.dependabot_or_renovate" not in ids
