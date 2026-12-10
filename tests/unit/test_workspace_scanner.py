from pathlib import Path

import pytest

from cra_mcp.config import AppConfig, PackConfig, ScanConfig, TelemetryConfig
from cra_mcp.contracts import AssessmentSessionId
from cra_mcp.engine.executor import execute_checks
from cra_mcp.engine.fingerprint import fingerprint_from_scan
from cra_mcp.errors import GuardError, McpErrorCode
from cra_mcp.pack.loader import load_rules_pack
from cra_mcp.pack.scan_policy import load_scan_policy
from cra_mcp.workspace.scanner import scan_workspace


def test_node_modules_excluded(with_ignores_repo: Path) -> None:
    result = scan_workspace(with_ignores_repo)
    assert "node_modules/pkg/index.js" not in result.facts.existing_relative_paths
    assert "README.md" in result.facts.existing_relative_paths


def test_env_never_text_read(with_env_repo: Path) -> None:
    result = scan_workspace(with_env_repo)
    assert ".env" in result.facts.existing_relative_paths
    assert "spdx_identifier" not in result.facts.text_signal_hits


def test_max_scannable_files_exceeded(tmp_path: Path) -> None:
    repo = tmp_path / "many"
    repo.mkdir()
    for index in range(5):
        (repo / f"file_{index}.txt").write_text("x", encoding="utf-8")

    config = AppConfig(
        scan=ScanConfig(max_scannable_files=3),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
    )
    with pytest.raises(GuardError) as exc:
        scan_workspace(repo, config=config)
    assert exc.value.code == McpErrorCode.MCP_READ_LIMIT_EXCEEDED


def test_docs_tree_does_not_burn_budget_on_every_md(tmp_path: Path) -> None:
    repo = tmp_path / "docs"
    repo.mkdir()
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    for index in range(40):
        (repo / f"page_{index}.md").write_text("x" * 20_000, encoding="utf-8")

    result = scan_workspace(repo)
    assert "README.md" in result.facts.existing_relative_paths
    assert result.facts.scannable_file_count >= 41


def test_security_contact_and_vuln_disclosure_signals(tmp_path: Path) -> None:
    repo = tmp_path / "sec"
    repo.mkdir()
    (repo / "SECURITY.md").write_text(
        "Security Contact: security@example.com\n"
        "Please use coordinated disclosure for vulnerabilities.\n",
        encoding="utf-8",
    )
    result = scan_workspace(repo)
    assert "SECURITY.md" in result.facts.text_signal_hits["security_contact"]
    assert "SECURITY.md" in result.facts.text_signal_hits["vuln_disclosure"]


def test_spdx_signal_in_license(tmp_path: Path) -> None:
    repo = tmp_path / "lic"
    repo.mkdir()
    (repo / "LICENSE").write_text("SPDX-License-Identifier: MIT\n", encoding="utf-8")
    result = scan_workspace(repo)
    assert "LICENSE" in result.facts.text_signal_hits["spdx_identifier"]


def test_readme_markers_do_not_clear_security_only_text_signals(
    tmp_path: Path, mcp_content_root: Path
) -> None:
    repo = tmp_path / "readme_only"
    repo.mkdir()
    (repo / "README.md").write_text(
        "Security Contact: security@example.com\nUse coordinated disclosure for vulnerabilities.\n",
        encoding="utf-8",
    )
    facts = scan_workspace(repo).facts
    assert "security_contact" in facts.text_signal_hits
    assert "README.md" in facts.text_signal_hits["security_contact"]

    pack = load_rules_pack(mcp_content_root)
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-1"),
        check_ids=[
            "cra.contact.security_contact_signal",
            "cra.contact.vuln_disclosure_signal",
        ],
    )
    ids = {f.check_id for f in findings}
    assert "cra.contact.security_contact_signal" in ids
    assert "cra.contact.vuln_disclosure_signal" in ids


def test_env_under_node_modules_emits_hygiene_finding(
    tmp_path: Path, mcp_content_root: Path
) -> None:
    repo = tmp_path / "hidden_env"
    repo.mkdir()
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    secret = repo / "node_modules" / "pkg" / ".env"
    secret.parent.mkdir(parents=True)
    secret.write_text("SECRET=1\n", encoding="utf-8")

    facts = scan_workspace(repo).facts
    assert "node_modules/pkg/.env" in facts.existing_relative_paths

    pack = load_rules_pack(mcp_content_root)
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-1"),
        check_ids=["cra.hygiene.env_filename"],
    )
    assert len(findings) == 1
    assert findings[0].check_id == "cra.hygiene.env_filename"


def test_pem_under_dist_emits_hygiene_finding(tmp_path: Path, mcp_content_root: Path) -> None:
    repo = tmp_path / "hidden_pem"
    repo.mkdir()
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    secret = repo / "dist" / "release.pem"
    secret.parent.mkdir(parents=True)
    secret.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")

    facts = scan_workspace(repo).facts
    assert "dist/release.pem" in facts.existing_relative_paths

    pack = load_rules_pack(mcp_content_root)
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-1"),
        check_ids=["cra.hygiene.pem_filename"],
    )
    assert len(findings) == 1
    assert findings[0].check_id == "cra.hygiene.pem_filename"
    assert findings[0].basis.relative_path == "dist/release.pem"


def test_ignored_secret_changes_fingerprint(tmp_path: Path, mcp_content_root: Path) -> None:
    repo = tmp_path / "fp"
    repo.mkdir()
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    pack = load_rules_pack(mcp_content_root)
    policy = load_scan_policy(mcp_content_root)

    before = fingerprint_from_scan(pack=pack, policy=policy, facts=scan_workspace(repo).facts)
    secret = repo / "node_modules" / "pkg" / ".env"
    secret.parent.mkdir(parents=True)
    secret.write_text("SECRET=1\n", encoding="utf-8")
    after = fingerprint_from_scan(pack=pack, policy=policy, facts=scan_workspace(repo).facts)
    assert before != after


def test_secret_enum_file_limit_exceeded(tmp_path: Path) -> None:
    repo = tmp_path / "huge_nm"
    repo.mkdir()
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    nm = repo / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    for index in range(8):
        (nm / f"file_{index}.js").write_text("x\n", encoding="utf-8")
    (nm / ".env").write_text("x=1\n", encoding="utf-8")

    config = AppConfig(
        scan=ScanConfig(max_secret_enum_files=5),
        pack=PackConfig(),
        telemetry=TelemetryConfig(),
    )
    with pytest.raises(GuardError) as exc:
        scan_workspace(repo, config=config)
    assert exc.value.code == McpErrorCode.MCP_READ_LIMIT_EXCEEDED
    assert "secret enumeration" in str(exc.value)


def test_nested_ignored_secrets_under_non_ignored_parents(
    tmp_path: Path, mcp_content_root: Path
) -> None:
    """Ignored trees nested under normal dirs must still surface hygiene hits."""
    repo = tmp_path / "nested"
    repo.mkdir()
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    env = repo / "apps" / "web" / "node_modules" / "pkg" / ".env"
    env.parent.mkdir(parents=True)
    env.write_text("SECRET=1\n", encoding="utf-8")
    pem = repo / "apps" / "web" / "dist" / "release.pem"
    pem.parent.mkdir(parents=True)
    pem.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")

    facts = scan_workspace(repo).facts
    assert "apps/web/node_modules/pkg/.env" in facts.existing_relative_paths
    assert "apps/web/dist/release.pem" in facts.existing_relative_paths

    pack = load_rules_pack(mcp_content_root)
    findings = execute_checks(
        pack,
        facts,
        session_id=AssessmentSessionId("sess-1"),
        check_ids=["cra.hygiene.env_filename", "cra.hygiene.pem_filename"],
    )
    by_id = {f.check_id: f for f in findings}
    assert by_id["cra.hygiene.env_filename"].basis.relative_path == (
        "apps/web/node_modules/pkg/.env"
    )
    assert by_id["cra.hygiene.pem_filename"].basis.relative_path == "apps/web/dist/release.pem"
