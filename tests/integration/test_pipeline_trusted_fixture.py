from cra_mcp.engine.pipeline import run_pipeline_for_workspace


def test_pipeline_trusted_fixture(trusted_missing_security_repo) -> None:
    result = run_pipeline_for_workspace(trusted_missing_security_repo)
    check_ids = {finding.check_id for finding in result.findings}
    assert "cra.contact.security_md" in check_ids
