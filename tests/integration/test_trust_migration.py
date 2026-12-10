from pathlib import Path

from cra_mcp.app_context import AppContext
from cra_mcp.store.trusted_roots import TrustedRootsStore
from cra_mcp.tools.trust_tools import revoke_workspace_root


def test_json_trust_migration_is_one_shot(isolate_cra_mcp_data_dir, missing_security_repo):
    repo_path = str(missing_security_repo.resolve())
    json_path = isolate_cra_mcp_data_dir / "trusted_roots.json"
    legacy = TrustedRootsStore(json_path)
    legacy.register(Path(repo_path))

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    assert ctx.trusted_roots.is_trusted(repo_path)
    revoke_workspace_root(ctx, {"workspace_root": repo_path})
    assert not ctx.trusted_roots.is_trusted(repo_path)

    ctx.close()
    ctx_reopened = AppContext.open(isolate_cra_mcp_data_dir)
    assert not ctx_reopened.trusted_roots.is_trusted(repo_path)
    assert not json_path.is_file()
    assert (isolate_cra_mcp_data_dir / "trusted_roots.json.migrated").is_file()


def test_recreated_json_does_not_reimport_after_migration(
    isolate_cra_mcp_data_dir, missing_security_repo
):
    repo_path = str(missing_security_repo.resolve())
    json_path = isolate_cra_mcp_data_dir / "trusted_roots.json"
    legacy = TrustedRootsStore(json_path)
    legacy.register(Path(repo_path))

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    revoke_workspace_root(ctx, {"workspace_root": repo_path})
    ctx.close()

    TrustedRootsStore(json_path).register(Path(repo_path))
    ctx_reopened = AppContext.open(isolate_cra_mcp_data_dir)
    assert not ctx_reopened.trusted_roots.is_trusted(repo_path)


def test_migration_skips_deny_listed_paths(isolate_cra_mcp_data_dir):
    json_path = isolate_cra_mcp_data_dir / "trusted_roots.json"
    legacy = TrustedRootsStore(json_path)
    legacy.register(Path("/etc"))

    ctx = AppContext.open(isolate_cra_mcp_data_dir)
    assert not ctx.trusted_roots.is_trusted("/etc")
