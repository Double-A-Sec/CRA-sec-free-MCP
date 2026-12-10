# CRA MCP — Release and Versioning

## Versioning policy

| Artifact | Source of truth | Bump when |
|---|---|---|
| Server semver | `pyproject.toml` `[project].version` | API/tool contract change, release tag |
| Rules Pack version | `content/rules_pack/manifest.yaml` `version:` | Check content/rules change |
| Telemetry `version` | Server semver via `importlib.metadata` | Same as server |

The server may ship multiple pack versions over time; v1 bundles one pack.

## Install

### Editable (contributors)

```bash
pip install -c constraints-dev.txt -e ".[dev]"
```

### VCS install (early adopters)

```bash
pip install "git+https://github.com/Double-A-Sec/CRA-sec-free-MCP"
```

### PyPI

Not published yet.

### Docker

From a clone of this repository:

```bash
docker compose run --rm -i cra-mcp
```

See README for workspace mounts and MCP client configuration using Docker.

## MCP client configuration

### Cursor

```json
{
  "mcpServers": {
    "cra-mcp": {
      "command": "cra-mcp",
      "transport": "stdio"
    }
  }
}
```

### Claude Desktop

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "cra-mcp": {
      "command": "cra-mcp"
    }
  }
}
```

### Generic

```bash
cra-mcp          # console script from [project.scripts]
python -m cra_mcp.server   # module invocation
```

## Pre-release checklist

1. All tests green: `pytest tests/ -q`
2. Version bumped in `pyproject.toml`
3. Pack manifest version updated if checks changed
4. Tag: `git tag mcp-vX.Y.Z`
5. Changelog snippet in PR description

## Telemetry

Default off (`CRA_MCP_TELEMETRY_ENABLED` unset or `false`).
No account or token is needed for any Assessment feature.

## Quality gate

```bash
pytest tests/perf/ -q -m perf --timeout=600
```

Target: ~500-file fixture, p95 wall time ≤30s.

## License

Apache-2.0 — see `pyproject.toml` and repository root LICENSE.
