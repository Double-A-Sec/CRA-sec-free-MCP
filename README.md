# CRA MCP Server

A free, open-source MCP server that runs an early EU Cyber Resilience Act (CRA)
readiness Assessment on your repository, from any MCP client.

- **Useful on its own.** Register a workspace, run the Assessment, and get findings
  for security contacts, secrets hygiene, release process signals and related CRA themes.
- **Offline, no account.** The whole Assessment runs on your machine. It needs no
  sign-in, token, API key or network access. Telemetry is off unless you turn it on.
- **Complete as shipped.** Every check in the bundled Rules Pack runs here. Nothing in
  this server is gated, held back or reserved for a commercial edition.

This is an early check, not a formal conformity assessment. It does not replace a
full CRA compliance programme or the CRA-sec platform, which covers the wider
compliance work around a product. Use this server to see where a repository stands
today and what to fix first.

## Requirements

- Python >= 3.14 **or** Docker with Compose v2
- An MCP-compatible client (Cursor, Claude Desktop, or any stdio MCP client)

## Docker (single command)

From a clone of this repository:

```bash
docker compose run --rm -i cra-mcp
```

First run builds the image automatically. Persistent state (SQLite, trusted roots)
lives in the `cra-mcp-data` Compose volume. To assess a specific project:

```bash
CRA_MCP_WORKSPACE=/path/to/your/repo docker compose run --rm -i cra-mcp
```

Inside the container, register the workspace with the **container path** `/workspace`
(not the host path) when calling `cra_mcp_register_workspace_root`.

### MCP client configuration (Docker)

```json
{
  "mcpServers": {
    "cra-mcp": {
      "command": "docker",
      "args": [
        "compose",
        "-f",
        "/absolute/path/to/CRA-sec-free-MCP/docker-compose.yml",
        "run",
        "--rm",
        "-i",
        "cra-mcp"
      ]
    }
  }
}
```

Set `CRA_MCP_WORKSPACE` in the Compose file or export it before the client starts
if your project path differs from `.`.

### Fedora / SELinux host notes

On SELinux-enforced hosts (Fedora, RHEL), bind mounts need the `:z` relabel suffix
(already set in `docker-compose.yml`). If SQLite fails with `unable to open database file`
inside the container, ensure the data volume uses `:z` and run Compose as your host user:

```bash
export CRA_MCP_UID=$(id -u) CRA_MCP_GID=$(id -g)
docker compose run --rm -i cra-mcp
```

Home directories mode `700` block the default container user (`10001`) from traversing
`/home/$USER`; mapping your UID/GID fixes workspace access.

## Install (Python)

```bash
pip install -c constraints-dev.txt -e ".[dev]"
```

After installation the `cra-mcp` entry point is available:

```bash
cra-mcp   # starts the stdio MCP server
```

## MCP client configuration

### Cursor

Add to your Cursor MCP settings:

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

## Workspace trust and confirm

CRA MCP is **not** a sandbox. Before scanning a workspace the server requires
explicit registration via `cra_mcp_register_workspace_root` with
`confirm: true`. MCP clients SHOULD present a confirmation UI before sending
this call.

Certain system paths (`/etc`, `/usr`, `/bin`, `/sbin`, `/var`, `/proc`, `/sys`)
are permanently denied. Symlink traversal outside a registered root is blocked.

Trust can be revoked with `cra_mcp_revoke_workspace_root` — existing session
history is retained but new sessions for that root are blocked.

## Prompt injection warning

A workspace under assessment may contain malicious documentation or code
comments designed to mislead an LLM client. CRA MCP does **not** execute code
from the workspace — it only reads files according to the scan policy. However,
findings and hints are derived from workspace content; treat them as untrusted
input when rendering in an LLM context.

## Local data directory

All persistence (SQLite database, trusted roots) is stored under
`$CRA_MCP_DATA_DIR` (default: `~/.local/share/cra-mcp`).

- Use a **local disk** path — avoid NFS, cloud-synced, or network-mounted
  directories to prevent lock contention and data corruption.
- Database files are created with `0600` permissions.
- To reset all state, remove the data directory.

## Journey hints

After a completed assessment, call `cra_mcp_get_journey_hints` for an optional
informational hint about early checks vs formal compliance. Hints are
`verbatim_preferred` — MCP clients SHOULD present the hint body as-is rather
than paraphrasing it.

Hints are shown at most once per installation (deduplicated locally). They
contain no promotional or freemium language.

## Tools overview

CRA MCP v1 exposes 11 tools:

| Tool | Purpose |
|---|---|
| `cra_mcp_register_workspace_root` | Register a workspace for assessment |
| `cra_mcp_revoke_workspace_root` | Revoke trust for a workspace |
| `cra_mcp_list_trusted_roots` | List registered workspaces |
| `cra_mcp_list_rules_pack` | List bundled check definitions |
| `cra_mcp_start_session` | Start an assessment session |
| `cra_mcp_run_assessment` | Run the assessment pipeline |
| `cra_mcp_get_session` | Get session metadata |
| `cra_mcp_list_findings` | List findings for a session |
| `cra_mcp_get_finding` | Get a single finding detail |
| `cra_mcp_dismiss_finding` | Dismiss a finding |
| `cra_mcp_get_journey_hints` | Get informational journey hints |

## FOSS

CRA MCP is open-source under the Apache-2.0 license. The full Assessment
workflow — workspace trust, scanning, findings, and journey hints — runs
locally without any SaaS token, API key, or remote service.

## Development

```bash
pip install -c constraints-dev.txt -e ".[dev]"
ruff check src tests
ruff format --check src tests
pytest tests/unit tests/integration tests/e2e -q
pytest tests/perf -q -m perf --timeout=600   # optional, ~500-file fixture
```

Mutation testing: `scripts/run_mcp_mutation.sh` runs mutmut and fails on survivors
not recorded in `tests/mutation_ledger.toml`. See `RELEASE.md` for versioning and releases.
