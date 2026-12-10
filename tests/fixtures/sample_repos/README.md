# Sample workspace fixtures for CRA MCP tests.

| Fixture | Purpose |
|---|---|
| `minimal_clean/` | README only — baseline |
| `missing_security/` | No SECURITY.md — triggers file_exists finding |
| `with_env/` | Dummy `.env` — path-pattern only, no real secrets |
| `with_ignores/` | `node_modules/` subtree — verify scan policy ignores |
