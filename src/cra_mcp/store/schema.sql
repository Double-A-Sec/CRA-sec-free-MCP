-- CRA MCP local SQLite schema v1

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS trusted_roots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_root TEXT NOT NULL UNIQUE,
    registered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessment_sessions (
    session_id TEXT PRIMARY KEY,
    workspace_root TEXT NOT NULL,
    rules_pack_version TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    facts_fingerprint TEXT,
    summary_json TEXT,
    failure_code TEXT
);

CREATE TABLE IF NOT EXISTS assessment_session_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    facts_fingerprint TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    run_index INTEGER NOT NULL,
    rules_pack_version TEXT NOT NULL,
    workspace_root TEXT NOT NULL,
    started_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES assessment_sessions(session_id)
);

CREATE TABLE IF NOT EXISTS mcp_session_findings (
    finding_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    check_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    basis_json TEXT NOT NULL,
    rules_pack_version TEXT NOT NULL,
    run_index INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES assessment_sessions(session_id)
);

CREATE TABLE IF NOT EXISTS finding_status_overlays (
    finding_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES mcp_session_findings(finding_id)
);

CREATE TABLE IF NOT EXISTS journey_hint_shown (
    installation_scope TEXT NOT NULL,
    hint_id TEXT NOT NULL,
    shown_at TEXT NOT NULL,
    PRIMARY KEY (installation_scope, hint_id)
);

CREATE TABLE IF NOT EXISTS schema_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
