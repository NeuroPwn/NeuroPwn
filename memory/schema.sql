-- NeuroPwn agent state. This is NOT the frozen RAG knowledge database.
-- Use DatabaseManager.initialize() for guarded initialization of a new database.
PRAGMA application_id = 1313885489;
PRAGMA user_version = 1;

CREATE TABLE IF NOT EXISTS memory_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO memory_metadata VALUES ('component', 'neuropwn-agent-memory');

CREATE TABLE IF NOT EXISTS executed_actions (
    execution_id TEXT PRIMARY KEY,
    target TEXT NOT NULL CHECK (length(target) > 0),
    tool_name TEXT NOT NULL CHECK (length(tool_name) > 0),
    arguments_hash TEXT NOT NULL CHECK (length(arguments_hash) = 64),
    executed_at TEXT NOT NULL,
    tool_status TEXT NOT NULL CHECK (
        tool_status IN ('success', 'deduplicated', 'tool_failed', 'timeout')
    ),
    result_summary TEXT NOT NULL,
    evidence_file TEXT,
    artifacts_json TEXT NOT NULL CHECK (json_valid(artifacts_json)),
    source_agent TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS executed_actions_lookup
    ON executed_actions(target, tool_name, executed_at);
CREATE INDEX IF NOT EXISTS executed_actions_fingerprint
    ON executed_actions(target, tool_name, arguments_hash);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL REFERENCES executed_actions(execution_id),
    result_summary TEXT NOT NULL,
    verdict TEXT CHECK (
        verdict IS NULL OR verdict IN ('PROVEN', 'REFUTED', 'UNPROVEN', 'INCONCLUSIVE')
    ),
    cve_rag_data TEXT CHECK (cve_rag_data IS NULL OR json_valid(cve_rag_data)),
    poc_bundle_path TEXT,
    cve_year INTEGER CHECK (cve_year IS NULL OR cve_year BETWEEN 1999 AND 9999),
    remediation TEXT
);
CREATE INDEX IF NOT EXISTS findings_execution ON findings(execution_id);

CREATE TABLE IF NOT EXISTS leads (
    lead_id TEXT PRIMARY KEY,
    target TEXT NOT NULL CHECK (length(target) > 0),
    source_agent TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (
        status IN ('open', 'investigating', 'killed', 'reported')
    ),
    summary TEXT NOT NULL CHECK (length(summary) > 0),
    priority TEXT NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
    suggested_agent TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(target, summary)
);
CREATE INDEX IF NOT EXISTS leads_lookup ON leads(target, status, created_at);

CREATE TABLE IF NOT EXISTS audit_log (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    details_json TEXT NOT NULL CHECK (json_valid(details_json))
);
CREATE INDEX IF NOT EXISTS audit_lookup ON audit_log(target, event_id);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS actions_no_update BEFORE UPDATE ON executed_actions
BEGIN
    SELECT RAISE(ABORT, 'execution evidence is immutable');
END;
CREATE TRIGGER IF NOT EXISTS actions_no_delete BEFORE DELETE ON executed_actions
BEGIN
    SELECT RAISE(ABORT, 'execution evidence is immutable');
END;
CREATE TRIGGER IF NOT EXISTS finding_evidence_no_update
BEFORE UPDATE OF finding_id, execution_id, result_summary ON findings
BEGIN
    SELECT RAISE(ABORT, 'finding evidence is immutable');
END;
CREATE TRIGGER IF NOT EXISTS findings_no_delete BEFORE DELETE ON findings
BEGIN
    SELECT RAISE(ABORT, 'finding evidence is immutable');
END;
CREATE TRIGGER IF NOT EXISTS lead_identity_no_update
BEFORE UPDATE OF lead_id, target, source_agent, summary, created_at ON leads
BEGIN
    SELECT RAISE(ABORT, 'lead identity is immutable');
END;
