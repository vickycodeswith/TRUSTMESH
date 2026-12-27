-- M4 Multi-Agent Orchestration tables.
-- Workflows coordinate dependent subtasks executed as real persisted A2A v1.0.1 tasks.

CREATE TABLE workflows (
    id                 TEXT PRIMARY KEY,
    org_id             TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    requester_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    title              TEXT NOT NULL,
    prompt             TEXT NOT NULL,
    corpus_id          TEXT NOT NULL DEFAULT 'incident-pack-01',
    min_trust          REAL NOT NULL DEFAULT 0.45 CHECK (min_trust >= 0.0 AND min_trust <= 1.0),
    state              TEXT NOT NULL CHECK (state IN ('PENDING', 'RUNNING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELED')),
    current_step       TEXT NOT NULL DEFAULT '',
    max_retries        INTEGER NOT NULL DEFAULT 2 CHECK (max_retries >= 0 AND max_retries <= 5),
    final_result_json  TEXT,
    error_message      TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    completed_at       TEXT
);

CREATE TABLE workflow_subtasks (
    id                     TEXT PRIMARY KEY,
    workflow_id            TEXT NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    step_order             INTEGER NOT NULL CHECK (step_order > 0),
    step_key               TEXT NOT NULL,
    required_capability    TEXT NOT NULL,
    depends_on_subtask_id  TEXT REFERENCES workflow_subtasks(id) ON DELETE RESTRICT,
    state                  TEXT NOT NULL CHECK (state IN ('PENDING', 'ASSIGNED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELED', 'RETRYING')),
    assigned_agent_id      TEXT REFERENCES agents(id) ON DELETE RESTRICT,
    selection_reason       TEXT NOT NULL DEFAULT '',
    a2a_task_id            TEXT REFERENCES tasks(id) ON DELETE RESTRICT,
    receipt_id             TEXT REFERENCES execution_receipts(id) ON DELETE RESTRICT,
    verdict                TEXT NOT NULL DEFAULT '',
    attempt_count          INTEGER NOT NULL DEFAULT 0,
    max_attempts           INTEGER NOT NULL DEFAULT 3,
    excluded_agent_ids_json TEXT NOT NULL DEFAULT '[]',
    input_json             TEXT NOT NULL DEFAULT '{}',
    output_json            TEXT,
    error_message          TEXT NOT NULL DEFAULT '',
    created_at             TEXT NOT NULL,
    updated_at             TEXT NOT NULL,
    UNIQUE (workflow_id, step_key)
);

CREATE TABLE workflow_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id  TEXT NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    subtask_id   TEXT REFERENCES workflow_subtasks(id) ON DELETE CASCADE,
    event_type   TEXT NOT NULL,
    summary      TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL
);

CREATE INDEX idx_workflows_org_updated ON workflows(org_id, updated_at DESC);
CREATE INDEX idx_workflows_state ON workflows(state, updated_at DESC);
CREATE INDEX idx_workflow_subtasks_wf_order ON workflow_subtasks(workflow_id, step_order ASC);
CREATE INDEX idx_workflow_events_wf_id ON workflow_events(workflow_id, id ASC);
