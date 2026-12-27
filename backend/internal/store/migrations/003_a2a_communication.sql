-- M2 Canonical A2A v1.0.1 communication tables.
-- Stores tasks, assignments, and ordered task events with foreign keys and tenant ownership.

CREATE TABLE tasks (
    id                  TEXT PRIMARY KEY,
    context_id          TEXT NOT NULL,
    tenant              TEXT NOT NULL DEFAULT '',
    caller_agent_id     TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    caller_org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    target_agent_id     TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    target_org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    state               TEXT NOT NULL CHECK (state IN (
        'TASK_STATE_UNSPECIFIED',
        'TASK_STATE_SUBMITTED',
        'TASK_STATE_WORKING',
        'TASK_STATE_COMPLETED',
        'TASK_STATE_FAILED',
        'TASK_STATE_CANCELED',
        'TASK_STATE_INPUT_REQUIRED',
        'TASK_STATE_REJECTED',
        'TASK_STATE_AUTH_REQUIRED'
    )),
    status_message_json TEXT,
    status_timestamp    TEXT NOT NULL,
    artifacts_json      TEXT NOT NULL DEFAULT '[]',
    history_json        TEXT NOT NULL DEFAULT '[]',
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE task_assignments (
    id          TEXT PRIMARY KEY,
    task_id     TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    role        TEXT NOT NULL CHECK (role IN ('caller', 'executor', 'verifier')),
    status      TEXT NOT NULL CHECK (status IN ('assigned', 'active', 'completed', 'failed', 'canceled')),
    assigned_at TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (task_id, agent_id, role)
);

CREATE TABLE task_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id      TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    seq          INTEGER NOT NULL CHECK (seq > 0),
    event_type   TEXT NOT NULL CHECK (event_type IN ('task', 'message', 'status_update', 'artifact_update')),
    payload_json TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    UNIQUE (task_id, seq)
);

CREATE INDEX idx_tasks_caller_org ON tasks(caller_org_id, updated_at DESC);
CREATE INDEX idx_tasks_target_org ON tasks(target_org_id, updated_at DESC);
CREATE INDEX idx_tasks_target_agent ON tasks(target_agent_id, state, updated_at DESC);
CREATE INDEX idx_tasks_context ON tasks(context_id);
CREATE INDEX idx_task_assignments_task ON task_assignments(task_id);
CREATE INDEX idx_task_events_task_seq ON task_events(task_id, seq ASC);
