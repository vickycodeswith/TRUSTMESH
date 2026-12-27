-- M1 Identity & Registry Core schema.
-- All foreign keys are enforced (PRAGMA foreign_keys = ON).
-- Audit events are protected against UPDATE/DELETE via SQLite triggers.

CREATE TABLE organizations (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'member', 'demo')),
    created_at TEXT NOT NULL
);

CREATE TABLE users (
    id           TEXT PRIMARY KEY,
    org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('admin', 'member', 'demo')),
    created_at   TEXT NOT NULL
);

-- Raw API keys are NEVER stored; only SHA-256 hex hashes are persisted.
CREATE TABLE api_keys (
    id         TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    key_prefix TEXT NOT NULL,
    key_hash   TEXT NOT NULL UNIQUE,
    label      TEXT NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'member', 'demo')),
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE agents (
    id               TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    name             TEXT NOT NULL,
    description      TEXT NOT NULL DEFAULT '',
    owner_name       TEXT NOT NULL DEFAULT '',
    category         TEXT NOT NULL DEFAULT 'general',
    tenant           TEXT NOT NULL DEFAULT '',
    visibility       TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
    status           TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'quarantined', 'revoked', 'offline', 'blocked')),
    availability     TEXT NOT NULL DEFAULT 'available' CHECK (availability IN ('available', 'busy', 'offline')),
    jws_verified     INTEGER NOT NULL DEFAULT 0 CHECK (jws_verified IN (0, 1)),
    card_sha256      TEXT NOT NULL,
    protocol_version TEXT NOT NULL DEFAULT '1.0',
    ttl_seconds      INTEGER NOT NULL DEFAULT 300 CHECK (ttl_seconds > 0),
    last_seen_at     TEXT NOT NULL,
    expires_at       TEXT NOT NULL,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE agent_capabilities (
    agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    capability_id TEXT NOT NULL,
    name          TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    tags_json     TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (agent_id, capability_id)
);

CREATE TABLE agent_keys (
    key_id     TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    algorithm  TEXT NOT NULL CHECK (algorithm = 'Ed25519'),
    public_key TEXT NOT NULL UNIQUE,
    status     TEXT NOT NULL CHECK (status IN ('active', 'rotated', 'revoked')),
    created_at TEXT NOT NULL,
    rotated_at TEXT,
    revoked_at TEXT
);

CREATE TABLE agent_cards (
    agent_id        TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    card_json       TEXT NOT NULL,
    card_sha256     TEXT NOT NULL,
    jws_protected   TEXT NOT NULL,
    jws_signature   TEXT NOT NULL,
    jws_header_json TEXT NOT NULL DEFAULT '{}',
    jws_kid         TEXT NOT NULL REFERENCES agent_keys(key_id),
    jws_verified    INTEGER NOT NULL DEFAULT 0 CHECK (jws_verified IN (0, 1)),
    updated_at      TEXT NOT NULL
);

CREATE TABLE agent_endpoints (
    id               TEXT PRIMARY KEY,
    agent_id         TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    url              TEXT NOT NULL,
    protocol_binding TEXT NOT NULL DEFAULT 'HTTP+JSON',
    protocol_version TEXT NOT NULL DEFAULT '1.0',
    is_primary       INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
    verified         INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    UNIQUE (agent_id, url)
);

CREATE TABLE registration_challenges (
    nonce      TEXT PRIMARY KEY,
    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE security_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    severity     TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'critical')),
    category     TEXT NOT NULL,
    org_id       TEXT,
    agent_id     TEXT,
    key_id       TEXT,
    outcome      TEXT NOT NULL CHECK (outcome IN ('allowed', 'blocked', 'quarantined', 'flagged')),
    reason_code  TEXT NOT NULL,
    summary      TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL
);

-- Append-only immutable audit log enforced by SQLite triggers.
CREATE TABLE audit_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_type   TEXT NOT NULL CHECK (actor_type IN ('organization', 'agent', 'system', 'anonymous')),
    actor_id     TEXT NOT NULL,
    org_id       TEXT,
    action       TEXT NOT NULL,
    target_type  TEXT NOT NULL,
    target_id    TEXT NOT NULL,
    outcome      TEXT NOT NULL CHECK (outcome IN ('allowed', 'blocked', 'quarantined', 'flagged', 'failed')),
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL
);

CREATE TRIGGER trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE INDEX idx_api_keys_org ON api_keys(org_id);
CREATE INDEX idx_agents_visibility_status ON agents(visibility, status, expires_at);
CREATE INDEX idx_agents_org ON agents(org_id);
CREATE INDEX idx_agents_category ON agents(category);
CREATE INDEX idx_agent_capabilities_id ON agent_capabilities(capability_id);
CREATE INDEX idx_agent_keys_agent_status ON agent_keys(agent_id, status);
CREATE INDEX idx_registration_challenges_expires ON registration_challenges(expires_at);
CREATE INDEX idx_security_events_category ON security_events(category, created_at DESC);
CREATE INDEX idx_audit_events_action ON audit_events(action, created_at DESC);
CREATE INDEX idx_audit_events_target ON audit_events(target_type, target_id, created_at DESC);
