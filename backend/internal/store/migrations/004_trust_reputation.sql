-- M3 Trust & Reputation Engine tables.
-- Receipts, evidence records, and reputation events are immutable/append-only via SQLite triggers.

CREATE TABLE execution_receipts (
    id                     TEXT PRIMARY KEY,
    task_id                TEXT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE RESTRICT,
    requester_agent_id     TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    requester_org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    executor_agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    executor_org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    verifier_agent_id      TEXT REFERENCES agents(id) ON DELETE RESTRICT,
    reviewer_agent_id      TEXT REFERENCES agents(id) ON DELETE RESTRICT,
    caller_assignment_id   TEXT NOT NULL REFERENCES task_assignments(id) ON DELETE RESTRICT,
    executor_assignment_id TEXT NOT NULL REFERENCES task_assignments(id) ON DELETE RESTRICT,
    input_sha256           TEXT NOT NULL,
    output_sha256          TEXT NOT NULL,
    completion_status      TEXT NOT NULL CHECK (completion_status IN (
        'TASK_STATE_COMPLETED',
        'TASK_STATE_FAILED',
        'TASK_STATE_CANCELED',
        'TASK_STATE_REJECTED'
    )),
    completed_at           TEXT NOT NULL,
    evidence_sha256        TEXT NOT NULL,
    verdict                TEXT NOT NULL CHECK (verdict IN ('VERIFIED', 'PARTIALLY_VERIFIED', 'FAILED', 'TAMPERED')),
    receipt_hash           TEXT NOT NULL UNIQUE,
    hub_key_id             TEXT NOT NULL,
    hub_sig                TEXT NOT NULL,
    agent_sig              TEXT,
    created_at             TEXT NOT NULL
);

CREATE TRIGGER trg_execution_receipts_no_update
BEFORE UPDATE ON execution_receipts
BEGIN
    SELECT RAISE(ABORT, 'execution_receipts is immutable');
END;

CREATE TRIGGER trg_execution_receipts_no_delete
BEFORE DELETE ON execution_receipts
BEGIN
    SELECT RAISE(ABORT, 'execution_receipts is immutable');
END;

CREATE TABLE evidence_records (
    id                TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
    receipt_id        TEXT NOT NULL REFERENCES execution_receipts(id) ON DELETE RESTRICT,
    subject_agent_id  TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    verifier_type     TEXT NOT NULL CHECK (verifier_type IN ('hub_deterministic', 'peer_verifier')),
    verifier_agent_id TEXT REFERENCES agents(id) ON DELETE RESTRICT,
    verdict           TEXT NOT NULL CHECK (verdict IN ('VERIFIED', 'PARTIALLY_VERIFIED', 'FAILED', 'TAMPERED')),
    score             REAL NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
    checks_json       TEXT NOT NULL,
    evidence_sha256   TEXT NOT NULL,
    verifier_sig      TEXT,
    created_at        TEXT NOT NULL
);

CREATE TRIGGER trg_evidence_records_no_update
BEFORE UPDATE ON evidence_records
BEGIN
    SELECT RAISE(ABORT, 'evidence_records is immutable');
END;

CREATE TRIGGER trg_evidence_records_no_delete
BEFORE DELETE ON evidence_records
BEGIN
    SELECT RAISE(ABORT, 'evidence_records is immutable');
END;

CREATE TABLE reviews (
    id                TEXT PRIMARY KEY,
    task_id           TEXT NOT NULL REFERENCES tasks(id) ON DELETE RESTRICT,
    receipt_id        TEXT NOT NULL REFERENCES execution_receipts(id) ON DELETE RESTRICT,
    receipt_hash      TEXT NOT NULL REFERENCES execution_receipts(receipt_hash) ON DELETE RESTRICT,
    reviewer_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    reviewer_org_id   TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    subject_agent_id  TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    subject_org_id    TEXT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    rating            REAL NOT NULL CHECK (rating >= 0.0 AND rating <= 1.0),
    outcome_tag       TEXT NOT NULL CHECK (outcome_tag IN ('accurate', 'partial', 'bad_work', 'timeout', 'invalid_output')),
    comment           TEXT NOT NULL DEFAULT '',
    base_weight       REAL NOT NULL CHECK (base_weight >= 0.0 AND base_weight <= 1.0),
    effective_weight  REAL NOT NULL CHECK (effective_weight >= 0.0 AND effective_weight <= 1.0),
    sybil_risk_score  REAL NOT NULL CHECK (sybil_risk_score >= 0.0 AND sybil_risk_score <= 1.0),
    sybil_flags_json  TEXT NOT NULL DEFAULT '[]',
    reviewer_key_id   TEXT NOT NULL REFERENCES agent_keys(key_id),
    reviewer_sig      TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    CHECK (reviewer_agent_id <> subject_agent_id),
    UNIQUE (task_id, reviewer_agent_id)
);

CREATE TABLE reputation_events (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id          TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    task_id           TEXT REFERENCES tasks(id) ON DELETE RESTRICT,
    receipt_id        TEXT REFERENCES execution_receipts(id) ON DELETE RESTRICT,
    source_type       TEXT NOT NULL CHECK (source_type IN (
        'identity', 'verification', 'review', 'tamper_penalty', 'quarantine', 'recovery', 'recompute'
    )),
    delta             REAL NOT NULL,
    score_after       REAL NOT NULL CHECK (score_after >= 0.0 AND score_after <= 1.0),
    trust_state_after TEXT NOT NULL CHECK (trust_state_after IN (
        'UNVERIFIED', 'VERIFIED', 'TRUSTED', 'RESTRICTED', 'QUARANTINED'
    )),
    reason            TEXT NOT NULL,
    details_json      TEXT NOT NULL DEFAULT '{}',
    created_at        TEXT NOT NULL
);

CREATE TRIGGER trg_reputation_events_no_update
BEFORE UPDATE ON reputation_events
BEGIN
    SELECT RAISE(ABORT, 'reputation_events is append-only');
END;

CREATE TRIGGER trg_reputation_events_no_delete
BEFORE DELETE ON reputation_events
BEGIN
    SELECT RAISE(ABORT, 'reputation_events is append-only');
END;

CREATE TABLE reputation_snapshots (
    agent_id           TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    trust_score        REAL NOT NULL CHECK (trust_score >= 0.0 AND trust_score <= 1.0),
    identity_score     REAL NOT NULL CHECK (identity_score >= 0.0 AND identity_score <= 1.0),
    reliability_score  REAL NOT NULL CHECK (reliability_score >= 0.0 AND reliability_score <= 1.0),
    verification_score REAL NOT NULL CHECK (verification_score >= 0.0 AND verification_score <= 1.0),
    review_score       REAL NOT NULL CHECK (review_score >= 0.0 AND review_score <= 1.0),
    tamper_penalty     REAL NOT NULL CHECK (tamper_penalty >= 0.0 AND tamper_penalty <= 1.0),
    confidence         REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    evidence_count     INTEGER NOT NULL DEFAULT 0,
    verified_count     INTEGER NOT NULL DEFAULT 0,
    partial_count      INTEGER NOT NULL DEFAULT 0,
    failed_count       INTEGER NOT NULL DEFAULT 0,
    tampered_count     INTEGER NOT NULL DEFAULT 0,
    review_count       INTEGER NOT NULL DEFAULT 0,
    sybil_risk_score   REAL NOT NULL DEFAULT 0.0 CHECK (sybil_risk_score >= 0.0 AND sybil_risk_score <= 1.0),
    trust_state        TEXT NOT NULL CHECK (trust_state IN (
        'UNVERIFIED', 'VERIFIED', 'TRUSTED', 'RESTRICTED', 'QUARANTINED'
    )),
    explanation_json   TEXT NOT NULL DEFAULT '{}',
    updated_at         TEXT NOT NULL
);

CREATE INDEX idx_receipts_executor ON execution_receipts(executor_agent_id, created_at DESC);
CREATE INDEX idx_receipts_requester ON execution_receipts(requester_org_id, created_at DESC);
CREATE INDEX idx_evidence_subject ON evidence_records(subject_agent_id, created_at ASC);
CREATE INDEX idx_evidence_receipt ON evidence_records(receipt_id);
CREATE INDEX idx_reviews_subject ON reviews(subject_agent_id, created_at ASC);
CREATE INDEX idx_reviews_reviewer_subject ON reviews(reviewer_org_id, subject_agent_id, created_at DESC);
CREATE INDEX idx_reputation_events_agent ON reputation_events(agent_id, id DESC);
CREATE INDEX idx_reputation_snapshots_state ON reputation_snapshots(trust_state, trust_score DESC);
