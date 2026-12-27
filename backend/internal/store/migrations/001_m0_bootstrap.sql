-- M0 minimal bootstrap schema.
-- Domain tables (orgs, agents, keys, tasks, receipts, reviews, reputation, audit)
-- are intentionally deferred to Milestone M1+.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
