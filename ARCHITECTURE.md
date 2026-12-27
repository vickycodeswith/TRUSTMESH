# TRUSTMESH — Technical Architecture

**Status:** Draft v0.1 (Architecture only — no application code generated yet)
**Date:** 2026-12-27
**Protocol Target:** Canonical **A2A v1.0.1** (`lf.a2a.v1`, from `references/A2A/specification/a2a.proto`)
**Stack:** Go backend · Next.js + TypeScript frontend · SQLite (pure Go, `modernc.org/sqlite`)
**Target Local Host:** Apple M2 Mac, 8 GB RAM, macOS 27.3

---

## Locked Architectural Decisions & Attribution Rules

| Decision | Choice |
|---|---|
| Protocol | Canonical **A2A v1.0.1** (`SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, `SubscribeToTask`, `GetExtendedAgentCard`, `/.well-known/agent-card.json`, ProtoJSON `camelCase` + `SCREAMING_SNAKE_CASE`, flattened `Part`, `ROLE_*`, `TASK_STATE_*`). |
| Backend | **Go** (single repo module, pure-Go SQLite with `CGO_ENABLED=0`). |
| Frontend | **Next.js (App Router) + TypeScript** (strict mode, Tailwind CSS). |
| Initial Database | **SQLite** (WAL mode, `busy_timeout=5000`, foreign keys enforced, `0600` file permissions). |
| Reference Repos | `references/AgentExchange`, `references/peerclaw`, `references/A2A`, `references/omni-agent` remain **strictly unchanged**. No code copied. No PeerClaw sub-repos cloned. |
| Attribution & Licenses | Maintain `THIRD_PARTY_NOTICES.md` preserving original attribution for A2A (Apache 2.0, Linux Foundation / Google LLC), and any concepts informed by AgentExchange (Apache 2.0, Ziga Medved), omni-agent (MIT, Avinash Anish & Nihaal SP), and PeerClaw public docs (root Apache 2.0; **`peerclaw-server` BSL 1.1 explicitly excluded**). |

### Hackathon Mission

Deliver a working multi-agent trust network where **three agents**:
1. **Register and establish verifiable Ed25519 identities** with RFC 7515 JWS-signed A2A v1.0.1 AgentCards.
2. **Discover each other** through a trust-aware registry (filtering by skill, status, verification, and minimum trust score).
3. **Collaborate on a real multi-step task** over canonical A2A v1.0.1 (`POST /message:send`, `POST /message:stream`, `GET /tasks/{id}`, SSE updates).
4. **Actively resist and visibly surface**:
   - **Impersonation** (spoofed agent IDs, tampered AgentCards, missing/invalid signatures, replayed nonces).
   - **Fake reviews** (unbacked reviews without a verified completed task, duplicate reviews, self-reviews, Sybil/same-org collusion).
   - **Bad work** (output contract/schema failures, empty or tampered artifacts, failed independent verification) leading to measurable trust score drops and automatic re-routing away from untrusted peers.

---

## High-Level System Architecture

```mermaid
flowchart LR
    UI["Next.js Web Console\n(:3000)"] -->|REST + SSE\nTrustMesh API| HUB["TRUSTMESH Hub\nGo Service (:8080)"]
    UI -->|Read-only demo triggers\nvia Hub| HUB

    HUB --> DB[("SQLite DB\n(WAL, 0600)\ntrustmesh.db")]
    HUB --> NONCE[("SQLite Nonce DB\n(WAL, 0600)\nnonces.db")]

    subgraph AGENTS["Demo Agents (Single Process `cmd/agents` or Separate Ports)"]
        A1["Coordinator Agent\n(:8101) Ed25519"]
        A2["Researcher Agent\n(:8102) Ed25519"]
        A3["Verifier/Writer Agent\n(:8103) Ed25519"]
    end

    A1 -.->|"1. PoP Register + JWS Card"| HUB
    A2 -.->|"1. PoP Register + JWS Card"| HUB
    A3 -.->|"1. PoP Register + JWS Card"| HUB

    A1 -->|"2. Discover (minTrust)"| HUB
    A1 -->|"3. A2A v1.0.1 Task\n(Signed Envelope)"| HUB
    HUB -->|"4. Verified Forward +\nSSRF Guard + Receipt"| A2
    HUB -->|"4. Verified Forward +\nSSRF Guard + Receipt"| A3
    A1 -->|"5. Task-Bound Review"| HUB
    A3 -->|"5. Verification Verdict"| HUB

    ATK["Simulated Attacker Harness\n(CLI / Demo Action)"] -.->|"Spoof / Replay /\nFake Review / Bad Work"| HUB
```

**Design principle:** For the hackathon, the **TRUSTMESH Hub** acts as the **trust control plane + verified A2A v1.0.1 router/observer** (single source of truth for identities, receipts, reviews, verification verdicts, and live SSE events), while the three agents remain **true A2A v1.0.1 HTTP servers** exposing `/.well-known/agent-card.json` and canonical `A2AService` REST/JSON-RPC endpoints.

---

## 1. Proposed Application Folder Structure

Everything lives inside `app/` (`references/` is untouched).

```text
app/
├── REPOSITORY_AUDIT.md              # Completed audit
├── ARCHITECTURE.md                  # This document
├── THIRD_PARTY_NOTICES.md           # Preserved licenses & attribution
├── README.md                        # Quickstart & hackathon demo script
├── Makefile                         # Single-command build/dev/test/demo targets
├── .env.example                     # Safe local defaults (zero real secrets)
├── .gitignore
│
├── backend/                         # Go module: trustmesh
│   ├── go.mod
│   ├── go.sum
│   ├── cmd/
│   │   ├── hub/                     # TRUSTMESH Hub HTTP server (:8080)
│   │   │   └── main.go
│   │   ├── agents/                  # Lightweight runner hosting the 3 demo agents
│   │   │   └── main.go              #   (:8101 coordinator, :8102 researcher, :8103 verifier)
│   │   ├── tmcli/                   # Operator & attacker simulation CLI
│   │   │   └── main.go              #   (keygen, register, discover, demo-attack)
│   │   └── genkeys/                 # Optional one-shot Ed25519 demo key generator
│   │       └── main.go
│   │
│   ├── internal/
│   │   ├── config/                  # Env-driven config validation & safe defaults
│   │   ├── crypto/                  # Ed25519 keys, RFC 8785 JCS, RFC 7515 JWS (EdDSA), SHA-256
│   │   ├── a2a/                     # Canonical A2A v1.0.1 types, ProtoJSON codec, errors
│   │   │   ├── types.go             #   AgentCard, Task, Message, Part, Artifact, StreamResponse
│   │   │   ├── validation.go        #   Strict v1.0.1 field & enum validation
│   │   │   ├── http_handler.go      #   Canonical HTTP+JSON routes (+ /{tenant}/...)
│   │   │   ├── jsonrpc_handler.go   #   Canonical JSON-RPC 2.0 dispatch (SendMessage, etc.)
│   │   │   ├── sse.go               #   text/event-stream writer & parser
│   │   │   └── client.go            #   Signed A2A v1.0.1 client
│   │   ├── auth/                    # Operator sessions/tokens (SHA-256 hashed), RBAC, PoP challenges
│   │   ├── nonce/                   # Durable SQLite replay cache + symlink-safe path checks
│   │   ├── security/                # SSRF URL/IP guard, body limits, rate limiter, redaction
│   │   ├── store/                   # SQLite connection setup, migrations, typed repositories
│   │   │   ├── db.go
│   │   │   ├── migrations/          #   001_init.sql, 002_indexes.sql (embedded via embed.FS)
│   │   │   ├── orgs.go
│   │   │   ├── agents.go
│   │   │   ├── tasks.go
│   │   │   ├── receipts.go
│   │   │   ├── reviews.go
│   │   │   ├── verifications.go
│   │   │   ├── reputation.go
│   │   │   └── audit.go
│   │   ├── registry/                # Agent registration, PoP verification, discovery, TTL reaper
│   │   ├── router/                  # Verified A2A proxy, receipts, timeout/size limits, SSE relay
│   │   ├── verifier/                # Output contract checker (schema, citations, SHA-256, rubric)
│   │   ├── reputation/              # Trust score engine (EWMA, confidence, Sybil damping, decay)
│   │   ├── events/                  # In-process pub/sub + filtered SSE hub for dashboard
│   │   ├── api/                     # TRUSTMESH REST API (/tm/v1/*) + middleware + CORS
│   │   ├── demo/                    # Controlled attack/demo scenario runner (local-only flag)
│   │   └── agents/                  # Three collaborative demo agents (no external LLM required)
│   │       ├── coordinator/         #   Plans task, discovers peers, delegates, reviews, re-routes
│   │       ├── researcher/          #   Extracts cited facts from bundled local corpus (or optional LLM)
│   │       └── verifier/            #   Synthesizes report + independently audits evidence/schema
│   │
│   └── data/                        # Gitignored runtime files (created locally)
│       ├── trustmesh.db
│       ├── nonces.db
│       └── keys/                    # Ed25519 demo private keys (mode 0600, gitignored)
│
├── frontend/                        # Next.js 14/15 App Router + TypeScript
│   ├── package.json
│   ├── tsconfig.json
│   ├── next.config.ts               # No wildcard image remotePatterns; API proxy rewrite option
│   ├── tailwind.config.ts
│   └── src/
│       ├── app/
│       │   ├── layout.tsx
│       │   ├── page.tsx             # Overview / Live Mesh Topology & Trust KPIs
│       │   ├── agents/
│       │   │   ├── page.tsx         # Registry Directory (trust scores, verification badges)
│       │   │   └── [id]/page.tsx    # Agent Detail (AgentCard, JWS status, receipts, reviews)
│       │   ├── tasks/
│       │   │   ├── page.tsx         # Task Explorer (A2A lifecycle, contracts, verdicts)
│       │   │   └── [id]/page.tsx    # Task Trace (messages, artifacts, receipt hash, reviews)
│       │   ├── demo/
│       │   │   └── page.tsx         # Hackathon Control Room (Run task + trigger attacks)
│       │   └── security/
│       │       └── page.tsx         # Security & Audit Log (rejected spoofs, replays, fake reviews)
│       ├── components/
│       │   ├── ui/                  # Base primitives (Card, Badge, Button, Table, Modal, Tabs)
│       │   ├── mesh/                # SVG/Canvas 3-agent topology + live message pulses
│       │   ├── trust/               # TrustScoreGauge, BreakdownBar, VerificationBadge, JwsInspector
│       │   ├── tasks/               # TaskTimeline, ArtifactViewer, VerdictCard, ContractDiff
│       │   ├── security/            # AuditEventTable, AttackScenarioCard
│       │   └── layout/              # Sidebar, Header, LiveStatusIndicator
│       ├── lib/
│       │   ├── api.ts               # Typed fetch client for Hub /tm/v1/*
│       │   ├── sse.ts               # Reconnecting EventSource hook with cleanup
│       │   ├── types.ts             # Shared DTOs matching Hub responses
│       │   └── format.ts            # Dates, hashes, trust deltas
│       └── test/                    # Vitest component/util tests
│
└── docs/
    ├── DEMO_SCRIPT.md               # 3-minute hackathon pitch & click-by-click demo
    └── A2A_CONFORMANCE.md           # Mapping to A2A v1.0.1 spec + SubscribeToTask note
```

---

## 2. Backend Service Architecture

### Runtime Components (Lean for 8 GB M2)

Two small Go binaries (total RSS target: **< 100 MB**):
1. **`hub` (`:8080`)** — Control plane + verified A2A v1.0.1 gateway:
   - Registry & PoP Identity Service
   - Verified A2A v1.0.1 Router (HTTP+JSON + JSON-RPC 2.0 + SSE streaming)
   - Execution Receipt & Contract Verifier
   - Reputation & Anti-Gaming Engine
   - Durable Replay Protection (`nonces.db`)
   - Audit Log & Scoped Event Stream (SSE)
2. **`agents` (`:8101`, `:8102`, `:8103`)** — Hosts the three independent A2A v1.0.1 HTTP servers in one lightweight Go process (each has its own Ed25519 keypair, AgentCard, `http.ServeMux`, and task store, communicating **only over HTTP via the Hub**, never via shared in-memory state). Can also run as 3 separate processes using `--only=coordinator|researcher|verifier`.

### Clean Layering Inside `backend/internal/`

```mermaid
flowchart TB
    HTTP["Transport Layer\ninternal/api (/tm/v1/*)\ninternal/a2a (A2A v1.0.1)"]
    MW["Security Middleware\nAuth · SigVerify · Nonce · RateLimit · BodyCap · Audit"]
    SVC["Domain Services\nregistry · router · verifier · reputation · events · demo"]
    CRYPTO["Crypto & Policy\ninternal/crypto (Ed25519/JCS/JWS)\ninternal/security (SSRF/Limits)"]
    REPO["Persistence Layer\ninternal/store (trustmesh.db)\ninternal/nonce (nonces.db)"]

    HTTP --> MW --> SVC
    MW --> CRYPTO
    SVC --> CRYPTO
    SVC --> REPO
```

### TrustMesh Control-Plane REST API (`/tm/v1/*`)

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /tm/v1/health` | Public | Liveness, DB check, protocol version (`1.0.1`) |
| `POST /tm/v1/orgs` | Admin / Invite | Create organization (returns API key **once**; stored SHA-256 hashed) |
| `GET /tm/v1/orgs/me` | Org Bearer | Current org metadata & role |
| `POST /tm/v1/agents/challenges` | Org Bearer | Issue single-use PoP registration nonce (`ttl=120s`) |
| `POST /tm/v1/agents` | Org Bearer + PoP Sig | Register agent with JWS-signed A2A v1.0.1 `AgentCard` + Ed25519 public key |
| `GET /tm/v1/agents` | Org Bearer / Demo Read | Discover agents (`skill`, `tag`, `minTrust`, `verified`, `status`, `includePrivate` scoped to own org) |
| `GET /tm/v1/agents/{id}` | Org Bearer / Demo Read | Agent detail, card, JWS status, trust breakdown (**enforces private visibility**) |
| `POST /tm/v1/agents/{id}/heartbeat` | Agent Ed25519 Sig | Refresh liveness (**ownership + signature required**) |
| `POST /tm/v1/agents/{id}/rotate-key` | Old + New Key Sig | Dual-signed key rotation preserving history & marking audit trail |
| `DELETE /tm/v1/agents/{id}` | Owner Org Bearer | Deregister / revoke agent key |
| `GET /tm/v1/agents/{id}/reputation` | Org Bearer / Demo Read | Score, confidence, breakdown, trend history, Sybil damping stats |
| `GET /tm/v1/tasks` | Scoped Org / Demo Read | List tasks visible to caller org (or public demo tasks) |
| `GET /tm/v1/tasks/{id}` | Scoped Org / Demo Read | Full task trace, contract, receipt hash, verification verdict, reviews |
| `POST /tm/v1/reviews` | Reviewer Agent Sig | Submit review (**requires valid `task_id` + matching receipt hash**) |
| `POST /tm/v1/verifications` | Verifier Agent Sig | Submit independent quality verification verdict for a task artifact |
| `GET /tm/v1/audit` | Admin / Demo Read | Security audit stream (spoofs blocked, replays blocked, fake reviews rejected, bad work flagged) |
| `GET /tm/v1/events` | Scoped Auth | Filtered SSE stream (never leaks private org agents/tasks) |
| `POST /tm/v1/demo/run-task` | Local Demo Mode Only | Triggers the 3-agent collaborative task via `coordinator` |
| `POST /tm/v1/demo/attacks/{kind}` | Local Demo Mode Only | Triggers controlled `impersonation`, `replay`, `fake-review`, or `bad-work` scenario (disabled unless `TM_DEMO_MODE=true`) |

### Error Handling & Observability
- Structured JSON logging via Go stdlib `log/slog` (automatically redacts `Authorization`, `TM-Signature`, API keys, private keys).
- Request timeouts (`ReadHeaderTimeout: 5s`, `ReadTimeout: 15s`, `WriteTimeout: 60s` excl. SSE, `IdleTimeout: 60s`), outbound client timeout (`30s`), graceful `SIGINT`/`SIGTERM` shutdown via `context.Context` + `sync.WaitGroup`.
- Response body cap (`4 MiB` default, `64 KiB` on AgentCards/reviews) to prevent OOM on an 8 GB Mac.
- **No external infrastructure required** (no Redis, Postgres, Docker, or Prometheus).

---

## 3. Database Schema and Relationships

### Storage Engine Configuration
- **Main DB:** `app/backend/data/trustmesh.db` (single writer connection pool or `MaxOpenConns(1)` for writes, `WAL` journal mode, `synchronous=NORMAL`, `busy_timeout=5000`, `foreign_keys=ON`, file mode `0600`).
- **Nonce DB:** `app/backend/data/nonces.db` (separate file validated against symlink/hardlink aliasing so replay state cannot collide with main DB transactions or lock contention).
- **Migrations:** Versioned SQL files embedded with `//go:embed` and tracked in `schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`.

### Entity-Relationship Diagram

```mermaid
erDiagram
    ORGS ||--o{ API_KEYS : owns
    ORGS ||--o{ AGENTS : registers
    AGENTS ||--o{ AGENT_KEYS : holds
    AGENTS ||--o{ AGENT_SKILLS : advertises
    AGENTS ||--o{ REGISTRATION_CHALLENGES : requests
    AGENTS ||--|| REPUTATION_STATE : has
    AGENTS ||--o{ REPUTATION_EVENTS : logs
    AGENTS ||--o{ TASKS : "calls / executes"
    TASKS ||--o{ TASK_EVENTS : emits
    TASKS ||--o| EXECUTION_RECEIPTS : proves
    TASKS ||--o{ VERIFICATIONS : checked_by
    TASKS ||--o{ REVIEWS : backed_by
    ORGS ||--o{ AUDIT_LOGS : scoped_to
```

### Core SQLite DDL (Summary of All Tables)

```sql
CREATE TABLE schema_migrations (
  version     INTEGER PRIMARY KEY,
  applied_at  TEXT NOT NULL
);

CREATE TABLE orgs (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  role        TEXT NOT NULL CHECK (role IN ('admin', 'member', 'demo')),
  created_at  TEXT NOT NULL
);

-- API keys are NEVER stored in plaintext; lookup is by SHA-256 hash.
CREATE TABLE api_keys (
  id           TEXT PRIMARY KEY,
  org_id       TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  key_prefix   TEXT NOT NULL,            -- e.g. 'tm_live_ab12' for display only
  key_hash     TEXT NOT NULL UNIQUE,     -- SHA-256 hex digest
  label        TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  revoked_at   TEXT
);

CREATE TABLE agents (
  id                 TEXT PRIMARY KEY,   -- e.g. 'agt_<uuid>'
  org_id             TEXT NOT NULL REFERENCES orgs(id),
  name               TEXT NOT NULL,
  tenant             TEXT NOT NULL DEFAULT '',
  endpoint_url       TEXT NOT NULL,      -- SSRF-validated base URL
  visibility         TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
  status             TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'quarantined', 'revoked', 'offline')),
  agent_card_json    TEXT NOT NULL,      -- Canonical ProtoJSON AgentCard (v1.0.1)
  card_sha256        TEXT NOT NULL,      -- Digest of JCS-canonicalized card (excl. signatures)
  jws_verified       INTEGER NOT NULL DEFAULT 0 CHECK (jws_verified IN (0, 1)),
  protocol_version   TEXT NOT NULL DEFAULT '1.0',
  ttl_seconds        INTEGER NOT NULL DEFAULT 300,
  last_seen_at       TEXT NOT NULL,
  expires_at         TEXT NOT NULL,
  created_at         TEXT NOT NULL,
  UNIQUE (org_id, name)
);

CREATE TABLE agent_keys (
  key_id        TEXT PRIMARY KEY,        -- JWS `kid` = base64url(sha256(pubkey)[:16])
  agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  algorithm     TEXT NOT NULL CHECK (algorithm = 'Ed25519'),
  public_key    TEXT NOT NULL UNIQUE,    -- base64url raw 32-byte Ed25519 pubkey
  status        TEXT NOT NULL CHECK (status IN ('active', 'rotated', 'revoked')),
  created_at    TEXT NOT NULL,
  revoked_at    TEXT
);

CREATE TABLE agent_skills (
  agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  skill_id      TEXT NOT NULL,
  skill_name    TEXT NOT NULL,
  tags_json     TEXT NOT NULL,           -- JSON array of lowercase tags
  PRIMARY KEY (agent_id, skill_id)
);

CREATE TABLE registration_challenges (
  nonce         TEXT PRIMARY KEY,
  org_id        TEXT NOT NULL REFERENCES orgs(id),
  agent_name    TEXT NOT NULL,
  public_key    TEXT NOT NULL,
  expires_at    INTEGER NOT NULL,        -- unix seconds
  used_at       TEXT
);

CREATE TABLE tasks (
  id                 TEXT PRIMARY KEY,   -- A2A Task.id
  context_id         TEXT NOT NULL,      -- A2A Task.contextId
  tenant             TEXT NOT NULL DEFAULT '',
  caller_agent_id    TEXT NOT NULL REFERENCES agents(id),
  caller_org_id      TEXT NOT NULL REFERENCES orgs(id),
  target_agent_id    TEXT NOT NULL REFERENCES agents(id),
  target_org_id      TEXT NOT NULL REFERENCES orgs(id),
  skill_id           TEXT,
  state              TEXT NOT NULL CHECK (state IN (
                       'TASK_STATE_UNSPECIFIED','TASK_STATE_SUBMITTED','TASK_STATE_WORKING',
                       'TASK_STATE_COMPLETED','TASK_STATE_FAILED','TASK_STATE_CANCELED',
                       'TASK_STATE_INPUT_REQUIRED','TASK_STATE_REJECTED','TASK_STATE_AUTH_REQUIRED'
                     )),
  contract_json      TEXT,               -- Optional output contract (schema/required fields/checks)
  request_sha256     TEXT NOT NULL,
  response_sha256    TEXT,
  latest_artifact_json TEXT,
  latency_ms         INTEGER,
  created_at         TEXT NOT NULL,
  updated_at         TEXT NOT NULL
);

CREATE TABLE task_events (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id      TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  seq          INTEGER NOT NULL,
  event_type   TEXT NOT NULL,            -- status_update | artifact_update | message | routed
  payload_json TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  UNIQUE (task_id, seq)
);

-- Cryptographic proof that caller_agent invoked target_agent and received a hashed result.
-- Reviews MUST reference a valid receipt.
CREATE TABLE execution_receipts (
  task_id           TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
  receipt_hash      TEXT NOT NULL UNIQUE, -- sha256(task_id|caller|target|req_sha|resp_sha|state|ts)
  caller_sig        TEXT,                 -- optional caller Ed25519 signature over receipt_hash
  target_sig        TEXT,                 -- optional target Ed25519 signature over receipt_hash
  hub_sig           TEXT NOT NULL,        -- hub Ed25519 signature over receipt_hash
  created_at        TEXT NOT NULL
);

-- Objective quality checks (automated contract check and/or independent verifier agent).
CREATE TABLE verifications (
  id                 TEXT PRIMARY KEY,
  task_id            TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  subject_agent_id   TEXT NOT NULL REFERENCES agents(id),
  verifier_agent_id  TEXT,                -- NULL if Hub automated contract verifier
  verifier_type      TEXT NOT NULL CHECK (verifier_type IN ('automated_contract', 'peer_verifier')),
  verdict            TEXT NOT NULL CHECK (verdict IN ('PASS', 'FAIL', 'TAMPERED')),
  score              REAL NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
  evidence_json      TEXT NOT NULL,       -- Failed checks, missing citations, hash mismatch details
  verifier_sig       TEXT,                -- Required when verifier_type = 'peer_verifier'
  created_at         TEXT NOT NULL
);

-- Reviews are strictly bound to a completed/failed task execution receipt.
CREATE TABLE reviews (
  id                 TEXT PRIMARY KEY,
  task_id            TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  receipt_hash       TEXT NOT NULL REFERENCES execution_receipts(receipt_hash),
  reviewer_agent_id  TEXT NOT NULL REFERENCES agents(id),
  reviewer_org_id    TEXT NOT NULL REFERENCES orgs(id),
  subject_agent_id   TEXT NOT NULL REFERENCES agents(id),
  subject_org_id     TEXT NOT NULL REFERENCES orgs(id),
  rating             REAL NOT NULL CHECK (rating >= 0.0 AND rating <= 1.0),
  outcome_tag        TEXT NOT NULL CHECK (outcome_tag IN ('accurate','partial','bad_work','timeout','invalid_output')),
  comment            TEXT NOT NULL DEFAULT '',
  effective_weight   REAL NOT NULL,       -- Computed after Sybil/same-org/confidence damping
  reviewer_sig       TEXT NOT NULL,       -- Ed25519 sig over canonical review payload
  created_at         TEXT NOT NULL,
  CHECK (reviewer_agent_id <> subject_agent_id),
  UNIQUE (task_id, reviewer_agent_id)
);

CREATE TABLE reputation_state (
  agent_id             TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
  trust_score          REAL NOT NULL DEFAULT 0.50, -- [0.0, 1.0] Bayesian prior
  identity_score       REAL NOT NULL DEFAULT 0.0,
  reliability_score    REAL NOT NULL DEFAULT 0.50,
  review_score         REAL NOT NULL DEFAULT 0.50,
  verification_score   REAL NOT NULL DEFAULT 0.50,
  total_tasks          INTEGER NOT NULL DEFAULT 0,
  verified_passes      INTEGER NOT NULL DEFAULT 0,
  verified_fails       INTEGER NOT NULL DEFAULT 0,
  tampered_events      INTEGER NOT NULL DEFAULT 0,
  confidence           REAL NOT NULL DEFAULT 0.0,  -- Grows with distinct-org verified interactions
  quarantined          INTEGER NOT NULL DEFAULT 0 CHECK (quarantined IN (0, 1)),
  updated_at           TEXT NOT NULL
);

CREATE TABLE reputation_events (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id       TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  task_id        TEXT REFERENCES tasks(id),
  source_type    TEXT NOT NULL,           -- identity | task_outcome | verification | review | penalty | decay
  delta          REAL NOT NULL,
  score_after    REAL NOT NULL,
  reason         TEXT NOT NULL,
  created_at     TEXT NOT NULL
);

CREATE TABLE audit_logs (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  severity       TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'critical')),
  category       TEXT NOT NULL,           -- impersonation | replay | fake_review | bad_work | ssrf | auth | key_rotation | system
  org_id         TEXT,
  agent_id       TEXT,
  task_id        TEXT,
  outcome        TEXT NOT NULL CHECK (outcome IN ('allowed', 'blocked', 'quarantined', 'flagged')),
  summary        TEXT NOT NULL,
  details_json   TEXT NOT NULL,
  created_at     TEXT NOT NULL
);
```

### Separate Nonce Replay DB (`nonces.db`)
```sql
CREATE TABLE used_nonces (
  sender_key_id  TEXT NOT NULL,
  nonce          TEXT NOT NULL,
  expires_at     INTEGER NOT NULL,
  PRIMARY KEY (sender_key_id, nonce)
);
CREATE INDEX idx_used_nonces_expires_at ON used_nonces(expires_at);
```

### Key Indexes (`002_indexes.sql`)
- `agents(status, visibility, expires_at)`
- `agent_skills(skill_id)`
- `tasks(caller_org_id, created_at DESC)`, `tasks(target_agent_id, state, created_at DESC)`
- `reviews(subject_agent_id, created_at DESC)`, `reviews(reviewer_org_id, subject_agent_id)`
- `verifications(subject_agent_id, verdict, created_at DESC)`
- `reputation_events(agent_id, created_at DESC)`
- `audit_logs(category, outcome, created_at DESC)`

---

## 4. A2A v1.0.1 Integration Plan

### Normative Source of Truth
- Use **`references/A2A/specification/a2a.proto`** (`package lf.a2a.v1`) as the normative wire contract — **NOT** AgentExchange's custom `a2a_*` RPC names, and **NOT** stale v0.3 snippets in `docs/specification.md`.
- **Important interop rule (from audit):** In `a2a.proto:77`, `SubscribeToTask` is bound to **`GET /tasks/{id=*}:subscribe`**, whereas `docs/specification.md:1146,2801` lists `POST /tasks/{id}:subscribe`.
  - **TRUSTMESH decision:** Implement canonical **`GET /tasks/{id}:subscribe`** as primary (matching `a2a.proto` transcoding), and keep `POST /tasks/{id}:subscribe` either disabled by default or behind a strict compat flag (`TM_A2A_ALLOW_POST_SUBSCRIBE=false`) documented in `docs/A2A_CONFORMANCE.md`.

### Wire Format Requirements (v1.0.1 Strictly Enforced)
- Media types: `application/a2a+json` (accept `application/json` on inbound) and `text/event-stream` for streaming.
- JSON serialization: **ProtoJSON** (`camelCase` field names, `SCREAMING_SNAKE_CASE` enums, **no `kind` discriminator**).
- Roles: `ROLE_USER`, `ROLE_AGENT`.
- Task states: `TASK_STATE_SUBMITTED`, `TASK_STATE_WORKING`, `TASK_STATE_COMPLETED`, `TASK_STATE_FAILED`, `TASK_STATE_CANCELED`, `TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_REJECTED`, `TASK_STATE_AUTH_REQUIRED`.
- Flattened `Part`: `oneof { text, raw, url, data }` + optional `filename` and `mediaType`.
- Service parameter headers: `A2A-Version: 1.0` (reject unsupported major versions with `VersionNotSupportedError` / `-32009`) and `A2A-Extensions` (comma-separated URIs).
- Discovery URI: **`GET /.well-known/agent-card.json`** on every agent server AND proxied via Hub at `GET /a2a/{agentId}/.well-known/agent-card.json`.

### Bindings Implemented for Hackathon

| RPC (`lf.a2a.v1.A2AService`) | Hub Proxy HTTP+JSON Binding (+ `/{tenant}/...`) | JSON-RPC 2.0 Method | Hackathon Scope |
|---|---|---|---|
| `SendMessage` | `POST /a2a/{agentId}/message:send` | `SendMessage` | **Required (M2)** |
| `SendStreamingMessage` | `POST /a2a/{agentId}/message:stream` | `SendStreamingMessage` | **Required (M2)** |
| `GetTask` | `GET /a2a/{agentId}/tasks/{id}` | `GetTask` | **Required (M2)** |
| `ListTasks` | `GET /a2a/{agentId}/tasks` | `ListTasks` | **Required (M3)** |
| `CancelTask` | `POST /a2a/{agentId}/tasks/{id}:cancel` | `CancelTask` | **Required (M3)** |
| `SubscribeToTask` | `GET /a2a/{agentId}/tasks/{id}:subscribe` | `SubscribeToTask` | **Required (M3)** |
| `GetExtendedAgentCard` | `GET /a2a/{agentId}/extendedAgentCard` | `GetExtendedAgentCard` | **Optional (M5)** |
| `*TaskPushNotificationConfig` (4 RPCs) | `/a2a/{agentId}/tasks/{taskId}/pushNotificationConfigs...` | Matching PascalCase | **Deferred post-hackathon** (return `PushNotificationNotSupportedError` `-32003`) |

> **Note:** Each demo agent (`:8101`, `:8102`, `:8103`) also exposes the exact unprefixed canonical paths directly (`/.well-known/agent-card.json`, `/message:send`, `/message:stream`, `/tasks/{id}`, etc.) so any external A2A v1.0.1 client can talk to them.

### Error Mapping
Map all 9 canonical A2A errors cleanly (`TaskNotFoundError`, `TaskNotCancelableError`, `PushNotificationNotSupportedError`, `UnsupportedOperationError`, `ContentTypeNotSupportedError`, `InvalidAgentResponseError`, `ExtendedAgentCardNotConfiguredError`, `ExtensionSupportRequiredError`, `VersionNotSupportedError`) to HTTP status + JSON-RPC `-32001..-32009` + `google.rpc.ErrorInfo` (`domain: "a2a-protocol.org"`).

### Custom TRUSTMESH Extension URI (No Breaking Core Fields)
Because ProtoJSON drops unknown top-level fields, carry TRUSTMESH-specific contract/receipt metadata **strictly inside standard A2A extension points**:
- Extension URI: `urn:trustmesh:ext:trust:v1` (declared in `AgentCard.capabilities.extensions[]`).
- `metadata["urn:trustmesh:ext:trust:v1"]` holds optional `outputContract` (on request) and `executionReceipt` / `verificationSummary` (on response).
- Core `Message`, `Task`, `Part`, and `Artifact` objects stay 100% pure A2A v1.0.1.

### Three-Agent Real Task Workflow (Hackathon Demo)
Task: **"Evidence-Backed Technical Brief Verification"** (works 100% offline/deterministically from a bundled local corpus, with an **optional** pluggable LLM adapter if an API key is provided).
1. **`coordinator` (`:8101`)** receives a brief request (e.g., *"Analyze service reliability risks in corpus `incident-pack-01` and produce a cited JSON brief"*).
2. **`coordinator`** queries `GET /tm/v1/agents?skill=evidence-research&minTrust=0.55` and discovers **`researcher` (`:8102`)** (also verifies its JWS AgentCard).
3. **`coordinator`** sends an A2A v1.0.1 `SendStreamingMessage` task (with `outputContract`: required JSON schema, `>= 3` citations matching corpus doc IDs, SHA-256 digest). Hub verifies signatures, logs nonce, forwards to `:8102`, records `execution_receipt`.
4. **`coordinator`** discovers **`verifier` (`:8103`)** (`skill=quality-audit`) and sends the researcher's artifact + original contract for independent verification.
5. **`verifier`** checks schema, citation existence, factual consistency, and artifact hash; returns verified synthesis artifact + submits signed `POST /tm/v1/verifications` verdict (`PASS`/`FAIL`/`TAMPERED`).
6. **`coordinator`** submits a receipt-bound signed `POST /tm/v1/reviews` for `researcher` and `verifier`.
7. **Bad-work demo beat:** When a rogue/degraded agent returns fabricated citations or schema-invalid output, `verifier` + Hub automated checker mark it `FAIL`/`TAMPERED`, drop its trust score sharply, quarantine it below `minTrust`, and `coordinator` visibly **re-routes** to a healthy peer.

---

## 5. Agent Identity and Reputation Design

### 5.1 Verifiable Identity & Proof-of-Possession
- **Keypair:** Ed25519 (Go stdlib `crypto/ed25519`). Private key stored locally in mode `0600` files (never sent to Hub).
- **Key ID (`kid`):** `base64url(sha256(raw_ed25519_pubkey)[:16])` (stable, compact, collision-resistant).
- **AgentCard Signing (Canonical A2A v1.0.1 §8.4):**
  - Remove `signatures` field from `AgentCard` JSON.
  - Canonicalize using **RFC 8785 JCS** (deterministic key ordering, number/string escaping).
  - Sign with **RFC 7515 JWS** (`protected` header: `{"alg":"EdDSA","kid":"<kid>","typ":"JOSE"}`).
  - Attach inside `AgentCard.signatures[]`.
  - Verify on registration, on every card update, and client-side by `coordinator` before invoking a peer.
- **Proof-of-Possession (PoP) Registration:**
  1. Org requests `POST /tm/v1/agents/challenges` → receives single-use random 32-byte `nonce` (120s TTL).
  2. Agent signs canonical `("TRUSTMESH-POP-V1", org_id, agent_name, public_key, card_sha256, nonce)`.
  3. Hub verifies signature, consumes nonce atomically inside a SQLite transaction, verifies JWS on `AgentCard`, stores agent + `agent_keys`.
- **Per-Request Signed Envelope (Always ON — never optional!):**
  Every A2A/TM call carries HTTP headers:
  - `TM-Agent-Id: <caller_agent_id>`
  - `TM-Key-Id: <kid>`
  - `TM-Timestamp: <RFC3339 or unix seconds>` (max skew ±120s)
  - `TM-Nonce: <uuid-v4>` (atomic insert in `nonces.db`, duplicate = `401 REPLAY_DETECTED`)
  - `TM-Signature: <base64url Ed25519 sig>`
  Signed canonical string (newline-delimited, length-prefixed or canonical JSON to prevent ambiguity):
  ```text
  TRUSTMESH-REQ-V1
  {HTTP_METHOD}
  {CANONICAL_PATH_AND_QUERY}
  {TARGET_AGENT_ID}
  {TENANT}
  {TIMESTAMP}
  {NONCE}
  {HEX_SHA256_RAW_BODY}
  ```
  > **Why this fixes AgentExchange's flaws:** No JSON-key-ordering ambiguity on the outer envelope, no duplicate-key smuggling, no pre-0.2 raw byte-cut fallback, no optional-signature default, and strict binding of `TM-Agent-Id` to the authenticated `api_key`'s `org_id` and active `key_id`.
- **Key Rotation:** `POST /tm/v1/agents/{id}/rotate-key` requires **dual signatures** (old active key + new key) and records `rotated` status on the old key + audit log entry.

### 5.2 Reputation & Anti-Gaming Design

All component scores lie in `[0.0, 1.0]`. New agents start at neutral Bayesian prior `trust_score = 0.50`, `confidence = 0.0` (so they cannot outrank proven agents immediately, yet can be discovered in sandbox/onboarding tasks).

#### Composite Score Formula
$$
\text{TrustScore} = \text{clamp}_{[0,1]}\Big(
  0.15 \cdot I + 0.25 \cdot R_{\text{rel}} + 0.35 \cdot V + 0.25 \cdot S_{\text{rev}} - P_{\text{tamper}}
\Big)
$$
where:
- **$I$ (Identity Score):** `1.0` if Ed25519 PoP + valid JWS `AgentCardSignature` + active non-rotated/non-revoked key; `0.0` otherwise (unverified agents cannot enter `active` routing).
- **$R_{\text{rel}}$ (Reliability Score):** EWMA ($\alpha = 0.25$) over task execution outcomes (`COMPLETED = 1.0`, `CANCELED = neutral`, `FAILED/TIMEOUT = 0.0`).
- **$V$ (Verification Score):** EWMA ($\alpha = 0.30$) over **objective** contract checks (`automated_contract`) and signed independent `peer_verifier` verdicts (`PASS = score`, `FAIL = 0.0`).
- **$S_{\text{rev}}$ (Receipt-Backed Review Score):** Bayesian smoothed weighted average with prior `(m = 3.0, prior = 0.50)`:
  $$
  S_{\text{rev}} = \frac{m \cdot 0.50 + \sum_i w_i \cdot r_i}{m + \sum_i w_i}
  $$
- **$P_{\text{tamper}}$ (Severe Penalty):** `+0.25` per verified `TAMPERED` artifact or impersonation attempt (decays slowly over time), triggering **automatic quarantine** (`quarantined = 1`) if `trust_score < 0.35` or `tampered_events >= 1`.

#### Anti-Sybil & Fake-Review Weighting ($w_i$)
Every review `POST /tm/v1/reviews` **MUST** pass 6 hard gates before computing $w_i$:
1. Valid Ed25519 signature by `reviewer_agent_id` over the review payload.
2. `task_id` exists and is in a terminal state (`COMPLETED`, `FAILED`, or `REJECTED`).
3. `receipt_hash` matches `execution_receipts.receipt_hash` for `task_id`.
4. `reviewer_agent_id == task.caller_agent_id` AND `subject_agent_id == task.target_agent_id`.
5. `reviewer_agent_id != subject_agent_id` (no self-reviews).
6. No prior review exists for `(task_id, reviewer_agent_id)` (DB `UNIQUE` constraint).

If all 6 gates pass, the effective review weight is:
$$
w_i = w_{\text{org}} \cdot w_{\text{rep}} \cdot w_{\text{repeat}} \cdot w_{\text{age}}
$$
- **$w_{\text{org}}$ (Same-org collusion damping):** `0.10` if `reviewer_org_id == subject_org_id`, else `1.0`.
- **$w_{\text{rep}}$ (Reviewer credibility):** `0.25 + 0.75 * reviewer.trust_score` (new/low-trust reviewers have limited leverage).
- **$w_{\text{repeat}}$ (Pairwise saturation):** `1 / (1 + 0.5 * prior_reviews_from_same_org_to_same_subject_in_24h)` (prevents wash-trading bursts).
- **$w_{\text{age}}$ (Time decay):** `0.5^(age_days / 14)` so stale scores fade.

---

## 6. Threat Model and Security Controls

| Threat | Attack Vector (Hackathon Demo!) | Control in TRUSTMESH | Status / Evidence |
|---|---|---|---|
| **Agent Impersonation** | Attacker registers claiming to be `researcher`, modifies an `AgentCard`, or calls Hub with forged `TM-Agent-Id` | PoP challenge on registration; JWS `AgentCardSignature` verification; mandatory per-request Ed25519 signature bound to `api_key`'s `org_id` & active `key_id` | Logged in `audit_logs` (`impersonation`, `blocked`), HTTP `401/403` |
| **Replay Attack** | Attacker captures a valid signed request and resends it | ±120s timestamp skew check + atomic `PRIMARY KEY(sender_key_id, nonce)` insert in `nonces.db` (survives restarts) | Logged (`replay`, `blocked`), HTTP `401` |
| **Fake / Sybil Reviews** | Review submitted with fake/missing `task_id`, duplicate review, self-review, or same-org review spam | 6 hard receipt gates + DB `UNIQUE(task_id, reviewer_agent_id)` + `CHECK(reviewer <> subject)` + $w_{\text{org}}=0.10$ & pairwise saturation | Logged (`fake_review`, `blocked`), HTTP `403/409` |
| **Bad / Tampered Work** | Agent returns empty output, invalid JSON schema, fabricated citations, or altered artifact bytes | `outputContract` check (Hub automated verifier) + independent `verifier` agent verdict + SHA-256 digest verification | Logged (`bad_work`, `flagged`/`quarantined`), trust score drops, coordinator re-routes |
| **Private Agent / Tenant Leak** | Org A queries `GET /tm/v1/agents/{privateB}`, routes to it, or reads SSE `events` | Enforce `visibility='public' OR org_id=caller_org_id` on list, detail, route, stream, task, and **filtered SSE subscriptions** | Fixes AgentExchange's #1 authz flaw |
| **SSRF via `endpoint_url`** | Malicious agent registers `http://169.254.169.254/` or internal admin URL | Strict URL parser: `http/https` only, resolve DNS & block link-local/metadata/multicast/RFC1918 (except explicit `TM_ALLOW_LOOPBACK=true` for local `127.0.0.1` demo agents with allowlisted ports) | Fixes AgentExchange & omni-agent SSRF |
| **Credential Theft / Plaintext Keys** | DB dump exposes API keys; `?api_key=` leaks keys in logs/referers | Store SHA-256 key hashes only; **reject `?api_key=` query param** (use `Authorization: Bearer` header or `HttpOnly; SameSite=Lax` cookie for browser SSE) | Fixes AgentExchange plaintext/query-param leaks |
| **Dashboard XSS** | Malicious agent name/description/review contains `<script>` or HTML | React JSX auto-escaping, **zero `dangerouslySetInnerHTML`**, strict CSP header | Fixes AgentExchange `dashboard.go` XSS |
| **DoS / Memory Exhaustion** | Huge JSON payloads, slow loris, unbounded SSE clients on 8 GB Mac | `http.MaxBytesReader` (4 MiB / 64 KiB), server/client timeouts, bounded audit/event ring buffers, per-IP/org token-bucket rate limiter | Bounded RAM footprint |
| **Unintended Demo/Attack Endpoint Exposure** | Anyone triggers simulated attacks if Hub runs outside dev | `/tm/v1/demo/*` routes are **not mounted at all** unless `TM_DEMO_MODE=true` AND Hub binds `127.0.0.1` | Safe default posture |
| **Unsafe Tooling (from omni-agent lesson)** | Arbitrary JS/PowerShell/SQL execution | **Zero arbitrary code execution, shell, or raw SQL endpoints** in TRUSTMESH v0.1 | Eliminates RCE attack surface |

### Demo Security Rules
- **Local-only loopback allowlist:** When `TM_ALLOW_LOOPBACK=true` for local dev on M2, SSRF guard permits `127.0.0.1` / `localhost` **only on configured agent ports** (e.g. `8101-8199`), while still blocking `169.254.169.254`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1` unless configured, and non-HTTP schemes.
- **No secrets in git:** Demo keys are generated at runtime into `app/backend/data/keys/` (gitignored, mode `0600`).

---

## 7. Frontend Page and Component Structure

Built with **Next.js (App Router) + TypeScript + Tailwind CSS**, keeping dependencies minimal for fast builds on 8 GB RAM (no heavy 3D/WebGL/monaco libraries; crisp SVG topology + lightweight CSS animations).

### Pages

| Route | Purpose | Key Features |
|---|---|---|
| `/` | **Live Mesh Overview** | 3-agent interactive SVG topology showing real-time message pulses over A2A v1.0.1; KPI cards (Verified Agents, Tasks Completed, Attacks Blocked, Avg Trust Score); live SSE event feed. |
| `/agents` | **Agent Registry** | Searchable/filterable directory (`skill`, `minTrust`, `status`, `verified`), showing Ed25519 verification badge, JWS status, trust score gauge, quarantine banner. |
| `/agents/[id]` | **Agent Trust Profile** | Trust breakdown bars ($I, R_{\text{rel}}, V, S_{\text{rev}}, P_{\text{tamper}}$), reputation score history chart (simple SVG sparkline/area chart), verified A2A v1.0.1 `AgentCard` JSON viewer + JWS verification inspector, key rotation history, receipt-backed reviews table. |
| `/tasks` | **Task Explorer** | Filterable list of A2A tasks with state pills (`TASK_STATE_*`), caller → target, contract verdict (`PASS`/`FAIL`/`TAMPERED`), latency. |
| `/tasks/[id]` | **Task Trace & Proof** | Step-by-step A2A message/artifact timeline, output contract diff, execution receipt SHA-256 + signature badges, linked verification verdict & reviews. |
| `/demo` | **Hackathon Control Room** | One-click **Run 3-Agent Task** + 4 live attack buttons (**Spoof Identity**, **Replay Request**, **Submit Fake Review**, **Inject Bad Work**) with side-by-side expected vs. actual blocked/quarantined outcome and automatic re-routing highlight. |
| `/security` | **Security & Audit Log** | Live filterable table of `audit_logs` (`impersonation`, `replay`, `fake_review`, `bad_work`, `ssrf`), severity badges, sanitized JSON details drawer. |

### Key Shared Components
- `MeshTopology.tsx` — Clean SVG graph of `hub`, `coordinator`, `researcher`, `verifier` (and temporary `attacker` node on demo triggers) animated by SSE events.
- `TrustScoreGauge.tsx` & `BreakdownBar.tsx` — Visualizes composite score `[0–100]` and exact weighted factors ($I, R_{\text{rel}}, V, S_{\text{rev}}, P_{\text{tamper}}$).
- `JwsInspector.tsx` — Displays decoded JWS protected header (`alg: EdDSA`, `kid`), canonical card SHA-256, and verified/failed status.
- `ReceiptBadge.tsx` — Shows truncated `receipt_hash`, Hub signature status, and links directly to the backing task.
- `AuditEventTable.tsx` — Real-time stream of blocked attacks with clear plain-English explanations for judges.
- `LiveStatusIndicator.tsx` — Reflects SSE connection state & automatic reconnect with backoff.

### Browser Auth & Data Fetching
- For local hackathon dev, Hub authenticates browser reads via a read-only demo session cookie (`HttpOnly; SameSite=Lax`) set by the Next.js server / proxy rewrite or `Authorization: Bearer` header in server-side fetches — **never** storing admin secrets in `localStorage` and **never** passing API keys in query strings.
- Next.js `rewrites` proxy `/tm/v1/*` and `/a2a/*` to `http://127.0.0.1:8080` so the browser talks same-origin (eliminates CORS friction and wildcard CORS headers).

---

## 8. Development Milestones (Ordered by Hackathon Priority)

Target: Lean, demo-ready vertical slice first, then hardening & polish.

| Milestone | Priority | Deliverable | Exit Criteria / Demo Proof |
|---|---|---|---|
| **M0: Bootstrap & Tooling** | P0 | Install Go on M2, init `backend/go.mod` + `frontend/` Next.js app, write `THIRD_PARTY_NOTICES.md`, `.env.example`, `Makefile`, SQLite migrations | `go test ./...` and `npm run build` pass cleanly; `trustmesh.db` & `nonces.db` initialize with `0600` mode |
| **M1: Identity & Registry Core** | P0 | `internal/crypto` (Ed25519, JCS, JWS), `internal/nonce`, `internal/store`, `internal/registry` (PoP registration, discovery, TTL reaper, key rotation) + unit tests | Agent registers with signed AgentCard; tampered card & replayed nonce rejected with `401/403`; private agent hidden from other orgs |
| **M2: Canonical A2A v1.0.1 Transport & Router** | P0 | `internal/a2a` (ProtoJSON v1.0.1 types, HTTP+JSON + JSON-RPC + SSE), `internal/router` (SSRF guard, signed forwarding, `execution_receipts`) | External `curl` / client hits `GET /.well-known/agent-card.json` and `POST /a2a/{id}/message:send` & `:stream` and receives valid v1.0.1 responses + receipt hash |
| **M3: Three Collaborative Demo Agents** | P0 | `coordinator` (`:8101`), `researcher` (`:8102`), `verifier` (`:8103`) executing the offline/cited brief verification task end-to-end | Single command runs full 3-agent collaboration: discover → delegate → stream → verify → receipt created |
| **M4: Reputation, Receipts & Anti-Gaming** | P0 | `internal/verifier` (output contract checker), `internal/reputation` (EWMA, Bayesian reviews, Sybil damping, auto-quarantine), `/tm/v1/reviews`, `/tm/v1/verifications`, `/tm/v1/audit`, `/tm/v1/events` | All 4 attacks (`impersonation`, `replay`, `fake-review`, `bad-work`) deterministically blocked/penalized & trigger re-routing away from bad agent |
| **M5: Next.js Trust Console & Control Room** | P1 | `/`, `/agents`, `/agents/[id]`, `/tasks`, `/tasks/[id]`, `/demo`, `/security` wired to live SSE stream via same-origin rewrites | Live judge demo works from browser in < 3 minutes with animated 3-agent topology, score drops, and security log updates |
| **M6: Polish, Conformance & Pitch Prep** | P2 | `docs/A2A_CONFORMANCE.md`, `docs/DEMO_SCRIPT.md`, Vitest + Go `-race` tests, optional LLM adapter behind env flag, final security sanity pass | All unit/integration tests pass with `-race`; fresh clone runs in 2 commands; clean `git status` on `references/` |

---

## 9. Local Setup Plan — Apple M2 Mac (8 GB RAM)

### Verified Current Host Baseline
- **Hardware:** Apple M2, **8 GB RAM** (`8589934592` bytes) — **avoid Docker Desktop** during dev (saves ~2–3 GB RAM).
- **OS:** macOS 27.3.
- **Installed:** `node v24.19.0` (via nvm), `npm 11.17.0`, `protoc 33.0` (`/opt/anaconda3/bin/protoc`).
- **Missing (to install once architecture is approved):** **`go`** (not currently found on `PATH`). Optional: `pnpm`, `buf`.

### Lightweight Toolchain Requirements
- **Go 1.24+ (arm64)** (recommended: latest stable Go 1.24/1.25/1.26 via Homebrew `brew install go` — verify version; pure-Go `modernc.org/sqlite` works with `CGO_ENABLED=0`, zero Xcode CLT SQLite issues).
- **Node 20/22/24 LTS** (already have `v24.19.0` via nvm; verify Next.js compatibility or pin `node 22` via nvm if any package complains).
- **No Docker, no Postgres, no Redis, no Python ML stack needed.**

### Estimated RAM Budget (8 GB M2 Friendly)

| Process | Est. RSS | Notes |
|---|---|---|
| macOS + IDE/browser | ~3.5–4.5 GB | Keep unused browser tabs & Docker Desktop closed |
| Go `hub` (`:8080`) | ~25–45 MB | Pure Go + SQLite WAL |
| Go `agents` (`:8101–8103`) | ~25–45 MB | All 3 demo agents in 1 binary (or ~20 MB each if split) |
| Next.js dev server (`:3000`) | ~450–800 MB | Use `next dev --turbopack` (lower memory & faster on M2) or `next build && next start` (~120 MB) for demo day |
| **Total TRUSTMESH footprint** | **~500–900 MB dev / ~200 MB prod-mode** | Leaves generous headroom on 8 GB RAM |

### Planned Developer Workflow (Once Build Begins)
```bash
# Terminal 1 — Hub + Demo DBs (SQLite created automatically, mode 0600)
cd app && make hub

# Terminal 2 — Three Demo Agents (:8101 coordinator, :8102 researcher, :8103 verifier)
cd app && make agents

# Terminal 3 — Next.js Console (:3000, proxies /tm/v1/* and /a2a/* to :8080)
cd app && make web

# Demo day (lowest RAM):
cd app && make build && make demo-prod
```

### Env Defaults (`app/.env.example`)
- `TM_ADDR=127.0.0.1:8080`
- `TM_DB_PATH=./backend/data/trustmesh.db`
- `TM_NONCE_DB_PATH=./backend/data/nonces.db`
- `TM_DEMO_MODE=true` *(must be `false` outside local demos)*
- `TM_ALLOW_LOOPBACK=true` *(only allows loopback on `8101–8199`)*
- `TM_MAX_BODY_BYTES=4194304`
- `TM_LLM_PROVIDER=none` *(offline deterministic corpus by default; zero API keys required)*

---

## 10. Unresolved Technical Decisions (For Approval Before Coding)

1. **`Go` version to install & target:** `go` is not currently installed on this M2 Mac. Should we target latest stable Go (e.g., Go 1.24/1.25/1.26 via Homebrew), and should we stick with pure-Go `modernc.org/sqlite` (`CGO_ENABLED=0`)? *(Recommended: yes, pure-Go `modernc.org/sqlite`.)*
2. **Real task mode (deterministic vs. optional LLM):** Should the 3-agent hackathon task run **100% deterministically** against a bundled local evidence corpus (zero API keys, zero flakiness, instant demo, works offline) with an optional pluggable LLM provider hook, or require a live LLM API key? *(Recommended: deterministic default + optional LLM flag.)*
3. **Node 24 vs. Node 22 + Next.js version:** Host currently has Node `v24.19.0`. Should we scaffold with **Next.js 15** (best Node 24/Turbopack support) and `npm` (already installed, avoiding adding `pnpm`)?
4. **Canonical `SubscribeToTask` HTTP verb:** `a2a.proto:77` defines `GET /tasks/{id=*}:subscribe` while `docs/specification.md:1146,2801` says `POST`. Confirm we implement **`GET`** only (strict `a2a.proto` compliance) or support `POST` behind an opt-in flag. *(Recommended: `GET` only by default + flag documented in `docs/A2A_CONFORMANCE.md`.)*
5. **A2A Proto codegen vs. hand-authored minimal Go structs:** Should we hand-author clean `internal/a2a` Go structs with strict ProtoJSON serialization/validation tests (faster, zero `buf`/`googleapis` install) or pull `buf` + `googleapis` to generate code from `references/A2A/specification/a2a.proto`? *(Recommended: hand-author minimal v1.0.1 types for hackathon speed, validated against canonical JSON fixtures — can switch to `buf` codegen post-hackathon.)*
6. **Bad-work fallback peer:** To make automatic **re-routing** visually compelling in the demo, should we launch a **4th lightweight standby worker** (`researcher-backup` on `:8104`, or run `researcher-untrusted` alongside `researcher` on `:8104`) when triggering the bad-work scenario, while keeping the primary collaboration strictly 3 agents (`coordinator`, `researcher`, `verifier`)? *(Recommended: yes — 3 core trusted agents + optional rogue/backup peer spawned on demand in `/demo`.)*
7. **Browser auth UX for the hackathon demo:** Local-only demo cookie automatically minted by Next.js server/Hub (`TM_DEMO_MODE=true`) vs. an explicit operator login screen? *(Recommended: auto-minted read-only local session cookie for zero-friction judging when `TM_DEMO_MODE=true`, with real Bearer/cookie auth enforced whenever `TM_DEMO_MODE=false`.)*
8. **Hub license choice for `app/`:** Confirm license for TRUSTMESH itself (e.g., Apache 2.0 to align cleanly with A2A v1.0.1 and AgentExchange).
