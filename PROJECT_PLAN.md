# TRUSTMESH — Project Plan (M0–M8)

**Last updated:** 2026-12-28
**Protocol target:** Canonical **A2A v1.0.1** (`lf.a2a.v1`, `GET /tasks/{id}:subscribe`, `/.well-known/agent-card.json`, extension `urn:trustmesh:ext:trust:v1`)
**Stack:** Go `1.27.5` (`CGO_ENABLED=0`), `modernc.org/sqlite` (WAL), Next.js `15.5.31`, React `19`, TypeScript `5.7`, Tailwind CSS `3.4`, npm
**Target host:** Apple MacBook Air M2, 8 GB RAM (no Docker, Redis, or PostgreSQL)

> Note: This plan supersedes the coarser M0–M6 milestone numbering in `ARCHITECTURE.md` by adopting the canonical **M0–M8** delivery sequence.

---

## Core Product Modules

1. **Module 01 — Agent Marketplace:** Registration, profiles, owner/org isolation, capabilities, categories, visibility (`public`/`private`), endpoint verification, discovery/search, invocation, routing, usage stats, API auth, rate limiting.
2. **Module 02 — Identity & Trust Network:** Ed25519 keys, PoP registration, JWS-signed AgentCards (RFC 8785 JCS + RFC 7515 EdDSA), request signatures, durable replay protection, explainable Bayesian/EWMA reputation, receipt-backed reviews, trust badges, blocking, quarantine, recovery rules, suspicious activity detection.
3. **Module 03 — A2A v1.0.1 Communication:** Canonical AgentCards, ProtoJSON codec (`camelCase` + `SCREAMING_SNAKE_CASE`, flattened `Part`, no `kind` discriminator), HTTP+JSON & JSON-RPC 2.0 bindings, SSE streaming, canonical `GET SubscribeToTask`, `A2A-Version: 1.0`, canonical error codes (`-32001..-32009`), extension `urn:trustmesh:ext:trust:v1`.
4. **Module 04 — Multi-Agent Orchestration:** `coordinator`, `researcher`, `verifier`, plus isolated temporary `rogue/backup` worker for controlled attack demos. Deterministic offline local corpus by default (`TM_LLM_PROVIDER=none`), automatic partner discovery, subtask execution, evidence verification, receipts, retry & rerouting, human pause/stop controls.

---

## Milestone Roadmap & Exit Criteria

### M0 — Foundation *(Completed)*
- Go workspace (`go.work`), backend module (`trustmesh`), pure-Go SQLite (`modernc.org/sqlite`, WAL, `0600`), embedded bootstrap migration, `GET /tm/v1/health`, Next.js 15 TypeScript shell with same-origin proxy, `LICENSE` (Apache 2.0), `THIRD_PARTY_NOTICES.md`, `Makefile`, `README.md`.

### M1 — Identity & Registry Core *(Proposed Next — Awaiting Approval)*
- **Database migrations:** `002_identity_registry.sql` creating `organizations`, `users`, `api_keys` (SHA-256 hashed only), `agents`, `agent_capabilities`, `agent_keys`, `agent_cards`, `agent_endpoints`, `registration_challenges`, `security_events`, `audit_events`. Separate durable `nonces.db` with symlink/hardlink/query-path aliasing guards.
- **Cryptography (`internal/crypto`):** Ed25519 keygen/load/save (`0600`), key ID (`kid`), RFC 8785 JCS canonicalizer, RFC 7515 JWS (`alg: EdDSA`) sign/verify for `AgentCard`, PoP challenge signing/verification, canonical HTTP request signature binding (`method`, `path+query`, `target`, `tenant`, `timestamp`, `nonce`, `body_sha256`).
- **Security (`internal/security`):** SSRF guard (`http/https` only, DNS/IP blocking for metadata/link-local/RFC1918, explicit loopback allowlist for configured demo ports only), per-IP/org rate limiter, request size limits, secret redaction in `slog`, safe error responses, security headers + API CSP.
- **Auth (`internal/auth`):** SHA-256 API key lookup (`Authorization: Bearer` only — reject `?api_key=`), organization RBAC (`admin`, `member`, `demo`), demo read-only `HttpOnly; SameSite=Lax` cookie support (disabled by default; binds `127.0.0.1` when `TM_DEMO_MODE=true`).
- **Registry (`internal/registry`):** Challenge issuance, PoP registration, profile/capabilities/categories, endpoint URL validation, public/private visibility & org isolation, capability search/discovery, heartbeat (signature + ownership required), dual-signed key rotation, revoke/block, TTL reaper.
- **API (`internal/api`):** `/tm/v1/organizations`, `/tm/v1/agents`, `/tm/v1/agents/{id}`, `/tm/v1/agents/{id}/card`, `/tm/v1/agents/discover`, `/tm/v1/agents/challenges`, `/tm/v1/agents/{id}/heartbeat`, `/tm/v1/agents/{id}/rotate-key`, `/tm/v1/security/events`, `/tm/v1/audit`.
- **Exit criteria:** Unit/API/DB/crypto/authz/replay/SSRF tests pass (positive & negative cases), `CGO_ENABLED=0 go build` & `go vet` pass, `references/` clean.

### M2 — A2A v1.0.1 Communication *(In Progress — M1 Checkpoint `9ec39af`)*
- **Database migration (`003_a2a_communication.sql`):** `tasks`, `task_assignments`, `task_events` with foreign keys, `TASK_STATE_*` CHECK constraints, unique `(task_id, seq)`, and tenant-scoped indexes.
- **Canonical A2A v1.0.1 package (`internal/a2a`):**
  - Minimal ProtoJSON structs (`AgentCard`, `AgentInterface`, `AgentProvider`, `AgentCapabilities`, `AgentExtension`, `AgentSkill`, `AgentCardSignature`, `Task`, `TaskState`, `TaskStatus`, `Message`, `Role`, flattened `Part`, `Artifact`, `TaskStatusUpdateEvent`, `TaskArtifactUpdateEvent`, `SendMessageRequest/Response`, `GetTaskRequest`, `ListTasksRequest/Response`, `CancelTaskRequest`, `SubscribeToTaskRequest`, `StreamResponse`).
  - Strict validation: canonical `AgentCard` fields enforced during M1 registration/rotation; flattened `Part` oneof enforcement; rejects v0.3 `kind` discriminator and unsupported `A2A-Version` (`-32009`).
  - Canonical error mapping (`-32001..-32009`, HTTP statuses, `google.rpc.ErrorInfo`).
  - JSON-RPC 2.0 + HTTP+JSON handlers (`SendMessage`, `SendStreamingMessage`, `GetTask`, `ListTasks`, `CancelTask`, canonical **`GET /tasks/{id}:subscribe`**, `GetExtendedAgentCard` returning `-32007` when unconfigured, push-notification RPCs returning `-32003`).
  - Safe SSE writer/reader (`text/event-stream`, bounded frame buffer).
  - Reusable A2A v1.0.1 agent HTTP server (`/.well-known/agent-card.json`) and SSRF-safe signed A2A client.
  - Standard extension URI `urn:trustmesh:ext:trust:v1` for TRUSTMESH metadata.
- **Verified Hub Router (`internal/router`):**
  - Routes `/a2a/{agentId}/.well-known/agent-card.json`, `/a2a/{agentId}/message:send`, `/a2a/{agentId}/message:stream`, `/a2a/{agentId}/tasks`, `/a2a/{agentId}/tasks/{id}`, `/a2a/{agentId}/tasks/{id}:cancel`, `GET /a2a/{agentId}/tasks/{id}:subscribe`, `/a2a/{agentId}/jsonrpc`.
  - Integrates M1 Bearer auth, demo read-only checks, mandatory Ed25519 request signatures + durable `nonces.db`, org isolation, active-agent status check, SSRF-safe client, immutable `audit_events`, and `security_events`.
  - Read endpoints: `GET /tm/v1/tasks`, `GET /tm/v1/tasks/{id}`, `GET /tm/v1/tasks/{id}/events` (JSON or `?stream=true` SSE).
- **Tests & Docs:** ProtoJSON conformance fixture tests, real 2-agent integration tests over Hub + HTTP + JSON-RPC + SSE, negative security/authz/replay/version tests, `docs/A2A_CONFORMANCE.md`, updated `IMPLEMENTATION_STATUS.md` and `API_CONTRACTS.md`.
- **Exit criteria:** All tests pass with `CGO_ENABLED=0` and `CGO_ENABLED=1 -race`, builds pass, `references/` clean, no M3+ code started.

### M3 — Trust & Reputation Engine *(In Progress — M2 Checkpoint `8178133`)*
- **Database migration (`004_trust_reputation.sql`):** `execution_receipts` (immutable), `evidence_records` (immutable), `reviews` (unique `(task_id, reviewer_agent_id)`, `CHECK reviewer <> subject`), `reputation_events` (append-only), and `reputation_snapshots` with foreign keys, integrity constraints, and indexes.
- **Independent Deterministic Verifier (`internal/verifier`):** Evaluates persisted A2A tasks (completion state, required artifacts, canonical SHA-256 artifact/declared-hash integrity, optional `urn:trustmesh:ext:trust:v1` output contract criteria) with zero LLM dependency. Verdicts: `VERIFIED`, `PARTIALLY_VERIFIED`, `FAILED`, `TAMPERED`.
- **Explainable Bayesian/EWMA Reputation Engine (`internal/reputation`):** Pure reproducible computation from persisted evidence & reviews with neutral prior `0.50`, separated components (`identity`, `reliability`, `verification`, `review`, `tamper_penalty`), confidence, evidence counts, Sybil risk signals, and trust states (`UNVERIFIED`, `VERIFIED`, `TRUSTED`, `RESTRICTED`, `QUARANTINED`).
- **Receipt, Review & Sybil Service (`internal/trust`):** Hub-signed immutable receipts bound to real `tasks` + `task_assignments`; 8-gate signed review enforcement logging rejections to `security_events`; heuristic Sybil/collusion signals (same-org, new-account pair, reciprocal, concentration, burst, endpoint overlap); auto-quarantine & admin-only history-preserving recovery.
- **Integration & APIs:** Auto-issue receipt/verification on terminal A2A tasks inside `internal/router`; enforce trust eligibility (`QUARANTINED` blocked) in discovery and routing; expose `/tm/v1/tasks/{id}/receipts`, `/tm/v1/trust`, `/tm/v1/trust/agents/{id}`, `/tm/v1/trust/agents/{id}/recompute`, `/tm/v1/trust/agents/{id}/recover`, `/tm/v1/trust/reviews`, `/tm/v1/trust/events`.
- **Exit criteria:** Comprehensive tests (receipts/signatures/tampering/replay, verifier verdicts, reputation reproducibility, 8 review gates, Sybil indicators & false-positive check, quarantine/recovery, concurrent updates, audit immutability, M1/M2 regression), `gofmt`, `go vet`, `CGO_ENABLED=0` & `-race` tests, builds, docs updated, `references/` clean.

### M4 — Multi-Agent Orchestration *(In Progress — M3 Checkpoint `2b44fba`)*
- **Database migration (`005_orchestration.sql`):** `workflows`, `workflow_subtasks` (dependent DAG `research` → `write` → `verify`, unique `(workflow_id, step_key)`), and `workflow_events` with foreign keys and tenant-scoped indexes.
- **Signed Hub-to-agent requests (`internal/a2a`, `internal/router`):** Hub signs every outbound A2A call with `TM-Hub-Key-Id`, `TM-Hub-Timestamp`, `TM-Hub-Nonce`, and `TM-Hub-Signature` (`TRUSTMESH-HUB-REQ-V1`). Agent servers verify Hub identity and reject unsigned/tampered/replayed calls (`401`). Public Hub key exposed at `GET /tm/v1/hub/identity`.
- **Three real A2A v1.0.1 agents (`internal/agents`, `cmd/agents`):**
  - `Researcher` (`:8101`, `research`): searches bundled deterministic offline corpus (`incident-pack-01`), returns structured findings, source citations, and canonical SHA-256 digest.
  - `Writer` (`:8102`, `writing`): consumes researcher's actual findings output and produces a structured cited report artifact with SHA-256 digest.
  - `Verifier` (`:8103`, `verification`): independently checks report citations, structure, and hash consistency, returning deterministic verdict & checks alongside M3's Hub verifier.
- **Coordinator (`internal/orchestrator`):** Persists workflow + dependent subtasks; selects agents by capability, operational status, org access, minimum trust, and independent `trustState != QUARANTINED`; executes each subtask as a real persisted A2A task through `router.Service`; handles timeouts, failures, bounded retries, trust-aware rerouting, cancellation propagation, duplicate-execution guards, and human controls (**pause / resume / cancel**).
- **Workflow APIs & Dashboard:** `/tm/v1/workflows*`, `/tm/v1/hub/identity`, `/tm/v1/demo/corpus`; functional Next.js `/workflows` dashboard displaying real workflow status, subtask graph, assignment reasons, execution events, verification verdicts, final result, and working Pause/Resume/Cancel controls (zero fabricated stats).
- **Exit criteria:** Full integration test suite covering 3-agent collaboration, dependency ordering, real A2A task/receipt/verification persistence, trust-aware selection, post-recovery quarantine rejection, failure/timeout reassignment, retry limits, pause/resume/cancel, cross-org isolation, and concurrent workflows; `gofmt`, `go vet`, `CGO_ENABLED=0` & `-race` tests, builds, docs updated, `references/` clean.

### M5 — Security & Attack Simulator *(In Progress — M4 Checkpoint `4f095af`)*
- **Dynamic loopback port registration (`internal/security`):** Thread-safe `AddLoopbackPort`/`RemoveLoopbackPort` on `EndpointValidator` (active strictly when `AllowLoopback=true`) so simulator-owned ephemeral `127.0.0.1` workers run through the real Hub while non-loopback/metadata/RFC1918/unlisted ports stay blocked.
- **Real Attack Simulator (`internal/demo`):** Local-only (mounted ONLY when `TM_DEMO_MODE=true` and `127.0.0.1`-bound), serialized via mutex (safe under concurrent runs), using isolated simulator-owned orgs/keys/ephemeral agents against the real `registry`, `router`, `trust`, `verifier`, `reputation`, and `orchestrator` services:
  - **Attack A — Agent Impersonation:** Forged signature, invalid key ID, altered payload, and replayed request against a legitimate signed agent (`401` rejections + unaffected legitimate agent).
  - **Attack B — Fake Reviews & Sybil Behavior:** Self-review (`403`), fabricated receipt (`403`), valid new-pair review (`201`, low risk), duplicate review (`409`), and collusive same-org review (`201`, heavily dampened with Sybil flags).
  - **Attack C — Bad Work After Task Acceptance:** Real 3-agent workflow where `bad-researcher` outranks `backup-researcher`, accepts task, returns tampered artifact digest → `TAMPERED` verdict → penalty → `QUARANTINED` → coordinator reroutes to `backup-researcher` → `writer` → `verifier` → `COMPLETED`; direct routing to quarantined agent rejected (`403`).
- **Safe Reset:** Revokes simulator-owned test agents/keys, shuts down simulator ephemeral servers, removes temporary loopback ports, and preserves all immutable `audit_events`, `execution_receipts`, `evidence_records`, and `reputation_events` (never touches real orgs/agents).
- **APIs (`internal/api/demo_handlers.go`):** `GET /tm/v1/demo/status`, `GET /tm/v1/demo/runs`, `GET /tm/v1/demo/runs/{id}`, `POST /tm/v1/demo/attacks/{kind}`, `POST /tm/v1/demo/reset` (mutations require non-demo org Bearer auth).
- **Frontend (`/security`):** Polished Security & Attack Simulator dashboard showing all 6 required sections per attack (initial state, attempt, mechanism triggered, actual outcome, reputation impact, audit evidence) with Run / Repeat / Reset controls using real backend state only.
- **Exit criteria:** Integration tests for all 3 attacks, reset safety, cross-org access, and concurrent runs; `gofmt`, `go vet`, `CGO_ENABLED=0` & `-race` tests, builds, docs updated, `references/` clean.

### M6 — Demo Experience & Final Hackathon Readiness *(In Progress — M5 Checkpoint `bf7de18`)*
- **Shared in-memory session (`AuthProvider`):** Single connection bar holding the Bearer API key strictly in React memory (never persisted to `localStorage`/`sessionStorage`/URLs) across all unified dashboard views; optional read-only demo cookie inspection supported seamlessly.
- **Unified SaaS dashboard (8 core views, 100% live backend data, zero fake metrics):**
  1. **Overview (`/`):** Live Hub/DB/nonce health, real KPI cards (registered agents, verified identities, active/completed workflows, trust state breakdown, security events), quick links, and recent audit activity.
  2. **Agent Marketplace (`/agents`):** Search, capability/category/trust-state/availability filtering via `GET /tm/v1/agents/discover` + `GET /tm/v1/agents`, trust score badges, JWS identity indicator, org-visibility enforcement.
  3. **Agent Details (`/agents/[id]`):** Signed canonical A2A v1.0.1 AgentCard viewer, Ed25519 key fingerprint, capabilities, endpoints, trust score breakdown, recomputation check, receipt/review history, and owner/admin Block/Unblock/Recover controls with confirmation.
  4. **Workflows (`/workflows`):** Enhanced `research -> write -> verify` stage pipeline visualizer, assignment reasons, A2A task IDs, receipts, verification verdicts, retries/rerouting display, Pause/Resume/Cancel controls, and final verified artifact viewer (reliable polling documented; SSE left optional for task event streams).
  5. **Trust Center (`/trust`):** Identity/reliability/verification/review/tamper components, model formula & disclaimer, Hub public key, verification & review history (with Sybil risk flags & honest heuristic disclaimer), append-only reputation events, and quarantined agents with admin recovery.
  6. **Security & Attack Simulator (`/security`):** Existing M5 3-attack live simulator with Reset/Repeat controls connected to the shared in-memory session.
  7. **Activity & Audit (`/audit`):** Live tabs for `security_events`, immutable `audit_events`, and persisted A2A `tasks` (with expandable task event timelines and receipt hashes).
  8. **Settings (`/settings`):** Organization profile, Hub identity (`keyId` + `publicKey`), bundled offline corpora, API key listing/minting (one-time plaintext display)/revocation, and explicit local security posture summary.
- **Guided Hackathon Demo (`/demo`):** Interactive 10-step real walkthrough chaining live agent discovery → identity/trust inspection → real 3-agent workflow → persisted A2A tasks & receipts → artifact verification → Impersonation attack → Fake Review/Sybil attack → Bad-Work attack → Quarantine/reroute impact → Audit evidence, with explicit Reset & honest error handling (never fabricates or skips failed steps).
- **Documentation & Verification:** Full architecture diagram, local setup, env vars, agent startup, demo walkthrough, limitations, security assumptions, troubleshooting, full Go/frontend/race/build suite, and live local smoke test.

### M7 — Integration & Hardening
- End-to-end integration tests across Hub + 3 agents + rogue/backup worker.
- Security audit pass (headers, CSP, authz matrix, SSRF, replay, secret redaction, body limits, timeouts, graceful shutdown).
- Memory/CPU spot check on M2 8 GB RAM. Accessibility & error-state polish.

### M8 — Hackathon Demonstration
- Reproducible 2-command local startup & clean shutdown.
- One-page architecture & results summary, documented limitations/omitted features, AI usage log, final setup guide, final 3-minute demo script.

---

## Execution Rules
- One approved milestone at a time; stop for approval after each milestone report.
- Never modify `references/`.
- No Docker, Redis, PostgreSQL, arbitrary shell/JS/SQL execution, or mandatory external API keys.
- Run formatting, `go vet`, tests, static build, frontend typecheck/build, and git diff check before reporting each milestone.
