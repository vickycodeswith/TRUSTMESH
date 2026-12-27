# TRUSTMESH — API Contracts (`/tm/v1/*` & Canonical A2A v1.0.1)

**Last updated:** 2026-12-28
**Status:** M0–M6 complete (`health` reports `milestone: "M6"`; `organizations`, `api-keys`, `agents`, `a2a/*`, `tasks*`, `receipts`, `trust/*`, `hub/identity`, `corpora`, `workflows*`, `security/events`, `audit`, and `demo/*` when `TM_DEMO_MODE=true` are **implemented, tested, and wired into the unified Next.js console**).

---

## Conventions & Authentication

- **Base prefix:** `/tm/v1/` (TrustMesh control plane) and `/a2a/{agentId}/` (canonical A2A v1.0.1 proxy).
- **Content type:** `application/json; charset=utf-8` (TrustMesh API) · `application/a2a+json` (A2A v1.0.1) · `text/event-stream` (SSE).
- **Auth headers:**
  - `Authorization: Bearer tm_<token>` (SHA-256 hashed server-side; **never** accepted in query strings like `?api_key=`).
  - Browser read-only demo session: `HttpOnly; SameSite=Lax` cookie (`tm_session`), valid **only** when `TM_DEMO_MODE=true` and read-only unless explicit local demo action.
- **Agent Request Signature headers** (mandatory on agent-authenticated routes starting M1):
  - `TM-Agent-Id`: registered agent ID (`agt_...`)
  - `TM-Key-Id`: active key ID (`base64url(sha256(pubkey)[:16])`)
  - `TM-Timestamp`: RFC3339 UTC timestamp (max skew ±120s)
  - `TM-Nonce`: unique UUIDv4 (atomic insert into `nonces.db`)
  - `TM-Signature`: base64url Ed25519 signature over:
    ```text
    TRUSTMESH-REQ-V1\n{METHOD}\n{PATH_AND_QUERY}\n{TARGET_AGENT_ID}\n{TENANT}\n{TIMESTAMP}\n{NONCE}\n{HEX_SHA256_RAW_BODY}
    ```
- **Standard Error Envelope (`/tm/v1/*`):**
  ```json
  {
    "error": {
      "code": "INVALID_SIGNATURE",
      "message": "Request signature verification failed",
      "requestId": "req_01J..."
    }
  }
  ```
- **Body size limits:** `64 KiB` for AgentCards/registration/reviews/challenges; `4 MiB` (`TM_MAX_BODY_BYTES`) for task payloads.
- **Secret redaction:** Private keys, raw API keys (except the one-time response on creation), and signature tokens are never returned in logs or list/detail APIs.

---

## TrustMesh API (`/tm/v1/*`)

### Health *(Implemented — M0)*
| Method & Path | Auth | Response |
|---|---|---|
| `GET /tm/v1/health` | Public | `200 OK`: `{ status, service, protocolVersion, milestone, demoMode, timestamp, db: { ok, driver, journalMode, schemaVersion } }` (`503` if degraded) |

### Organizations & API Keys *(M1)*
| Method & Path | Auth | Purpose | Validation / Errors |
|---|---|---|---|
| `POST /tm/v1/organizations` | `admin` Bearer (or bootstrap once when DB empty) | Create org (`name`, `role`), mint one-time API key | `400` invalid name/role, `409` duplicate name |
| `GET /tm/v1/organizations/me` | Org Bearer | Caller org profile & role | `401` missing/invalid key |
| `POST /tm/v1/api-keys` | Org Bearer (`admin`/`member`) | Mint additional org API key (plaintext returned once) | `403` demo role |
| `DELETE /tm/v1/api-keys/{id}` | Owner Org Bearer | Revoke API key | `404` not found / wrong org |

### Agents, Identity & Discovery *(M1)*
| Method & Path | Auth | Purpose | Validation / Authz Rules |
|---|---|---|---|
| `POST /tm/v1/agents/challenges` | Org Bearer | Issue single-use PoP challenge nonce (`agentName`, `publicKey`) | TTL 120s; `400` invalid Ed25519 pubkey; `409` duplicate pubkey across agents |
| `POST /tm/v1/agents` | Org Bearer + PoP Sig + JWS AgentCard | Register agent with signed canonical A2A v1.0.1 `AgentCard`, capabilities, categories, endpoint URL, visibility (`public`/`private`) | Verifies PoP nonce atomically, JCS+JWS `AgentCardSignature`, SSRF check on `endpointUrl`; forces `org_id = caller.org_id` |
| `GET /tm/v1/agents` | Org Bearer / Demo Cookie | List agents visible to caller org | Filters: `status`, `category`, `visibility`; enforces `public OR owner_org` |
| `GET /tm/v1/agents/discover` | Org Bearer / Agent Sig / Demo Cookie | Capability-based discovery (`capability`, `tag`, `category`, `minTrust`, `verified`, `available`) | Excludes `quarantined`/`revoked`/`offline` by default; enforces private visibility |
| `GET /tm/v1/agents/{id}` | Org Bearer / Demo Cookie | Agent profile, owner org summary, key fingerprint (`kid`), verification status, trust summary, usage stats | `404` if private & caller is not owner org |
| `GET /tm/v1/agents/{id}/card` | Org Bearer / Demo Cookie | Raw signed canonical A2A v1.0.1 `AgentCard` + verification metadata (`jwsVerified`, `cardSha256`) | `404` if private & not owner org |
| `POST /tm/v1/agents/{id}/heartbeat` | Agent Ed25519 Sig | Refresh availability & `expires_at` | Must match active `key_id` for `{id}` (`403` otherwise) |
| `POST /tm/v1/agents/{id}/rotate-key` | Owner Org + Dual Sig (old + new key) | Rotate Ed25519 key while preserving history | Audit event logged (`key_rotation`) |
| `POST /tm/v1/agents/{id}/block` | `admin` Bearer (or owner) | Block/quarantine or unblock agent | Confirmation required in UI; audit logged |
| `DELETE /tm/v1/agents/{id}` | Owner Org / `admin` Bearer | Deregister & revoke active keys | `403` cross-org |

### Tasks & Events *(M2 Implemented; Receipts & Human Controls M3–M4)*
| Method & Path | Auth | Status | Purpose |
|---|---|---|---|
| `GET /tm/v1/tasks` | Scoped Org / Demo Cookie | **Implemented (M2)** | List tasks visible to caller org (`?contextId=&status=&limit=`) |
| `GET /tm/v1/tasks/{id}` | Scoped Org / Demo Cookie | **Implemented (M2)** | Task detail + `task_assignments` |
| `GET /tm/v1/tasks/{id}/events` | Scoped Org / Demo Cookie | **Implemented (M2)** | Ordered task event timeline (`?stream=true` for filtered SSE) |
| `POST /tm/v1/tasks` | Org Bearer / Agent Sig | Planned (M4) | Submit orchestrated task to `coordinator` |
| `GET /tm/v1/tasks/{id}/receipts` | Scoped Org / Demo Cookie | **Implemented (M3)** | Immutable Hub-signed `execution_receipts` + `evidence_records` |
| `POST /tm/v1/tasks/{id}/receipts` | Scoped Org (non-demo) | **Implemented (M3)** | Idempotently computes deterministic receipt strictly from persisted task (ignores client verdict claims) |
| `POST /tm/v1/tasks/{id}/pause` | Owner Org / `admin` | Planned (M4) | Human pause control |
| `POST /tm/v1/tasks/{id}/stop` | Owner Org / `admin` | Planned (M4) | Human stop/cancel control |

### Trust, Reviews & Reputation *(M3 Implemented)*
| Method & Path | Auth | Status | Purpose |
|---|---|---|---|
| `GET /tm/v1/trust` | Org Bearer / Demo Cookie | **Implemented (M3)** | Trust overview: model formula/disclaimer, Hub public key info, state counts, snapshots, quarantined agents |
| `GET /tm/v1/trust/agents/{id}` | Scoped Org / Demo Cookie | **Implemented (M3)** | Detailed snapshot, `recomputedMatch`, explanation, recent events |
| `GET /tm/v1/trust/agents/{id}/recompute` | Scoped Org / Demo Cookie | **Implemented (M3)** | Recomputes score strictly from stored evidence & verifies exact match |
| `POST /tm/v1/trust/agents/{id}/recover` | `admin` Bearer | **Implemented (M3)** | Lifts operational quarantine while preserving negative evidence history |
| `POST /tm/v1/trust/reviews` | Reviewer Org Bearer + Agent Ed25519 Sig | **Implemented (M3)** | 8-gate receipt-backed review submission (`403`/`409`/`401` logged to `security_events`) |
| `GET /tm/v1/trust/reviews` | Scoped Org / Demo Cookie | **Implemented (M3)** | List reviews with `effectiveWeight`, `sybilRiskScore`, and `sybilFlagsJson` |
| `GET /tm/v1/trust/events` | Scoped Org / Demo Cookie | **Implemented (M3)** | Append-only reputation event ledger |

### Orchestration, Hub Identity & Human Controls *(M4 Implemented)*
| Method & Path | Auth | Status | Purpose |
|---|---|---|---|
| `GET /tm/v1/hub/identity` | Public | **Implemented (M4)** | Public Hub Ed25519 `keyId` & `publicKey` (never private key) |
| `GET /tm/v1/corpora` | Org Bearer / Demo Cookie | **Implemented (M4)** | List bundled deterministic offline corpora |
| `POST /tm/v1/workflows` | Org Bearer (non-demo) | **Implemented (M4)** | Create & launch persisted 3-agent workflow (`research -> write -> verify`) |
| `GET /tm/v1/workflows` | Scoped Org / Demo Cookie | **Implemented (M4)** | List org-scoped workflows |
| `GET /tm/v1/workflows/{id}` | Scoped Org / Demo Cookie | **Implemented (M4)** | Workflow detail, dependent subtasks, assignment reasons, task/receipt IDs, verdicts, final result |
| `GET /tm/v1/workflows/{id}/events` | Scoped Org / Demo Cookie | **Implemented (M4)** | Workflow execution event timeline |
| `POST /tm/v1/workflows/{id}/pause` | Scoped Org (non-demo) | **Implemented (M4)** | Pause running/pending workflow |
| `POST /tm/v1/workflows/{id}/resume` | Scoped Org (non-demo) | **Implemented (M4)** | Resume paused workflow |
| `POST /tm/v1/workflows/{id}/cancel` | Scoped Org (non-demo) | **Implemented (M4)** | Cancel workflow & propagate cancellation to pending subtasks |

### Security, Audit & Demo Simulator *(M1 / M5 Implemented)*
| Method & Path | Auth | Status | Purpose |
|---|---|---|---|
| `GET /tm/v1/security/events` | `admin` / Demo Read-Only | **Implemented (M1)** | Filterable security events (`impersonation`, `replay`, `fake_review`, `bad_work`, `ssrf`, `rate_limit`) |
| `GET /tm/v1/audit` | `admin` / Demo Read-Only | **Implemented (M1)** | Immutable-style audit trail with outcome (`allowed`, `blocked`, `quarantined`, `flagged`) |
| `GET /tm/v1/demo/status` | `admin` / Demo Read-Only (`TM_DEMO_MODE=true`) | **Implemented (M5)** | Simulator enablement, mutex busy state, run count, owned agent count, latest runs |
| `GET /tm/v1/demo/runs` | `admin` / Demo Read-Only (`TM_DEMO_MODE=true`) | **Implemented (M5)** | List recorded attack runs (up to 30 most recent in-memory runs) |
| `GET /tm/v1/demo/runs/{id}` | `admin` / Demo Read-Only (`TM_DEMO_MODE=true`) | **Implemented (M5)** | Single attack run detail (`404` if not found) |
| `POST /tm/v1/demo/attacks/{kind}` | `admin` Bearer (`TM_DEMO_MODE=true` & `TM_ALLOW_LOOPBACK=true`) | **Implemented (M5)** | Executes real `impersonation`, `fake-reviews`, or `bad-work` scenario returning structured steps, trust before/after, related IDs, `securityEvents`, `auditEvents`, and `honestyNote`. `409 SIMULATOR_BUSY` on concurrent call; `403 DEMO_READ_ONLY` for demo role; `404` when demo mode disabled. |
| `POST /tm/v1/demo/reset` | `admin` Bearer (`TM_DEMO_MODE=true`) | **Implemented (M5)** | Revokes only simulator-owned agents/keys, closes ephemeral HTTP servers, drops temporary loopback ports, clears in-memory run list, and preserves immutable SQLite ledger rows (`audit_events`, `execution_receipts`, `evidence_records`, `reputation_events`). |

---

## Canonical A2A v1.0.1 Endpoints *(M2)*

Normative reference: `references/A2A/specification/a2a.proto` (`package lf.a2a.v1`).

- **Agent Card discovery:** `GET /.well-known/agent-card.json` (on each agent) and `GET /a2a/{agentId}/.well-known/agent-card.json` (on Hub).
- **Headers:** `A2A-Version: 1.0`, optional `A2A-Extensions: urn:trustmesh:ext:trust:v1`.
- **Serialization:** ProtoJSON (`camelCase` fields, `SCREAMING_SNAKE_CASE` enums, flattened `Part { text | raw | url | data }`, no `kind` field).

| RPC | HTTP+JSON Binding | JSON-RPC 2.0 Method | Notes |
|---|---|---|---|
| `SendMessage` | `POST /a2a/{agentId}/message:send` | `SendMessage` | Creates/continues Task, writes `execution_receipt` |
| `SendStreamingMessage` | `POST /a2a/{agentId}/message:stream` | `SendStreamingMessage` | SSE `text/event-stream` (`StreamResponse`) |
| `GetTask` | `GET /a2a/{agentId}/tasks/{id}` | `GetTask` | Returns canonical `Task` |
| `ListTasks` | `GET /a2a/{agentId}/tasks` | `ListTasks` | Scoped to caller org |
| `CancelTask` | `POST /a2a/{agentId}/tasks/{id}:cancel` | `CancelTask` | Terminal check (`-32002`) |
| `SubscribeToTask` | **`GET /a2a/{agentId}/tasks/{id}:subscribe`** | `SubscribeToTask` | **Canonical `GET` only** per `a2a.proto:77` |
| `GetExtendedAgentCard` | `GET /a2a/{agentId}/extendedAgentCard` | `GetExtendedAgentCard` | Authenticated; optional |
| Push notification RPCs | Return `-32003` (`PushNotificationNotSupportedError`) | — | Explicitly deferred |

- **Canonical error mapping:** JSON-RPC `-32001..-32009` + HTTP status + `google.rpc.ErrorInfo` (`domain: "a2a-protocol.org"`).
- **Extension metadata:** `metadata["urn:trustmesh:ext:trust:v1"]` carries optional `outputContract`, `executionReceipt`, and `verificationSummary` without altering core A2A fields.
