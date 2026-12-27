# TRUSTMESH (`app/`)

**Verifiable multi-agent trust network** targeting **canonical A2A v1.0.1** (`lf.a2a.v1`).

> "Agents that discover, collaborate, verify, and earn measurable trust."

Current checkpoint: **Milestone M6 — Demo Experience & Final Hackathon Readiness** (M0–M5 committed at `dc09279`, `9ec39af`, `8178133`, `2b44fba`, `4f095af`, `bf7de18`).

---

## Architecture Overview

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                    Next.js 15 Console (:3000)                           │
│  Overview · Marketplace · Agent Details · Workflows · Trust Center      │
│  Attack Simulator · Guided 10-Step Demo · Activity/Audit · Settings     │
│  (In-memory Bearer API key only · Same-origin proxy /tm/v1/* & /a2a/*)  │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ HTTP (127.0.0.1)
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                       TRUSTMESH Hub (Go, :8080)                         │
│  Auth/RBAC · Registry/Discovery · Ed25519/JCS/JWS · Durable nonces.db   │
│  Canonical A2A v1.0.1 Router · SSRF Guard · Receipts & Verifier         │
│  Bayesian/EWMA Reputation · Sybil Risk Signals · Orchestrator           │
│  Local Attack Simulator (TM_DEMO_MODE=true only)                        │
├──────────────────────┬──────────────────────────┬───────────────────────┤
│   trustmesh.db       │       nonces.db          │   hub_ed25519.key     │
│   (WAL, FK ON, 0600) │   (durable replay guard) │   (0600 seed file)    │
└──────────────────────┴──────────────────────────┴───────────────────────┘
        │ TM-Hub-* signed A2A v1.0.1 (TRUSTMESH-HUB-REQ-V1)
        ▼
┌──────────────────┐   ┌──────────────────┐   ┌──────────────────┐
│ Researcher :8101 │   │   Writer :8102   │   │  Verifier :8103  │
│ offline corpus   │   │ cited report gen │   │ audit & checks   │
└──────────────────┘   └──────────────────┘   └──────────────────┘
```

## Technology Stack

- **Backend:** Go `1.27.5` (`CGO_ENABLED=0`), `net/http` (`ServeMux`), `modernc.org/sqlite` (pure-Go SQLite, WAL mode, FK enforcement)
- **Identity & Security:** Ed25519, RFC 8785 JCS, RFC 7515 JWS (`EdDSA`), SHA-256 hashed API keys, durable `nonces.db`, SSRF validator with IPv4/IPv6 + DNS rebinding + redirect checks
- **Protocol:** Canonical A2A v1.0.1 (`lf.a2a.v1`, `/.well-known/agent-card.json`, HTTP+JSON, JSON-RPC 2.0, SSE, canonical `GET /tasks/{id}:subscribe`, extension `urn:trustmesh:ext:trust:v1`)
- **Frontend:** Next.js `15.5.31`, React `19`, TypeScript `5.7`, Tailwind CSS `3.4` (no Docker, Redis, PostgreSQL, or mandatory LLM APIs)
- **Target Hardware:** Apple MacBook Air M2, 8 GB RAM

---

## Local Setup & Quick Start

### 1. Build Backend & Workers
```bash
cd /Users/vickyyadav/TRUSTMESH/app
make build-backend build-agents
```

### 2. Start the Hub (Demo Mode + Local Loopback)
```bash
cd /Users/vickyyadav/TRUSTMESH/app/backend
TM_DEMO_MODE=true TM_ALLOW_LOOPBACK=true TM_ADDR=127.0.0.1:8080 ./bin/hub
```
Verify health:
```bash
curl -s http://127.0.0.1:8080/tm/v1/health
```

### 3. Bootstrap the Initial Admin Organization (One-Time)
```bash
curl -s -X POST http://127.0.0.1:8080/tm/v1/organizations \
  -H 'Content-Type: application/json' \
  -d '{"name":"LocalAdmin"}'
```
Copy the returned `apiKey` (`tm_...`). **It is displayed once and stored only as a SHA-256 hash.**

### 4. Start the Three Real A2A Worker Agents
In a second terminal:
```bash
cd /Users/vickyyadav/TRUSTMESH/app/backend
TM_API_KEY="tm_YOUR_ADMIN_KEY" ./bin/agents
```
This registers and runs `researcher` (`:8101`), `writer` (`:8102`), and `verifier` (`:8103`), verifying `TM-Hub-*` signatures on every inbound request.

### 5. Start the Next.js Console
In a third terminal:
```bash
cd /Users/vickyyadav/TRUSTMESH/app/frontend
npm run dev
```
Open `http://127.0.0.1:3000`.

---

## Complete Hackathon Demo Walkthrough

1. Open `http://127.0.0.1:3000` and click **Connect API Key** in the top bar (paste your `tm_...` admin key — held in React memory only).
2. Review **Overview** (`/`) — verify live Hub health, SQLite WAL/FK status, durable nonce DB status, registered agents, and trust distribution.
3. Open **Agent Marketplace** (`/agents`) — search/filter `researcher`, `writer`, and `verifier`, inspect JWS status, and open an **Agent Details** page (`/agents/[id]`) to view its signed canonical A2A v1.0.1 AgentCard and exact trust score breakdown.
4. Open **Guided Demo** (`/demo`) and click **Run Full 10-Step Live Demo** to execute live:
   - Steps 1–2: Discover active agents & inspect Hub Ed25519 identity + reputation snapshots.
   - Steps 3–5: Run a real `Researcher → Writer → Verifier` workflow on offline corpus `incident-pack-01`, inspect persisted A2A task + Hub-signed receipt, and verify deterministic score recomputation.
   - Step 6: **Attack A — Agent Impersonation** (forged sig, unknown kid, altered body, replay all blocked; legitimate heartbeat unaffected).
   - Step 7: **Attack B — Fake Reviews & Sybil** (self-review, fake receipt, duplicate rejected; collusive same-org rating dampened with Sybil risk flags).
   - Steps 8–9: **Attack C — Bad Work After Acceptance** (tampered output → `TAMPERED` → auto-`QUARANTINED` → backup reroute → `COMPLETED` → direct router `403`).
   - Step 10: Read persisted `security_events` and immutable `audit_events`.
5. Explore **Workflows** (`/workflows`), **Trust Center** (`/trust`), **Attack Simulator** (`/security`), **Activity & Audit** (`/audit`), and **Settings** (`/settings`).
6. Click **Reset Demo State** on `/demo` or `/security` to revoke simulator-owned test agents and stop ephemeral workers while preserving immutable audit/receipt/evidence/reputation records.

---

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `TM_ADDR` | `127.0.0.1:8080` | Hub bind address (must be loopback when `TM_DEMO_MODE=true`) |
| `TM_DB_PATH` | `./data/trustmesh.db` | Main SQLite database path (`0600`) |
| `TM_NONCE_DB_PATH` | `./data/nonces.db` | Separate durable replay-protection SQLite DB (`0600`) |
| `TM_HUB_KEY_PATH` | `./data/hub_ed25519.key` | Hub Ed25519 signing seed (`0600`) |
| `TM_DEMO_MODE` | `false` | Enables `/tm/v1/demo/*` attack simulator & read-only demo cookie |
| `TM_ALLOW_LOOPBACK` | `false` | Allows configured loopback ports for local A2A worker agents |
| `TM_ALLOWED_LOOPBACK_PORTS` | `8101,8102,8103` | Allowlisted loopback ports when `TM_ALLOW_LOOPBACK=true` |
| `TM_HUB_URL` | `http://127.0.0.1:8080` | Next.js rewrite target & worker Hub URL |
| `TM_API_KEY` | *(required for `cmd/agents`)* | Org Bearer API key used by `cmd/agents` to register & heartbeat |
| `TM_LLM_PROVIDER` | `none` | Deterministic offline corpus mode (external LLMs disabled) |

---

## Known Limitations & Security Assumptions

- **Heuristic Sybil resistance:** Same-org damping, new-account pair flags, reciprocal damping, concentration, and 24h burst checks reduce obvious collusion but do **not** guarantee identity uniqueness against well-resourced external organizations.
- **In-memory browser session:** Refreshing the browser clears the connected Bearer API key intentionally (no `localStorage`/`sessionStorage` exposure).
- **Worker-side replay cache:** Hub uses durable `nonces.db`; standalone worker processes (`cmd/agents`) use a bounded in-memory map (`4096` entries; residual ±120s replay window across worker restart).
- **Simulator run summaries:** Up to 30 recent `AttackRun` summaries are held in memory; all underlying receipts, evidence, reviews, reputation events, security events, and audit logs are durably stored in SQLite.
- **Polling on Workflows:** `/workflows` uses reliable 2-second polling rather than SSE to keep the browser connection lifecycle simple and lightweight on 8 GB RAM hardware.
- **Local plain HTTP:** Local `127.0.0.1` traffic uses plain HTTP for development ergonomics; TLS termination is required in production.

## Troubleshooting

- **Hub offline banner in UI:** Ensure `./bin/hub` is running on `127.0.0.1:8080` and matches `TM_HUB_URL`.
- **Attack simulator returns `404`:** Hub was started without `TM_DEMO_MODE=true`.
- **Guided Demo stops at step 1 or 3:** Ensure `./bin/agents` is running with the same org's `TM_API_KEY` and Hub has `TM_ALLOW_LOOPBACK=true`.
- **Workflow cannot assign agents:** Verify `researcher`, `writer`, and `verifier` are `active` and not `QUARANTINED` in `/agents` or `/trust`.

## Verification Commands

```bash
cd /Users/vickyyadav/TRUSTMESH/app/backend
gofmt -l .
go vet ./...
CGO_ENABLED=0 go test -count=1 ./...
CGO_ENABLED=1 go test -count=1 -race ./...
CGO_ENABLED=0 go build ./...

cd /Users/vickyyadav/TRUSTMESH/app/frontend
npx tsc --noEmit && npm run build
```

## Attribution & License

Original code in `app/` is licensed under the Apache License 2.0 (`LICENSE`).
See `THIRD_PARTY_NOTICES.md` for preserved third-party licenses and notices. Reference repositories under `../references/` remain unmodified.