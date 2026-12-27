# TRUSTMESH Reference Repositories — Read-Only Technical Audit

**Audit date:** 2026-12-27
**Mode:** Strictly read-only static source inspection (no code modified in `references/`, no code copied, no dependencies installed, no Docker services started, no tests or servers executed).
**Security redaction:** Secret values detected during static inspection are **redacted**; only file paths, line numbers, and secret types are reported.

---

## Classification Legend

Every feature or claim in this report is assigned one of four statuses:

- **`Verified in source code`** — Directly confirmed in implementation files, schemas, or deployment configs present on disk. *(For `A2A`, this denotes verified in canonical `.proto` / spec / config files; no runnable server/client code exists in that repo.)*
- **`Documented but not verified`** — Described in README, docs, or comments, but backed only by external/uncloned repos or runtime behavior not inspected here.
- **`Missing or incomplete`** — Absent, stubbed, removed, broken, or contradicted across files.
- **`Requires further testing`** — Present in source or config, but runtime behavior, pass/fail status, or interoperability cannot be confirmed without executing builds, tests, or live services.

---

## Executive Summary & Comparison Matrix

| Dimension | `references/AgentExchange` | `references/peerclaw` | `references/A2A` | `references/omni-agent` |
|---|---|---|---|---|
| **HEAD Commit** | `e815c1c` | `cc56fa0` | `bdd9c9ed` | `baddea4` |
| **Repo Type** | Runnable Go platform, CLI, MCP server, SDK & examples | **Umbrella/docs meta-repo ONLY (NO app source code on disk)** | **Canonical protocol spec, `.proto` schema & docs site ONLY** | Full-stack hackathon app (FastAPI + FastMCP + Next.js/VoltAgent) |
| **Files (excl. `.git`)** | 61 files (44 `.go`, 16 `*_test.go`) | 26 files (docs, `deploy/*`, `go.work`, `scripts/install.sh`) | 123 tracked files (`.proto`, Markdown docs, CI, scripts) | 332 files (`backend/` 126, `frontend/` 194, root/images 12) |
| **License & Copyright** | Apache 2.0 (`Copyright 2026 Ziga Medved`) | Root Apache 2.0 (`Copyright 2025 PeerClaw Contributors`); **`server` documented as BSL 1.1 until 2029-03-12**; `deploy/README.md` wrongly says MIT | Apache 2.0 (Linux Foundation / Google LLC notices; no root `NOTICE`) | MIT (`Copyright (c) 2025 Avinash Anish and Nihaal SP`) |
| **Primary Stack** | Go 1.26.0, stdlib `net/http`, `modernc.org/sqlite` (no CGO), vanilla JS dashboard | On disk: YAML/Shell/Caddyfile/`go.work` (Go 1.26). External repos claim Go + React/TS + Rust/Python plugins | Protobuf `proto3` (`lf.a2a.v1`), Buf v2, MkDocs Material, Python/Bash scripts | Python 3.12+/FastAPI/LangChain/FastMCP + Next.js 14/TS/Vercel AI SDK/VoltAgent |
| **Runnable Backend?** | Yes (`cmd/platform`, `cmd/ax`, `cmd/mcp`) | **No** (all 9 sub-repos gitignored & absent) | **No** (SDKs live in separate repos) | Yes (`backend/main.py`, `backend/run_mcp.py`, Next.js API routes) |
| **Frontend / UI?** | Single embedded HTML/JS string (`dashboard.go`) | External React SPA claimed (not present) | Static MkDocs site only | Next.js 14 App Router UI (`/`, `/chat`, `/dashboard`, auth pages) |
| **Database / Storage** | In-memory default; optional pure-Go SQLite (`orgs`, `invites`, `agents`, `used_nonces`) | Compose configures Postgres 16 + Redis 7 (app schemas absent) | None (spec leaves storage to implementers) | Supabase/Postgres (`pgvector`), Qdrant, Pinecone, InMemory + disk cache |
| **Auth & Crypto** | Plaintext API keys (`ax_*`), Ed25519 signing (OFF by default), nonce replay cache | Config flags (`auth.required`, `jwt_secret`) only; E2E/ACL documented but unverified | Spec models: API key, HTTP auth, OAuth2, OIDC, mTLS, JWS `AgentCardSignature` | FastAPI Bearer token (static), Supabase SSR cookies; **unauth `/api/hackrx/run`** |
| **A2A Compatibility** | **Incompatible custom wire format** (`a2a_sendMessage`, `/.well-known/a2a/agent-card.json`) | Documented v0.3-style (`message/send`, `agent.json`); unverified | **Canonical v1.0.1** (`lf.a2a.v1`, `SendMessage`, `/.well-known/agent-card.json`) | **None** (zero A2A references) |
| **Automated Tests** | 16 Go test files (not executed) | **0 files on disk** | **0 unit/TCK tests** (CI linters & docs checks only) | **0 unit tests** (`backend/tests/` are live HTTP fixture dicts; frontend has none) |
| **Biggest Risk for TRUSTMESH** | Broken private-agent authz, XSS, SSRF, plaintext keys, A2A wire mismatch | **Source missing + BSL 1.1 license risk on `peerclaw-server`** + self-reported CRITICAL bugs | v0.3 vs v1.0 split; **`SubscribeToTask` GET vs POST conflict**; no runtime code | **Unauth RCE via `/api/hackrx/run`, hardcoded secrets, SSRF, global mutable state** |

---

## 1. Detailed Audit: `references/AgentExchange`

### 1.1 Folder Structure & File Counts
- **Total non-`.git` files:** 61 (44 `.go` files, including 16 `*_test.go` files) — `Verified in source code`.
- **Root:** `LICENSE`, `README.md`, `SPEC.md`, `DEMO.md`, `Makefile`, `Dockerfile`, `Dockerfile.agent`, `docker-compose.yml`, `.mcp.json`, `.gitignore`, `go.mod`, `go.sum`.
- **`.github/`:** `CODEOWNERS`, `dependabot.yml`, `pull_request_template.md`, `workflows/ci.yml`, `workflows/release.yml`.
- **`cmd/`:**
  - `cmd/platform/` (`main.go`, `main_test.go`)
  - `cmd/ax/` (`main.go`)
  - `cmd/mcp/` (`main.go`)
- **`pkg/`:**
  - `pkg/platform/` (`platform.go`, `auth.go`, `auth_sqlite.go`, `invite.go`, `meter.go`, `dashboard.go`, `signature.go`, `nonce.go`, `nonce_sqlite.go` + 9 test files)
  - `pkg/protocol/` (`types.go`, `jsonrpc.go` — no tests)
  - `pkg/registry/` (`store.go`, `memory.go`, `sqlite.go` + 2 test files)
  - `pkg/identity/` (`identity.go` + `identity_test.go`, `raw_test.go`)
  - `pkg/transport/http/` (`server.go`, `client.go`, `sse.go`, `tasks.go` + 2 test files)
- **`examples/`:** `code-analyzer`, `company-a-researcher`, `company-b-writer`, `company-c-analyst`, `enterprise`, `marketplace` (each a single `main.go`).

### 1.2 Original Authorship, License & Copyright
- **License:** Apache License 2.0 (`LICENSE:1-201`) — `Verified in source code`.
- **Copyright:** `Copyright 2026 Ziga Medved` (`LICENSE:189`); no per-file SPDX headers in `.go` files — `Verified in source code`.
- **Module path:** `github.com/zigamedved/agent-exchange` (`go.mod:1`).
- **CODEOWNERS:** `* @zigamedved @LarsenCundric` (`.github/CODEOWNERS:1`).
- **Git committers:** Ziga Medved / `zigamedved` (49), Cursor Agent (16), dependabot (15), LarsenCundric (2).

### 1.3 Languages & Frameworks
- **Go 1.26.0** (`go.mod:3`) using stdlib `net/http` (Go 1.22+ method+path ServeMux), `log/slog`, `crypto/ed25519`, `database/sql` — `Verified in source code`.
- **CLI:** `github.com/urfave/cli/v2` v2.27.7 (`cmd/ax/main.go`) — `Verified in source code`.
- **SQLite driver:** `modernc.org/sqlite` v1.64.0 (pure Go, no CGO) — `Verified in source code`.
- **UUID:** `github.com/google/uuid` v1.6.0 — `Verified in source code`.
- **Dashboard UI:** Embedded HTML/CSS/JS string constant in `pkg/platform/dashboard.go:3-278` (no build step, vanilla JS + `EventSource` + `localStorage`) — `Verified in source code`.

### 1.4 Entry Points
- `cmd/platform/main.go` — Reference platform server (`AX_PLATFORM_ADDR`, `LOG_LEVEL`, optional `AX_DB` shared single-conn SQLite WAL w/ `busy_timeout=5s` mode `0600`, optional separate `AX_NONCE_DB` rejecting symlinks/hardlinks/dangling symlinks/dotdot-across-symlinks aliasing `AX_DB`). Seeds 5 demo orgs (`org-a`, `org-b`, `org-c`, `org-admin`, `cli-client`) — `Verified in source code`.
- `cmd/ax/main.go` — CLI (`serve`, `keys generate`, `keys show`, `discover`, `call`, `card`) — `Verified in source code`.
- `cmd/mcp/main.go` — stdio MCP server (`ax_discover`, `ax_call`, `ax_list_agents`, `ax_my_org`); auto-registers a private org on first run and writes credentials to `~/.ax/credentials` (mode `0600`) — `Verified in source code`.
- `examples/*` — `enterprise` (closed reg, `ax-enterprise.db`, 0 credits), `marketplace` (invite reg, `ax-marketplace.db`, 50 credits, prints 5 invites), `company-a-researcher` (orchestrator), `company-b-writer` (mock SSE writer), `company-c-analyst` (keyword/word-count analyzer), `code-analyzer` (regex static analyzer) — `Verified in source code`.
- `Makefile` — targets for running components, build, docker, test, tidy, vet, clean — `Verified in source code`.

### 1.5 Backend & Frontend Architecture
- **Platform (`pkg/platform`):** Options-configured `Platform` wiring `registry.Store`, `Auth`, in-memory `Meter`, `Dashboard` SSE hub, and `http.Client` (30s timeout) — `Verified in source code`.
- **Protocol (`pkg/protocol`):** Pure Go data types & JSON-RPC 2.0 envelope helpers; declares `Version = "0.2"` (`types.go:9`) — `Verified in source code`.
- **Registry (`pkg/registry`):** `Store` interface (`store.go:13-37`), `MemoryStore` (`memory.go`), `SQLiteStore` (`sqlite.go`) with background 30s TTL reaper goroutine — `Verified in source code`.
- **Identity (`pkg/identity`):** Ed25519 keygen/file I/O, canonical JSON serializer, signing metadata stripping (`x-ax-sig`, `x-ax-from`, `x-ax-nonce`, `x-ax-ts`), pre-0.2 raw payload byte-cut verifier, `SignQuote` — `Verified in source code`.
- **Transport (`pkg/transport/http`):** `Server` (`Agent`, `StreamingAgent`, `QuoteAgent`, `TaskAgent` interfaces), in-memory `taskStore`, `SSEWriter`, and `Client` (`WithSigner`) — `Verified in source code`.
- **Dashboard (`pkg/platform/dashboard.go`):** Served at `GET /`, prompts for API key via `window.prompt`, stores in `localStorage['ax_api_key']`, fetches `/platform/v1/orgs/me`, connects `EventSource('/platform/v1/events?api_key=...')` — `Verified in source code`.

### 1.6 API Routes & Protocol Implementations

#### Platform HTTP Routes (`pkg/platform/platform.go:182-217`)
| Method & Path | Auth | Status | Notes |
|---|---|---|---|
| `GET /health` | None | `Verified in source code` | Returns `{"status":"ok"}` |
| `GET /` | None (JS prompts) | `Verified in source code` | Embedded HTML dashboard |
| `GET /platform/v1/events` | Bearer or `?api_key=` | `Verified in source code` | SSE stream; **leaks all agents incl. private orgs' agents** |
| `POST /platform/v1/orgs` | None (mode-gated) | `Verified in source code` | Modes: `open`, `invite`, `closed` |
| `GET /platform/v1/orgs/me` | Bearer or `?api_key=` | `Verified in source code` | Org metadata + credits |
| `POST /platform/v1/agents` | Bearer or `?api_key=` | `Verified in source code` | Forces `req.Organization = org.ID` |
| `GET /platform/v1/agents` | Bearer or `?api_key=` | `Verified in source code` | Filters `skill`, `org`, `name`; hides private agents |
| `GET /platform/v1/agents/{id}` | Bearer or `?api_key=` | `Verified in source code` | **Missing private visibility check** |
| `DELETE /platform/v1/agents/{id}` | Bearer or `?api_key=` | `Verified in source code` | Checks `entry.Organization == org.ID` |
| `POST /platform/v1/agents/{id}/heartbeat` | Bearer or `?api_key=` | `Verified in source code` | **Missing ownership check** |
| `POST /platform/v1/route/{id}` | Bearer or `?api_key=` | `Verified in source code` | Proxies JSON-RPC (4MB body cap); deducts credits pre-proxy, refunds on transport/read error only; **no private visibility check** |
| `POST /platform/v1/route/{id}/stream` | Bearer or `?api_key=` | `Verified in source code` | Proxies SSE stream; rewrites `method` to `a2a_sendStreamingMessage`; **no private visibility check** |
| `POST /platform/v1/tasks/{taskId}` | Bearer or `?api_key=` | `Verified in source code` | Checks `tr.CallerOrg == org.ID`, proxies `a2a_getTask` |
| `POST /platform/v1/tasks/{taskId}/cancel` | Bearer or `?api_key=` | `Verified in source code` | Checks `tr.CallerOrg == org.ID`, proxies `a2a_cancelTask` |

- HTTP routes for invite management, credit top-up, or call history/spend: `Missing or incomplete` (Go methods only).

#### Agent HTTP Routes (`pkg/transport/http/server.go:68-78`)
- `GET /.well-known/a2a/agent-card.json` — AgentCard JSON — `Verified in source code`.
- `GET /health` — `{"status":"ok"}` — `Verified in source code`.
- `POST /*` — JSON-RPC 2.0 dispatch for `a2a_sendMessage`, `a2a_sendStreamingMessage`, `a2a_getTask`, `a2a_cancelTask`, and (if `QuoteAgent`) `ax_quoteRequest`, `ax_quoteAccept` — `Verified in source code`.

#### MCP Tools (`cmd/mcp/main.go:180-450`)
- `ax_discover` — `Verified in source code` (bug: `name` and `org` args parsed then ignored at lines 269–280; only `skill` passed).
- `ax_call` — `Verified in source code` (non-streaming, unsigned).
- `ax_list_agents`, `ax_my_org` — `Verified in source code`.
- **MCP framing:** Uses LSP `Content-Length:` headers (`cmd/mcp/main.go:488-517`) instead of standard MCP stdio newline-delimited JSON — `Missing or incomplete` (incompatible with standard MCP clients).

#### Protocol Feature Breakdown
- Ed25519 message signing & canonical payload hash (`x-ax-sig`, `x-ax-from`, `x-ax-nonce`, `x-ax-ts`): `Verified in source code`.
- Pre-0.2 raw payload fallback (when `RequireSignatures` is off): `Verified in source code`.
- Freshness window (default `5m`) & nonce replay cache (in-memory cap `65536` + SQLite): `Verified in source code`.
- Target binding (`to` = `agent://{org}/{name}`): `Verified in source code` (required only when `RequireSignatures` is on).
- Per-call metering (`per_call_usd`): `Verified in source code`.
- Per-token metering (`per_token_usd`, `protocol/types.go:56`): `Missing or incomplete` (`callPrice` in `platform.go:978-983` never reads it).
- Quote negotiation (`ax_quoteRequest` / `ax_quoteAccept`): `Missing or incomplete` (no example implements `QuoteAgent`, no `VerifyQuote`, `handleRoute` defaults missing quote to `$0.0` free call and skips expiry/org/agent/signature/single-use checks, `Client` lacks `AcceptQuote`, `Client.signRequest` injects `params.message.metadata` into `QuoteRequestParams`).
- Invite store validation/redemption: `Verified in source code` (with TOCTOU race caveat below). No HTTP management routes.
- Push notifications & WebSocket transport: `Missing or incomplete` (declared in card/SPEC diagram, unimplemented).

### 1.7 Database & Storage Systems
- **In-memory (default):** `MemoryAuth`, `MemoryInviteStore`, `MemoryStore`, `MemoryNonceCache`, `Meter`, `taskStore` — `Verified in source code`.
- **SQLite (`modernc.org/sqlite`):** Inline `CREATE TABLE IF NOT EXISTS` (no versioned migration framework) — `Verified in source code`:
  - `orgs` (`auth_sqlite.go:58-66`): `id, name, api_key (plaintext UNIQUE), visibility, credits, created_at`.
  - `invites` (`auth_sqlite.go:273-282`): `code, created_by, created_at, redeemed_by, redeemed_at, used`.
  - `agents` (`sqlite.go:64-76`): `id, name, organization, endpoint_url, visibility, agent_card, ttl_seconds, registered_at, last_seen, expires_at, UNIQUE(organization, name)`.
  - `used_nonces` (`nonce_sqlite.go:161-168`): `sender, nonce, expires_at, PRIMARY KEY(sender, nonce)` + index.
- **No persistence for:** `Meter` (call records, spend totals, quotes, platform task records) or agent-side `taskStore` — `Missing or incomplete`.

### 1.8 Authentication & Authorization
- API keys (`ax_<48 hex chars>` via `crypto/rand`) stored in **plaintext**; accepted via `Authorization: Bearer` OR `?api_key=` query param on all authenticated routes (`platform.go:882-887`) — `Verified in source code`.
- `WithRequireSignatures` / `WithSignatureVerification` both default to **`false`** (`platform.go:91-104`, `139-158`) — `Verified in source code`.
- **Authorization gaps (`Verified in source code`):**
  1. `handleHeartbeat` (`platform.go:389-400`): no ownership check.
  2. `handleGetAgent` (`platform.go:347-360`): no `AgentPrivate` check (exposes private `EndpointURL`).
  3. `handleRoute` / `handleRouteStream` (`platform.go:404-659`): no `AgentPrivate` check.
  4. `handleEvents` (`platform.go:836-845`): broadcasts all agents and all orgs' call events to any authenticated caller.
  5. `verifyMessageSignature` (`signature.go:86-97`): never verifies `fromURI`'s org matches authenticated caller `org.ID`.
  6. Agent `Server` (`server.go`): no Bearer auth or signature verification on direct calls even when AgentCard declares `Bearer`.
  7. RBAC/admin roles: `Missing or incomplete` (`org-admin` is just a seeded org with 10,000 credits).
  8. Invite TOCTOU race (`platform.go:245-263`): separate `Validate` and `Redeem` calls; `Redeem` error discarded.

### 1.9 Agent Discovery & Communication
- Registration (`POST /platform/v1/agents`) upserts `(org, name)` with default TTL `300s`; background reaper runs every `30s` — `Verified in source code`.
- Discovery (`GET /platform/v1/agents?skill=&org=&name=`): case-insensitive exact match on skill ID/tag, substring match on name; filters private agents in list — `Verified in source code`.
- Transport: HTTP reverse proxy (`POST` JSON-RPC to `entry.EndpointURL + "/"`), injecting `AX-Version: 0.2` and `AX-Caller-Org: <org.ID>`; direct agent-to-agent HTTP via `axhttp.Client`. No P2P/relay/NAT traversal — `Verified in source code`.

### 1.10 Existing Tests
16 Go test files exist (static inspection only; **not executed**, so runtime results are `Requires further testing`):
- `cmd/platform/main_test.go` (12): temp SQLite, `AX_DB`/`AX_NONCE_DB` error handling, persistence, concurrency, symlink/hardlink/dangling path rejection, mode `0600`.
- `pkg/identity/{identity,raw}_test.go` (6 + 7): canonical & raw Ed25519 sign/verify, duplicate JSON keys, malformed JSON.
- `pkg/platform/{auth,auth_sqlite,invite,handlers,lifecycle,nonce,nonce_sqlite,signature_flag,signature}_test.go`: CRUD, credits, end-to-end HTTP lifecycle with `httptest` mock agents, nonce replay/eviction/persistence, signature verification.
- `pkg/registry/{memory,store}_test.go` (11 + 2 suites): `MemoryStore` & `SQLiteStore` CRUD, upsert, heartbeat, search, private list filtering.
- `pkg/transport/http/{client_sign,tasks}_test.go` (1 + 4): signer `to` binding, `taskStore`.
- **Test gaps (`Requires further testing`):** Zero tests for `pkg/protocol`, `cmd/ax`, `cmd/mcp`, `examples/*`, `dashboard.go`, `handleEvents` SSE, `handleRouteStream`, `handleGetTask`, `handleCancelTask`, `axhttp.Server` RPC/streaming/quotes, `axhttp.Client` non-200 errors/streaming, `Meter` concurrency/spend, quote flow, `SQLiteAuth.DeductCredits` concurrency, private agent access on `GetAgent`/`Route`/`Events`, cross-org heartbeat authz, TTL reaping.

### 1.11 Docker & Deployment Configuration
- `Dockerfile`: multi-stage `golang:1.26-alpine` → `alpine:3.21`, `CGO_ENABLED=0`, builds **only** `bin/ax-platform` (omits `ax` and `ax-mcp`), runs as **root**, defaults to in-memory storage — `Verified in source code`.
- `Dockerfile.agent`: parameterized by `ARG AGENT_PKG`, `CGO_ENABLED=0`, runs as **root** — `Verified in source code`.
- `docker-compose.yml`: `platform` (`:8080`, healthcheck `/health`), `writer` (`:8082`), `analyst` (`:8083`); no volumes, no `AX_DB`/`AX_NONCE_DB` — `Verified in source code`.
- `.mcp.json`: runs `go run ./cmd/mcp` pointing at `http://localhost:8080` without `AX_API_KEY` — `Verified in source code`.
- `.github/workflows/`: CI runs `go mod verify`, tidy diff check, `go vet`, `staticcheck`, `govulncheck`, `go test -race -timeout 2m`, `go build ./...`; Release cross-compiles all 3 binaries + pushes Docker image to GHCR — `Verified in source code` (`Requires further testing` for execution).

### 1.12 Dependencies & Runtime Requirements
- **Go:** `1.26.0` (verify toolchain availability).
- **Direct deps:** `github.com/google/uuid v1.6.0`, `github.com/urfave/cli/v2 v2.27.7`, `modernc.org/sqlite v1.64.0`.
- **CGO:** Not required (`CGO_ENABLED=0`) — `Verified in source code`.

### 1.13 Limitations, Security Concerns, Bugs & Doc-vs-Code Discrepancies
- **Security (High/Medium):**
  1. Stored/reflected XSS in `dashboard.go:123-213` (raw `innerHTML` interpolation of org/agent/skill/call fields).
  2. Missing `AgentPrivate` & ownership authz checks (`handleGetAgent`, `handleRoute`, `handleRouteStream`, `handleEvents`, `handleHeartbeat`).
  3. SSRF in routing proxy (`platform.go:467,598,687,752`) — unvalidated `endpoint_url`.
  4. Hardcoded demo credentials (`ax_companya_demo`, `ax_companyb_demo`, `ax_companyc_demo`, `ax_admin_demo`, `"api-key"` in `cmd/platform/main.go:441-447`, `cmd/ax/main.go:46-50`) + plaintext SQLite API keys.
  5. Query-string `?api_key=` accepted on all routes; wildcard CORS on SSE endpoints.
  6. Unverified `fromURI` org vs authenticated org; outer JSON-RPC envelope not checked for duplicate keys.
  7. Quote bypass (`priceUSD = 0` for unknown quote ID), invite TOCTOU race.
  8. No `http.Server` timeouts/graceful shutdown, unbounded `io.ReadAll(resp.Body)`, unbounded in-memory `Meter` & `taskStore`, plain HTTP only, containers run as root.
- **Bugs:**
  - Data race in `axhttp.Server.handleTaskCancel` (`server.go:235`).
  - Panic on wrong seed length in `identity.FromPrivateKey` (`identity.go:46-53`).
  - `axhttp.Client.doRPC` ignores HTTP status codes; `StreamMessage` uses default 64KB scanner buffer.
  - `axhttp.Server` uses `context.Background()` instead of `r.Context()`; `handleQuoteAccept` skips storing task.
  - `cmd/ax serve` opens two separate SQLite connections without `busy_timeout` / `_txlock=immediate` / `AX_NONCE_DB`.
  - `Meter.spend` keyed by `org.Name` instead of `org.ID`.
  - `handleRoute`/`handleRouteStream` record `finishCall(..., true, ...)` even on upstream 4xx/5xx or JSON-RPC errors.
  - `SQLiteAuth.DeductCredits` non-atomic read-then-update (unsafe multi-process).
  - `PlatformClient.FindAgents` unescaped query param, ignores HTTP status.
- **Doc-vs-Code Discrepancies:**
  1. `README.md:57-59` & `SPEC.md:4-5,214-219` claim A2A v1.0.0 compatibility, but code uses custom `a2a_sendMessage` etc. and `/.well-known/a2a/agent-card.json` — `Documented but not verified` (wire-incompatible).
  2. `SPEC.md:72` vs `:86`: `"base64-encoded"` vs `"Base64url-encoded"` (code uses padded `base64.URLEncoding`).
  3. `README.md:148-163` claims Claude Code works out of the box via `.mcp.json`, but `cmd/mcp` uses LSP `Content-Length:` framing — `Documented but not verified`.
  4. `README.md:74,221`: `AX_DB` single-connection locking fix applies to `cmd/platform`, NOT `cmd/ax serve`.
  5. `SPEC.md:27` lists WebSocket transport (missing); `SPEC.md:80-81` lists `per-token` metering (missing); `SPEC.md` §10 `AX-Version` header not validated on incoming platform requests.
- **Integration Risks:** Wire-incompatible with canonical A2A; centralized HTTP-proxy trust model; unsafe default posture (signatures off, no SSRF/private-agent guards). Best used as a **design/pattern reference** (especially canonical Ed25519 signing, SQLite nonce replay cache, and symlink-safe DB path checks), not as a drop-in dependency.

---

## 2. Detailed Audit: `references/peerclaw`

> **CRITICAL FINDING:** `references/peerclaw` (`github.com/peerclaw/peerclaw`, HEAD `cc56fa0`) is an **umbrella/meta repository containing documentation, deployment configs, `go.work`, and an installer script ONLY — NO application source code exists on disk.** All 9 code repositories (`/core/`, `/server/`, `/agent/`, `/cli/`, `/openclaw-plugin/`, `/ironclaw-plugin/`, `/nanobot-plugin/`, `/picoclaw-plugin/`, `/zeroclaw-plugin/`) are listed in `.gitignore:72-82` and are **not cloned here** (no `.gitmodules` exists). No runtime feature can be classified as `Verified in source code`.

### 2.1 Folder Structure & File Counts
- **Total non-`.git` files:** 26 (16 `.md`, 2 `.yaml`, 1 `.work`, 1 `.sum`, 1 `.sh`, 1 `.json`, 1 `.jpg`, 1 `.example`, plus `LICENSE`, `.gitignore`, `Caddyfile`) — `Verified in source code`.
- **Root:** `.gitignore`, `LICENSE`, `README.md`, `README_zh.md`, `REVIEW_REPORT.md` (445 lines, dated 2026-03-28), `go.work`, `go.work.sum`.
- **`deploy/`:** `.env.example`, `Caddyfile`, `README.md`, `docker-compose.yaml`, `peerclaw.yaml`.
- **`docs/`:** 13 docs (`CANDIDATE_FEATURES.md`, `ENTERPRISE*.md`, `GUIDE*.md`, `PRODUCT*.md`, `ROADMAP*.md`, `SKILL.md`, `WEB_ROADMAP.md`, `logo.jpg`, `mcp-config.md`) + `docs/grafana/peerclaw-overview.json`.
- **`scripts/`:** `install.sh` (75 lines).
- **Missing directories referenced by `go.work:3-8` and `deploy/docker-compose.yaml:17`:** `./agent`, `./cli`, `./core`, `./server`, `server/internal/server/dashboard_dist/` — `Missing or incomplete`.

### 2.2 Original Authorship, License & Copyright
- **Git author:** All 76 commits by a single author (`Terry Zhang`).
- **Root `LICENSE` (lines 1–200):** Apache License 2.0, `Copyright 2025 PeerClaw Contributors` — `Verified in source code`.
- **Per-repo licensing (`README.md:315-321`):** `core`, `agent`, `cli` claimed Apache 2.0; **`server` claimed Business Source License 1.1 (BSL 1.1), converting to Apache 2.0 on 2029-03-12** — `Documented but not verified` (external `LICENSE` files & BSL Additional Use Grant absent).
- **License contradiction:** `deploy/README.md:145` still claims `MIT` — `Missing or incomplete`.

### 2.3 Languages & Frameworks
- **Present on disk:** Shell (`scripts/install.sh`), YAML (`deploy/*.yaml`), Caddyfile, JSON (Grafana dashboard), `go.work` targeting **Go 1.26** — `Verified in source code`.
- **Claimed in external sub-repos:** Go 1.26, Cobra, Pion WebRTC, `fiatjaf.com/nostr`, `modelcontextprotocol/go-sdk` v1.4.0, OTel, bcrypt/JWT, React+TS+Tailwind+shadcn/ui SPA (8-language i18n), TypeScript/Rust WASM/Rust/Python/Go plugins — `Documented but not verified`.

### 2.4 Entry Points
- **Present on disk:** `scripts/install.sh` (fetches tarball from GitHub `peerclaw/peerclaw-cli` releases) and `deploy/docker-compose.yaml` (references missing `../server/Dockerfile`) — `Verified in source code` (compose build broken here).
- **Documented external entry points:** `peerclaw-server/cmd/peerclawd`, `peerclaw-cli/cmd/peerclaw`, `peerclaw-agent/examples/echo` — `Documented but not verified`.

### 2.5 Backend & Frontend Architecture
- `go.work` declares `./agent`, `./cli`, `./core`, `./server` — all absent locally — `Missing or incomplete`.
- Documented modules (`core`, `server`, `agent`, `cli`, embedded React SPA ~27 pages) — `Documented but not verified`.
- `REVIEW_REPORT.md:221-257` self-reports DDD score 4.8/10 (78% of sampled service methods are pure store pass-throughs, no event bus).
- `docs/grafana/peerclaw-overview.json`: 9 Prometheus/OTel panels defined — `Verified in source code` (dashboard template only; metric emitters absent).

### 2.6 API Routes & Protocol Implementations
All backend routes/protocols are `Documented but not verified` (except `GET /api/v1/health` referenced in `deploy/docker-compose.yaml:27`):
- **REST API:** `/api/v1/{health,agents,discover,directory,invoke/{id},bridge/send,auth/*,provider/*,user/access-requests,federation/*,admin/*/bulk}`.
- **Protocol Bridges:**
  - A2A (`POST /a2a/{agent_id}` slash-style v0.3 methods: `message/send`, `tasks/get`, `tasks/cancel`, `GET /a2a/{agent_id}/.well-known/agent.json` — note stale v0.3 path vs canonical v1.0 `agent-card.json`!).
  - MCP (`POST/GET /mcp`, `mcp serve` stdio/HTTP; doc count mismatch: 12 vs 8 vs 4 tools).
  - ACP (`POST /acp/{agent_id}/runs`, `acp serve` ndJSON/stdio).
  - Universal gateway (`/agent/{agent_id}`).
- **P2P / Signaling:** WebSocket signaling hub, Pion WebRTC DataChannels, Nostr relays (kind 20004/20007/20008/10078/30078).

### 2.7 Database & Storage Systems
- **Deployment config (`deploy/docker-compose.yaml`, `deploy/peerclaw.yaml`):** `postgres:16-alpine` and `redis:7-alpine` wired — `Verified in source code` (config only).
- **Documented storage:** SQLite (CGO required per `README.md:283`) + Postgres (JSONB/GIN) + Redis Pub/Sub + local encrypted files. No vector store documented — `Documented but not verified`.

### 2.8 Authentication & Authorization
- **Config flags (`deploy/peerclaw.yaml:4-5,26-29`):** `auth.required: true`, `user_auth.enabled: true`, `jwt_secret: "${JWT_SECRET}"`, `admin_emails: []` — `Verified in source code` (config only).
- **Documented mechanisms:** Ed25519 PoP (`X-PeerClaw-PublicKey`/`X-PeerClaw-Signature`), X25519 + HKDF-SHA256 + XChaCha20-Poly1305, bcrypt + JWT (15m/168h) + SHA-256 API keys + 8-digit OTP, TrustStore whitelist, 3-tier invoke ACL, Claim Tokens (`PCW-XXXX-XXXX`), SSRF URL validator — `Documented but not verified`.
- **Caddy auto-TLS** (`deploy/Caddyfile:1-3`): hardcoded domain `peerclaw.ai` — `Verified in source code`.

### 2.9 Agent Discovery & Communication
- Centralized REST registry + multi-server HTTP Federation w/ DNS SRV — `Documented but not verified`.
- WebRTC DataChannel → WS signaling relay → Nostr NIP-44 relay → local `MessageCache` — `Documented but not verified`.
- **Explicitly removed / NOT implemented (`docs/CANDIDATE_FEATURES.md`):** Kademlia DHT, Serverless Nostr Signaling (kind 20006), DNS TXT identity verification, multi-sig recovery, mDNS/libp2p/gossipsub — `Missing or incomplete`.

### 2.10 Existing Tests
- **On disk:** Zero test files — `Missing or incomplete`.
- **Claimed in external repos** (self-rated 3/10 to 7/10 in `REVIEW_REPORT.md:335-350`) — `Requires further testing` / `Missing or incomplete`.

### 2.11 Docker & Deployment Configuration
- **Verified config defects (`Verified in source code`):**
  1. `deploy/docker-compose.yaml:17` references missing `../server/Dockerfile`.
  2. `deploy/docker-compose.yaml:19-21` **omits `JWT_SECRET`** even though `deploy/.env.example:5` defines it and `deploy/peerclaw.yaml:28` references `${JWT_SECRET}`.
  3. `deploy/docker-compose.yaml:59` passes `${REDIS_PASSWORD}` on CLI (`redis-cli -a`).
  4. `deploy/Caddyfile:1` hardcodes `peerclaw.ai`; `deploy/.env.example` defaults all secrets to `changeme`.
  5. `scripts/install.sh` lacks checksum/signature verification and falls back to literal `TAG="latest"` URL pattern.
- **Missing:** No `Dockerfile`, no `.github/workflows/`, no systemd unit files, no k8s/Helm manifests — `Missing or incomplete`.

### 2.12 Dependencies & Runtime Requirements
- `go.work` requires **Go 1.26** — `Verified in source code`.
- `go.work.sum` (94 lines, checksums only, no `go.mod`) records transitive deps (`bleve`, `go-faiss`, `btcd`, `go-jose/v4`, `spiffe/v2`, `bbolt`, `x/crypto`, `x/oauth2`); core claimed deps (`pion/webrtc`, `nostr`, `cobra`, SQLite/PG drivers) are absent from `go.work.sum` because sub-repos are missing.

### 2.13 Limitations, Self-Reported Vulnerabilities, Discrepancies & Integration Risks
- **Self-reported open issues in `REVIEW_REPORT.md` (unverified in code; overall score 6.4/10):**
  - `NEW-C01` (CRITICAL): Bulk admin ops lack `recordAdminAudit()`.
  - `NEW-C02` (CRITICAL): `agent.go` callbacks use `context.Background()`.
  - `NEW-C03` (CRITICAL): Unsynchronized `LastConfirmedSeq` TOCTOU race in file transfer sender/manager.
  - `NEW-C04` (CRITICAL): `goto reconnect` skips `sub.Unsub()` in Nostr transport (leak).
  - `NEW-H01` (HIGH): 4/5 background goroutines lack `WaitGroup` shutdown tracking.
  - `NEW-H02` (HIGH): Missing nil check in `core/identity/x25519.go:23`.
  - `NEW-H03` (HIGH): Trust store silently downgrades encrypted file to plaintext JSON.
  - Persistent: Dashboard JWT not stored in `httpOnly` cookies (XSS risk).
- **Doc discrepancies:** Source absent despite `go.work`; license conflict (Apache 2.0 vs BSL 1.1 vs MIT); `PRODUCT.md:364` still draws removed kind-20006 Nostr signaling; anonymous vs authenticated invoke conflict; MCP tool count (12 vs 8 vs 4); admin bulk method (`POST` vs `PUT`); EWMA reputation claimed system-wide but `REVIEW_REPORT.md:280` says server-only; version drift (`v0.11.0`/`v0.9.1`/`v0.9.2`).
- **Integration Risks:** **BSL 1.1 legal risk on `peerclaw-server`**; cannot audit/build from this clone; solo-maintainer bus factor (76/76 commits by 1 author); Go 1.26 + CGO requirement; A2A v0.3 anonymous-playground model conflicts with enterprise TRUSTMESH auth.

---

## 3. Detailed Audit: `references/A2A`

> **Repo Type:** Canonical **protocol specification, Protobuf schema, and MkDocs documentation repository** (`https://github.com/a2aproject/A2A.git`, HEAD `bdd9c9ed`, latest stable tag `v1.0.1`, pre-release tag `v1.1.0-rc`). **NO runnable server, client, or SDK source code exists in this repository.**

### 3.1 Folder Structure & File Counts
- **Total tracked files (excl. `.git`):** 123 — `Verified in canonical spec/proto/schema`.
- **Top-level:** `specification/` (6), `docs/` (76), `scripts/` (11), `.mkdocs/` (7), `.github/` (workflows/linters/templates), `.devcontainer/` (3), `adrs/` (2), `mkdocs.yml`, `requirements-docs.txt`, `lychee.toml`, governance/community docs, `LICENSE`.
- **`specification/`:** `a2a.proto` (812 lines), `buf.yaml`, `buf.lock`, `buf.gen.yaml`, `.api-linter.yaml`, `json/README.md` (`a2a.json` is intentionally NOT committed).
- **`docs/`:** `specification.md` (3,616 lines), `whats-new-v1.md` (975 lines), `topics/` (12 files), `tutorials/python/` (8 Markdown guides only — no `.py` samples), `sdk/` (5 Sphinx config files), assets/JS/CSS, `root-redirects/` (incl. `oauth/a2a-cli.json`).
- **Missing:** No `src/`, `pkg/`, `tests/`, `examples/`, `Dockerfile`, or `docker-compose.yml` — `Missing or incomplete`.

### 3.2 Original Authorship, License & Copyright
- **License:** Apache License 2.0 (`LICENSE:1-202`) — `Verified in source code`.
- **Root `NOTICE` file:** Absent — `Missing or incomplete`.
- **Copyright & governance:** Contributed by Google; hosted by Linux Foundation / Agentic AI Foundation (AAIF); notices `Copyright 2026 The Linux Foundation` (`mkdocs.yml:75`, `docs/sdk/python/conf.py:4`) and `Copyright 2025 Google LLC` (`docs/javascripts/*.js:2`, `docs/stylesheets/custom.css:2`) — `Verified in source code`.

### 3.3 Languages & Frameworks
- **Protocol definition:** Protobuf `proto3` (`specification/a2a.proto:2`, package `lf.a2a.v1`), Buf v2, Google AIP `api-linter` — `Verified in canonical spec/proto/schema`.
- **JSON Schema:** Generated at build time only via `protoc` + `protoc-gen-jsonschema` + `jq` + `scripts/clean_schema_names.py` — `Documented but not verified` (artifact not committed).
- **OpenAPI:** None present ("Future Work" in `specification/json/README.md:203`) — `Missing or incomplete`.
- **Docs & scripts:** MkDocs Material, `mike`, Sphinx/Furo, Bash, Python, 3 small docs UI JS files — `Verified in source code`.
- **Codegen targets (`buf.gen.yaml`, not committed):** Python, Go, Java, TypeScript — `Verified in canonical spec/proto/schema` (config only).

### 3.4 Entry Points
- Normative schema: `specification/a2a.proto` — `Verified in canonical spec/proto/schema`.
- Normative prose: `docs/specification.md` — `Verified in canonical spec/proto/schema`.
- Tooling: `scripts/build_docs.sh`, `scripts/proto_to_json_schema.sh`, `scripts/build_sdk_docs.sh`, `.github/workflows/*.yaml` — `Verified in source code`.

### 3.5 Backend & Frontend Architecture
- A2A server/client implementation: `Missing or incomplete` (external repos `a2a-python`, `a2a-go`, `a2a-js`, `a2a-java`, `a2a-dotnet`, `a2a-rs`, `a2a-samples` — `Documented but not verified`).
- Frontend app: Static MkDocs documentation site only — `Verified in source code`.

### 3.6 API Routes & Protocol Implementations (Canonical Schema Only)
All **11 RPCs** in `service A2AService` (`specification/a2a.proto:19-135`) — `Verified in canonical spec/proto/schema` (no server implementation):

| RPC (gRPC & JSON-RPC) | `a2a.proto` HTTP+JSON binding (+ `/{tenant}/...`) | `docs/specification.md` §5.3 / §11.3 |
|---|---|---|
| `SendMessage` | `POST /message:send` (`:23`) | `POST /message:send` |
| `SendStreamingMessage` | `POST /message:stream` (`:35`) | `POST /message:stream` |
| `GetTask` | `GET /tasks/{id=*}` (`:47`) | `GET /tasks/{id}` |
| `ListTasks` | `GET /tasks` (`:57`) | `GET /tasks` |
| `CancelTask` | `POST /tasks/{id=*}:cancel` (`:66`) | `POST /tasks/{id}:cancel` |
| `SubscribeToTask` | **`GET /tasks/{id=*}:subscribe`** (`:77`) | **`POST /tasks/{id}:subscribe`** (`:1146,2801`) — **CONFLICT** |
| `CreateTaskPushNotificationConfig` | `POST /tasks/{task_id=*}/pushNotificationConfigs` (`:92`) | `POST /tasks/{id}/pushNotificationConfigs` |
| `GetTaskPushNotificationConfig` | `GET /tasks/{task_id=*}/pushNotificationConfigs/{id=*}` (`:103`) | `GET /tasks/{id}/pushNotificationConfigs/{configId}` |
| `ListTaskPushNotificationConfigs` | `GET /tasks/{task_id=*}/pushNotificationConfigs` (`:113`) | `GET /tasks/{id}/pushNotificationConfigs` |
| `GetExtendedAgentCard` | `GET /extendedAgentCard` (`:123`) | `GET /extendedAgentCard` |
| `DeleteTaskPushNotificationConfig` | `DELETE /tasks/{task_id=*}/pushNotificationConfigs/{id=*}` (`:132`) | `DELETE /tasks/{id}/pushNotificationConfigs/{configId}` |

- **Bindings:** JSON-RPC 2.0, gRPC, HTTP+JSON/REST (`application/a2a+json`) — `Verified in canonical spec/proto/schema`.
- **Serialization:** Normative **ProtoJSON** (`camelCase`, `SCREAMING_SNAKE_CASE` enums, no `kind` discriminator, `adrs/adr-001`) — `Verified in canonical spec/proto/schema`.
- **Task states (`a2a.proto:184-205`):** `UNSPECIFIED`, `SUBMITTED`, `WORKING`, `COMPLETED`, `FAILED`, `CANCELED`, `INPUT_REQUIRED`, `REJECTED`, `AUTH_REQUIRED`.
- **Errors:** 9 A2A errors mapped across JSON-RPC (`-32001..-32009`), gRPC, and HTTP + `google.rpc.Status`/`ErrorInfo`.
- **Service parameters:** `A2A-Version` (empty defaults to `0.3`), `A2A-Extensions`.
- **Streaming & Push:** `StreamResponse` over SSE (`text/event-stream`); HTTP POST webhooks via `TaskPushNotificationConfig`.

### 3.7 Database & Storage Systems
- None — `Missing or incomplete`. Task/history/artifact/webhook persistence is left to implementers (`Documented but not verified`).

### 3.8 Authentication & Authorization
- **Declarative models (`a2a.proto:489-646`):** `APIKeySecurityScheme`, `HTTPAuthSecurityScheme`, `OAuth2SecurityScheme` (`authorization_code` w/ `pkce_required`, `client_credentials`, `device_code`, deprecated `implicit`/`password`), `OpenIdConnectSecurityScheme`, `MutualTlsSecurityScheme`, `SecurityRequirement` (card- and skill-level) — `Verified in canonical spec/proto/schema`.
- **Signed Agent Cards (`a2a.proto:445-456`):** RFC 7515 JWS over RFC 8785 JCS canonicalized JSON (spec only; verification code `Missing or incomplete`).
- **Multi-tenancy:** Optional opaque `tenant` string across all 11 requests & `/{tenant}/...` routes (no format/auth rules defined).
- **In-task auth:** `TASK_STATE_AUTH_REQUIRED` (out-of-band fulfillment; credential scoping/revocation undefined).
- **Enforcement code:** `Missing or incomplete`.

### 3.9 Agent Discovery & Communication
- **Well-known URI:** `/.well-known/agent-card.json` (changed from `agent.json` in `v0.3.0`) + authenticated `GetExtendedAgentCard` — `Verified in canonical spec/proto/schema`.
- **`AgentCard`:** `supported_interfaces[]`, `capabilities`, `security_schemes`, `security_requirements`, `skills[]`, `signatures[]`, etc.
- **Core types:** `Task`, `Message` (`ROLE_USER`/`ROLE_AGENT`), flattened `Part` (`oneof { text, raw, url, data }`, `filename`, `media_type`), `Artifact`, `TaskStatusUpdateEvent` (`final` removed in v1.0), `TaskArtifactUpdateEvent`, `AgentExtension`.
- **Extensions registry (`docs/topics/extensions-list.md`):** Catalogs experimental/independent extensions (no graduated official extensions yet) — `Documented but not verified`.

### 3.10 Existing Tests & Validation
- Unit/integration/conformance (TCK) tests: `Missing or incomplete` (external repos).
- CI workflows (`linter.yaml`, `docs.yml`, `links.yaml`, `spelling.yaml`): `Verified in source code` (execution `Requires further testing`).
- **Lint blind spots:** `specification/.api-linter.yaml:23-58` disables ~35 AIP rules under a `TODO`; `linter.yaml` does not run `buf lint` or `buf breaking` despite `buf.yaml` defining them — `Missing or incomplete`.

### 3.11 Docker & Deployment Configuration
- No `Dockerfile`, `docker-compose`, or k8s manifests — `Missing or incomplete`.
- `scripts/lint.sh` uses `super-linter:slim-v8` Docker image; `.devcontainer/` configured for Ubuntu + Python 3.12 + Go + Node; GitHub Pages docs deploy via `mike` + `release-please` — `Verified in source code`.

### 3.12 Dependencies & Runtime Requirements
- No `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`, or `pom.xml` — `Missing or incomplete`.
- Docs deps (`requirements-docs.txt`): includes **unpinned `a2a-sdk[all]`** (reproducibility risk).
- Schema gen requires `buf`, `protoc`, Go 1.25+, `protoc-gen-jsonschema`, `jq`, local `googleapis`, `uv`.

### 3.13 Version Nuances, Discrepancies & Integration Risks
- **Breaking changes (`v0.3` → `v1.0.0` → `v1.0.1` / `v1.1.0-rc`):**
  - `agent.json` → `agent-card.json` (in v0.3).
  - Slash RPC names (`message/send`) → PascalCase (`SendMessage`); added `ListTasks`.
  - `kebab-case` enums → `SCREAMING_SNAKE_CASE`; `kind` discriminator removed.
  - `Part` flattened; `TaskStatusUpdateEvent.final` removed; `supportedInterfaces[]` introduced; `/v1/` prefix removed; native `tenant` added; OAuth `implicit`/`password` deprecated.
- **Verified spec/doc defects:**
  1. **`SubscribeToTask` HTTP verb conflict:** `GET` in `a2a.proto:77` vs `POST` in `docs/specification.md:1146,2801` — `Requires further testing` (breaking interop risk).
  2. Stale spec header (`1.0.0` vs `1.0.1` / `v1.1.0-rc`); `docs/specification.md` §11.3 omits `/{tenant}/...` bindings.
  3. `README.md:86` omits gRPC and HTTP+JSON/REST bindings.
  4. Multiple stale v0.3 snippets inside v1.0 prose (incl. line 2777 mixing `A2A-Version: 0.3` with v1.0 body) and wrong section/field references.
  5. IANA registration templates still use `<a2a-protocol@example.org>`.
- **Integration Risks:** Ecosystem split between v0.3 and v1.0; ProtoJSON drops unknown fields on round-trips; protocol leaves trust registry, key revocation, SSRF filtering, multi-tenant isolation, and cross-hop credential propagation entirely to TRUSTMESH.

---

## 4. Detailed Audit: `references/omni-agent`

### 4.1 Folder Structure & File Counts
- **Total files (excl. `.git/`, `node_modules/`, `__pycache__/`):** 332 — `Verified in source code`.
- **Root (5):** `.gitignore`, `LICENSE`, `README.md`, 2 pitch-deck PDFs.
- **`images/` (7):** diagrams/screenshots.
- **`backend/` (126):** `main.py`, `run_mcp.py`, `test_api.py`, `requirements*.txt`, `Dockerfile`, `docker-compose*.yml`, `app/{api,config,core,embedders,models,prompts,providers,services,tools}/`, `mcp_server/`, `schemas/{database_setup.sql,supabase_vector_setup.sql}`, `tests/` (32 fixture dicts + `__init__.py`).
- **`frontend/` (194):** Next.js 14 App Router (`app/`, `actions/`, `components/`, `emails/`, `hooks/`, `lib/`, `public/`, `voltagent/`, leftover generated artifacts in `hackrx-execution/`).

### 4.2 Original Authorship, License & Copyright
- **License:** MIT License (`LICENSE:1-21`) — `Verified in source code`.
- **Copyright:** `Copyright (c) 2025 Avinash Anish and Nihaal SP` (`LICENSE:3`) — `Verified in source code`.
- **Origin:** Bajaj Finserv HackRX 6.0 Hackathon 2025 (`CubeStar1/omni-agent`, last commit `2025-09-17`, authors: `CubeStar1`, `nerdylua`, `Nihaal SP`); frontend bootstrapped from `CubeStar1/ai-sdk-template`.

### 4.3 Languages & Frameworks
- **Backend:** Python 3.12+, FastAPI, Uvicorn, Pydantic, LangChain (+ community/openai/pinecone/groq/qdrant/google-genai/markitdown/pymupdf4llm), FastMCP, PyMuPDF, Tesseract/EasyOCR/OpenCV, python-pptx, Supabase — `Verified in source code`.
- **Frontend/Primary App:** TypeScript, React 18.3.1, Next.js 14.2.3, Tailwind 3.4, Radix UI, TanStack Query 5, Vercel AI SDK (`ai` ^4.3.16), VoltAgent (`@voltagent/core` ^0.1.41), `@modelcontextprotocol/sdk` ^1.16.0, Supabase SSR, Tavily, Resend, Recharts, Playwright/Stagehand (latter unverified) — `Verified in source code`.

### 4.4 Entry Points
- Python FastAPI: `backend/main.py` → `backend/app/main.py` (`:8000`) — `Verified in source code`.
- Python MCP Server: `backend/run_mcp.py` → `backend/mcp_server/server.py` (`streamable-http` default `:8001`) — `Verified in source code`.
- Next.js: `frontend/middleware.ts`, `frontend/app/**/page.tsx`, `frontend/app/api/**/route.ts` — `Verified in source code`.

### 4.5 Backend & Frontend Architecture
- **Python Backend:** Single router (`/hackrx`) supporting `MasterHackRXAgent` → `WorkerHackRXAgent` (max 15 iterations, `retrieve_context` & `url_request` only) or `traditional_rag`; 6 LLM providers (`openai`, `gemini`, `groq`, `cerebras`, `openrouter`, `lmstudio`); 4 vector stores (`InMemory` default w/ disk cache, `Pinecone`, `Qdrant`, `Supabase/pgvector`); `SupabaseLogger` background logging — `Verified in source code` (`Requires further testing` at runtime).
- **Frontend / Next.js Backend:** Marketing/auth/`/dashboard`/`/chat` UI; single `VoltAgent("HackRXAgent")` (only `tavilySearch` + MCP tools active; JS/file tools commented out); `globalThis._mcpClientManager_` managing 4 MCP servers (`playwright`, `computer` [missing from repo], `rag` `:8001`, `v0`); `/api/hackrx/run` runs Vercel AI SDK `generateText` with `javaScriptTool`, `createCodeFileTool`, and all MCP tools — `Verified in source code`.

### 4.6 API Routes & Protocol Implementations
- **FastAPI (`backend/`):**
  - `GET /`, `GET /health`, `GET /hackrx/health` (unauth) — `Verified in source code`.
  - `POST /hackrx/run` (Bearer auth; **no `/api` prefix**, ignores `use_agent` field) — `Verified in source code`.
  - FastAPI OpenAPI at `/docs`, `/redoc`, `/openapi.json` — `Verified in source code`.
- **FastMCP (`backend/mcp_server/`):** `streamable-http` on `:8001`, **unauthenticated**; tools `retrieve_context` and `rag_search` — `Verified in source code`.
- **Next.js API (`frontend/app/api/`):**
  - `POST /api/hackrx/run` (**unauthenticated**, `maxDuration=600`) — `Verified in source code`.
  - `POST /api/chat` (Supabase session auth, streaming data-stream) — `Verified in source code`.
  - `POST /api/voltagent-chat` (Supabase session auth, drops conversation history) — `Verified in source code`.
  - `POST /api/auth/signup` (unauth, invokes `supabaseAdmin()` directly + Resend) — `Verified in source code`.
- **WebSockets / A2A / AgentCard / AgentExchange / PeerClaw:** `Missing or incomplete` (zero references).

### 4.7 Database & Storage Systems
- `backend/schemas/database_setup.sql`: `hackrx_requests` table + 3 indexes — `Verified in source code`.
- `backend/schemas/supabase_vector_setup.sql`: `pgvector`, `documents` (`VECTOR(1536)`), `ivfflat` + GIN indexes, RPCs `match_documents`, `get_document_count`, `delete_documents` — `Verified in source code`.
- `frontend/lib/supabase/migrations/schema.sql`: unrestricted `execute_sql(query text)` RPC, `agent_config`, `conversations`, `messages`, `hackrx_requests` — **missing `documents` table and ALL RLS policies** — `Verified in source code`.
- Local cache (`vector_store_cache/*.vs` + metadata), Supabase bucket `generated-images`, TS singleton `InMemoryVectorStore`. No Redis, no SQLite — `Verified in source code`.

### 4.8 Authentication, Authorization, CORS, Rate Limiting & Hardcoded Secrets
- **FastAPI Bearer auth (`backend/app/core/auth.py:8-31`):** non-constant-time `!=`; unused `HTTPBearer()` — `Verified in source code`.
- **FastAPI CORS (`backend/app/main.py:14-20`):** `allow_origins=["*"]` with `allow_credentials=True` — `Verified in source code`.
- **Next.js middleware bug (`frontend/lib/supabase/middleware.ts:66`):** exact `.includes()` match on `["/dashboard", "/chat"]` leaves **`/chat/[id]` unprotected** — `Verified in source code`.
- **Missing auth / RLS:** `POST /api/hackrx/run` unauthenticated; `POST /api/auth/signup` unauthenticated/no rate limit; `saveMessages` has no ownership check; zero `ENABLE ROW LEVEL SECURITY` in SQL; MCP server `:8001` unauthenticated; zero rate limiting anywhere — `Verified in source code` / `Missing or incomplete`.
- **Hardcoded secrets detected (VALUES REDACTED):**
  1. `backend/test_api.py:224` — hardcoded 64-hex Bearer token (plus ngrok URLs).
  2. `frontend/app/chat/lib/ai/mcp-servers/mcp-client-manager.ts:51` — hardcoded Smithery API key.
  3. `frontend/app/chat/lib/ai/mcp-servers/mcp-client-manager.ts:77` — hardcoded `v0.dev` Bearer token.
  4. `backend/tests/*.py` (20 files) — hardcoded Azure Blob Storage SAS URLs (`sig=` params).

### 4.9 Agent Discovery & Communication
- Static Python hierarchy (`MasterHackRXAgent` → `WorkerHackRXAgent`); single `VoltAgent`; no discovery protocol, registry, or inter-agent bus — `Verified in source code` (discovery `Missing or incomplete`).
- External HTTP calls via `URLRequestTool`, `FileProcessor`, `github-to-embedding.ts` (`uithub.com`), MCP servers, and LLM/search/email APIs — `Verified in source code`.

### 4.10 Existing Tests
- `backend/tests/*.py` (32 files): **NOT pytest/unittest tests** (zero `assert`, `pytest`, or `unittest` statements). They are static fixture dicts loaded by interactive script `backend/test_api.py` hitting a hardcoded ngrok URL — `Missing or incomplete` (real test suite absent).
- Frontend tests: zero files, no test runner — `Missing or incomplete`.

### 4.11 Docker, Deployment & CI
- `backend/Dockerfile`: multi-stage `python:3.12`, `uv`, CPU-only PyTorch 2.3.1, Tesseract + Poppler + OpenCV libs (no `ffmpeg`), non-root user `app`, `:8000` — `Verified in source code` (`Requires further testing`).
- `backend/docker-compose.yml`: runs `hackrx-backend` only (does **not** run `run_mcp.py` or `frontend`).
- Frontend Dockerfile/Compose & CI workflows (`.github/`): `Missing or incomplete`.
- Env example files omit several active env vars (`QDRANT_*`, `LMSTUDIO_*`, `MCP_SERVER_PORT`, `GOOGLE_GENERATIVE_AI_API_KEY`, `OPENROUTER_API_KEY`, etc.).

### 4.12 Dependencies & Runtime Requirements
- `backend/requirements.txt`: 57 lines, **zero pinned versions**; omits `FlagEmbedding` (used by `bge_m3_embedder.py:59`).
- `backend/requirements-mcp.txt`: unpinned and incomplete on its own (imports full `app.tools.*`).
- `frontend/package.json`: duplicate/conflicting versions (`typescript` `4.9.4` vs `^5`, `@types/node` `18.11.18` vs `^20`, duplicated React types); `@ai-sdk/react` imported without being declared directly.
- Windows lock-in: `cmd` in `mcp-client-manager.ts:41`, `powershell` in `create-code-file.ts:24`.

### 4.13 Security Issues, Bugs, Discrepancies & Integration Risks
- **Critical security:** Unauthenticated RCE via `/api/hackrx/run` (`javaScriptTool` shell injection/path traversal + `createCodeFileTool` arbitrary write/PowerShell); hardcoded secrets; SSRF in `URLRequestTool` & `FileProcessor`; unrestricted `execute_sql` RPC; CORS misconfig; global mutable state races (`VectorStoreFactory` wiped per request via `delete_all_documents()`, `process.env.SELECTED_MODEL` mutated per request); `next.config.mjs` wildcard `hostname: '*'`.
- **Bugs & debt:** `custom_pptx_loader.py:36` hardcodes `easyocr.Reader(['en'], gpu=True)` against CPU-only Docker PyTorch; `traditional_rag_tool.py:98` returns `success=True` on exception; `.txt`/`.md` accepted by master agent but rejected by `FileProcessor`; `SupabaseVectorStoreService` hardcodes 1536 dims; model name typos (`hacrx-gpt-*`); sync `requests` inside `async def`; leftover artifacts (`frontend/hackrx-execution/`).
- **README-vs-Code discrepancies:** `/api/hackrx/run` vs `/hackrx/run`; wrong SQL/env paths; missing `DOCKER_README.md` & `challenge.html`; missing `computer` MCP server (`:8002`); Python backend lacks code/shell exec; `BEARER_TOKEN`/`PINECONE_API_KEY` actually required in `settings.py`; `rag_search` returns chunks/summary rather than final QA.
- **Integration Risks:** No A2A/discovery layer; unsafe tooling must never be exposed on a mesh without sandboxing; single-tenant mutable global state breaks concurrency; unpinned deps + Windows commands + zero automated tests.

---

## 5. Cross-Repository Compatibility & TRUSTMESH Integration Risks

| Risk Area | Severity | Evidence | Impact on TRUSTMESH |
|---|---|---|---|
| **PeerClaw source absent & BSL 1.1 license** | **Critical** | `peerclaw/.gitignore:72-82`; `peerclaw/README.md:315-321` | Cannot audit/build PeerClaw from `references/peerclaw`; `peerclaw-server` cannot be embedded/forked without legal review of BSL 1.1 Additional Use Grant. |
| **omni-agent unauth RCE, hardcoded secrets & SSRF** | **Critical** | `frontend/app/api/hackrx/run/route.ts`; `mcp-client-manager.ts:51,77`; `test_api.py:224`; `url_request_tool.py` | Direct reuse or exposure on any mesh introduces immediate remote code execution, credential leakage, and internal-network SSRF. |
| **A2A v0.3 vs v1.0 wire incompatibility** | **High** | `A2A/specification/a2a.proto` vs `AgentExchange/pkg/transport/http/server.go` vs `peerclaw/docs/ROADMAP.md` | Canonical A2A v1.0 uses `SendMessage`, `ROLE_USER`, flattened `Part`, `/.well-known/agent-card.json`; AgentExchange uses `a2a_sendMessage` & `/.well-known/a2a/agent-card.json`; PeerClaw docs describe v0.3 slash-style `message/send` & `agent.json`. Without a strict v1.0 adapter/translator, agents cannot interoperate. |
| **`SubscribeToTask` GET vs POST spec conflict** | **High** | `A2A/specification/a2a.proto:77` (`GET`) vs `A2A/docs/specification.md:1146,2801` (`POST`) | External A2A v1.0 clients/servers may disagree on HTTP verb for SSE task resubscription. |
| **AgentExchange broken access control & weak defaults** | **High** | `AgentExchange/pkg/platform/platform.go:347,389,404,836`; `dashboard.go:123-213` | Private agents leak via `GET`, `route`, and SSE `events`; signatures default OFF; plaintext API keys; XSS in dashboard; quote bypass (`$0.0`). |
| **Global mutable state / single-tenant assumptions** | **High** | `omni-agent` `VectorStoreFactory` wipe + `process.env.SELECTED_MODEL`; `AgentExchange` in-memory `Meter`/non-atomic SQLite credits | Concurrent multi-agent/multi-tenant workloads will corrupt state or mis-bill calls. |
| **Toolchain & dependency drift** | **Medium** | Go `1.26` required by `AgentExchange` & `peerclaw`; unpinned Python deps & duplicate TS deps in `omni-agent`; unpinned `a2a-sdk[all]` in `A2A` | Reproducible builds and unified CI require pinning and toolchain verification. |
| **Missing automated tests across 3 of 4 repos** | **Medium** | Only `AgentExchange` has real unit/integration tests (16 files, unexecuted) | No safety net for refactoring or verifying protocol/security invariants. |

### Recommended Reuse Strategy (High-Level, No Code Copied Yet)
- **`A2A` (`lf.a2a.v1`):** Adopt as the **canonical wire protocol & AgentCard schema** (generate/validate against `specification/a2a.proto`, resolve `SubscribeToTask` verb explicitly, and ignore stale v0.3 prose).
- **`AgentExchange`:** Reuse **design patterns** only (canonical Ed25519 signing, SQLite nonce replay cache, symlink-safe DB path checks, registry/TTL heartbeat model) — do not inherit its custom `a2a_*` RPC names, unguarded proxy, plaintext API keys, or XSS-prone dashboard.
- **`peerclaw`:** Treat as **architectural/threat-model reading** only until the separate sub-repos are cloned (if ever needed) and `peerclaw-server/LICENSE` BSL 1.1 terms are legally cleared. Note its own `REVIEW_REPORT.md` highlights critical bugs in `peerclaw-agent` too.
- **`omni-agent`:** Candidate only for **isolated document-processing/RAG worker concepts** behind a new authenticated, sandboxed A2A v1.0 wrapper (strip all secrets, replace unpinned deps, fix concurrency & SSRF, never expose JS/PowerShell/arbitrary-SQL tools).

---

## Non-Modification & Audit Attestation

- `references/AgentExchange` (`e815c1c`): **clean** (`git status -s` empty)
- `references/peerclaw` (`cc56fa0`): **clean** (`git status -s` empty)
- `references/A2A` (`bdd9c9ed`): **clean** (`git status -s` empty)
- `references/omni-agent` (`baddea4`): **clean** (`git status -s` empty)
- No source code copied; no dependencies installed; no Docker services started; no application built.
- Original authorship, license, and copyright notices preserved and documented above.
