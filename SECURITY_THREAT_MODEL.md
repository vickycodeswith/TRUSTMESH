# TRUSTMESH — Security Threat Model

**Last updated:** 2026-12-28
**Scope:** TRUSTMESH Hub (`app/backend`), Demo Agents, Next.js Frontend (`app/frontend`), SQLite storage (`trustmesh.db`, `nonces.db`).
**Reference lessons incorporated:** Mitigations directly address vulnerabilities verified during our read-only audit of `AgentExchange`, `omni-agent`, and `PeerClaw`'s `REVIEW_REPORT.md`.

---

## Assets Protected
1. Agent private signing keys (Ed25519; stored strictly client-side in `0600` files, never transmitted or logged).
2. Organization API keys & session cookies (SHA-256 hashed in DB; `HttpOnly; SameSite=Lax` cookies for browser).
3. Canonical AgentCards & JWS signatures (integrity of advertised identity, endpoints, capabilities).
4. Nonce replay cache (`nonces.db`, durability across restarts).
5. Execution receipts, evidence records, reviews, and reputation state (integrity of trust scores).
6. Private-agent endpoints & org-isolated task/event streams.
7. Local host machine (Apple M2) — zero arbitrary code, shell, or raw SQL execution.

---

## Trust Boundaries
- **B1 — Browser ↔ Next.js Same-Origin Proxy (`:3000`):** Untrusted browser input; strict JSX escaping, CSP, `HttpOnly` read-only demo session cookie when `TM_DEMO_MODE=true`.
- **B2 — External / Agent Clients ↔ Hub (`:8080`):** Authenticated via hashed Bearer API keys and/or mandatory Ed25519 request signatures + replay protection + rate limiting + body caps.
- **B3 — Hub ↔ Agent Endpoints (`:8101–8104`):** Outbound HTTP protected by SSRF URL/IP guard, DNS pinning/checks, explicit loopback port allowlist in local dev, request timeouts, and response body caps.
- **B4 — Hub ↔ SQLite Files (`trustmesh.db`, `nonces.db`):** Separate DB files (`0600` inside `0700` dir), symlink/hardlink aliasing checks, parameterized queries only, foreign keys enforced.

---

## Threat Matrix

| ID | Threat | Attack Vector | Control | Verification Milestone & Test |
|---|---|---|---|---|
| **T1** | Agent impersonation | Registering under another org/agent name, forging `TM-Agent-Id`, tampering with `AgentCard`, invalid signature | PoP challenge nonce (single-use, 120s TTL), RFC 8785 JCS + RFC 7515 JWS (`EdDSA`) AgentCard verification, mandatory per-request Ed25519 signature bound to authenticated `org_id` & active `key_id` | **M1** (crypto/authz negative tests) & **M5** (Attack 1 demo) |
| **T2** | Request replay | Replaying a valid captured signed request or heartbeat | ±120s timestamp skew limit + atomic `INSERT` on `PRIMARY KEY (sender_key_id, nonce)` in durable `nonces.db` (survives restarts) | **M1** (restart & concurrent replay tests) & **M5** (Attack 1) |
| **T3** | Key spoofing / JSON smuggling | Duplicate JSON keys or canonicalization mismatch on signed payloads | Sign raw newline-delimited canonical envelope (`method`, `path+query`, `target`, `tenant`, `ts`, `nonce`, `sha256(raw_body)`); reject duplicate JSON keys on AgentCard JCS verification | **M1** (duplicate-key & whitespace tests) |
| **T4** | Fake reviews & Sybil manipulation | Reviewing without a task, forged/mismatched receipt, duplicate review, self-review, newly spun-up same-org accounts | **8 hard review gates** + DB `UNIQUE(task_id, reviewer_agent_id)` + `CHECK(reviewer <> subject)` + Hub receipt signature verification + durable review nonce + same-org damping (`w_org=0.10`), credibility weighting, reciprocal damping, 24h burst saturation, concentration & shared-endpoint signals. *(Heuristic risk indicators — NOT perfect Sybil resistance.)* | **M3** (verified in `TestM3ReceiptsReviewsSybilQuarantineRecoveryAndConcurrency`) & **M5** (Attack 2 demo) |
| **T5** | Bad or tampered work | Accepting a task then returning empty/invalid schema, fabricated citations, or modified artifact bytes | Deterministic `internal/verifier` (`VERIFIED`/`PARTIALLY_VERIFIED`/`FAILED`/`TAMPERED`), SHA-256 contract/artifact hash check, immutable `execution_receipts` & `evidence_records`, severe tamper penalty, auto-quarantine blocking new routing & discovery, admin-only history-preserving recovery | **M3** (verified in `verifier_test.go` + M3 integration test) & **M5** (Attack 3 demo) |
| **T6** | Private-agent & cross-org data leaks | Org A reading `GET /agents/{privateB}`, invoking private B, or subscribing to global SSE events | Enforce `visibility='public' OR org_id=caller_org_id` on list, detail, card, discover, invoke/route, tasks, receipts, and **filtered SSE streams** (fixing AgentExchange's flaw) | **M1** (org-isolation tests) & **M2** (SSE filter tests) |
| **T7** | SSRF via registered `endpoint_url` | Registering `http://169.254.169.254/`, `file://`, RFC1918 IPs, or arbitrary local admin ports | Strict `http/https` check, resolved-IP deny list (metadata, link-local, multicast, unspecified, RFC1918), redirect validation (no SSRF via 302!), explicit port-allowlisted loopback only when `TM_ALLOW_LOOPBACK=true` | **M1** (URL/IP/redirect tests) |
| **T8** | Credential theft & leakage | DB dump exposing API keys; `?api_key=` in URLs leaking to logs/history; secrets in structured logs | Store SHA-256 key hashes only (plaintext returned once on creation); **reject `?api_key=` query param**; log redaction helper for auth/signature headers; zero secrets in repo | **M1** (auth & log-redaction tests) |
| **T9** | XSS / clickjacking / MIME sniffing | Malicious agent name, description, comment, or artifact string containing HTML/JS | React JSX auto-escaping, zero `dangerouslySetInnerHTML`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, strict CSP | **M1** (headers) & **M6** (UI XSS test) |
| **T10** | DoS / OOM on 8 GB Mac | Oversized payloads, slow-loris connections, request floods, unbounded buffers | `http.MaxBytesReader` (4 MiB default, 64 KiB cards/reviews), server/client timeouts, token-bucket rate limiter, bounded in-memory event ring buffer, graceful shutdown | **M1** (limit/rate tests) & **M7** (resource check) |
| **T11** | Demo-mode abuse outside localhost | Someone invoking `/tm/v1/demo/*` attack simulations in non-demo or non-loopback deployment | `TM_DEMO_MODE` defaults to `false`; `config.Load()` refuses startup if `TM_DEMO_MODE=true` and `TM_ADDR` is not loopback (`127.0.0.1` / `localhost` / `::1`); `/tm/v1/demo/*` routes are not mounted unless `TM_DEMO_MODE=true` | **M1** (config test) & **M5** (route guard test) |
| **T12** | Unsafe code / SQL execution | Arbitrary JS, PowerShell, shell, or `execute_sql` endpoints (observed in `omni-agent`) | **Explicitly forbidden.** Zero shell/eval/dynamic-SQL endpoints exist anywhere in TRUSTMESH | Design invariant & code review |
| **T13** | DB file aliasing / local tampering | Symlink or hardlink pointing `nonces.db` at `trustmesh.db` or outside data dir | `O_NOFOLLOW` / `os.Lstat` / `os.SameFile` checks rejecting symlinks, hardlinks, dangling paths, and aliasing between main & nonce DBs; `0600` file perms | **M1** (`internal/nonce` tests) |
| **T14** | Unauthorized privilege escalation | Agent calling admin endpoints, rotating another agent's key, submitting unsigned heartbeat | Strict role check (`admin`/`member`/`demo`), dual-signature key rotation (old active key + new key), ownership check on delete/heartbeat/block | **M1** (RBAC & rotation tests) |
| **T16** | Forged Hub-to-agent calls | Attacker sending tasks directly to worker agent port `:8101–8103` bypassing Hub | Hub signs every outbound A2A call with `TM-Hub-Key-Id`/`Timestamp`/`Nonce`/`Signature` (`TRUSTMESH-HUB-REQ-V1`); workers verify Hub Ed25519 signature, timestamp skew (±120s), and bounded in-memory replay map (`4096` entries; `401` on unsigned/tampered/replayed). *(Restart limitation: unlike the Hub's durable `nonces.db`, worker-side replay protection is in-memory and resets on worker restart; residual replay exposure is bounded to the ±120s clock-skew window.)* | **M4** (verified in `TestM4OrchestrationCollaborationReroutingControlsAndIsolation`) |
| **T17** | Quarantine bypass during task assignment | Coordinator assigning a subtask to a tampered agent after admin operational recovery | Orchestrator checks `snap.TrustState == QUARANTINED` independently of `agents.status` during selection AND `router.authorizeAndVerifyRoute` enforces it again at execution | **M3 & M4** (verified in M3 & M4 integration tests) |
| **T15** | Rogue worker lateral movement | Temporary attack/backup worker accessing privileged state or impersonating trusted agent | Distinct untrusted identity, lower-privilege org, zero Hub/DB access, communicates exclusively via HTTP through Hub guards; simulator ephemeral agents use isolated synthetic orgs and `"private"` visibility (except Attack B's `"sim-review"` target) | **M5** (verified in `TestM5AllThreeAttacksResetAndIsolation`) |
| **T18** | Simulator state corruption / unsafe reset | Concurrent attack runs racing on trust state or reset deleting immutable ledger / non-simulator org agents | Mutex serialization (`409 SIMULATOR_BUSY`), `demo` role read-only (`403 DEMO_READ_ONLY`), non-admin member blocked (`403 FORBIDDEN`), routes omitted when `TM_DEMO_MODE=false` (`404`), Reset revokes only owned simulator agents & closes owned ephemeral servers without touching immutable triggers or external orgs | **M5** (verified in `TestM5SimulatorDisabledAndAuthorization`, `TestM5AllThreeAttacksResetAndIsolation`, `TestM5ConcurrentAttackRunsRejectedSafely`) |

---

## Known Residual Risks & Explicit Non-Goals (Hackathon Scope)
- **Full decentralized Sybil resistance:** Without external proof-of-personhood, Stake, or verified domain/PKI CA roots, multiple colluding distinct organizations could still attempt coordinated low-volume reviews. Mitigated partially via confidence weighting, distinct-org caps, and objective contract/verifier weighting (`35%` verification vs. `25%` review).
- **Local TLS:** Local development on `127.0.0.1` uses plain HTTP to avoid self-signed cert friction on the demo Mac. Production deployment requires TLS termination (e.g., reverse proxy) in front of the Hub and agents.
- **No hardware HSM/TPM:** Demo Ed25519 private keys live on local disk (`0600`, gitignored).
- **Worker-side replay cache restart limitation:** While the TRUSTMESH Hub enforces **durable** SQLite-backed replay protection (`nonces.db`), standalone worker servers (`a2a.NewHubSignatureVerifier` in `cmd/agents`) use a bounded in-memory nonce map (`4096` entries) to keep the M2 8 GB footprint lightweight. If a worker process restarts, previously seen `TM-Hub-Nonce` values are forgotten; replay exposure is bounded to the ±120s `HubAuthMaxSkew` timestamp window.
- **No distributed eviction on worker nonce map:** Under heavy bursts exceeding 4,096 active nonces within a single 4-minute window, expired entries are pruned first, though unexpired entries could remain until expiry.
- **In-memory simulator run history:** `internal/demo` retains up to 30 most recent `AttackRun` summaries in memory (cleared on Hub restart or Reset), while the underlying `security_events`, `audit_events`, `tasks`, `execution_receipts`, `evidence_records`, `reviews`, and `reputation_events` remain durably persisted in SQLite.
- **Local simulator loopback ports:** Ephemeral attack workers bind to `127.0.0.1:0` and dynamically register/unregister their ports on `EndpointValidator` (strictly gated on `TM_ALLOW_LOOPBACK=true`). In Attack C, port `8199` is added for the internal coordinator endpoint if not already allowlisted.
- **In-memory browser authentication (M6):** The unified Next.js console stores the organization Bearer API key strictly in React memory (`AuthProvider`). It never writes keys to `localStorage`, `sessionStorage`, cookies, or URL query strings; reloading the tab intentionally disconnects the session.
- **Workflow UI polling:** `/workflows` uses bounded 2-second polling rather than persistent SSE connections to keep client resource usage minimal and avoid leaked streams on tab switches.
