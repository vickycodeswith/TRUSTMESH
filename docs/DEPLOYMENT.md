# TRUSTMESH — $0 Public Hackathon Deployment Guide (Vercel + Render)

This guide deploys **TRUSTMESH** using free-tier **Vercel** (Next.js frontend) and **Render** (Go Hub + private loopback workers) **without breaking or weakening local mode**.

---

## 1. Architecture Separation: Local vs. Public Read-Only

| Property | Local Mode (`TM_DEPLOYMENT_MODE=local`, default) | Public Mode (`TM_DEPLOYMENT_MODE=public-readonly`) |
|---|---|---|
| Entrypoint | `cmd/hub` + `cmd/agents` | `cmd/render` (single process) |
| Bind Address | `127.0.0.1:8080` | `0.0.0.0:$PORT` (Render injected) |
| Worker Agents (`8101–8103`) | Separate process on `127.0.0.1` | Private goroutines strictly bound to `127.0.0.1:8101–8103` |
| `TM_DEMO_MODE=true` | Allowed **only** on loopback | **Forbidden** (fails startup) |
| `POST /tm/v1/organizations` | One-time local bootstrap if DB empty | **Blocked (`403 PUBLIC_READ_ONLY_MODE`)** |
| `POST /tm/v1/demo/attacks/*` & `/reset` | Local admin only | **Not mounted (`404`)** |
| `GET /tm/v1/demo/{status,runs,runs/{id}}` | Local admin / demo read-only | Read-only view of seeded real attack runs |
| Browser Auth | In-memory Bearer API key | `HttpOnly; Secure; SameSite=Lax` read-only `demo` cookie via Vercel rewrite |
| Secrets to Browser | Never | Never (zero admin keys returned or logged) |

---

## 2. Render Free-Tier Filesystem Reality

- **Ephemeral filesystem:** Render free web services wipe local disk on every restart, spin-down after inactivity, or redeploy.
- **Persistent disks:** Paid-only on Render; **not used here**.
- **Recovery strategy:** `cmd/render` executes an idempotent 8-step bootstrap **before** opening `$PORT`:
  1. Initializes `/tmp/trustmesh-data/trustmesh.db` (WAL, FK ON) and `nonces.db`.
  2. Loads Hub Ed25519 identity from `TM_HUB_SEED_HEX` (optional Render secret env var for stable key ID across restarts) or generates a dedicated ephemeral seed file.
  3. Idempotently creates or recovers `trustmesh-internal-admin` (`admin`) and `trustmesh-public-demo` (`demo`).
  4. Starts `researcher` (`127.0.0.1:8101`), `writer` (`127.0.0.1:8102`), and `verifier` (`127.0.0.1:8103`) enforcing `TM-Hub-*` signatures.
  5. Registers all three workers idempotently and verifies active discovery.
  6. Runs **one real 3-agent workflow** inside `trustmesh-public-demo` (using an ephemeral `member` key revoked immediately after completion) so judges see real A2A tasks, receipts, and verified evidence with strict org isolation.
  7. Runs all **three real attacks** internally via `demo.Simulator` (Impersonation, Fake Reviews/Sybil, Bad Work → Quarantine → Reroute), then closes ephemeral attack sockets to stay well within Render's free-tier RAM.
  8. Opens `0.0.0.0:$PORT` only after steps 1–7 succeed.

---

## 3. Deploying Backend on Render ($0)

1. Push branch `deploy/production` to your Git remote (only after reviewing and approving the diff).
2. Create a **Blueprint** or **Web Service** on Render pointing at `app/render.yaml` (`rootDir: backend`).
3. Optional secret env vars (set in Render Dashboard — **never commit**):
   - `TM_HUB_SEED_HEX`: 64-character hex string (32 random bytes, e.g. `openssl rand -hex 32`) to keep Hub `keyId` stable across restarts.
   - `TM_JUDGE_ACCESS_CODE`: optional shared passcode required by `POST /tm/v1/judge/session`.
4. Verify health after deploy:
   ```bash
   curl -s https://<your-render-service>.onrender.com/tm/v1/health
   ```
   Expect `"status":"ok"`, `"deploymentMode":"public-readonly"`, `"judgeAccessEnabled":true`, `"ephemeralStorage":true`.

---

## 4. Deploying Frontend on Vercel ($0)

1. Import the repository with **Root Directory** set to `app/frontend`.
2. Set the Vercel environment variable:
   - `TM_HUB_URL=https://<your-render-service>.onrender.com`
3. Next.js rewrites (`/tm/v1/*` and `/a2a/*`) proxy through Vercel's HTTPS origin, keeping the Hub's `HttpOnly; Secure; SameSite=Lax` judge session cookie **same-origin** in all browsers.
4. Open the Vercel URL and click **Enter Read-Only Judge View**.

---

## 5. Why Public Attack Execution Is Disabled

Public unauthenticated (or shared-judge) attack execution and database reset introduce DoS/RAM exhaustion risks on Render's free tier (spawning ephemeral HTTP servers and workflows per request) and allow anonymous visitors to spam or corrupt showcase state.

If interactive public attacks are ever required later, they should use a **separate, narrowly scoped, authenticated, strongly rate-limited, single-flight endpoint** running inside a disposable sandbox org with a strict per-hour quota and no access to shared showcase data or admin keys.

---

## 6. Residual Risks & Limitations

- Free-tier Render services sleep after inactivity (cold start re-runs the real bootstrap sequence).
- Data written to SQLite on Render free tier is **ephemeral** and resets on restart/redeploy.
- Without `TM_HUB_SEED_HEX`, the Hub's Ed25519 key ID rotates on every cold start.
- Heuristic Sybil resistance does not guarantee absolute identity uniqueness.
