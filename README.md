# TRUSTMESH (`app/`)

Verifiable multi-agent trust network targeting **canonical A2A v1.0.1** (`lf.a2a.v1`).

> **Current status:** Milestone **M0 (Development Foundation)** — modular Go backend (`hub`), pure-Go SQLite initialization check (`modernc.org/sqlite`, `CGO_ENABLED=0`), health endpoint (`GET /tm/v1/health`), and Next.js 15 TypeScript application shell. Identity, A2A endpoints, reputation, demo agents, and security simulations begin in M1+.

## Prerequisites (Apple M2 / 8 GB RAM)

- **Go** (arm64, installed via `brew install go`)
- **Node.js** 20+ (currently `v24.19.0`) & **npm** (`11.17.0`)
- No Docker, PostgreSQL, or Redis required.

## Project Layout

```text
app/
├── go.work                      # Go workspace pointing to ./backend
├── Makefile                     # Build, test, and local run targets
├── .env.example                 # Safe local defaults (no secrets)
├── LICENSE                      # Apache License 2.0
├── THIRD_PARTY_NOTICES.md       # Preserved reference attributions
├── backend/
│   ├── cmd/hub/main.go          # Hub server entrypoint (127.0.0.1:8080)
│   └── internal/
│       ├── config/              # Env configuration loader
│       ├── store/               # Pure-Go SQLite init, WAL, migrations, health check
│       ├── api/                 # HTTP server & GET /tm/v1/health
│       └── {a2a,auth,crypto,nonce,security,registry,router,verifier,reputation,events,demo}/
└── frontend/                    # Next.js 15 + TypeScript + Tailwind shell (:3000)
```

## Quick Start

1. Optional local env overrides (do **not** commit `.env`):
   ```bash
   cp .env.example .env
   ```

2. Run the Go backend Hub (creates `backend/data/trustmesh.db` with mode `0600`):
   ```bash
   make hub
   ```

3. In a second terminal, verify the health endpoint:
   ```bash
   curl -s http://127.0.0.1:8080/tm/v1/health
   ```

4. Run the Next.js 15 frontend shell (proxies `/tm/v1/*` and `/a2a/*` to `http://127.0.0.1:8080`):
   ```bash
   make web
   ```
   Open `http://127.0.0.1:3000`.

## Build & Test Commands

```bash
make build-backend       # Build CGO_ENABLED=0 binary at backend/bin/hub
make test-backend        # Run Go unit tests
make typecheck-frontend  # Run TypeScript strict type check
make build-frontend      # Build Next.js 15 production bundle
make clean               # Remove build outputs and local dev SQLite DBs
```

## Attribution & License

Original code in `app/` is licensed under the Apache License 2.0 (`LICENSE`).
See `THIRD_PARTY_NOTICES.md` for preserved third-party licenses and notices. Reference repositories under `../references/` remain unmodified.
