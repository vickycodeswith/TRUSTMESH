# Third-Party Notices & Attribution

TRUSTMESH (`app/`) is original software licensed under the Apache License, Version 2.0 (`LICENSE`).
No source code has been copied from the reference repositories listed below; they were consulted strictly in read-only mode for protocol specification, audit, and architectural design.

## Referenced Projects & Preserved Notices

### 1. A2A (Agent2Agent Protocol)
- **Repository:** `https://github.com/a2aproject/A2A` (local reference commit `bdd9c9ed`, canonical spec `v1.0.1` / `lf.a2a.v1`)
- **License:** Apache License 2.0
- **Notices:**
  - `Copyright 2026 The Linux Foundation`
  - `Copyright 2025 Google LLC`
- **Usage:** Protocol interoperability target (`lf.a2a.v1` canonical specification).

### 2. AgentExchange
- **Repository:** `https://github.com/zigamedved/agent-exchange` (local reference commit `e815c1c`)
- **License:** Apache License 2.0
- **Notices:** `Copyright 2026 Ziga Medved`
- **Usage:** Read-only audit & architectural reference only (no code copied).

### 3. omni-agent
- **Repository:** `https://github.com/CubeStar1/omni-agent` (local reference commit `baddea4`)
- **License:** MIT License
- **Notices:** `Copyright (c) 2025 Avinash Anish and Nihaal SP`
- **Usage:** Read-only audit & security-lesson reference only (no code copied).

### 4. PeerClaw
- **Repository:** `https://github.com/peerclaw/peerclaw` (local reference commit `cc56fa0`, umbrella docs repository)
- **Root License:** Apache License 2.0 (`Copyright 2025 PeerClaw Contributors`)
- **Exclusion Note:** Public documentation notes that the separate external `peerclaw-server` repository is licensed under Business Source License 1.1 (BSL 1.1). `peerclaw-server` is **not cloned, not used, and explicitly excluded** from TRUSTMESH.

## Direct Runtime Dependencies (M0)

- **Go** standard library — BSD-3-Clause
- **`modernc.org/sqlite`** — BSD-3-Clause (pure-Go SQLite, `CGO_ENABLED=0`)
- **Next.js / React / React DOM / TypeScript / Tailwind CSS** — MIT / Apache-2.0 (see `frontend/package-lock.json` and `node_modules/*/LICENSE`)
