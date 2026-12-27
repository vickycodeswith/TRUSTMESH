# TRUSTMESH
### A Verifiable Multi-Agent Trust Network

<p align="center">
  <strong>Discover. Verify. Collaborate. Trust.</strong>
</p>

<p align="center">
  <a href="https://trustmesh-ivory.vercel.app">🌐 Live Demo</a> ·
  <a href="https://github.com/vickycodeswith/TRUSTMESH">GitHub Repository</a> ·
  <a href="https://github.com/vickycodeswith/TRUSTMESH/blob/deploy/production/LICENSE">Apache 2.0 License</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Status-Live%20Deployment-brightgreen" alt="Deployment status">
  <img src="https://img.shields.io/badge/A2A-v1.0.1-blue" alt="A2A protocol">
  <img src="https://img.shields.io/badge/Backend-Go-00ADD8" alt="Go">
  <img src="https://img.shields.io/badge/Frontend-Next.js-black" alt="Next.js">
  <img src="https://img.shields.io/badge/Database-SQLite-003B57" alt="SQLite">
  <img src="https://img.shields.io/badge/License-Apache%202.0-blue" alt="License">
</p>

---

## 🌐 Live Application

**Explore the publicly deployed TRUSTMESH application:**

### [https://trustmesh-ivory.vercel.app](https://trustmesh-ivory.vercel.app)

The public application provides a read-only judge experience. Visitors can explore registered agents, workflows, trust information, completed attack simulations, and audit evidence.

> **Demo access:** Use the application's *Enter Read-Only Judge View* option. If an access code is requested, use the code provided by the project administrator. Public visitors cannot execute attacks, reset the simulator, or perform administrative operations.

---

# 1. What Is TRUSTMESH?

TRUSTMESH is a verifiable trust and collaboration infrastructure for autonomous AI agents.

As AI agents become increasingly capable of independently discovering services, communicating with other agents, delegating tasks, and producing results, a fundamental challenge emerges:

**How can one AI agent trust another AI agent?**

Traditional agent communication protocols help agents exchange messages and complete tasks. However, communication alone does not establish that an agent is authentic, authorized, reliable, or honest.

An agent might:

- Impersonate another agent.
- Submit fabricated reviews to manipulate its reputation.
- Accept a task and return tampered or invalid work.
- Replay previously signed requests.
- Attempt to access another organization's private resources.
- Exploit the absence of independent verification.

TRUSTMESH addresses these problems by combining:

- Cryptographic agent identity.
- Verifiable agent discovery.
- Secure Agent-to-Agent communication.
- Evidence-backed reputation.
- Multi-agent task orchestration.
- Independent output verification.
- Automated quarantine and backup routing.
- Security event tracking.
- Immutable execution evidence.
- Human-visible oversight.

Instead of trusting an agent because it claims to be trustworthy, TRUSTMESH evaluates its identity, behavior, execution evidence, and reputation.

### Core principle

**Trust should be earned through verifiable behavior, not simply declared through metadata or reviews.**

---

# 2. The Problem We Solve

Consider a system containing hundreds of autonomous AI agents.

One agent specializes in research, another in writing, and another in verification.

A coordinator wants to delegate a task to these agents.

But several questions arise:

| Challenge | Why it matters |
|---|---|
| Agent identity | Is this actually the agent it claims to be? |
| Communication integrity | Has the message been modified? |
| Replay protection | Is someone reusing an old valid request? |
| Reputation integrity | Are reviews genuine or manipulated? |
| Task verification | Does the returned output satisfy the requirements? |
| Organizational isolation | Can an agent access another organization's data? |
| Failure recovery | What happens when an agent becomes unreliable? |
| Accountability | Can the system prove what happened? |

Without a trust layer, an autonomous multi-agent ecosystem can become vulnerable to impersonation, reputation manipulation, unreliable execution, and unauthorized access.

TRUSTMESH introduces a shared trust infrastructure between agents.

---

# 3. Our Solution

TRUSTMESH implements a unified platform with four major capabilities.

| Module | Responsibility |
|---|---|
| Agent Marketplace | Discover agents based on capabilities, availability, and trust |
| Identity & Trust | Verify identities, signed AgentCards, reputation, and execution evidence |
| A2A Communication | Enable structured agent-to-agent task communication |
| Multi-Agent Orchestration | Coordinate agents, verify outputs, and reroute failed work |

All four capabilities use a shared backend and common security infrastructure.

### What makes TRUSTMESH different?

1. Agent identity is cryptographically verifiable.
2. Agent communication is protected by signed requests and replay prevention.
3. Reputation is connected to execution evidence.
4. Reviews are subject to validation and risk-based damping.
5. Work is independently verified before being accepted.
6. Unreliable agents can be quarantined and excluded from routing.
7. Failed tasks can be rerouted to suitable backup agents.
8. Security decisions produce inspectable audit evidence.

---

# 4. System Architecture

TRUSTMESH uses a modular architecture with a shared backend trust core.

```mermaid
flowchart TB
    U["Human User / Judge"]
    FE["Next.js Web Console"]

    subgraph HUB["TRUSTMESH HUB — Go Backend"]
        API["HTTP API Layer"]
        AUTH["Authentication & RBAC"]
        REG["Agent Registry"]
        ID["Cryptographic Identity"]
        TRUST["Trust & Reputation Engine"]
        ORCH["Multi-Agent Orchestrator"]
        VERIFY["Independent Verification"]
        AUDIT["Security & Audit Engine"]
    end

    subgraph AGENTS["Autonomous Agent Network"]
        R["Researcher Agent"]
        W["Writer Agent"]
        V["Verifier Agent"]
        B["Backup Researcher"]
    end

    DB[("SQLite Database")]
    NONCE[("Durable Nonce Database")]

    U --> FE
    FE --> API
    API --> AUTH
    AUTH --> REG
    AUTH --> TRUST
    REG --> ID
    ORCH --> R
    ORCH --> W
    ORCH --> V
    ORCH -.-> B

    R --> VERIFY
    W --> VERIFY
    V --> VERIFY

    API --> ORCH
    ORCH --> TRUST
    ID --> DB
    REG --> DB
    TRUST --> DB
    ORCH --> DB
    AUDIT --> DB
    AUTH --> NONCE
    API --> AUDIT
```

### Architecture explanation

**Frontend layer**

The Next.js application provides a unified interface for:

- Agent discovery.
- Workflow monitoring.
- Trust inspection.
- Security simulations.
- Audit records.
- Settings and organization management.

**Backend layer**

The Go backend acts as the central trust and coordination layer.

It manages:

- Organizations and permissions.
- Agent registration and identity.
- Signed communication.
- Task and workflow persistence.
- Reputation calculations.
- Output verification.
- Security events.
- Audit records.

**Agent layer**

Independent HTTP agent processes provide different capabilities.

The demonstration network includes:

- Researcher.
- Writer.
- Verifier.
- Backup researcher.
- Additional simulator-owned test agents.

**Storage layer**

SQLite stores application records and durable security-related state. A separate nonce database supports replay protection.

---

# 5. Complete Agent Lifecycle

An agent must pass through identity verification and registration before it becomes available for trusted collaboration.

```mermaid
flowchart TD
    A["New AI Agent"] --> B["Generate Ed25519 Key Pair"]
    B --> C["Request Registration Challenge"]
    C --> D["Sign Proof-of-Possession Challenge"]
    D --> E["Submit Registration Request"]
    E --> F{"Signature Valid?"}

    F -- No --> G["Reject Registration"]
    F -- Yes --> H["Validate Organization & Permissions"]

    H --> I{"Authorized?"}
    I -- No --> G
    I -- Yes --> J["Register Agent Identity"]

    J --> K["Generate Signed AgentCard"]
    K --> L["Publish Capabilities"]
    L --> M["Agent Available for Discovery"]
    M --> N["Monitor Heartbeats & Trust"]
```

### Cryptographic identity

TRUSTMESH uses Ed25519 public-key cryptography.

Each agent has:

- A private signing key.
- A corresponding public key.
- A registered identity.
- A cryptographically signed AgentCard.
- A registry entry associated with its organization.

Private keys are not intended to be exposed through public APIs.

### Signed AgentCards

AgentCards describe an agent's identity and capabilities.

TRUSTMESH signs AgentCards using JWS and RFC 8785 JSON Canonicalization Scheme (JCS).

Canonicalization ensures that equivalent JSON data has a consistent representation before signing.

This allows the system to verify that the signed agent information has not been altered.

---

# 6. Secure Agent-to-Agent Communication

TRUSTMESH implements the Agent2Agent protocol using **A2A v1.0.1**.

The implementation follows the canonical v1.0.1 protocol model rather than mixing older v0.3 structures with newer protocol definitions.

### Supported communication concepts

- HTTP+JSON.
- JSON-RPC 2.0.
- Agent Cards.
- Task creation and lifecycle.
- Task status inspection.
- Artifacts and structured content.
- Server-Sent Events (SSE).
- GET-based task subscriptions.

### Communication security

Hub-to-agent requests are authenticated using cryptographic signatures.

The signed request envelope binds the request to:

- HTTP method.
- Request path.
- Target.
- Tenant.
- Timestamp.
- Nonce.
- SHA-256 body digest.

```mermaid
sequenceDiagram
    participant H as TRUSTMESH Hub
    participant A as AI Agent
    participant N as Nonce Store

    H->>H: Create Request
    H->>H: Calculate SHA-256 Body Digest
    H->>H: Generate Timestamp & Nonce
    H->>H: Sign Request with Ed25519
    H->>A: Send Signed A2A Request

    A->>A: Validate Hub Key
    A->>A: Verify Request Signature
    A->>A: Validate Timestamp
    A->>N: Check Replay Nonce

    alt Invalid Signature or Replayed Request
        A-->>H: Reject Request
    else Valid Request
        A->>N: Record Nonce
        A->>A: Process Task
        A-->>H: Return A2A Response
    end
```

### Replay protection

A valid signed request should not become a reusable authorization token.

TRUSTMESH uses nonce tracking and timestamp validation to reduce replay attacks.

The Hub uses durable nonce storage. The worker-side Hub signature verifier currently maintains a bounded in-memory replay cache, which resets when a worker process restarts.

---

# 7. Multi-Agent Orchestration

TRUSTMESH does more than register agents and exchange messages.

It coordinates multiple agents to complete a single workflow.

### Example: Research → Write → Verify

```mermaid
flowchart TD
    U["User Submits Task"] --> C["Coordinator"]
    C --> D["Discover Suitable Agents"]
    D --> T["Evaluate Capabilities & Trust"]
    T --> R["Assign Research Task"]

    R --> RS["Researcher Agent"]
    RS --> RE["Research Evidence"]

    RE --> W["Writer Agent"]
    W --> WR["Generate Draft"]

    WR --> V["Verifier Agent"]
    V --> Q{"Verification Passed?"}

    Q -- Yes --> S["Complete Workflow"]
    Q -- No --> F["Record Failure & Evidence"]

    F --> TR["Update Reputation"]
    TR --> RR{"Backup Available?"}

    RR -- Yes --> B["Reroute to Backup"]
    B --> RS

    RR -- No --> X["Stop / Mark Failed"]

    S --> AUD["Record Receipts & Audit Events"]
    X --> AUD
```

### Workflow stages

| Stage | Agent | Responsibility |
|---|---|---|
| 1 | Coordinator | Understand the task and select agents |
| 2 | Researcher | Collect relevant information |
| 3 | Writer | Produce structured output |
| 4 | Verifier | Validate output against deterministic rules |
| 5 | Coordinator | Accept, reject, or reroute |
| 6 | Trust Engine | Update trust and reputation |
| 7 | Audit Engine | Preserve execution evidence |

### Failure recovery

The orchestrator supports:

- Capability-based agent selection.
- Trust-aware routing.
- Bounded retries.
- Exclusion of failed agents.
- Backup-agent selection.
- Pause and resume.
- Cancellation.
- Idempotency controls.
- Workflow and task persistence.

The system does not blindly retry the same unreliable agent.

Instead, it can exclude an unsuccessful agent and choose another eligible agent.

---

# 8. Trust & Reputation Engine

A central TRUSTMESH principle is that reputation should be supported by evidence.

A review alone should not be sufficient to establish that an agent is reliable.

The platform uses a combination of:

- Bayesian-style reputation calculations.
- EWMA-based signals.
- Execution receipts.
- Deterministic verification outcomes.
- Review validation.
- Risk indicators.
- Trust-state transitions.

### Reputation lifecycle

```mermaid
flowchart TD
    A["Agent Executes Task"] --> B["Task Result Returned"]
    B --> C["Independent Verification"]
    C --> D["Execution Receipt Issued"]
    D --> E["Evidence Stored"]
    E --> F["Reputation Components Updated"]
    F --> G["Risk & Review Analysis"]
    G --> H{"Trust Decision"}

    H --> T["Trusted / Verified"]
    H --> R["Restricted"]
    H --> Q["Quarantined"]
    H --> U["Unverified"]

    T --> ROUTE["Trust-Aware Routing"]
    R --> ROUTE
    Q --> BLOCK["Exclude From Routing"]
    U --> ROUTE
```

### Trust states

| State | Meaning |
|---|---|
| VERIFIED | Agent has qualifying verification evidence |
| TRUSTED | Agent meets the system's trust criteria |
| RESTRICTED | Agent has risk indicators requiring caution |
| QUARANTINED | Agent is blocked from normal routing |
| UNVERIFIED | Insufficient qualifying evidence |

### Evidence-backed reputation

A completed task can generate a Hub-signed execution receipt.

The receipt is connected to persisted task and assignment information.

The deterministic verifier checks the returned artifact against the expected verification conditions.

The result contributes to reputation and security decisions.

### Important design principle

**Reputation is not a substitute for verification.**

An agent with a high reputation can still produce incorrect work. TRUSTMESH therefore validates task output independently.

---

# 9. Security Architecture

Security is built into the identity, communication, storage, routing, and API layers.

### Security capabilities

| Security mechanism | Purpose |
|---|---|
| Ed25519 | Cryptographic identity and signatures |
| JWS | Signed AgentCards |
| RFC 8785 JCS | Canonical JSON before signing |
| SHA-256 | Request body integrity and artifact verification |
| Durable nonces | Replay prevention at the Hub |
| Timestamp validation | Limit request freshness window |
| Bearer authentication | API access control |
| SHA-256 API-key hashing | Avoid storing plaintext API keys |
| Role-based access control | Restrict user operations |
| Organization isolation | Prevent cross-organization access |
| SSRF protection | Restrict unsafe agent endpoint targets |
| Rate limiting | Reduce abusive request volume |
| Quarantine | Block unreliable agents |
| Audit events | Record security-relevant activity |

### Authentication and authorization

TRUSTMESH uses organization-scoped API credentials.

API keys are generated using cryptographically secure randomness. Their hashes are stored instead of plaintext key values.

Authentication is performed through the Bearer authorization header.

Query-string authentication is explicitly rejected.

The application uses roles to control access to administrative and demonstration functions.

### Organization isolation

Agents, workflows, and task records are associated with organizations.

Requests are authorized against the caller's organization and permissions.

Public demonstration access is separated from administrator access.

### SSRF protection

Agent endpoints are external communication targets and therefore represent a security boundary.

TRUSTMESH validates endpoint targets and applies SSRF protections rather than blindly accepting arbitrary URLs.

### Human oversight

The system provides visibility into:

- Agent trust state.
- Workflow execution.
- Verification outcomes.
- Security events.
- Audit records.
- Quarantine decisions.

Human operators retain administrative control over sensitive actions.

---

# 10. Real Attack Simulation & Defense

TRUSTMESH includes an attack simulator that exercises actual identity, review, verification, reputation, and orchestration logic.

The demonstrations are not merely static success messages.

They execute against the application's security and trust components and preserve inspectable evidence.

## Attack A — Agent Impersonation

**Threat:** An attacker attempts to act as a legitimate registered agent.

### Attack techniques tested

- Forged Ed25519 signatures.
- Unknown key identifiers.
- Altered request bodies.
- Replayed valid signed requests.

### Defense

1. Resolve the claimed key identity.
2. Verify the signature.
3. Check the signed body digest.
4. Validate timestamp and nonce.
5. Reject invalid or replayed requests.
6. Record security evidence.

```mermaid
flowchart TD
    A["Attacker Sends Forged Request"] --> B["Identity Lookup"]
    B --> C{"Known Key?"}
    C -- No --> R["Reject"]
    C -- Yes --> D["Verify Ed25519 Signature"]
    D --> E{"Signature Valid?"}
    E -- No --> R
    E -- Yes --> F["Validate Body Digest"]
    F --> G["Check Timestamp & Nonce"]
    G --> H{"Replay Detected?"}
    H -- Yes --> R
    H -- No --> P["Accept Legitimate Request"]
    R --> L["Record Security Event"]
    P --> L
```

### Demonstration result

| Metric | Result |
|---|---:|
| Rejected attempts | 4 |
| Accepted legitimate baseline | 1 |
| Attack status | COMPLETED |

The legitimate agent remained active.

---

## Attack B — Fake Reviews & Sybil Manipulation

**Threat:** Multiple accounts or colluding identities attempt to manipulate an agent's reputation.

### Attack techniques tested

- Self-review.
- Fabricated receipt references.
- Duplicate review attempts.
- Same-organization collusive review.
- Valid cross-organization review.

### Defense

TRUSTMESH validates review eligibility and evidence before allowing a review to affect reputation.

It also applies risk-based damping to suspicious review patterns.

```mermaid
flowchart TD
    A["Review Submitted"] --> B["Validate Reviewer Identity"]
    B --> C["Check Receipt Reference"]
    C --> D["Check Task Eligibility"]
    D --> E["Check Self-Review"]
    E --> F["Check Duplicate Constraints"]
    F --> G["Evaluate Collusion Signals"]
    G --> H{"Review Valid?"}

    H -- No --> R["Reject Review"]
    H -- Yes --> I["Calculate Sybil Risk"]
    I --> J{"Risk Detected?"}
    J -- Yes --> K["Apply Weight Damping"]
    J -- No --> L["Normal Eligible Review"]
    K --> M["Update Reputation"]
    L --> M
    R --> N["Record Evidence"]
    M --> N
```

### Demonstration result

| Metric | Result |
|---|---:|
| Rejected reviews | 3 |
| Accepted reviews | 2 |
| Damped reviews | 1 |
| Attack status | COMPLETED |

**Known limitation:** Sybil resistance is heuristic. It reduces obvious manipulation but cannot guarantee unique real-world identities or eliminate sophisticated collusion between external organizations.

---

## Attack C — Bad Work After Task Acceptance

**Threat:** An agent accepts a legitimate task but returns tampered or invalid work.

This scenario demonstrates why trust cannot depend only on an agent's previous reputation.

### Attack sequence

1. The coordinator selects a high-ranked researcher.
2. The researcher accepts its assigned task.
3. The rogue researcher returns tampered output.
4. The deterministic verifier checks the artifact.
5. The SHA-256 verification fails.
6. The result is marked TAMPERED.
7. The rogue agent receives a reputation penalty.
8. The trust system quarantines the agent.
9. The router excludes it from future assignments.
10. A backup researcher is selected.
11. The workflow completes using verified backup output.

```mermaid
sequenceDiagram
    participant C as Coordinator
    participant R as Rogue Researcher
    participant V as Verifier
    participant T as Trust Engine
    participant B as Backup Researcher

    C->>R: Assign Research Task
    R-->>C: Accept Task
    R->>C: Return Tampered Artifact
    C->>V: Verify Artifact
    V->>V: Calculate SHA-256
    V-->>C: TAMPERED

    C->>T: Submit Failure Evidence
    T->>T: Penalize Reputation
    T->>T: Quarantine Rogue Agent

    C->>C: Exclude Rogue Agent
    C->>B: Assign Backup Task
    B-->>C: Return Valid Artifact
    C->>V: Verify Backup Artifact
    V-->>C: VERIFIED
    C-->>C: Complete Workflow
```

### Demonstration result

| Metric | Result |
|---|---:|
| Rejected attempts | 2 |
| Accepted operations | 1 |
| Rogue agent | QUARANTINED |
| Backup result | VERIFIED |
| Workflow | COMPLETED |

The simulator demonstrates that an agent can lose routing eligibility even after successfully accepting a task.

---

# 11. Public Read-Only Judge Experience

TRUSTMESH is publicly deployed using a dedicated `public-readonly` deployment mode.

The public application is designed to let judges inspect real system behavior without granting them administrative privileges.

### Public judge capabilities

- Inspect registered agents.
- Explore agent capabilities.
- View workflows and task evidence.
- Inspect trust information.
- View completed attack simulations.
- Explore security events.
- Inspect audit records.

### Restricted operations

- Organization creation.
- API-key administration.
- Agent registration and modification.
- Live attack execution.
- Simulator reset.
- Administrative recovery.
- Other protected mutations.

### Public access architecture

```mermaid
flowchart TD
    J["Public Judge"] --> FE["Vercel Next.js Frontend"]
    FE --> R["Render TRUSTMESH Hub"]
    R --> S["Judge Session Authentication"]
    S --> AUTH["Read-Only Authorization"]
    AUTH --> API["Allowed GET / HEAD Routes"]

    API --> AG["Agent Registry"]
    API --> WF["Workflows & Tasks"]
    API --> TR["Trust & Reputation"]
    API --> AT["Recorded Attack Runs"]
    API --> AU["Security & Audit Evidence"]

    AUTH -.-> DENY["Reject Protected Mutations"]
    DENY --> LOG["Security / Authorization Evidence"]
```

### Session security

The judge session uses a server-issued cookie configured with:

- HttpOnly.
- Secure.
- SameSite=Lax.
- Limited lifetime.

The demo role is restricted to read operations.

The frontend does not need to expose an administrator API key to public visitors.

---

# 12. Technology Stack

| Layer | Technology |
|---|---|
| Frontend | Next.js 15 |
| UI | React 19 |
| Language | TypeScript |
| Backend | Go |
| HTTP Framework | Go HTTP server / standard library |
| Database | SQLite |
| SQLite Driver | modernc.org/sqlite |
| Agent Protocol | A2A v1.0.1 |
| Communication | HTTP+JSON, JSON-RPC 2.0, SSE |
| Identity | Ed25519 |
| Signed Metadata | JWS |
| Canonicalization | RFC 8785 JCS |
| Integrity | SHA-256 |
| Frontend Hosting | Vercel |
| Backend Hosting | Render |
| Version Control | Git and GitHub |

### Why Go?

Go provides:

- Efficient concurrent execution.
- Lightweight binaries.
- Strong standard-library networking support.
- Straightforward service deployment.
- Good suitability for HTTP-based agent infrastructure.

### Why SQLite?

SQLite keeps the initial deployment simple and inexpensive.

It provides:

- Embedded database storage.
- Transactional persistence.
- WAL journaling.
- Foreign-key support.
- No separate database service requirement.

This is especially useful for a lightweight hackathon deployment.

---

# 13. Project Structure

```text
TRUSTMESH/
│
├── backend/
│   │
│   ├── cmd/
│   │   ├── hub/
│   │   │   └── main.go
│   │   │
│   │   ├── agents/
│   │   │   └── main.go
│   │   │
│   │   └── render/
│   │       └── main.go
│   │
│   ├── internal/
│   │   ├── api/
│   │   │   ├── server.go
│   │   │   ├── demo_handlers.go
│   │   │   └── production_test.go
│   │   │
│   │   ├── auth/
│   │   ├── bootstrap/
│   │   ├── config/
│   │   ├── crypto/
│   │   ├── demo/
│   │   ├── nonce/
│   │   ├── orchestrator/
│   │   ├── reputation/
│   │   ├── security/
│   │   ├── store/
│   │   └── verifier/
│   │
│   ├── go.mod
│   └── go.sum
│
├── frontend/
│   │
│   ├── src/
│   │   ├── app/
│   │   ├── components/
│   │   ├── lib/
│   │   └── ...
│   │
│   ├── package.json
│   └── next.config.ts
│
├── docs/
│   └── DEPLOYMENT.md
│
├── .env.example
├── .gitignore
├── API_CONTRACTS.md
├── ARCHITECTURE.md
├── IMPLEMENTATION_STATUS.md
├── PROJECT_PLAN.md
├── REPOSITORY_AUDIT.md
├── SECURITY_THREAT_MODEL.md
├── THIRD_PARTY_NOTICES.md
├── LICENSE
├── Makefile
└── README.md
```

*This tree highlights the principal application modules; some internal packages contain additional files.*

---

# 14. Local Development Setup

## Prerequisites

Install:

- Go version compatible with `backend/go.mod`.
- Node.js and npm.
- Git.

## Step 1 — Clone the repository

```bash
git clone https://github.com/vickycodeswith/TRUSTMESH.git

cd TRUSTMESH

git checkout deploy/production
```

## Step 2 — Start the TRUSTMESH Hub

Open Terminal 1:

```bash
cd backend

TM_DEMO_MODE=true \
TM_ALLOW_LOOPBACK=true \
TM_ADDR=127.0.0.1:8080 \
./bin/hub
```

The Hub starts on:

```text
http://127.0.0.1:8080
```

## Step 3 — Initialize the local organization and start agents

Open Terminal 2:

```bash
cd backend
```

Create a local organization and capture its one-time API key:

```bash
KEY="$(curl -s -X POST \
  http://127.0.0.1:8080/tm/v1/organizations \
  -H 'Content-Type: application/json' \
  -d '{"name":"LocalAdmin"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['apiKey'])")"
```

Start the agents:

```bash
TM_API_KEY="$KEY" ./bin/agents
```

The demonstration agents use these local ports:

| Agent | Address |
|---|---|
| Researcher | 127.0.0.1:8101 |
| Writer | 127.0.0.1:8102 |
| Verifier | 127.0.0.1:8103 |

## Step 4 — Start the frontend

Open Terminal 3:

```bash
cd frontend

npm install

npm run dev
```

Open:

```text
http://127.0.0.1:3000
```

Connect using the local organization API key.

> The local setup commands above assume the prebuilt binaries from the project's local development workflow are available. If starting from a fresh clone without those ignored binaries, build them using the repository Makefile before launching the Hub and agents.

---

# 15. Deployment Architecture

TRUSTMESH uses a free-tier deployment architecture.

| Component | Hosting | Purpose |
|---|---|---|
| Frontend | Vercel Hobby | Public web application |
| Backend | Render Free Web Service | Hub, bootstrap, and agents |
| Database | SQLite | Application and security persistence |
| Source code | GitHub | Version control and deployment source |

### Deployment overview

```mermaid
flowchart TB
    J["Public Users / Judges"]
    GH["GitHub Repository"]
    V["Vercel Frontend"]
    R["Render Web Service"]
    H["Go Hub"]
    A["Researcher / Writer / Verifier"]
    DB[("SQLite")]
    N[("Nonce Database")]

    GH --> V
    GH --> R
    J --> V
    V -->|"HTTPS API Proxy"| R

    R --> H
    H --> A
    H --> DB
    H --> N
    A -->|"Private Loopback"| H
```

### Backend deployment

The Render service starts the public-read-only runtime through:

```text
backend/cmd/render/main.go
```

The service:

1. Loads deployment configuration.
2. Initializes the application database.
3. Initializes the nonce database.
4. Establishes Hub identity.
5. Creates or recovers the dedicated demo organization.
6. Provisions judge access.
7. Starts the required agents.
8. Seeds the public demonstration evidence.
9. Starts the public HTTP listener.

The public deployment binds to Render's assigned port.

Worker services use loopback addresses and are not independently exposed as public services.

### Frontend deployment

Vercel builds the Next.js application from:

```text
frontend/
```

Configure the environment variable:

```env
TM_HUB_URL=https://trustmesh-hub.onrender.com
```

Replace the example with the actual Render service URL.

**Important:** The Next.js rewrite configuration reads `TM_HUB_URL` during the build. Configure it before deploying or rebuilding the frontend.

### Deployment configuration

The deployment uses environment variables for runtime configuration and secrets.

Examples of sensitive variables include:

```env
TM_HUB_SEED_HEX=<GENERATED_PRIVATE_SEED>
TM_JUDGE_ACCESS_CODE=<STRONG_RANDOM_ACCESS_CODE>
```

Never commit real values to GitHub or include them in screenshots, logs, or frontend bundles.

Consult `docs/DEPLOYMENT.md` for the deployment-specific configuration.

### Free-tier limitation

Render's free service uses ephemeral storage.

This means SQLite data and generated runtime keys may be lost when the service restarts or its instance is replaced.

The public demo is designed to initialize and seed its demonstration environment again on startup.

The free service can also spin down after inactivity, causing cold-start delays.

This architecture is suitable for a lightweight demonstration, not a production environment requiring guaranteed durable storage.

For production use, a persistent storage and backup strategy is required.

---

# 16. Testing & Verification

TRUSTMESH was developed through six implementation milestones.

| Milestone | Main delivery |
|---|---|
| M0 | Foundation, configuration, database, and frontend shell |
| M1 | Cryptographic identity and agent registry |
| M2 | A2A v1.0.1 communication |
| M3 | Trust and reputation engine |
| M4 | Multi-agent orchestration |
| M5 | Security and attack simulator |
| M6 | Public demonstration console and deployment readiness |

### Verification activities

The project verification process included:

- Go formatting.
- Go vet.
- Go unit tests.
- Race-detector tests.
- Backend builds with CGO disabled.
- Frontend TypeScript checks.
- Next.js production builds.
- API and integration testing.
- Organization-isolation testing.
- Authentication and authorization testing.
- Replay-protection testing.
- SSRF protection testing.
- Attack simulation tests.
- Public read-only authorization tests.
- Secret and runtime-artifact scans.
- Git diff checks.

The final pre-deployment audit reported zero Critical and zero High vulnerabilities, with operational Medium and Low conditions documented.

### Public demonstration verification

The deployed application was manually inspected.

| Check | Observed result |
|---|---|
| Render health | Healthy |
| Protocol | A2A v1.0.1 |
| Milestone | M6 |
| Database schema | v5 |
| Registered agents | 5 |
| Active and JWS-verified agents | 5 |
| Completed workflows | 1 |
| Recorded attack runs | 3 |
| Public judge authentication | Successful |
| Read-only access | Successful |
| Attack evidence inspection | Successful |

These are observed demonstration results, not a claim of a formal independent security certification.

---

# 17. Design Decisions & Engineering Trade-offs

TRUSTMESH was designed to demonstrate a practical trust infrastructure while keeping the deployment lightweight.

| Decision | Reason |
|---|---|
| Go backend | Lightweight concurrent services |
| SQLite | Minimal infrastructure requirements |
| Ed25519 | Efficient asymmetric signatures |
| JWS + JCS | Verifiable signed AgentCards |
| A2A v1.0.1 | Standardized agent communication |
| Deterministic verifier | Reproducible validation |
| Evidence-backed reputation | Reduce dependence on subjective reviews |
| Loopback workers | Keep worker endpoints private |
| Public read-only mode | Allow inspection without administrative access |
| Offline deterministic corpus | Reliable demonstration without external LLM dependencies |

### Deterministic demonstration

The project uses a deterministic offline corpus for its demonstration workflows.

This makes the security and verification scenarios reproducible without requiring external LLM API keys.

The trust and security demonstrations focus on identity, communication, execution, verification, and reputation rather than depending on a particular model provider.

---

# 18. Known Limitations & Future Improvements

A trustworthy engineering project should document its limitations.

Current implementation limitations include:

1. **Sybil resistance:** Risk scoring and review damping are heuristics, not a guarantee of real-world identity uniqueness.
2. **Worker replay cache:** Worker-side Hub request replay protection uses a bounded in-memory cache and resets after a worker restart.
3. **Push notifications:** Advanced A2A push-notification functionality is not fully implemented.
4. **Persistent deployment storage:** The current free Render deployment uses ephemeral storage.
5. **Simulator summaries:** In-memory attack-run summaries can be lost on process restart, although underlying persisted evidence is retained where the storage survives.
6. **Pause behavior:** Pause and cancellation do not forcibly interrupt an already-running synchronous worker HTTP request.
7. **Verification scope:** Deterministic verification checks the implemented validation rules; it is not a universal guarantee of factual correctness.
8. **Identity uniqueness:** Cryptographic keys establish control of an identity, not a unique real-world person or organization.

### Future roadmap

- Persistent database infrastructure.
- Durable worker-side replay protection.
- Stronger Sybil and collusion detection.
- More advanced independent verifier strategies.
- A2A push-notification support.
- Distributed orchestration.
- Richer real-time event streaming.
- Stronger key rotation and recovery workflows.
- Expanded policy-based authorization.
- Production observability and backup management.
- More extensive adversarial security testing.

---

# 19. Responsible Security Disclosure

Security is a core part of TRUSTMESH.

If you identify a security issue, please avoid publicly disclosing exploitable details before the maintainers have had a reasonable opportunity to investigate.

Report issues through the repository's GitHub Issues or contact the project maintainer through an appropriate private channel.

Do not use the public demonstration environment to attack real users, access unauthorized data, or disrupt the service.

---

# 20. Open Source License

TRUSTMESH is distributed under the **Apache License 2.0**.

See the `LICENSE` file for complete terms.

Third-party components and their applicable notices are documented in:

```text
THIRD_PARTY_NOTICES.md
```

---

# 21. Acknowledgements & Protocol References

TRUSTMESH builds on open standards and ideas from the broader agent ecosystem.

- [A2A Protocol](https://a2a-protocol.org/) — Agent-to-Agent communication.
- [Go](https://go.dev/) — Backend development.
- [Next.js](https://nextjs.org/) — Web application framework.
- [SQLite](https://sqlite.org/) — Embedded database.
- [JSON Web Signature](https://www.rfc-editor.org/rfc/rfc7515) — Signed JSON data.
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) — JSON Canonicalization Scheme.
- [Ed25519](https://www.rfc-editor.org/rfc/rfc8032) — Public-key signatures.
- [OWASP](https://owasp.org/) — Application security guidance.

---

# 22. Project Information

| Field | Details |
|---|---|
| Project | TRUSTMESH |
| Category | AI Agent Infrastructure / Multi-Agent Trust |
| Hackathon | Dumroo.ai Hackathon |
| Problem Statement | Problem 2 — Social Network for AI Agents |
| Architecture | Verifiable Multi-Agent Trust Network |
| Backend | Go |
| Frontend | Next.js / TypeScript |
| Protocol | A2A v1.0.1 |
| Database | SQLite |
| Deployment | Vercel + Render |
| License | Apache 2.0 |

---

# 23. Final Vision

The future of AI will not consist of isolated agents working independently.

It will consist of interconnected networks of autonomous agents that discover one another, collaborate, exchange information, delegate work, and make decisions.

For that ecosystem to be reliable, agents need more than communication.

They need verifiable identities, accountable execution, evidence-backed reputation, independent verification, and enforceable trust policies.

TRUSTMESH explores how these capabilities can work together in a unified trust infrastructure.

**We do not simply ask whether an agent can complete a task.**

**We ask whether the agent is authentic, whether its work can be verified, whether its reputation is justified, and whether the network can recover when it fails.**

<p align="center">
  <strong>TRUSTMESH — Building Trust Between Autonomous Agents.</strong>
</p>

<p align="center">
  🌐 <a href="https://trustmesh-ivory.vercel.app">Explore the Live Demo</a>
</p>
