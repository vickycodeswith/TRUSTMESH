# TRUSTMESH — A2A v1.0.1 Conformance & Interoperability Notes

**Last updated:** 2026-12-28 (Milestone M2)
**Canonical reference:** `references/A2A/specification/a2a.proto` (`package lf.a2a.v1`, tag `v1.0.1`)

---

## Implemented & Verified (M2)

| Feature | Binding / Path | Status |
|---|---|---|
| Agent Card discovery | `GET /.well-known/agent-card.json` (agents), `GET /a2a/{agentId}/.well-known/agent-card.json` (Hub) | **Implemented & tested** |
| Agent Card validation | Strict ProtoJSON required fields, rejects legacy v0.3 fields (`protocolVersion`, `preferredTransport`, `additionalInterfaces`, `url`, `supportsAuthenticatedExtendedCard`, `security`), duplicate keys | **Implemented & tested** |
| Agent Card JWS integrity | RFC 8785 JCS-targeted + RFC 7515 JWS (`EdDSA`) | **Implemented & tested** (from M1) |
| `SendMessage` | `POST /message:send` & `POST /a2a/{agentId}/message:send` + JSON-RPC `SendMessage` | **Implemented & tested** |
| `SendStreamingMessage` | `POST /message:stream` & `POST /a2a/{agentId}/message:stream` (SSE `text/event-stream`) | **Implemented & tested** |
| `GetTask` | `GET /tasks/{id}` & `GET /a2a/{agentId}/tasks/{id}` + JSON-RPC `GetTask` | **Implemented & tested** |
| `ListTasks` | `GET /tasks` & `GET /a2a/{agentId}/tasks` + JSON-RPC `ListTasks` | **Implemented & tested** |
| `CancelTask` | `POST /tasks/{id}:cancel` & `POST /a2a/{agentId}/tasks/{id}:cancel` + JSON-RPC `CancelTask` (`-32002` on terminal tasks) | **Implemented & tested** |
| `SubscribeToTask` | **Canonical `GET /tasks/{id}:subscribe` & `GET /a2a/{agentId}/tasks/{id}:subscribe`** (`POST` returns `405 Method Not Allowed`; terminal tasks return `-32004`) | **Implemented & tested** |
| `A2A-Version` header | Accepts omitted or `"1.0"`; rejects any other value with `VersionNotSupportedError` (`-32009`) | **Implemented & tested** |
| Flattened `Part` oneof | Exactly one of `text`, `raw`, `url`, or `data`; rejects v0.3 `kind` field | **Implemented & tested** |
| Canonical error codes | `-32001..-32009` + AIP-193 `google.rpc.ErrorInfo` (`domain: a2a-protocol.org`) | **Implemented & tested** |
| Extension URI | `urn:trustmesh:ext:trust:v1` carried in `metadata` without modifying core fields | **Implemented & tested** |

## Explicitly Deferred / Known Limitations

1. **`SubscribeToTask` HTTP verb discrepancy in upstream spec:** `a2a.proto:77` specifies `GET /tasks/{id=*}:subscribe`, while `docs/specification.md:1146,2801` lists `POST`. TRUSTMESH enforces canonical **`GET` only** and rejects `POST` with `405 Method Not Allowed`.
2. **Push notification RPCs:** `CreateTaskPushNotificationConfig`, `GetTaskPushNotificationConfig`, `ListTaskPushNotificationConfigs`, `DeleteTaskPushNotificationConfig` intentionally return `-32003` (`PushNotificationNotSupportedError`).
3. **`GetExtendedAgentCard`:** Returns `-32007` (`ExtendedAgentCardNotConfiguredError`) until extended card profiles are needed.
4. **gRPC binding:** Not implemented (lightweight HTTP+JSON and JSON-RPC 2.0 bindings chosen for Apple M2 8 GB footprint).
5. **Streaming over JSON-RPC:** `SendStreamingMessage` and `SubscribeToTask` over `POST /jsonrpc` return `-32004` directing clients to the HTTP+JSON SSE binding.
6. **Multi-tenant `/{tenant}/...` URL prefix:** `tenant` field is carried in structs, signatures, and DB rows, but Hub routes use `/a2a/{agentId}/...` rather than `/{tenant}/...`.
7. **Live endpoint probing (`agent_endpoints.verified`):** Not yet run automatically during registration (remains `false` until explicit health/card probe is added).
8. **Hub-to-Agent authentication:** Hub authenticates callers strictly (Bearer + Ed25519 + nonce replay DB); outbound Hub-to-agent requests carry `A2A-Version: 1.0` and `A2A-Extensions` without a Hub-signed Ed25519 identity header yet (planned during M4/M7 hardening).
9. **Receipts / Reviews / Reputation:** Deferred to **M3** (not included in M2).
