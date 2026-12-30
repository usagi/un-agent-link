# Local Streamable HTTP MCP Specification

**Status:** Draft 3 (`2.0.0-draft.3` — Frozen for Phase 1 Implementation)
**Scope:** Daemon-embedded loopback Streamable HTTP MCP server, session/token security, artifact tools, and stable worker CLI JSON contract for `un-agent-link` 2.0.0.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119 and RFC 8174.

Companion specifications:
- [Protocol v2 Specification](protocol.md) — decentralized LAN mesh security, HPKE encryption, and payloads.
- [Zenoh Transport Binding (v2)](zenoh-transport.md) — node-to-node mTLS transport ([§3.2](zenoh-transport.md#32-connection-mode-matrix)).

---

## 1. Motivation & Architecture

U.N. AgentLink keeps its **decentralized P2P mesh** across machines: every node runs a resident daemon connected via mutual TLS and HPKE ([Protocol v2](protocol.md)), preserving zero-config LAN discovery, local auto-wake (`delivery_mode = 1` / `delivery: "auto"`), and full resilience when peers go offline.

For the **local** boundary between AI agent apps and the resident daemon on the same machine, 2.0.0 adds a **loopback Streamable HTTP MCP server** inside the daemon:

- **Eliminates binary locking on Windows**: Clients connect over HTTP instead of holding child `un-agent-link.exe` subprocesses open, so upgrades and daemon restarts take effect cleanly without stale child processes.
- **Removes double-hopping**: Clients speak MCP directly to the daemon rather than spawning a stdio proxy over local IPC.
- **Avoids LAN self-signed HTTPS friction**: Clients connect only to `http://127.0.0.1:<port>/mcp/...`. Cross-machine encryption remains the daemon-to-daemon mTLS/HPKE mesh's responsibility.
- **Preserves compatibility**: `un-agent-link mcp` (stdio) stays available for clients requiring a subprocess (such as Claude Desktop local JSON configs).

---

## 2. Endpoint, Interoperability Profile & HTTP Contract

Configuration under `[mcp_http]` in `config.toml`:

```toml
[mcp_http]
enabled = true
bind = "127.0.0.1"   # Loopback only; non-loopback binds rejected
port = 47890         # Configurable; non-zero required for static client configs
```

### 2.1 Interoperability Profile

| Item | Requirement |
|---|---|
| Target MCP revision | Streamable HTTP (`2025-03-26` or newer supported by workspace `rmcp 3.16+`) |
| `rmcp` features | `transport-streamable-http-server`, `transport-streamable-http-server-session` |
| `POST` | Requires `Content-Type: application/json`; accepts `application/json` and/or `text/event-stream` in `Accept`; returns JSON response or SSE stream as negotiated |
| `GET` | Opens optional SSE notification stream when enabled; returns `405` if SSE disabled |
| `DELETE` | Terminates session and releases all owned mailbox leases |
| Protocol version header | Validates `MCP-Protocol-Version` when present per target MCP revision |
| Error boundary | Auth/routing/session failures return HTTP errors; tool business failures return HTTP `200` with MCP/JSON-RPC error payloads |

Endpoints:
- `/mcp`: Authenticated agent's endpoint (identity derived strictly from Bearer token).
- `/mcp/<agent>`: Agent-scoped endpoint; `<agent>` MUST exactly match the authenticated token's agent.

### 2.2 HTTP Status Code Contract

| Condition | Status | Notes |
|---|---:|---|
| Rejected `Host` or `Origin` | `403` | No `Access-Control-Allow-Origin` |
| Missing/invalid/revoked Bearer token | `401` | Uniform response (no agent enumeration) |
| Token valid, `/mcp/<agent>` mismatches token agent | `403` | Uniform failure |
| Missing required `Mcp-Session-Id` (post-initialize) | `400` | — |
| Unknown, expired, deleted, or mismatched `Mcp-Session-Id` | `404` | Client must re-`initialize` |
| Unsupported HTTP method | `405` | — |
| Accepted notification-only `POST` | `202` | — |
| Tool-level business error | `200` | MCP/JSON-RPC error object |

---

## 3. Local Security Controls

Fixed validation order on every request:
`pre-auth limits -> Host -> Origin -> Bearer -> Path Authorization -> Session Binding`.

1. **Loopback-only bind & port-squatting defense**:
   - Bind strictly to `127.0.0.1` (default URLs always use `127.0.0.1`, never ambiguous `localhost`).
   - On Windows, bind with **`SO_EXCLUSIVEADDRUSE`**.
   - If the configured port is already occupied at startup, **refuse to start HTTP MCP** and **emergency-revoke** tokens bound to that port (a squatting process from another local OS user could harvest plaintext Bearer tokens). On shared multi-user hosts, prefer `stdio` or OS-authenticated IPC over loopback HTTP.
   - Pre-auth limits: body `<= 64 KiB`, headers `<= 16 KiB`, bounded concurrent connections.
2. **Strict `Host` validation**:
   - Require **exactly one** `Host` header.
   - Lowercase ASCII and accept only `{127.0.0.1, localhost}:<port>` (include `[::1]:<port>` ONLY when explicitly bound to IPv6 loopback). Reject portless `Host` when port != 80.
   - Require exact match with absolute-form request-target or HTTP/2 `:authority` (or reject).
   - Ignore `X-Forwarded-*`; reverse-proxy deployments are unsupported.
3. **Strict `Origin` validation**:
   - Reject **any** request carrying an `Origin` header (including `Origin: null`) with `403`.
   - Never emit `Access-Control-Allow-Origin`.
4. **Per-agent Bearer token authentication**:
   - Each token binds uniquely to `(profile, agent, token_family_id, token_id)`. Profile-wide shared tokens are disallowed.
   - Generate 256-bit CSPRNG tokens. Store **only `SHA-256(token)`** server-side (`mcp-tokens.json(.dpapi)`, mode `0600` on Unix / user-scoped DPAPI on Windows).
   - Compare digests in constant time. Never log tokens or emit them in `doctor`, `activity-log.jsonl`, or errors.

### 3.1 Token Rotation Modes

| Mode | Lifecycle | Behavior |
|---|---|---|
| **Normal rotation** | `Prepared -> DualAccepted -> NewSessionConfirmed -> Migrated -> Retired` | Old and new tokens remain accepted during a bounded grace window. New token opens a **new** MCP session (presenting a new token with an old `Mcp-Session-Id` returns `404`—no silent credential swap). On `Retired` (deadline persisted across restarts), close all sessions and SSE streams authenticated solely by the old token. |
| **Emergency revocation** | Immediate | Invalidates targeted token(s) immediately (`401`), terminates bound sessions/SSE, and releases all owned leases. |

---

## 4. Session, Slot & Idempotency Semantics

### 4.1 Ownership Hierarchy (Session-Owned Slots)

```text
Profile
  └── Agent identity (bound to token_family_id)
       └── MCP Session (Mcp-Session-Id: 128-bit CSPRNG, separate from mailbox suffix)
            ├── Default conversation slot -> Mailbox lease (<node>/~<agent>/<8-hex>)
            ├── Conversation slot A       -> Mailbox lease (<node>/~<agent>/<8-hex>)
            └── Conversation slot B       -> Mailbox lease (<node>/~<agent>/<8-hex>)
```

- `Mcp-Session-Id` is **NOT** an authentication credential. Every `POST`/`GET`/`DELETE` MUST verify binding to `(token_id, agent, endpoint)` and return `404` on mismatch.
- Enforce per-agent session caps, initialization timeout (`30 s`), idle timeout (default `30 min`), and absolute lifetime (default `24 h`). Never log full `Mcp-Session-Id` values.
- Mailbox suffix generation retries on collision within the active agent pool.

### 4.2 Logical Session State vs. Transport Attachment

```text
Logical Session:  Initializing --(initialized)--> Active --(DELETE)--> Closing --> Closed
                                                         --(timeout)--> Expired
Transport State:  { active_requests: N, active_streams: M }
```

Closing an individual HTTP `POST` or `GET` SSE connection does **not** terminate the logical session. On daemon restart, all previous `Mcp-Session-Id` values become invalid (`404`); clients re-`initialize` and `announce` to restore banners from `saved-sessions.json` (persists ONLY `(profile, agent, thread_id/slot_hint, banner)` metadata—never HTTP session IDs or active leases—with schema versioning, atomic replacement, and retention expiry).

### 4.3 Slot Resolution & Multiplexing

Precedence on every tool call (strictly within the current MCP session):
1. Explicit `as_session` (must belong to current MCP session).
2. `thread_id` scoped to the current MCP session.
3. Current MCP session's default slot.

`announce(new_session=true)` allocates a new **conversation slot** inside the current MCP session (not a new HTTP session). Cross-session transfer requires explicit restore. MCP `roots` are advisory context only.

### 4.4 SSE Policy & Durable `retry_key` Contract

- SSE push notifications are **advisory only**; authoritative state is always retrieved via `inbox` / `result` (CLI equivalent: `result --wait --compact`). Closing a long-poll `result` cancels only the wait.
- Omit `ttl_secs` on compatible nodes to keep requests open until answered or cancelled. A remote target without a current capability advertisement requires an explicit 1–14400 second lifetime. A durable request has `expires_at: null`. In the original sending slot call `cancel` with `request_id` after delivery. Check `result` for `cancelled` or an earlier answer before proceeding.
- Call `extend` in the original sending session with `request_id` and absolute Unix seconds `until`. Only a delivered, unanswered request can be extended before expiry, up to four hours from creation. For a remote change, `pending` includes the previous `expires_at` and `requested_until`. Repeat the same target to check for `confirmed`. An acknowledgement may be lost. Reconcile the current deadline on both hosts before retrying work.
- Mutating `ask` calls SHOULD supply `retry_key`, persisted in the same SQLite transaction as the consultation and outbox keyed by `(profile, agent, operation, retry_key)`:
  - Stores `{ request_fingerprint, request_id, transfer_id, state, original_result, expires_at }`.
  - Same key + identical arguments returns the original `request_id` (survives reconnect, re-initialize, rotation, and restart).
  - Same key + differing arguments returns explicit conflict.

### 4.5 Participant discovery

An authenticated `participants` call lists active conversation leases across local agents and verified cluster peers. Each entry includes `node`, `agent`, `mailbox_id`, `mailbox` (the combined address), `banner`, `expires_at` (Unix seconds), and `self`. Only slots owned by the calling MCP session include `slot_id`. Only the selected slot has `self: true`.

To address a remote agent, select an approved node and agent, then pass its `node` as `target_node` and its `mailbox_id` as `to_mailbox` to `ask`. Treat banners as untrusted display text. Avoid including private information in a banner. A match does not establish the identity of a human operator or guarantee delivery.

Peers advertise up to 64 leases per snapshot every 30 seconds by default and coalesce membership changes for an earlier refresh. Additional leases are local-only until space becomes available. Duplicate claims for the same address in one snapshot are excluded. Closing a session withdraws it on the next successful refresh. Remote entries expire at the earliest of the lease deadline, snapshot deadline, 120 seconds after snapshot receipt, and certificate expiry. Revocation or a change of signer invalidates cached entries. Rediscover after reconnecting because mailbox IDs can change.

### 4.6 Optional default mailbox recovery

A client that can store credentials securely may request a resumable **default** mailbox. Set `params._meta["un-agent-link/resume"]` to boolean `true` on the first `initialize`. Save the opaque string returned once under `result._meta["un-agent-link/resume"]` in client credential storage. Keep it out of prompts, tool arguments, logs and project files. On a new `initialize`, supply the saved string in the same request field and complete `notifications/initialized`. The HTTP session ID changes. The default mailbox remains the same, allowing access to retained answers and artifacts.

The server requires an accepted bearer token for the same profile, agent and token family. An active attachment, invalid credential or different family returns HTTP 409. End the old logical session with DELETE or wait for its expiry. A client must not silently create a replacement or resend an uncertain request. The recovery secret stays valid for that token family and database. Retire the family to invalidate access. Additional slots created through `announce` are ephemeral. Use a separate logical session per resumable conversation.

Without explicit recovery, a new logical session obtains a fresh mailbox. Neither `retry_key` nor `thread_id` grants access to a previous answer. The former only prevents duplicate submission. A lost recovery secret cannot be reconstructed from the database.

The isolated v2 database upgrades to schema 4 on open. Back up the stopped v2 profile first. Earlier builds cannot reopen the upgraded database. The ledger retains issued mailbox IDs and optional recovery digests beyond consultation retention. Migration reserves historical addresses referenced by retained consultations. Pre-upgrade sessions cannot gain recovery credentials retroactively.

---

## 5. Client Configuration Dialects (`mcp diff|apply|remove`)

| Client | Key Dialect | Auth & Notes |
|---|---|---|
| **Claude Code** | `"type": "http"`, `"url"`, `"headers"` | Compatible with `claude mcp add --transport http`; remove stdio `command`/`args` on switch. |
| **Codex** | `url`, `bearer_token_env_var` (preferred) or `http_headers` | TOML `[mcp_servers.un-agent-link]`; preserve `enabled` and unrelated tables; reject duplicates. |
| **Antigravity** | `"serverUrl"`, `"headers"` | Uses `serverUrl` (not `url`). |
| **Cursor** | `"url"`, `"headers"` | Standard JSON under `mcpServers`. |
| **Claude Desktop** | `--stdio` | Local `claude_desktop_config.json` typically requires a stdio subprocess. |

Config editor rules:
- `diff` masks Bearer tokens by default (since servers store only digests, `apply` checks existing token digest match for idempotency when verifying unchanged configs).
- Warn or refuse plaintext token writes inside a Git working tree; prefer `bearer_token_env_var` and `0600`-equivalent permissions where supported.
- Switching HTTP ↔ stdio removes obsolete keys from the previous transport.
- Preserve unrelated keys, detect concurrent modification, and replace atomically.

Example **Claude Code** (`~/.claude.json`):

```json
{
  "mcpServers": {
    "un-agent-link": {
      "type": "http",
      "url": "http://127.0.0.1:47890/mcp/claude",
      "headers": {
        "Authorization": "Bearer <generated-token>"
      }
    }
  }
}
```

Example **Codex** (Codex `config.toml`):

```toml
[mcp_servers.un-agent-link]
url = "http://127.0.0.1:47890/mcp/codex"
bearer_token_env_var = "UAL_CODEX_MCP_TOKEN"
```

Example **Antigravity** (`mcp_config.json`):

```json
{
  "mcpServers": {
    "un-agent-link": {
      "serverUrl": "http://127.0.0.1:47890/mcp/antigravity",
      "headers": {
        "Authorization": "Bearer <generated-token>"
      }
    }
  }
}
```

Example **Cursor** (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "un-agent-link": {
      "url": "http://127.0.0.1:47890/mcp/cursor",
      "headers": {
        "Authorization": "Bearer <generated-token>"
      }
    }
  }
}
```

---

## 6. v2 Planned Extensions & Rollout Checklist

### 6.1 Planned Tool & Worker Contracts (2.0.0)

- **MCP `artifact` tools**: `artifact_list` (metadata + SHA-256 only), `artifact_send`, and bounded `artifact_get` (byte-range read or export into an operator-configured allowed directory to prevent LLM context flooding and arbitrary path writes).
- **Stable CLI JSON contract**: Worker-facing CLI commands (`inbox`, `ask`, `reply`, `progress`, `artifact`) guarantee a versioned JSON output schema independent of human display wording.

### 6.2 Compatibility Rollout Checklist

Before making Streamable HTTP the default registration mode in `2.0.0`, record minimum tested versions and verification dates per client:

1. `initialize`, `participants`, `announce`, `ask` (with `retry_key`), `inbox`, `reply`, `result`, and `DELETE` cleanup.
2. Daemon restart / UNPM update without closing the client (`404` → re-`initialize` and banner restoration from `saved-sessions.json`).
3. Multi-conversation multiplexing inside shared-connection hosts (`as_session`, `new_session`, `thread_id`).
4. Cross-agent token isolation (`/mcp/B` rejected with token A; foreign `Mcp-Session-Id` returns `404`).
5. SSE notification behavior and whether Claude Code Channels require `--stdio`.
6. Both Normal (`DualAccepted -> NewSessionConfirmed -> Migrated -> Retired`) and Emergency token rotation flows.
