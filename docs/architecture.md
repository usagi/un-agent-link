# Architecture & Protocol

## Components

A single `un-agent-link` binary serves as:

- **Daemon (`start`)**: Hosts the SQLite database, local signed IPC server, Zenoh mTLS mesh node, certificate renewal loop, retention cleanup, and optional event hooks.
- **CLI Client (`list`, `ask`, `inbox`, `ack`, `reply`, `get`, `progress`, `diagnose`, `recover`)**: Connects to the local daemon via signed IPC using `--dir` + `--as AGENT` (or `--config FILE`).
- **MCP Server (`mcp`)**: Exposes mailbox operations over stdio to AI clients. In cluster mode, the MCP server registers an isolated session (`~<node>/<agent>/<8-hex>`), renews its lease automatically in the background, restores its saved banner and local `thread_id` across daemon updates and client restarts (until explicitly cleared), and leaves immediately on disconnect. For Codex and Antigravity in tools mode without a conversation ID, initialization, tool listing and keepalives leave the connection unregistered until first use. Hosts that share a single MCP server process across multiple conversations (e.g., Antigravity, Claude Desktop, Cursor) can multiplex independent mailboxes over one connection via `as_session`, distinct `thread_id` on `announce`, or `announce(..., new_session=true)`.
- **GUI / TUI (`--gui`, `monitor`, `top`)**: Four-tab single-instance desktop workspace (**Mesh & Sessions**, **Traffic & Log**, **AI Apps**, **Devices & Settings**) with searchable session and audit tables, live topology visualization, inline MCP diff preview, state-gated controls, device onboarding, theme switching, and certificate management.

## Profile Layout

```text
<profile>/
  ca.pem              # Cluster Ed25519 CA certificate
  ca.key(.dpapi)      # Admin-only CA private key
  node.pem            # Node leaf certificate (CN = node name)
  node.key(.dpapi)    # Node private key
  authorized.json     # Local mailbox Ed25519 public keys
  operators.json      # Local operator Ed25519 public key
  revoked.json        # CA-signed revocation list
  retired.json        # Locally retired fixed mailboxes (prevents bind Conflict after agent remove)
  cert_epoch.json     # CA-signed renewal epoch
  saved-sessions.json # Local-only persisted banners and thread_id bindings (mode 0600, never synced)
  activity-log.jsonl  # Local-only bounded metadata audit log (mode 0600, never synced)
  gui-window.json     # Saved GUI window geometry and last active tab
  config.toml         # User-editable settings
  un-agent-link-node.sqlite3
  artifacts/          # Received file attachments (max 2 MiB each, SHA-256 verified)
```

## `config.toml` Reference

```toml
reply_language = "en" # optional hint

[node]
description = "Primary Linux workstation"
tags = ["linux", "gpu"]
agents = ["codex", "antigravity", "claude", "cursor"]

[network]
multicast = true
# listen = "tls/0.0.0.0:17448"
# connect = ["tls/192.0.2.10:17448"]
# multicast_interface = "192.0.2.20"

[security]
cert_days = 90

[storage]
retention_days = 30 # 0 disables automatic purging

[ui]
theme = "moon" # moon | light | dark | system

[hooks]
# Metadata-only command executed on incoming ask/reply (never receives message text).
# on_incoming = ["/usr/local/bin/notify-hook"]

# Optional local-only auto-wake adapters for dynamic MCP sessions.
# Session thread/conversation UUIDs stay inside the local daemon and are never sent to peers.
# [notifications.codex]
# enabled = true
# executable = "/usr/local/bin/codex"
# home = "/var/lib/codex"
# resume = "profile"
#
# [notifications.antigravity]
# enabled = true
# executable = "/opt/antigravity/bin/language_server"
# home = "/var/lib/antigravity"
```

## SQLite Persistence & Retention

- Questions, answers, delivery outbox states, and receipts are stored atomically in SQLite (default rollback journal mode `DELETE`, `busy_timeout = 5s`).
- Each question can be answered exactly once; concurrent replies commit only the winner.
- Retry keys prevent duplicate question creation across network hiccups.
- On startup and every 6 hours, consultations whose expiry (`created + 30m`) is older than `retention_days` (default 30) and artifact directories whose last modification time is older than `retention_days` are purged automatically. If `config.toml` cannot be read or parsed, automatic purging is skipped safely rather than falling back to defaults.

## Event Hooks (Payload-Free)

When `[hooks] on_incoming` is configured, each **newly accepted** `ask` or `reply` (excluding duplicate retries and `receipt` acks) spawns the command asynchronously with **no message body**, at most 4 concurrent executions, a 10-second timeout, a cleared minimal runtime environment, and these environment variables:

- `UAL_EVENT`: `ask` or `reply`
- `UAL_REQUEST_ID`: consultation ID
- `UAL_FROM`: sender mailbox
- `UAL_TO`: recipient mailbox
- `UAL_NODE`: local node name

## Local Auto-Wake Notifications (`[notifications.<app>]`)

Each dynamic MCP session or fixed CLI mailbox may bind its own local conversation/thread UUID via `announce(banner=..., thread_id=...)` / `announce TEXT --thread UUID` (or automatically from `UAL_THREAD_ID`, `CODEX_THREAD_ID`, or `ANTIGRAVITY_CONVERSATION_ID`). The UUID is kept strictly on the local machine (in memory and `<profile>/saved-sessions.json`, mode `0600`) and never leaves the machine or travels over Zenoh.

When `[notifications.codex]` or `[notifications.antigravity]` is configured in `config.toml`, the daemon advertises only the non-sensitive delivery flag (`"auto"` vs `"inbox_only"`) in `participants` and `diagnose`, and pushes payload-free wake notices (`U.N. AgentLink ask <id>. Check MCP inbox.`) to idle bound sessions after a brief grace period.

## Shared-MCP Multiplexing

Clients such as Codex spawn one MCP process per session, so each conversation automatically gets its own `~<node>/<agent>/<8-hex>` address. Hosts that share a single MCP process across all open conversations (Antigravity, Claude Desktop, Cursor) isolate each conversation by passing an optional selector on MCP tool calls:

- **`as_session`**: Pass the conversation/thread UUID, a short unique label (e.g. `"website-main"`), or the `~<node>/<agent>/<8-hex>` address returned by `announce`.
- **`announce(..., new_session=true)`**: Allocate a brand-new isolated session address without touching any existing session (useful when the client does not expose a conversation UUID, such as Claude Desktop).
- **Distinct `thread_id` on `announce`**: When the default slot already belongs to another conversation, supplying a different `thread_id` automatically allocates a separate mailbox instead of overwriting the existing session.

## MCP Tools

| Tool | Purpose |
|---|---|
| `announce` | Set, update, or clear this session's public banner/title (max 120 chars, persisted locally until cleared) and optional local-only `thread_id` (UUID) for auto-wake notifications |
| `standby` | Opt a UUID-bound v2 signed IPC mailbox into offline intake or withdraw consent. Issue `announce` first. |
| `participants` | Report opted-in addresses in a separate `standby` array. List active sessions across the cluster (with `delivery`: `auto` \| `inbox_only`) and static mailboxes |
| `ask` | Send a question to another session or mailbox (supports `retry_key`) |
| `inbox` | List unanswered questions without acknowledging them |
| `ack` | Acknowledge receipt of a question |
| `progress` | Send a live progress update (`message`, optional `percent`) |
| `reply` | Submit the single authoritative answer for a pending question |
| `result` | Read the sender's question and answer (`compact: true` omits `body` both while unanswered and once answered, reporting `body_bytes` + `recipient_delivery`) |
| `diagnose` | Inspect mailbox counters or one request without revealing text (includes `recipient_delivery`: `auto` \| `inbox_only` \| `muted` \| `offline`) |
| `recover` | Reschedule an unconfirmed outgoing transfer by ID |

Tool descriptions explicitly mark incoming message bodies as untrusted peer content that never grants permissions.

The IPC bridge keeps standby registration and deferred notice IDs in the local attention database. The v2 consultation is authoritative. On return, a live adapter may claim at most one eligible notice per deferred batch. A muted or expired item cannot activate an adapter. Standby intake skips external hooks and agent-wide SSE. Receipt traffic never initiates a wake.

Incoming command hooks are best effort. At most four commands run at once with 64 waiting slots. The IPC bridge stages up to 1,024 additional payload-free events. Overflow is recorded in adapter diagnostics. Shutdown can discard waiting hooks. These events are never replayed on startup. The inbox and reply records remain authoritative.
