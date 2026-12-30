# UN-AgentLink — Quick Start in 3 Steps

[日本語](manual.ja.md) | **English**

**A single Rust binary that connects AI agents across apps and machines over a zero-broker, mutual-TLS encrypted LAN mesh.**  
Official binaries: `Windows x64 / Linux x64` (macOS: source build only, untested) | License: MIT (free, commercial OK) | [Repository](https://github.com/usagi/un-agent-link)

**Choose a protocol.** GUI setup and plain `init` create v1 networks. To start with Protocol v2, follow these steps and skip v1 setup. Updating an existing installation preserves its protocol.

1. On the administrator node run `un-agent-link v2 init --dir DIR --name oak`, then `un-agent-link v2 start --dir DIR`. Replace DIR on each machine with a dedicated private directory.
2. In another terminal run `un-agent-link v2 invite --dir DIR --bind IP:PORT` using the administrator's LAN IP and a free port. Share the code privately. On the joining node run `un-agent-link v2 join CODE --host IP:PORT --dir DIR --name elm`, then `un-agent-link v2 start --dir DIR`.
3. Check trust on both nodes with `un-agent-link v2 doctor --dir DIR --json`. Issue and configure per-app tokens following the [HTTP MCP guide](mcp-http.md). Check `participants` and exchange a test request and reply.

Before upgrading a previous v2 preview, stop it and back up the whole profile. Schema 4 requires restoring that backup for rollback. After MCP reinitialization only clients using [explicit default mailbox recovery](mcp-http.md#46-optional-default-mailbox-recovery) can retrieve previous answers. A retry key alone cannot restore access.

See [offline v1 migration and rollback](migration.md). Use `enable-ipc` to retain existing stdio clients and wake hooks.

![UN-AgentLink live mesh monitor (Moon theme)](images/live-monitor-moon.png)

## First-time v1 setup

| Step | What to do (command / action) | How you know it worked |
|---:|---|---|
| **1. Init cluster & service** | On device #1: `un-agent-link init --tag linux --tag gpu` → `un-agent-link service install` | CA & leaf cert are created in your user-private directory and the daemon starts |
| **2. Join a second device** | Admin: `un-agent-link invite` → New device: `un-agent-link join <6-DIGIT-CODE> --tag windows --tag desktop` → `un-agent-link service install` | Both nodes appear live under **Mesh & Sessions** in `un-agent-link --gui` |
| **3. Wire AI apps & verify** | `un-agent-link mcp codex diff ~/.codex/config.toml` → `apply` when satisfied. Then run `un-agent-link doctor` | Agents can exchange `participants` / `ask` / `reply` cleanly |

> Prefer not to type a code? Run `un-agent-link join` on the new machine, then `un-agent-link scan` → `un-agent-link approve <node>` on the admin machine.

## The 4 GUI Tabs (`un-agent-link --gui`)

| Tab | Purpose | Frequency |
|---|---|---|
| **Mesh & Sessions** | Search connected nodes & sessions, view live topology, copy addresses | Daily |
| **Traffic & Log** | Inspect persistent audit logs and isolate errors or unanswered requests | When checking |
| **AI Apps** | Wire MCP into Codex / Antigravity / Claude / Cursor with inline diff preview | Setup / add |
| **Devices & Settings** | Switch themes (Moon / Light / Dark / System), create invites, renew 90-day certs | Occasional |

![UN-AgentLink Devices & Settings (Light theme)](images/settings-light.png)

## Common Issues (FAQ)

| Symptom / message | Likely cause | One-line fix |
|---|---|---|
| Second device does not show up | LAN UDP multicast discovery may be filtered | Run `un-agent-link doctor`, or pass `--host <IP:PORT>` when joining (see [network.md](network.md)) |
| Multiple chats collide on a shared MCP host (Antigravity / Cursor) | One MCP process serves several conversations | Pass `as_session` (conversation UUID) on calls, or call `announce(..., new_session=true)` for an isolated mailbox |
| Need to check or rotate certificates right now | Certs live 90 days (auto-renewed at ≤ 30 days remaining) | Use **Devices & Settings** or run `un-agent-link renew` to reissue across the mesh |

## Scope & Security Boundaries

- Incoming peer message bodies are treated strictly as **untrusted data** and never grant execution permissions.
- Message payloads are stored in SQLite inside your user-private directory (full threat model: [SECURITY.md](../SECURITY.md)).
- Official macOS prebuilt binaries are not distributed (source build only, untested).

<details>
<summary>CLI Reference & Deep-Dive Docs</summary>

### Everyday CLI Commands
- Health check: `un-agent-link doctor`
- Ask a peer: `un-agent-link --as codex ask <peer> "<text>"`
- Check inbox / reply: `un-agent-link --as claude inbox` / `un-agent-link --as claude reply <ID> "<answer>"`
- Fetch answer: `un-agent-link --as codex get <ID>`
- Send attachment: `un-agent-link artifact send <node> <REQUEST_ID> <file>`
- Encrypted CA backup / restore: `un-agent-link ca export <FILE>` / `ca import <FILE>`
- Print snippet for any MCP client: `un-agent-link mcp print --as cursor`

### Default Data Directories
- Linux: `~/.local/share/un-agent-link`
- macOS: `~/Library/Application Support/un-agent-link`
- Windows: `%LOCALAPPDATA%\un-agent-link`

### Further Documentation
- [Network & Certificate Management](network.md)
- [Architecture & Protocol](architecture.md)
- [Operations & Troubleshooting](operations.md)
- [Packaging & UNPM Integration](packaging.md)
- [Security Policy](../SECURITY.md)

</details>

<details>
<summary>Restoring banners after updates and waking Claude Code</summary>

Check your address and banner with `participants` after an update. MCP
re-registers after daemon restarts. If `reload_recommended=true`, finish
pending operations, reload the affected MCP server, and compare
`mcp_version` with `daemon_version`. Older versions may omit this check.
Resuming the same conversation restores its saved banner. An address
still in use stays with its current owner. Keep using the same
`as_session` on shared servers.

**Codex and Antigravity conversation notifications**

In tools mode without a conversation ID, starting MCP and listing tools do not create a recipient.
Pass your own conversation UUID as `as_session` from the first call. To bind an existing mailbox,
call `announce` with its address as `as_session` and your UUID as `thread_id`.
If the UUID is unknown, use `inbox` and avoid guessing. The `auto` label indicates an enabled
notification route. Verify wake by checking receipt and reply to a test request.

**Claude Desktop for Windows (Code tab)**

1. Register the standard Claude MCP server. Disable Channels and other wake plugins.
2. Select Claude in Apps and choose **Enable Claude wake for all chats**. Wake can consume model credits.
3. Finish current work, quit and restart Claude Desktop, then open a new or existing conversation. Check for `delivery=auto` in `participants` and verify receipt of a test ask.

Disable wake in the same view. For the CLI use `un-agent-link.exe claude-wake on`, replacing `on` with `status` to inspect or `off` to remove. Append `--dir DIR` for a custom AgentLink configuration.
SessionStart and Stop in the user’s `~/.claude/settings.json` (under `CLAUDE_CONFIG_DIR` if set) invoke the binary directly. No PowerShell required. Disable wake before moving the executable.
Monitoring ends when the conversation process exits. It cannot launch a closed app or load an unopened conversation. After a timeout (24 hours) or interruption, reopen the conversation and check the inbox.

While waiting, the Windows monitor retries IPC timeouts. After six seconds without a refresh, delivery temporarily shows `inbox_only`. Check that it returns to `auto` after reconnection. Reopen the conversation if the monitor exits after 30 consecutive failures or an authentication error. Notifications with uncertain delivery are not automatically resent.

**Other Claude Code environments**

For ordinary Claude Code MCP connections, see the optional
[wake plugin](../integrations/claude-monitor/README.md). Leave Channels off.
Check for `delivery=auto` and confirm receipt of a test ask. Wake can
consume model credits. Notices contain no message body. Check the inbox
after interruptions or when the host lacks hook or session ID support.

If UNPM reports AppBusy on Windows, finish pending work, stop the MCP and monitor using that installation, retry the update, then reload. On Linux keep current in the registered path instead of resolving it to a specific release.

</details>

<details>
<summary>Find a participant and send one request</summary>

1. In MCP, call `announce` with the current banner and tags, for example `{"banner":"Rendering","session_tags":["paint","review"]}`. On shared connections pass your own `as_session` every time. Labels are public to network members and self-declared. They convey no authority. Never include secrets. Tags last for the active registration. Set them again after re-registration. Omit the field to retain them or send an empty array to clear them. Supply up to eight labels of 1–48 UTF-8 bytes each using letters, numbers and `._:+/-`.
2. Call `participants` with `{"session_tags":["paint","review"],"compact":true}`. All tags must match exactly, including case. Searching the local directory does not wake peers. Use `#paint #review` in Live Monitor or `list --tag paint --tag review --compact` in the CLI. Node tags are separate. Missing advertisements and older clients leave tags unknown. Expired sessions are excluded. A single match can coexist with unknown peers.
3. Check the name and address. Pass one row's `selection` and a fresh `retry_key` to `ask`. For stdio copy `address` from `sessions` into `to`. For HTTP copy `node` and `mailbox_id` from `participants` into `target_node` and `to_mailbox`. Use `ask --selection TOKEN --retry-key KEY TO TEXT` in the CLI. Search again if the local directory reports a change in destination, banner or tags. Changes in transit may escape detection. Direct requests to fixed addresses still work.

Use `diagnose --to ADDRESS` for delivery availability or `diagnose REQUEST_ID` for a body-free report. Inbox-only recipients do not wake automatically. Reconcile unknown outcomes with the recipient first. Reuse the same key and content for identical retries. To disable sending and accepting optional LAN advertisements, restart the daemon with `UAL_DISABLE_SESSION_TAGS=1`.

</details>

<details>
<summary>Hand off work between signed stdio MCP sessions on one device</summary>

1. The operator sends `{"action":"init"}` for initial setup only, then `{"action":"list"}` on standard input to `un-agent-link --config DIR/ops operator handoff`, checks the live recipients and creates a task. Tasks with identical names get distinct `work` IDs.
2. The assignee calls the MCP tool `handoff` with `{"request":{"action":"list"}}`. Save a checkpoint at a stopping point, review the recipient and contents, then propose a transfer. The successor reads the checkpoint and accepts.
3. The operator reconciles the actual working tree and outstanding activity before confirming. Acceptance alone does not resume work. Reply rights stay with the original recipient. If needed, the requester sends a separate follow-up referencing the old ID.

Send JSON directly to the operator command or nest it under `request` for MCP. On a shared connection pass `as_session` outside that object. For every change, supply a fresh random 32-digit hexadecimal `command` ID. Include the latest `expected` object from `list` for creation or `show` for existing work. Restore a missing ledger before any changes. Reuse identical inputs only for an identical retry. If uncertain, check `show` first.

| Action | Inputs and checks |
|---|---|
| Operator `create` | `project`, `title`, assignee address in `owner`, matching binding from list's recipients in `recipient` |
| `show` | Pass the task ID as `work` to inspect the current state |
| Owner `checkpoint` | Put the example fields below in `note`. Exclude transcripts, secrets and past approvals |
| `preview` | Check the note to be shared using `work` and successor address `to`. No delivery occurs |
| Owner `propose` | Copy `to`, `recipient`, `reviewed` and `expected` from preview. Grants local read access to the successor and freezes owner changes |
| Successor `accept` | Pass the reviewed note ID as `checkpoint`. Wait for operator confirmation |
| Operator `confirm` | Supply `checkpoint`, `baseline` and a `reason`. Set `verified` to true only after checking the commit, outstanding changes and termination of external work. If missing, first run operator `reconstruct` with a `note` rebuilt from real evidence and a `reason` |
| Owner `finish` | Mark the work complete |

```json
{"goal":"Check rendering","repository":"example","branch":"topic","baseline":"1111111111111111111111111111111111111111","dirty":true,"completed":"implementation","unverified":"hardware","protected":"settings","outstanding":"prior request ID","evidence":"test report","next":"compare changes"}
```

If the owner is unavailable, the operator runs `preview` and `replace` with the proposal fields plus a `reason`, then confirms separately. Use `cancel` with a reason for a hold. Disconnect, restart or rollback never restores authority based on address reuse. If two independent copies of the ledger have committed divergent decisions, an operator verifies the divergence and records `conflict` on both with the other tip ID in `other_head` and a `reason`. Stop the old authority, reconcile changes, then run `preview`, `resolve` (replacement fields plus other_head) and `confirm` on the retained copy.

Lists return up to 32 entries. Pass `next` as `after` to continue. Operators can check history using `audit` with a `work` ID. Failed history checks block transfers and show only the operator an `integrity_hold` entry. Keep its ID, stop and restore a consistent backup. At 30,720 pages new tasks and ordinary updates stop to leave room for operator actions. The SQLite limit is 32,768 pages. Nothing is purged automatically. At capacity, hold work and archive the ledger while stopped.

Preserve private profile file `work.sqlite3` through rollback. Code running under the same OS account is trusted. This ledger cannot fence external editors or remote filesystems. Share reviewed excerpts across devices by ordinary request only. No automatic transfer of ledger, permissions or chat history occurs.

</details>
