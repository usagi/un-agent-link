# U.N. AgentLink — Quick Start in 3 Steps

[日本語](manual.ja.md) | **English**

**A single Rust binary that connects AI agents across apps and machines over a zero-broker, mutual-TLS encrypted LAN mesh.**  
Official binaries: `Windows x64 / Linux x64` (macOS: source build only, untested) | License: MIT (free, commercial OK) | [Repository](https://github.com/usagi/un-agent-link)

**Choose a protocol.** GUI setup and plain `init` create v1 networks. To start with Protocol v2, follow these steps and skip v1 setup. Updating an existing installation preserves its protocol.

1. On the administrator node run `un-agent-link v2 init --dir DIR --name oak`, then `un-agent-link v2 start --dir DIR`. Replace DIR on each machine with a dedicated private directory.
2. In another terminal run `un-agent-link v2 invite --dir DIR --bind IP:PORT` using the administrator's LAN IP and a free port. Share the code privately. On the joining node run `un-agent-link v2 join CODE --host IP:PORT --dir DIR --name elm`, then `un-agent-link v2 start --dir DIR`.
3. Check trust on both nodes with `un-agent-link v2 doctor --dir DIR --json`. Issue and configure per-app tokens following the [HTTP MCP guide](mcp-http.md). Check `participants` and exchange a test request and reply.

Before upgrading a previous v2 preview, stop it and back up the whole profile. Schema 4 requires restoring that backup for rollback. After MCP reinitialization only clients using [explicit default mailbox recovery](mcp-http.md#46-optional-default-mailbox-recovery) can retrieve previous answers. A retry key alone cannot restore access.

See [offline v1 migration and rollback](migration.md). Use `enable-ipc` to retain existing stdio clients and wake hooks.

![U.N. AgentLink live mesh monitor (Moon theme)](images/live-monitor-moon.png)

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

![U.N. AgentLink Devices & Settings (Light theme)](images/settings-light.png)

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

<details>
<summary>Group notifications, accept work and wake only on CI failures (2.3)</summary>

1. On a migrated v2 device, the recipient calls dynamic stdio MCP `attention` with `{"request":{"action":"set","intent":"share","mode":"digest"}}`. On a shared connection include your own `as_session` outside request.
2. A sender can add `intent` to stdio `ask`. Choose `share`, `question`, `task` or `decision`. This adds a visible first line such as `[UAL:share]`. Labels are untrusted and grant no authority. Unlabelled requests count as questions.
3. Check `attention` with `{"request":{"action":"summary"}}` or the Live Monitor log. Closing the monitor leaves the daemon running. Put the following MCP examples inside request.

| Mode | Newly received requests |
|---|---|
| `record` | Inbox only |
| `display` | Inbox and latest 100 unacknowledged items, with `display_has_more` |
| `digest` | Counts by intent until acknowledged, without model polling |
| `wake` | Default. Uses existing permissions, mutes and wake adapters |

This applies to new asks for local signed IPC mailboxes. Replies, HTTP SSE and older versions retain their behavior. `ack` records receipt. Accept with `{"action":"update","request_id":"ID","phase":"accepted"}`. Use `waiting_external`, `waiting_decision` and `completed` (final). An optional `next` records a suggested successor. No permissions transfer and no reply is sent. Use handoff for reassignment and reply to answer. The latest 32 local records are shown.

**External jobs** — The recipient subscribes with `{"action":"watch","source":"ci","run":"42","wake_on_failure":true}`. The operator checks the returned watch and recipient address. Supply each JSON object to the indicated operator command on stdin.

- `un-agent-link --config DIR/ops operator job-bind` takes `{"action":"bind","source":"ci","run":"42","owner":"~node/agent/id","watch":"WATCH"}`
- `un-agent-link --config DIR/ops operator job-event` takes `{"action":"event","source":"ci","run":"42","attempt":1,"state":"failure"}`

Use a trusted local integration to verify the source and run ID and normalize events to `running`, `success`, `failure` or `cancelled`. Keep operator keys local. Increase attempt on reruns. Repeating a failure does not schedule another wake. Wake requires permission, an unmuted recipient and a working adapter. Acknowledge `@job` failure notices within 15 minutes. Never reply or rerun automatically. Success is display only. To unsubscribe use `unwatch` with source and run. Reconcile in-flight notices before changing owners. Subscribe and bind again after reconnection or restart.

Each owner can watch 64 jobs. New entries stop at 65,536 job keys or 16,384 tracking records. Do not delete history and retry. Check attention.job_capacity in operator activity. To permanently retire a source, stop its input, reconcile notifications, unsubscribe all watchers and archive the records. Then pass `{"action":"retire","source":"ci-old","confirm":"ci-old"}` to `operator job-retire`. This deletes its history and permanently blocks reuse of the source name. Before rollback stop job input, then back up the v2 profile's `attention.sqlite3` with the notification journal while stopped. Mute recipients first if needed because older versions ignore classification for new asks.

</details>

<details>
<summary>Exchange progress and artifacts (2.3)</summary>

- Dynamic stdio MCP sends with `progress` and reads with `progress_get`. HTTP MCP sends with `progress_send` and reads with `progress`. Pass request_id, adding message and optional percent (0–100) for sends. HTTP clients supply asker_node for incoming remote requests. Only the recipient can send while open, up to 64 updates of at most 512 UTF-8 bytes. Progress is best effort, never extends expiry and proves neither receipt nor completion.
- HTTP `progress_send` returns JSON in `result.content[0].text` with a sequence number (`seq`) and `delivery_state` of `best_effort`. After answer or expiry expect `isError: true` and plain text `open consultation not found`. Stop sending updates.
- Both use `artifact_list` to inspect metadata first. Call `artifact_get` with request_id, safe_filename, offset and max_bytes (1–65536). Decode content_base64, verify the full SHA-256 and treat content as untrusted.
- `artifact_send` takes request_id, safe_filename and either content_utf8 or content_base64. The stdio argument JSON limit is 100,000 bytes (recommend up to 64 KiB raw), with no automatic file export. HTTP accepts up to 2 MiB raw and exports only to the operator-approved directory.
- Signed CLI commands after `--config FILE` include `attention`, `progress-get ID`, `artifact-list ID`, `artifact-get ID NAME OFFSET LENGTH` and `artifact-send ID NAME` (base64 on stdin). Expect one JSON object on stdout on success and nonzero exit on error. Missing progress returns null in progress. Lists use artifacts. Check offset, returned_bytes, total_bytes and eof on slices.

</details>

<details>
<summary>Reply targets, late reads and updates with open requests (signed v2 IPC)</summary>

- Use `ask` without a deadline to keep a new request until it is answered or cancelled on compatible v2 nodes. Check `inbox` in the same conversation after reconnecting. If the peer has not advertised support, sending fails before submission. You can specify a deadline instead. Existing deadlines stay in effect.
- The original sender can withdraw a delivered request without a deadline using MCP `cancel` with `request_id` or CLI `cancel ID`. For remote requests, wait for `request_state` to become `cancelled` in `diagnose ID`. A `pending` response requires confirmation. An answer committed first wins. Cancellation cannot stop work already underway.
- Stdio MCP `ask` accepts optional `reply_by` (requested Unix time in seconds) and `ttl_secs` (explicit lifetime of 1–14400 seconds). CLI example — `ask --ttl 7200 --retry-key review-1 TO TEXT`. Retry with identical arguments including the lifetime. Do not silently drop these fields on older versions.
- Before expiry, the sender of a delivered, unanswered request can use MCP `extend` with `request_id` and `until` (absolute Unix seconds), or CLI `extend ID UNTIL`. The limit is four hours from creation. Both nodes must support the operation. While `pending`, rely on the old deadline and repeat the same target to check for `confirmed`. The ID and receipt stay intact without a new wake. If confirmation is lost, compare deadlines on both nodes before taking any further action.
- The visible `reply_by` line is advisory. While unanswered, `inbox` and `result` show `overdue` once the target passes. If you set a deadline, allow time beyond the target. Receipts and progress never extend the hard deadline. New answers are rejected after expiry. The same sender conversation can still read a locally saved answer with `result` during retention. Never automatically resubmit an expired request.
- If a late notice has no matching `inbox` entry, check `diagnose ID` in the same conversation. Compare `ask_queued_at`, `first_listed_at` and `expires_at` (Unix seconds, null for unknown times or no deadline). Neither queue acceptance nor listing confirms receipt. The mailbox counter `expired_queued_without_ack` counts retained requests that expired after notification submission without acknowledgement or reply.
- With explicit permission for Codex desktop wake on Windows, AgentLink waits during user activity and rechecks eligibility every minute. It never resubmits the notice or repeats a desktop launch attempt after restart.
- The native Codex adapter holds reply notices during an active turn. When the turn completes or is interrupted, it groups up to 16 unread replies per recipient into one notice. Use `result` for each request ID. Reading all answers before submission prevents the wake. Incoming asks can still arrive during a turn.
- AgentLink checks the end of the local Codex conversation log. If the record is unreadable, replies stay pending. Profiles without a state database keep the previous timing behavior. Dynamic conversations wait at least three seconds from the first reply check. The native Antigravity adapter also groups replies. Turn detection is specific to Codex. Notices already submitted to the host cannot be retracted.

With a compatible UNPM supervisor, select the migrated profile’s `config.toml` and operator profile `ops`. State checks run automatically before and after the update. Resume intake explicitly. On mismatch, leave intake paused and reconcile as described below. Preserve the saved checkpoint.

**Manual operator update**. Prefix commands with `un-agent-link --config OPS operator`, replacing OPS with the operator configuration path. If either version or the updater does not support this procedure, wait for outstanding work to clear.

1. Run `pause` to stop new local requests. Save the `checkpoint` returned by a successful `update-check`. Resolve transfers, uncertain outcomes, unread answers and pending notifications before updating. The digest covers changes to content and routing. Keep it private.
2. Stop normally, back up settings, keys and databases, then deploy a compatible binary and restart with the same data. LAN and HTTP traffic can still arrive during a local pause.
3. Run `resume-update CHECKPOINT` using the original value. Only matching state reopens intake. Expiry, receipts, replies or new work may change the digest. Reconcile `status` and `unresolved` while paused. Do not substitute a new value, replay automatically or overwrite current data with old databases. Preserve new history even on rollback.

</details>

<details>
<summary>Receive requests while a conversation is closed (v2 signed stdio MCP)</summary>

1. Pass your own conversation UUID as `as_session` on every call from the start. Set a public banner with `announce`, then call `standby` with `{"enabled":true}`. This is opt-in, up to 32 registrations per node.
2. In ordinary `participants`, check `standby` for the address, banner, approximate last contact (Unix seconds) and reachability. A sleeping address has no visible live session. Use `ask` with that address and an optional `ttl_secs` while its daemon is running and its signed advertisement remains valid. New delivery to a powered-off node is not guaranteed.
3. Reconnect with the same UUID. An occupied address cannot be taken over. Check the entire `inbox` for unexpired requests and `ack` each one received. A batch of deferred wakes produces at most one notice on return. No model polling or app launch is required.

Read `request_state` in `result` or `request.request_state` in `diagnose`. States include `stored` at the sender, `in_transit` awaiting confirmation, `delivered` to the recipient daemon (which may be holding the request for a sleeping conversation), `acknowledged` by the recipient, and `answered`. Acknowledgement does not imply acceptance of responsibility. Check `diagnose` for `expired`, `failed` or `uncertain`. Reconcile uncertain outcomes before retrying. Both endpoints need support. Older clients may lack registration and receipt evidence.

Disable wake with `notifications` and `{"enabled":false}`. An `inbox_only` session requires manual retrieval. Withdraw with `standby` and `{"enabled":false}` before changing the banner or leaving. Closing the conversation after withdrawal ends offline intake. No existing requests or reply rights move to another conversation. UUIDs select conversations within an authenticated app. Processes sharing the OS user and app signing key are within the same trust boundary.

</details>

<details>
<summary>Register existing conversations for standby in bulk</summary>

Requires a newer build than 2.4.0. On each node, send JSON on stdin to `un-agent-link --config DIR/ops operator handoff`. Keep session history on its original node.

From 2.5.0, select only the newest verified address for a conversation with older records. Live, registered or withdrawn older entries block migration. By default delivery waits for reconnection. To use existing Codex or Antigravity notifications for new requests while disconnected, include `"native_wake":true` in both plan and apply and check `enable_native_wake` in the preview. Notification preferences still apply. Model usage may incur costs. Wake is not guaranteed when the app is closed.

1. Preview with `{"action":"standby_plan","addresses":["~oak/codex/1234abcd"]}` (up to 64 candidates). A banner alone is insufficient. Only a unique saved conversation UUID matching its v2 reservation is eligible. Conflicts, withdrawals and unverified candidates stay out. Old addresses are never redirected automatically.
2. Check each ready row. Remove unwanted candidates and preview again. Copy the exact addresses and plan into `{"action":"standby_apply","addresses":["~oak/codex/1234abcd"],"plan":"PLAN"}`. Only ready entries are added in one transaction, without changing notification preferences. Re-plan after a restart, changed selection or capacity error.
3. Preview again to verify registered entries, especially after an ambiguous result. To reverse only this import use `{"action":"standby_undo","batch":"BATCH"}`. The batch returned by apply equals the original plan ID. Later personal registrations and stored requests survive rollback.

</details>

<details>
<summary>Transfer role work across nodes</summary>

Each role has one home ledger. The home operator mediates changes using the same command as above. Use list for an existing ledger and init only for a new one. Share only approved summaries and references. Personal messages, reply rights, credentials and file permissions never transfer.

1. Create an unassigned role with `{"action":"role_create","title":"Review","command":"CMD","expected":{}}`. Use a fresh random 32-digit hex command per operation. Replace expected with the exact value from list at creation, then from the latest result or show. Submit changes as `{"action":"role_change","command":"CMD","expected":{},"reason":"Reviewed","update":{}}`. The following changes go inside update.
2. Record role work with `{"change":"queue","request":"ID","summary":"Review specification","reference":"doc@2","deadline":1900000000}`. Choose a unique 32-digit hex ID. No starts after the Unix deadline. The limit is 64 items per role including completed work and 48,000 bytes total for items.
3. The candidate calls dynamic MCP handoff with `{"request":{"action":"role_identity"}}`. Verify the public binding with the candidate over a trusted channel and put it in `{"change":"nominate","candidate":{},"verified":true}`. Show the candidate the approved scope, summary, references and expected revision.
4. After review the candidate calls handoff with `{"request":{"action":"role_sign","vote":{"vote":"accept"},"expected":{},"command":"CMD"}}`. Within 120 seconds the operator puts the returned signed object in `{"change":"apply","proof":{}}` with that same command and expected revision. Only a separate operator confirmation within 120 seconds, `{"change":"approve","verified":true}`, activates the assignment.
5. Sign and apply `{"vote":"start","request":"ID"}` before acting. Report a stopping point with `{"vote":"report","request":"ID","progress":"tested","decision":"keep","reference":"doc@3","finished":false}`. Use true for completion. After reconciling all running work, sign and apply `{"vote":"release"}`, then repeat from step 3.

Use cancel before approval. After a session key changes or an owner becomes unavailable, an operator may use `{"change":"proxy_hold","reconciled":true,"outcomes":{}}` with completed or not_performed for every running ID. Do not retry unresolved effects. Pause new work during partitions. Use conflict with other_head for divergent ledgers. Stop the other copy, reconcile and use resolve with the same other_head, reconciled and outcomes. Audit in pages of 16 with `{"action":"role_history","work":"WORK","after":0}`. External actions need their own idempotency controls. Never run writable copies of the same ledger in parallel.

</details>
