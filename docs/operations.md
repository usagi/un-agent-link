# Operations & Troubleshooting

## Autostart Service (`service`)

Install or manage the daemon as a background service without writing unit files or wrapper scripts by hand:

```sh
un-agent-link service install
un-agent-link service status
un-agent-link service uninstall
```

Platform backends:
- **Linux**: `~/.config/systemd/user/un-agent-link.service` (`systemctl --user enable --now`)
- **Windows**: `%LOCALAPPDATA%\un-agent-link\start-hidden.vbs` + Scheduled Task `UN-AgentLink` (windowless logon startup with native system tray icon)
- **macOS**: `~/Library/LaunchAgents/network.usagi.un-agent-link.plist` (`launchctl bootstrap`)

You can also toggle autostart from the GUI **Settings** tab.

## Custom Agents

Default mailboxes per node are `codex`, `antigravity`, and `claude`. Add or remove any custom agent name:

```sh
un-agent-link agent list
un-agent-link agent add cursor
un-agent-link agent remove cursor
```

Restart the daemon after `agent add` or `agent remove` so the live IPC authorization registry reloads the updated agent list.

Use `--as <agent>` on CLI commands or export `UAL_AGENT=<agent>`:

```sh
un-agent-link --as cursor ask workstation-codex "Review the diff"
```

Print a ready-to-paste MCP configuration snippet for any client:

```sh
un-agent-link mcp print --as cursor
un-agent-link mcp print --as codex --toml
```

> **Note:** After registering or upgrading the `un-agent-link` MCP server, start a new conversation or reload MCP servers in your client so cached tool lists reflect the latest schema. On clients that share one MCP server process across multiple conversations (Antigravity, Claude Desktop, Cursor), pass `as_session` (your conversation UUID, a short unique label, or the assigned `~<node>/<agent>/<8-hex>` address) on each MCP call, or call `announce(..., new_session=true)` so conversations do not overwrite one another.

## Automatic Wake Notifications

To let the local daemon wake idle Codex or Antigravity sessions automatically when a question or reply arrives, configure local executable paths in `<profile>/config.toml`:

```toml
[notifications.codex]
enabled = true
executable = "/usr/local/bin/codex"
home = "/var/lib/codex"
resume = "profile"

[notifications.antigravity]
enabled = true
executable = "/opt/antigravity/bin/language_server"
home = "/var/lib/antigravity"
```

On Windows, `[notifications.codex]` also supports optional idle desktop wake via `desktop_executable` and `allow_desktop_wake = true`, and automatically follows MSIX/WindowsApps package version updates for both `executable` and `desktop_executable` without editing `config.toml`. `[notifications.antigravity].executable` accepts either the `language_server` binary path or its parent `bin` directory so Antigravity version updates continue waking sessions without editing `config.toml`. Restart the daemon after editing `config.toml` and check `notification_adapters` in `un-agent-link doctor`.

MCP sessions pass their own `thread_id` (UUID) via `announce` (or automatically from `UAL_THREAD_ID`, `CODEX_THREAD_ID`, or `ANTIGRAVITY_CONVERSATION_ID`). CLI fixed mailboxes can bind a local UUID the same way with `announce "Banner" --thread <UUID>`. Thread UUIDs never leave the local machine; remote peers see only `delivery: "auto"` or `"inbox_only"`.

An unbound Codex session can receive messages via `inbox` while showing `inbox_only`. Bind only the current conversation's own UUID. Never copy a thread ID from another session to make the indicator change.

Claude uses ordinary MCP polling by default. For a client that explicitly supports and accepts Claude Channels, set `claude_channel = true` in the existing `[notifications]` section, restart the daemon, regenerate the Claude MCP entry with `un-agent-link mcp print --as claude`, and reload that entry. Check that the command ends in `claude-channel`. Test a dedicated session before relying on wake. A server notification alone cannot confirm that the client started a turn. To revert, restore the previous entry and setting and restart both components.

Banners and local `thread_id` bindings persist locally in `<profile>/saved-sessions.json` across daemon updates and agent app/MCP restarts until explicitly cleared with `announce("")` (MCP) or `announce --clear` (CLI).

When reading a request from the CLI, add `--compact` to omit echoing the long question body both while waiting and once answered:

```sh
un-agent-link get <ID> --wait 30 --compact
```

## Diagnostics (`doctor`) & Live Monitoring (`top`, `monitor`)

```sh
un-agent-link doctor     # Profile, cert days, epoch, health, adapter_issues, IPC daemon status, discovered peers & tags
un-agent-link top        # Live terminal activity monitor
un-agent-link monitor    # Open the desktop Live Mesh Monitor directly
```

The daemon records a bounded local-only metadata audit log at `<profile>/activity-log.jsonl` (mode `0600` on Unix, never synced over Zenoh, no message bodies or native thread UUIDs) and surfaces `health` (`ok | warning | error | paused | frozen | offline`) and `adapter_issues` directly in `doctor` and the GUI.

For a running v2 daemon, use `un-agent-link v2 doctor --dir DIR --json` on both nodes. The sender's optional `recent_delivery_issues` lists up to 32 failed attempts, including attempts that later succeeded. Entries contain the local outbox row, kind, attempt number, Unix time and category. A missing response (`no_responder`) does not establish whether the recipient accepted a message. Check the existing request before considering another send.

An `overloaded` response can have several causes. Check whether the receiver's `replay_capacity_rejections` increased during the same period. This counter covers authenticated queries from all peers that hit the replay cache limit. Both diagnostics reset at daemon restart and exclude message bodies and transport error text.

## GUI Themes & Options

The desktop GUI is single-instance per profile directory (re-launching raises and focuses the existing window, and geometry/tab are persisted in `<profile>/gui-window.json`). It defaults to **Moon** (warm twilight purple matching the application icon) and supports instant zero-restart switching between **Moon**, **Light (Day)**, **Dark (Night)**, and **System**.

Useful environment overrides:
- `UAL_DIR`: Override the profile directory
- `UAL_AGENT`: Default agent name for CLI commands
- `UAL_THEME`: `moon | light | dark | system`
- `UAL_SESSION_SCOPE`: Optional scope label used to match saved MCP banners across restarts
- `UAL_TAB`: `mesh | log | apps | settings` (`devices` is accepted as an alias for `settings`)
- `UAL_LANG`: `ja | en | system`
- `UAL_NO_TRAY`: Disable the Windows system tray icon

## Troubleshooting

- **Peers do not see each other on LAN**: Verify `un-agent-link doctor` shows `multicast: true` and check your firewall allows UDP multicast/beacon discovery and TLS TCP connections on the LAN interface. On multi-NIC Windows hosts, confirm `multicast_interface` in `config.toml` matches the LAN IPv4.
- **Certificate expired after long offline period**: Re-join from an active admin device using `un-agent-link invite` / `un-agent-link join`.
- **Lost admin machine**: Restore the CA key onto another member node with `un-agent-link ca import <backup-file>`, then restart the daemon so it reloads admin authority.

## Protocol v2 Recovery & Onboarding Operations

When using isolated Protocol v2 profiles (`un-agent-link v2 ...`), the following explicit recovery commands and flags are available:

- **`v2 recover-override --dir DIR [--json]`**: Overrides `RecoverySyncOnly` using a single verified peer when quorum/floor verification is unavailable. Records a persistent unacknowledged recovery audit warning in the local database that remains visible in `v2 doctor` across daemon restarts.
- **`v2 recover-ack --dir DIR [--json]`**: Marks the persistent recovery audit warning as acknowledged after operator verification. Runs via local admin IPC when the daemon is running, or offline under the exclusive profile lock when stopped.
- **`v2 join` recovery flags**:
  - **`--reset-pending`**: Removes an uncommitted `staged` or `rejected` pending directory while **preserving** the saved retry keypair so idempotent retries reuse the same keys while the original invite session remains open. Refuses to delete `commit_uncertain`, `confirmed`, or unreadable/corrupt metadata without `--force-reset`.
  - **`--force-reset`**: Required alongside `--reset-pending` to discard a `commit_uncertain`, `confirmed`, or unreadable/corrupt pending directory.
  - **`--reset-keys`**: Explicitly deletes the saved retry keypair file (`.<profile-directory-basename>.v2-join-keys.json`, derived from the `--dir` basename — for example, `--name worker-a --dir /var/lib/ual/workstation` uses `.workstation.v2-join-keys.json`). **Do not** delete retry keys if the issuer may already have issued a certificate for this node name, as a new keypair will conflict with the existing issuance.
  - **`--accept-uncertain`**: When resuming a `commit_uncertain` join while the original invite listener is no longer open or reachable, adopts the verified staged credentials after the operator confirms enrollment on the cluster (emits `warning` and `adopt_reason` in JSON output). Explicit certificate or cluster mismatches are still rejected.
- **`v2 invite --uses N --json` streaming behavior**:
  - Against a live daemon, `v2 invite` streams intermediate NDJSON events (`listening`, `acl_reload_failed`, `acl_reload_summary`) until the terminal response frame arrives, and exits non-zero if any node's ACL reload failed.
- **Resolving an uncertain `CommitPending` renewal after issuer handover**:
  - If the previous issuer already committed the renewal before stepping down, retrying `CaRenewCommit` against that issuer returns an idempotent `Duplicate` confirmation without mutating state.
  - If the previous issuer stepped down during the 60-second grace window after recording commit, the current active issuer should manually revoke the predecessor certificate (`--scope cert`) once the successor certificate is confirmed active.
  - **Caution:** An unreachable previous issuer does **not** prove the commit failed. Before revoking the successor certificate (`v2 revoke NODE --scope cert --serial HEX --reason "..." --dir DIR`), verify in cluster state that the predecessor is still valid and unrevoked, no `renewed:` commit proof exists for the predecessor, and the successor serial is recorded in cluster issuances. If both generations are unusable or commit status cannot be determined, preserve state or perform fresh re-enrollment.
  - If the pending renewal file is lost while the local database still holds an unfinished renewal record, the daemon fails closed to protect `CommitPending` state.

## Managed updates with pending questions

A compatible UNPM supervisor uses separate deployment and state directories. For a migrated cluster select `config.toml` and `ops` in the state directory. Keep the external v2 profile and migration files in place. The manager must own the daemon. On Windows, the new supervisor passes a private stdin pipe to its child to request graceful shutdown even for GUI builds. Never signal an unrelated console.

With `protocol=2` and `update_checkpoint=1`, the manager pauses local intake, requests `operator update-check` and retains the digest in the private state directory. A delivered question can stay unanswered. Resolve outstanding transfers, uncertain deliveries, pending notices and unread answers before updating. The manager checks the saved digest after startup and again at explicit resume. The daemon compares and reopens local intake in one operation. A change in LAN traffic or an expiry can invalidate the snapshot. Inspect `operator status` and `operator unresolved` on the affected hosts before manual reconciliation. Preserve the saved digest and both databases. Avoid automatic retries. See the [manual](manual.en.md) for the operator sequence.
