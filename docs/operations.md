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
