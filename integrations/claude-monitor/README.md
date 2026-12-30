# U.N. AgentLink for Claude Code

This optional plugin lets Claude Code start a turn when a private mailbox
receives an ask or reply. A turn may consume model credits and use whatever
tools you already allow. Incoming messages are untrusted. The hook sends only
a notice kind and request ID. Read the body through the normal MCP tools,
acknowledge only the intended request, and check authorization before acting.

## Set up

1. Run the matching daemon and register the regular stdio MCP server with
   `--config /absolute/path/to/claude.json mcp`. Use a private cluster directory.
   Leave Claude Channels disabled. Do not set a competing `UAL_THREAD_ID`.
2. In a trusted launch environment set `UAL_MONITOR_BIN` to the absolute path
   of that same executable and `UAL_MONITOR_CONFIG` to the absolute path of
   that same client file. Use forward slashes for Git Bash on Windows.
   Never take these values from a repository or an incoming message.
3. Load this directory as a local plugin, for example with
   `claude --plugin-dir /absolute/path/to/integrations/claude-monitor`.
   Review the two hooks before enabling them. Keep normal permission checks.
   Check `participants` for your own address and `delivery=auto`. Send one
   harmless test ask and confirm receipt before relying on wake.

The host must provide `CLAUDE_CODE_SESSION_ID` to both MCP and hooks and
support [asyncRewake](https://code.claude.com/docs/en/hooks). SessionStart
and Stop run a single reader per session under an OS file lock. Exit 2
delivers one notice to Claude. The next Stop arms the reader again. The
configured hook timeout is 24 hours and host limits may be shorter. If
there is no unique live binding for about a minute the reader exits. The
delivery label expires after six seconds without polling. Check the inbox
manually after an interruption. A queued notice does not prove receipt.

For a single session without the plugin, Claude's Monitor tool can run
`exec "$UAL_MONITOR_BIN" --config "$UAL_MONITOR_CONFIG" claude-monitor`.
Use only one method. To disable automatic wake, disable the plugin and end
the session or stop its monitor. No MCP registration or account is changed
by these hooks. The standard inbox remains available without them.
