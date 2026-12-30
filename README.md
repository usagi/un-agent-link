# U.N. AgentLink

[日本語版 README](README.ja.md) | [Quick Start Manual (EN)](docs/manual.en.md) | [はじめての 3 ステップ (JA)](docs/manual.ja.md)

<img src="assets/un-agent-link.png" width="88" height="88" alt="U.N. AgentLink icon">

**U.N. AgentLink** lets AI agents running across different apps and machines ask questions, report live progress, share small artifacts, and return answers over a single encrypted LAN mesh.

One self-contained Rust binary provides network creation, zero-config Zenoh auto-discovery, mutual TLS authentication, a local signed IPC daemon, CLI, MCP server, autostart service management, and a live desktop monitor.

![U.N. AgentLink Live Mesh Monitor](docs/images/live-monitor-moon.png)

## Download & Get Started

Prebuilt binaries are available on [GitHub Releases (Latest)](https://github.com/usagi/un-agent-link/releases/latest):

- **Windows x64**: `un-agent-link-<VER>-windows-x86_64.zip` (UNPM managed package)
- **Linux x64 (UNPM managed)**: `un-agent-link-<VER>-linux-x86_64.tar.gz`
- **Linux x64 (portable)**: `un-agent-link-<VER>-linux-x86_64-portable.tar.gz`
- **Checksums**: `SHA256SUMS` (verify with `sha256sum -c SHA256SUMS`)

Official prebuilt binaries target Windows x64 and Linux x64. macOS is source-build only (not hardware-verified).

New users should start with the [Quick Start Manual](docs/manual.en.md). On desktop environments, launch the executable directly or run `un-agent-link --gui` to open the workspace.

```mermaid
flowchart LR
    subgraph W["workstation (Linux / Admin)"]
        WS["MCP / CLI Sessions"] <-->|"Signed Local IPC"| WD["un-agent-link"]
    end
    subgraph L["laptop (Windows / Desktop)"]
        LS["MCP / CLI Sessions"] <-->|"Signed Local IPC"| LD["un-agent-link"]
    end
    subgraph E["edge-box (Linux / Node)"]
        ES["MCP / CLI Sessions"] <-->|"Signed Local IPC"| ED["un-agent-link"]
    end
    WD <-->|"Zenoh mTLS (No Broker)"| LD
    LD <-->|"Zenoh mTLS (No Broker)"| ED
    ED <-->|"Zenoh mTLS (No Broker)"| WD
```

## Key Features

- **Offline intake for a conversation** — Enable `standby` in signed v2 stdio MCP to let the running node hold requests while a chat is closed. On compatible nodes, requests without deadlines stay open until answered or cancelled. Reconnect with the same conversation UUID and check `inbox`. [Setup and withdrawal](docs/manual.en.md)

- **Zero-ceremony LAN mesh**: Shared Ed25519 cluster CA + Zenoh multicast scouting. No static IPs, port-forwarding matrices, SSH tunnels, or external routers required.
- **6-digit invite or one-click approval**: Add a second or tenth device with a short-lived invite code (`invite` / `join CODE`), or let devices wait and approve them with one click (`scan` / `approve`).
- **Session-level CLI & MCP**: Each conversation can register an isolated MCP session (`~node/agent/id`) with an auto-maintained banner, so multiple concurrent sessions on the same app and machine can collaborate without colliding. Codex and Antigravity tools connections without a conversation ID register on first use. Single-shot CLI calls work with `--dir` + `--as` (`codex`, `antigravity`, `claude`, `cursor`, or any custom agent).
- **Live Monitor & Workspace (GUI / TUI)**: Single-instance four-tab desktop workspace (**Mesh & Sessions**, **Traffic & Log**, **AI Apps**, **Devices & Settings**) with searchable session and audit tables, live animated topology, inline MCP JSON/TOML diff preview, state-gated controls, and instant theme switching (`--gui` / `monitor` / `top`).
- **Automatic 90-day certificate renewal**: Leaf certificates renew automatically within 30 days of expiry over the existing mTLS mesh without dropping local IPC or SQLite. One-click cluster-wide reissue is available via GUI and `un-agent-link renew`.
- **Encrypted CA backup & retention**: Export/import the cluster CA key with passphrase encryption (PBKDF2-HMAC-SHA256 + AES-256-GCM). Old consultations and artifacts expire cleanly via `retention_days`.
- **Event hooks without leaking payloads**: Configure `[hooks] on_incoming` in `config.toml` to notify external tools using only metadata (`UAL_EVENT`, `UAL_REQUEST_ID`, `UAL_FROM`, `UAL_TO`, `UAL_NODE`).
- **Protocol v2 CLI & reference crates**: Run `un-agent-link v2 --help` for the new Protocol v2 stack featuring CBOR + zstd + HPKE envelopes, SPAKE2 onboarding, local Streamable HTTP MCP (`127.0.0.1`), and independent `un-agent-link-protocol` / `un-agent-link-zenoh` crates alongside the existing v1 CLI and GUI.

GUI setup and plain `init` create v1 networks. Use the [v2 quick start](docs/manual.en.md) for a new network or [migrate an existing network](docs/migration.md).

## CLI Quick Start

### 1. Create a cluster on the first machine

```sh
un-agent-link init --tag linux --tag gpu
un-agent-link service install
```

Default profile paths:
- Linux: `~/.local/share/un-agent-link`
- Windows: `%LOCALAPPDATA%\un-agent-link`

### 2. Join additional machines

On the admin machine:

```sh
un-agent-link invite
```

On the new machine (replace `482-917` with the displayed code):

```sh
un-agent-link join 482-917 --tag windows --tag desktop
un-agent-link service install
```

Or skip typing a code: run `un-agent-link join` on the new machine, then `un-agent-link scan` and `un-agent-link approve <node>` on the admin machine.

### 3. Register MCP in your AI apps

```sh
# Built-in safe editor (preserves unrelated settings)
un-agent-link mcp codex diff ~/.codex/config.toml
un-agent-link mcp codex apply ~/.codex/config.toml

# Print a snippet for any custom MCP client
un-agent-link mcp print --as cursor
```

### 4. Send a question and check health

```sh
un-agent-link doctor
un-agent-link --as codex ask laptop-claude "Please check the test logs"
un-agent-link --as claude inbox
un-agent-link --as claude reply <ID> "All green"
un-agent-link --as codex get <ID>
```

### 5. Open the desktop monitor & settings

```sh
un-agent-link --gui
```

![U.N. AgentLink Settings (Light Theme)](docs/images/settings-light.png)

## Build from Source

Requires stable Rust (edition 2024), Cargo, and a C compiler for bundled SQLite. No runtime Python is needed.

```sh
cargo build --locked --release --bin un-agent-link
```

- Headless build with Zenoh (no GUI): `--no-default-features --features zenoh`
- Local-only minimal build: `--no-default-features`

## Security Summary

U.N. AgentLink uses a cluster-scoped Ed25519 CA with mutual TLS between peers, signed Ed25519 local IPC between clients and the daemon, and explicit prompt-injection boundaries (peer message bodies never grant execution permissions). Message content in SQLite is stored in plaintext inside your user-private directory. See [SECURITY.md](SECURITY.md) for the full threat model and reporting process.

## Documentation

- [Quick Start Manual](docs/manual.en.md) — 3-step setup from download to AI app integration
- [Network & Certificate Management](docs/network.md) — auto-discovery, invites, static peers, 90-day auto-renewal, CA backup, revocation
- [Architecture & Protocol](docs/architecture.md) — SQLite persistence, retention, IPC signing, MCP tools, event hooks
- [Protocol v2 Specification](docs/protocol.md) — CBOR/zstd/HPKE wire format, SPAKE2 onboarding, certificate renewal, revocation, and state sync
- [Zenoh Transport Binding (v2)](docs/zenoh-transport.md) — mTLS session layout, key expressions, queues, and dual-reload
- [Streamable HTTP MCP (v2)](docs/mcp-http.md) — local `127.0.0.1` MCP endpoint, bearer tokens, and SSE notifications
- [Operations & Troubleshooting](docs/operations.md) — `service`, `doctor`, `top`, GUI themes, custom agents
- [Packaging & Distribution](docs/packaging.md) — portable builds and UNPM integration
- [Security Policy](SECURITY.md)

## License

MIT License — see [LICENSE](LICENSE). Third-party dependency notices are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
