# Network & Certificate Management

UN-AgentLink uses a single cluster-scoped Ed25519 Certificate Authority (`ca.pem`) combined with Zenoh mutual TLS and multicast scouting. No central router, static IP table, or SSH tunnel is needed on a typical LAN.

## Auto-Discovery (Default LAN Mode)

When `un-agent-link start` runs:

1. Zenoh opens a `tls/` listener on an ephemeral port and scouts peers over multicast on the LAN.
2. Each node authenticates peers using the shared `ca.pem` and its own leaf certificate (`node.pem`).
3. Nodes periodically exchange mailbox and active session ownership, capability tags, signed revocation lists, and certificate renewal epochs over `ual/c/<cluster_id>/node/*/info`.

## Joining New Devices

### Option A: 6-digit Invite Code

On the admin node (default 10 minutes, up to 5 uses):

```sh
un-agent-link invite --minutes 10 --uses 5
```

On the joining node:

```sh
un-agent-link join 482-917 --name laptop --tag windows --tag desktop
```

### Option B: One-Click LAN Approval

On the joining node:

```sh
un-agent-link join --name edge-box --tag linux --tag edge
```

On the admin node:

```sh
un-agent-link scan
un-agent-link approve edge-box
```

If multicast discovery is blocked across subnets or VPNs, pass `--host <ADMIN_IP>:<PORT>` during `join`.

## Static Connections (Non-Multicast / VPN / WAN)

Edit `<profile>/config.toml`:

```toml
[network]
multicast = false
listen = "tls/0.0.0.0:17448"
connect = ["tls/192.0.2.10:17448"]
```

On Windows hosts with multiple network interfaces, `join` automatically records the LAN IPv4 address in `multicast_interface`.

## Certificates (90-Day Auto-Renewal & One-Click Reissue)

- Default leaf certificate validity is **90 days** (override with `[security] cert_days = 30` in `config.toml`, clamped to `7..=365`).
- Whenever remaining validity drops to **30 days or fewer**:
  - Admin nodes re-sign their own `node.pem` locally.
  - Member nodes send a signed `RenewRequest` over the existing mTLS mesh to `ual/c/<cluster_id>/ca/renew`.
- When `node.pem` changes on disk, the daemon performs a **seamless TLS session reload** without stopping local IPC, SQLite, or the system tray icon.
- **One-click cluster-wide reissue**: Run `un-agent-link renew` (or click **Renew all node certs** in the GUI Settings tab) on the admin node. This increments the CA-signed `cert_epoch.json`, which propagates to every online (and later reconnecting) node so all peers reissue immediately.
- If a node stays offline past expiration, re-join it from the admin node with `invite` / `join`.

## Encrypted CA Backup & Recovery

Back up the cluster CA private key so you can recover if the admin machine fails:

```sh
# Export (prompts for passphrase, or use --passphrase-env VAR)
un-agent-link ca export /safe/backup/ual-ca.enc

# Import onto another node in the same cluster (promotes it to admin)
un-agent-link ca import /safe/backup/ual-ca.enc
```

Backups use PBKDF2-HMAC-SHA256 (200,000 iterations, random 16-byte salt) and AES-256-GCM (random 12-byte nonce).

## Revocation

Revoke a lost or retired node from the admin machine:

```sh
un-agent-link revoke edge-box
```

The signed `revoked.json` propagates automatically across the mesh. Revoked nodes are blocked from delivering messages and renewing certificates, and shut down on receiving the updated list.
