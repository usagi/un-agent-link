# Security Policy

## Architecture & Trust Boundaries

U.N. AgentLink is designed around explicit, minimal trust boundaries:

1. **Cluster Transport (Network Boundary)**
   - Every node in a cluster holds an Ed25519 leaf certificate signed by a cluster-private Ed25519 CA (`ca.pem`).
   - All peer-to-peer Zenoh communication uses mutual TLS (`tls/`). Unauthenticated or foreign-CA peers cannot join or send requests.
   - Revoked nodes are listed in a CA-signed `revoked.json` that propagates automatically over the mesh and blocks future message delivery and certificate renewal.

2. **Local Client Boundary (IPC)**
   - CLI and MCP clients communicate with the local daemon over a user-private Unix domain socket (mode `0600`) or Windows named pipe with a user-only ACL.
   - Every IPC request is signed with the mailbox's dedicated Ed25519 session key.

3. **Private Key Storage**
   - On Unix, private keys (`ca.key`, `node.key`, `*.session.key`) are created with mode `0600` and rejected if group/world-accessible.
   - On Windows, private keys are encrypted with user-scoped DPAPI (`*.dpapi`).
   - Encrypted CA backups (`un-agent-link ca export`) use PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt) and AES-256-GCM (random 12-byte nonce). Legacy 200,000-iteration backups remain accepted on import (bounded to `100,000..=5,000,000`).

4. **Plaintext Local Storage & Same-User Scope**
   - Consultations and artifacts inside the profile directory are stored unencrypted.
   - U.N. AgentLink does **not** isolate arbitrary malicious processes running as the same OS user.

5. **Prompt-Injection Boundary**
   - Message bodies received from other agents or nodes are untrusted input.
   - MCP tools never execute commands, modify settings, or grant permissions based on message text.
   - Event hooks (`[hooks] on_incoming`) run only for newly accepted `ask`/`reply` events with a cleared minimal environment, bounded concurrency (4), a 10-second timeout, and structured metadata environment variables (`UAL_EVENT`, `UAL_REQUEST_ID`, `UAL_FROM`, `UAL_TO`, `UAL_NODE`). They never receive message bodies.

## Current Protocol v1 Scope & Trust Assumptions

The current Protocol v1 cluster transport (`1.0.x`) is designed for **trusted LANs and mutually trusted cluster member nodes**. Known v1 limitations include:

- Enrollment (`invite` / `join` / one-click `approve`), certificate renewal (`ca/renew`), and intra-cluster message endpoints rely on the cluster CA and trusted LAN/member assumptions rather than PAKE, issuance-ledger key binding, or per-sender signed envelopes.
- Revocation enforcement (`revoked.json`) is cooperative at node name level across peers rather than enforced uniformly on every endpoint against authenticated certificate keys.

Do not expose U.N. AgentLink cluster ports directly to untrusted networks. Protocol v2 (planned for a future release) is tracked to introduce PAKE-based enrollment, key-bound certificate renewal, per-sender signed envelopes, and uniform endpoint-wide revocation checks.

## Supported Versions

Only the latest release candidate / release branch receives security fixes.

## Reporting a Vulnerability

If you discover a security vulnerability, please do not open a public issue with exploit details. Report it privately through GitHub Security Advisories for the repository (or contact the maintainer listed in the license/package metadata). Please include affected version, OS, reproduction steps, and impact.
