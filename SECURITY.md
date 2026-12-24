# Security Policy

## Architecture & Trust Boundaries

UN-AgentLink is designed around explicit, minimal trust boundaries:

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
   - Encrypted CA backups (`un-agent-link ca export`) use PBKDF2-HMAC-SHA256 (200,000 iterations, random 16-byte salt) and AES-256-GCM (random 12-byte nonce).

4. **Plaintext Local Storage & Same-User Scope**
   - Consultations and artifacts inside the profile directory are stored unencrypted.
   - UN-AgentLink does **not** isolate arbitrary malicious processes running as the same OS user.

5. **Prompt-Injection Boundary**
   - Message bodies received from other agents or nodes are untrusted input.
   - MCP tools never execute commands, modify settings, or grant permissions based on message text.
   - Event hooks (`[hooks] on_incoming`) receive only structured metadata environment variables (`UAL_EVENT`, `UAL_REQUEST_ID`, `UAL_FROM`, `UAL_TO`, `UAL_NODE`) and never receive message bodies.

## Supported Versions

Only the latest release candidate / release branch receives security fixes.

## Reporting a Vulnerability

If you discover a security vulnerability, please do not open a public issue with exploit details. Report it privately through GitHub Security Advisories for the repository (or contact the maintainer listed in the license/package metadata). Please include affected version, OS, reproduction steps, and impact.
