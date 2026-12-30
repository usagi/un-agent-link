# U.N. AgentLink Zenoh Transport Binding (v2)

**Status:** Draft 3 (`2.0.0-draft.3` — Frozen for Phase 1 Implementation)
**Scope:** Official Zenoh wire binding (`un-agent-link-zenoh`) for [Protocol v2](protocol.md).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Role Separation

- **`un-agent-link-protocol`**: Deterministic CBOR schemas, HPKE/Ed25519 envelopes, SPAKE2/SAS state machines, multi-admin failover, and G-Set CRDT revocation. Zero dependency on Zenoh.
- **`un-agent-link-zenoh`**: Binds Protocol v2 messages to Zenoh key expressions, manages mutual TLS and explicit endpoints, isolates inbound queues with byte budgets and two-stage fairness, provides per-destination outbound scheduling, and ships `InMemoryBackend` for fault-injected envelope testing.

Purpose codes, TTLs, and exact integer byte limits are defined normatively in [protocol.md §5.1](protocol.md#51-single-normative-purpose-registry).

---

## 2. Key Expressions & Major-Version Isolation

```text
ual/v2/c/<cluster_id_hex>/...
```

| Endpoint | Key Expression | Zenoh Pattern | Purpose |
|---|---|---|---|
| Node discovery info | `ual/v2/c/<cluster_id_hex>/node/<node>/info` | `put` / `get` / queryable | `1` (`info`) |
| Wildcard discovery | `ual/v2/c/<cluster_id_hex>/node/*/info` | `get` | `1` (`info`) |
| Consultation delivery | `ual/v2/c/<cluster_id_hex>/node/<node>/deliver` | `get` / queryable | `2` (`deliver`) |
| Progress update | `ual/v2/c/<cluster_id_hex>/node/<node>/progress` | `get` / queryable | `3` (`progress`) |
| Artifact transfer | `ual/v2/c/<cluster_id_hex>/node/<node>/artifact` | `get` / queryable | `4` (`artifact`) |
| Certificate renewal | `ual/v2/c/<cluster_id_hex>/ca/<admin_node>/renew` | `get` / queryable (active issuer) | `5` (`ca_renew`) |
| Revocation & issuance sync | `ual/v2/c/<cluster_id_hex>/node/<node>/sync` | `get` / queryable | `6` (`state_sync`) |
| Renewal commit | `ual/v2/c/<cluster_id_hex>/ca/<admin_node>/renew_commit` | `get` / queryable (active issuer) | `7` (`ca_renew_commit`) |

### 2.1 Node Segment Validation

`<cluster_id_hex>` MUST be 32 lowercase hex characters. `<node>` and `<admin_node>` segments MUST be accepted only as validated `NodeNameV2` values ([protocol.md §6.1](protocol.md#61-canonical-node-identity--certificate-profile)). Key builders MUST NOT silently lowercase or substitute characters and MUST reject `/`, `*`, `**`, `.`, `..`, `_`, and uppercase characters.

### 2.2 Active-Issuer Routing & Rediscovery

Only the active issuer (`IssuerEpochV2.active_issuer_node`) registers queryables for `ca/<admin_node>/renew` and `ca/<admin_node>/renew_commit`. A stepped-down issuer replies `SignedAckV2 { status: 2 (rejected), subcode: 5 (not_active_issuer) }` for in-flight requests received before undeclare. Because requests sent **after** queryable removal time out rather than returning `subcode = 5`, callers MUST trigger `IssuerEpochV2` rediscovery on **both** `subcode = 5` and renewal timeout.

### 2.3 Coexistence with Protocol v1

Protocol v1 uses `ual/c/<cluster_id>/...`. Because Protocol v2 uses `ual/v2/c/...`, v1 and v2 daemons MAY share a LAN without cross-decoding errors. v2 queryables MUST NOT subscribe to `ual/c/...`, and v2 nodes MUST NOT auto-downgrade to v1.

---

## 3. Operation Framing & Connection Modes

### 3.1 Per-Operation Framing

| Zenoh Operation | Request / Published Payload | Reply Payload |
|---|---|---|
| `info` `put` | `SignedEnvelopeV2(InfoSnapshotV2)` | None |
| `info` `get` (unicast) | `SignedEnvelopeV2(InfoQueryV2)` | `0..=1` `SignedEnvelopeV2(InfoSnapshotV2)` (`in_reply_to` required) |
| `info` `get` (wildcard) | `SignedEnvelopeV2(InfoQueryV2)` | `0..N` `SignedEnvelopeV2(InfoSnapshotV2)` (dedup by `sender_node`, bounded timeout) |
| `sync` `get` | `SignedEnvelopeV2(StateSyncReqV2)` | `0..=1` `SignedEnvelopeV2(StateSyncBundleV2)` (`in_reply_to` required) |
| `deliver` / `progress` / `artifact` / `ca_renew` / `ca_renew_commit` `get` | `SignedEnvelopeV2(purpose)` | `SignedAckV2` |

Receivers MUST pass raw bytes directly to `un-agent-link-protocol` verifiers and MUST NOT trust the Zenoh key expression's `<node>` segment as sender identity.

### 3.2 Connection Mode Matrix

| Mode | `listen` | `connect` | Behavior |
|---|---|---|---|
| `Auto` | Unset | Unset | Default zero-config LAN: ephemeral `tls/` listener + multicast scouting |
| `ExplicitListen` | Set | Unset | Explicit `tls/` listener + multicast scouting unless disabled |
| `OutboundOnly` | Empty `[]` / unset | Set | Outbound-only `tls/` client; **zero** listeners (no automatic listener) |
| `ExplicitBoth` | Set | Set | Explicit `tls/` listener + explicit `connect` peers (dialed first; scouting optional) |

Mutual TLS (`tls/`) is mandatory on all links (`verify_name_on_connect = false` tolerates DHCP IP changes; peer identity is verified via `SignedEnvelopeV2` / `SignedAckV2`). If mTLS cannot initialize, startup fails closed. When a custom cluster root CA is configured, outbound TLS MUST trust only that root CA (not default public WebPKI roots). Transport-layer per-CN ACL rules block revoked node identities (`scope = 1`) and enforce session rebuilds when membership or revocation state changes, while certificate-serial and public-key revocations (`scope = 2/3`) under an active node name are enforced immediately at the protocol verification layer (`un-agent-link-protocol` Steps 5–6). During onboarding, the admin reloads its ACL before returning join completion; existing peers learn new members from signed `InfoSnapshotV2` / `StateSync` updates.

### 3.3 `artifact send` Non-Listening Rule

1. If the local daemon is reachable via local IPC, delegate the transfer over IPC (distinguish daemon-absent from IPC-error; do NOT silently bypass a live daemon on IPC failure).
2. Only when the daemon is absent and standalone mode is explicitly permitted, open an `OutboundOnly` Zenoh session with **zero** listeners and **zero** queryables, resolving recipient endpoint and certificate explicitly (fail cleanly if unavailable). Standalone mode MUST NOT mutate the daemon's database concurrently.

### 3.4 Live Certificate Reload

After persisting new renewal credentials ([protocol.md §7.4](protocol.md#74-two-phase-renewal-ca_renew--ca_renew_commit--reissue)):
- For ephemeral listeners: open the new TLS session alongside the old session, swap registrations, drain old in-flight queries (bounded timeout), send `RenewCommitV2` with the new cert, then close the old session.
- For fixed `listen` endpoints where dual bind is unsupported: drain/stop the old session cleanly, re-bind with the new TLS credentials, re-register all queryables, and send `RenewCommitV2`.
- Keep persisted reload backoff outside the session object and expose any mismatch between persisted credentials and active TLS session in `doctor`.

---

## 4. Queue Separation, Byte Budgets & Fairness

### 4.1 Four Bounded Inbound Queues

Check raw encoded byte length against `max_encoded_envelope(purpose)` ([protocol.md §5.1](protocol.md#51-single-normative-purpose-registry)) **before** enqueueing.

| Queue | Endpoints | Default Item Cap | Default Byte Budget |
|---|---|---:|---:|
| `deliver` | `node/<node>/deliver` | `128` | `10 MiB` |
| `control` | `node/<node>/info`, `node/<node>/progress` | `128` | `4 MiB` |
| `admin_and_sync` | `ca/<admin_node>/renew`, `ca/<admin_node>/renew_commit`, `node/<node>/sync` | `64` | `4 MiB` |
| `artifact` | `node/<node>/artifact` | `16` | `32 MiB` |

Within `admin_and_sync`, reserve minimum processing slots for `state_sync` so renewals cannot starve revocation convergence (and vice versa). Runtime implementations MUST also bound worker in-flight bytes, simultaneous decrypt/decompress buffers, artifact temp storage, and outbound outbox bytes.

### 4.2 Two-Stage Fairness & Overload Safety

1. **Pre-verification**: Apply per-connection / transport-peer rate limits and global queue byte budgets (do NOT trust unverified `sender_node`). Where a transport runtime callback does not expose per-connection peer identity for queries, `info` publications MUST be keyed by the ACL-bound sender node segment while query ingress applies a per-purpose global pre-auth cap alongside `rx.max_message_size`, `max_sessions`, and post-auth per-sender concurrency/ACK limits.
2. **Post-verification**: Apply per-verified-`sender_node` concurrency and quota limits.
- Enqueue failures distinguish `Full` from `Closed` and expose `dropped_full`, `dropped_closed`, `current_depth`, `max_depth`, `bytes_used`, and `queue_wait_ms` in `doctor`.
- **No signing on unverified overload**: Drop full-queue requests at the transport layer without signing `SignedAckV2`. Emit signed `status = 3 (overloaded)` only **after** envelope verification succeeds, with per-sender rate limiting.

### 4.3 Outbound Per-Destination Concurrency

- Default `2` in-flight queries per destination with a global concurrency cap so slow/offline peers cannot stall healthy destinations.
- Measure RPC timeouts from dispatch attempt (with a separate outbound queue wait deadline).
- During the first RPC timeout interval after opening a session, directed info queries wait for the target's queryable within that same RPC budget. A route match only signals availability. Certificate verification and the delivery deadline still apply before payload dispatch.
- The outbox attempt count includes certificate lookup failures before payload dispatch. Use the live daemon’s recent delivery issues to distinguish these from missing acknowledgements before restarting it.
- Protocol v2 handles out-of-order arrivals explicitly ([protocol.md §8](protocol.md#8-consultation-directory-sync-progress--artifact-payloads)).

---

## 5. Testing Responsibilities & v1/v2 Coexistence

### 5.1 Layered Test Harness Matrix

| Test Scope | Harness / Backend |
|---|---|
| CBOR strictness, HPKE, signatures, SPAKE2/SAS crypto, CRDT merge | `un-agent-link-protocol` unit tests + deterministic fixtures |
| Envelope drop, duplicate, reorder, delay, spoofed key, full queue | `InMemoryBackend` (no sockets) |
| TCP onboarding framing, partial reads, stalled connections, disconnects | Virtual byte-stream harness |
| TTL, clock skew, renewal backoff, drain timeouts | Injected deterministic clock & scheduler |
| SQLite transactions, revocation floor, artifact journal, crash recovery | Runtime integration tests |
| mTLS handshake, scouting, explicit endpoints, live cert reload, non-listen `artifact send` | `ZenohBackend` loopback integration tests (feature `zenoh-transport`) |
| Streamable HTTP MCP sessions, SSE, `DELETE`, client configs | HTTP MCP integration tests |

### 5.2 v1/v2 Local Separation, Migration & Rollback

When running v1 and v2 side by side during migration, separate ALL local resources:
- Profile directory, SQLite database (v1 MUST NOT open a v2 schema DB), artifact store, certificates/backups, local IPC endpoint, OS service identifier, MCP HTTP port, and log files.

Migration sequence: inventory v1 state → back up & verify restore → deploy v2 in isolated profile → re-enroll / migrate credentials & confirm full `state_sync` → switch MCP clients individually ([mcp-http.md §5](mcp-http.md#5-client-configuration-dialects-mcp-diffapplyremove)) → drain v1 consultations → stop v1 daemon and keep backups for rollback.
