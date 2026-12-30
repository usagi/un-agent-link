# U.N. AgentLink Protocol v2 Specification

**Status:** Draft 3 (`2.0.0-draft.3` — Frozen for Phase 1 Implementation)
**Scope:** Transport-agnostic wire format, cryptography, identity, multi-admin failover, CRDT revocation, onboarding, two-phase renewal, and consultation payloads for `un-agent-link-protocol`.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in RFC 2119 and RFC 8174.

Companion specifications:
- [Zenoh Transport Binding (v2)](zenoh-transport.md) — `un-agent-link-zenoh` key expressions, framing, queue separation, connection modes, migration, and test harnesses.
- [Local Streamable HTTP MCP](mcp-http.md) — daemon-embedded loopback HTTP MCP transport, authorization, session state machine, token rotation, artifact tools, and CLI JSON contract.

---

## 1. Overview & Scope

U.N. AgentLink Protocol v2 defines a peer-to-peer, end-to-end authenticated and encrypted protocol for coordinating AI agent sessions across machines on a LAN without a central relay server.

| Layer | Crate | Responsibility |
|---|---|---|
| Protocol core | `un-agent-link-protocol` | Transport-agnostic Deterministic CBOR types, canonical codecs, HPKE/Ed25519 envelopes, SPAKE2/SAS onboarding state machines, multi-admin failover epochs, append-only issuance events, G-Set CRDT revocation, validation rules, and conformance vectors. Compiled with `#![forbid(unsafe_code)]` and zero transport, database, GUI, or OS dependencies. |
| Transport binding | e.g., `un-agent-link-zenoh` | Mapping envelopes and signed acknowledgements onto a concrete network bus (versioned key expressions, mutual TLS, separated bounded queues, backpressure, and in-memory test backends). |
| Application runtime | `un-agent-link` | SQLite persistence, daemon scheduling, local IPC and Streamable HTTP MCP, CLI, desktop GUI, OS service integration, and notification adapters. |

---

## 2. Threat Model & Security Goals

### 2.1 Adversary Model

1. **Active LAN attacker**: Can eavesdrop, inject, reorder, replay, drop, or modify unencrypted multicast and TCP packets, perform man-in-the-middle (MITM) attacks during onboarding, mount offline dictionary or online SAS-search attacks, and exhaust listener resources.
2. **Compromised or revoked cluster member**: Possesses a valid (or previously valid) leaf certificate issued by the cluster CA and attempts to eavesdrop on other members' consultations, impersonate peers, forge acknowledgements, claim foreign mailboxes, hijack replies, revoke foreign certificates, inject false progress or artifacts, evade revocation, or mint untracked certificates.
3. **Node/admin outage and network partition**: Any node—including the active certificate issuer—may go offline or partition. Surviving nodes MUST continue peer-to-peer messaging, emergency revocation (from any CA-capable node), and failover promotion without depending on a single irreplaceable host.
4. **Untrusted peer input**: Message bodies, banners, tags, node descriptions, progress text, and artifact filenames originate from remote peers and MUST be treated as untrusted data with strict bounds and prompt-injection separation.

### 2.2 Security Goals

- **Authenticated onboarding**: Invite codes use RFC 9382 SPAKE2 with client-first confirmation, mandatory Ed25519 PoP, and mandatory CA-fingerprint pinning for multi-use invites. One-click LAN approval uses a 3-stage commit/reply/open X25519 handshake with strict waiting-session attempt limits (max 3 slots consumed before `ApproveReply`, never refunded on abort) and dual human confirmation of a transcript-bound 6-digit SAS.
- **Per-message sender authenticity & anti-abuse**: Every cluster message and acknowledgement is signed with a CA-issued leaf Ed25519 key, bound to `cluster_id`, `purpose`, `target_node`, `nonce`, and (for ACKs) `requester_node` and `request_hash`.
- **Member-to-member confidentiality**: Consultation (`deliver`), `progress`, and `artifact` payloads are end-to-end encrypted to the recipient's CA-bound X25519 key using HPKE (RFC 9180) inside the outer signature (Encrypt-then-Sign), with compression metadata moved inside the ciphertext.
- **Disjoint resilience (CRDT revocation + failover issuance)**: Revocations and issuance events are individually CA-signed entries forming grow-only sets (G-Set CRDTs) synced via stable digest-keyset pagination. Active-issuer failover uses CA-signed `IssuerEpochV2` with deterministic tie-breaking so surviving CA-capable nodes can take over cleanly after outages.
- **Resource & parser safety**: Closed outer maps, strict Deterministic CBOR, Verify-then-Decrypt-then-Decompress ordering, single-frame `zstd` bounds, pre-enqueue encoded size limits, two-stage fairness, and durable artifact journals prevent memory, CPU, and disk exhaustion.

### 2.3 Non-Goals & Explicit Limits

- **Same-OS-user isolation**: U.N. AgentLink does not isolate arbitrary malicious processes running as the same OS user on the same host (local keys and SQLite storage rely on OS user boundaries).
- **Compromised CA private key**: Revoking a CA-capable node (`scope = 1`) does **not** prevent a holder of `ca.key` from signing new identities or higher `IssuerEpochV2` objects. Compromise, theft, or untrusted departure of a CA-capable admin MUST be treated as CA compromise requiring rotation to a new cluster with a new CA and `cluster_id`. CLI and GUI `revoke` flows MUST display an explicit warning when targeting a CA-capable admin.
- **HPKE Base forward secrecy**: HPKE Mode Base uses each recipient's static leaf X25519 key; compromise of a node's active X25519 secret key exposes stored past ciphertexts encrypted to that key. Implementations MUST zeroize retired X25519 secret keys immediately after their grace window expires (§5.4).
- **Traffic analysis**: Packet timing and coarse ciphertext sizes between LAN peers are not hidden.

---

## 3. Encoding, Versioning & Optional Compression

### 3.1 Strict Deterministic CBOR Profile

All Protocol v2 structures MUST use **Deterministic CBOR** (RFC 8949 §4.2) with the following strict profile:

- Definite-length encodings only (indefinite-length arrays, maps, byte strings, and text strings MUST be rejected).
- Shortest possible integer encoding for lengths, map keys, and integer values.
- Integers restricted to unsigned 64-bit (`0..=u64::MAX`).
- CBOR tags, floating-point values, `null`, and `undefined` are **forbidden** and MUST be rejected.
- Map keys sorted in canonical bytewise lexicographic order of their encoded CBOR bytes.
- Duplicate map keys MUST be rejected at every nesting level.
- Text strings MUST be valid UTF-8.
- Maximum nesting depth: `16` levels.
- Optional map members (`? key: Type` in CDDL) MUST be **omitted** when absent—never encoded as `null`.
- Non-canonical encodings MUST be rejected on every parse.

Validation proceeds in three strict stages: (1) CDDL structural validation, (2) semantic validation (cross-field bounds, regex, cryptographic checks), and (3) stateful validation (DB state, revocation, epochs, replay/idempotency).

### 3.2 Closed vs. Extensible Maps & Versioning

Every `SignedEnvelopeV2` and `SignedAckV2` carries:
- `magic`: `h'55414c50'` (ASCII `"UALP"`).
- `version_major`: `2`.
- `version_minor`: senders emit `0`; receivers accept any `version_minor >= 0` within `version_major == 2`.

Map extensibility rules:
- **Closed maps (MUST reject unknown keys)**: `SignedEnvelopeV2`, `SignedAckV2`, `HpkeInnerV2`, all CA-signed objects (`RevocationEntryV2`, `RevocationCheckpointV2`, `IssuerEpochV2`, `IssuanceEventV2`, `CertEpochV2`, `RenewResponseV2`), the AEAD-protected `CaBackupV2` outer/inner maps, and all TCP `OnboardingFrame` messages.
- **Inner payload maps (within `version_major = 2`)**: Receivers MUST ignore unknown optional keys inside top-level inner payload maps (`DeliverV2`, `InfoQueryV2`, `InfoSnapshotV2`, `ProgressV2`, `ArtifactV2`, `StateSyncReqV2`, `StateSyncBundleV2`, `RenewRequestV2`, `RenewCommitV2`) while rejecting unknown `version_major` values. Nested helper maps (`SessionClaimV2`, `ArtifactAckDetailV2`, `EncryptedBlobV2`) are closed within minor `0`.

Transport bindings SHOULD embed `version_major` (`v2`) in routing keys (see [zenoh-transport.md](zenoh-transport.md#2-key-expressions--major-version-isolation)).

### 3.3 Compression (`zstd`) & Oracle Prevention

To prevent pre-encryption compression-ratio oracles on interactive messages:
- `deliver` (`2`) and `progress` (`3`) **MUST** use `compression = 0` (`none`).
- `artifact` (`4`) **MAY** opt into `compression = 1` (`zstd`) when explicitly enabled by the sender (warn users against compressing mixed secret + untrusted input).
- Unencrypted purposes (`info`, `state_sync`, `ca_renew`, `ca_renew_commit`) **MAY** use `compression = 1` when `len(raw_cbor) > 1024` and compression strictly shrinks the payload.

For **HPKE-encrypted** purposes (`encryption == 1`), outer `SignedEnvelopeV2` keys `12` (`compression`) and `13` (`uncompressed_len`) MUST be `0`. The actual compression flag and length reside **inside** the HPKE plaintext:

```cddl
HpkeInnerV2 = {
  1: CompressionV2,          ; 0=none (mandatory for deliver/progress), 1=zstd (artifact opt-in)
  2: uint,                   ; uncompressed_len (exact length of decoded inner CBOR)
  3: bstr,                   ; inner CBOR bytes (raw or single-frame zstd)
}
```

**Verify-then-Decrypt-then-Decompress Rule (mandatory):**
1. Receivers MUST finish size, CBOR, header, certificate, revocation, replay, and Ed25519 signature checks **before** invoking HPKE decryption or `zstd` decompression.
2. For `encryption == 1`, complete HPKE decryption and decode `HpkeInnerV2` before invoking `zstd`.
3. Confirm `uncompressed_len <= max_decoded_size(purpose)` (§5.1) before allocating decompression buffers.
4. When `compression == 0`, plaintext byte length MUST equal `uncompressed_len`.
5. When `compression == 1`:
   - `len(compressed_bytes)` MUST be strictly less than `uncompressed_len`.
   - Exactly **one** `zstd` frame; NO skippable frames, NO external dictionaries, NO trailing bytes.
   - Frame declared window size `<= min(max_decoded_size(purpose), 4_194_304)`.
   - If frame header carries content size, it MUST equal `uncompressed_len`.
   - Decompressor MUST hard-cap output at `uncompressed_len` and reject any mismatch.

---

## 4. Cryptographic Primitives & Domain Separation

### 4.1 Algorithms

| Function | Algorithm | Reference / Requirement |
|---|---|---|
| Signatures (CA, leaf, envelope, ACK, PoP, CRDT) | Ed25519 | RFC 8032; **strict verification** (canonical `S`, reject small-order/identity public keys) |
| End-to-end payload encryption | HPKE Mode Base (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM`) | RFC 9180 |
| Ephemeral key agreement (LAN approval) | X25519 | RFC 7748 (reject all-zero shared secrets) |
| Invite PAKE | SPAKE2 over `edwards25519` | RFC 9382 (`M`/`N` constants, 8-byte LE `len()`, prime-order checks) |
| Hashing | SHA-256 | FIPS 180-4 |
| Key derivation | HKDF-SHA256 | RFC 5869 |
| MAC | HMAC-SHA256 | RFC 2104 |
| AEAD (onboarding & CA backup) | AES-256-GCM (12-byte nonce, 16-byte tag) | NIST SP 800-38D |
| Password-based KDF (CA backup v2) | PBKDF2-HMAC-SHA256 (`600_000..=5_000_000` iterations) | RFC 8018 |

All nonces, salts, invite IDs, request IDs, renewal IDs, commitment blinds, and certificate serial numbers MUST come from an OS CSPRNG.

### 4.2 Domain Separation Prefixes

Every application-level signature, HMAC, HKDF `info`, and canonical digest MUST start with a unique NUL-terminated ASCII prefix (RFC 9382 native `"ConfirmationKeys"` is used only as noted in §7.1):

| Prefix (literal bytes) | Usage |
|---|---|
| `b"UAL-v2-envelope\x00"` | `SignedEnvelopeV2` Ed25519 signature input |
| `b"UAL-v2-hpke\x00"` | HPKE `info` parameter for `SignedEnvelopeV2` encryption |
| `b"UAL-v2-ack\x00"` | `SignedAckV2` Ed25519 signature input |
| `b"UAL-v2-pake-pw\x00"` | SPAKE2 password derivation input |
| `b"UAL-v2-pake-aead\x00"` | HKDF `info` for invite `k_aead` |
| `b"UAL-v2-invite-cert\x00"` | AEAD AAD for encrypted invite certificate response |
| `b"UAL-v2-invite-pop\x00"` | Invite Ed25519 proof of possession |
| `b"UAL-v2-approve-commit\x00"` | 3-stage approval commitment hash |
| `b"UAL-v2-approve-pop\x00"` | One-click approval Ed25519 proof of possession |
| `b"UAL-v2-approve-aead\x00"` | HKDF `info` and AAD for approval `k_aead` |
| `b"UAL-v2-approve-confirm\x00"` | HKDF `info` and HMAC prefix for `JoinerConfirm` |
| `b"UAL-v2-enroll-commit\x00"` | HKDF `info` and HMAC prefix for `EnrollCommit` |
| `b"UAL-v2-sas\x00"` | 6-digit Short Authentication String derivation |
| `b"UAL-v2-renew-pop\x00"` | New Ed25519 key PoP inside `RenewRequestV2` |
| `b"UAL-v2-renew-resp\x00"` | CA signature over `RenewResponseV2` |
| `b"UAL-v2-revocation-entry\x00"` | CA signature over `RevocationEntryV2` |
| `b"UAL-v2-revocation-checkpoint\x00"` | CA signature over `RevocationCheckpointV2` |
| `b"UAL-v2-set-hash\x00"` | Canonical sorted-digest set hash (`revocation_set_hash` / `issuance_set_hash`) |
| `b"UAL-v2-issuer-epoch\x00"` | CA signature over `IssuerEpochV2` |
| `b"UAL-v2-issuance-event\x00"` | CA signature over `IssuanceEventV2` |
| `b"UAL-v2-cert-epoch\x00"` | CA signature over `CertEpochV2` |
| `b"UAL-v2-ca-backup\x00"` | AAD for `CaBackupV2` AES-256-GCM encryption |

---

## 5. Normative Registry, `SignedEnvelopeV2` & `SignedAckV2`

### 5.1 Single Normative Purpose Registry

This table is the **single authoritative source** for purpose codes, encryption, compression, TTLs, and exact integer byte limits across all Protocol v2 specifications:

| Code | Purpose | Routing Name | Broadcast | HPKE | Compression | Default TTL | Max TTL | Max Encoded Envelope (B) | Max Decoded Payload (B) | Reply Type |
|---:|---|---|---|---|---|---:|---:|---:|---:|---|
| `1` | `info` | `node/<node>/info` | Allowed | No (`0`) | Optional | `120 s` | `300 s` | `40_960` | `32_768` | None (`put`) / `SignedEnvelopeV2(info)` (`get`) |
| `2` | `deliver` | `node/<node>/deliver` | Forbidden | **Yes (`1`)** | **Off (`0`)** | `1800 s` | `14_400 s` | `81_920` | `65_536` | `SignedAckV2` |
| `3` | `progress` | `node/<node>/progress` | Forbidden | **Yes (`1`)** | **Off (`0`)** | `120 s` | `300 s` | `12_288` | `8_192` | `SignedAckV2` |
| `4` | `artifact` | `node/<node>/artifact` | Forbidden | **Yes (`1`)** | Opt-in (`0/1`) | `300 s` | `600 s` | `2_752_512` | `2_621_440` | `SignedAckV2` |
| `5` | `ca_renew` | `ca/<admin_node>/renew` | Forbidden | No (`0`) | Optional | `60 s` | `180 s` | `20_480` | `16_384` | `SignedAckV2` |
| `6` | `state_sync` | `node/<node>/sync` | Forbidden | No (`0`) | Optional | `120 s` | `300 s` | `139_264` | `131_072` | `SignedEnvelopeV2(state_sync)` |
| `7` | `ca_renew_commit` | `ca/<admin_node>/renew_commit` | Forbidden | No (`0`) | Optional | `60 s` | `180 s` | `16_384` | `8_192` | `SignedAckV2` |

### 5.2 Common CDDL Primitives

```cddl
MagicV2            = h'55414c50'          ; ASCII "UALP"
NodeNameV2         = tstr .size (1..63)   ; ^[a-z0-9][a-z0-9-]{0,62}$, non-reserved (§6.1)
TargetNodeV2       = NodeNameV2 / "*"
MailboxIdV2        = tstr .size (1..128)  ; §6.2 ABNF
RequestIdV2        = tstr .size 32        ; ^[0-9a-f]{32}$
ClusterIdV2        = bstr .size 16
Digest256          = bstr .size 32        ; SHA-256
Ed25519PubV2       = bstr .size 32        ; raw 32-byte Ed25519 public key
Ed25519SigV2       = bstr .size 64
X25519PubV2        = bstr .size 32        ; raw 32-byte X25519 public key
CertSerialV2       = bstr .size 16        ; normalized positive BE 128-bit, MSB=0 (§6.1)
CertDerV2          = bstr .size (1..2048) ; X.509 v3 leaf certificate DER
Nonce16            = bstr .size 16
Nonce12            = bstr .size 12
CompressionV2      = 0 / 1
EncryptionV2       = 0 / 1
PurposeV2          = 1..7
AckPurposeV2       = 2 / 3 / 4 / 5 / 7
AckStatusV2        = 0..5
AckSubcodeV2       = 0..8
RevScopeV2         = 1..3                 ; 1=node, 2=pubkey, 3=certificate
IssuanceKindV2     = 1..3                 ; 1=enroll, 2=renew, 3=reissue
DeliveryModeV2     = 0 / 1                ; 0=inbox_only, 1=auto
BackupIterationsV2 = 600000..5000000
```

### 5.3 `SignedEnvelopeV2` (Closed Map)

```cddl
SignedEnvelopeV2 = {
  1: MagicV2,                ; h'55414c50'
  2: 2,                      ; version_major = 2
  3: uint,                   ; version_minor (emit 0; accept >= 0)
  4: PurposeV2,              ; purpose (§5.1)
  5: ClusterIdV2,            ; cluster_id
  6: NodeNameV2,             ; sender_node
  7: TargetNodeV2,           ; target_node ("*" only when purpose == 1)
  8: CertDerV2,              ; sender_cert_der
  9: Nonce16,                ; unique nonce per logical send
 10: uint,                   ; issued_at (Unix seconds)
 11: uint,                   ; expires_at (Unix seconds)
 12: CompressionV2,          ; 0=none (MUST be 0 when encryption == 1)
 13: uint,                   ; uncompressed_len (MUST be 0 when encryption == 1)
 14: EncryptionV2,           ; 0=none, 1=HPKE (MUST match §5.1)
 15: bstr .size (0 / 32),    ; hpke_enc (0B if enc=0, 32B if enc=1)
 16: bstr .size (0 / 32),    ; recipient_key_id = SHA-256(target enc_x25519_pub) (0B if enc=0, 32B if enc=1)
 17: bstr,                   ; payload_bytes (unencrypted CBOR/zstd, OR HPKE ciphertext of HpkeInnerV2)
 18: Ed25519SigV2,           ; Ed25519 over b"UAL-v2-envelope\x00" || canonical_cbor(keys 1..17)
}
```

When `encryption == 1`, HPKE `Seal` encrypts canonical `HpkeInnerV2` bytes to the recipient certificate's `enc_x25519_pub` with:
- `info = b"UAL-v2-hpke\x00" || cluster_id`
- `aad  = canonical_cbor([cluster_id, purpose, sender_node, target_node, nonce, recipient_key_id])`

**Recipient certificate selection rule**: Senders MUST encrypt only to a target leaf certificate that is CA-verified, within its validity window, not revoked, not under duplicate-name conflict (§6.3), and has the highest known `cert_seq`.

### 5.4 Mandatory 10-Step Envelope Verification Pipeline

Every handler MUST execute these steps in exact order (checked/saturated timestamp arithmetic) and **MUST NOT emit a signed ACK on failures in steps 1–7**:

1. Check raw encoded byte length `<= max_encoded_envelope(purpose)` (§5.1) **before** enqueueing or parsing.
2. Decode outer bytes as strict Deterministic CBOR (§3.1) as a **closed map** (`1..18`); reject unknown or missing keys.
3. Verify `magic`, `version_major == 2`, `purpose` matches handler, `encryption` matches §5.1 (and `hpke_enc`/`recipient_key_id` lengths match `encryption`; `compression == 0` and `uncompressed_len == 0` when `encryption == 1`), `cluster_id` equals local cluster ID, and `target_node` equals local node name (or `"*"` only for `purpose == 1`).
4. Check timestamps against local wall clock `now`:
   - `expires_at > issued_at` and `expires_at - issued_at <= max_ttl(purpose)`.
   - `issued_at <= now.saturating_add(300)` (5-minute forward clock-skew tolerance).
   - `expires_at >= now.saturating_sub(60)` (60-second in-flight grace; consultation expiry re-checked strictly on commit in §8.1).
   - Record clock-skew diagnostic when `|issued_at - now| > 60`.
5. Validate `sender_cert_der` directly against local `ca.pem`:
   - X.509 v3 Ed25519, `BasicConstraints CA:FALSE`, `KeyUsage: digitalSignature`, `EKU` containing `id-kp-clientAuth` and `id-kp-serverAuth`, **exactly one** `CN` equal to `sender_node`, valid `LeafExtV2` (§6.1).
   - Validity window: `not_before <= now.saturating_add(300)` and `now.saturating_sub(60) <= not_after`.
   - Bounded LRU cert cache keyed by `SHA-256(sender_cert_der)` is allowed, **but MUST re-check validity window, revocation, and conflict status on every message**.
6. **Uniform revocation & conflict check (side-effect-free)**: Match `sender_node`, `pubkey_sha256`, and normalized `cert_serial` against the local G-Set CRDT revocation store (§6.4). On match, drop silently (do NOT close unrelated TLS sessions; TLS disconnect occurs ONLY when the certificate presented on that specific TLS connection itself matches a revocation entry). Also reject `deliver`/`progress`/`artifact`/`ca_renew`/`auto`-wake if `sender_node` is in duplicate-name conflict (§6.3).
7. Verify `signature` (`key 18`) with strict Ed25519 over `b"UAL-v2-envelope\x00" || canonical_cbor(keys 1..17)`.
8. **Replay cache check**: Look up `(sender_node, purpose, nonce)` in the bounded replay cache (unexpired entries MUST NOT be evicted early; reject new uncached sends when a sender's quota is full). States are `InFlight` and `Completed`:
   - If `InFlight` with same `request_hash`, wait briefly or drop cleanly.
   - If `Completed` with same `request_hash`, regenerate a fresh `SignedAckV2` using the cached business outcome and **current** `issued_at`. (Transient `overloaded` is never cached as `Completed`.)
   - If present with differing `request_hash`, return `status = 5 (invalid), subcode = 6 (replay_mismatch)`.
   - Durable business-level idempotency (`transfer_id` / `renewal_id` / `request_id + seq` / `artifact`) remains authoritative across daemon restarts.
9. If `encryption == 1`:
   - Look up local X25519 secret key matching `recipient_key_id`. Retain the immediately superseded X25519 secret key for **`2_160 s`** after publishing a replacement certificate (unless retired via emergency `scope = 2` revocation, in which case zeroize immediately).
   - If `recipient_key_id` is unknown or expired, return `SignedAckV2 { status: 2 (rejected), subcode: 8 (stale_recipient_key) }`; sender refreshes `info` and re-encrypts using the same logical ID (`transfer_id`, etc.) and a fresh `nonce`.
   - HPKE-open `payload_bytes` and decode closed `HpkeInnerV2`. Enforce `compression = 0` for `deliver`/`progress`.
10. Verify `uncompressed_len <= max_decoded_size(purpose)`, decompress if `compression == 1` per §3.3, and decode the inner payload as strict Deterministic CBOR (ignoring unknown optional top-level keys within `version_major = 2`).

### 5.5 `SignedAckV2` (Closed Map)

Responses to `deliver`, `progress`, `artifact`, `ca_renew`, and `ca_renew_commit` use `SignedAckV2`:

```cddl
SignedAckV2 = {
  1: MagicV2,                ; h'55414c50'
  2: 2,                      ; version_major = 2
  3: uint,                   ; version_minor = 0
  4: AckPurposeV2,           ; 2 | 3 | 4 | 5 | 7
  5: ClusterIdV2,            ; cluster_id
  6: NodeNameV2,             ; responder_node
  7: NodeNameV2,             ; requester_node (MUST match envelope sender_node)
  8: CertDerV2,              ; responder_cert_der
  9: Nonce16,                ; request_nonce (envelope key 9)
 10: Digest256,              ; request_hash = SHA-256(exact raw SignedEnvelopeV2 bytes)
 11: AckStatusV2,            ; status
 12: AckSubcodeV2,           ; subcode
 13: uint,                   ; issued_at (Unix seconds)
 14: bstr .size (0..16384),  ; detail_cbor (empty bstr when no detail)
 15: Ed25519SigV2,           ; Ed25519 over b"UAL-v2-ack\x00" || canonical_cbor(keys 1..14)
}
```

**Mandatory ACK verification pipeline (requester side):**
1. Raw byte length `<= 20_480`; decode as closed Deterministic CBOR map (`1..15`).
2. Verify `magic`, `version_major == 2`, `purpose`, `cluster_id`, `requester_node == local_node`, `responder_node == expected_target_node`, `request_nonce == sent_nonce`, and `request_hash == SHA-256(sent_raw_envelope)`.
3. Verify `issued_at` within `now ± 300 s` (and `issued_at >= sent_at.saturating_sub(300)`).
4. Validate `responder_cert_der` against `ca.pem`, `CN == responder_node`, validity window, and revocation store.
5. Verify strict Ed25519 signature over `b"UAL-v2-ack\x00" || canonical_cbor(keys 1..14)`.

**Status & subcode matrix:**

| `status` | Name | Meaning | Sender Default Action |
|---:|---|---|---|
| `0` | `ok` | Operation committed | Mark complete |
| `1` | `duplicate` | Identical operation already committed | Treat as success; inspect `detail_cbor` |
| `2` | `rejected` | Business rule rejected | Stop blind retry (except `subcode = 5` → issuer rediscovery, `subcode = 8` → refresh `info` & re-encrypt) |
| `3` | `overloaded` | Verified request hit downstream limit (rate-limited) | Exponential backoff within TTL |
| `4` | `revoked` | Caller revoked (emitted only when applicable post-check; default step 6 drops silently) | Halt auto-retry; surface error |
| `5` | `invalid` | Malformed inner payload, conflict, or replay mismatch | Stop retrying; record diagnostic |
| *(timeout)* | — | Outcome uncertain | Retry with **identical** logical ID |

| `subcode` | Name | Typical Status |
|---:|---|---|
| `0` | `none` | `ok`, `duplicate`, `overloaded`, `revoked` |
| `1` | `request_closed` | `rejected` (`reply`, `progress`, `artifact`) |
| `2` | `quota_exceeded` | `rejected` (`artifact`, `deliver`) |
| `3` | `id_conflict` | `invalid` / `rejected` (same ID, differing content/digest) |
| `4` | `mailbox_not_found` | `rejected` (`deliver`) |
| `5` | `not_active_issuer` | `rejected` (`ca_renew` / `ca_renew_commit`; `detail_cbor` carries latest `IssuerEpochV2`) |
| `6` | `replay_mismatch` | `invalid` |
| `7` | `clock_skew` | `rejected` / `invalid` |
| `8` | `stale_recipient_key` | `rejected` (`deliver`, `progress`, `artifact`) |

---

## 6. Identity, Multi-Admin Failover & G-Set CRDT Revocation

### 6.1 Canonical Node Identity & Certificate Profile

- **`NodeNameV2`**: ASCII lowercase `^[a-z0-9][a-z0-9-]{0,62}$` (`1..=63` bytes). Reserved names forbidden: `admin`, `ca`, `cluster`, `revoked`, `authorized`, `operators`, `retired`, `system`, `all`.
- **`pubkey_sha256`**: `SHA-256(raw 32-byte Ed25519 public key)` (never DER SPKI).
- **`ca_pubkey_hash`**: `SHA-256(raw 32-byte CA Ed25519 public key)`.
- **`cert_serial`**: Positive 128-bit random integer with MSB cleared (`0x00..=0x7F` in byte 0, non-zero overall). When converting from ASN.1 DER INTEGER, strip any leading `0x00` sign byte and left-zero-pad to exactly `16` bytes big-endian. Reject all-zero serials and verify uniqueness against all known `IssuanceEventV2` and `RevocationEntryV2` records.
- **Certificate profile (both TLS & envelope layers)**: X.509 v3 Ed25519, `BasicConstraints CA:FALSE`, `KeyUsage: digitalSignature`, `EKU: id-kp-clientAuth, id-kp-serverAuth`, exactly one `CN = node_name`, and non-critical extension OID `1.3.6.1.4.1.59999.2.1` (placeholder arc, fixed in `un-agent-link-protocol::LEAF_EXT_OID`) containing closed Deterministic CBOR:

```cddl
LeafExtV2 = {
  1: X25519PubV2,            ; enc_x25519_pub (HPKE recipient key)
  2: uint,                   ; cert_seq (0 on initial enroll, strictly +1 per renewal/reissue)
  3: Digest256,              ; initial_pubkey_sha256 (preserved across renewals & reissues)
}
```

### 6.2 Mailbox Identity & Canonical Addressing

Internal key: `MailboxKey = (owner_node: NodeNameV2, mailbox_id: MailboxIdV2)`.

`mailbox_id` syntax:
- Fixed mailbox: `^[a-z0-9][a-z0-9_-]{0,62}$`
- Leased session: `^~[a-z0-9][a-z0-9_-]{0,31}/[0-9a-f]{8}$`

Canonical display and addressing format uses `/` (disallowed in `NodeNameV2`):
- Fixed: `<owner_node>/<mailbox_id>` (e.g., `alpha/codex`, `alpha-beta/codex`, `alpha/beta-codex`)
- Leased: `<owner_node>/~<agent>/<8-hex>` (e.g., `alpha/~codex/3f9a1c02`)

Wire ownership always derives from `envelope.sender_node` and `envelope.target_node`.

### 6.3 Multi-Admin Failover (`IssuerEpochV2`, `IssuanceEventV2`, `CertEpochV2`)

Any node holding `ca.key` is a **CA-capable admin node**.
- **Daily messaging** (`info`, `deliver`, `progress`, `artifact`, local MCP): Requires zero admin nodes.
- **Emergency revocation** (`revoke`): May be signed immediately by **any** CA-capable admin.
- **Certificate renewal** (`ca_renew`): Self-authenticating; served by whichever issuer is active.
- **Active-issuer failover (`IssuerEpochV2`)**: Normally one active issuer serves enrollments/renewals/reissues. During an outage, any surviving CA-capable admin executes `ca promote` to sign `issuer_epoch = local_max + 1`.

**Deterministic tie-breaking (split-brain convergence)**:
- Rank valid `IssuerEpochV2` objects by total order `(issuer_epoch, SHA-256(canonical_cbor(IssuerEpochV2)))`. All nodes select the unique maximum.
- If two distinct `active_issuer_node` values share the same highest `issuer_epoch`, **both** halt new issuance immediately, emit a diagnostic alert, and require an operator to run `ca promote` (`max + 1`) after partition heal.
- On startup or after prolonged isolation, a CA-capable admin MUST sync `IssuerEpochV2` with reachable peers before issuing.

```cddl
IssuerEpochV2 = {
  1: ClusterIdV2,
  2: uint,                   ; issuer_epoch (strictly monotonic)
  3: NodeNameV2,             ; active_issuer_node
  4: uint,                   ; issued_at
  5: Ed25519SigV2,           ; CA sig over b"UAL-v2-issuer-epoch\x00" || canonical_cbor(keys 1..4)
}

IssuanceEventV2 = {
  1: ClusterIdV2,
  2: NodeNameV2,
  3: Digest256,              ; initial_pubkey_sha256
  4: Digest256,              ; current_pubkey_sha256
  5: CertSerialV2,           ; cert_serial
  6: uint,                   ; cert_seq (0=initial, >=1=renew/reissue)
  7: IssuanceKindV2,         ; 1=enroll, 2=renew, 3=reissue
  8: uint,                   ; not_after (Unix seconds)
  9: NodeNameV2,             ; issued_by_admin
 10: uint,                   ; issuer_epoch
 11: uint,                   ; issued_at
 12: Ed25519SigV2,           ; CA sig over b"UAL-v2-issuance-event\x00" || canonical_cbor(keys 1..11)
}

CertEpochV2 = {
  1: ClusterIdV2,
  2: uint,                   ; cert_epoch (monotonic; triggers fleet-wide jittered renewal 0..=300s)
  3: uint,                   ; issued_at
  4: Ed25519SigV2,           ; CA sig over b"UAL-v2-cert-epoch\x00" || canonical_cbor(keys 1..3)
}
```

**Conflict detection (fail-closed)**: If `IssuanceEventV2` sync or any received `LeafExtV2.initial_pubkey_sha256` reveals two different `initial_pubkey_sha256` values (or conflicting serial/sequence records) among **active** (unrevoked and unexpired) certificates/issuance events for the same `node_name`, peers mark that `node_name` as `conflicted`, block `deliver`/`progress`/`artifact`/`ca_renew`/`auto`-wake for it, and surface an admin resolution prompt (`revoke --serial` on the unwanted certificate). Once the unwanted certificate is revoked or expired, the conflict clears automatically.

### 6.4 G-Set CRDT Revocation & Daemon Trust States

```cddl
RevocationEntryV2 = {
  1: ClusterIdV2,
  2: RevScopeV2,             ; 1=node, 2=pubkey, 3=certificate
  3: NodeNameV2,             ; target_node (informative label when scope is 2 or 3)
  4: bstr .size (0 / 32),    ; pubkey_sha256 (32B iff scope == 2; 0B otherwise)
  5: bstr .size (0 / 16),    ; cert_serial (16B iff scope == 3; 0B otherwise)
  6: NodeNameV2,             ; revoked_by_admin
  7: uint,                   ; revoked_at (Unix seconds)
  8: tstr .size (0..128),    ; reason (non-sensitive summary; reject C0/C1/ESC/BiDi/ZW/invisible chars)
  9: uint,                   ; cert_not_after (REQUIRED > 0 iff scope == 3; 0 otherwise)
 10: Ed25519SigV2,           ; CA sig over b"UAL-v2-revocation-entry\x00" || canonical_cbor(keys 1..9)
}

RevocationCheckpointV2 = {
  1: ClusterIdV2,
  2: uint,                   ; entry_count
  3: Digest256,              ; revocation_set_hash
  4: uint,                   ; issued_at
  5: Ed25519SigV2,           ; CA sig over b"UAL-v2-revocation-checkpoint\x00" || canonical_cbor(keys 1..4)
}
```

Canonical digests and pruning:
- **`entry_digest`** (for both `RevocationEntryV2` and `IssuanceEventV2`): `SHA-256(canonical_cbor(full_signed_entry))`.
- **`set_hash`**: `SHA-256(b"UAL-v2-set-hash\x00" || concat(sorted_unique_entry_digests))` (empty set = `SHA-256(b"UAL-v2-set-hash\x00")`).
- **Deterministic pruning**: Revocation checks MUST honor every retained entry without trusting a self-reported `cert_not_after` to bypass revocation. `scope = 3 (certificate)` entries MAY be pruned only once `now > not_after + 86_400` (24 h past the authoritative `not_after` of the target certificate or matching `IssuanceEventV2`; if the target issuance record is unavailable, retain the entry conservatively). Re-inserting an already-expired `scope = 3` entry is ignored. `scope = 1` and `scope = 2` entries are retained permanently.
- **Persistence & external floor**: Store verified entries, `revocation_entry_count_floor`, `revocation_set_hash`, `issuance_set_hash`, `initialized` marker, and optional `RevocationCheckpointV2` in SQLite. Also mirror `{ initialized, revocation_floor, revocation_set_hash, last_checkpoint }` to an OS-protected external marker file/keystore outside SQLite to detect DB deletion or rollback. (`revoked.json` is an exported mirror only.)

**Daemon trust states:**

| State | Allowed Traffic | Entry / Exit Condition |
|---|---|---|
| `Healthy` | All purposes (`1..=7`) | Normal operation |
| `BootstrapSyncRequired` | Outbound/inbound `state_sync` (`6`) and `info` (`1`) only | Immediately after enrollment; exits once revocation & issuance set hashes match issuer/peer |
| `RecoverySyncOnly` | Outbound `state_sync` (`6`) and responses only | Triggered when DB state is missing/corrupted or below external floor; exits once union satisfies floor (or operator explicitly approves single-peer recovery with logged warning) |
| `RestoredHold` | `state_sync` (`6`) and `info` (`1`); **NO issuance (`standby`)** | Triggered after `CaBackupV2` restore; exits to standby `Healthy` after full sync, and requires explicit `ca promote` to issue |

---

## 7. Onboarding, Two-Phase Renewal & CA Backup

### 7.0 Common TCP Onboarding Framing

```text
frame = u32_be(cbor_len) || canonical_cbor(OnboardingFrame)
```

`cbor_len` covers the CBOR payload bytes only (excluding the 4-byte length prefix).
- Pre-auth frame cap: `4_096` bytes. Encrypted certificate response frame cap: `65_536` bytes.
- Network I/O step timeout: `10 s`. Human SAS confirmation timeout: separate `120 s` timer.

```cddl
EncryptedBlobV2 = {
  1: Nonce12,
  2: bstr .size (16..65000), ; AES-256-GCM ciphertext + 16-byte tag
}

OnboardingError = {
  1: 1..10,                  ; 1=bad_frame, 2=expired, 3=rate_limited, 4=auth_failed,
                             ; 5=name_unavailable, 6=not_active_issuer, 7=attempts_exhausted,
                             ; 8=sas_mismatch, 9=conflict, 10=internal
  2: tstr .size (0..128),
}

CertBundlePlaintextV2 = {
  1: ClusterIdV2,
  2: NodeNameV2,             ; admin_node
  3: bstr .size (1..2048),   ; ca_pem
  4: CertDerV2,              ; issued node_cert_der
  5: IssuerEpochV2,
  6: CertEpochV2,
  7: uint,                   ; revocation_entry_count
  8: Digest256,              ; revocation_set_hash
  9: uint,                   ; issuance_event_count
 10: Digest256,              ; issuance_set_hash
 11: tstr .size (0..256),    ; cluster_description
}

InviteInfoReq    = { ? 1: bstr .size 16 }
InviteInfoResp   = { 1: ClusterIdV2, 2: bstr .size 16, 3: NodeNameV2, 4: uint, 5: uint } ; 5 = max_uses (>= 1)
PakeHello        = { 1: bstr .size 16, 2: NodeNameV2, 3: Ed25519PubV2, 4: X25519PubV2, 5: bstr .size 32, 6: Ed25519SigV2 }
PakeReply        = { 1: bstr .size 32, 2: Digest256, 3: Nonce16 }
PakeConfirm      = { 1: Digest256 }
PakeCertResponse = { 1: Digest256, 2: EncryptedBlobV2 }

ApproveCommit       = { 1: bstr .size 16, 2: NodeNameV2, 3: ClusterIdV2, 4: Digest256, 5: Digest256 }
ApproveReply        = { 1: NodeNameV2, 2: X25519PubV2, 3: Ed25519PubV2, 4: X25519PubV2, 5: Digest256, 6: Ed25519SigV2 }
ApproveOpen         = { 1: X25519PubV2, 2: Digest256 }
JoinerConfirm       = { 1: Digest256 }
ApproveCertResponse = { 1: EncryptedBlobV2 }

EnrollCommit    = { 1: Digest256, 2: Digest256 } ; [cert_sha256, commit_mac]
EnrollCommitAck = { 1: Digest256 }               ; cert_sha256 confirmed

OnboardingFrame =
    { 1: 1,  2: InviteInfoReq }
  / { 1: 2,  2: InviteInfoResp }
  / { 1: 3,  2: PakeHello }
  / { 1: 4,  2: PakeReply }
  / { 1: 5,  2: PakeConfirm }
  / { 1: 6,  2: PakeCertResponse }
  / { 1: 7,  2: ApproveCommit }
  / { 1: 8,  2: ApproveReply }
  / { 1: 9,  2: ApproveOpen }
  / { 1: 10, 2: JoinerConfirm }
  / { 1: 11, 2: ApproveCertResponse }
  / { 1: 12, 2: EnrollCommit }
  / { 1: 13, 2: EnrollCommitAck }
  / { 1: 16, 2: OnboardingError }
```

*(Note: `msg_type` `14..=15` are reserved.)*

Because `CertBundlePlaintextV2` carries set counts and hashes rather than bulk entries, newly enrolled nodes start in `BootstrapSyncRequired` (§6.4) and complete `state_sync` before entering `Healthy`.

### 7.1 Invite Flow (RFC 9382 SPAKE2 + PoP + Two-Phase Enroll)

- Default `max_uses = 1`. When `max_uses > 1`, distributing an invite string/QR embedding the **full 32-byte `ca_pubkey_hash`** is **REQUIRED** (bare codes MUST be rejected for multi-use invites, and joiners receiving `InviteInfoResp.max_uses > 1` MUST abort unless a matching full 32-byte `ca_pubkey_hash` pin was provided).
- `normalized_code`: strip ASCII whitespace and hyphens (`-`), uppercase ASCII letters (Base32 alphabet `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`, **REQUIRED** `>= 10` chars; 6-digit numeric codes allowed for short-lived LAN invites).
- RFC 9382 SPAKE2 (`edwards25519`, standard `M`/`N` points, 8-byte little-endian `len()` in `TT`):
  1. Validate `pA`/`pB` as non-identity prime-order points.
  2. Derive 64-byte scalar seed via HKDF-SHA256(`salt = invite_id`, `ikm = SHA-256(b"UAL-v2-pake-pw\x00" || cluster_id || invite_id || normalized_code)`, `info = b"UAL-v2-pake-pw\x00"`), reduce modulo group order to `w`.
  3. `idA = joiner_node`, `idB = admin_node`. Compute `K` and RFC 9382 §3.3 transcript `TT` (with `w` encoded as a 32-byte big-endian scalar).
  4. `Ke || Ka = SHA-256(TT)` (16B each).
  5. `context = canonical_cbor([2, cluster_id, invite_id, joiner_node, admin_node, joiner_ed25519_pub, joiner_enc_x25519_pub, ca_pubkey_hash, server_nonce])`, `context_hash = SHA-256(context)`.
  6. `KcA || KcB = HKDF-SHA256(ikm=Ka, salt="", info="ConfirmationKeys" || context, L=32)` (16B each, per RFC 9382 §4). `cA = HMAC-SHA256(KcA, TT)`, `cB = HMAC-SHA256(KcB, TT)`.
  7. `k_aead = HKDF-SHA256(ikm=Ke, salt=invite_id, info=b"UAL-v2-pake-aead\x00" || context_hash, L=32)`.
  8. `k_commit = HKDF-SHA256(ikm=Ke, salt=invite_id, info=b"UAL-v2-enroll-commit\x00" || context_hash, L=32)`.
  9. `enroll_pop_sig` signs `b"UAL-v2-invite-pop\x00" || CBOR([cluster_id, invite_id, joiner_node, joiner_ed25519_pub, joiner_enc_x25519_pub, pA])`.
  10. `PakeCertResponse` AEAD AAD = `b"UAL-v2-invite-cert\x00" || context_hash`.
- **Anti-enumeration & DoS**: Atomically reserve a failure slot **before** checking `cA` (refunded on success). Return detailed node-name availability errors **only after** `cA` verifies. Max 8 concurrent handshakes; joiner halts after 3 failures per code.
- **Two-phase persistence**: `Pending -> Reserved -> Issued -> Confirmed`. Admin persists `IssuanceEventV2` in the **same DB transaction** as issuing the cert (before sending `PakeCertResponse`). Retry matches `(invite_id, joiner_node, joiner_ed25519_pub, joiner_enc_x25519_pub)` and returns the identical cert even after `max_uses` is consumed. `EnrollCommit` carries `commit_mac = HMAC-SHA256(k_commit, b"UAL-v2-enroll-commit\x00" || context_hash || cert_sha256)` and receives `EnrollCommitAck` (first valid signed envelope from the new cert also marks `Confirmed`).

### 7.2 One-Click LAN Approval (3-Stage Committed X25519 + Attempt-Capped SAS)

1. **UDP Beacon (unauthenticated)**: `{ magic, version_major: 2, node_name, listen_port, request_id (16B) }`. No secrets.
2. **Waiting-session attempt cap (CRITICAL)**: The joiner maintains a cap of **at most 3 attempt slots per operator-initiated waiting session** (not per IP or `request_id`). At most **1** handshake may advance past Stage 1 at any time. The joiner MUST atomically consume 1 slot **before** sending `ApproveReply`; any connection closing or failing before a valid `ApproveOpen` **MUST NOT** refund the slot. On exhausting 3 slots, the joiner MUST stop listening, alert the operator, and require explicit local restart.
3. **Stage 1 (`ApproveCommit`)**: `commit = SHA-256(b"UAL-v2-approve-commit\x00" || CBOR([request_id, admin_node, cluster_id, ca_pubkey_hash, admin_x25519_pub, r_a]))` (`r_a`: 32B CSPRNG).
4. **Stage 2 (`ApproveReply`)**: `enroll_pop_sig` signs `b"UAL-v2-approve-pop\x00" || CBOR([commit, joiner_node, joiner_x25519_pub, joiner_ed25519_pub, joiner_enc_x25519_pub, r_j])` (`r_j`: 32B CSPRNG).
5. **Stage 3 (`ApproveOpen`)**: Joiner verifies `commit` **before** deriving or displaying SAS.
6. **Keys & SAS** (reject all-zero X25519 output):
   - `transcript = SHA-256(CBOR([request_id, cluster_id, ca_pubkey_hash, admin_node, joiner_node, commit, r_a, r_j, admin_x25519_pub, joiner_x25519_pub, joiner_ed25519_pub, joiner_enc_x25519_pub]))`
   - `k_aead = HKDF-SHA256(salt=request_id, ikm=shared, info=b"UAL-v2-approve-aead\x00" || transcript, L=32)`
   - `k_confirm_j = HKDF-SHA256(salt=request_id, ikm=shared, info=b"UAL-v2-approve-confirm\x00" || transcript, L=32)`
   - `k_commit = HKDF-SHA256(salt=request_id, ikm=shared, info=b"UAL-v2-enroll-commit\x00" || transcript, L=32)`
   - `sas_bytes = HKDF-SHA256(salt=request_id, ikm=shared, info=b"UAL-v2-sas\x00" || transcript, L=4)`
   - `sas_code = format!("{:03}-{:03}", (u32_be(sas_bytes) % 1_000_000) / 1000, u32_be(sas_bytes) % 1000)`
7. **Dual confirmation & cert issuance**: Both displays show `admin_node`, `joiner_node`, short `ca_pubkey_hash` (first 8 hex), and `sas_code`. Waiting node sends `JoinerConfirm` (`HMAC-SHA256(k_confirm_j, b"UAL-v2-approve-confirm\x00" || transcript)`) only after local approval. Admin persists `IssuanceEventV2` before sending `ApproveCertResponse` (AAD = `b"UAL-v2-approve-aead\x00" || transcript`) only after verifying `JoinerConfirm`, active-issuer status, non-revoked/non-active checks, and explicit admin confirmation matching `joiner_node` + `sas_code`. Retries use fresh keys and blinds.

### 7.3 Joiner Verification Checklist (Invite & Approve)

Before saving any enrolled credentials, the joiner MUST verify ALL of:
1. Confirmation MAC (`cB`) and AEAD tag.
2. `SHA-256(raw CA pubkey from ca_pem) == ca_pubkey_hash` (and matches pinned hash on multi-use invites).
3. `node_cert_der` chains to `ca_pem`, valid profile (§6.1), `CN == joiner_node`, validity window.
4. Certificate's Ed25519 and X25519 public keys match the joiner's own generated keys.
5. `cluster_id`, `admin_node`, `cert_seq`, and `initial_pubkey_sha256` match expected values.
6. All embedded CA-signed objects (`IssuerEpochV2`, `CertEpochV2`) verify under `ca_pem`.

### 7.4 Two-Phase Renewal (`ca_renew` + `ca_renew_commit`) & `reissue`

```cddl
RenewRequestV2 = {
  1: bstr .size 16,          ; renewal_id (persisted before send)
  2: Ed25519PubV2,           ; new_ed25519_pubkey
  3: X25519PubV2,            ; new_enc_x25519_pub
  4: Ed25519SigV2,           ; new_pubkey_pop_sig over b"UAL-v2-renew-pop\x00" || CBOR([cluster_id, sender_node, renewal_id, new_ed25519_pubkey, new_enc_x25519_pub])
  5: uint,                   ; requested_epoch (0 for routine; current CertEpochV2.cert_epoch when responding to epoch bump)
}

RenewResponseV2 = {
  1: ClusterIdV2,
  2: NodeNameV2,
  3: bstr .size 16,          ; renewal_id
  4: Ed25519PubV2,           ; issued_ed25519_pubkey
  5: CertDerV2,              ; new_cert_der (cert_seq = old.cert_seq + 1, same initial_pubkey_sha256)
  6: CertEpochV2,
  7: IssuerEpochV2,
  8: Ed25519SigV2,           ; CA sig over b"UAL-v2-renew-resp\x00" || canonical_cbor(keys 1..7)
}

RenewCommitV2 = {
  1: bstr .size 16,          ; renewal_id
  2: Digest256,              ; SHA-256(new_cert_der)
}
```

**Security invariants (eliminating untracked certs and cross-node revocation):**
- **Pre-response recording**: The issuer MUST persist `IssuanceEventV2` and the renewal record in the **same DB transaction** BEFORE returning `RenewResponseV2`.
- **Single issuance per predecessor**: Enforce at most **one** active issued renewal per `(node_name, old_cert_serial)`. A second request with a different `renewal_id` or key for the same `old_cert_serial` returns `invalid (id_conflict)` and raises a potential key-compromise warning. **Exception**: once an uncommitted renewal exceeds pending TTL (`3_600 s`) and its uncommitted `new_cert_serial` is revoked (`new_serial_revoked`), the issuer archives that expired record and permits a replacement renewal from the still-valid predecessor using a fresh `renewal_id` (replaying the expired `renewal_id` MUST return `rejected/request_closed` and MUST NOT return the revoked certificate). Commits arriving at or after `issued_at + 3_600 s` MUST be rejected deterministically even before the sweep executes.
- **No caller-supplied serial in commit**: `RenewCommitV2` omits `old_cert_serial`; the issuer derives the serial to revoke **solely** from its persisted renewal record (matching `sender_node`, `renewal_id`, `SHA-256(sender_cert_der)`, and field `2`).
- **Persisted state machines**:
  - Node: `Prepared -> ResponseVerified -> CredentialsInstalled -> TransportReloaded -> CommitPending -> Committed` (plus persisted `applied_cert_epoch`).
  - Issuer: `IssuedPending -> CommitRecorded -> OldSerialRevocationScheduled(revoke_due_at) -> OldSerialRevoked`.
- If `revoke_due_at` (`commit + 60 s`) is missed due to restart, resume on startup and emit `RevocationEntryV2(scope = 3, cert_serial = old_serial, cert_not_after = old_not_after)`. Uncommitted renewals exceeding pending TTL (`3_600 s`) are also scheduled for `scope = 3` revocation targeting the **uncommitted `new_cert_serial`** (using its `not_after`) so the predecessor remains usable until a replacement renewal succeeds.
- **Auto-renewal threshold**: `validity_secs <= 14d` → `remaining <= validity_secs / 2`; otherwise `remaining <= min(30d, validity_secs / 3)`. Backoff persists outside TLS reload state.
- **Dedicated `reissue <node>` flow**: Uses a separate recovery invite bound to `(node_name, old_cert_serial?, next_cert_seq, preserved_initial_pubkey_sha256)`. Preserves lineage (avoiding false conflict alerts), requires old-key PoP if available or explicit operator attestation + `scope = 2` revocation of all known old keys if lost.

### 7.5 `CaBackupV2` (AEAD-Protected Closed Map)

```cddl
BackupEncryptedBlobV2 = {
  1: Nonce12,
  2: bstr .size (16..16777216), ; AES-256-GCM ciphertext + 16-byte tag (max 16 MiB)
}

CaBackupV2 = {
  1: 2,                      ; backup_format_version = 2
  2: BackupIterationsV2,     ; 600_000..=5_000_000
  3: bstr .size 16,          ; salt
  4: BackupEncryptedBlobV2,  ; AES-256-GCM(key, AAD = b"UAL-v2-ca-backup\x00" || CBOR([2, iterations, salt]))
}

CaBackupPlaintextV2 = {
  1: ClusterIdV2,
  2: bstr .size (1..2048),   ; ca_pem
  3: bstr .size (1..2048),   ; ca_key_pkcs8
  4: IssuerEpochV2,
  5: CertEpochV2,
  6: [* IssuanceEventV2],
  7: [* RevocationEntryV2],
}
```

- Passphrase minimum 12 characters (UTF-8); no silent overwrite without `--force`. Legacy 1.x backups require an explicit migration command.
- Restoring a backup **ALWAYS** places the node in `RestoredHold` as **standby** (never auto-active issuer). It MUST complete full `state_sync` (revocations, issuance events, `IssuerEpochV2`, `CertEpochV2`) and require explicit `ca promote` before issuing new certificates.

---

## 8. Consultation, Directory, Sync, Progress & Artifact Payloads

### 8.1 `DeliverV2` (`ask`, `reply`, `receipt`) — HPKE Encrypted

```cddl
DeliverV2 = {
  1: 1..5,                   ; kind (1=ask, 2=reply, 3=receipt, 4=extend, 5=cancel)
  2: bstr .size 16,          ; transfer_id (unique per sender_node)
  3: RequestIdV2,            ; request_id
  4: MailboxIdV2,            ; from_mailbox_id (owned by envelope.sender_node)
  5: MailboxIdV2,            ; to_mailbox_id (owned by envelope.target_node)
  6: tstr .size (0..16384),  ; body_utf8 (empty for receipt)
  7: uint,                   ; consultation_expires_at (Unix seconds)
  ? 8: tstr .size (0..128),  ; from_banner (untrusted advisory label)
}
```

Separate state machines:
- **Consultation**: `Open -> Answered | Expired | Cancelled`.
- **Delivery**: `Queued -> AwaitingAck -> Delivered | Uncertain | Failed`.

Mandatory invariants (single SQLite transaction):
- Consultation primary key is `(asker_node, request_id)`. Distinct `ask` with a different `transfer_id` for the same key returns `id_conflict`.
- Validation order: (1) `(sender_node, transfer_id)` deduplication (identical canonical plaintext hash → `duplicate`, differing → `invalid/id_conflict`), (2) participant/mailbox verification, (3) expiry and state checks.
- The legacy default is 1,800 seconds. Explicit deadlines remain bounded to 1–14,400 seconds. On capable nodes, omitting the deadline selects the durable request extension. Envelope lifetimes, replay checks, quotas and outbox retry limits remain bounded.
- **`reply` / `receipt` participant check**: `envelope.sender_node == original_ask.target_node`, `from_mailbox_id == original_ask.to_mailbox_id`, `to_mailbox_id == original_ask.from_mailbox_id`.
- Early valid `reply`/`progress` arriving before the sender's `ask` ACK are accepted and never reverted when the late `ask` ACK arrives.

#### Optional durable requests and cancellation

A verified, current snapshot with field 17 equal to 1 advertises this extension. Without that evidence, new remote requests require an explicit lifetime. Field 7 of a durable ask, its receipt or cancellation carries the reserved integer `253402300799`. This represents an open request without a deadline. A reply retains its own bounded transfer deadline.

The original sender may cancel an open, delivered durable ask with kind 5. Use a new transfer ID and the original request ID and mailbox pair. Field 6 uses the same generation and previous value format as kind 4, with the reserved value as the previous deadline. Omit the banner. The recipient checks the original path, generation and open state, then commits cancellation and deduplication together. A prior answer prevents cancellation. A committed cancellation prevents a later reply. The sender waits for authenticated success or duplicate confirmation. A pending change is never proof of cancellation.

#### Optional extension to §8.1 — later expiry

Peers implementing this extension also accept kind `4` in field 1. The original sender sends a fresh transfer ID, unchanged request ID and mailbox pair, field 6 equal to the original ask transfer ID (32 lowercase hex digits), a literal colon and the previous expiry in canonical unsigned decimal seconds. Field 7 carries the new absolute expiry. Omit the banner. Use the standard authenticated deliver envelope, bounded by the previous expiry. Older nodes can reject this kind. Never downgrade it to a new ask.

The recipient checks the original sender and destination, allowed mailbox, generation and previous expiry. Only an open, unexpired consultation can advance its deadline, up to 14,400 seconds from creation. Commit the change atomically with transfer deduplication. An identical retransmission receives the usual duplicate acknowledgement. No new consultation, answer or wake is created. The sender commits locally on authenticated success or duplicate while the original generation and deadline are still live. A lost acknowledgement can leave the endpoints with different deadlines. Reconcile both copies if confirmation fails.

### 8.2 `InfoQueryV2` & `InfoSnapshotV2` (`purpose = 1`)

```cddl
InfoQueryV2 = { 1: 1 }       ; discriminant = query (unicast or wildcard get)

SessionClaimV2 = {
  1: MailboxIdV2,
  2: tstr .size (0..128),    ; banner (untrusted)
  3: uint,                   ; expires_at
  4: DeliveryModeV2,
}

InfoSnapshotV2 = {
  1: 2,                      ; discriminant = snapshot (put or query reply)
  2: uint,                   ; snapshot_generation (persisted strictly monotonic counter per daemon restart)
  3: uint,                   ; snapshot_seq (monotonic within generation)
  4: uint,                   ; snapshot_expires_at
  5: tstr .size (0..256),    ; node_description (untrusted)
  6: [0*16 tstr .size (1..32)],
  7: [0*64 MailboxIdV2],
  8: [0*64 SessionClaimV2],
  9: uint,                   ; revocation_entry_count
 10: Digest256,              ; revocation_set_hash
 11: uint,                   ; issuance_event_count
 12: Digest256,              ; issuance_set_hash
 ? 13: IssuerEpochV2,
 ? 14: CertEpochV2,
 ? 15: Nonce16,              ; in_reply_to (REQUIRED on query replies; FORBIDDEN on put)
 ? 16: [0*32 {1: MailboxIdV2, 2: tstr .size (1..128), 3: uint}], ; standby
 ? 17: 1, ; durable requests and cancellation
}
```

Key 16 lists opted-in dynamic mailbox IDs, public banners and approximate
last-contact times in Unix seconds. Each ID must be unique in this list.
The signed snapshot and its certificate bound the lifetime of this evidence.
Only key 8 advertises live sessions. A standby entry grants no read, reply or
administrative rights. A recipient checks its own current registration at
delivery. Older peers ignore key 16 and cannot infer availability from it.

Signed IPC recipients send a kind 3 receipt on explicit acknowledgement.
The transfer ID is the first 16 bytes of SHA-256 over the ASCII prefix
`ual/ack/v2/` followed by the original 16-byte ask transfer ID. One record
per request generation survives retries and deadline changes. The sender
checks the authenticated peer, mailbox pair and request before interpreting
this receipt. A node's transport acknowledgement alone only confirms storage.

#### Optional session labels (2.1)

A second signed Info publication may accompany a snapshot put on the same key.
It uses a separate envelope, nonce and replay check. The original snapshot,
queries, replies and session claims keep their previous encodings.

```cddl
SessionLabels = {
  1: 3,
  2: Digest256,                      ; SHA-256 of the exact signed snapshot envelope
  3: [0*64 [0*8 tstr .size (1..48)]] ; one array per claim in snapshot order
}
```

Accept only for the current verified snapshot from the same node and leaf
certificate. Require the same number of rows as claims. A missing publication
means unknown support. An empty row means no labels. Reject expired or replayed
advertisements. A query response cannot extend their lifetime. An advertisement
received first may wait in bounded memory but cannot create a participant.
Labels are public, untrusted discovery metadata. Do not use them to authorize
delivery or automatically route a request. Older peers discard the separate
message and continue to process ordinary Info snapshots.

### 8.3 `StateSyncReqV2` & `StateSyncBundleV2` (`purpose = 6`)

Replaces offset cursors with stable **digest keyset pagination** for both G-Sets:

```cddl
StateSyncReqV2 = {
  1: 1,                                 ; discriminant = request
  2: bstr .size (0 / 32),               ; rev_after_digest (0B = start from smallest digest)
  3: 0..64,                             ; rev_max_entries (0 = skip)
  4: Digest256,                         ; requester_rev_set_hash
  5: bstr .size (0 / 32),               ; iss_after_digest (0B = start from smallest digest)
  6: 0..32,                             ; iss_max_entries (0 = skip)
  7: Digest256,                         ; requester_iss_set_hash
}

StateSyncBundleV2 = {
  1: 2,                                 ; discriminant = bundle
  2: Nonce16,                           ; in_reply_to
  3: uint,                              ; rev_total
  4: Digest256,                         ; rev_set_hash
  5: bool,                              ; rev_has_more
  6: [0*64 RevocationEntryV2],          ; strictly sorted ascending by entry_digest > rev_after_digest
  7: uint,                              ; iss_total
  8: Digest256,                         ; iss_set_hash
  9: bool,                              ; iss_has_more
 10: [0*32 IssuanceEventV2],            ; strictly sorted ascending by entry_digest > iss_after_digest
 ? 11: IssuerEpochV2,
 ? 12: CertEpochV2,
 ? 13: RevocationCheckpointV2,
}
```

Receivers verify strictly ascending `entry_digest` progression, enforce bounded page count per sync cycle, apply per-peer sync backoff (ignoring oscillating fake `set_hash` advertisements), and retain all valid CA-signed entries received even if a bundle is partial.

In `StateSyncBundleV2`, `rev_total` and `rev_set_hash` reflect the sender's active revocation set after `prune(now)`. Because peers may prune at slightly different wall-clock times, sync convergence is reached when either `set_hash` matches **or** a full keyset scan completes with zero new unexpired entries inserted.

### 8.4 `ProgressV2` — HPKE Encrypted

```cddl
ProgressV2 = {
  1: RequestIdV2,
  2: 1..64,                  ; seq (monotonic; gaps allowed; no rollback)
  ? 3: 0..100,               ; percent
  4: tstr .size (0..512),    ; message (reject C0/C1/ESC/BiDi/ZW chars)
}
```

Requires open unexpired consultation with `envelope.sender_node == original_ask.target_node`. Display state is pruned immediately when the consultation closes, while a short-lived dedup tombstone suppresses late duplicate retries.

### 8.5 `ArtifactV2` — HPKE Encrypted

```cddl
ArtifactV2 = {
  1: RequestIdV2,
  2: tstr .size (1..128),    ; safe_filename (single NFC component)
  3: Digest256,              ; sha256 of raw bytes
  4: bstr .size (0..2097152),; raw file bytes (max 2 MiB)
}

ArtifactAckDetailV2 = {
  1: tstr .size (1..128),    ; relative_name (no absolute path, username, or OS prefix)
  2: Digest256,              ; sha256
}
```

- Participant check: `envelope.sender_node` matches asker or target of an open or recently answered (`<= 300 s`) consultation.
- `safe_filename`: NFC, single component, no `/`, `\`, `..`, `.`, trailing dot/space, Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`9`, `LPT1`–`9`), `:`, `*`, `?`, `"`, `<`, `>`, `|`, or control/BiDi chars on all OSes.
- **Persistent artifact journal**: `Reserved -> Writing -> FileReady -> Committed` (or `RecoveryRequired` reconciled on startup). Local storage uses an opaque generated filename; atomic temp write + symlink check + quota reservation (default `64 MiB` total / `16 MiB` per sender, counting in-flight temps).
- Retry semantics: identical `(sender_node, request_id, safe_filename, sha256)` returns `duplicate` with original `ArtifactAckDetailV2`; conflicting digest within the same `(request_id, safe_filename)` returns `rejected (id_conflict)`.
- *Note*: `ArtifactAckDetailV2` inside `SignedAckV2` is signed, not encrypted; deployments treating filename/digest metadata as sensitive should substitute an opaque receipt ID in a future minor extension.

### 8.6 Untrusted Input, Prompt-Injection Boundary & No Downgrade

- ALL peer-origin strings (body, banner, tags, description, progress, filename) MUST be surfaced in structured data labeled `trust: "untrusted_peer"` with `sender_node`.
- `delivery_mode = 1 (auto)` SHOULD be disabled by default for new peers, gated by an explicit peer allowlist and least-privilege recipient permissions.
- Protocol v2 nodes MUST NOT automatically downgrade to Protocol v1 on failure.

---

## 9. Conformance, Test Vectors & Adversarial Test Matrix

Every deterministic fixture specifies `{ fixture_id, protocol_revision, fixed_now, initial_state, input_bytes, expected_wire_bytes, expected_result, expected_persistent_state, expected_diagnostics }`.

### 9.1 Deterministic Test Vector Categories

1. Strict CBOR (canonical encoding, omitted optional vs `null`, tags/floats/null/duplicate-key rejection, depth `16`/`17`).
2. `SignedEnvelopeV2` (outer closed map `1..18`, `recipient_key_id`, `HpkeInnerV2`, `deliver`/`progress` `compression=0`, `artifact` single-frame `zstd` + oversized-window/trailing-byte rejection).
3. `SignedAckV2` (`request_hash`, `requester_node`, `stale_recipient_key`, `detail_cbor` at `16384`/`16385`).
4. Identity, OID/EKU, `pubkey_sha256` (raw 32B), leading-zero & MSB-set ASN.1 serial normalization, `/` mailbox addressing.
5. RFC 9382 SPAKE2 (`TT`, `KcA`/`KcB`, `cA`/`cB`, `k_aead`, `k_commit`) and 3-stage committed X25519 + SAS (`NNN-NNN`).
6. G-Set CRDT `entry_digest`, `set_hash`, `scope = 1|2|3`, pruning past `cert_not_after + 86_400`, `IssuerEpochV2` tie-break.

### 9.2 Mandatory Adversarial & Fault-Injection Matrix

| Scenario | Expected Result |
|---|---|
| Repeated aborts before `ApproveOpen` during LAN approval | Joiner exhausts 3 slots, stops listening, alerts operator |
| Attacker grinds `joiner_ed25519_pub` to match SAS | Blocked by Stage-1 `ApproveCommit` and 3-slot cap |
| Multi-use invite missing full `ca_pubkey_hash` pin | Rejected by joiner |
| Uncommitted `ca_renew` repeated with new `renewal_id` / key | First event persisted; subsequent attempts rejected (`id_conflict`) |
| Malicious `RenewCommitV2` attempting to revoke another node | Field omitted on wire; issuer revokes only its recorded predecessor serial |
| `deliver` encrypted to old X25519 key right after rotation | Decrypted within `2_160 s` grace; `stale_recipient_key` after expiry |
| Two admins promote to identical `issuer_epoch` | Deterministic total order; both halt issuance on conflict until `max + 1` |
| Backup restore while another admin is active | Starts in `RestoredHold` (standby); cannot issue until sync + `ca promote` |
| Revocation DB deleted or rolled back | Detected via external floor marker; enters `RecoverySyncOnly` |
| Invalid-signature envelope bearing old revoked cert | Silently dropped; live TLS session of renewed cert unaffected |
| G-Set insertion ahead of keyset cursor during `state_sync` | Final `set_hash` check catches delta; converges completely |
| Crash between artifact `rename` and DB commit | Reconciled cleanly by artifact journal on restart |
| Valid `reply` / `progress` arrives before `ask` ACK | Accepted; late `ask` ACK does not revert `Answered` |
| Oversized `zstd` window / bomb / unknown outer key | Rejected before decryption/decompression or memory spike |
| Cross-agent MCP token access (`/mcp/B` with token A) | Rejected (`401`/`403`); foreign `Mcp-Session-Id` returns `404` |

### 9.3 Conformance Responsibility Boundaries

| Layer | Responsibility |
|---|---|
| Protocol core (`un-agent-link-protocol`) | Strict CBOR, `zstd` framing, cryptography, X.509 profile, envelope/ACK verification pipeline, pure G-Set/failover/onboarding/renewal/backup state rules, deterministic vectors |
| Transport (`un-agent-link-zenoh`) | Raw encoded size cap before enqueue, Zenoh routing/mTLS, bounded priority queues, backpressure, TLS session lifecycle separation from revoked old certs |
| Daemon / host runtime | SQLite transactions, external floor marker, replay persistence, renewal/artifact crash recovery, wall-clock timers, MCP Streamable HTTP auth and session isolation |
