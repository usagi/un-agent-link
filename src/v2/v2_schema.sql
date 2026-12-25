-- Protocol v2 isolated SQLite schema (`application_id = 0x55414c32`, `user_version = 3`).
-- Kept completely separate from Protocol v1 so v1 binaries refuse to open v2 databases.

CREATE TABLE daemon_meta (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    cluster_id BLOB NOT NULL CHECK(length(cluster_id) = 16),
    local_node TEXT NOT NULL,
    initialized INTEGER NOT NULL CHECK(initialized IN (0, 1)),
    trust_state TEXT NOT NULL CHECK(trust_state IN ('healthy', 'bootstrap_sync_required', 'recovery_sync_only', 'restored_hold')),
    standby_until_promoted INTEGER NOT NULL DEFAULT 0 CHECK(standby_until_promoted IN (0, 1)),
    snapshot_generation INTEGER NOT NULL DEFAULT 1 CHECK(snapshot_generation >= 1),
    floor_generation INTEGER NOT NULL DEFAULT 0 CHECK(floor_generation >= 0),
    revocation_floor INTEGER NOT NULL DEFAULT 0 CHECK(revocation_floor >= 0),
    issuance_floor INTEGER NOT NULL DEFAULT 0 CHECK(issuance_floor >= 0),
    revocation_set_hash BLOB NOT NULL CHECK(length(revocation_set_hash) = 32),
    issuance_set_hash BLOB NOT NULL CHECK(length(issuance_set_hash) = 32),
    applied_cert_epoch INTEGER NOT NULL DEFAULT 0 CHECK(applied_cert_epoch >= 0),
    recovery_expected_rev_hash BLOB CHECK(recovery_expected_rev_hash IS NULL OR length(recovery_expected_rev_hash) = 32),
    recovery_expected_iss_hash BLOB CHECK(recovery_expected_iss_hash IS NULL OR length(recovery_expected_iss_hash) = 32),
    recovery_required_rev_digests_json TEXT,
    recovery_required_iss_digests_json TEXT,
    recovery_reason TEXT,
    recovery_sync_verified INTEGER NOT NULL DEFAULT 0 CHECK(recovery_sync_verified IN (0, 1)),
    restored_sync_verified INTEGER NOT NULL DEFAULT 0 CHECK(restored_sync_verified IN (0, 1)),
    reload_backoff_json TEXT,
    recovery_audit_json TEXT
) STRICT;

CREATE TABLE revocations (
    entry_digest BLOB PRIMARY KEY CHECK(length(entry_digest) = 32),
    scope INTEGER NOT NULL CHECK(scope IN (1, 2, 3)),
    target_node TEXT NOT NULL,
    pubkey_sha256 BLOB CHECK(pubkey_sha256 IS NULL OR length(pubkey_sha256) = 32),
    cert_serial BLOB CHECK(cert_serial IS NULL OR length(cert_serial) = 16),
    cert_not_after INTEGER NOT NULL,
    cbor BLOB NOT NULL
) STRICT;

CREATE TABLE issuances (
    entry_digest BLOB PRIMARY KEY CHECK(length(entry_digest) = 32),
    node_name TEXT NOT NULL,
    cert_serial BLOB NOT NULL CHECK(length(cert_serial) = 16),
    cert_seq INTEGER NOT NULL,
    initial_pubkey_sha256 BLOB NOT NULL CHECK(length(initial_pubkey_sha256) = 32),
    current_pubkey_sha256 BLOB NOT NULL CHECK(length(current_pubkey_sha256) = 32),
    not_after INTEGER NOT NULL,
    cbor BLOB NOT NULL
) STRICT;

CREATE TABLE issuer_epochs (
    entry_digest BLOB PRIMARY KEY CHECK(length(entry_digest) = 32),
    issuer_epoch INTEGER NOT NULL,
    active_issuer_node TEXT NOT NULL,
    cbor BLOB NOT NULL
) STRICT;

CREATE TABLE cert_epochs (
    cert_epoch INTEGER PRIMARY KEY,
    cbor BLOB NOT NULL
) STRICT;

CREATE TABLE revocation_checkpoints (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    entry_count INTEGER NOT NULL CHECK(entry_count >= 0),
    revocation_set_hash BLOB NOT NULL CHECK(length(revocation_set_hash) = 32),
    issued_at INTEGER NOT NULL,
    cbor BLOB NOT NULL
) STRICT;

CREATE TABLE replay_cache (
    sender_node TEXT NOT NULL,
    purpose INTEGER NOT NULL,
    nonce BLOB NOT NULL CHECK(length(nonce) = 16),
    request_hash BLOB NOT NULL CHECK(length(request_hash) = 32),
    expires_at INTEGER NOT NULL,
    ack_status INTEGER,
    ack_subcode INTEGER,
    ack_detail_cbor BLOB,
    PRIMARY KEY(sender_node, purpose, nonce)
) STRICT;

CREATE INDEX replay_cache_expires ON replay_cache(expires_at);

CREATE TABLE consultations (
    asker_node TEXT NOT NULL,
    request_id TEXT NOT NULL,
    target_node TEXT NOT NULL,
    from_mailbox_id TEXT NOT NULL,
    to_mailbox_id TEXT NOT NULL,
    ask_transfer_id BLOB NOT NULL CHECK(length(ask_transfer_id) = 16),
    body_utf8 TEXT NOT NULL,
    from_banner TEXT,
    state TEXT NOT NULL CHECK(state IN ('open', 'answered', 'expired', 'cancelled')),
    delivery_state TEXT NOT NULL CHECK(delivery_state IN ('queued', 'awaiting_ack', 'delivered', 'uncertain', 'failed')),
    answer_utf8 TEXT,
    answer_transfer_id BLOB CHECK(answer_transfer_id IS NULL OR length(answer_transfer_id) = 16),
    answered_at INTEGER,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(asker_node, request_id)
) STRICT;

CREATE INDEX consultations_target_state ON consultations(target_node, state);

CREATE TABLE transfer_dedup (
    sender_node TEXT NOT NULL,
    transfer_id BLOB NOT NULL CHECK(length(transfer_id) = 16),
    kind INTEGER NOT NULL CHECK(kind IN (1, 2, 3)),
    plaintext_hash BLOB NOT NULL CHECK(length(plaintext_hash) = 32),
    asker_node TEXT NOT NULL,
    request_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY(sender_node, transfer_id)
) STRICT;

CREATE TABLE progress_state (
    asker_node TEXT NOT NULL,
    request_id TEXT NOT NULL,
    last_seq INTEGER NOT NULL CHECK(last_seq >= 1 AND last_seq <= 64),
    percent INTEGER CHECK(percent IS NULL OR (percent >= 0 AND percent <= 100)),
    message TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    closed_tombstone_until INTEGER,
    PRIMARY KEY(asker_node, request_id)
) STRICT;

CREATE TABLE retry_keys (
    profile TEXT NOT NULL,
    agent TEXT NOT NULL,
    operation TEXT NOT NULL,
    retry_key TEXT NOT NULL,
    request_fingerprint BLOB NOT NULL CHECK(length(request_fingerprint) = 32),
    request_id TEXT NOT NULL,
    transfer_id BLOB NOT NULL CHECK(length(transfer_id) = 16),
    state TEXT NOT NULL,
    original_result_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY(profile, agent, operation, retry_key)
) STRICT;

CREATE INDEX retry_keys_expires ON retry_keys(expires_at);

CREATE TABLE issuer_renewals (
    node_name TEXT NOT NULL,
    old_cert_serial BLOB NOT NULL CHECK(length(old_cert_serial) = 16),
    renewal_id BLOB NOT NULL CHECK(length(renewal_id) = 16),
    new_cert_serial BLOB NOT NULL CHECK(length(new_cert_serial) = 16),
    new_cert_sha256 BLOB NOT NULL CHECK(length(new_cert_sha256) = 32),
    new_ed25519_pubkey BLOB NOT NULL CHECK(length(new_ed25519_pubkey) = 32),
    new_enc_x25519_pub BLOB NOT NULL CHECK(length(new_enc_x25519_pub) = 32),
    old_cert_not_after INTEGER NOT NULL,
    new_cert_not_after INTEGER NOT NULL CHECK(new_cert_not_after > 0),
    state TEXT NOT NULL CHECK(state IN ('issued_pending', 'commit_recorded', 'old_serial_revocation_scheduled', 'old_serial_revoked', 'new_serial_revoked')),
    issued_at INTEGER NOT NULL,
    revoke_due_at INTEGER,
    response_cbor BLOB NOT NULL,
    PRIMARY KEY(node_name, old_cert_serial)
) STRICT;

CREATE TABLE issuer_renewal_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_name TEXT NOT NULL,
    old_cert_serial BLOB NOT NULL CHECK(length(old_cert_serial) = 16),
    renewal_id BLOB NOT NULL CHECK(length(renewal_id) = 16),
    new_cert_serial BLOB NOT NULL CHECK(length(new_cert_serial) = 16),
    state TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    archived_at INTEGER NOT NULL,
    UNIQUE(node_name, old_cert_serial, renewal_id)
) STRICT;

CREATE TABLE outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK(kind IN ('ask', 'reply', 'receipt', 'artifact')),
    target_node TEXT NOT NULL,
    asker_node TEXT NOT NULL,
    request_id TEXT NOT NULL,
    transfer_id BLOB CHECK(transfer_id IS NULL OR length(transfer_id) = 16),
    safe_filename TEXT,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending', 'in_flight', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    next_attempt_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE INDEX outbox_due ON outbox(state, next_attempt_at);
CREATE UNIQUE INDEX outbox_artifact_unique ON outbox(asker_node, request_id, safe_filename) WHERE kind = 'artifact';

CREATE TABLE node_renewal_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    renewal_id BLOB NOT NULL CHECK(length(renewal_id) = 16),
    requested_epoch INTEGER NOT NULL CHECK(requested_epoch >= 0),
    state TEXT NOT NULL CHECK(state IN ('prepared', 'response_verified', 'credentials_installed', 'transport_reloaded', 'commit_pending', 'committed')),
    new_cert_sha256 BLOB CHECK(new_cert_sha256 IS NULL OR length(new_cert_sha256) = 32),
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE invites (
    invite_id BLOB PRIMARY KEY CHECK(length(invite_id) = 16),
    normalized_code TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    max_uses INTEGER NOT NULL CHECK(max_uses >= 1),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK(used_count >= 0),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE invite_enrollments (
    invite_id BLOB NOT NULL,
    joiner_node TEXT NOT NULL,
    joiner_ed25519_pub BLOB NOT NULL CHECK(length(joiner_ed25519_pub) = 32),
    joiner_enc_x25519_pub BLOB NOT NULL CHECK(length(joiner_enc_x25519_pub) = 32),
    cert_serial BLOB NOT NULL CHECK(length(cert_serial) = 16),
    cert_sha256 BLOB NOT NULL CHECK(length(cert_sha256) = 32),
    state TEXT NOT NULL CHECK(state IN ('reserved', 'issued', 'confirmed')),
    node_cert_der BLOB NOT NULL,
    bundle_cbor BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    confirmed_at INTEGER,
    PRIMARY KEY(invite_id, joiner_node, joiner_ed25519_pub, joiner_enc_x25519_pub),
    FOREIGN KEY(invite_id) REFERENCES invites(invite_id)
) STRICT;

CREATE INDEX invite_enrollments_cert_sha ON invite_enrollments(cert_sha256);

CREATE TABLE approve_enrollments (
    request_id BLOB PRIMARY KEY CHECK(length(request_id) = 16),
    joiner_node TEXT NOT NULL,
    joiner_ed25519_pub BLOB NOT NULL CHECK(length(joiner_ed25519_pub) = 32),
    joiner_enc_x25519_pub BLOB NOT NULL CHECK(length(joiner_enc_x25519_pub) = 32),
    cert_serial BLOB NOT NULL CHECK(length(cert_serial) = 16),
    cert_sha256 BLOB NOT NULL CHECK(length(cert_sha256) = 32),
    state TEXT NOT NULL CHECK(state IN ('issued', 'confirmed')),
    node_cert_der BLOB NOT NULL,
    bundle_cbor BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    confirmed_at INTEGER
) STRICT;

CREATE INDEX approve_enrollments_cert_sha ON approve_enrollments(cert_sha256);

CREATE TABLE artifacts (
    sender_node TEXT NOT NULL,
    asker_node TEXT NOT NULL,
    request_id TEXT NOT NULL,
    safe_filename TEXT NOT NULL,
    sha256 BLOB NOT NULL CHECK(length(sha256) = 32),
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    opaque_name TEXT NOT NULL UNIQUE,
    temp_name TEXT,
    outbound_target_node TEXT,
    state TEXT NOT NULL CHECK(state IN ('reserved', 'writing', 'file_ready', 'committed', 'recovery_required')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY(sender_node, asker_node, request_id, safe_filename),
    UNIQUE(asker_node, request_id, safe_filename)
) STRICT;

CREATE INDEX artifacts_sender ON artifacts(sender_node);

CREATE TABLE peer_sync_state (
    peer_node TEXT PRIMARY KEY,
    cycle_id INTEGER NOT NULL DEFAULT 0 CHECK(cycle_id >= 0),
    rev_cursor BLOB CHECK(rev_cursor IS NULL OR length(rev_cursor) = 32),
    iss_cursor BLOB CHECK(iss_cursor IS NULL OR length(iss_cursor) = 32),
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK(consecutive_failures >= 0),
    next_retry_at INTEGER NOT NULL DEFAULT 0 CHECK(next_retry_at >= 0),
    updated_at INTEGER NOT NULL
) STRICT;
