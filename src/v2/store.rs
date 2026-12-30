//! Isolated Protocol v2 SQLite store (`application_id = 0x55414c32`, `user_version = 2`).
//!
//! Owns verified G-Set CRDT revocations/issuances, multi-admin epoch state,
//! external trust-floor reconciliation, persistent replay cache, consultations
//! with durable `retry_key` idempotency, monotonic progress state, and two-phase
//! certificate renewal persistence.

#![forbid(unsafe_code)]

use crate::v2::artifact_journal::{ARTIFACT_POST_ANSWER_WINDOW_SECS, ArtifactJournalConfig};
use crate::v2::floor::{
    ExternalFloorMarker, FloorError, FloorMatch, MAX_FLOOR_DIGESTS, PendingFloorMarker,
    decode_hex_fixed, read_floor, write_floor_atomic,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use un_agent_link_protocol::cbor::{CborValue, decode, encode};
use un_agent_link_protocol::crypto::sha256;
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, pubkey_sha256, to_lower_hex,
};
use un_agent_link_protocol::onboarding::normalize_invite_code;
use un_agent_link_protocol::payloads::{DeliverKind, DeliverV2, ProgressV2};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceSet, IssuerEpochStore, IssuerEpochV2,
    RevocationCheckpointV2, RevocationEntryV2, RevocationInsertResult, RevocationSet,
};
use un_agent_link_protocol::{
    AckStatus, AckSubcode, EXPIRY_GRACE_SECS, MAX_CONSULTATION_TTL_SECS, ProtocolError,
};

pub const V2_APPLICATION_ID: i64 = 0x55414c32; // "UAL2"
pub const V2_SCHEMA_VERSION: i64 = 4;
const V2_SCHEMA_SQL: &str = include_str!("v2_schema.sql");
const PEER_SYNC_TABLE_NAME: &str = "peer_sync_state";
const PEER_SYNC_TABLE_SQL: &str = "CREATE TABLE peer_sync_state (
    peer_node TEXT PRIMARY KEY,
    cycle_id INTEGER NOT NULL DEFAULT 0 CHECK(cycle_id >= 0),
    rev_cursor BLOB CHECK(rev_cursor IS NULL OR length(rev_cursor) = 32),
    iss_cursor BLOB CHECK(iss_cursor IS NULL OR length(iss_cursor) = 32),
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK(consecutive_failures >= 0),
    next_retry_at INTEGER NOT NULL DEFAULT 0 CHECK(next_retry_at >= 0),
    updated_at INTEGER NOT NULL
) STRICT;";
const PROGRESS_TOMBSTONE_SECS: u64 = 300;
const RENEWAL_COMMIT_REVOKE_DELAY_SECS: u64 = 60;
const RENEWAL_PENDING_TTL_SECS: u64 = 3_600;
pub const MAX_OPEN_CONSULTATIONS_PER_SENDER: u64 = 256;
pub const MAX_INBOX_LIST_LIMIT: i64 = 100;
pub const MAX_PERSISTENT_REPLAY_PER_SENDER: i64 = 4_096;
pub const DEFAULT_RECORD_RETENTION_SECS: u64 = 7 * 86_400;
pub const MAX_PENDING_OUTBOX_ROWS: usize = 1_024;
pub const MAX_PENDING_OUTBOX_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS: u64 = 60;
pub const MAX_OUTBOX_LIFETIME_SECS: u64 = 86_400;

pub(crate) fn check_outbox_capacity_tx(
    tx: &rusqlite::Transaction<'_>,
    add_bytes: u64,
) -> Result<()> {
    let active_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM outbox WHERE state IN ('pending', 'in_flight')",
        [],
        |r| r.get(0),
    )?;
    let active_bytes: i64 = tx.query_row(
        "SELECT COALESCE((SELECT SUM(LENGTH(CAST(payload_json AS BLOB))) FROM outbox WHERE state IN ('pending', 'in_flight')), 0)
              + COALESCE((SELECT SUM(a.size_bytes)
                          FROM outbox o
                          JOIN artifacts a
                            ON o.kind = 'artifact'
                           AND a.asker_node = o.asker_node
                           AND a.request_id = o.request_id
                           AND a.safe_filename = o.safe_filename
                          WHERE o.state IN ('pending', 'in_flight')), 0)",
        [],
        |r| r.get(0),
    )?;
    let count_u = usize::try_from(active_count).unwrap_or(usize::MAX);
    let bytes_u = u64::try_from(active_bytes).unwrap_or(u64::MAX);
    if count_u >= MAX_PENDING_OUTBOX_ROWS
        || bytes_u.saturating_add(add_bytes) > MAX_PENDING_OUTBOX_BYTES
    {
        return Err(V2StoreError::QuotaExceeded);
    }
    Ok(())
}

#[derive(Debug)]
pub enum V2StoreError {
    Database(rusqlite::Error),
    Protocol(ProtocolError),
    Floor(FloorError),
    Io(std::io::Error),
    Incompatible(&'static str),
    Corrupt(&'static str),
    InvalidInput(&'static str),
    RetryKeyConflict,
    RenewalConflict,
    RenewalNotFound,
    RenewalExpired,
    TrustStateViolation(&'static str),
    EpochConflict,
    QuotaExceeded,
    ConsultationQuotaExceeded,
    MailboxNotFound,
    NameUnavailable(&'static str),
    InviteUnavailable(&'static str),
    UnauthorizedOrClosed,
}

impl std::fmt::Display for V2StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(e) => write!(f, "v2 database error: {e}"),
            Self::Protocol(e) => write!(f, "v2 protocol error: {e}"),
            Self::Floor(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "v2 I/O error: {e}"),
            Self::Incompatible(m) => write!(f, "incompatible v2 store: {m}"),
            Self::Corrupt(m) => write!(f, "corrupt v2 store: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid v2 input: {m}"),
            Self::RetryKeyConflict => f.write_str("retry_key reused with different request"),
            Self::RenewalConflict => {
                f.write_str("conflicting renewal request for predecessor certificate")
            }
            Self::RenewalNotFound => f.write_str("matching renewal record not found"),
            Self::RenewalExpired => f.write_str("renewal request has expired and is closed"),
            Self::TrustStateViolation(m) => write!(f, "trust state violation: {m}"),
            Self::EpochConflict => f.write_str("active issuer epoch split-brain conflict"),
            Self::QuotaExceeded => f.write_str("artifact storage quota exceeded"),
            Self::ConsultationQuotaExceeded => {
                f.write_str("open consultation quota exceeded for sender")
            }
            Self::MailboxNotFound => f.write_str("target mailbox does not exist"),
            Self::NameUnavailable(m) => write!(f, "node name unavailable: {m}"),
            Self::InviteUnavailable(m) => write!(f, "invite unavailable: {m}"),
            Self::UnauthorizedOrClosed => {
                f.write_str("sender unauthorized or consultation closed for artifact")
            }
        }
    }
}

impl std::error::Error for V2StoreError {}

impl From<rusqlite::Error> for V2StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e)
    }
}

impl From<ProtocolError> for V2StoreError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl From<FloorError> for V2StoreError {
    fn from(e: FloorError) -> Self {
        Self::Floor(e)
    }
}

impl From<std::io::Error> for V2StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

type Result<T> = std::result::Result<T, V2StoreError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsultationState {
    Open,
    Answered,
    Expired,
    Cancelled,
}

impl ConsultationState {
    pub(super) fn parse(s: &str) -> Result<Self> {
        match s {
            "open" => Ok(Self::Open),
            "answered" => Ok(Self::Answered),
            "expired" => Ok(Self::Expired),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(V2StoreError::Corrupt("invalid consultation state")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    Queued,
    AwaitingAck,
    Delivered,
    Uncertain,
    Failed,
}

impl DeliveryState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::AwaitingAck => "awaiting_ack",
            Self::Delivered => "delivered",
            Self::Uncertain => "uncertain",
            Self::Failed => "failed",
        }
    }

    pub(super) fn parse(s: &str) -> Result<Self> {
        match s {
            "queued" => Ok(Self::Queued),
            "awaiting_ack" => Ok(Self::AwaitingAck),
            "delivered" => Ok(Self::Delivered),
            "uncertain" => Ok(Self::Uncertain),
            "failed" => Ok(Self::Failed),
            _ => Err(V2StoreError::Corrupt("invalid delivery state")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRenewalStage {
    Prepared,
    ResponseVerified,
    CredentialsInstalled,
    TransportReloaded,
    CommitPending,
    Committed,
}

impl NodeRenewalStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::ResponseVerified => "response_verified",
            Self::CredentialsInstalled => "credentials_installed",
            Self::TransportReloaded => "transport_reloaded",
            Self::CommitPending => "commit_pending",
            Self::Committed => "committed",
        }
    }

    pub(super) fn parse(s: &str) -> Result<Self> {
        match s {
            "prepared" => Ok(Self::Prepared),
            "response_verified" => Ok(Self::ResponseVerified),
            "credentials_installed" => Ok(Self::CredentialsInstalled),
            "transport_reloaded" => Ok(Self::TransportReloaded),
            "commit_pending" => Ok(Self::CommitPending),
            "committed" => Ok(Self::Committed),
            _ => Err(V2StoreError::Corrupt("invalid node renewal stage")),
        }
    }
}

fn trust_state_str(s: DaemonTrustState) -> &'static str {
    match s {
        DaemonTrustState::Healthy => "healthy",
        DaemonTrustState::BootstrapSyncRequired => "bootstrap_sync_required",
        DaemonTrustState::RecoverySyncOnly => "recovery_sync_only",
        DaemonTrustState::RestoredHold => "restored_hold",
    }
}

fn parse_trust_state(s: &str) -> Result<DaemonTrustState> {
    match s {
        "healthy" => Ok(DaemonTrustState::Healthy),
        "bootstrap_sync_required" => Ok(DaemonTrustState::BootstrapSyncRequired),
        "recovery_sync_only" => Ok(DaemonTrustState::RecoverySyncOnly),
        "restored_hold" => Ok(DaemonTrustState::RestoredHold),
        _ => Err(V2StoreError::Corrupt("invalid daemon trust state")),
    }
}

fn blob_to_fixed<const N: usize>(bytes: Vec<u8>, label: &'static str) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| V2StoreError::Corrupt(label))
}

fn decode_hex_digest_list(raw: &[String]) -> Result<Vec<[u8; 32]>> {
    raw.iter()
        .map(|h| {
            decode_hex_fixed::<32>(h)
                .map_err(|_| V2StoreError::Corrupt("invalid required revocation digest hex"))
        })
        .collect()
}

fn parse_digest_list_json(raw: Option<&str>) -> Result<Vec<[u8; 32]>> {
    let Some(s) = raw else {
        return Ok(Vec::new());
    };
    let list: Vec<String> = serde_json::from_str(s)
        .map_err(|_| V2StoreError::Corrupt("invalid recovery_required_rev_digests_json"))?;
    decode_hex_digest_list(&list)
}

fn encode_digest_list_json(digests: &[[u8; 32]]) -> Result<Option<String>> {
    if digests.is_empty() {
        return Ok(None);
    }
    let hex_list: Vec<String> = digests.iter().map(|d| to_lower_hex(d)).collect();
    let json = serde_json::to_string(&hex_list)
        .map_err(|_| V2StoreError::Corrupt("failed to serialize required revocation digests"))?;
    Ok(Some(json))
}

fn schema_objects(db: &Connection) -> Result<BTreeMap<String, String>> {
    Ok(db
        .prepare("SELECT name, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'")?
        .query_map([], |r| {
            let name: String = r.get(0)?;
            let sql: String = r.get(1)?;
            Ok((name, sql.replace("\r\n", "\n")))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

fn check_integrity(db: &Connection) -> Result<()> {
    let qc: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if qc != "ok" {
        return Err(V2StoreError::Corrupt("quick_check failed"));
    }
    if db.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(V2StoreError::Corrupt("foreign_key_check failed"));
    }
    Ok(())
}

fn derive_v2_ref_from_v3(v3_ref: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    let mut v2_ref = v3_ref.clone();
    let Some(dm_sql) = v2_ref.get_mut("daemon_meta") else {
        return Err(V2StoreError::Corrupt(
            "reference schema missing daemon_meta",
        ));
    };
    const AUDIT_COL_LINE: &str = "    reload_backoff_json TEXT,\n    recovery_audit_json TEXT\n";
    if !dm_sql.contains(AUDIT_COL_LINE) {
        return Err(V2StoreError::Corrupt(
            "reference schema missing recovery_audit_json",
        ));
    }
    *dm_sql = dm_sql.replace(AUDIT_COL_LINE, "    reload_backoff_json TEXT\n");
    Ok(v2_ref)
}

fn migrate_v2_to_v3(
    db: &Connection,
    v3_ref: &BTreeMap<String, String>,
    actual: &BTreeMap<String, String>,
) -> Result<()> {
    let v2_ref = derive_v2_ref_from_v3(v3_ref)?;
    if actual != &v2_ref {
        return Err(V2StoreError::Incompatible("v2 schema structure mismatch"));
    }
    let Some(canonical_dm) = v3_ref.get("daemon_meta") else {
        return Err(V2StoreError::Corrupt(
            "reference schema missing daemon_meta",
        ));
    };
    db.execute_batch("SAVEPOINT v2_to_v3;")?;
    let res: Result<()> = (|| {
        db.execute_batch(
            "CREATE TEMP TABLE daemon_meta_mig_backup AS SELECT
                singleton, cluster_id, local_node, initialized, trust_state,
                standby_until_promoted, snapshot_generation, floor_generation,
                revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                recovery_reason, recovery_sync_verified, restored_sync_verified,
                reload_backoff_json
             FROM daemon_meta;
             DROP TABLE daemon_meta;",
        )?;
        db.execute_batch(canonical_dm)?;
        db.execute_batch(
            "INSERT INTO daemon_meta (
                singleton, cluster_id, local_node, initialized, trust_state,
                standby_until_promoted, snapshot_generation, floor_generation,
                revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                recovery_reason, recovery_sync_verified, restored_sync_verified,
                reload_backoff_json, recovery_audit_json
            ) SELECT
                singleton, cluster_id, local_node, initialized, trust_state,
                standby_until_promoted, snapshot_generation, floor_generation,
                revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                recovery_reason, recovery_sync_verified, restored_sync_verified,
                reload_backoff_json, NULL
              FROM temp.daemon_meta_mig_backup;
             DROP TABLE temp.daemon_meta_mig_backup;",
        )?;
        db.pragma_update(None, "user_version", 3)?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            db.execute_batch("RELEASE SAVEPOINT v2_to_v3;")?;
            Ok(())
        }
        Err(e) => {
            let _ = db.execute_batch("ROLLBACK TO SAVEPOINT v2_to_v3; RELEASE SAVEPOINT v2_to_v3;");
            Err(e)
        }
    }
}

fn migrate_v1_to_v3(
    db: &Connection,
    v3_ref: &BTreeMap<String, String>,
    actual: &BTreeMap<String, String>,
) -> Result<()> {
    let v2_ref = derive_v2_ref_from_v3(v3_ref)?;
    let mut v1_with_iss = v2_ref.clone();
    v1_with_iss.remove(PEER_SYNC_TABLE_NAME);

    let mut v1_legacy = v1_with_iss.clone();
    let Some(dm_sql) = v1_legacy.get_mut("daemon_meta") else {
        return Err(V2StoreError::Corrupt(
            "reference schema missing daemon_meta",
        ));
    };
    const ISS_COL_LINE: &str = "    recovery_required_iss_digests_json TEXT,\n";
    if !dm_sql.contains(ISS_COL_LINE) {
        return Err(V2StoreError::Corrupt(
            "reference schema missing recovery_required_iss_digests_json",
        ));
    }
    *dm_sql = dm_sql.replace(ISS_COL_LINE, "");

    let is_legacy_v1 = actual == &v1_legacy;
    let is_iss_v1 = actual == &v1_with_iss;
    if !is_legacy_v1 && !is_iss_v1 {
        return Err(V2StoreError::Incompatible("v1 schema structure mismatch"));
    }

    let Some(canonical_dm) = v3_ref.get("daemon_meta") else {
        return Err(V2StoreError::Corrupt(
            "reference schema missing daemon_meta",
        ));
    };
    db.execute_batch("SAVEPOINT v1_to_v3;")?;
    let res: Result<()> = (|| {
        if is_legacy_v1 {
            db.execute_batch(
                "CREATE TEMP TABLE daemon_meta_mig_backup AS SELECT
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation, floor_generation,
                    revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                    applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                    recovery_required_rev_digests_json,
                    recovery_reason, recovery_sync_verified, restored_sync_verified,
                    reload_backoff_json
                 FROM daemon_meta;
                 DROP TABLE daemon_meta;",
            )?;
            db.execute_batch(canonical_dm)?;
            db.execute_batch(
                "INSERT INTO daemon_meta (
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation, floor_generation,
                    revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                    applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                    recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                    recovery_reason, recovery_sync_verified, restored_sync_verified,
                    reload_backoff_json, recovery_audit_json
                ) SELECT
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation, floor_generation,
                    revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                    applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                    recovery_required_rev_digests_json, NULL,
                    recovery_reason, recovery_sync_verified, restored_sync_verified,
                    reload_backoff_json, NULL
                  FROM temp.daemon_meta_mig_backup;
                 DROP TABLE temp.daemon_meta_mig_backup;",
            )?;
        } else {
            db.execute_batch(
                "CREATE TEMP TABLE daemon_meta_mig_backup AS SELECT
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation, floor_generation,
                    revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                    applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                    recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                    recovery_reason, recovery_sync_verified, restored_sync_verified,
                    reload_backoff_json
                 FROM daemon_meta;
                 DROP TABLE daemon_meta;",
            )?;
            db.execute_batch(canonical_dm)?;
            db.execute_batch(
                "INSERT INTO daemon_meta (
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation, floor_generation,
                    revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                    applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                    recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                    recovery_reason, recovery_sync_verified, restored_sync_verified,
                    reload_backoff_json, recovery_audit_json
                ) SELECT
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation, floor_generation,
                    revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                    applied_cert_epoch, recovery_expected_rev_hash, recovery_expected_iss_hash,
                    recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                    recovery_reason, recovery_sync_verified, restored_sync_verified,
                    reload_backoff_json, NULL
                  FROM temp.daemon_meta_mig_backup;
                 DROP TABLE temp.daemon_meta_mig_backup;",
            )?;
        }
        db.execute_batch(PEER_SYNC_TABLE_SQL)?;
        db.pragma_update(None, "user_version", 3)?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            db.execute_batch("RELEASE SAVEPOINT v1_to_v3;")?;
            Ok(())
        }
        Err(e) => {
            let _ = db.execute_batch("ROLLBACK TO SAVEPOINT v1_to_v3; RELEASE SAVEPOINT v1_to_v3;");
            Err(e)
        }
    }
}

// Keep the frozen v3 DDL for exact validation of older profiles. The caller
// owns an IMMEDIATE transaction spanning both migration and identity checks.
const LEASE_SCHEMA: &str = "CREATE TABLE mailbox_history (
    mailbox TEXT PRIMARY KEY NOT NULL,
    resume_digest BLOB UNIQUE CHECK(resume_digest IS NULL OR length(resume_digest) = 32)
) WITHOUT ROWID;";

fn inspect_or_init_schema(db: &Connection) -> Result<bool> {
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if version == V2_SCHEMA_VERSION {
        let app_id: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let reference = Connection::open_in_memory()?;
        reference.execute_batch(V2_SCHEMA_SQL)?;
        reference.execute_batch(LEASE_SCHEMA)?;
        if app_id != V2_APPLICATION_ID || schema_objects(db)? != schema_objects(&reference)? {
            return Err(V2StoreError::Incompatible("v2 schema structure mismatch"));
        }
        check_integrity(db)?;
        return Ok(false);
    }
    let empty = inspect_or_migrate_to_v3(db)?;
    db.execute_batch(LEASE_SCHEMA)?;
    // Reserve historical addresses even if their old session is long gone.
    db.execute_batch(
        "INSERT INTO mailbox_history(mailbox)
        SELECT from_mailbox_id FROM consultations WHERE from_mailbox_id LIKE '~%'
        UNION SELECT to_mailbox_id FROM consultations WHERE to_mailbox_id LIKE '~%';",
    )?;
    db.pragma_update(None, "user_version", V2_SCHEMA_VERSION)?;
    Ok(empty)
}

fn inspect_or_migrate_to_v3(db: &Connection) -> Result<bool> {
    let actual = schema_objects(db)?;
    let app_id: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let user_ver: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;

    if actual.is_empty() {
        if (app_id, user_ver) != (0, 0) {
            return Err(V2StoreError::Incompatible(
                "empty database carries foreign metadata tags",
            ));
        }
        db.execute_batch(V2_SCHEMA_SQL)?;
        db.pragma_update(None, "application_id", V2_APPLICATION_ID)?;
        db.pragma_update(None, "user_version", 3)?;
        return Ok(true);
    }

    if app_id != V2_APPLICATION_ID {
        return Err(V2StoreError::Incompatible(
            "database application_id does not match v2",
        ));
    }

    let reference = Connection::open_in_memory()?;
    reference.execute_batch(V2_SCHEMA_SQL)?;
    let v3_ref = schema_objects(&reference)?;

    if user_ver == 1 {
        migrate_v1_to_v3(db, &v3_ref, &actual)?;
        let migrated = schema_objects(db)?;
        if migrated != v3_ref {
            return Err(V2StoreError::Incompatible(
                "v2 schema structure mismatch after v1 migration",
            ));
        }
        check_integrity(db)?;
        return Ok(false);
    }

    if user_ver == 2 {
        migrate_v2_to_v3(db, &v3_ref, &actual)?;
        let migrated = schema_objects(db)?;
        if migrated != v3_ref {
            return Err(V2StoreError::Incompatible(
                "v2 schema structure mismatch after v2 migration",
            ));
        }
        check_integrity(db)?;
        return Ok(false);
    }

    if user_ver != 3 {
        return Err(V2StoreError::Incompatible(
            "database user_version does not match v2",
        ));
    }

    if actual != v3_ref {
        return Err(V2StoreError::Incompatible("v2 schema structure mismatch"));
    }
    check_integrity(db)?;
    Ok(false)
}

/// Persistent audit record for floorless or single-peer override recovery completions.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct RecoveryAuditRecord {
    pub mode: String,
    pub completed_at: u64,
    pub peer: Option<String>,
    pub warning: String,
    pub acknowledged: bool,
}

/// Verified `StateSync` cycle completion evidence required for trust-state transitions.
/// Bound to a specific opened `V2Store` instance, trust generation, and local G-Set hashes.
/// Intentionally non-`Clone` and single-use to prevent cross-store replay.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedSyncEvidence {
    target_store_instance_id: [u8; 16],
    target_cluster_id: ClusterId,
    target_local_node: NodeName,
    trust_generation: u64,
    local_rev_set_hash: [u8; 32],
    local_iss_set_hash: [u8; 32],
    peer: NodeName,
    cycle_id: u64,
    last_req_nonce: [u8; 16],
    peer_rev_set_hash: [u8; 32],
    peer_iss_set_hash: [u8; 32],
    raw_hashes_match: bool,
    pruned_hashes_match: bool,
    has_issuer_epoch: bool,
    has_cert_epoch: bool,
}

impl VerifiedSyncEvidence {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        target_store_instance_id: [u8; 16],
        target_cluster_id: ClusterId,
        target_local_node: NodeName,
        trust_generation: u64,
        local_rev_set_hash: [u8; 32],
        local_iss_set_hash: [u8; 32],
        peer: NodeName,
        cycle_id: u64,
        last_req_nonce: [u8; 16],
        peer_rev_set_hash: [u8; 32],
        peer_iss_set_hash: [u8; 32],
        raw_hashes_match: bool,
        pruned_hashes_match: bool,
        has_issuer_epoch: bool,
        has_cert_epoch: bool,
    ) -> Self {
        Self {
            target_store_instance_id,
            target_cluster_id,
            target_local_node,
            trust_generation,
            local_rev_set_hash,
            local_iss_set_hash,
            peer,
            cycle_id,
            last_req_nonce,
            peer_rev_set_hash,
            peer_iss_set_hash,
            raw_hashes_match,
            pruned_hashes_match,
            has_issuer_epoch,
            has_cert_epoch,
        }
    }

    pub const fn trust_generation(&self) -> u64 {
        self.trust_generation
    }

    pub fn peer(&self) -> &NodeName {
        &self.peer
    }

    pub const fn cycle_id(&self) -> u64 {
        self.cycle_id
    }

    pub const fn last_req_nonce(&self) -> [u8; 16] {
        self.last_req_nonce
    }

    pub const fn peer_rev_set_hash(&self) -> [u8; 32] {
        self.peer_rev_set_hash
    }

    pub const fn peer_iss_set_hash(&self) -> [u8; 32] {
        self.peer_iss_set_hash
    }

    pub const fn raw_hashes_match(&self) -> bool {
        self.raw_hashes_match
    }

    pub const fn pruned_hashes_match(&self) -> bool {
        self.pruned_hashes_match
    }

    pub const fn hashes_match(&self) -> bool {
        self.raw_hashes_match || self.pruned_hashes_match
    }

    pub const fn has_issuer_epoch(&self) -> bool {
        self.has_issuer_epoch
    }

    pub const fn has_cert_epoch(&self) -> bool {
        self.has_cert_epoch
    }
}

/// Persisted per-peer `StateSync` continuation cursor and failure backoff record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSyncRecord {
    pub peer_node: NodeName,
    pub cycle_id: u64,
    pub rev_cursor: Option<[u8; 32]>,
    pub iss_cursor: Option<[u8; 32]>,
    pub consecutive_failures: u64,
    pub next_retry_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct AskRetryRequest<'a> {
    pub profile: &'a str,
    pub agent: &'a str,
    pub retry_key: Option<&'a str>,
    pub request_id: &'a RequestId,
    pub transfer_id: [u8; 16],
    pub target_node: &'a NodeName,
    pub from_mailbox_id: &'a MailboxId,
    pub to_mailbox_id: &'a MailboxId,
    pub body_utf8: &'a str,
    pub from_banner: Option<&'a str>,
    pub ttl_secs: u64,
    pub now_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryOutcome {
    Created {
        request_id: RequestId,
        transfer_id: [u8; 16],
        expires_at: u64,
    },
    Replayed {
        request_id: RequestId,
        transfer_id: [u8; 16],
        original_result_json: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliverApplyOutcome {
    Applied,
    Duplicate,
    IdConflict,
    Expired,
    AlreadyAnswered,
    Closed,
    NotFound,
    MailboxNotFound,
    QuotaExceeded,
    UnauthorizedParticipant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressApplyOutcome {
    Accepted,
    Duplicate,
    SuppressedDuplicate,
    StaleSeq,
    Closed,
    Expired,
    NotFound,
    UnauthorizedParticipant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsultationRecord {
    pub asker_node: NodeName,
    pub request_id: RequestId,
    pub target_node: NodeName,
    pub from_mailbox_id: MailboxId,
    pub to_mailbox_id: MailboxId,
    pub ask_transfer_id: [u8; 16],
    pub body_utf8: String,
    pub from_banner: Option<String>,
    pub state: ConsultationState,
    pub delivery_state: DeliveryState,
    pub answer_utf8: Option<String>,
    pub answer_transfer_id: Option<[u8; 16]>,
    pub answered_at: Option<u64>,
    pub expires_at: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressRecord {
    pub asker_node: NodeName,
    pub request_id: RequestId,
    pub last_seq: u64,
    pub percent: Option<u64>,
    pub message: String,
    pub updated_at: u64,
    pub closed_tombstone_until: Option<u64>,
}

impl ConsultationRecord {
    /// Return `ConsultationState::Expired` when an `Open` row has passed `expires_at`.
    pub fn effective_state(&self, now_unix: u64) -> ConsultationState {
        if self.state == ConsultationState::Open && self.expires_at <= now_unix {
            ConsultationState::Expired
        } else {
            self.state
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedReplayOutcome {
    pub status: AckStatus,
    pub subcode: AckSubcode,
    pub detail_cbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayCheckResult {
    New,
    Duplicate(PersistedReplayOutcome),
    /// Previous attempt crashed before persisting an outcome; reprocess using business keys.
    Incomplete,
    HashMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCompletion {
    Recovered,
    SinglePeerOverrideUsed { warning: &'static str },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerRenewalOutcome {
    Issued,
    IdempotentRetry(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxKind {
    Ask,
    Reply,
    Receipt,
    Artifact,
}

impl OutboxKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Reply => "reply",
            Self::Receipt => "receipt",
            Self::Artifact => "artifact",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "ask" => Ok(Self::Ask),
            "reply" => Ok(Self::Reply),
            "receipt" => Ok(Self::Receipt),
            "artifact" => Ok(Self::Artifact),
            _ => Err(V2StoreError::Corrupt("invalid outbox kind")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxState {
    Pending,
    InFlight,
    Delivered,
    Failed,
}

impl OutboxState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InFlight => "in_flight",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "pending" => Ok(Self::Pending),
            "in_flight" => Ok(Self::InFlight),
            "delivered" => Ok(Self::Delivered),
            "failed" => Ok(Self::Failed),
            _ => Err(V2StoreError::Corrupt("invalid outbox state")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxItem {
    pub id: i64,
    pub kind: OutboxKind,
    pub target_node: NodeName,
    pub asker_node: NodeName,
    pub request_id: RequestId,
    pub transfer_id: Option<[u8; 16]>,
    pub safe_filename: Option<String>,
    pub payload_json: String,
    pub state: OutboxState,
    pub attempts: u64,
    pub next_attempt_at: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PruneReport {
    pub pruned_consultations: usize,
    pub pruned_dedups: usize,
    pub pruned_progress: usize,
    pub pruned_artifacts: usize,
    pub pruned_artifact_files: usize,
    pub pruned_outbox: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveEnrollmentRecord {
    pub request_id: [u8; 16],
    pub joiner_node: NodeName,
    pub joiner_ed25519_pub: [u8; 32],
    pub joiner_enc_x25519_pub: [u8; 32],
    pub cert_serial: CertSerial,
    pub cert_sha256: [u8; 32],
    pub state: String,
    pub node_cert_der: Vec<u8>,
    pub bundle_cbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingRenewalRecord {
    pub renewal_id: [u8; 16],
    pub new_cert_sha256: [u8; 32],
    pub new_ed25519_pubkey: [u8; 32],
    pub new_enc_x25519_pub: [u8; 32],
    pub state: String,
    pub issued_at: u64,
    pub response_cbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxPageCursor {
    pub sender_rank: u64,
    pub created_at: u64,
    pub asker_node: String,
    pub request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxPage {
    pub items: Vec<ConsultationRecord>,
    pub next_cursor: Option<InboxPageCursor>,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRenewalRevocation {
    pub node_name: NodeName,
    pub old_cert_serial: CertSerial,
    pub target_cert_serial: CertSerial,
    pub target_cert_not_after: u64,
    pub target_is_new_serial: bool,
    pub renewal_id: [u8; 16],
    pub new_cert_sha256: [u8; 32],
    pub state: String,
    pub issued_at: u64,
    pub revoke_due_at: Option<u64>,
}

/// Deterministic CA-signed revocation reason binding a predecessor revocation
/// to a specific renewal commit (`renewal_id` and `new_cert_sha256`).
pub(crate) fn renewal_commit_revocation_reason(
    renewal_id: &[u8; 16],
    new_cert_sha256: &[u8; 32],
) -> String {
    format!(
        "renewed:{}:{}",
        to_lower_hex(renewal_id),
        to_lower_hex(new_cert_sha256)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRecord {
    pub invite_id: [u8; 16],
    pub normalized_code: String,
    pub expires_at: u64,
    pub max_uses: u64,
    pub used_count: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteEnrollmentRecord {
    pub invite_id: [u8; 16],
    pub joiner_node: NodeName,
    pub joiner_ed25519_pub: [u8; 32],
    pub joiner_enc_x25519_pub: [u8; 32],
    pub cert_serial: CertSerial,
    pub cert_sha256: [u8; 32],
    pub state: String,
    pub node_cert_der: Vec<u8>,
    pub bundle_cbor: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRenewalRecord {
    pub renewal_id: [u8; 16],
    pub requested_epoch: u64,
    pub state: NodeRenewalStage,
    pub new_cert_sha256: Option<[u8; 32]>,
    pub updated_at: u64,
}

pub struct V2Store {
    pub(crate) db: Connection,
    db_path: PathBuf,
    floor_path: PathBuf,
    cluster_id: ClusterId,
    local_node: NodeName,
    ca_pub: [u8; 32],
    trust_state: DaemonTrustState,
    standby_until_promoted: bool,
    initialized: bool,
    snapshot_generation: u64,
    floor_generation: u64,
    revocation_floor: u64,
    issuance_floor: u64,
    recovery_expected_rev_hash: Option<[u8; 32]>,
    recovery_expected_iss_hash: Option<[u8; 32]>,
    recovery_required_rev_digests: Vec<[u8; 32]>,
    recovery_required_iss_digests: Vec<[u8; 32]>,
    recovery_reason: Option<String>,
    recovery_sync_verified: bool,
    restored_sync_verified: bool,
    store_instance_id: [u8; 16],
    trust_generation: u64,
    consumed_sync_evidence: BTreeSet<(NodeName, u64, [u8; 16])>,
    recovery_audit: Option<RecoveryAuditRecord>,
    revocations: RevocationSet,
    issuances: IssuanceSet,
    issuer_epochs: IssuerEpochStore,
    latest_cert_epoch: Option<CertEpochV2>,
    latest_checkpoint: Option<RevocationCheckpointV2>,
    latest_checkpoint_cbor: Option<Vec<u8>>,
    applied_cert_epoch: u64,
}

impl V2Store {
    /// Never recycle an address. Only explicit possession of the original
    /// resume credential can reattach the same default mailbox.
    pub(crate) fn reserve_mailbox(
        &self,
        mailbox: &MailboxId,
        digest: Option<&[u8; 32]>,
    ) -> Result<bool> {
        Ok(self.db.execute("INSERT INTO mailbox_history(mailbox,resume_digest) VALUES (?1,?2) ON CONFLICT(mailbox) DO NOTHING",params![mailbox.as_str(),digest])? == 1)
    }

    pub(crate) fn resume_mailbox(&self, digest: &[u8; 32]) -> Result<Option<MailboxId>> {
        let id: Option<String> = self
            .db
            .query_row(
                "SELECT mailbox FROM mailbox_history WHERE resume_digest=?1",
                [digest],
                |r| r.get(0),
            )
            .optional()?;
        id.map(|s| MailboxId::parse(&s).map_err(|_| V2StoreError::Corrupt("invalid saved lease")))
            .transpose()
    }

    /// Open or initialize an isolated v2 SQLite database, re-verify all CA-signed rows,
    /// and reconcile against the external trust-floor marker.
    pub fn open(
        db_path: impl AsRef<Path>,
        floor_path: impl AsRef<Path>,
        cluster_id: ClusterId,
        local_node: NodeName,
        ca_pub: [u8; 32],
        initial_trust_state: DaemonTrustState,
    ) -> Result<Self> {
        let db_path_buf = db_path.as_ref().to_path_buf();
        let floor_path = floor_path.as_ref().to_path_buf();
        if let Some(parent) = db_path
            .as_ref()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(db_path.as_ref())
            {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(V2StoreError::Io(e)),
            }
        }
        let mut db = Connection::open(db_path.as_ref())?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", true)?;
        let _: String = db.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        db.pragma_update(None, "synchronous", "FULL")?;

        let ext = read_floor(&floor_path)?;
        if let Some(ref marker) = ext
            && marker.cluster_id()? != cluster_id
        {
            return Err(V2StoreError::Incompatible(
                "external trust-floor cluster_id mismatch",
            ));
        }

        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let db_was_empty = inspect_or_init_schema(&tx)?;

        let empty_rev_hash = RevocationSet::new().set_hash();
        let empty_iss_hash = IssuanceSet::new().set_hash();

        let (
            db_initialized,
            mut trust_state,
            standby_until_promoted,
            snapshot_generation,
            mut floor_generation,
            db_rev_floor,
            db_iss_floor,
            db_rev_hash,
            db_iss_hash,
            applied_cert_epoch,
            mut recovery_expected_rev_hash,
            mut recovery_expected_iss_hash,
            mut recovery_required_rev_digests,
            mut recovery_required_iss_digests,
            mut recovery_reason,
            mut recovery_sync_verified,
            mut restored_sync_verified,
            recovery_audit,
        ) = if db_was_empty {
            let standby = initial_trust_state == DaemonTrustState::RestoredHold;
            tx.execute(
                "INSERT INTO daemon_meta (
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation, floor_generation,
                    revocation_floor, issuance_floor, revocation_set_hash,
                    issuance_set_hash, applied_cert_epoch,
                    recovery_expected_rev_hash, recovery_expected_iss_hash,
                    recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                    recovery_reason, recovery_sync_verified, restored_sync_verified,
                    recovery_audit_json
                ) VALUES (1, ?1, ?2, 0, ?3, ?4, 1, 0, 0, 0, ?5, ?6, 0, NULL, NULL, NULL, NULL, NULL, 0, 0, NULL)",
                params![
                    cluster_id.0.as_slice(),
                    local_node.as_str(),
                    trust_state_str(initial_trust_state),
                    i64::from(standby),
                    empty_rev_hash.as_slice(),
                    empty_iss_hash.as_slice(),
                ],
            )?;
            (
                false,
                initial_trust_state,
                standby,
                1u64,
                0u64,
                0u64,
                0u64,
                empty_rev_hash,
                empty_iss_hash,
                0u64,
                None,
                None,
                Vec::new(),
                Vec::new(),
                None,
                false,
                false,
                None,
            )
        } else {
            let row = tx
                .query_row(
                    "SELECT cluster_id, local_node, initialized, trust_state,
                            standby_until_promoted, snapshot_generation, floor_generation,
                            revocation_floor, issuance_floor, revocation_set_hash,
                            issuance_set_hash, applied_cert_epoch,
                            recovery_expected_rev_hash, recovery_expected_iss_hash,
                            recovery_required_rev_digests_json, recovery_required_iss_digests_json,
                            recovery_reason, recovery_sync_verified, restored_sync_verified,
                            recovery_audit_json
                     FROM daemon_meta WHERE singleton = 1",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                            r.get::<_, Vec<u8>>(9)?,
                            r.get::<_, Vec<u8>>(10)?,
                            r.get::<_, i64>(11)?,
                            r.get::<_, Option<Vec<u8>>>(12)?,
                            r.get::<_, Option<Vec<u8>>>(13)?,
                            r.get::<_, Option<String>>(14)?,
                            r.get::<_, Option<String>>(15)?,
                            r.get::<_, Option<String>>(16)?,
                            r.get::<_, i64>(17)?,
                            r.get::<_, i64>(18)?,
                            r.get::<_, Option<String>>(19)?,
                        ))
                    },
                )
                .optional()?
                .ok_or(V2StoreError::Corrupt("missing daemon_meta singleton"))?;
            let stored_cid = ClusterId(blob_to_fixed::<16>(row.0, "bad daemon_meta cluster_id")?);
            if stored_cid != cluster_id {
                return Err(V2StoreError::Incompatible(
                    "daemon_meta cluster_id mismatch",
                ));
            }
            if row.1 != local_node.as_str() {
                return Err(V2StoreError::Incompatible(
                    "daemon_meta local_node mismatch",
                ));
            }
            let audit: Option<RecoveryAuditRecord> = row
                .19
                .as_deref()
                .map(|s| {
                    serde_json::from_str(s)
                        .map_err(|_| V2StoreError::Corrupt("bad daemon_meta recovery_audit_json"))
                })
                .transpose()?;
            let next_gen = u64::try_from(row.5)
                .map_err(|_| V2StoreError::Corrupt("negative snapshot_generation"))?
                .checked_add(1)
                .ok_or(V2StoreError::Corrupt("snapshot_generation overflow"))?;
            tx.execute(
                "UPDATE daemon_meta SET snapshot_generation = ?1 WHERE singleton = 1",
                params![next_gen as i64],
            )?;
            let exp_rev_hash = row
                .12
                .map(|b| blob_to_fixed::<32>(b, "bad recovery_expected_rev_hash"))
                .transpose()?;
            let exp_iss_hash = row
                .13
                .map(|b| blob_to_fixed::<32>(b, "bad recovery_expected_iss_hash"))
                .transpose()?;
            let req_digests = parse_digest_list_json(row.14.as_deref())?;
            let req_iss_digests = parse_digest_list_json(row.15.as_deref())?;
            (
                row.2 != 0,
                parse_trust_state(&row.3)?,
                row.4 != 0,
                next_gen,
                u64::try_from(row.6)
                    .map_err(|_| V2StoreError::Corrupt("negative floor_generation"))?,
                u64::try_from(row.7)
                    .map_err(|_| V2StoreError::Corrupt("negative revocation_floor"))?,
                u64::try_from(row.8)
                    .map_err(|_| V2StoreError::Corrupt("negative issuance_floor"))?,
                blob_to_fixed::<32>(row.9, "bad daemon_meta revocation_set_hash")?,
                blob_to_fixed::<32>(row.10, "bad daemon_meta issuance_set_hash")?,
                u64::try_from(row.11)
                    .map_err(|_| V2StoreError::Corrupt("negative applied_cert_epoch"))?,
                exp_rev_hash,
                exp_iss_hash,
                req_digests,
                req_iss_digests,
                row.16,
                row.17 != 0,
                row.18 != 0,
                audit,
            )
        };

        // Load and cryptographically re-verify every CA-signed record.
        let mut revocations = RevocationSet::new();
        {
            let mut stmt = tx.prepare("SELECT entry_digest, cbor FROM revocations")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            for row in rows {
                let (digest_raw, cbor_raw) = row?;
                let stored_digest = blob_to_fixed::<32>(digest_raw, "bad revocation digest")?;
                let entry = RevocationEntryV2::decode(&cbor_raw)
                    .map_err(|_| V2StoreError::Corrupt("invalid revocation CBOR"))?;
                if entry
                    .entry_digest()
                    .map_err(|_| V2StoreError::Corrupt("revocation digest encode failed"))?
                    != stored_digest
                {
                    return Err(V2StoreError::Corrupt("revocation digest mismatch"));
                }
                revocations
                    .insert_verified(entry, &ca_pub, cluster_id)
                    .map_err(|_| V2StoreError::Corrupt("revocation CA signature invalid"))?;
            }
        }

        let mut issuances = IssuanceSet::new();
        {
            let mut stmt = tx.prepare("SELECT entry_digest, cbor FROM issuances")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            for row in rows {
                let (digest_raw, cbor_raw) = row?;
                let stored_digest = blob_to_fixed::<32>(digest_raw, "bad issuance digest")?;
                let val = decode(&cbor_raw, 2048)
                    .map_err(|_| V2StoreError::Corrupt("invalid issuance CBOR"))?;
                let ev = IssuanceEventV2::from_cbor_value(val)
                    .map_err(|_| V2StoreError::Corrupt("malformed issuance event"))?;
                if ev
                    .entry_digest()
                    .map_err(|_| V2StoreError::Corrupt("issuance digest encode failed"))?
                    != stored_digest
                {
                    return Err(V2StoreError::Corrupt("issuance digest mismatch"));
                }
                issuances
                    .insert_verified(ev, &ca_pub, cluster_id)
                    .map_err(|_| V2StoreError::Corrupt("issuance CA signature invalid"))?;
            }
        }

        let mut issuer_epochs = IssuerEpochStore::new();
        if standby_until_promoted {
            issuer_epochs.mark_restored_standby();
        }
        {
            let mut stmt = tx.prepare("SELECT entry_digest, cbor FROM issuer_epochs")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            for row in rows {
                let (digest_raw, cbor_raw) = row?;
                let stored_digest = blob_to_fixed::<32>(digest_raw, "bad issuer_epoch digest")?;
                let val = decode(&cbor_raw, 1024)
                    .map_err(|_| V2StoreError::Corrupt("invalid issuer_epoch CBOR"))?;
                let ie = IssuerEpochV2::from_cbor_value(val)
                    .map_err(|_| V2StoreError::Corrupt("malformed issuer_epoch"))?;
                if ie
                    .rank_key()
                    .map_err(|_| V2StoreError::Corrupt("issuer_epoch rank_key failed"))?
                    .1
                    != stored_digest
                {
                    return Err(V2StoreError::Corrupt("issuer_epoch digest mismatch"));
                }
                issuer_epochs
                    .insert_verified(ie, &ca_pub, cluster_id)
                    .map_err(|_| V2StoreError::Corrupt("issuer_epoch CA signature invalid"))?;
            }
        }

        let mut latest_cert_epoch: Option<CertEpochV2> = None;
        {
            let mut stmt =
                tx.prepare("SELECT cert_epoch, cbor FROM cert_epochs ORDER BY cert_epoch ASC")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
            for row in rows {
                let (epoch_num, cbor_raw) = row?;
                let val = decode(&cbor_raw, 1024)
                    .map_err(|_| V2StoreError::Corrupt("invalid cert_epoch CBOR"))?;
                let ce = CertEpochV2::from_cbor_value(val)
                    .map_err(|_| V2StoreError::Corrupt("malformed cert_epoch"))?;
                if ce.cert_epoch != u64::try_from(epoch_num).unwrap_or(u64::MAX) {
                    return Err(V2StoreError::Corrupt("cert_epoch key mismatch"));
                }
                ce.verify(&ca_pub, cluster_id)
                    .map_err(|_| V2StoreError::Corrupt("cert_epoch CA signature invalid"))?;
                latest_cert_epoch = Some(ce);
            }
        }

        let (latest_checkpoint, latest_checkpoint_cbor) = {
            let row: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT cbor FROM revocation_checkpoints WHERE singleton = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(cbor_raw) = row {
                let val = decode(&cbor_raw, 1024)
                    .map_err(|_| V2StoreError::Corrupt("invalid checkpoint CBOR"))?;
                let cp = RevocationCheckpointV2::from_cbor_value(val)
                    .map_err(|_| V2StoreError::Corrupt("malformed checkpoint"))?;
                cp.verify(&ca_pub, cluster_id)
                    .map_err(|_| V2StoreError::Corrupt("checkpoint CA signature invalid"))?;
                (Some(cp), Some(cbor_raw))
            } else {
                (None, None)
            }
        };

        // Reconcile actual verified sets against DB metadata and two-phase external floor marker.
        // Determine FloorMatch BEFORE adopting floor counts so post-prune MatchesPending never
        // leaks a higher pre-prune count from the old external marker.
        let rev_count = revocations.len() as u64;
        let rev_hash = revocations.set_hash();
        let iss_count = issuances.len() as u64;
        let iss_hash = issuances.set_hash();

        let mut needs_recovery = trust_state == DaemonTrustState::RecoverySyncOnly;
        let mut finalize_marker: Option<ExternalFloorMarker> = None;
        let mut adopted_floors: Option<(u64, u64)> = None;
        let mut recovery_floor_candidate = (db_rev_floor, db_iss_floor);

        if !db_was_empty
            && (rev_count != db_rev_floor
                || iss_count != db_iss_floor
                || rev_hash != db_rev_hash
                || iss_hash != db_iss_hash)
            && trust_state != DaemonTrustState::RecoverySyncOnly
        {
            needs_recovery = true;
            recovery_reason.get_or_insert_with(|| "sqlite metadata mismatch".to_owned());
            recovery_expected_rev_hash.get_or_insert(db_rev_hash);
            recovery_expected_iss_hash.get_or_insert(db_iss_hash);
        }

        match ext {
            None => {
                // Missing external trust-floor marker after initialization or any floor mutation MUST trigger recovery.
                if db_initialized || floor_generation > 0 {
                    needs_recovery = true;
                    recovery_reason
                        .get_or_insert_with(|| "external trust-floor marker missing".to_owned());
                    recovery_expected_rev_hash.get_or_insert(db_rev_hash);
                    recovery_expected_iss_hash.get_or_insert(db_iss_hash);
                    if recovery_required_rev_digests.is_empty()
                        && rev_hash == db_rev_hash
                        && rev_count > 0
                        && rev_count <= MAX_FLOOR_DIGESTS as u64
                    {
                        recovery_required_rev_digests = Self::collect_rev_digests_set(&revocations)
                            .into_iter()
                            .collect();
                    }
                    if recovery_required_iss_digests.is_empty()
                        && iss_hash == db_iss_hash
                        && iss_count > 0
                        && iss_count <= MAX_FLOOR_DIGESTS as u64
                    {
                        recovery_required_iss_digests = Self::collect_iss_digests_set(&issuances)
                            .into_iter()
                            .collect();
                    }
                }
            }
            Some(mut marker) => {
                let ext_rev_floor = marker.revocation_floor;
                let ext_iss_floor = marker.issuance_floor;
                recovery_floor_candidate = (
                    db_rev_floor.max(ext_rev_floor),
                    db_iss_floor.max(ext_iss_floor),
                );
                if trust_state == DaemonTrustState::RecoverySyncOnly {
                    recovery_expected_rev_hash.get_or_insert(marker.revocation_set_hash()?);
                    recovery_expected_iss_hash.get_or_insert(marker.issuance_set_hash()?);
                    if recovery_required_rev_digests.is_empty() {
                        recovery_required_rev_digests =
                            decode_hex_digest_list(&marker.required_revocation_digests_hex)?;
                    }
                    if recovery_required_iss_digests.is_empty() {
                        recovery_required_iss_digests =
                            decode_hex_digest_list(&marker.required_issuance_digests_hex)?;
                    }
                    recovery_reason
                        .get_or_insert_with(|| "persisted recovery_sync_only state".to_owned());
                } else if !db_initialized
                    && !marker.initialized
                    && floor_generation == 0
                    && marker.generation == 0
                {
                    // Uninitialized fresh store with initial marker; nothing to recover yet.
                } else {
                    match marker.matches_state(
                        db_initialized,
                        floor_generation,
                        rev_count,
                        iss_count,
                        rev_hash,
                        iss_hash,
                    )? {
                        FloorMatch::MatchesCurrent => {
                            adopted_floors = Some((marker.revocation_floor, marker.issuance_floor));
                            if marker.pending.is_some() {
                                marker.pending = None;
                                finalize_marker = Some(marker);
                            }
                        }
                        FloorMatch::MatchesPending => {
                            marker.finalize_pending(db_initialized);
                            floor_generation = marker.generation;
                            adopted_floors = Some((marker.revocation_floor, marker.issuance_floor));
                            finalize_marker = Some(marker);
                        }
                        FloorMatch::Mismatch => {
                            needs_recovery = true;
                            recovery_reason.get_or_insert_with(|| {
                                if db_was_empty && marker.initialized {
                                    "database missing while external trust-floor marker exists"
                                        .to_owned()
                                } else {
                                    "database state does not match external trust-floor marker"
                                        .to_owned()
                                }
                            });
                            recovery_expected_rev_hash = Some(marker.revocation_set_hash()?);
                            recovery_expected_iss_hash = Some(marker.issuance_set_hash()?);
                            recovery_required_rev_digests =
                                decode_hex_digest_list(&marker.required_revocation_digests_hex)?;
                            recovery_required_iss_digests =
                                decode_hex_digest_list(&marker.required_issuance_digests_hex)?;
                            recovery_sync_verified = false;
                            restored_sync_verified = false;
                        }
                    }
                }
            }
        }

        let (final_rev_floor, final_iss_floor) = if needs_recovery {
            let reason = recovery_reason
                .clone()
                .unwrap_or_else(|| "trust-floor recovery required".to_owned());
            let (req_rev, req_iss) = recovery_floor_candidate;
            let req_digests_json = encode_digest_list_json(&recovery_required_rev_digests)?;
            let req_iss_digests_json = encode_digest_list_json(&recovery_required_iss_digests)?;
            trust_state = DaemonTrustState::RecoverySyncOnly;
            tx.execute(
                "UPDATE daemon_meta
                 SET trust_state = ?1, revocation_floor = ?2, issuance_floor = ?3,
                     recovery_expected_rev_hash = ?4, recovery_expected_iss_hash = ?5,
                     recovery_required_rev_digests_json = ?6,
                     recovery_required_iss_digests_json = ?7,
                     recovery_reason = ?8, recovery_sync_verified = ?9, restored_sync_verified = ?10
                 WHERE singleton = 1",
                params![
                    trust_state_str(trust_state),
                    req_rev as i64,
                    req_iss as i64,
                    recovery_expected_rev_hash.as_ref().map(|h| h.as_slice()),
                    recovery_expected_iss_hash.as_ref().map(|h| h.as_slice()),
                    req_digests_json,
                    req_iss_digests_json,
                    reason,
                    i64::from(recovery_sync_verified),
                    i64::from(restored_sync_verified),
                ],
            )?;
            recovery_reason = Some(reason);
            (req_rev, req_iss)
        } else if let Some((f_rev, f_iss)) = adopted_floors {
            (f_rev, f_iss)
        } else {
            (db_rev_floor.max(rev_count), db_iss_floor.max(iss_count))
        };

        tx.commit()?;

        if let Some(marker) = finalize_marker {
            write_floor_atomic(&floor_path, &marker)?;
        }

        Ok(Self {
            db,
            db_path: db_path_buf,
            floor_path,
            cluster_id,
            local_node,
            ca_pub,
            trust_state,
            standby_until_promoted,
            initialized: db_initialized,
            snapshot_generation,
            floor_generation,
            revocation_floor: final_rev_floor,
            issuance_floor: final_iss_floor,
            recovery_expected_rev_hash,
            recovery_expected_iss_hash,
            recovery_required_rev_digests,
            recovery_required_iss_digests,
            recovery_reason,
            recovery_sync_verified,
            restored_sync_verified,
            store_instance_id: un_agent_link_protocol::crypto::random_bytes::<16>()
                .map_err(V2StoreError::Protocol)?,
            trust_generation: 0,
            consumed_sync_evidence: BTreeSet::new(),
            recovery_audit,
            revocations,
            issuances,
            issuer_epochs,
            latest_cert_epoch,
            latest_checkpoint,
            latest_checkpoint_cbor,
            applied_cert_epoch,
        })
    }

    pub(super) fn connection(&self) -> &Connection {
        &self.db
    }

    pub(super) fn connection_mut(&mut self) -> &mut Connection {
        &mut self.db
    }

    pub fn cluster_id(&self) -> ClusterId {
        self.cluster_id
    }

    pub fn local_node(&self) -> &NodeName {
        &self.local_node
    }

    pub fn trust_state(&self) -> DaemonTrustState {
        self.trust_state
    }

    pub fn is_standby(&self) -> bool {
        self.standby_until_promoted
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn snapshot_generation(&self) -> u64 {
        self.snapshot_generation
    }

    pub fn floor_generation(&self) -> u64 {
        self.floor_generation
    }

    pub fn recovery_reason(&self) -> Option<&str> {
        self.recovery_reason.as_deref()
    }

    pub fn recovery_sync_verified(&self) -> bool {
        self.recovery_sync_verified
    }

    pub fn restored_sync_verified(&self) -> bool {
        self.restored_sync_verified
    }

    pub fn revocation_floor(&self) -> u64 {
        self.revocation_floor
    }

    pub fn issuance_floor(&self) -> u64 {
        self.issuance_floor
    }

    pub fn revocations(&self) -> &RevocationSet {
        &self.revocations
    }

    pub fn issuances(&self) -> &IssuanceSet {
        &self.issuances
    }

    pub fn issuances_mut(&mut self) -> &mut IssuanceSet {
        &mut self.issuances
    }

    pub fn issuer_epochs(&self) -> &IssuerEpochStore {
        &self.issuer_epochs
    }

    pub fn latest_cert_epoch(&self) -> Option<&CertEpochV2> {
        self.latest_cert_epoch.as_ref()
    }

    pub fn latest_checkpoint(&self) -> Option<&RevocationCheckpointV2> {
        self.latest_checkpoint.as_ref()
    }

    pub fn applied_cert_epoch(&self) -> u64 {
        self.applied_cert_epoch
    }

    pub fn can_issue(&self) -> bool {
        self.issuer_epochs
            .can_issue(&self.local_node, self.trust_state)
    }

    fn next_floor_generation(&self) -> Result<u64> {
        self.floor_generation
            .checked_add(1)
            .ok_or(V2StoreError::Corrupt("floor_generation overflow"))
    }

    fn collect_rev_digests_hex(set: &RevocationSet) -> Vec<String> {
        if set.len() > MAX_FLOOR_DIGESTS {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(set.len());
        let mut cursor = None;
        loop {
            let Ok((page, has_more)) = set.page_after(cursor, 64) else {
                return Vec::new();
            };
            for e in page {
                let Ok(d) = e.entry_digest() else {
                    return Vec::new();
                };
                cursor = Some(d);
                out.push(to_lower_hex(&d));
            }
            if !has_more {
                break;
            }
        }
        out.sort();
        out
    }

    fn collect_iss_digests_hex(set: &IssuanceSet) -> Vec<String> {
        if set.len() > MAX_FLOOR_DIGESTS {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(set.len());
        let mut cursor = None;
        loop {
            let Ok((page, has_more)) = set.page_after(cursor, 64) else {
                return Vec::new();
            };
            for e in page {
                let Ok(d) = e.entry_digest() else {
                    return Vec::new();
                };
                cursor = Some(d);
                out.push(to_lower_hex(&d));
            }
            if !has_more {
                break;
            }
        }
        out.sort();
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_pending_floor_full(
        &self,
        next_gen: u64,
        rev_floor: u64,
        iss_floor: u64,
        rev_hash: [u8; 32],
        iss_hash: [u8; 32],
        checkpoint_cbor: Option<&[u8]>,
        next_rev_digests_hex: Vec<String>,
        next_iss_digests_hex: Vec<String>,
    ) -> Result<()> {
        let cur_iss_hex = Self::collect_iss_digests_hex(&self.issuances);
        let pending = PendingFloorMarker::new(
            next_gen,
            rev_floor,
            iss_floor,
            rev_hash,
            iss_hash,
            checkpoint_cbor,
            next_rev_digests_hex,
        )
        .with_required_issuance_digests(next_iss_digests_hex);
        let marker = ExternalFloorMarker::new(
            self.cluster_id,
            self.initialized,
            self.floor_generation,
            self.revocation_floor,
            self.issuance_floor,
            self.revocations.set_hash(),
            self.issuances.set_hash(),
            self.latest_checkpoint_cbor.as_deref(),
            Self::collect_rev_digests_hex(&self.revocations),
            Some(pending),
        )
        .with_required_issuance_digests(cur_iss_hex);
        write_floor_atomic(&self.floor_path, &marker)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_pending_floor(
        &self,
        next_gen: u64,
        rev_floor: u64,
        iss_floor: u64,
        rev_hash: [u8; 32],
        iss_hash: [u8; 32],
        checkpoint_cbor: Option<&[u8]>,
    ) -> Result<()> {
        self.stage_pending_floor_full(
            next_gen,
            rev_floor,
            iss_floor,
            rev_hash,
            iss_hash,
            checkpoint_cbor,
            Self::collect_rev_digests_hex(&self.revocations),
            Self::collect_iss_digests_hex(&self.issuances),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_pending_floor_with_digests(
        &self,
        next_gen: u64,
        rev_floor: u64,
        iss_floor: u64,
        rev_hash: [u8; 32],
        iss_hash: [u8; 32],
        checkpoint_cbor: Option<&[u8]>,
        next_digests_hex: Vec<String>,
    ) -> Result<()> {
        self.stage_pending_floor_full(
            next_gen,
            rev_floor,
            iss_floor,
            rev_hash,
            iss_hash,
            checkpoint_cbor,
            next_digests_hex,
            Self::collect_iss_digests_hex(&self.issuances),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_external_floor(
        &self,
        initialized: bool,
        generation: u64,
        rev_floor: u64,
        iss_floor: u64,
        rev_hash: [u8; 32],
        iss_hash: [u8; 32],
        checkpoint_cbor: Option<&[u8]>,
    ) -> Result<()> {
        let marker = ExternalFloorMarker::new(
            self.cluster_id,
            initialized,
            generation,
            rev_floor,
            iss_floor,
            rev_hash,
            iss_hash,
            checkpoint_cbor,
            Self::collect_rev_digests_hex(&self.revocations),
            None,
        )
        .with_required_issuance_digests(Self::collect_iss_digests_hex(&self.issuances));
        write_floor_atomic(&self.floor_path, &marker)?;
        Ok(())
    }

    /// Persist `initialized = true` and mirror the current floor externally via two-phase write.
    pub fn mark_initialized(&mut self) -> Result<()> {
        if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            return Err(V2StoreError::TrustStateViolation(
                "cannot mark initialized while in recovery_sync_only",
            ));
        }
        let rev_hash = self.revocations.set_hash();
        let iss_hash = self.issuances.set_hash();
        let rev_floor = self.revocation_floor.max(self.revocations.len() as u64);
        let iss_floor = self.issuance_floor.max(self.issuances.len() as u64);
        let next_gen = self.next_floor_generation()?;
        self.stage_pending_floor(
            next_gen,
            rev_floor,
            iss_floor,
            rev_hash,
            iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
        )?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, floor_generation = ?1,
                 revocation_floor = ?2, issuance_floor = ?3,
                 revocation_set_hash = ?4, issuance_set_hash = ?5
             WHERE singleton = 1",
            params![
                next_gen as i64,
                rev_floor as i64,
                iss_floor as i64,
                rev_hash.as_slice(),
                iss_hash.as_slice(),
            ],
        )?;
        tx.commit()?;
        self.initialized = true;
        self.floor_generation = next_gen;
        self.revocation_floor = rev_floor;
        self.issuance_floor = iss_floor;
        self.finalize_external_floor(
            true,
            next_gen,
            rev_floor,
            iss_floor,
            rev_hash,
            iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
        )
    }

    /// Load durable `StateSync` continuation cursors and backoff for `peer`.
    pub fn load_peer_sync_state(&self, peer: &NodeName) -> Result<Option<PeerSyncRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT cycle_id, rev_cursor, iss_cursor, consecutive_failures, next_retry_at, updated_at
                 FROM peer_sync_state WHERE peer_node = ?1",
                params![peer.as_str()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((cycle_id, rev_cur, iss_cur, fails, next_retry, updated_at)) = row else {
            return Ok(None);
        };
        Ok(Some(PeerSyncRecord {
            peer_node: peer.clone(),
            cycle_id: u64::try_from(cycle_id).unwrap_or(0),
            rev_cursor: rev_cur
                .map(|b| blob_to_fixed::<32>(b, "bad peer_sync rev_cursor"))
                .transpose()?,
            iss_cursor: iss_cur
                .map(|b| blob_to_fixed::<32>(b, "bad peer_sync iss_cursor"))
                .transpose()?,
            consecutive_failures: u64::try_from(fails).unwrap_or(0),
            next_retry_at: u64::try_from(next_retry).unwrap_or(0),
            updated_at: u64::try_from(updated_at).unwrap_or(0),
        }))
    }

    /// Persist `StateSync` continuation cursors and failure backoff for `peer`.
    pub fn save_peer_sync_state(&mut self, rec: &PeerSyncRecord) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO peer_sync_state (
                peer_node, cycle_id, rev_cursor, iss_cursor,
                consecutive_failures, next_retry_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(peer_node) DO UPDATE SET
                cycle_id = excluded.cycle_id,
                rev_cursor = excluded.rev_cursor,
                iss_cursor = excluded.iss_cursor,
                consecutive_failures = excluded.consecutive_failures,
                next_retry_at = excluded.next_retry_at,
                updated_at = excluded.updated_at",
            params![
                rec.peer_node.as_str(),
                rec.cycle_id as i64,
                rec.rev_cursor.as_ref().map(|b| b.as_slice()),
                rec.iss_cursor.as_ref().map(|b| b.as_slice()),
                rec.consecutive_failures as i64,
                rec.next_retry_at as i64,
                rec.updated_at as i64,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reset continuation cursors and backoff for `peer` after a converged cycle.
    pub fn reset_peer_sync_cursors(&mut self, peer: &NodeName, now_unix: u64) -> Result<()> {
        let rec = PeerSyncRecord {
            peer_node: peer.clone(),
            cycle_id: 0,
            rev_cursor: None,
            iss_cursor: None,
            consecutive_failures: 0,
            next_retry_at: 0,
            updated_at: now_unix,
        };
        self.save_peer_sync_state(&rec)
    }

    pub(crate) const fn instance_id(&self) -> [u8; 16] {
        self.store_instance_id
    }

    pub const fn trust_generation(&self) -> u64 {
        self.trust_generation
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn recovery_audit(&self) -> Option<&RecoveryAuditRecord> {
        self.recovery_audit.as_ref()
    }

    pub fn acknowledge_recovery_audit(&mut self) -> Result<()> {
        let Some(ref mut audit) = self.recovery_audit else {
            return Ok(());
        };
        if audit.acknowledged {
            return Ok(());
        }
        let mut updated = audit.clone();
        updated.acknowledged = true;
        let json = serde_json::to_string(&updated)
            .map_err(|_| V2StoreError::Corrupt("failed to encode recovery_audit_json"))?;
        self.db.execute(
            "UPDATE daemon_meta SET recovery_audit_json = ?1 WHERE singleton = 1",
            params![json],
        )?;
        *audit = updated;
        Ok(())
    }

    pub fn floorless_recovery_warning(&self) -> Option<&str> {
        self.recovery_audit
            .as_ref()
            .filter(|a| !a.acknowledged)
            .map(|a| a.warning.as_str())
    }

    fn verify_and_consume_sync_evidence(&mut self, evidence: &VerifiedSyncEvidence) -> Result<()> {
        if evidence.target_store_instance_id != self.store_instance_id
            || evidence.target_cluster_id != self.cluster_id
            || evidence.target_local_node != self.local_node
        {
            return Err(V2StoreError::TrustStateViolation(
                "sync evidence does not belong to this store",
            ));
        }
        if evidence.trust_generation != self.trust_generation {
            return Err(V2StoreError::TrustStateViolation(
                "stale sync evidence for current trust generation",
            ));
        }
        if evidence.local_rev_set_hash != self.revocations.set_hash()
            || evidence.local_iss_set_hash != self.issuances.set_hash()
        {
            return Err(V2StoreError::TrustStateViolation(
                "sync evidence does not match current local revocation/issuance state",
            ));
        }
        let key = (
            evidence.peer.clone(),
            evidence.cycle_id,
            evidence.last_req_nonce,
        );
        if !self.consumed_sync_evidence.insert(key) {
            return Err(V2StoreError::TrustStateViolation(
                "sync evidence already consumed",
            ));
        }
        Ok(())
    }

    fn advance_trust_generation(&mut self) {
        self.trust_generation = self.trust_generation.wrapping_add(1);
        self.consumed_sync_evidence.clear();
    }

    /// Transition `BootstrapSyncRequired -> Healthy` using verified peer sync evidence
    /// including both `IssuerEpochV2` and `CertEpochV2` from a `Healthy` peer.
    pub fn complete_bootstrap_sync_verified(
        &mut self,
        evidence: &VerifiedSyncEvidence,
    ) -> Result<()> {
        self.verify_and_consume_sync_evidence(evidence)?;
        if !evidence.raw_hashes_match || !evidence.has_issuer_epoch || !evidence.has_cert_epoch {
            return Err(V2StoreError::TrustStateViolation(
                "bootstrap completion requires exact matching hashes and verified epochs from a healthy peer",
            ));
        }
        self.complete_bootstrap_sync(evidence.peer_rev_set_hash, evidence.peer_iss_set_hash)
    }

    /// Transition `RestoredHold -> Healthy` standby using verified peer sync evidence
    /// including both `IssuerEpochV2` and `CertEpochV2` from a `Healthy` peer.
    pub fn complete_restored_sync_verified(
        &mut self,
        evidence: &VerifiedSyncEvidence,
    ) -> Result<()> {
        self.verify_and_consume_sync_evidence(evidence)?;
        if !(evidence.raw_hashes_match || evidence.pruned_hashes_match)
            || !evidence.has_issuer_epoch
            || !evidence.has_cert_epoch
        {
            return Err(V2StoreError::TrustStateViolation(
                "restored_hold exit requires verified matching hashes and issuer/cert epochs from a healthy peer",
            ));
        }
        self.mark_verified_sync_completed()?;
        self.complete_restored_sync_to_standby()
    }

    /// Record that a verified `StateSyncBundleV2` from a peer converged with local state.
    pub(crate) fn mark_verified_sync_completed(&mut self) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        match self.trust_state {
            DaemonTrustState::RecoverySyncOnly => {
                tx.execute(
                    "UPDATE daemon_meta SET recovery_sync_verified = 1 WHERE singleton = 1",
                    [],
                )?;
                tx.commit()?;
                self.recovery_sync_verified = true;
            }
            DaemonTrustState::RestoredHold => {
                tx.execute(
                    "UPDATE daemon_meta SET restored_sync_verified = 1 WHERE singleton = 1",
                    [],
                )?;
                tx.commit()?;
                self.restored_sync_verified = true;
            }
            _ => {
                tx.commit()?;
            }
        }
        Ok(())
    }

    /// Transition `BootstrapSyncRequired -> Healthy` once both set hashes match.
    pub(crate) fn complete_bootstrap_sync(
        &mut self,
        expected_rev_hash: [u8; 32],
        expected_iss_hash: [u8; 32],
    ) -> Result<()> {
        if self.trust_state != DaemonTrustState::BootstrapSyncRequired {
            return Err(V2StoreError::TrustStateViolation(
                "not in bootstrap_sync_required state",
            ));
        }
        if self.revocations.set_hash() != expected_rev_hash
            || self.issuances.set_hash() != expected_iss_hash
        {
            return Err(V2StoreError::TrustStateViolation(
                "set hashes do not match expected bootstrap state",
            ));
        }
        let rev_floor = self.revocations.len() as u64;
        let iss_floor = self.issuances.len() as u64;
        let next_gen = self.next_floor_generation()?;
        self.stage_pending_floor(
            next_gen,
            rev_floor,
            iss_floor,
            expected_rev_hash,
            expected_iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
        )?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, trust_state = 'healthy', floor_generation = ?1,
                 revocation_floor = ?2, issuance_floor = ?3,
                 revocation_set_hash = ?4, issuance_set_hash = ?5
             WHERE singleton = 1",
            params![
                next_gen as i64,
                rev_floor as i64,
                iss_floor as i64,
                expected_rev_hash.as_slice(),
                expected_iss_hash.as_slice(),
            ],
        )?;
        tx.commit()?;
        self.initialized = true;
        self.trust_state = DaemonTrustState::Healthy;
        self.advance_trust_generation();
        self.floor_generation = next_gen;
        self.revocation_floor = rev_floor;
        self.issuance_floor = iss_floor;
        self.finalize_external_floor(
            true,
            next_gen,
            rev_floor,
            iss_floor,
            expected_rev_hash,
            expected_iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
        )
    }

    /// Exit `RecoverySyncOnly` using verified sync evidence from a healthy, non-revoked peer
    /// carrying both `IssuerEpochV2` and `CertEpochV2`. When both DB and external floor were lost,
    /// requires exact convergence with the current active issuer (otherwise use explicit
    /// `recover-override`).
    pub fn complete_recovery_sync_verified(
        &mut self,
        evidence: &VerifiedSyncEvidence,
        now_unix: u64,
    ) -> Result<RecoveryCompletion> {
        self.verify_and_consume_sync_evidence(evidence)?;
        if self.trust_state != DaemonTrustState::RecoverySyncOnly {
            return Err(V2StoreError::TrustStateViolation(
                "not in recovery_sync_only state",
            ));
        }
        if !evidence.has_issuer_epoch || !evidence.has_cert_epoch {
            return Err(V2StoreError::TrustStateViolation(
                "recovery_sync_only exit requires verified issuer and cert epochs from a healthy peer",
            ));
        }
        let mut peer_revoked = false;
        let mut rcur = None;
        while let Ok((page, has_more)) = self.revocations.page_after(rcur, 64) {
            for r in page {
                rcur = r.entry_digest().ok();
                if r.scope == un_agent_link_protocol::state::RevocationScope::Node
                    && r.target_node == evidence.peer
                {
                    peer_revoked = true;
                    break;
                }
            }
            if peer_revoked || !has_more {
                break;
            }
        }
        if peer_revoked {
            return Err(V2StoreError::TrustStateViolation(
                "cannot complete recovery against a revoked peer",
            ));
        }
        let has_local_floor = self.revocation_floor > 0
            || self.issuance_floor > 0
            || !self.recovery_required_rev_digests.is_empty()
            || !self.recovery_required_iss_digests.is_empty()
            || self.recovery_expected_rev_hash.is_some()
            || self.recovery_expected_iss_hash.is_some();
        if !has_local_floor {
            let synced_active_issuer = self
                .issuer_epochs
                .current_active()
                .ok()
                .flatten()
                .is_some_and(|e| e.active_issuer_node == evidence.peer);
            if !evidence.raw_hashes_match || !synced_active_issuer {
                return Err(V2StoreError::TrustStateViolation(
                    "floorless recovery requires exact raw hash match with the current active issuer or explicit recover-override",
                ));
            }
        }
        let audit_record = if !has_local_floor {
            Some(RecoveryAuditRecord {
                mode: "floorless_active_issuer".to_owned(),
                completed_at: now_unix,
                peer: Some(evidence.peer.as_str().to_owned()),
                warning: "floorless_recovery_completed: recovered without local floor by trusting active issuer; verify cluster epoch and revocations".to_owned(),
                acknowledged: false,
            })
        } else {
            None
        };
        self.complete_recovery_sync_with_audit(false, now_unix, audit_record)
    }

    /// Explicit operator single-peer recovery override to exit `RecoverySyncOnly`.
    pub fn override_recovery_single_peer(&mut self, now_unix: u64) -> Result<RecoveryCompletion> {
        let audit_record = Some(RecoveryAuditRecord {
            mode: "single_peer_override".to_owned(),
            completed_at: now_unix,
            peer: None,
            warning: "single_peer_recovery_override: exited recovery_sync_only with operator single-peer override; verify cluster revocation state".to_owned(),
            acknowledged: false,
        });
        self.complete_recovery_sync_with_audit(true, now_unix, audit_record)
    }

    /// Exit `RecoverySyncOnly` once a verified sync completed and recovered union satisfies
    /// required floor inclusion/hashes (or explicit operator single-peer override with warning).
    /// Performs legitimate pruning of expired `scope = 3` entries and writes the updated floor
    /// via the two-phase external marker protocol.
    #[allow(dead_code)]
    pub(crate) fn complete_recovery_sync(
        &mut self,
        allow_single_peer_override: bool,
        now_unix: u64,
    ) -> Result<RecoveryCompletion> {
        self.complete_recovery_sync_with_audit(allow_single_peer_override, now_unix, None)
    }

    fn complete_recovery_sync_with_audit(
        &mut self,
        allow_single_peer_override: bool,
        now_unix: u64,
        recovery_audit: Option<RecoveryAuditRecord>,
    ) -> Result<RecoveryCompletion> {
        if self.trust_state != DaemonTrustState::RecoverySyncOnly {
            return Err(V2StoreError::TrustStateViolation(
                "not in recovery_sync_only state",
            ));
        }
        let mut pruned_revs = self.revocations.clone();
        let pruned_count = pruned_revs.prune(now_unix, &self.issuances);
        let cur_rev_digests = Self::collect_rev_digests_set(&self.revocations);
        let pruned_rev_digests = Self::collect_rev_digests_set(&pruned_revs);
        let rev_count = pruned_revs.len() as u64;
        let iss_count = self.issuances.len() as u64;
        let rev_hash = pruned_revs.set_hash();
        let iss_hash = self.issuances.set_hash();

        let completion = if allow_single_peer_override {
            RecoveryCompletion::SinglePeerOverrideUsed {
                warning: "single-peer recovery override used; verify cluster revocation state",
            }
        } else {
            if !self.recovery_sync_verified {
                return Err(V2StoreError::TrustStateViolation(
                    "recovery sync has not been verified against a peer",
                ));
            }
            if !self.recovery_required_rev_digests.is_empty() {
                // Inclusion check: every required digest that is NOT an already-prunable expired
                // scope = 3 entry MUST exist in the recovered revocation set.
                for req_d in &self.recovery_required_rev_digests {
                    if !cur_rev_digests.contains(req_d) {
                        return Err(V2StoreError::TrustStateViolation(
                            "recovered revocation set is missing required floor entry",
                        ));
                    }
                }
                if (self.revocations.len() as u64) < self.revocation_floor {
                    return Err(V2StoreError::TrustStateViolation(
                        "recovered revocation count is below external floor",
                    ));
                }
            } else if self.revocation_floor > 0 {
                // No digest list persisted (e.g. missing floor file or > MAX_FLOOR_DIGESTS):
                // require exact hash match (before or after pruning) to prevent silent loss.
                let raw_hash = self.revocations.set_hash();
                let matches_expected = self
                    .recovery_expected_rev_hash
                    .is_some_and(|exp| raw_hash == exp || rev_hash == exp);
                if !matches_expected {
                    return Err(V2StoreError::TrustStateViolation(
                        "recovered revocation_set_hash does not match expected floor hash",
                    ));
                }
            }
            if !self.recovery_required_iss_digests.is_empty() {
                let cur_iss_digests = Self::collect_iss_digests_set(&self.issuances);
                for req_d in &self.recovery_required_iss_digests {
                    if !cur_iss_digests.contains(req_d) {
                        return Err(V2StoreError::TrustStateViolation(
                            "recovered issuance set is missing required floor entry",
                        ));
                    }
                }
            }
            if iss_count < self.issuance_floor {
                return Err(V2StoreError::TrustStateViolation(
                    "recovered issuance count is still below external floor",
                ));
            }
            if let Some(exp_iss) = self.recovery_expected_iss_hash
                && iss_count == self.issuance_floor
                && iss_hash != exp_iss
            {
                return Err(V2StoreError::TrustStateViolation(
                    "recovered issuance_set_hash does not match expected floor hash",
                ));
            }
            RecoveryCompletion::Recovered
        };

        let next_state = if self.standby_until_promoted {
            DaemonTrustState::RestoredHold
        } else {
            DaemonTrustState::Healthy
        };
        if pruned_count > 0 {
            self.reconcile_committed_issuer_renewals()?;
        }
        let next_gen = self.next_floor_generation()?;
        let next_digests_hex = Self::collect_rev_digests_hex(&pruned_revs);
        self.stage_pending_floor_with_digests(
            next_gen,
            rev_count,
            iss_count,
            rev_hash,
            iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
            next_digests_hex,
        )?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if pruned_count > 0 {
            let existing: Vec<Vec<u8>> = tx
                .prepare("SELECT entry_digest FROM revocations WHERE scope = 3")?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for raw in existing {
                let d = blob_to_fixed::<32>(raw, "bad revocation digest")?;
                if !pruned_rev_digests.contains(&d) {
                    tx.execute(
                        "DELETE FROM revocations WHERE entry_digest = ?1",
                        params![d.as_slice()],
                    )?;
                }
            }
        }
        let audit_json = recovery_audit
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| V2StoreError::Corrupt("failed to encode recovery_audit_json"))?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, trust_state = ?1, floor_generation = ?2,
                 revocation_floor = ?3, issuance_floor = ?4,
                 revocation_set_hash = ?5, issuance_set_hash = ?6,
                 recovery_expected_rev_hash = NULL, recovery_expected_iss_hash = NULL,
                 recovery_required_rev_digests_json = NULL,
                 recovery_required_iss_digests_json = NULL,
                 recovery_reason = NULL, recovery_sync_verified = 0,
                 restored_sync_verified = CASE WHEN ?1 = 'restored_hold' THEN 0 ELSE restored_sync_verified END,
                 recovery_audit_json = COALESCE(?7, recovery_audit_json)
             WHERE singleton = 1",
            params![
                trust_state_str(next_state),
                next_gen as i64,
                rev_count as i64,
                iss_count as i64,
                rev_hash.as_slice(),
                iss_hash.as_slice(),
                audit_json,
            ],
        )?;
        tx.commit()?;
        self.revocations = pruned_revs;
        self.initialized = true;
        self.trust_state = next_state;
        if recovery_audit.is_some() {
            self.recovery_audit = recovery_audit;
        }
        self.advance_trust_generation();
        if next_state == DaemonTrustState::RestoredHold {
            self.restored_sync_verified = false;
            self.issuer_epochs.mark_restored_standby();
        }
        self.floor_generation = next_gen;
        self.revocation_floor = rev_count;
        self.issuance_floor = iss_count;
        self.recovery_expected_rev_hash = None;
        self.recovery_expected_iss_hash = None;
        self.recovery_required_rev_digests.clear();
        self.recovery_required_iss_digests.clear();
        self.recovery_reason = None;
        self.recovery_sync_verified = false;
        self.finalize_external_floor(
            true,
            next_gen,
            rev_count,
            iss_count,
            rev_hash,
            iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
        )?;
        Ok(completion)
    }

    fn collect_rev_digests_set(set: &RevocationSet) -> BTreeSet<[u8; 32]> {
        let mut keep = BTreeSet::new();
        let mut cursor = None;
        while let Ok((page, has_more)) = set.page_after(cursor, 64) {
            for e in page {
                if let Ok(d) = e.entry_digest() {
                    cursor = Some(d);
                    keep.insert(d);
                }
            }
            if !has_more {
                break;
            }
        }
        keep
    }

    fn collect_iss_digests_set(set: &IssuanceSet) -> BTreeSet<[u8; 32]> {
        let mut keep = BTreeSet::new();
        let mut cursor = None;
        while let Ok((page, has_more)) = set.page_after(cursor, 64) {
            for e in page {
                if let Ok(d) = e.entry_digest() {
                    cursor = Some(d);
                    keep.insert(d);
                }
            }
            if !has_more {
                break;
            }
        }
        keep
    }

    /// Ensure a CA-backup restore places the node into standby (`standby_until_promoted = 1`).
    /// While in `RecoverySyncOnly`, preserves `recovery_sync_only` so recovery completes into
    /// `RestoredHold` standby rather than `Healthy`. Outside recovery, enters `RestoredHold`.
    pub fn mark_restored_standby(&mut self) -> Result<()> {
        if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            let tx = self
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE daemon_meta
                 SET standby_until_promoted = 1, restored_sync_verified = 0
                 WHERE singleton = 1",
                [],
            )?;
            tx.commit()?;
            self.standby_until_promoted = true;
            self.restored_sync_verified = false;
            self.advance_trust_generation();
            self.issuer_epochs.mark_restored_standby();
            return Ok(());
        }
        self.enter_restored_hold()
    }

    /// Place the node into `RestoredHold` as standby (cannot issue until explicit `ca promote`).
    /// Disallowed while in `RecoverySyncOnly`.
    pub fn enter_restored_hold(&mut self) -> Result<()> {
        if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            return Err(V2StoreError::TrustStateViolation(
                "cannot enter restored_hold while in recovery_sync_only",
            ));
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET trust_state = 'restored_hold', standby_until_promoted = 1,
                 restored_sync_verified = 0
             WHERE singleton = 1",
            [],
        )?;
        tx.commit()?;
        self.trust_state = DaemonTrustState::RestoredHold;
        self.standby_until_promoted = true;
        self.restored_sync_verified = false;
        self.advance_trust_generation();
        self.issuer_epochs.mark_restored_standby();
        Ok(())
    }

    /// Exit `RestoredHold` to `Healthy` while remaining standby (`can_issue() == false`).
    /// Requires a verified peer sync to have completed.
    pub(crate) fn complete_restored_sync_to_standby(&mut self) -> Result<()> {
        if self.trust_state != DaemonTrustState::RestoredHold {
            return Err(V2StoreError::TrustStateViolation(
                "not in restored_hold state",
            ));
        }
        if !self.restored_sync_verified {
            return Err(V2StoreError::TrustStateViolation(
                "restored_hold requires a verified peer state sync before exiting",
            ));
        }
        let rev_count = self.revocations.len() as u64;
        let iss_count = self.issuances.len() as u64;
        let rev_hash = self.revocations.set_hash();
        let iss_hash = self.issuances.set_hash();
        let next_gen = self.next_floor_generation()?;
        self.stage_pending_floor(
            next_gen,
            rev_count,
            iss_count,
            rev_hash,
            iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
        )?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, trust_state = 'healthy', standby_until_promoted = 1,
                 floor_generation = ?1, revocation_floor = ?2, issuance_floor = ?3,
                 revocation_set_hash = ?4, issuance_set_hash = ?5,
                 restored_sync_verified = 0
             WHERE singleton = 1",
            params![
                next_gen as i64,
                rev_count as i64,
                iss_count as i64,
                rev_hash.as_slice(),
                iss_hash.as_slice(),
            ],
        )?;
        tx.commit()?;
        self.initialized = true;
        self.trust_state = DaemonTrustState::Healthy;
        self.standby_until_promoted = true;
        self.restored_sync_verified = false;
        self.advance_trust_generation();
        self.floor_generation = next_gen;
        self.revocation_floor = rev_count;
        self.issuance_floor = iss_count;
        self.issuer_epochs.mark_restored_standby();
        self.finalize_external_floor(
            true,
            next_gen,
            rev_count,
            iss_count,
            rev_hash,
            iss_hash,
            self.latest_checkpoint_cbor.as_deref(),
        )
    }

    /// Record a verified `IssuerEpochV2` without clearing restored standby hold.
    pub fn insert_issuer_epoch(&mut self, entry: IssuerEpochV2) -> Result<()> {
        entry.verify(&self.ca_pub, self.cluster_id)?;
        let cbor = entry.encode()?;
        let digest = entry.rank_key()?.1;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO issuer_epochs (entry_digest, issuer_epoch, active_issuer_node, cbor)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                digest.as_slice(),
                entry.issuer_epoch as i64,
                entry.active_issuer_node.as_str(),
                cbor,
            ],
        )?;
        tx.commit()?;
        self.issuer_epochs
            .insert_verified(entry, &self.ca_pub, self.cluster_id)?;
        Ok(())
    }

    /// Explicitly promote the local node to active issuer, clearing standby hold iff Healthy,
    /// strictly `issuer_epoch == local_max + 1`, and unconflicted.
    pub fn promote_active_issuer(&mut self, entry: IssuerEpochV2) -> Result<()> {
        if self.trust_state != DaemonTrustState::Healthy {
            return Err(V2StoreError::TrustStateViolation(
                "cannot promote active issuer outside healthy state",
            ));
        }
        entry.verify(&self.ca_pub, self.cluster_id)?;
        if entry.active_issuer_node != self.local_node {
            return Err(V2StoreError::InvalidInput(
                "promote entry must name local_node as active_issuer_node",
            ));
        }
        let expected_epoch = self.issuer_epochs.next_promote_epoch()?;
        if entry.issuer_epoch != expected_epoch {
            return Err(V2StoreError::InvalidInput(
                "promote entry issuer_epoch must equal local_max + 1",
            ));
        }
        let mut candidate = self.issuer_epochs.clone();
        candidate.insert_verified(entry.clone(), &self.ca_pub, self.cluster_id)?;
        if candidate.is_conflicted() {
            return Err(V2StoreError::EpochConflict);
        }
        let cbor = entry.encode()?;
        let digest = entry.rank_key()?.1;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO issuer_epochs (entry_digest, issuer_epoch, active_issuer_node, cbor)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                digest.as_slice(),
                entry.issuer_epoch as i64,
                entry.active_issuer_node.as_str(),
                cbor,
            ],
        )?;
        tx.execute(
            "UPDATE daemon_meta SET standby_until_promoted = 0 WHERE singleton = 1",
            [],
        )?;
        tx.commit()?;
        self.issuer_epochs = candidate;
        self.issuer_epochs.clear_standby_on_promote();
        self.standby_until_promoted = false;
        Ok(())
    }

    pub fn insert_cert_epoch(&mut self, ce: CertEpochV2) -> Result<()> {
        ce.verify(&self.ca_pub, self.cluster_id)?;
        let cbor = encode(&ce.to_cbor_value())?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO cert_epochs (cert_epoch, cbor) VALUES (?1, ?2)",
            params![ce.cert_epoch as i64, cbor],
        )?;
        tx.commit()?;
        if self
            .latest_cert_epoch
            .as_ref()
            .is_none_or(|cur| ce.cert_epoch > cur.cert_epoch)
        {
            self.latest_cert_epoch = Some(ce);
        }
        Ok(())
    }

    pub fn insert_revocation_checkpoint(&mut self, cp: RevocationCheckpointV2) -> Result<()> {
        cp.verify(&self.ca_pub, self.cluster_id)?;
        if let Some(ref cur) = self.latest_checkpoint
            && (cp.issued_at < cur.issued_at
                || (cp.issued_at == cur.issued_at && cp.entry_count < cur.entry_count))
        {
            return Err(V2StoreError::InvalidInput(
                "revocation checkpoint issued_at must be monotonic",
            ));
        }
        let cbor = encode(&cp.to_cbor_value())?;
        let in_recovery = self.trust_state == DaemonTrustState::RecoverySyncOnly;
        let next_gen = if in_recovery {
            self.floor_generation
        } else {
            self.next_floor_generation()?
        };
        if !in_recovery {
            self.stage_pending_floor(
                next_gen,
                self.revocation_floor,
                self.issuance_floor,
                self.revocations.set_hash(),
                self.issuances.set_hash(),
                Some(&cbor),
            )?;
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO revocation_checkpoints (singleton, entry_count, revocation_set_hash, issued_at, cbor)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(singleton) DO UPDATE SET
               entry_count = excluded.entry_count,
               revocation_set_hash = excluded.revocation_set_hash,
               issued_at = excluded.issued_at,
               cbor = excluded.cbor",
            params![
                cp.entry_count as i64,
                cp.revocation_set_hash.as_slice(),
                cp.issued_at as i64,
                cbor,
            ],
        )?;
        if !in_recovery {
            tx.execute(
                "UPDATE daemon_meta SET floor_generation = ?1 WHERE singleton = 1",
                params![next_gen as i64],
            )?;
        }
        tx.commit()?;
        self.latest_checkpoint = Some(cp);
        self.latest_checkpoint_cbor = Some(cbor);
        if !in_recovery {
            self.floor_generation = next_gen;
            self.finalize_external_floor(
                self.initialized,
                next_gen,
                self.revocation_floor,
                self.issuance_floor,
                self.revocations.set_hash(),
                self.issuances.set_hash(),
                self.latest_checkpoint_cbor.as_deref(),
            )?;
        }
        Ok(())
    }

    /// Verify and persist a `RevocationEntryV2`, advancing floor & external marker via two-phase write.
    pub fn insert_revocation(
        &mut self,
        entry: RevocationEntryV2,
        now_unix: u64,
    ) -> Result<RevocationInsertResult> {
        let mut next_set = self.revocations.clone();
        let outcome = next_set.insert_verified_at(
            entry.clone(),
            &self.ca_pub,
            self.cluster_id,
            &self.issuances,
            now_unix,
        )?;
        if outcome != RevocationInsertResult::Inserted {
            return Ok(outcome);
        }
        let digest = entry.entry_digest()?;
        let cbor = entry.encode()?;
        let new_hash = next_set.set_hash();
        let in_recovery = self.trust_state == DaemonTrustState::RecoverySyncOnly;
        let new_floor = if in_recovery {
            self.revocation_floor
        } else {
            self.revocation_floor.max(next_set.len() as u64)
        };
        let next_gen = if in_recovery {
            self.floor_generation
        } else {
            self.next_floor_generation()?
        };
        if !in_recovery {
            self.stage_pending_floor_with_digests(
                next_gen,
                new_floor,
                self.issuance_floor,
                new_hash,
                self.issuances.set_hash(),
                self.latest_checkpoint_cbor.as_deref(),
                Self::collect_rev_digests_hex(&next_set),
            )?;
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO revocations (
                entry_digest, scope, target_node, pubkey_sha256, cert_serial, cert_not_after, cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                digest.as_slice(),
                entry.scope as i64,
                entry.target_node.as_str(),
                entry.pubkey_sha256.as_ref().map(|h| h.as_slice()),
                entry.cert_serial.as_ref().map(|s| s.as_bytes().as_slice()),
                entry.cert_not_after as i64,
                cbor,
            ],
        )?;
        if !in_recovery {
            tx.execute(
                "UPDATE daemon_meta SET floor_generation = ?1, revocation_floor = ?2, revocation_set_hash = ?3 WHERE singleton = 1",
                params![next_gen as i64, new_floor as i64, new_hash.as_slice()],
            )?;
        }
        tx.commit()?;
        self.revocations = next_set;
        if !in_recovery {
            self.floor_generation = next_gen;
            self.revocation_floor = new_floor;
            self.finalize_external_floor(
                self.initialized,
                next_gen,
                new_floor,
                self.issuance_floor,
                new_hash,
                self.issuances.set_hash(),
                self.latest_checkpoint_cbor.as_deref(),
            )?;
        }
        Ok(outcome)
    }

    /// Verify and persist an `IssuanceEventV2`, advancing floor & external marker via two-phase write.
    pub fn insert_issuance(&mut self, event: IssuanceEventV2) -> Result<bool> {
        let mut next_set = self.issuances.clone();
        if !next_set.insert_verified(event.clone(), &self.ca_pub, self.cluster_id)? {
            return Ok(false);
        }
        let digest = event.entry_digest()?;
        let cbor = event.encode()?;
        let new_hash = next_set.set_hash();
        let in_recovery = self.trust_state == DaemonTrustState::RecoverySyncOnly;
        let new_floor = if in_recovery {
            self.issuance_floor
        } else {
            self.issuance_floor.max(next_set.len() as u64)
        };
        let next_gen = if in_recovery {
            self.floor_generation
        } else {
            self.next_floor_generation()?
        };
        if !in_recovery {
            self.stage_pending_floor_full(
                next_gen,
                self.revocation_floor,
                new_floor,
                self.revocations.set_hash(),
                new_hash,
                self.latest_checkpoint_cbor.as_deref(),
                Self::collect_rev_digests_hex(&self.revocations),
                Self::collect_iss_digests_hex(&next_set),
            )?;
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO issuances (
                entry_digest, node_name, cert_serial, cert_seq,
                initial_pubkey_sha256, current_pubkey_sha256, not_after, cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                digest.as_slice(),
                event.node_name.as_str(),
                event.cert_serial.as_bytes().as_slice(),
                event.cert_seq as i64,
                event.initial_pubkey_sha256.as_slice(),
                event.current_pubkey_sha256.as_slice(),
                event.not_after as i64,
                cbor,
            ],
        )?;
        if !in_recovery {
            tx.execute(
                "UPDATE daemon_meta SET floor_generation = ?1, issuance_floor = ?2, issuance_set_hash = ?3 WHERE singleton = 1",
                params![next_gen as i64, new_floor as i64, new_hash.as_slice()],
            )?;
        }
        tx.commit()?;
        self.issuances = next_set;
        if !in_recovery {
            self.floor_generation = next_gen;
            self.issuance_floor = new_floor;
            self.finalize_external_floor(
                self.initialized,
                next_gen,
                self.revocation_floor,
                new_floor,
                self.revocations.set_hash(),
                new_hash,
                self.latest_checkpoint_cbor.as_deref(),
            )?;
        }
        Ok(true)
    }

    /// Prune expired `scope = 3` revocation entries using authoritative `IssuanceEventV2.not_after`,
    /// updating both SQLite and the two-phase external trust floor. Disallowed in `RecoverySyncOnly`.
    pub fn prune_expired_revocations(&mut self, now_unix: u64) -> Result<usize> {
        if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            return Err(V2StoreError::TrustStateViolation(
                "cannot prune revocations while in recovery_sync_only",
            ));
        }
        self.reconcile_committed_issuer_renewals()?;
        let mut next_set = self.revocations.clone();
        let pruned = next_set.prune(now_unix, &self.issuances);
        if pruned == 0 {
            return Ok(0);
        }
        let mut keep = BTreeSet::new();
        let mut cursor = None;
        loop {
            let (page, has_more) = next_set.page_after(cursor, 64)?;
            for e in page {
                let d = e.entry_digest()?;
                cursor = Some(d);
                keep.insert(d);
            }
            if !has_more {
                break;
            }
        }
        let new_hash = next_set.set_hash();
        let new_floor = next_set.len() as u64;
        let next_gen = self.next_floor_generation()?;
        let next_digests_hex = Self::collect_rev_digests_hex(&next_set);
        self.stage_pending_floor_with_digests(
            next_gen,
            new_floor,
            self.issuance_floor,
            new_hash,
            self.issuances.set_hash(),
            self.latest_checkpoint_cbor.as_deref(),
            next_digests_hex,
        )?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Vec<Vec<u8>> = tx
            .prepare("SELECT entry_digest FROM revocations WHERE scope = 3")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for raw in existing {
            let d = blob_to_fixed::<32>(raw, "bad revocation digest")?;
            if !keep.contains(&d) {
                tx.execute(
                    "DELETE FROM revocations WHERE entry_digest = ?1",
                    params![d.as_slice()],
                )?;
            }
        }
        tx.execute(
            "UPDATE daemon_meta SET floor_generation = ?1, revocation_floor = ?2, revocation_set_hash = ?3 WHERE singleton = 1",
            params![next_gen as i64, new_floor as i64, new_hash.as_slice()],
        )?;
        tx.commit()?;
        self.revocations = next_set;
        self.floor_generation = next_gen;
        self.revocation_floor = new_floor;
        self.finalize_external_floor(
            self.initialized,
            next_gen,
            new_floor,
            self.issuance_floor,
            new_hash,
            self.issuances.set_hash(),
            self.latest_checkpoint_cbor.as_deref(),
        )?;
        Ok(pruned)
    }

    pub fn set_reload_backoff_json(&mut self, json: Option<&str>) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta SET reload_backoff_json = ?1 WHERE singleton = 1",
            params![json],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn reload_backoff_json(&self) -> Result<Option<String>> {
        let val: Option<String> = self.db.query_row(
            "SELECT reload_backoff_json FROM daemon_meta WHERE singleton = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(val)
    }

    // -----------------------------------------------------------------------
    // Persistent Replay Cache (PK = sender_node, purpose, nonce)
    // -----------------------------------------------------------------------

    pub fn check_or_insert_replay(
        &mut self,
        sender_node: &NodeName,
        purpose: u64,
        nonce: [u8; 16],
        request_hash: [u8; 32],
        expires_at: u64,
    ) -> Result<ReplayCheckResult> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        type ReplayCacheRow = (Vec<u8>, Option<i64>, Option<i64>, Option<Vec<u8>>);
        let existing: Option<ReplayCacheRow> = tx
            .query_row(
                "SELECT request_hash, ack_status, ack_subcode, ack_detail_cbor
                 FROM replay_cache
                 WHERE sender_node = ?1 AND purpose = ?2 AND nonce = ?3",
                params![sender_node.as_str(), purpose as i64, nonce.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((stored_hash_raw, status_opt, subcode_opt, detail_opt)) = existing {
            let stored_hash = blob_to_fixed::<32>(stored_hash_raw, "bad replay request_hash")?;
            if stored_hash != request_hash {
                return Ok(ReplayCheckResult::HashMismatch);
            }
            let Some(status_raw) = status_opt else {
                return Ok(ReplayCheckResult::Incomplete);
            };
            let status = AckStatus::from_u64(
                u64::try_from(status_raw).map_err(|_| V2StoreError::Corrupt("bad ack_status"))?,
            )?;
            let subcode = AckSubcode::from_u64(
                u64::try_from(subcode_opt.unwrap_or(0))
                    .map_err(|_| V2StoreError::Corrupt("bad ack_subcode"))?,
            )?;
            return Ok(ReplayCheckResult::Duplicate(PersistedReplayOutcome {
                status,
                subcode,
                detail_cbor: detail_opt.unwrap_or_default(),
            }));
        }
        // Check if we can evict expired entries before rejecting on per-sender replay cap.
        let sender_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM replay_cache WHERE sender_node = ?1",
            params![sender_node.as_str()],
            |r| r.get(0),
        )?;
        if sender_count >= MAX_PERSISTENT_REPLAY_PER_SENDER {
            return Err(V2StoreError::QuotaExceeded);
        }
        tx.execute(
            "INSERT INTO replay_cache (
                sender_node, purpose, nonce, request_hash, expires_at,
                ack_status, ack_subcode, ack_detail_cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, NULL)",
            params![
                sender_node.as_str(),
                purpose as i64,
                nonce.as_slice(),
                request_hash.as_slice(),
                expires_at as i64,
            ],
        )?;
        tx.commit()?;
        Ok(ReplayCheckResult::New)
    }

    /// Persist a non-transient outcome for re-signing a fresh `SignedAckV2` on replay.
    /// `AckStatus::Overloaded` is NEVER persisted; any incomplete reservation is removed instead.
    pub fn store_replay_outcome(
        &mut self,
        sender_node: &NodeName,
        purpose: u64,
        nonce: [u8; 16],
        outcome: &PersistedReplayOutcome,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if outcome.status == AckStatus::Overloaded {
            tx.execute(
                "DELETE FROM replay_cache
                 WHERE sender_node = ?1 AND purpose = ?2 AND nonce = ?3 AND ack_status IS NULL",
                params![sender_node.as_str(), purpose as i64, nonce.as_slice()],
            )?;
        } else {
            tx.execute(
                "UPDATE replay_cache
                 SET ack_status = ?4, ack_subcode = ?5, ack_detail_cbor = ?6
                 WHERE sender_node = ?1 AND purpose = ?2 AND nonce = ?3",
                params![
                    sender_node.as_str(),
                    purpose as i64,
                    nonce.as_slice(),
                    outcome.status as i64,
                    outcome.subcode as i64,
                    outcome.detail_cbor.as_slice(),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn cancel_replay(
        &mut self,
        sender_node: &NodeName,
        purpose: u64,
        nonce: [u8; 16],
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM replay_cache
             WHERE sender_node = ?1 AND purpose = ?2 AND nonce = ?3 AND ack_status IS NULL",
            params![sender_node.as_str(), purpose as i64, nonce.as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn prune_replay_cache(&mut self, now_unix: u64) -> Result<usize> {
        let cutoff = now_unix.saturating_sub(EXPIRY_GRACE_SECS) as i64;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "DELETE FROM replay_cache WHERE expires_at < ?1",
            params![cutoff],
        )?;
        tx.commit()?;
        Ok(n)
    }

    // -----------------------------------------------------------------------
    // Consultations, Delivery, Progress & Durable `retry_key`
    // -----------------------------------------------------------------------

    /// Atomically create a local outbound `ask` consultation with durable `retry_key` idempotency.
    pub fn create_local_ask_with_retry(
        &mut self,
        req: AskRetryRequest<'_>,
    ) -> Result<RetryOutcome> {
        self.create_checked_ask(req, true)
    }

    pub(crate) fn create_checked_ask(
        &mut self,
        req: AskRetryRequest<'_>,
        accepted: bool,
    ) -> Result<RetryOutcome> {
        let durable = req.ttl_secs == un_agent_link_protocol::UNTIL_CLOSED;
        if !durable && (req.ttl_secs == 0 || req.ttl_secs > MAX_CONSULTATION_TTL_SECS) {
            return Err(V2StoreError::InvalidInput("ttl_secs out of bounds"));
        }
        let expires_at = if durable {
            un_agent_link_protocol::UNTIL_CLOSED
        } else {
            req.now_unix
                .checked_add(req.ttl_secs)
                .ok_or(V2StoreError::InvalidInput("expires_at overflow"))?
        };
        let deliver = DeliverV2 {
            kind: DeliverKind::Ask,
            transfer_id: req.transfer_id,
            request_id: req.request_id.clone(),
            from_mailbox_id: req.from_mailbox_id.clone(),
            to_mailbox_id: req.to_mailbox_id.clone(),
            body_utf8: req.body_utf8.to_owned(),
            consultation_expires_at: expires_at,
            from_banner: req.from_banner.map(str::to_owned),
        };
        deliver.validate()?;
        let plaintext_hash = sha256(&deliver.encode()?);
        let fingerprint = sha256(&encode(&CborValue::Array(vec![
            CborValue::Text(req.target_node.as_str().to_owned()),
            CborValue::Text(req.to_mailbox_id.as_str().to_owned()),
            CborValue::Text(req.body_utf8.to_owned()),
            CborValue::Uint(req.ttl_secs),
        ]))?);

        let local_node = self.local_node.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(key) = req.retry_key {
            type RetryKeyRow = (Vec<u8>, String, Vec<u8>, String, i64);
            let existing: Option<RetryKeyRow> = tx
                .query_row(
                    "SELECT request_fingerprint, request_id, transfer_id, original_result_json, expires_at
                     FROM retry_keys
                     WHERE profile = ?1 AND agent = ?2 AND operation = 'ask' AND retry_key = ?3",
                    params![req.profile, req.agent, key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            if let Some((fp_raw, rid_raw, tid_raw, orig_json, exp)) = existing
                && u64::try_from(exp).unwrap_or(0) > req.now_unix
            {
                let stored_fp = blob_to_fixed::<32>(fp_raw, "bad retry fingerprint")?;
                if stored_fp != fingerprint {
                    return Err(V2StoreError::RetryKeyConflict);
                }
                let rid = RequestId::parse(&rid_raw)
                    .map_err(|_| V2StoreError::Corrupt("invalid stored retry request_id"))?;
                let tid = blob_to_fixed::<16>(tid_raw, "bad stored retry transfer_id")?;
                return Ok(RetryOutcome::Replayed {
                    request_id: rid,
                    transfer_id: tid,
                    original_result_json: orig_json,
                });
            }
        }

        if !accepted {
            return Err(V2StoreError::InvalidInput("inactive local mailbox"));
        }
        tx.execute(
            "INSERT INTO consultations (
                asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                expires_at, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', 'queued', ?9, ?10)",
            params![
                local_node.as_str(),
                req.request_id.as_str(),
                req.target_node.as_str(),
                req.from_mailbox_id.as_str(),
                req.to_mailbox_id.as_str(),
                req.transfer_id.as_slice(),
                req.body_utf8,
                req.from_banner,
                expires_at as i64,
                req.now_unix as i64,
            ],
        )?;
        tx.execute(
            "INSERT INTO transfer_dedup (
                sender_node, transfer_id, kind, plaintext_hash, asker_node, request_id, created_at
            ) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)",
            params![
                local_node.as_str(),
                req.transfer_id.as_slice(),
                plaintext_hash.as_slice(),
                local_node.as_str(),
                req.request_id.as_str(),
                req.now_unix as i64,
            ],
        )?;
        if let Some(key) = req.retry_key {
            let result_json = json!({
                "request_id": req.request_id.as_str(),
                "transfer_id_hex": to_lower_hex(&req.transfer_id),
                "expires_at": expires_at,
            })
            .to_string();
            tx.execute(
                "INSERT INTO retry_keys (
                    profile, agent, operation, retry_key, request_fingerprint,
                    request_id, transfer_id, state, original_result_json, expires_at
                ) VALUES (?1, ?2, 'ask', ?3, ?4, ?5, ?6, 'queued', ?7, ?8)
                ON CONFLICT(profile, agent, operation, retry_key) DO UPDATE SET
                    request_fingerprint = excluded.request_fingerprint,
                    request_id = excluded.request_id,
                    transfer_id = excluded.transfer_id,
                    state = excluded.state,
                    original_result_json = excluded.original_result_json,
                    expires_at = excluded.expires_at",
                params![
                    req.profile,
                    req.agent,
                    key,
                    fingerprint.as_slice(),
                    req.request_id.as_str(),
                    req.transfer_id.as_slice(),
                    result_json,
                    expires_at as i64,
                ],
            )?;
        }
        if req.target_node == &local_node {
            tx.execute("UPDATE consultations SET delivery_state='delivered' WHERE asker_node=?1 AND request_id=?2",params![local_node.as_str(),req.request_id.as_str()])?;
        } else {
            let outbox_payload = json!({
                "from_mailbox_id": req.from_mailbox_id.as_str(),
                "to_mailbox_id": req.to_mailbox_id.as_str(),
                "body_utf8": req.body_utf8,
                "from_banner": req.from_banner,
                "expires_at": expires_at,
            })
            .to_string();
            check_outbox_capacity_tx(&tx, outbox_payload.len() as u64)?;
            tx.execute(
                "INSERT INTO outbox (
                kind, target_node, asker_node, request_id, transfer_id, safe_filename,
                payload_json, state, attempts, next_attempt_at, created_at, updated_at
            ) VALUES ('ask', ?1, ?2, ?3, ?4, NULL, ?5, 'pending', 0, ?6, ?6, ?6)",
                params![
                    req.target_node.as_str(),
                    local_node.as_str(),
                    req.request_id.as_str(),
                    req.transfer_id.as_slice(),
                    outbox_payload,
                    req.now_unix as i64,
                ],
            )?;
        }
        tx.commit()?;
        Ok(RetryOutcome::Created {
            request_id: req.request_id.clone(),
            transfer_id: req.transfer_id,
            expires_at,
        })
    }

    /// Apply an inbound `DeliverV2` (`ask`, `reply`, `receipt`, or `extend`) in a single transaction (§8.1).
    pub fn apply_inbound_deliver(
        &mut self,
        sender_node: &NodeName,
        target_node: &NodeName,
        deliver: &DeliverV2,
        allowed_local_mailboxes: &BTreeSet<String>,
        envelope_issued_at: u64,
        now_unix: u64,
    ) -> Result<DeliverApplyOutcome> {
        deliver.validate_with_envelope(envelope_issued_at)?;
        let plaintext_hash = sha256(&deliver.encode()?);
        let local_node = self.local_node.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Step 1: (sender_node, transfer_id) deduplication.
        let dedup: Option<Vec<u8>> = tx
            .query_row(
                "SELECT plaintext_hash FROM transfer_dedup WHERE sender_node = ?1 AND transfer_id = ?2",
                params![sender_node.as_str(), deliver.transfer_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(stored_raw) = dedup {
            let stored = blob_to_fixed::<32>(stored_raw, "bad transfer_dedup hash")?;
            return Ok(if stored == plaintext_hash {
                DeliverApplyOutcome::Duplicate
            } else {
                DeliverApplyOutcome::IdConflict
            });
        }

        // Step 2 & 3: Participant/mailbox verification, quota, expiry, and state checks.
        match deliver.kind {
            DeliverKind::Ask => {
                if target_node != &local_node {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
                }
                if !allowed_local_mailboxes.contains(deliver.to_mailbox_id.as_str()) {
                    return Ok(DeliverApplyOutcome::MailboxNotFound);
                }
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM consultations WHERE asker_node = ?1 AND request_id = ?2)",
                    params![sender_node.as_str(), deliver.request_id.as_str()],
                    |r| r.get(0),
                )?;
                if exists {
                    return Ok(DeliverApplyOutcome::IdConflict);
                }
                if deliver.consultation_expires_at <= now_unix {
                    return Ok(DeliverApplyOutcome::Expired);
                }
                let open_count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM consultations
                     WHERE asker_node = ?1 AND target_node = ?2
                       AND state = 'open' AND expires_at > ?3",
                    params![sender_node.as_str(), local_node.as_str(), now_unix as i64],
                    |r| r.get(0),
                )?;
                if u64::try_from(open_count).unwrap_or(u64::MAX)
                    >= MAX_OPEN_CONSULTATIONS_PER_SENDER
                {
                    return Ok(DeliverApplyOutcome::QuotaExceeded);
                }
                tx.execute(
                    "INSERT INTO consultations (
                        asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                        ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                        expires_at, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', 'delivered', ?9, ?10)",
                    params![
                        sender_node.as_str(),
                        deliver.request_id.as_str(),
                        target_node.as_str(),
                        deliver.from_mailbox_id.as_str(),
                        deliver.to_mailbox_id.as_str(),
                        deliver.transfer_id.as_slice(),
                        deliver.body_utf8,
                        deliver.from_banner,
                        deliver.consultation_expires_at as i64,
                        now_unix as i64,
                    ],
                )?;
                tx.execute(
                    "INSERT INTO transfer_dedup (
                        sender_node, transfer_id, kind, plaintext_hash, asker_node, request_id, created_at
                    ) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)",
                    params![
                        sender_node.as_str(),
                        deliver.transfer_id.as_slice(),
                        plaintext_hash.as_slice(),
                        sender_node.as_str(),
                        deliver.request_id.as_str(),
                        now_unix as i64,
                    ],
                )?;
            }
            DeliverKind::Reply => {
                if target_node != &local_node {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
                }
                let row: Option<(String, String, String, String, i64)> = tx
                    .query_row(
                        "SELECT target_node, from_mailbox_id, to_mailbox_id, state, expires_at
                         FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                        params![target_node.as_str(), deliver.request_id.as_str()],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?;
                let Some((orig_target, orig_from_mb, orig_to_mb, state_s, exp)) = row else {
                    return Ok(DeliverApplyOutcome::NotFound);
                };
                if orig_target != sender_node.as_str()
                    || deliver.from_mailbox_id.as_str() != orig_to_mb
                    || deliver.to_mailbox_id.as_str() != orig_from_mb
                {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
                }
                let state = ConsultationState::parse(&state_s)?;
                if u64::try_from(exp).unwrap_or(0) <= now_unix {
                    return Ok(DeliverApplyOutcome::Expired);
                }
                match state {
                    ConsultationState::Answered => return Ok(DeliverApplyOutcome::AlreadyAnswered),
                    ConsultationState::Expired | ConsultationState::Cancelled => {
                        return Ok(DeliverApplyOutcome::Closed);
                    }
                    ConsultationState::Open => {}
                }
                tx.execute(
                    "UPDATE consultations
                     SET state = 'answered', delivery_state = 'delivered',
                         answer_utf8 = ?3, answer_transfer_id = ?4, answered_at = ?5
                     WHERE asker_node = ?1 AND request_id = ?2",
                    params![
                        target_node.as_str(),
                        deliver.request_id.as_str(),
                        deliver.body_utf8,
                        deliver.transfer_id.as_slice(),
                        now_unix as i64,
                    ],
                )?;
                tx.execute(
                    "UPDATE progress_state
                     SET message = '', percent = NULL, closed_tombstone_until = ?3
                     WHERE asker_node = ?1 AND request_id = ?2",
                    params![
                        target_node.as_str(),
                        deliver.request_id.as_str(),
                        now_unix.saturating_add(PROGRESS_TOMBSTONE_SECS) as i64,
                    ],
                )?;
                tx.execute(
                    "INSERT INTO transfer_dedup (
                        sender_node, transfer_id, kind, plaintext_hash, asker_node, request_id, created_at
                    ) VALUES (?1, ?2, 2, ?3, ?4, ?5, ?6)",
                    params![
                        sender_node.as_str(),
                        deliver.transfer_id.as_slice(),
                        plaintext_hash.as_slice(),
                        target_node.as_str(),
                        deliver.request_id.as_str(),
                        now_unix as i64,
                    ],
                )?;
            }
            DeliverKind::Extend | DeliverKind::Cancel => {
                if !allowed_local_mailboxes.contains(deliver.to_mailbox_id.as_str()) {
                    return Ok(DeliverApplyOutcome::MailboxNotFound);
                }
                if target_node != &local_node
                    || sender_node == target_node
                    || !super::extension::accept(
                        &tx,
                        sender_node.as_str(),
                        target_node.as_str(),
                        deliver,
                        now_unix,
                    )?
                {
                    return Ok(DeliverApplyOutcome::Closed);
                }
                // Category 3 is the durable control lane; the signed wire kind
                // and canonical hash distinguish extension from receipt.
                tx.execute("INSERT INTO transfer_dedup(sender_node,transfer_id,kind,plaintext_hash,asker_node,request_id,created_at)
                    VALUES(?1,?2,3,?3,?1,?4,?5)",params![sender_node.as_str(),deliver.transfer_id.as_slice(),plaintext_hash.as_slice(),deliver.request_id.as_str(),now_unix])?;
            }
            DeliverKind::Receipt => {
                if target_node != &local_node {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
                }
                let row: Option<(String, String, String, String, String, i64)> = tx
                    .query_row(
                        "SELECT target_node, from_mailbox_id, to_mailbox_id, state, delivery_state, expires_at
                         FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                        params![target_node.as_str(), deliver.request_id.as_str()],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((orig_target, orig_from_mb, orig_to_mb, state_s, dstate_s, exp)) = row
                else {
                    return Ok(DeliverApplyOutcome::NotFound);
                };
                if orig_target != sender_node.as_str()
                    || deliver.from_mailbox_id.as_str() != orig_to_mb
                    || deliver.to_mailbox_id.as_str() != orig_from_mb
                {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
                }
                if u64::try_from(exp).unwrap_or(0) <= now_unix {
                    return Ok(DeliverApplyOutcome::Expired);
                }
                match ConsultationState::parse(&state_s)? {
                    ConsultationState::Expired | ConsultationState::Cancelled => {
                        return Ok(DeliverApplyOutcome::Closed);
                    }
                    ConsultationState::Open | ConsultationState::Answered => {}
                }
                if DeliveryState::parse(&dstate_s)? != DeliveryState::Delivered {
                    tx.execute(
                        "UPDATE consultations SET delivery_state = 'delivered'
                         WHERE asker_node = ?1 AND request_id = ?2",
                        params![target_node.as_str(), deliver.request_id.as_str()],
                    )?;
                }
                tx.execute(
                    "INSERT INTO transfer_dedup (
                        sender_node, transfer_id, kind, plaintext_hash, asker_node, request_id, created_at
                    ) VALUES (?1, ?2, 3, ?3, ?4, ?5, ?6)",
                    params![
                        sender_node.as_str(),
                        deliver.transfer_id.as_slice(),
                        plaintext_hash.as_slice(),
                        target_node.as_str(),
                        deliver.request_id.as_str(),
                        now_unix as i64,
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(DeliverApplyOutcome::Applied)
    }

    /// Update delivery state for an outbound `ask` without ever reverting `Delivered` or `Answered`.
    pub fn update_ask_delivery_state(
        &mut self,
        asker_node: &NodeName,
        request_id: &RequestId,
        next: DeliveryState,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<String> = tx
            .query_row(
                "SELECT delivery_state FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), request_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(cur_s) = current
            && DeliveryState::parse(&cur_s)? != DeliveryState::Delivered
        {
            tx.execute(
                "UPDATE consultations SET delivery_state = ?3 WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), request_id.as_str(), next.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Apply an inbound `ProgressV2` update enforcing participant, expiry, monotonicity, and tombstones (§8.4).
    pub fn apply_inbound_progress(
        &mut self,
        sender_node: &NodeName,
        asker_node: &NodeName,
        progress: &ProgressV2,
        now_unix: u64,
    ) -> Result<ProgressApplyOutcome> {
        progress.validate()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT target_node, state, expires_at FROM consultations
                 WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), progress.request_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((target, state_s, exp)) = row else {
            return Ok(ProgressApplyOutcome::NotFound);
        };
        if target != sender_node.as_str() {
            return Ok(ProgressApplyOutcome::UnauthorizedParticipant);
        }
        let state = ConsultationState::parse(&state_s)?;
        let existing: Option<(i64, Option<i64>)> = tx
            .query_row(
                "SELECT last_seq, closed_tombstone_until FROM progress_state
                 WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), progress.request_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if state != ConsultationState::Open {
            if let Some((last_seq, Some(tomb_until))) = existing
                && u64::try_from(tomb_until).unwrap_or(0) >= now_unix
                && progress.seq <= u64::try_from(last_seq).unwrap_or(0)
            {
                return Ok(ProgressApplyOutcome::SuppressedDuplicate);
            }
            return Ok(ProgressApplyOutcome::Closed);
        }
        if u64::try_from(exp).unwrap_or(0) <= now_unix {
            return Ok(ProgressApplyOutcome::Expired);
        }
        match existing {
            Some((last_seq, _)) => {
                let last = u64::try_from(last_seq).unwrap_or(0);
                if progress.seq == last {
                    return Ok(ProgressApplyOutcome::Duplicate);
                }
                if progress.seq < last {
                    return Ok(ProgressApplyOutcome::StaleSeq);
                }
                tx.execute(
                    "UPDATE progress_state
                     SET last_seq = ?3, percent = ?4, message = ?5, updated_at = ?6
                     WHERE asker_node = ?1 AND request_id = ?2",
                    params![
                        asker_node.as_str(),
                        progress.request_id.as_str(),
                        progress.seq as i64,
                        progress.percent.map(|p| p as i64),
                        progress.message,
                        now_unix as i64,
                    ],
                )?;
            }
            None => {
                tx.execute(
                    "INSERT INTO progress_state (
                        asker_node, request_id, last_seq, percent, message, updated_at, closed_tombstone_until
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                    params![
                        asker_node.as_str(),
                        progress.request_id.as_str(),
                        progress.seq as i64,
                        progress.percent.map(|p| p as i64),
                        progress.message,
                        now_unix as i64,
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(ProgressApplyOutcome::Accepted)
    }

    pub fn expire_consultations(&mut self, now_unix: u64) -> Result<usize> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let expired_keys: Vec<(String, String)> = tx
            .prepare(
                "SELECT asker_node, request_id FROM consultations
                 WHERE state = 'open' AND expires_at <= ?1",
            )?
            .query_map(params![now_unix as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let tomb = now_unix.saturating_add(PROGRESS_TOMBSTONE_SECS) as i64;
        for (asker, rid) in &expired_keys {
            tx.execute(
                "UPDATE consultations SET state = 'expired'
                 WHERE asker_node = ?1 AND request_id = ?2",
                params![asker, rid],
            )?;
            tx.execute(
                "UPDATE progress_state
                 SET message = '', percent = NULL, closed_tombstone_until = ?3
                 WHERE asker_node = ?1 AND request_id = ?2",
                params![asker, rid, tomb],
            )?;
        }
        tx.commit()?;
        Ok(expired_keys.len())
    }

    pub fn get_consultation(
        &self,
        asker_node: &NodeName,
        request_id: &RequestId,
    ) -> Result<Option<ConsultationRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                        ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                        answer_utf8, answer_transfer_id, answered_at, expires_at, created_at
                 FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), request_id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, Option<String>>(10)?,
                        r.get::<_, Option<Vec<u8>>>(11)?,
                        r.get::<_, Option<i64>>(12)?,
                        r.get::<_, i64>(13)?,
                        r.get::<_, i64>(14)?,
                    ))
                },
            )
            .optional()?;
        let Some(r) = row else {
            return Ok(None);
        };
        Ok(Some(ConsultationRecord {
            asker_node: NodeName::parse(&r.0)
                .map_err(|_| V2StoreError::Corrupt("bad asker_node"))?,
            request_id: RequestId::parse(&r.1)
                .map_err(|_| V2StoreError::Corrupt("bad request_id"))?,
            target_node: NodeName::parse(&r.2)
                .map_err(|_| V2StoreError::Corrupt("bad target_node"))?,
            from_mailbox_id: MailboxId::parse(&r.3)
                .map_err(|_| V2StoreError::Corrupt("bad from_mailbox_id"))?,
            to_mailbox_id: MailboxId::parse(&r.4)
                .map_err(|_| V2StoreError::Corrupt("bad to_mailbox_id"))?,
            ask_transfer_id: blob_to_fixed::<16>(r.5, "bad ask_transfer_id")?,
            body_utf8: r.6,
            from_banner: r.7,
            state: ConsultationState::parse(&r.8)?,
            delivery_state: DeliveryState::parse(&r.9)?,
            answer_utf8: r.10,
            answer_transfer_id: r
                .11
                .map(|b| blob_to_fixed::<16>(b, "bad answer_transfer_id"))
                .transpose()?,
            answered_at: r.12.map(|v| v as u64),
            expires_at: r.13 as u64,
            created_at: r.14 as u64,
        }))
    }

    pub fn get_progress(
        &self,
        asker_node: &NodeName,
        request_id: &RequestId,
    ) -> Result<Option<ProgressRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT last_seq, percent, message, updated_at, closed_tombstone_until
                 FROM progress_state WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), request_id.as_str()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((seq, pct, msg, updated_at, tomb)) = row else {
            return Ok(None);
        };
        Ok(Some(ProgressRecord {
            asker_node: asker_node.clone(),
            request_id: request_id.clone(),
            last_seq: seq as u64,
            percent: pct.map(|p| p as u64),
            message: msg,
            updated_at: updated_at as u64,
            closed_tombstone_until: tomb.map(|t| t as u64),
        }))
    }

    /// Return active progress only; closed consultations with a dedup tombstone return `None`.
    pub fn get_active_progress(
        &self,
        asker_node: &NodeName,
        request_id: &RequestId,
    ) -> Result<Option<ProgressRecord>> {
        let Some(rec) = self.get_progress(asker_node, request_id)? else {
            return Ok(None);
        };
        if rec.closed_tombstone_until.is_some() {
            Ok(None)
        } else {
            Ok(Some(rec))
        }
    }

    // -----------------------------------------------------------------------
    // Two-Phase Certificate Renewal Persistence (§7.4)
    // -----------------------------------------------------------------------

    /// Check whether `renewal_id` was previously archived in `issuer_renewal_history`
    /// for `(node_name, old_cert_serial)` (and therefore must never be replayed or reused).
    pub fn is_renewal_id_archived(
        &self,
        node_name: &NodeName,
        old_cert_serial: CertSerial,
        renewal_id: [u8; 16],
    ) -> Result<bool> {
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM issuer_renewal_history
                WHERE node_name = ?1 AND old_cert_serial = ?2 AND renewal_id = ?3
             )",
            params![
                node_name.as_str(),
                old_cert_serial.as_bytes().as_slice(),
                renewal_id.as_slice(),
            ],
            |r| r.get(0),
        )?;
        Ok(exists)
    }

    /// Look up any existing renewal record for `(node_name, old_cert_serial)` BEFORE minting
    /// a new certificate serial so identical retries return the original response (unless
    /// `state == "new_serial_revoked"` or pending TTL elapsed).
    pub fn lookup_issuer_renewal(
        &self,
        node_name: &NodeName,
        old_cert_serial: CertSerial,
    ) -> Result<Option<ExistingRenewalRecord>> {
        type RenewalLookupRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, String, i64, Vec<u8>);
        let row: Option<RenewalLookupRow> = self
            .db
            .query_row(
                "SELECT renewal_id, new_cert_sha256, new_ed25519_pubkey, new_enc_x25519_pub, state, issued_at, response_cbor
                 FROM issuer_renewals
                 WHERE node_name = ?1 AND old_cert_serial = ?2",
                params![node_name.as_str(), old_cert_serial.as_bytes().as_slice()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((rid_raw, cert_hash_raw, ed_raw, enc_raw, state, issued_at, response_cbor)) = row
        else {
            return Ok(None);
        };
        Ok(Some(ExistingRenewalRecord {
            renewal_id: blob_to_fixed::<16>(rid_raw, "bad stored renewal_id")?,
            new_cert_sha256: blob_to_fixed::<32>(cert_hash_raw, "bad stored new_cert_sha256")?,
            new_ed25519_pubkey: blob_to_fixed::<32>(ed_raw, "bad stored new_ed25519_pubkey")?,
            new_enc_x25519_pub: blob_to_fixed::<32>(enc_raw, "bad stored new_enc_x25519_pub")?,
            state,
            issued_at: u64::try_from(issued_at).unwrap_or(0),
            response_cbor,
        }))
    }

    /// Atomically persist `IssuanceEventV2` and the renewal record BEFORE returning `RenewResponseV2`.
    /// If the previous row for `(node_name, old_cert_serial)` reached `new_serial_revoked` (expired
    /// uncommitted renewal), archives that row into `issuer_renewal_history` and permits a
    /// replacement renewal using a fresh `renewal_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_issuer_renewal(
        &mut self,
        node_name: &NodeName,
        old_cert_serial: CertSerial,
        old_cert_not_after: u64,
        renewal_id: [u8; 16],
        issuance_event: IssuanceEventV2,
        new_cert_sha256: [u8; 32],
        new_ed25519_pubkey: [u8; 32],
        new_enc_x25519_pub: [u8; 32],
        response_cbor: &[u8],
        now_unix: u64,
    ) -> Result<IssuerRenewalOutcome> {
        if !self.can_issue() {
            return Err(V2StoreError::TrustStateViolation(
                "node is not active issuer",
            ));
        }
        issuance_event.verify(&self.ca_pub, self.cluster_id)?;
        let mut next_issuances = self.issuances.clone();
        let ev_digest = issuance_event.entry_digest()?;
        let ev_cbor = issuance_event.encode()?;
        let _ = next_issuances.insert_verified(
            issuance_event.clone(),
            &self.ca_pub,
            self.cluster_id,
        )?;
        let new_iss_hash = next_issuances.set_hash();
        let in_recovery = self.trust_state == DaemonTrustState::RecoverySyncOnly;
        let new_iss_floor = if in_recovery {
            self.issuance_floor
        } else {
            self.issuance_floor.max(next_issuances.len() as u64)
        };
        let next_gen = if in_recovery {
            self.floor_generation
        } else {
            self.next_floor_generation()?
        };

        // Pre-check archived renewal history first so expired renewal_ids can never be reused.
        if self.is_renewal_id_archived(node_name, old_cert_serial, renewal_id)? {
            return Err(V2StoreError::RenewalExpired);
        }

        // Pre-check existing renewal before staging pending external floor.
        if let Some(existing) = self.lookup_issuer_renewal(node_name, old_cert_serial)? {
            if existing.state == "new_serial_revoked" {
                if existing.renewal_id == renewal_id {
                    return Err(V2StoreError::RenewalExpired);
                }
                // Fall through: archive expired row and issue replacement renewal.
            } else if existing.renewal_id == renewal_id
                && existing.new_ed25519_pubkey == new_ed25519_pubkey
                && existing.new_enc_x25519_pub == new_enc_x25519_pub
                && existing.new_cert_sha256 == new_cert_sha256
            {
                if existing.state == "issued_pending"
                    && now_unix >= existing.issued_at.saturating_add(RENEWAL_PENDING_TTL_SECS)
                {
                    return Err(V2StoreError::RenewalExpired);
                }
                return Ok(IssuerRenewalOutcome::IdempotentRetry(
                    existing.response_cbor,
                ));
            } else {
                return Err(V2StoreError::RenewalConflict);
            }
        }

        if self.has_active_untracked_successor_issuance(
            node_name,
            &issuance_event.initial_pubkey_sha256,
            issuance_event.cert_seq,
            now_unix,
        ) {
            return Err(V2StoreError::RenewalConflict);
        }

        if !in_recovery {
            self.stage_pending_floor_full(
                next_gen,
                self.revocation_floor,
                new_iss_floor,
                self.revocations.set_hash(),
                new_iss_hash,
                self.latest_checkpoint_cbor.as_deref(),
                Self::collect_rev_digests_hex(&self.revocations),
                Self::collect_iss_digests_hex(&next_issuances),
            )?;
        }

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let archived: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM issuer_renewal_history
                WHERE node_name = ?1 AND old_cert_serial = ?2 AND renewal_id = ?3
             )",
            params![
                node_name.as_str(),
                old_cert_serial.as_bytes().as_slice(),
                renewal_id.as_slice(),
            ],
            |r| r.get(0),
        )?;
        if archived {
            return Err(V2StoreError::RenewalExpired);
        }
        type RenewalRow = (
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            String,
            i64,
            Vec<u8>,
        );
        let existing: Option<RenewalRow> = tx
            .query_row(
                "SELECT renewal_id, new_cert_serial, new_cert_sha256, new_ed25519_pubkey,
                        new_enc_x25519_pub, state, issued_at, response_cbor
                 FROM issuer_renewals
                 WHERE node_name = ?1 AND old_cert_serial = ?2",
                params![node_name.as_str(), old_cert_serial.as_bytes().as_slice()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()?;
        if let Some((
            rid_raw,
            new_ser_raw,
            cert_hash_raw,
            ed_raw,
            enc_raw,
            state,
            issued_at,
            cached_resp,
        )) = existing
        {
            let stored_rid = blob_to_fixed::<16>(rid_raw, "bad stored renewal_id")?;
            if state == "new_serial_revoked" {
                if stored_rid == renewal_id {
                    return Err(V2StoreError::RenewalExpired);
                }
                tx.execute(
                    "INSERT INTO issuer_renewal_history (
                        node_name, old_cert_serial, renewal_id, new_cert_serial, state, issued_at, archived_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        node_name.as_str(),
                        old_cert_serial.as_bytes().as_slice(),
                        stored_rid.as_slice(),
                        new_ser_raw.as_slice(),
                        state,
                        issued_at,
                        now_unix as i64,
                    ],
                )?;
                tx.execute(
                    "DELETE FROM issuer_renewals WHERE node_name = ?1 AND old_cert_serial = ?2",
                    params![node_name.as_str(), old_cert_serial.as_bytes().as_slice()],
                )?;
            } else {
                let stored_hash = blob_to_fixed::<32>(cert_hash_raw, "bad stored new_cert_sha256")?;
                let stored_ed = blob_to_fixed::<32>(ed_raw, "bad stored new_ed25519_pubkey")?;
                let stored_enc = blob_to_fixed::<32>(enc_raw, "bad stored new_enc_x25519_pub")?;
                if stored_rid == renewal_id
                    && stored_hash == new_cert_sha256
                    && stored_ed == new_ed25519_pubkey
                    && stored_enc == new_enc_x25519_pub
                {
                    let issued_u64 = u64::try_from(issued_at).unwrap_or(0);
                    if state == "issued_pending"
                        && now_unix >= issued_u64.saturating_add(RENEWAL_PENDING_TTL_SECS)
                    {
                        return Err(V2StoreError::RenewalExpired);
                    }
                    return Ok(IssuerRenewalOutcome::IdempotentRetry(cached_resp));
                }
                return Err(V2StoreError::RenewalConflict);
            }
        }

        tx.execute(
            "INSERT OR IGNORE INTO issuances (
                entry_digest, node_name, cert_serial, cert_seq,
                initial_pubkey_sha256, current_pubkey_sha256, not_after, cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                ev_digest.as_slice(),
                issuance_event.node_name.as_str(),
                issuance_event.cert_serial.as_bytes().as_slice(),
                issuance_event.cert_seq as i64,
                issuance_event.initial_pubkey_sha256.as_slice(),
                issuance_event.current_pubkey_sha256.as_slice(),
                issuance_event.not_after as i64,
                ev_cbor,
            ],
        )?;
        if !in_recovery {
            tx.execute(
                "UPDATE daemon_meta SET floor_generation = ?1, issuance_floor = ?2, issuance_set_hash = ?3 WHERE singleton = 1",
                params![next_gen as i64, new_iss_floor as i64, new_iss_hash.as_slice()],
            )?;
        }
        tx.execute(
            "INSERT INTO issuer_renewals (
                node_name, old_cert_serial, renewal_id, new_cert_serial, new_cert_sha256,
                new_ed25519_pubkey, new_enc_x25519_pub, old_cert_not_after, new_cert_not_after,
                state, issued_at, revoke_due_at, response_cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'issued_pending', ?10, NULL, ?11)",
            params![
                node_name.as_str(),
                old_cert_serial.as_bytes().as_slice(),
                renewal_id.as_slice(),
                issuance_event.cert_serial.as_bytes().as_slice(),
                new_cert_sha256.as_slice(),
                new_ed25519_pubkey.as_slice(),
                new_enc_x25519_pub.as_slice(),
                old_cert_not_after as i64,
                issuance_event.not_after as i64,
                now_unix as i64,
                response_cbor,
            ],
        )?;
        tx.commit()?;
        self.issuances = next_issuances;
        if !in_recovery {
            self.floor_generation = next_gen;
            self.issuance_floor = new_iss_floor;
            self.finalize_external_floor(
                self.initialized,
                next_gen,
                self.revocation_floor,
                new_iss_floor,
                self.revocations.set_hash(),
                new_iss_hash,
                self.latest_checkpoint_cbor.as_deref(),
            )?;
        }
        Ok(IssuerRenewalOutcome::Issued)
    }

    /// Record `RenewCommitV2`, deriving `old_cert_serial` strictly from the issuer's persisted record.
    /// Rejects commits arriving at or past `issued_at + 3_600 s` deterministically even before the sweep runs.
    pub fn record_issuer_renewal_commit(
        &mut self,
        sender_node: &NodeName,
        renewal_id: [u8; 16],
        sender_cert_sha256: [u8; 32],
        now_unix: u64,
    ) -> Result<CertSerial> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(Vec<u8>, String, i64)> = tx
            .query_row(
                "SELECT old_cert_serial, state, issued_at FROM issuer_renewals
                 WHERE node_name = ?1 AND renewal_id = ?2 AND new_cert_sha256 = ?3",
                params![
                    sender_node.as_str(),
                    renewal_id.as_slice(),
                    sender_cert_sha256.as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((old_serial_raw, state, issued_at)) = row else {
            let archived: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM issuer_renewal_history
                               WHERE node_name = ?1 AND renewal_id = ?2)",
                params![sender_node.as_str(), renewal_id.as_slice()],
                |r| r.get(0),
            )?;
            if archived {
                return Err(V2StoreError::RenewalExpired);
            }
            let diff_hash: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM issuer_renewals
                               WHERE node_name = ?1 AND renewal_id = ?2)",
                params![sender_node.as_str(), renewal_id.as_slice()],
                |r| r.get(0),
            )?;
            if diff_hash {
                return Err(V2StoreError::RenewalConflict);
            }
            return Err(V2StoreError::RenewalNotFound);
        };
        let old_serial = CertSerial::from_bytes(blob_to_fixed::<16>(
            old_serial_raw,
            "bad stored old_cert_serial",
        )?)?;
        if state == "issued_pending" {
            let issued_u64 = u64::try_from(issued_at).unwrap_or(0);
            if now_unix >= issued_u64.saturating_add(RENEWAL_PENDING_TTL_SECS) {
                return Err(V2StoreError::RenewalExpired);
            }
            let due = now_unix.saturating_add(RENEWAL_COMMIT_REVOKE_DELAY_SECS) as i64;
            tx.execute(
                "UPDATE issuer_renewals
                 SET state = 'old_serial_revocation_scheduled', revoke_due_at = ?3
                 WHERE node_name = ?1 AND old_cert_serial = ?2",
                params![sender_node.as_str(), old_serial.as_bytes().as_slice(), due],
            )?;
        } else if state == "new_serial_revoked" {
            return Err(V2StoreError::RenewalExpired);
        }
        tx.commit()?;
        Ok(old_serial)
    }

    /// Check whether the verified revocation set contains a CA-signed certificate revocation
    /// specifically binding `(node, old_serial)` to `(renewal_id, new_cert_sha256)`.
    pub fn has_signed_renewal_commit_revocation(
        &self,
        node: &NodeName,
        old_serial: CertSerial,
        renewal_id: &[u8; 16],
        new_cert_sha256: &[u8; 32],
    ) -> bool {
        let expected_reason = renewal_commit_revocation_reason(renewal_id, new_cert_sha256);
        let mut cursor: Option<[u8; 32]> = None;
        while let Ok((page, has_more)) = self.revocations.page_after(cursor, 64) {
            if page.is_empty() {
                break;
            }
            for entry in &page {
                if entry.scope == un_agent_link_protocol::state::RevocationScope::Certificate
                    && entry.target_node == *node
                    && entry.cert_serial == Some(old_serial)
                    && entry.reason == expected_reason
                {
                    return true;
                }
                if let Ok(d) = entry.entry_digest() {
                    cursor = Some(d);
                }
            }
            if !has_more {
                break;
            }
        }
        false
    }

    /// Return `true` when the verified issuance set (signed events OR authenticated observed
    /// leaves) contains a non-revoked certificate for the same node lineage at `expected_cert_seq`
    /// (e.g., issued by a previous active issuer).
    pub fn has_active_untracked_successor_issuance(
        &self,
        node_name: &NodeName,
        initial_pubkey_sha256: &[u8; 32],
        expected_cert_seq: u64,
        now_unix: u64,
    ) -> bool {
        let mut cursor: Option<[u8; 32]> = None;
        while let Ok((page, has_more)) = self.issuances.page_after(cursor, 64) {
            if page.is_empty() {
                break;
            }
            for ev in page {
                if let Ok(d) = ev.entry_digest() {
                    cursor = Some(d);
                }
                if ev.node_name == *node_name
                    && ev.initial_pubkey_sha256 == *initial_pubkey_sha256
                    && ev.cert_seq == expected_cert_seq
                    && !self.revocations.is_revoked(
                        node_name,
                        &ev.current_pubkey_sha256,
                        ev.cert_serial,
                    )
                {
                    return true;
                }
            }
            if !has_more {
                break;
            }
        }
        let probe_serial = match CertSerial::from_bytes([0xFF; 16]) {
            Ok(s) if !self.issuances.contains_serial(s) => s,
            _ => match un_agent_link_protocol::state::generate_unique_serial(
                &self.revocations,
                &self.issuances,
            ) {
                Ok(s) => s,
                Err(_) => return true,
            },
        };
        let probe = un_agent_link_protocol::cert::VerifiedLeafCert {
            node_name: node_name.clone(),
            ed25519_pub: [0xEE; 32],
            ed25519_pubkey_sha256: [0xEE; 32],
            serial: probe_serial,
            not_before: 0,
            not_after: u64::MAX,
            ext: un_agent_link_protocol::cert::LeafExtV2 {
                cert_seq: expected_cert_seq,
                enc_x25519_pub: [0xDD; 32],
                initial_pubkey_sha256: *initial_pubkey_sha256,
            },
        };
        self.issuances
            .is_conflicted_with_leaf(&probe, &self.revocations, now_unix)
    }

    /// Return `true` if `issuer_renewals` already holds a committed row matching
    /// `(sender_node, renewal_id, sender_cert_sha256)` (read-only idempotent check).
    pub fn is_issuer_renewal_already_committed(
        &self,
        sender_node: &NodeName,
        renewal_id: [u8; 16],
        sender_cert_sha256: [u8; 32],
    ) -> Result<bool> {
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM issuer_renewals
                WHERE node_name = ?1 AND renewal_id = ?2 AND new_cert_sha256 = ?3
                  AND state IN ('old_serial_revocation_scheduled', 'old_serial_revoked')
            )",
            params![
                sender_node.as_str(),
                renewal_id.as_slice(),
                sender_cert_sha256.as_slice(),
            ],
            |r| r.get(0),
        )?;
        Ok(exists)
    }

    /// Permanently transition any `issued_pending` / `old_serial_revocation_scheduled` renewal
    /// rows to `old_serial_revoked` once the verified revocation set holds the matching CA-signed
    /// predecessor revocation proof, ensuring later revocation pruning never re-exposes S2.
    pub fn reconcile_committed_issuer_renewals(&mut self) -> Result<usize> {
        let mut matched: Vec<(String, Vec<u8>)> = Vec::new();
        {
            let mut stmt = self.db.prepare(
                "SELECT node_name, old_cert_serial, renewal_id, new_cert_sha256
                 FROM issuer_renewals
                 WHERE state IN ('issued_pending', 'old_serial_revocation_scheduled')",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })?;
            for row in rows {
                let (node_s, old_ser_raw, rid_raw, new_sha_raw) = row?;
                let Ok(node) = NodeName::parse(&node_s) else {
                    continue;
                };
                let Ok(old_ser_arr) = blob_to_fixed::<16>(old_ser_raw.clone(), "bad serial") else {
                    continue;
                };
                let Ok(old_serial) = CertSerial::from_bytes(old_ser_arr) else {
                    continue;
                };
                let Ok(rid) = blob_to_fixed::<16>(rid_raw, "bad renewal_id") else {
                    continue;
                };
                let Ok(new_sha) = blob_to_fixed::<32>(new_sha_raw, "bad new_cert_sha256") else {
                    continue;
                };
                if self.has_signed_renewal_commit_revocation(&node, old_serial, &rid, &new_sha) {
                    matched.push((node_s, old_ser_raw));
                }
            }
        }
        if matched.is_empty() {
            return Ok(0);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut updated = 0usize;
        for (node_s, old_ser_raw) in matched {
            updated += tx.execute(
                "UPDATE issuer_renewals
                 SET state = 'old_serial_revoked', revoke_due_at = NULL
                 WHERE node_name = ?1 AND old_cert_serial = ?2
                   AND state IN ('issued_pending', 'old_serial_revocation_scheduled')",
                params![node_s, old_ser_raw],
            )?;
        }
        tx.commit()?;
        Ok(updated)
    }

    /// Return `true` when the verified issuance set contains a CA-signed renewal for
    /// `(node_name, cert_serial)` issued by a different admin node than `self.local_node`.
    pub fn is_prior_other_issuer_renewal(
        &self,
        node_name: &NodeName,
        cert_serial: CertSerial,
    ) -> bool {
        let mut cursor: Option<[u8; 32]> = None;
        while let Ok((page, has_more)) = self.issuances.page_after(cursor, 64) {
            if page.is_empty() {
                break;
            }
            for ev in page {
                if let Ok(d) = ev.entry_digest() {
                    cursor = Some(d);
                }
                if ev.node_name == *node_name
                    && ev.cert_serial == cert_serial
                    && ev.event_kind == un_agent_link_protocol::state::IssuanceKind::Renew
                    && ev.issued_by_admin != self.local_node
                {
                    return true;
                }
            }
            if !has_more {
                break;
            }
        }
        false
    }

    /// Return overdue committed renewals (revoking `old_cert_serial`) and expired uncommitted
    /// renewals (revoking the uncommitted `new_cert_serial` so the predecessor remains usable).
    pub fn due_renewal_revocations(&self, now_unix: u64) -> Result<Vec<PendingRenewalRevocation>> {
        let uncommitted_cutoff = now_unix.saturating_sub(RENEWAL_PENDING_TTL_SECS) as i64;
        let mut stmt = self.db.prepare(
            "SELECT node_name, old_cert_serial, old_cert_not_after, new_cert_serial, new_cert_not_after,
                    renewal_id, new_cert_sha256, state, issued_at, revoke_due_at
             FROM issuer_renewals
             WHERE (state = 'old_serial_revocation_scheduled' AND revoke_due_at <= ?1)
                OR (state = 'issued_pending' AND issued_at <= ?2)",
        )?;
        let rows = stmt.query_map(params![now_unix as i64, uncommitted_cutoff], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, Option<i64>>(9)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                node_s,
                old_ser_raw,
                old_na,
                new_ser_raw,
                new_na,
                rid_raw,
                new_sha_raw,
                state,
                issued_at,
                due,
            ) = row?;
            let old_cert_serial = CertSerial::from_bytes(blob_to_fixed::<16>(
                old_ser_raw,
                "bad renewal old_cert_serial",
            )?)?;
            let new_cert_serial = CertSerial::from_bytes(blob_to_fixed::<16>(
                new_ser_raw,
                "bad renewal new_cert_serial",
            )?)?;
            let target_is_new_serial = state == "issued_pending";
            let (target_cert_serial, target_cert_not_after) = if target_is_new_serial {
                (new_cert_serial, new_na as u64)
            } else {
                (old_cert_serial, old_na as u64)
            };
            out.push(PendingRenewalRevocation {
                node_name: NodeName::parse(&node_s)
                    .map_err(|_| V2StoreError::Corrupt("bad renewal node_name"))?,
                old_cert_serial,
                target_cert_serial,
                target_cert_not_after,
                target_is_new_serial,
                renewal_id: blob_to_fixed::<16>(rid_raw, "bad renewal_id")?,
                new_cert_sha256: blob_to_fixed::<32>(new_sha_raw, "bad renewal new_cert_sha256")?,
                state,
                issued_at: issued_at as u64,
                revoke_due_at: due.map(|d| d as u64),
            });
        }
        Ok(out)
    }

    pub fn mark_renewal_revoked(
        &mut self,
        node_name: &NodeName,
        old_cert_serial: CertSerial,
        target_is_new_serial: bool,
        revocation_entry: RevocationEntryV2,
    ) -> Result<()> {
        if revocation_entry.scope != un_agent_link_protocol::state::RevocationScope::Certificate {
            return Err(V2StoreError::InvalidInput(
                "revocation entry must have scope = certificate",
            ));
        }
        let Some(target_serial) = revocation_entry.cert_serial else {
            return Err(V2StoreError::InvalidInput(
                "revocation entry must carry cert_serial",
            ));
        };
        if !target_is_new_serial && target_serial != old_cert_serial {
            return Err(V2StoreError::InvalidInput(
                "committed renewal revocation must target old_cert_serial",
            ));
        }
        if target_is_new_serial {
            let stored_new: Option<Vec<u8>> = self
                .db
                .query_row(
                    "SELECT new_cert_serial FROM issuer_renewals
                     WHERE node_name = ?1 AND old_cert_serial = ?2",
                    params![node_name.as_str(), old_cert_serial.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .optional()?;
            let expected = stored_new
                .map(|b| blob_to_fixed::<16>(b, "bad renewal new_cert_serial"))
                .transpose()?;
            if expected != Some(*target_serial.as_bytes()) {
                return Err(V2StoreError::InvalidInput(
                    "uncommitted renewal revocation must target new_cert_serial",
                ));
            }
        }
        let mut next_revs = self.revocations.clone();
        let digest = revocation_entry.entry_digest()?;
        let cbor = revocation_entry.encode()?;
        let _ =
            next_revs.insert_verified(revocation_entry.clone(), &self.ca_pub, self.cluster_id)?;
        let new_hash = next_revs.set_hash();
        let in_recovery = self.trust_state == DaemonTrustState::RecoverySyncOnly;
        let new_floor = if in_recovery {
            self.revocation_floor
        } else {
            self.revocation_floor.max(next_revs.len() as u64)
        };
        let next_gen = if in_recovery {
            self.floor_generation
        } else {
            self.next_floor_generation()?
        };
        if !in_recovery {
            self.stage_pending_floor_with_digests(
                next_gen,
                new_floor,
                self.issuance_floor,
                new_hash,
                self.issuances.set_hash(),
                self.latest_checkpoint_cbor.as_deref(),
                Self::collect_rev_digests_hex(&next_revs),
            )?;
        }
        let next_state = if target_is_new_serial {
            "new_serial_revoked"
        } else {
            "old_serial_revoked"
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO revocations (
                entry_digest, scope, target_node, pubkey_sha256, cert_serial, cert_not_after, cbor
            ) VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)",
            params![
                digest.as_slice(),
                revocation_entry.scope as i64,
                revocation_entry.target_node.as_str(),
                target_serial.as_bytes().as_slice(),
                revocation_entry.cert_not_after as i64,
                cbor,
            ],
        )?;
        if !in_recovery {
            tx.execute(
                "UPDATE daemon_meta SET floor_generation = ?1, revocation_floor = ?2, revocation_set_hash = ?3 WHERE singleton = 1",
                params![next_gen as i64, new_floor as i64, new_hash.as_slice()],
            )?;
        }
        tx.execute(
            "UPDATE issuer_renewals SET state = ?3
             WHERE node_name = ?1 AND old_cert_serial = ?2",
            params![
                node_name.as_str(),
                old_cert_serial.as_bytes().as_slice(),
                next_state
            ],
        )?;
        tx.commit()?;
        self.revocations = next_revs;
        if !in_recovery {
            self.floor_generation = next_gen;
            self.revocation_floor = new_floor;
            self.finalize_external_floor(
                self.initialized,
                next_gen,
                new_floor,
                self.issuance_floor,
                new_hash,
                self.issuances.set_hash(),
                self.latest_checkpoint_cbor.as_deref(),
            )?;
        }
        Ok(())
    }

    pub fn save_node_renewal_state(
        &mut self,
        renewal_id: [u8; 16],
        requested_epoch: u64,
        stage: NodeRenewalStage,
        new_cert_sha256: Option<[u8; 32]>,
        now_unix: u64,
    ) -> Result<()> {
        fn stage_rank(s: NodeRenewalStage) -> u8 {
            match s {
                NodeRenewalStage::Prepared => 0,
                NodeRenewalStage::ResponseVerified => 1,
                NodeRenewalStage::CredentialsInstalled => 2,
                NodeRenewalStage::TransportReloaded => 3,
                NodeRenewalStage::CommitPending => 4,
                NodeRenewalStage::Committed => 5,
            }
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(Vec<u8>, String)> = tx
            .query_row(
                "SELECT renewal_id, state FROM node_renewal_state WHERE singleton = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((ex_rid, ex_state_s)) = existing {
            if ex_rid.as_slice() != renewal_id.as_slice() {
                if NodeRenewalStage::parse(&ex_state_s).ok() != Some(NodeRenewalStage::Committed) {
                    return Err(V2StoreError::InvalidInput(
                        "cannot overwrite unfinished node_renewal_state with different renewal_id",
                    ));
                }
            } else if let Ok(ex_stage) = NodeRenewalStage::parse(&ex_state_s)
                && stage_rank(ex_stage) > stage_rank(stage)
            {
                return Err(V2StoreError::InvalidInput(
                    "cannot regress persisted node_renewal_state stage",
                ));
            }
        }
        tx.execute(
            "INSERT INTO node_renewal_state (
                singleton, renewal_id, requested_epoch, state, new_cert_sha256, updated_at
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(singleton) DO UPDATE SET
                renewal_id = excluded.renewal_id,
                requested_epoch = excluded.requested_epoch,
                state = excluded.state,
                new_cert_sha256 = excluded.new_cert_sha256,
                updated_at = excluded.updated_at",
            params![
                renewal_id.as_slice(),
                requested_epoch as i64,
                stage.as_str(),
                new_cert_sha256.as_ref().map(|h| h.as_slice()),
                now_unix as i64,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_node_renewal_state(&self) -> Result<Option<NodeRenewalRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT renewal_id, requested_epoch, state, new_cert_sha256, updated_at
                 FROM node_renewal_state WHERE singleton = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<Vec<u8>>>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((rid, req_ep, state_s, hash_opt, updated_at)) = row else {
            return Ok(None);
        };
        Ok(Some(NodeRenewalRecord {
            renewal_id: blob_to_fixed::<16>(rid, "bad node renewal_id")?,
            requested_epoch: req_ep as u64,
            state: NodeRenewalStage::parse(&state_s)?,
            new_cert_sha256: hash_opt
                .map(|b| blob_to_fixed::<32>(b, "bad node renewal cert hash"))
                .transpose()?,
            updated_at: updated_at as u64,
        }))
    }

    pub fn clear_node_renewal_state(&mut self) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM node_renewal_state", [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_applied_cert_epoch(&mut self, epoch: u64) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta SET applied_cert_epoch = ?1 WHERE singleton = 1",
            params![epoch as i64],
        )?;
        tx.commit()?;
        self.applied_cert_epoch = epoch;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Persisted Invites & Two-Phase Enrollment Confirmation (§7.1–§7.2)
    // -----------------------------------------------------------------------

    pub fn create_invite(
        &mut self,
        invite_id: [u8; 16],
        raw_code: &str,
        expires_at: u64,
        max_uses: u64,
        now_unix: u64,
    ) -> Result<InviteRecord> {
        if max_uses == 0 {
            return Err(V2StoreError::InvalidInput("max_uses must be >= 1"));
        }
        if expires_at <= now_unix {
            return Err(V2StoreError::InvalidInput(
                "expires_at must be in the future",
            ));
        }
        let normalized_code = normalize_invite_code(raw_code)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO invites (invite_id, normalized_code, expires_at, max_uses, used_count, created_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![
                invite_id.as_slice(),
                normalized_code,
                expires_at as i64,
                max_uses as i64,
                now_unix as i64,
            ],
        )?;
        tx.commit()?;
        Ok(InviteRecord {
            invite_id,
            normalized_code,
            expires_at,
            max_uses,
            used_count: 0,
            created_at: now_unix,
        })
    }

    pub fn get_invite(&self, invite_id: [u8; 16]) -> Result<Option<InviteRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT normalized_code, expires_at, max_uses, used_count, created_at
                 FROM invites WHERE invite_id = ?1",
                params![invite_id.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((normalized_code, expires_at, max_uses, used_count, created_at)) = row else {
            return Ok(None);
        };
        Ok(Some(InviteRecord {
            invite_id,
            normalized_code,
            expires_at: expires_at as u64,
            max_uses: max_uses as u64,
            used_count: used_count as u64,
            created_at: created_at as u64,
        }))
    }

    /// Enforce that `joiner_node` and its Ed25519 key are eligible for fresh enrollment (§7.1–§7.2).
    pub fn check_enroll_name_available(
        &self,
        joiner_node: &NodeName,
        joiner_ed25519_pub: &[u8; 32],
    ) -> Result<()> {
        if joiner_node == &self.local_node {
            return Err(V2StoreError::NameUnavailable(
                "cannot enroll using the issuer's own node name",
            ));
        }
        let pk_hash = pubkey_sha256(joiner_ed25519_pub);
        let node_revoked: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM revocations WHERE scope = 1 AND target_node = ?1)",
            params![joiner_node.as_str()],
            |r| r.get(0),
        )?;
        if node_revoked {
            return Err(V2StoreError::NameUnavailable("node name is revoked"));
        }
        let pk_revoked: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM revocations WHERE scope = 2 AND pubkey_sha256 = ?1)",
            params![pk_hash.as_slice()],
            |r| r.get(0),
        )?;
        if pk_revoked {
            return Err(V2StoreError::NameUnavailable("public key is revoked"));
        }
        let issued_exists: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM issuances WHERE node_name = ?1)",
            params![joiner_node.as_str()],
            |r| r.get(0),
        )?;
        if issued_exists {
            return Err(V2StoreError::NameUnavailable("node name already issued"));
        }
        let pending_invite: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM invite_enrollments WHERE joiner_node = ?1)",
            params![joiner_node.as_str()],
            |r| r.get(0),
        )?;
        if pending_invite {
            return Err(V2StoreError::NameUnavailable(
                "node name already enrolled via invite",
            ));
        }
        let pending_approve: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM approve_enrollments WHERE joiner_node = ?1)",
            params![joiner_node.as_str()],
            |r| r.get(0),
        )?;
        if pending_approve {
            return Err(V2StoreError::NameUnavailable(
                "node name already enrolled via approve",
            ));
        }
        Ok(())
    }

    pub fn invite_enrolled_nodes(&self, invite_id: [u8; 16]) -> Result<BTreeSet<NodeName>> {
        let mut stmt = self
            .db
            .prepare("SELECT joiner_node FROM invite_enrollments WHERE invite_id = ?1")?;
        let rows = stmt.query_map(params![invite_id.as_slice()], |r| r.get::<_, String>(0))?;
        let mut out = BTreeSet::new();
        for row in rows {
            let name = row?;
            let node = NodeName::parse(&name)
                .map_err(|_| V2StoreError::Corrupt("invalid joiner_node in invite_enrollments"))?;
            out.insert(node);
        }
        Ok(out)
    }

    pub fn lookup_invite_enrollment(
        &self,
        invite_id: [u8; 16],
        joiner_node: &NodeName,
        joiner_ed25519_pub: &[u8; 32],
        joiner_enc_x25519_pub: &[u8; 32],
    ) -> Result<Option<InviteEnrollmentRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT cert_serial, cert_sha256, state, node_cert_der, bundle_cbor
                 FROM invite_enrollments
                 WHERE invite_id = ?1 AND joiner_node = ?2
                   AND joiner_ed25519_pub = ?3 AND joiner_enc_x25519_pub = ?4",
                params![
                    invite_id.as_slice(),
                    joiner_node.as_str(),
                    joiner_ed25519_pub.as_slice(),
                    joiner_enc_x25519_pub.as_slice(),
                ],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((ser_raw, sha_raw, state, node_cert_der, bundle_cbor)) = row else {
            return Ok(None);
        };
        Ok(Some(InviteEnrollmentRecord {
            invite_id,
            joiner_node: joiner_node.clone(),
            joiner_ed25519_pub: *joiner_ed25519_pub,
            joiner_enc_x25519_pub: *joiner_enc_x25519_pub,
            cert_serial: CertSerial::from_bytes(blob_to_fixed::<16>(
                ser_raw,
                "bad invite cert_serial",
            )?)?,
            cert_sha256: blob_to_fixed::<32>(sha_raw, "bad invite cert_sha256")?,
            state,
            node_cert_der,
            bundle_cbor,
        }))
    }

    /// Atomically enforce invite expiry, `max_uses`, node-name availability, persist
    /// `IssuanceEventV2`, increment `used_count`, and store `invite_enrollments`.
    #[allow(clippy::too_many_arguments)]
    pub fn persist_invite_enrollment(
        &mut self,
        invite_id: [u8; 16],
        joiner_node: &NodeName,
        joiner_ed25519_pub: [u8; 32],
        joiner_enc_x25519_pub: [u8; 32],
        issuance_event: IssuanceEventV2,
        node_cert_der: &[u8],
        bundle_cbor: &[u8],
        now_unix: u64,
    ) -> Result<()> {
        issuance_event.verify(&self.ca_pub, self.cluster_id)?;
        let cert_sha = sha256(node_cert_der);
        let mut next_issuances = self.issuances.clone();
        let ev_digest = issuance_event.entry_digest()?;
        let ev_cbor = issuance_event.encode()?;
        let _ = next_issuances.insert_verified(
            issuance_event.clone(),
            &self.ca_pub,
            self.cluster_id,
        )?;
        let new_iss_hash = next_issuances.set_hash();
        let in_recovery = self.trust_state == DaemonTrustState::RecoverySyncOnly;
        let new_iss_floor = if in_recovery {
            self.issuance_floor
        } else {
            self.issuance_floor.max(next_issuances.len() as u64)
        };
        let next_gen = if in_recovery {
            self.floor_generation
        } else {
            self.next_floor_generation()?
        };

        // Pre-validate invite & name availability before staging external floor.
        let inv = self
            .get_invite(invite_id)?
            .ok_or(V2StoreError::InviteUnavailable("invite not found"))?;
        if inv.expires_at <= now_unix {
            return Err(V2StoreError::InviteUnavailable("invite expired"));
        }
        if inv.used_count >= inv.max_uses {
            return Err(V2StoreError::InviteUnavailable("invite max_uses exhausted"));
        }
        self.check_enroll_name_available(joiner_node, &joiner_ed25519_pub)?;

        if !in_recovery {
            self.stage_pending_floor_full(
                next_gen,
                self.revocation_floor,
                new_iss_floor,
                self.revocations.set_hash(),
                new_iss_hash,
                self.latest_checkpoint_cbor.as_deref(),
                Self::collect_rev_digests_hex(&self.revocations),
                Self::collect_iss_digests_hex(&next_issuances),
            )?;
        }

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE invites SET used_count = used_count + 1
             WHERE invite_id = ?1 AND expires_at > ?2 AND used_count < max_uses",
            params![invite_id.as_slice(), now_unix as i64],
        )?;
        if updated != 1 {
            return Err(V2StoreError::InviteUnavailable(
                "invite expired or max_uses exhausted",
            ));
        }
        tx.execute(
            "INSERT OR IGNORE INTO issuances (
                entry_digest, node_name, cert_serial, cert_seq,
                initial_pubkey_sha256, current_pubkey_sha256, not_after, cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                ev_digest.as_slice(),
                issuance_event.node_name.as_str(),
                issuance_event.cert_serial.as_bytes().as_slice(),
                issuance_event.cert_seq as i64,
                issuance_event.initial_pubkey_sha256.as_slice(),
                issuance_event.current_pubkey_sha256.as_slice(),
                issuance_event.not_after as i64,
                ev_cbor,
            ],
        )?;
        if !in_recovery {
            tx.execute(
                "UPDATE daemon_meta SET floor_generation = ?1, issuance_floor = ?2, issuance_set_hash = ?3 WHERE singleton = 1",
                params![next_gen as i64, new_iss_floor as i64, new_iss_hash.as_slice()],
            )?;
        }
        tx.execute(
            "INSERT INTO invite_enrollments (
                invite_id, joiner_node, joiner_ed25519_pub, joiner_enc_x25519_pub,
                cert_serial, cert_sha256, state, node_cert_der, bundle_cbor, created_at, confirmed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'issued', ?7, ?8, ?9, NULL)",
            params![
                invite_id.as_slice(),
                joiner_node.as_str(),
                joiner_ed25519_pub.as_slice(),
                joiner_enc_x25519_pub.as_slice(),
                issuance_event.cert_serial.as_bytes().as_slice(),
                cert_sha.as_slice(),
                node_cert_der,
                bundle_cbor,
                now_unix as i64,
            ],
        )?;
        tx.commit()?;
        self.issuances = next_issuances;
        if !in_recovery {
            self.floor_generation = next_gen;
            self.issuance_floor = new_iss_floor;
            self.finalize_external_floor(
                self.initialized,
                next_gen,
                self.revocation_floor,
                new_iss_floor,
                self.revocations.set_hash(),
                new_iss_hash,
                self.latest_checkpoint_cbor.as_deref(),
            )?;
        }
        Ok(())
    }

    pub fn confirm_invite_enrollment(
        &mut self,
        invite_id: [u8; 16],
        cert_sha256: [u8; 32],
        now_unix: u64,
    ) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE invite_enrollments SET state = 'confirmed', confirmed_at = ?3
             WHERE invite_id = ?1 AND cert_sha256 = ?2 AND state != 'confirmed'",
            params![
                invite_id.as_slice(),
                cert_sha256.as_slice(),
                now_unix as i64
            ],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// Look up an existing approve enrollment by `(request_id, joiner_node, ed_pub, enc_pub)`
    /// for idempotent certificate response replay on reconnect/retry.
    pub fn lookup_approve_enrollment(
        &self,
        request_id: [u8; 16],
        joiner_node: &NodeName,
        joiner_ed25519_pub: &[u8; 32],
        joiner_enc_x25519_pub: &[u8; 32],
    ) -> Result<Option<ApproveEnrollmentRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT cert_serial, cert_sha256, state, node_cert_der, bundle_cbor
                 FROM approve_enrollments
                 WHERE request_id = ?1 AND joiner_node = ?2
                   AND joiner_ed25519_pub = ?3 AND joiner_enc_x25519_pub = ?4",
                params![
                    request_id.as_slice(),
                    joiner_node.as_str(),
                    joiner_ed25519_pub.as_slice(),
                    joiner_enc_x25519_pub.as_slice(),
                ],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((ser_raw, sha_raw, state, node_cert_der, bundle_cbor)) = row else {
            return Ok(None);
        };
        Ok(Some(ApproveEnrollmentRecord {
            request_id,
            joiner_node: joiner_node.clone(),
            joiner_ed25519_pub: *joiner_ed25519_pub,
            joiner_enc_x25519_pub: *joiner_enc_x25519_pub,
            cert_serial: CertSerial::from_bytes(blob_to_fixed::<16>(
                ser_raw,
                "bad approve cert_serial",
            )?)?,
            cert_sha256: blob_to_fixed::<32>(sha_raw, "bad approve cert_sha256")?,
            state,
            node_cert_der,
            bundle_cbor,
        }))
    }

    /// Atomically validate node-name availability, persist `IssuanceEventV2`, and record
    /// the approve enrollment (including cached bundle for idempotent replay).
    #[allow(clippy::too_many_arguments)]
    pub fn persist_approve_enrollment(
        &mut self,
        request_id: [u8; 16],
        joiner_node: &NodeName,
        joiner_ed25519_pub: [u8; 32],
        joiner_enc_x25519_pub: [u8; 32],
        issuance_event: IssuanceEventV2,
        node_cert_der: &[u8],
        bundle_cbor: &[u8],
        now_unix: u64,
    ) -> Result<()> {
        issuance_event.verify(&self.ca_pub, self.cluster_id)?;
        self.check_enroll_name_available(joiner_node, &joiner_ed25519_pub)?;
        let cert_sha = sha256(node_cert_der);
        let mut next_issuances = self.issuances.clone();
        let ev_digest = issuance_event.entry_digest()?;
        let ev_cbor = issuance_event.encode()?;
        let _ = next_issuances.insert_verified(
            issuance_event.clone(),
            &self.ca_pub,
            self.cluster_id,
        )?;
        let new_iss_hash = next_issuances.set_hash();
        let in_recovery = self.trust_state == DaemonTrustState::RecoverySyncOnly;
        let new_iss_floor = if in_recovery {
            self.issuance_floor
        } else {
            self.issuance_floor.max(next_issuances.len() as u64)
        };
        let next_gen = if in_recovery {
            self.floor_generation
        } else {
            self.next_floor_generation()?
        };
        if !in_recovery {
            self.stage_pending_floor_full(
                next_gen,
                self.revocation_floor,
                new_iss_floor,
                self.revocations.set_hash(),
                new_iss_hash,
                self.latest_checkpoint_cbor.as_deref(),
                Self::collect_rev_digests_hex(&self.revocations),
                Self::collect_iss_digests_hex(&next_issuances),
            )?;
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO issuances (
                entry_digest, node_name, cert_serial, cert_seq,
                initial_pubkey_sha256, current_pubkey_sha256, not_after, cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                ev_digest.as_slice(),
                issuance_event.node_name.as_str(),
                issuance_event.cert_serial.as_bytes().as_slice(),
                issuance_event.cert_seq as i64,
                issuance_event.initial_pubkey_sha256.as_slice(),
                issuance_event.current_pubkey_sha256.as_slice(),
                issuance_event.not_after as i64,
                ev_cbor,
            ],
        )?;
        if !in_recovery {
            tx.execute(
                "UPDATE daemon_meta SET floor_generation = ?1, issuance_floor = ?2, issuance_set_hash = ?3 WHERE singleton = 1",
                params![next_gen as i64, new_iss_floor as i64, new_iss_hash.as_slice()],
            )?;
        }
        tx.execute(
            "INSERT INTO approve_enrollments (
                request_id, joiner_node, joiner_ed25519_pub, joiner_enc_x25519_pub,
                cert_serial, cert_sha256, state, node_cert_der, bundle_cbor, created_at, confirmed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'issued', ?7, ?8, ?9, NULL)",
            params![
                request_id.as_slice(),
                joiner_node.as_str(),
                joiner_ed25519_pub.as_slice(),
                joiner_enc_x25519_pub.as_slice(),
                issuance_event.cert_serial.as_bytes().as_slice(),
                cert_sha.as_slice(),
                node_cert_der,
                bundle_cbor,
                now_unix as i64,
            ],
        )?;
        tx.commit()?;
        self.issuances = next_issuances;
        if !in_recovery {
            self.floor_generation = next_gen;
            self.issuance_floor = new_iss_floor;
            self.finalize_external_floor(
                self.initialized,
                next_gen,
                self.revocation_floor,
                new_iss_floor,
                self.revocations.set_hash(),
                new_iss_hash,
                self.latest_checkpoint_cbor.as_deref(),
            )?;
        }
        Ok(())
    }

    /// Mark an issued invite or approve enrollment as `confirmed` on `EnrollCommit` or
    /// upon receiving the first valid signed envelope carrying the enrolled certificate.
    pub fn confirm_enrollment_by_cert_sha256(
        &mut self,
        cert_sha256: [u8; 32],
        now_unix: u64,
    ) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n1 = tx.execute(
            "UPDATE invite_enrollments SET state = 'confirmed', confirmed_at = ?2
             WHERE cert_sha256 = ?1 AND state != 'confirmed'",
            params![cert_sha256.as_slice(), now_unix as i64],
        )?;
        let n2 = tx.execute(
            "UPDATE approve_enrollments SET state = 'confirmed', confirmed_at = ?2
             WHERE cert_sha256 = ?1 AND state != 'confirmed'",
            params![cert_sha256.as_slice(), now_unix as i64],
        )?;
        tx.commit()?;
        Ok(n1 > 0 || n2 > 0)
    }

    // -----------------------------------------------------------------------
    // Local MCP Read / Reply / Artifact Metadata Helpers
    // -----------------------------------------------------------------------

    /// List open, unexpired inbound consultations addressed to `to_mailbox_id` on `local_node`
    /// using per-sender round-robin fairness (capped at `MAX_INBOX_LIST_LIMIT`).
    pub fn list_inbox_for_mailbox(
        &self,
        to_mailbox_id: &MailboxId,
        now_unix: u64,
    ) -> Result<Vec<ConsultationRecord>> {
        Ok(self
            .list_inbox_for_mailbox_paged(
                to_mailbox_id,
                now_unix,
                MAX_INBOX_LIST_LIMIT as usize,
                None,
            )?
            .items)
    }

    /// List open, unexpired inbound consultations using a consistent per-sender round-robin
    /// total order `(sender_rank, created_at, asker_node, request_id)` across all pages.
    pub fn list_inbox_for_mailbox_paged(
        &self,
        to_mailbox_id: &MailboxId,
        now_unix: u64,
        limit: usize,
        cursor: Option<&InboxPageCursor>,
    ) -> Result<InboxPage> {
        let capped = limit.clamp(1, MAX_INBOX_LIST_LIMIT as usize);
        let fetch_limit = (capped + 1) as i64;
        let sql = if cursor.is_some() {
            "WITH ranked AS (
                SELECT asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                       ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                       answer_utf8, answer_transfer_id, answered_at, expires_at, created_at,
                       ROW_NUMBER() OVER (
                           PARTITION BY asker_node
                           ORDER BY created_at ASC, request_id ASC
                       ) AS sender_rank
                FROM consultations
                WHERE target_node = ?1 AND to_mailbox_id = ?2
                  AND state = 'open' AND expires_at > ?3
             )
             SELECT asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                    ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                    answer_utf8, answer_transfer_id, answered_at, expires_at, created_at,
                    sender_rank
             FROM ranked
             WHERE (sender_rank, created_at, asker_node, request_id) > (?4, ?5, ?6, ?7)
             ORDER BY sender_rank ASC, created_at ASC, asker_node ASC, request_id ASC
             LIMIT ?8"
        } else {
            "WITH ranked AS (
                SELECT asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                       ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                       answer_utf8, answer_transfer_id, answered_at, expires_at, created_at,
                       ROW_NUMBER() OVER (
                           PARTITION BY asker_node
                           ORDER BY created_at ASC, request_id ASC
                       ) AS sender_rank
                FROM consultations
                WHERE target_node = ?1 AND to_mailbox_id = ?2
                  AND state = 'open' AND expires_at > ?3
             )
             SELECT asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                    ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                    answer_utf8, answer_transfer_id, answered_at, expires_at, created_at,
                    sender_rank
             FROM ranked
             ORDER BY sender_rank ASC, created_at ASC, asker_node ASC, request_id ASC
             LIMIT ?4"
        };
        let mut stmt = self.db.prepare(sql)?;
        type ConsultRow = (
            String,
            String,
            String,
            String,
            String,
            Vec<u8>,
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            Option<Vec<u8>>,
            Option<i64>,
            i64,
            i64,
            i64,
        );
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ConsultRow> {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
                r.get(11)?,
                r.get(12)?,
                r.get(13)?,
                r.get(14)?,
                r.get(15)?,
            ))
        };
        let mut rows: Vec<ConsultRow> = if let Some(cur) = cursor {
            stmt.query_map(
                params![
                    self.local_node.as_str(),
                    to_mailbox_id.as_str(),
                    now_unix as i64,
                    cur.sender_rank as i64,
                    cur.created_at as i64,
                    cur.asker_node.as_str(),
                    cur.request_id.as_str(),
                    fetch_limit,
                ],
                map_row,
            )?
            .collect::<rusqlite::Result<_>>()?
        } else {
            stmt.query_map(
                params![
                    self.local_node.as_str(),
                    to_mailbox_id.as_str(),
                    now_unix as i64,
                    fetch_limit,
                ],
                map_row,
            )?
            .collect::<rusqlite::Result<_>>()?
        };
        let has_more = rows.len() > capped;
        if has_more {
            rows.truncate(capped);
        }
        let next_cursor = if has_more {
            rows.last().map(|r| InboxPageCursor {
                sender_rank: r.15 as u64,
                created_at: r.14 as u64,
                asker_node: r.0.clone(),
                request_id: r.1.clone(),
            })
        } else {
            None
        };
        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            items.push(ConsultationRecord {
                asker_node: NodeName::parse(&r.0)
                    .map_err(|_| V2StoreError::Corrupt("bad asker_node"))?,
                request_id: RequestId::parse(&r.1)
                    .map_err(|_| V2StoreError::Corrupt("bad request_id"))?,
                target_node: NodeName::parse(&r.2)
                    .map_err(|_| V2StoreError::Corrupt("bad target_node"))?,
                from_mailbox_id: MailboxId::parse(&r.3)
                    .map_err(|_| V2StoreError::Corrupt("bad from_mailbox_id"))?,
                to_mailbox_id: MailboxId::parse(&r.4)
                    .map_err(|_| V2StoreError::Corrupt("bad to_mailbox_id"))?,
                ask_transfer_id: blob_to_fixed::<16>(r.5, "bad ask_transfer_id")?,
                body_utf8: r.6,
                from_banner: r.7,
                state: ConsultationState::parse(&r.8)?,
                delivery_state: DeliveryState::parse(&r.9)?,
                answer_utf8: r.10,
                answer_transfer_id: r
                    .11
                    .map(|b| blob_to_fixed::<16>(b, "bad answer_transfer_id"))
                    .transpose()?,
                answered_at: r.12.map(|v| v as u64),
                expires_at: r.13 as u64,
                created_at: r.14 as u64,
            });
        }
        Ok(InboxPage {
            items,
            next_cursor,
            has_more,
        })
    }

    /// Answer an open consultation addressed to `responder_mailbox_id` on `local_node`,
    /// atomically enqueueing a durable outbound `reply` row in `outbox`.
    pub fn reply_local_consultation(
        &mut self,
        responder_mailbox_id: &MailboxId,
        asker_node: &NodeName,
        request_id: &RequestId,
        answer_utf8: &str,
        answer_transfer_id: [u8; 16],
        now_unix: u64,
    ) -> Result<ConsultationRecord> {
        if answer_utf8.is_empty() || answer_utf8.len() > 16_384 {
            return Err(V2StoreError::InvalidInput(
                "reply body must be 1..=16384 bytes",
            ));
        }
        let local_node = self.local_node.clone();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String, String, i64)> = tx
            .query_row(
                "SELECT target_node, from_mailbox_id, to_mailbox_id, state, expires_at
                 FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), request_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((target, from_mb, to_mb, state_s, exp)) = row else {
            return Err(V2StoreError::UnauthorizedOrClosed);
        };
        if target != local_node.as_str() || to_mb != responder_mailbox_id.as_str() {
            return Err(V2StoreError::UnauthorizedOrClosed);
        }
        if ConsultationState::parse(&state_s)? != ConsultationState::Open
            || u64::try_from(exp).unwrap_or(0) <= now_unix
        {
            return Err(V2StoreError::UnauthorizedOrClosed);
        }
        tx.execute(
            "UPDATE consultations
             SET state = 'answered', delivery_state = 'delivered',
                 answer_utf8 = ?3, answer_transfer_id = ?4, answered_at = ?5
             WHERE asker_node = ?1 AND request_id = ?2",
            params![
                asker_node.as_str(),
                request_id.as_str(),
                answer_utf8,
                answer_transfer_id.as_slice(),
                now_unix as i64,
            ],
        )?;
        tx.execute(
            "UPDATE progress_state
             SET message = '', percent = NULL, closed_tombstone_until = ?3
             WHERE asker_node = ?1 AND request_id = ?2",
            params![
                asker_node.as_str(),
                request_id.as_str(),
                now_unix.saturating_add(PROGRESS_TOMBSTONE_SECS) as i64,
            ],
        )?;
        if asker_node != &local_node {
            let reply_expires_at = u64::try_from(exp)
                .unwrap_or(0)
                .max(now_unix.saturating_add(60))
                .min(now_unix.saturating_add(MAX_CONSULTATION_TTL_SECS));
            let outbox_payload = json!({
                "from_mailbox_id": responder_mailbox_id.as_str(),
                "to_mailbox_id": from_mb,
                "body_utf8": answer_utf8,
                "consultation_expires_at": reply_expires_at,
            })
            .to_string();
            check_outbox_capacity_tx(&tx, outbox_payload.len() as u64)?;
            tx.execute(
                "INSERT INTO outbox (
                kind, target_node, asker_node, request_id, transfer_id, safe_filename,
                payload_json, state, attempts, next_attempt_at, created_at, updated_at
            ) VALUES ('reply', ?1, ?1, ?2, ?3, NULL, ?4, 'pending', 0, ?5, ?5, ?5)",
                params![
                    asker_node.as_str(),
                    request_id.as_str(),
                    answer_transfer_id.as_slice(),
                    outbox_payload,
                    now_unix as i64,
                ],
            )?;
        }
        tx.commit()?;
        self.get_consultation(asker_node, request_id)?
            .ok_or(V2StoreError::Corrupt(
                "missing consultation right after reply commit",
            ))
    }

    // -----------------------------------------------------------------------
    // Durable Outbox & Record Retention Pruning
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_artifact_outbox(
        &mut self,
        target_node: &NodeName,
        asker_node: &NodeName,
        request_id: &RequestId,
        safe_filename: &str,
        sha256_bytes: [u8; 32],
        now_unix: u64,
    ) -> Result<i64> {
        let payload_json = json!({
            "sha256_hex": to_lower_hex(&sha256_bytes),
        })
        .to_string();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let art_size: i64 = tx
            .query_row(
                "SELECT size_bytes FROM artifacts
                 WHERE asker_node = ?1 AND request_id = ?2 AND safe_filename = ?3",
                params![asker_node.as_str(), request_id.as_str(), safe_filename],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        check_outbox_capacity_tx(
            &tx,
            (payload_json.len() as u64).saturating_add(u64::try_from(art_size).unwrap_or(0)),
        )?;
        tx.execute(
            "INSERT INTO outbox (
                kind, target_node, asker_node, request_id, transfer_id, safe_filename,
                payload_json, state, attempts, next_attempt_at, created_at, updated_at
            ) VALUES ('artifact', ?1, ?2, ?3, NULL, ?4, ?5, 'pending', 0, ?6, ?6, ?6)",
            params![
                target_node.as_str(),
                asker_node.as_str(),
                request_id.as_str(),
                safe_filename,
                payload_json,
                now_unix as i64,
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    pub fn reset_in_flight_outbox_on_startup(&mut self, now_unix: u64) -> Result<usize> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE outbox SET state = 'pending', next_attempt_at = ?1, updated_at = ?1
             WHERE state = 'in_flight'",
            params![now_unix as i64],
        )?;
        tx.commit()?;
        Ok(n)
    }

    pub fn claim_due_outbox(&mut self, limit: usize, now_unix: u64) -> Result<Vec<OutboxItem>> {
        let capped = limit.clamp(1, 64) as i64;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        type OutboxRow = (
            i64,
            String,
            String,
            String,
            String,
            Option<Vec<u8>>,
            Option<String>,
            String,
            i64,
            i64,
            i64,
        );
        let rows: Vec<OutboxRow> = tx
            .prepare(
                "SELECT o.id, o.kind, o.target_node, o.asker_node, o.request_id, o.transfer_id,
                        o.safe_filename, o.payload_json, o.attempts, o.next_attempt_at, o.created_at
                 FROM outbox o
                 WHERE o.state = 'pending'
                   AND o.next_attempt_at <= ?1
                   AND (
                       o.kind != 'artifact'
                       OR NOT EXISTS (
                           SELECT 1 FROM outbox a
                           WHERE a.kind = 'ask'
                             AND a.asker_node = o.asker_node
                             AND a.request_id = o.request_id
                             AND a.state IN ('pending', 'in_flight', 'failed')
                       )
                   )
                 ORDER BY o.next_attempt_at ASC, o.id ASC
                 LIMIT ?2",
            )?
            .query_map(params![now_unix as i64, capped], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            let new_attempts = r.8.saturating_add(1);
            tx.execute(
                "UPDATE outbox SET state = 'in_flight', attempts = ?2, updated_at = ?3 WHERE id = ?1",
                params![r.0, new_attempts, now_unix as i64],
            )?;
            items.push(OutboxItem {
                id: r.0,
                kind: OutboxKind::parse(&r.1)?,
                target_node: NodeName::parse(&r.2)
                    .map_err(|_| V2StoreError::Corrupt("bad outbox target_node"))?,
                asker_node: NodeName::parse(&r.3)
                    .map_err(|_| V2StoreError::Corrupt("bad outbox asker_node"))?,
                request_id: RequestId::parse(&r.4)
                    .map_err(|_| V2StoreError::Corrupt("bad outbox request_id"))?,
                transfer_id: r
                    .5
                    .map(|b| blob_to_fixed::<16>(b, "bad outbox transfer_id"))
                    .transpose()?,
                safe_filename: r.6,
                payload_json: r.7,
                state: OutboxState::InFlight,
                attempts: new_attempts as u64,
                next_attempt_at: r.9 as u64,
                created_at: r.10 as u64,
                updated_at: now_unix,
            });
        }
        tx.commit()?;
        Ok(items)
    }

    pub fn mark_outbox_delivered(
        &mut self,
        id: i64,
        expected_attempts: u64,
        now_unix: u64,
    ) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT kind, asker_node, request_id FROM outbox
                 WHERE id = ?1 AND state = 'in_flight' AND attempts = ?2",
                params![id, expected_attempts as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((kind, asker_node, request_id)) = row else {
            return Ok(false);
        };
        let n = tx.execute(
            "UPDATE outbox SET state = 'delivered', updated_at = ?3
             WHERE id = ?1 AND state = 'in_flight' AND attempts = ?2",
            params![id, expected_attempts as i64, now_unix as i64],
        )?;
        if n > 0 && kind == "receipt" {
            let payload: String =
                tx.query_row("SELECT payload_json FROM outbox WHERE id=?", [id], |r| {
                    r.get(0)
                })?;
            if let Ok(e) = serde_json::from_str::<super::extension::Extension>(&payload) {
                super::extension::commit(&tx, &asker_node, &request_id, &e, now_unix)?;
            }
        }
        if n > 0 && kind == "ask" {
            tx.execute(
                "UPDATE consultations SET delivery_state = 'delivered'
                 WHERE asker_node = ?1 AND request_id = ?2 AND delivery_state != 'delivered'",
                params![asker_node, request_id],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Defer an in-flight outbox row back to `pending` without consuming an attempt
    /// (used when outbound delivery is temporarily paused by daemon trust state).
    pub fn defer_outbox_trust_hold(
        &mut self,
        id: i64,
        expected_attempts: u64,
        next_attempt_at: u64,
        now_unix: u64,
    ) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let restored_attempts = expected_attempts.saturating_sub(1) as i64;
        let n = tx.execute(
            "UPDATE outbox
             SET state = 'pending', attempts = ?3, next_attempt_at = ?4, updated_at = ?5
             WHERE id = ?1 AND state = 'in_flight' AND attempts = ?2",
            params![
                id,
                expected_attempts as i64,
                restored_attempts,
                next_attempt_at as i64,
                now_unix as i64,
            ],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn reclaim_stale_in_flight_outbox(
        &mut self,
        lease_secs: u64,
        now_unix: u64,
    ) -> Result<usize> {
        let cutoff = now_unix.saturating_sub(lease_secs) as i64;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE outbox SET state = 'pending', next_attempt_at = ?1, updated_at = ?1
             WHERE state = 'in_flight' AND updated_at <= ?2",
            params![now_unix as i64, cutoff],
        )?;
        tx.commit()?;
        Ok(n)
    }

    pub fn mark_outbox_retry(
        &mut self,
        id: i64,
        expected_attempts: u64,
        next_attempt_at: u64,
        now_unix: u64,
    ) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT kind, asker_node, request_id FROM outbox
                 WHERE id = ?1 AND state = 'in_flight' AND attempts = ?2",
                params![id, expected_attempts as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((kind, asker_node, request_id)) = row else {
            return Ok(false);
        };
        let n = tx.execute(
            "UPDATE outbox SET state = 'pending', next_attempt_at = ?3, updated_at = ?4
             WHERE id = ?1 AND state = 'in_flight' AND attempts = ?2",
            params![
                id,
                expected_attempts as i64,
                next_attempt_at as i64,
                now_unix as i64
            ],
        )?;
        if n > 0 && kind == "ask" {
            tx.execute(
                "UPDATE consultations SET delivery_state = 'uncertain'
                 WHERE asker_node = ?1 AND request_id = ?2
                   AND delivery_state IN ('queued', 'awaiting_ack')",
                params![asker_node, request_id],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn mark_outbox_failed(
        &mut self,
        id: i64,
        expected_attempts: u64,
        now_unix: u64,
    ) -> Result<bool> {
        self.finish_failed_outbox(id, expected_attempts, now_unix, false)
    }

    pub(crate) fn finish_failed_outbox(
        &mut self,
        id: i64,
        expected_attempts: u64,
        now_unix: u64,
        ack_missing: bool,
    ) -> Result<bool> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT kind, asker_node, request_id FROM outbox
                 WHERE id = ?1 AND state = 'in_flight' AND attempts = ?2",
                params![id, expected_attempts as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((kind, asker_node, request_id)) = row else {
            return Ok(false);
        };
        let n = tx.execute(
            "UPDATE outbox SET state = 'failed', updated_at = ?3
             WHERE id = ?1 AND state = 'in_flight' AND attempts = ?2",
            params![id, expected_attempts as i64, now_unix as i64],
        )?;
        if n > 0 && kind == "ask" {
            tx.execute(
                "UPDATE consultations SET delivery_state =
                    CASE WHEN delivery_state IN ('uncertain','awaiting_ack') OR ?3
                    THEN 'uncertain' ELSE 'failed' END
                 WHERE asker_node = ?1 AND request_id = ?2 AND delivery_state != 'delivered'",
                params![asker_node, request_id, ack_missing || expected_attempts > 1],
            )?;
            tx.execute(
                "UPDATE outbox SET state = 'failed', updated_at = ?3
                 WHERE kind = 'artifact' AND asker_node = ?1 AND request_id = ?2
                   AND state = 'pending'",
                params![asker_node, request_id, now_unix as i64],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn list_outbox_for_request(
        &self,
        asker_node: &NodeName,
        request_id: &RequestId,
    ) -> Result<Vec<OutboxItem>> {
        let mut stmt = self.db.prepare(
            "SELECT id, kind, target_node, asker_node, request_id, transfer_id,
                    safe_filename, payload_json, state, attempts, next_attempt_at,
                    created_at, updated_at
             FROM outbox
             WHERE asker_node = ?1 AND request_id = ?2
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![asker_node.as_str(), request_id.as_str()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(OutboxItem {
                id: r.0,
                kind: OutboxKind::parse(&r.1)?,
                target_node: NodeName::parse(&r.2)
                    .map_err(|_| V2StoreError::Corrupt("bad outbox target_node"))?,
                asker_node: NodeName::parse(&r.3)
                    .map_err(|_| V2StoreError::Corrupt("bad outbox asker_node"))?,
                request_id: RequestId::parse(&r.4)
                    .map_err(|_| V2StoreError::Corrupt("bad outbox request_id"))?,
                transfer_id: r
                    .5
                    .map(|b| blob_to_fixed::<16>(b, "bad outbox transfer_id"))
                    .transpose()?,
                safe_filename: r.6,
                payload_json: r.7,
                state: OutboxState::parse(&r.8)?,
                attempts: r.9 as u64,
                next_attempt_at: r.10 as u64,
                created_at: r.11 as u64,
                updated_at: r.12 as u64,
            });
        }
        Ok(out)
    }

    /// Reclaim closed consultations, transfer dedup entries, progress tombstones,
    /// completed/failed outbox rows, expired retry keys, and expired artifact metadata
    /// + backing files while preserving consultations with active outbox entries.
    pub fn prune_expired_records(
        &mut self,
        cfg: &ArtifactJournalConfig,
        now_unix: u64,
        retention_secs: u64,
    ) -> Result<PruneReport> {
        let cutoff = now_unix.saturating_sub(retention_secs) as i64;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Mark pending `ask` outbox rows delivered once their consultation is already answered.
        tx.execute(
            "UPDATE outbox SET state = 'delivered', updated_at = ?1
             WHERE state = 'pending' AND kind = 'ask'
               AND EXISTS (
                   SELECT 1 FROM consultations c
                   WHERE c.asker_node = outbox.asker_node
                     AND c.request_id = outbox.request_id
                     AND c.state = 'answered'
               )",
            params![now_unix as i64],
        )?;
        // Fail pending outbox rows belonging to expired/cancelled consultations once past expiry,
        // answered consultations past the post-answer artifact window, or rows past max lifetime.
        let post_answer_cutoff = now_unix.saturating_sub(ARTIFACT_POST_ANSWER_WINDOW_SECS) as i64;
        let lifetime_cutoff = now_unix.saturating_sub(MAX_OUTBOX_LIFETIME_SECS) as i64;
        tx.execute(
            "UPDATE outbox SET state = 'failed', updated_at = ?1
             WHERE state = 'pending'
               AND (
                   created_at <= ?3
                   OR EXISTS (
                       SELECT 1 FROM consultations c
                       WHERE c.asker_node = outbox.asker_node
                         AND c.request_id = outbox.request_id
                         AND (
                             (c.state IN ('expired', 'cancelled') AND c.expires_at <= ?1)
                             OR (outbox.kind = 'artifact' AND c.state = 'answered' AND c.answered_at IS NOT NULL AND c.answered_at < ?2)
                         )
                   )
               )",
            params![now_unix as i64, post_answer_cutoff, lifetime_cutoff],
        )?;
        // A never-attempted ask cannot have reached its recipient. Preserve uncertainty
        // for attempted deliveries, including work recovered after a crash.
        tx.execute(
            "UPDATE consultations AS c SET delivery_state = 'failed'
             WHERE c.state IN ('expired', 'cancelled') AND c.delivery_state = 'queued'
               AND (c.asker_node, c.request_id) IN (
                   SELECT asker_node, request_id FROM outbox WHERE kind='ask'
                   GROUP BY asker_node, request_id
                   HAVING max(attempts)=0 AND min(state='failed')=1
               )",
            [],
        )?;
        // Only prune closed consultations that have NO remaining pending or in_flight outbox rows.
        let closed_keys: Vec<(String, String)> = tx
            .prepare(
                "SELECT asker_node, request_id FROM consultations c
                 WHERE c.state IN ('answered', 'expired', 'cancelled')
                   AND COALESCE(c.answered_at, c.expires_at) <= ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM outbox o
                       WHERE o.asker_node = c.asker_node
                         AND o.request_id = c.request_id
                         AND o.state IN ('pending', 'in_flight')
                   )",
            )?
            .query_map(params![cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;

        let mut report = PruneReport::default();
        let mut files_to_remove = Vec::new();
        for (asker, rid) in &closed_keys {
            let opaque_names: Vec<String> = tx
                .prepare(
                    "SELECT opaque_name FROM artifacts WHERE asker_node = ?1 AND request_id = ?2",
                )?
                .query_map(params![asker, rid], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            files_to_remove.extend(opaque_names);
            report.pruned_artifacts += tx.execute(
                "DELETE FROM artifacts WHERE asker_node = ?1 AND request_id = ?2",
                params![asker, rid],
            )?;
            report.pruned_progress += tx.execute(
                "DELETE FROM progress_state WHERE asker_node = ?1 AND request_id = ?2",
                params![asker, rid],
            )?;
            report.pruned_dedups += tx.execute(
                "DELETE FROM transfer_dedup WHERE asker_node = ?1 AND request_id = ?2",
                params![asker, rid],
            )?;
            if asker == self.local_node.as_str() {
                tx.execute("DELETE FROM retry_keys WHERE request_id=? AND operation='ask' AND expires_at=?",
                    params![rid,un_agent_link_protocol::UNTIL_CLOSED])?;
            }
            report.pruned_consultations += tx.execute(
                "DELETE FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                params![asker, rid],
            )?;
        }
        report.pruned_progress += tx.execute(
            "DELETE FROM progress_state
             WHERE closed_tombstone_until IS NOT NULL AND closed_tombstone_until <= ?1",
            params![now_unix as i64],
        )?;
        report.pruned_outbox += tx.execute(
            "DELETE FROM outbox WHERE state IN ('delivered', 'failed') AND updated_at <= ?1",
            params![cutoff],
        )?;
        tx.execute(
            "DELETE FROM retry_keys WHERE expires_at <= ?1",
            params![now_unix as i64],
        )?;
        tx.commit()?;

        for opaque in files_to_remove {
            let path = cfg.root_dir.join(opaque);
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && (meta.is_file() || meta.file_type().is_symlink())
                && std::fs::remove_file(&path).is_ok()
            {
                report.pruned_artifact_files += 1;
            }
        }
        Ok(report)
    }

    /// Look up a consultation by `request_id`, preferring `asker_node == local_node`,
    /// otherwise returning a unique match where `target_node == local_node`.
    pub fn get_consultation_by_request_id(
        &self,
        request_id: &RequestId,
    ) -> Result<Option<ConsultationRecord>> {
        if let Some(rec) = self.get_consultation(&self.local_node, request_id)? {
            return Ok(Some(rec));
        }
        let askers: Vec<String> = self
            .db
            .prepare(
                "SELECT asker_node FROM consultations
                 WHERE request_id = ?1 AND target_node = ?2 LIMIT 2",
            )?
            .query_map(
                params![request_id.as_str(), self.local_node.as_str()],
                |r| r.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        if askers.len() == 1 {
            let asker =
                NodeName::parse(&askers[0]).map_err(|_| V2StoreError::Corrupt("bad asker_node"))?;
            self.get_consultation(&asker, request_id)
        } else {
            Ok(None)
        }
    }

    pub fn list_committed_artifacts(
        &self,
        asker_node: &NodeName,
        request_id: &RequestId,
    ) -> Result<Vec<ArtifactMetadataRecord>> {
        let mut stmt = self.db.prepare(
            "SELECT sender_node, asker_node, request_id, safe_filename,
                    sha256, size_bytes, opaque_name, created_at
             FROM artifacts
             WHERE asker_node = ?1 AND request_id = ?2 AND state = 'committed'
             ORDER BY created_at ASC, safe_filename ASC",
        )?;
        let rows = stmt.query_map(params![asker_node.as_str(), request_id.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(ArtifactMetadataRecord {
                sender_node: NodeName::parse(&r.0)
                    .map_err(|_| V2StoreError::Corrupt("bad artifact sender_node"))?,
                asker_node: NodeName::parse(&r.1)
                    .map_err(|_| V2StoreError::Corrupt("bad artifact asker_node"))?,
                request_id: RequestId::parse(&r.2)
                    .map_err(|_| V2StoreError::Corrupt("bad artifact request_id"))?,
                safe_filename: r.3,
                sha256: blob_to_fixed::<32>(r.4, "bad artifact sha256")?,
                size_bytes: u64::try_from(r.5)
                    .map_err(|_| V2StoreError::Corrupt("negative artifact size_bytes"))?,
                opaque_name: r.6,
                created_at: r.7 as u64,
            });
        }
        Ok(out)
    }

    pub fn get_committed_artifact(
        &self,
        asker_node: &NodeName,
        request_id: &RequestId,
        safe_filename: &str,
    ) -> Result<Option<ArtifactMetadataRecord>> {
        let row = self
            .db
            .query_row(
                "SELECT sender_node, asker_node, request_id, safe_filename,
                        sha256, size_bytes, opaque_name, created_at
                 FROM artifacts
                 WHERE asker_node = ?1 AND request_id = ?2
                   AND safe_filename = ?3 AND state = 'committed'
                 LIMIT 1",
                params![asker_node.as_str(), request_id.as_str(), safe_filename],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some(r) = row else {
            return Ok(None);
        };
        Ok(Some(ArtifactMetadataRecord {
            sender_node: NodeName::parse(&r.0)
                .map_err(|_| V2StoreError::Corrupt("bad artifact sender_node"))?,
            asker_node: NodeName::parse(&r.1)
                .map_err(|_| V2StoreError::Corrupt("bad artifact asker_node"))?,
            request_id: RequestId::parse(&r.2)
                .map_err(|_| V2StoreError::Corrupt("bad artifact request_id"))?,
            safe_filename: r.3,
            sha256: blob_to_fixed::<32>(r.4, "bad artifact sha256")?,
            size_bytes: u64::try_from(r.5)
                .map_err(|_| V2StoreError::Corrupt("negative artifact size_bytes"))?,
            opaque_name: r.6,
            created_at: r.7 as u64,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactMetadataRecord {
    pub sender_node: NodeName,
    pub asker_node: NodeName,
    pub request_id: RequestId,
    pub safe_filename: String,
    pub sha256: [u8; 32],
    pub size_bytes: u64,
    pub opaque_name: String,
    pub created_at: u64,
}
