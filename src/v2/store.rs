//! Isolated Protocol v2 SQLite store (`application_id = 0x55414c32`, `user_version = 1`).
//!
//! Owns verified G-Set CRDT revocations/issuances, multi-admin epoch state,
//! external trust-floor reconciliation, persistent replay cache, consultations
//! with durable `retry_key` idempotency, monotonic progress state, and two-phase
//! certificate renewal persistence.

#![forbid(unsafe_code)]

use crate::v2::floor::{ExternalFloorMarker, FloorError, read_floor, write_floor_atomic};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;
use un_agent_link_protocol::cbor::{CborValue, decode, encode};
use un_agent_link_protocol::crypto::sha256;
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, to_lower_hex,
};
use un_agent_link_protocol::payloads::{DeliverKind, DeliverV2, ProgressV2};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceSet, IssuerEpochStore, IssuerEpochV2,
    RevocationCheckpointV2, RevocationEntryV2, RevocationInsertResult, RevocationSet,
};
use un_agent_link_protocol::{MAX_CONSULTATION_TTL_SECS, ProtocolError};

pub const V2_APPLICATION_ID: i64 = 0x55414c32; // "UAL2"
pub const V2_SCHEMA_VERSION: i64 = 1;
const V2_SCHEMA_SQL: &str = include_str!("v2_schema.sql");
const PROGRESS_TOMBSTONE_SECS: u64 = 300;
const RENEWAL_COMMIT_REVOKE_DELAY_SECS: u64 = 60;
const RENEWAL_PENDING_TTL_SECS: u64 = 3_600;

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
    TrustStateViolation(&'static str),
    EpochConflict,
    QuotaExceeded,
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
            Self::TrustStateViolation(m) => write!(f, "trust state violation: {m}"),
            Self::EpochConflict => f.write_str("active issuer epoch split-brain conflict"),
            Self::QuotaExceeded => f.write_str("artifact storage quota exceeded"),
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

fn inspect_or_init_schema(db: &Connection) -> Result<bool> {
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
        db.pragma_update(None, "user_version", V2_SCHEMA_VERSION)?;
        return Ok(true);
    }

    if app_id != V2_APPLICATION_ID || user_ver != V2_SCHEMA_VERSION {
        return Err(V2StoreError::Incompatible(
            "database application_id or user_version does not match v2",
        ));
    }

    let reference = Connection::open_in_memory()?;
    reference.execute_batch(V2_SCHEMA_SQL)?;
    if actual != schema_objects(&reference)? {
        return Err(V2StoreError::Incompatible("v2 schema structure mismatch"));
    }
    check_integrity(db)?;
    Ok(false)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayCheckResult {
    New,
    Duplicate { ack_cbor: Option<Vec<u8>> },
    HashMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerRenewalOutcome {
    Issued,
    IdempotentRetry(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRenewalRevocation {
    pub node_name: NodeName,
    pub old_cert_serial: CertSerial,
    pub old_cert_not_after: u64,
    pub renewal_id: [u8; 16],
    pub state: String,
    pub issued_at: u64,
    pub revoke_due_at: Option<u64>,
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
    db: Connection,
    floor_path: PathBuf,
    cluster_id: ClusterId,
    local_node: NodeName,
    ca_pub: [u8; 32],
    trust_state: DaemonTrustState,
    standby_until_promoted: bool,
    initialized: bool,
    snapshot_generation: u64,
    revocation_floor: u64,
    issuance_floor: u64,
    revocations: RevocationSet,
    issuances: IssuanceSet,
    issuer_epochs: IssuerEpochStore,
    latest_cert_epoch: Option<CertEpochV2>,
    latest_checkpoint: Option<RevocationCheckpointV2>,
    latest_checkpoint_cbor: Option<Vec<u8>>,
    applied_cert_epoch: u64,
}

impl V2Store {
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
            db_rev_floor,
            db_iss_floor,
            db_rev_hash,
            db_iss_hash,
            applied_cert_epoch,
        ) = if db_was_empty {
            let standby = initial_trust_state == DaemonTrustState::RestoredHold;
            tx.execute(
                "INSERT INTO daemon_meta (
                    singleton, cluster_id, local_node, initialized, trust_state,
                    standby_until_promoted, snapshot_generation,
                    revocation_floor, issuance_floor, revocation_set_hash,
                    issuance_set_hash, applied_cert_epoch
                ) VALUES (1, ?1, ?2, 0, ?3, ?4, 1, 0, 0, ?5, ?6, 0)",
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
                empty_rev_hash,
                empty_iss_hash,
                0u64,
            )
        } else {
            let row = tx
                .query_row(
                    "SELECT cluster_id, local_node, initialized, trust_state,
                            standby_until_promoted, snapshot_generation,
                            revocation_floor, issuance_floor, revocation_set_hash,
                            issuance_set_hash, applied_cert_epoch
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
                            r.get::<_, Vec<u8>>(8)?,
                            r.get::<_, Vec<u8>>(9)?,
                            r.get::<_, i64>(10)?,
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
            let next_gen = u64::try_from(row.5)
                .map_err(|_| V2StoreError::Corrupt("negative snapshot_generation"))?
                .checked_add(1)
                .ok_or(V2StoreError::Corrupt("snapshot_generation overflow"))?;
            tx.execute(
                "UPDATE daemon_meta SET snapshot_generation = ?1 WHERE singleton = 1",
                params![next_gen as i64],
            )?;
            (
                row.2 != 0,
                parse_trust_state(&row.3)?,
                row.4 != 0,
                next_gen,
                u64::try_from(row.6)
                    .map_err(|_| V2StoreError::Corrupt("negative revocation_floor"))?,
                u64::try_from(row.7)
                    .map_err(|_| V2StoreError::Corrupt("negative issuance_floor"))?,
                blob_to_fixed::<32>(row.8, "bad daemon_meta revocation_set_hash")?,
                blob_to_fixed::<32>(row.9, "bad daemon_meta issuance_set_hash")?,
                u64::try_from(row.10)
                    .map_err(|_| V2StoreError::Corrupt("negative applied_cert_epoch"))?,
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

        // Reconcile actual verified sets against DB metadata and external floor marker.
        let rev_count = revocations.len() as u64;
        let rev_hash = revocations.set_hash();
        let iss_count = issuances.len() as u64;
        let iss_hash = issuances.set_hash();

        let ext_rev_floor = ext.as_ref().map_or(0, |m| m.revocation_floor);
        let ext_iss_floor = ext.as_ref().map_or(0, |m| m.issuance_floor);
        let required_rev_floor = db_rev_floor.max(ext_rev_floor);
        let required_iss_floor = db_iss_floor.max(ext_iss_floor);

        let mut needs_recovery = false;
        if let Some(ref marker) = ext {
            let ext_rev_hash = marker.revocation_set_hash()?;
            let ext_iss_hash = marker.issuance_set_hash()?;
            if marker.initialized && (db_was_empty || !db_initialized) {
                needs_recovery = true;
            }
            if rev_count == marker.revocation_floor && rev_hash != ext_rev_hash {
                needs_recovery = true;
            }
            if iss_count == marker.issuance_floor && iss_hash != ext_iss_hash {
                needs_recovery = true;
            }
        }
        if rev_count < required_rev_floor || iss_count < required_iss_floor {
            needs_recovery = true;
        }
        if !db_was_empty {
            if rev_count == db_rev_floor && rev_hash != db_rev_hash {
                needs_recovery = true;
            }
            if iss_count == db_iss_floor && iss_hash != db_iss_hash {
                needs_recovery = true;
            }
        }

        let (final_rev_floor, final_iss_floor) = if needs_recovery {
            trust_state = DaemonTrustState::RecoverySyncOnly;
            tx.execute(
                "UPDATE daemon_meta SET trust_state = ?1, revocation_floor = ?2, issuance_floor = ?3
                 WHERE singleton = 1",
                params![
                    trust_state_str(trust_state),
                    required_rev_floor as i64,
                    required_iss_floor as i64,
                ],
            )?;
            (required_rev_floor, required_iss_floor)
        } else {
            (
                required_rev_floor.max(rev_count),
                required_iss_floor.max(iss_count),
            )
        };

        tx.commit()?;

        Ok(Self {
            db,
            floor_path,
            cluster_id,
            local_node,
            ca_pub,
            trust_state,
            standby_until_promoted,
            initialized: db_initialized,
            snapshot_generation,
            revocation_floor: final_rev_floor,
            issuance_floor: final_iss_floor,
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

    fn sync_external_floor(&self) -> Result<()> {
        // Never lower the external floor while still in RecoverySyncOnly.
        if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            return Ok(());
        }
        let marker = ExternalFloorMarker::new(
            self.cluster_id,
            self.initialized,
            self.revocation_floor,
            self.issuance_floor,
            self.revocations.set_hash(),
            self.issuances.set_hash(),
            self.latest_checkpoint_cbor.as_deref(),
        );
        write_floor_atomic(&self.floor_path, &marker)?;
        Ok(())
    }

    /// Persist `initialized = true` and mirror the current floor externally.
    pub fn mark_initialized(&mut self) -> Result<()> {
        let rev_hash = self.revocations.set_hash();
        let iss_hash = self.issuances.set_hash();
        let rev_floor = self.revocation_floor.max(self.revocations.len() as u64);
        let iss_floor = self.issuance_floor.max(self.issuances.len() as u64);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, revocation_floor = ?1, issuance_floor = ?2,
                 revocation_set_hash = ?3, issuance_set_hash = ?4
             WHERE singleton = 1",
            params![
                rev_floor as i64,
                iss_floor as i64,
                rev_hash.as_slice(),
                iss_hash.as_slice(),
            ],
        )?;
        tx.commit()?;
        self.initialized = true;
        self.revocation_floor = rev_floor;
        self.issuance_floor = iss_floor;
        self.sync_external_floor()
    }

    /// Transition `BootstrapSyncRequired -> Healthy` once both set hashes match.
    pub fn complete_bootstrap_sync(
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
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, trust_state = 'healthy',
                 revocation_floor = ?1, issuance_floor = ?2,
                 revocation_set_hash = ?3, issuance_set_hash = ?4
             WHERE singleton = 1",
            params![
                rev_floor as i64,
                iss_floor as i64,
                expected_rev_hash.as_slice(),
                expected_iss_hash.as_slice(),
            ],
        )?;
        tx.commit()?;
        self.initialized = true;
        self.trust_state = DaemonTrustState::Healthy;
        self.revocation_floor = rev_floor;
        self.issuance_floor = iss_floor;
        self.sync_external_floor()
    }

    /// Exit `RecoverySyncOnly` once recovered union meets required floors (or operator override).
    pub fn complete_recovery_sync(&mut self, allow_single_peer_override: bool) -> Result<()> {
        if self.trust_state != DaemonTrustState::RecoverySyncOnly {
            return Err(V2StoreError::TrustStateViolation(
                "not in recovery_sync_only state",
            ));
        }
        let rev_count = self.revocations.len() as u64;
        let iss_count = self.issuances.len() as u64;
        if !allow_single_peer_override
            && (rev_count < self.revocation_floor || iss_count < self.issuance_floor)
        {
            return Err(V2StoreError::TrustStateViolation(
                "recovered set counts are still below external floor",
            ));
        }
        let next_state = if self.standby_until_promoted {
            DaemonTrustState::RestoredHold
        } else {
            DaemonTrustState::Healthy
        };
        let rev_hash = self.revocations.set_hash();
        let iss_hash = self.issuances.set_hash();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, trust_state = ?1,
                 revocation_floor = ?2, issuance_floor = ?3,
                 revocation_set_hash = ?4, issuance_set_hash = ?5
             WHERE singleton = 1",
            params![
                trust_state_str(next_state),
                rev_count as i64,
                iss_count as i64,
                rev_hash.as_slice(),
                iss_hash.as_slice(),
            ],
        )?;
        tx.commit()?;
        self.initialized = true;
        self.trust_state = next_state;
        self.revocation_floor = rev_count;
        self.issuance_floor = iss_count;
        self.sync_external_floor()
    }

    /// Place the node into `RestoredHold` as standby (cannot issue until explicit `ca promote`).
    pub fn enter_restored_hold(&mut self) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta SET trust_state = 'restored_hold', standby_until_promoted = 1
             WHERE singleton = 1",
            [],
        )?;
        tx.commit()?;
        self.trust_state = DaemonTrustState::RestoredHold;
        self.standby_until_promoted = true;
        self.issuer_epochs.mark_restored_standby();
        Ok(())
    }

    /// Exit `RestoredHold` to `Healthy` while remaining standby (`can_issue() == false`).
    pub fn complete_restored_sync_to_standby(&mut self) -> Result<()> {
        if self.trust_state != DaemonTrustState::RestoredHold {
            return Err(V2StoreError::TrustStateViolation(
                "not in restored_hold state",
            ));
        }
        let rev_count = self.revocations.len() as u64;
        let iss_count = self.issuances.len() as u64;
        let rev_hash = self.revocations.set_hash();
        let iss_hash = self.issuances.set_hash();
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE daemon_meta
             SET initialized = 1, trust_state = 'healthy', standby_until_promoted = 1,
                 revocation_floor = ?1, issuance_floor = ?2,
                 revocation_set_hash = ?3, issuance_set_hash = ?4
             WHERE singleton = 1",
            params![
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
        self.issuer_epochs.mark_restored_standby();
        self.revocation_floor = rev_count;
        self.issuance_floor = iss_count;
        self.sync_external_floor()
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

    /// Explicitly promote the local node to active issuer, clearing standby hold iff Healthy and unconflicted.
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
        let cbor = encode(&cp.to_cbor_value())?;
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
        tx.commit()?;
        self.latest_checkpoint = Some(cp);
        self.latest_checkpoint_cbor = Some(cbor);
        self.sync_external_floor()
    }

    /// Verify and persist a `RevocationEntryV2`, advancing floor & external marker atomically.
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
        let new_floor = if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            self.revocation_floor
        } else {
            self.revocation_floor.max(next_set.len() as u64)
        };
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
        tx.execute(
            "UPDATE daemon_meta SET revocation_floor = ?1, revocation_set_hash = ?2 WHERE singleton = 1",
            params![new_floor as i64, new_hash.as_slice()],
        )?;
        tx.commit()?;
        self.revocations = next_set;
        self.revocation_floor = new_floor;
        self.sync_external_floor()?;
        Ok(outcome)
    }

    /// Verify and persist an `IssuanceEventV2`, advancing floor & external marker atomically.
    pub fn insert_issuance(&mut self, event: IssuanceEventV2) -> Result<bool> {
        let mut next_set = self.issuances.clone();
        if !next_set.insert_verified(event.clone(), &self.ca_pub, self.cluster_id)? {
            return Ok(false);
        }
        let digest = event.entry_digest()?;
        let cbor = event.encode()?;
        let new_hash = next_set.set_hash();
        let new_floor = if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            self.issuance_floor
        } else {
            self.issuance_floor.max(next_set.len() as u64)
        };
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
        tx.execute(
            "UPDATE daemon_meta SET issuance_floor = ?1, issuance_set_hash = ?2 WHERE singleton = 1",
            params![new_floor as i64, new_hash.as_slice()],
        )?;
        tx.commit()?;
        self.issuances = next_set;
        self.issuance_floor = new_floor;
        self.sync_external_floor()?;
        Ok(true)
    }

    /// Prune expired `scope = 3` revocation entries using authoritative `IssuanceEventV2.not_after`,
    /// updating both SQLite and the external trust floor so restarts do not flag legitimate pruning.
    pub fn prune_expired_revocations(&mut self, now_unix: u64) -> Result<usize> {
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
            "UPDATE daemon_meta SET revocation_floor = ?1, revocation_set_hash = ?2 WHERE singleton = 1",
            params![new_floor as i64, new_hash.as_slice()],
        )?;
        tx.commit()?;
        self.revocations = next_set;
        if self.trust_state != DaemonTrustState::RecoverySyncOnly {
            self.revocation_floor = new_floor;
        }
        self.sync_external_floor()?;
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
    // Persistent Replay Cache
    // -----------------------------------------------------------------------

    pub fn check_or_insert_replay(
        &mut self,
        sender_node: &NodeName,
        nonce: [u8; 16],
        purpose: u64,
        request_hash: [u8; 32],
        expires_at: u64,
    ) -> Result<ReplayCheckResult> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(Vec<u8>, Option<Vec<u8>>)> = tx
            .query_row(
                "SELECT request_hash, ack_cbor FROM replay_cache
                 WHERE sender_node = ?1 AND nonce = ?2",
                params![sender_node.as_str(), nonce.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((stored_hash_raw, ack_cbor)) = existing {
            let stored_hash = blob_to_fixed::<32>(stored_hash_raw, "bad replay request_hash")?;
            return Ok(if stored_hash == request_hash {
                ReplayCheckResult::Duplicate { ack_cbor }
            } else {
                ReplayCheckResult::HashMismatch
            });
        }
        tx.execute(
            "INSERT INTO replay_cache (sender_node, nonce, purpose, request_hash, expires_at, ack_cbor)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
            params![
                sender_node.as_str(),
                nonce.as_slice(),
                purpose as i64,
                request_hash.as_slice(),
                expires_at as i64,
            ],
        )?;
        tx.commit()?;
        Ok(ReplayCheckResult::New)
    }

    pub fn store_replay_ack(
        &mut self,
        sender_node: &NodeName,
        nonce: [u8; 16],
        ack_cbor: &[u8],
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE replay_cache SET ack_cbor = ?3 WHERE sender_node = ?1 AND nonce = ?2",
            params![sender_node.as_str(), nonce.as_slice(), ack_cbor],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn prune_replay_cache(&mut self, now_unix: u64) -> Result<usize> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "DELETE FROM replay_cache WHERE expires_at <= ?1",
            params![now_unix as i64],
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
        if req.ttl_secs == 0 || req.ttl_secs > MAX_CONSULTATION_TTL_SECS {
            return Err(V2StoreError::InvalidInput("ttl_secs out of bounds"));
        }
        let expires_at = req
            .now_unix
            .checked_add(req.ttl_secs)
            .ok_or(V2StoreError::InvalidInput("expires_at overflow"))?;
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
        tx.commit()?;
        Ok(RetryOutcome::Created {
            request_id: req.request_id.clone(),
            transfer_id: req.transfer_id,
            expires_at,
        })
    }

    /// Apply an inbound `DeliverV2` (`ask`, `reply`, or `receipt`) in a single transaction (§8.1).
    pub fn apply_inbound_deliver(
        &mut self,
        sender_node: &NodeName,
        target_node: &NodeName,
        deliver: &DeliverV2,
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

        // Step 2 & 3: Participant/mailbox verification, expiry, and state checks.
        match deliver.kind {
            DeliverKind::Ask => {
                if target_node != &local_node {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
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
            DeliverKind::Receipt => {
                if target_node != &local_node {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
                }
                let row: Option<(String, String, String, String)> = tx
                    .query_row(
                        "SELECT target_node, from_mailbox_id, to_mailbox_id, delivery_state
                         FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                        params![target_node.as_str(), deliver.request_id.as_str()],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let Some((orig_target, orig_from_mb, orig_to_mb, dstate_s)) = row else {
                    return Ok(DeliverApplyOutcome::NotFound);
                };
                if orig_target != sender_node.as_str()
                    || deliver.from_mailbox_id.as_str() != orig_to_mb
                    || deliver.to_mailbox_id.as_str() != orig_from_mb
                {
                    return Ok(DeliverApplyOutcome::UnauthorizedParticipant);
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

    // -----------------------------------------------------------------------
    // Two-Phase Certificate Renewal Persistence (§7.4)
    // -----------------------------------------------------------------------

    /// Atomically persist `IssuanceEventV2` and the renewal record BEFORE returning `RenewResponseV2`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_issuer_renewal(
        &mut self,
        node_name: &NodeName,
        old_cert_serial: CertSerial,
        old_cert_not_after: u64,
        renewal_id: [u8; 16],
        issuance_event: IssuanceEventV2,
        new_cert_sha256: [u8; 32],
        response_cbor: &[u8],
        now_unix: u64,
    ) -> Result<IssuerRenewalOutcome> {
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
        let new_iss_floor = if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            self.issuance_floor
        } else {
            self.issuance_floor.max(next_issuances.len() as u64)
        };

        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT renewal_id, new_cert_sha256, response_cbor FROM issuer_renewals
                 WHERE node_name = ?1 AND old_cert_serial = ?2",
                params![node_name.as_str(), old_cert_serial.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((rid_raw, cert_hash_raw, cached_resp)) = existing {
            let stored_rid = blob_to_fixed::<16>(rid_raw, "bad stored renewal_id")?;
            let stored_hash = blob_to_fixed::<32>(cert_hash_raw, "bad stored new_cert_sha256")?;
            if stored_rid == renewal_id && stored_hash == new_cert_sha256 {
                return Ok(IssuerRenewalOutcome::IdempotentRetry(cached_resp));
            }
            return Err(V2StoreError::RenewalConflict);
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
        tx.execute(
            "UPDATE daemon_meta SET issuance_floor = ?1, issuance_set_hash = ?2 WHERE singleton = 1",
            params![new_iss_floor as i64, new_iss_hash.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO issuer_renewals (
                node_name, old_cert_serial, renewal_id, new_cert_serial, new_cert_sha256,
                old_cert_not_after, state, issued_at, revoke_due_at, response_cbor
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'issued_pending', ?7, NULL, ?8)",
            params![
                node_name.as_str(),
                old_cert_serial.as_bytes().as_slice(),
                renewal_id.as_slice(),
                issuance_event.cert_serial.as_bytes().as_slice(),
                new_cert_sha256.as_slice(),
                old_cert_not_after as i64,
                now_unix as i64,
                response_cbor,
            ],
        )?;
        tx.commit()?;
        self.issuances = next_issuances;
        self.issuance_floor = new_iss_floor;
        self.sync_external_floor()?;
        Ok(IssuerRenewalOutcome::Issued)
    }

    /// Record `RenewCommitV2`, deriving `old_cert_serial` strictly from the issuer's persisted record.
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
        let row: Option<(Vec<u8>, String)> = tx
            .query_row(
                "SELECT old_cert_serial, state FROM issuer_renewals
                 WHERE node_name = ?1 AND renewal_id = ?2 AND new_cert_sha256 = ?3",
                params![
                    sender_node.as_str(),
                    renewal_id.as_slice(),
                    sender_cert_sha256.as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((old_serial_raw, state)) = row else {
            return Err(V2StoreError::InvalidInput(
                "matching renewal record not found for commit",
            ));
        };
        let old_serial = CertSerial::from_bytes(blob_to_fixed::<16>(
            old_serial_raw,
            "bad stored old_cert_serial",
        )?)?;
        if state == "issued_pending" {
            let due = now_unix.saturating_add(RENEWAL_COMMIT_REVOKE_DELAY_SECS) as i64;
            tx.execute(
                "UPDATE issuer_renewals
                 SET state = 'old_serial_revocation_scheduled', revoke_due_at = ?3
                 WHERE node_name = ?1 AND old_cert_serial = ?2",
                params![sender_node.as_str(), old_serial.as_bytes().as_slice(), due],
            )?;
        }
        tx.commit()?;
        Ok(old_serial)
    }

    pub fn due_renewal_revocations(&self, now_unix: u64) -> Result<Vec<PendingRenewalRevocation>> {
        let uncommitted_cutoff = now_unix.saturating_sub(RENEWAL_PENDING_TTL_SECS) as i64;
        let mut stmt = self.db.prepare(
            "SELECT node_name, old_cert_serial, old_cert_not_after, renewal_id, state, issued_at, revoke_due_at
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
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<i64>>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (node_s, serial_raw, not_after, rid_raw, state, issued_at, due) = row?;
            out.push(PendingRenewalRevocation {
                node_name: NodeName::parse(&node_s)
                    .map_err(|_| V2StoreError::Corrupt("bad renewal node_name"))?,
                old_cert_serial: CertSerial::from_bytes(blob_to_fixed::<16>(
                    serial_raw,
                    "bad renewal old_cert_serial",
                )?)?,
                old_cert_not_after: not_after as u64,
                renewal_id: blob_to_fixed::<16>(rid_raw, "bad renewal_id")?,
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
        revocation_entry: RevocationEntryV2,
    ) -> Result<()> {
        if revocation_entry.scope != un_agent_link_protocol::state::RevocationScope::Certificate
            || revocation_entry.cert_serial != Some(old_cert_serial)
        {
            return Err(V2StoreError::InvalidInput(
                "revocation entry must target old_cert_serial with scope = certificate",
            ));
        }
        let mut next_revs = self.revocations.clone();
        let digest = revocation_entry.entry_digest()?;
        let cbor = revocation_entry.encode()?;
        let _ =
            next_revs.insert_verified(revocation_entry.clone(), &self.ca_pub, self.cluster_id)?;
        let new_hash = next_revs.set_hash();
        let new_floor = if self.trust_state == DaemonTrustState::RecoverySyncOnly {
            self.revocation_floor
        } else {
            self.revocation_floor.max(next_revs.len() as u64)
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
                old_cert_serial.as_bytes().as_slice(),
                revocation_entry.cert_not_after as i64,
                cbor,
            ],
        )?;
        tx.execute(
            "UPDATE daemon_meta SET revocation_floor = ?1, revocation_set_hash = ?2 WHERE singleton = 1",
            params![new_floor as i64, new_hash.as_slice()],
        )?;
        tx.execute(
            "UPDATE issuer_renewals SET state = 'old_serial_revoked'
             WHERE node_name = ?1 AND old_cert_serial = ?2",
            params![node_name.as_str(), old_cert_serial.as_bytes().as_slice()],
        )?;
        tx.commit()?;
        self.revocations = next_revs;
        self.revocation_floor = new_floor;
        self.sync_external_floor()
    }

    pub fn save_node_renewal_state(
        &mut self,
        renewal_id: [u8; 16],
        requested_epoch: u64,
        stage: NodeRenewalStage,
        new_cert_sha256: Option<[u8; 32]>,
        now_unix: u64,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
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
    // Local MCP Read / Reply / Artifact Metadata Helpers
    // -----------------------------------------------------------------------

    /// List open, unexpired inbound consultations addressed to `to_mailbox_id` on `local_node`.
    pub fn list_inbox_for_mailbox(
        &self,
        to_mailbox_id: &MailboxId,
        now_unix: u64,
    ) -> Result<Vec<ConsultationRecord>> {
        let mut stmt = self.db.prepare(
            "SELECT asker_node, request_id, target_node, from_mailbox_id, to_mailbox_id,
                    ask_transfer_id, body_utf8, from_banner, state, delivery_state,
                    answer_utf8, answer_transfer_id, answered_at, expires_at, created_at
             FROM consultations
             WHERE target_node = ?1 AND to_mailbox_id = ?2
               AND state = 'open' AND expires_at > ?3
             ORDER BY created_at ASC, request_id ASC",
        )?;
        let rows = stmt.query_map(
            params![
                self.local_node.as_str(),
                to_mailbox_id.as_str(),
                now_unix as i64,
            ],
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
        )?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(ConsultationRecord {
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
        Ok(out)
    }

    /// Answer an open consultation addressed to `responder_mailbox_id` on `local_node`.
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
        let row: Option<(String, String, String, i64)> = tx
            .query_row(
                "SELECT target_node, to_mailbox_id, state, expires_at
                 FROM consultations WHERE asker_node = ?1 AND request_id = ?2",
                params![asker_node.as_str(), request_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((target, to_mb, state_s, exp)) = row else {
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
        tx.commit()?;
        self.get_consultation(asker_node, request_id)?
            .ok_or(V2StoreError::Corrupt(
                "missing consultation right after reply commit",
            ))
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
