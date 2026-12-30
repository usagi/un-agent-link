//! Protocol v2 Daemon runtime wiring `un-agent-link-protocol`, `un-agent-link-zenoh`,
//! `V2Store`, and `ArtifactJournal` across the four separated inbound queues
//! (`docs/protocol.md` §5.4–§8.5, `docs/zenoh-transport.md` §2–§4).

#![forbid(unsafe_code)]

use crate::v2::artifact_journal::{
    ArtifactJournalConfig, ArtifactStoreOutcome, DEFAULT_STALE_ARTIFACT_SECS,
    reconcile_artifacts_on_startup, reconcile_stale_artifacts_periodic,
    stage_and_commit_artifact_shared,
};
use crate::v2::store::{
    DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS, DEFAULT_RECORD_RETENTION_SECS, DeliverApplyOutcome,
    IssuerRenewalOutcome, PersistedReplayOutcome, ProgressApplyOutcome, PruneReport,
    ReplayCheckResult, V2Store, V2StoreError, VerifiedSyncEvidence,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedLeafCert, VerifiedRecipient, issue_leaf_cert,
    verify_leaf_cert,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, sha256};
use un_agent_link_protocol::envelope::{
    CachedOutcome, EnvelopeTarget, PayloadV2, RecipientHpkeKeys, ReplayCache, ReplayDecision,
    ReplayPermit, SealEnvelopeParams, SealedEnvelope, VerifyEnvelopeContext, open_verified,
    seal_envelope, sign_ack, verify_envelope,
};
use un_agent_link_protocol::error::VerifiedEnvelopeMeta;
use un_agent_link_protocol::identity::{ClusterId, MailboxId, NodeName, pubkey_sha256};
use un_agent_link_protocol::payloads::{
    DeliverKind, InfoMessageV2, InfoSnapshotV2, RenewResponseV2, SessionClaimV2, StateSyncBundleV2,
    StateSyncMessageV2, StateSyncReqV2,
};
use un_agent_link_protocol::state::{
    DaemonTrustState, IssuanceEventV2, IssuanceKind, RevocationEntryV2, RevocationInsertResult,
    RevocationScope, RevocationSet, generate_unique_serial,
};
use un_agent_link_protocol::{AckStatus, AckSubcode, HPKE_KEY_GRACE_SECS, ProtocolError, Purpose};
use un_agent_link_zenoh::{
    ArtifactSendRoute, InFlightByteBudget, InMemoryNode, InboundItem, IpcProbeResult,
    PostAuthSenderConfig, PostAuthSenderLimiter, SystemClock, TransportError,
    decide_artifact_transport,
};

const DEFAULT_REPLAY_PER_SENDER: usize = 512;
const DEFAULT_INFLIGHT_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_INFO_SNAPSHOT_TTL_SECS: u64 = 120;
const DEFAULT_RENEWED_LEAF_TTL_SECS: u64 = 90 * 86_400;
const MAX_STATE_SYNC_REV_PAGE: u64 = 64;
const MAX_STATE_SYNC_ISS_PAGE: u64 = 32;

/// Local node cryptographic identity and metadata held in memory by the v2 daemon.
pub struct DaemonIdentity {
    pub cluster_id: ClusterId,
    pub local_node: NodeName,
    pub ca_cert_der: Vec<u8>,
    pub ca_pub: [u8; 32],
    pub leaf_cert_der: Vec<u8>,
    pub ed25519_key: Ed25519Keypair,
    pub active_x25519: X25519Secret,
    /// Previous X25519 decryption key kept for `2_160 s` grace after rotation (§5.4).
    pub previous_x25519: Option<(X25519Secret, u64)>,
    pub ca_key: Option<Ed25519Keypair>,
    pub node_description: String,
    pub tags: Vec<String>,
    pub fixed_mailboxes: Vec<MailboxId>,
}

impl DaemonIdentity {
    pub fn hpke_keys(&self) -> RecipientHpkeKeys<'_> {
        RecipientHpkeKeys {
            active: &self.active_x25519,
            previous: self.previous_x25519.as_ref().map(|(k, until)| (k, *until)),
        }
    }

    /// Install a newly renewed identity, preserving the previous X25519 key for `2_160 s` grace.
    pub fn rotate_identity(
        &mut self,
        new_leaf_cert_der: Vec<u8>,
        new_ed25519_key: Ed25519Keypair,
        new_active_x25519: X25519Secret,
        now_unix: u64,
    ) {
        let prev = std::mem::replace(&mut self.active_x25519, new_active_x25519);
        self.previous_x25519 = Some((prev, now_unix.saturating_add(HPKE_KEY_GRACE_SECS)));
        self.leaf_cert_der = new_leaf_cert_der;
        self.ed25519_key = new_ed25519_key;
    }

    pub fn expire_previous_x25519(&mut self, now_unix: u64) {
        if let Some((_, until)) = &self.previous_x25519
            && now_unix > *until
        {
            self.previous_x25519 = None;
        }
    }
}

use crate::session_tags::SessionTags;
type Labels = BTreeMap<String, SessionTags>;
type LocalClaims = (Vec<SessionClaimV2>, Vec<SessionTags>);
#[derive(Debug, Clone)]
struct Advertisement {
    hash: [u8; 32],
    expires: u64,
    labels: Option<Labels>,
}

#[derive(Debug, Clone)]
pub struct PeerSnapshotRecord {
    pub leaf_cert_der: Vec<u8>,
    pub leaf_cert: VerifiedLeafCert,
    pub snapshot_generation: u64,
    pub snapshot_seq: u64,
    pub last_seen: u64,
    pub snapshot: Option<InfoSnapshotV2>,
    // Certificate and receipt time of the accepted snapshot, independent of later traffic.
    advertisement: Option<Advertisement>,
    snapshot_source: Option<([u8; 32], u64)>,
}

/// Verified peer directory enforcing monotonic `(snapshot_generation, snapshot_seq)`.
#[derive(Debug, Default)]
pub struct PeerDirectory {
    pending: BTreeMap<NodeName, PendingLabels>,
    peers: BTreeMap<NodeName, PeerSnapshotRecord>,
}

#[derive(Debug)]
struct PendingLabels {
    hash: [u8; 32],
    signer: [u8; 32],
    expires: u64,
    labels: Vec<SessionTags>,
}
impl PeerDirectory {
    // Verification runs concurrently. Keep at most one orphan per authenticated
    // sender, never expose it until the matching directory snapshot is trusted.
    fn apply_labels(&mut self, node: NodeName, extra: PendingLabels, now: u64) -> bool {
        self.pending.retain(|_, v| v.expires > now);
        if extra.expires <= now {
            return false;
        }
        if let Some(p) = self.peers.get_mut(&node)
            && let (Some(ad), Some(snap)) = (&mut p.advertisement, &p.snapshot)
            && ad.hash == extra.hash
        {
            if ad.labels.is_some()
                || ad.expires <= now
                || extra.labels.len() != snap.active_sessions.len()
                || p.snapshot_source.map(|x| x.0) != Some(extra.signer)
            {
                return false;
            }
            ad.expires = ad.expires.min(extra.expires);
            ad.labels = Some(
                snap.active_sessions
                    .iter()
                    .map(|c| c.mailbox_id.as_str().to_owned())
                    .zip(extra.labels)
                    .collect(),
            );
            return true;
        }
        if self.pending.len() < 64 || self.pending.contains_key(&node) {
            self.pending.insert(node, extra);
        }
        false
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, node: &NodeName) -> Option<&PeerSnapshotRecord> {
        self.peers.get(node)
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn peer_names(&self) -> Vec<NodeName> {
        self.peers.keys().cloned().collect()
    }

    pub fn observe_cert(
        &mut self,
        node: NodeName,
        leaf_cert_der: Vec<u8>,
        leaf_cert: VerifiedLeafCert,
        now_unix: u64,
    ) {
        match self.peers.get_mut(&node) {
            Some(existing) => {
                if leaf_cert.ext.cert_seq >= existing.leaf_cert.ext.cert_seq {
                    existing.leaf_cert_der = leaf_cert_der;
                    existing.leaf_cert = leaf_cert;
                }
                existing.last_seen = existing.last_seen.max(now_unix);
            }
            None => {
                self.peers.insert(
                    node,
                    PeerSnapshotRecord {
                        leaf_cert_der,
                        leaf_cert,
                        snapshot_generation: 0,
                        snapshot_seq: 0,
                        last_seen: now_unix,
                        snapshot: None,
                        snapshot_source: None,
                        advertisement: None,
                    },
                );
            }
        }
    }

    /// Observe a verified leaf certificate, replacing an existing higher-`cert_seq`
    /// certificate if that existing certificate has been revoked or expired.
    pub fn observe_cert_checked(
        &mut self,
        node: NodeName,
        leaf_cert_der: Vec<u8>,
        leaf_cert: VerifiedLeafCert,
        revocations: &RevocationSet,
        now_unix: u64,
    ) {
        match self.peers.get_mut(&node) {
            Some(existing) => {
                let existing_unusable = existing.leaf_cert.not_after <= now_unix
                    || revocations.is_revoked(
                        &node,
                        &existing.leaf_cert.ed25519_pubkey_sha256,
                        existing.leaf_cert.serial,
                    );
                if existing_unusable || leaf_cert.ext.cert_seq >= existing.leaf_cert.ext.cert_seq {
                    existing.leaf_cert_der = leaf_cert_der;
                    existing.leaf_cert = leaf_cert;
                }
                existing.last_seen = existing.last_seen.max(now_unix);
            }
            None => {
                self.peers.insert(
                    node,
                    PeerSnapshotRecord {
                        leaf_cert_der,
                        leaf_cert,
                        snapshot_generation: 0,
                        snapshot_seq: 0,
                        last_seen: now_unix,
                        snapshot: None,
                        snapshot_source: None,
                        advertisement: None,
                    },
                );
            }
        }
    }

    /// Update snapshot only if `(snapshot_generation, snapshot_seq)` strictly advances.
    /// Always preserves/updates the highest valid `cert_seq` independently of snapshot ordering.
    pub fn update_snapshot(
        &mut self,
        node: NodeName,
        leaf_cert_der: Vec<u8>,
        leaf_cert: VerifiedLeafCert,
        snapshot: InfoSnapshotV2,
        now_unix: u64,
    ) -> bool {
        let snapshot_source = Some((sha256(&leaf_cert_der), now_unix));
        let incoming_ord = (snapshot.snapshot_generation, snapshot.snapshot_seq);
        if let Some(existing) = self.peers.get_mut(&node) {
            let keep_new_cert = leaf_cert.ext.cert_seq >= existing.leaf_cert.ext.cert_seq;
            if existing.snapshot.is_some()
                && incoming_ord <= (existing.snapshot_generation, existing.snapshot_seq)
            {
                if keep_new_cert {
                    existing.leaf_cert_der = leaf_cert_der;
                    existing.leaf_cert = leaf_cert;
                }
                existing.last_seen = existing.last_seen.max(now_unix);
                return false;
            }
            if keep_new_cert {
                existing.leaf_cert_der = leaf_cert_der;
                existing.leaf_cert = leaf_cert;
            }
            let previous_generation = existing.snapshot_generation;
            existing.snapshot_generation = incoming_ord.0;
            existing.snapshot_seq = incoming_ord.1;
            existing.last_seen = now_unix;
            // A query reply may refresh trust, but cannot extend an advertisement.
            if snapshot.in_reply_to.is_none()
                || previous_generation != snapshot.snapshot_generation
                || existing.snapshot_source.map(|x| x.0) != snapshot_source.map(|x| x.0)
                || existing
                    .snapshot
                    .as_ref()
                    .is_none_or(|s| s.active_sessions != snapshot.active_sessions)
            {
                existing.advertisement = None;
            }
            existing.snapshot_source = snapshot_source;
            existing.snapshot = Some(snapshot);
            return true;
        }
        self.peers.insert(
            node,
            PeerSnapshotRecord {
                leaf_cert_der,
                leaf_cert,
                snapshot_generation: incoming_ord.0,
                snapshot_seq: incoming_ord.1,
                last_seen: now_unix,
                snapshot: Some(snapshot),
                snapshot_source,
                advertisement: None,
            },
        );
        true
    }

    /// Update snapshot independently from certificate observation, replacing a revoked or
    /// expired higher-`cert_seq` certificate with the newly verified incoming certificate.
    pub fn update_snapshot_checked(
        &mut self,
        node: NodeName,
        leaf_cert_der: Vec<u8>,
        leaf_cert: VerifiedLeafCert,
        snapshot: InfoSnapshotV2,
        revocations: &RevocationSet,
        now_unix: u64,
    ) -> bool {
        self.observe_cert_checked(
            node.clone(),
            leaf_cert_der.clone(),
            leaf_cert.clone(),
            revocations,
            now_unix,
        );
        let snapshot_source = Some((sha256(&leaf_cert_der), now_unix));
        let incoming_ord = (snapshot.snapshot_generation, snapshot.snapshot_seq);
        if let Some(existing) = self.peers.get_mut(&node) {
            if existing.snapshot.is_some()
                && incoming_ord <= (existing.snapshot_generation, existing.snapshot_seq)
            {
                return false;
            }
            let previous_generation = existing.snapshot_generation;
            existing.snapshot_generation = incoming_ord.0;
            existing.snapshot_seq = incoming_ord.1;
            existing.last_seen = now_unix;
            // A query reply may refresh trust, but cannot extend an advertisement.
            if snapshot.in_reply_to.is_none()
                || previous_generation != snapshot.snapshot_generation
                || existing.snapshot_source.map(|x| x.0) != snapshot_source.map(|x| x.0)
                || existing
                    .snapshot
                    .as_ref()
                    .is_none_or(|s| s.active_sessions != snapshot.active_sessions)
            {
                existing.advertisement = None;
            }
            existing.snapshot_source = snapshot_source;
            existing.snapshot = Some(snapshot);
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundAction {
    SilentDrop,
    ReplyBytes(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
pub struct StateSyncStepOutcome {
    pub inserted_revocations: usize,
    pub inserted_issuances: usize,
    pub rev_has_more: bool,
    pub iss_has_more: bool,
    pub next_rev_cursor: Option<[u8; 32]>,
    pub next_iss_cursor: Option<[u8; 32]>,
    pub hashes_match: bool,
    pub had_page_error: bool,
    pub cycle_converged: bool,
    pub peer_rev_set_hash: [u8; 32],
    pub peer_iss_set_hash: [u8; 32],
    pub cycle_id: u64,
    pub verified_sync: Option<VerifiedSyncEvidence>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MaintenanceReport {
    pub reconciled_artifacts: usize,
    pub reset_outbox: usize,
    pub reclaimed_outbox: usize,
    pub expired_consultations: usize,
    pub pruned_revocations: usize,
    pub pruned_replay: usize,
    pub pruned_records: PruneReport,
    pub renewal_revocations_applied: usize,
    pub renewal_revocations_failed: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Default, Clone)]
struct SyncCycleProgress {
    cycle_id: u64,
    last_req_nonce: Option<[u8; 16]>,
    rev_started_at_none: bool,
    iss_started_at_none: bool,
    resumed_from_persisted: bool,
    rev_scanned: bool,
    iss_scanned: bool,
    expected_rev_cursor: Option<[u8; 32]>,
    expected_iss_cursor: Option<[u8; 32]>,
    total_inserted_rev: usize,
    total_inserted_iss: usize,
    observed_issuer_epoch: bool,
    observed_cert_epoch: bool,
    had_error: bool,
}

struct ReplayPermitGuard<'a> {
    cache: &'a Mutex<ReplayCache>,
    permit: Option<ReplayPermit>,
}

impl<'a> ReplayPermitGuard<'a> {
    fn new(cache: &'a Mutex<ReplayCache>, permit: ReplayPermit) -> Self {
        Self {
            cache,
            permit: Some(permit),
        }
    }

    fn as_ref(&self) -> &ReplayPermit {
        self.permit.as_ref().expect("replay permit active")
    }

    fn finish(mut self, outcome: CachedOutcome) {
        if let Some(permit) = self.permit.take() {
            self.cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .finish(permit, outcome);
        }
    }
}

impl Drop for ReplayPermitGuard<'_> {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            self.cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cancel(permit);
        }
    }
}

pub type SseNotifier = Arc<dyn Fn(&str, &str) + Send + Sync>;
pub type IssuerReadinessCheck = Arc<dyn Fn(&V2Store, u64) -> bool + Send + Sync>;

/// Fine-grained concurrent v2 daemon runtime.
///
/// The 4 inbound worker queues share `Arc<V2DaemonRuntime>` without one global outer mutex:
/// pre-auth signature verification runs lock-free, `PostAuthSenderLimiter` is acquired before
/// HPKE/zstd decryption, and heavy SQLite / artifact I/O runs inside `spawn_blocking`.
pub struct V2DaemonRuntime {
    pub(super) hints: Mutex<Option<tokio::sync::mpsc::Sender<super::live_progress::Hint>>>,
    pub store: Arc<Mutex<V2Store>>,
    pub identity: Arc<RwLock<DaemonIdentity>>,
    pub artifact_cfg: ArtifactJournalConfig,
    replay_capacity_rejections: AtomicU64,
    pub replay_cache: Arc<Mutex<ReplayCache>>,
    pub sender_limiter: Arc<PostAuthSenderLimiter>,
    pub byte_budget: Arc<InFlightByteBudget>,
    pub peers: Arc<RwLock<PeerDirectory>>,
    pub local_mailboxes: Arc<RwLock<BTreeSet<String>>>,
    pub(super) delivery_issues:
        Mutex<std::collections::VecDeque<super::cli_contract::DeliveryAttempt>>,
    pub(crate) ipc_sessions: RwLock<LocalClaims>,
    pub(crate) standby: RwLock<Vec<(MailboxId, String, u64)>>,
    pub(super) mcp: RwLock<std::sync::Weak<super::mcp_http::SharedState>>,
    pub(crate) info_changed: Arc<tokio::sync::Notify>,
    sync_cycles: Mutex<BTreeMap<NodeName, SyncCycleProgress>>,
    next_sync_cycle_id: AtomicU64,
    snapshot_seq: AtomicU64,
    sse_notifier: RwLock<Option<SseNotifier>>,
    issuer_readiness_check: RwLock<Option<IssuerReadinessCheck>>,
}

impl V2DaemonRuntime {
    /// Authenticated inbound queries refused because the replay cache was full.
    pub fn replay_capacity_rejections(&self) -> u64 {
        self.replay_capacity_rejections.load(Ordering::Relaxed)
    }

    pub fn new(
        store: V2Store,
        identity: DaemonIdentity,
        artifact_cfg: ArtifactJournalConfig,
    ) -> Self {
        Self::with_shared_store(Arc::new(Mutex::new(store)), identity, artifact_cfg)
    }

    pub fn with_shared_store(
        store: Arc<Mutex<V2Store>>,
        identity: DaemonIdentity,
        artifact_cfg: ArtifactJournalConfig,
    ) -> Self {
        let mut mailboxes = BTreeSet::new();
        for mb in &identity.fixed_mailboxes {
            mailboxes.insert(mb.as_str().to_owned());
        }
        let clock = Arc::new(SystemClock::new());
        let sender_limiter = PostAuthSenderLimiter::new(PostAuthSenderConfig::default(), clock)
            .expect("default PostAuthSenderConfig is valid");
        let byte_budget = InFlightByteBudget::new(DEFAULT_INFLIGHT_BUDGET_BYTES)
            .expect("default InFlightByteBudget is valid");
        Self {
            store,
            identity: Arc::new(RwLock::new(identity)),
            artifact_cfg,
            replay_capacity_rejections: AtomicU64::new(0),
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(DEFAULT_REPLAY_PER_SENDER))),
            sender_limiter: Arc::new(sender_limiter),
            byte_budget: Arc::new(byte_budget),
            peers: Arc::new(RwLock::new(PeerDirectory::new())),
            local_mailboxes: Arc::new(RwLock::new(mailboxes)),
            delivery_issues: Mutex::default(),
            hints: Mutex::default(),
            ipc_sessions: RwLock::default(),
            standby: RwLock::default(),
            mcp: RwLock::default(),
            info_changed: Arc::new(tokio::sync::Notify::new()),
            sync_cycles: Mutex::new(BTreeMap::new()),
            next_sync_cycle_id: AtomicU64::new(0),
            snapshot_seq: AtomicU64::new(0),
            sse_notifier: RwLock::new(None),
            issuer_readiness_check: RwLock::new(None),
        }
    }

    pub fn set_issuer_readiness_check(&self, check: IssuerReadinessCheck) {
        *self
            .issuer_readiness_check
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(check);
    }

    fn live_mcp(&self) -> Option<Arc<super::mcp_http::SharedState>> {
        self.mcp.read().unwrap_or_else(|e| e.into_inner()).upgrade()
    }

    /// Run crash-recovery and startup hygiene tasks independently (artifact reconcile,
    /// outbox recovery, replay cache, expired record pruning, and overdue renewal revocations).
    pub fn run_startup_maintenance(&self, now_unix: u64) -> MaintenanceReport {
        let mut report = MaintenanceReport::default();
        {
            let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            match reconcile_artifacts_on_startup(&mut s, &self.artifact_cfg) {
                Ok(r) => report.reconciled_artifacts = r.promoted_committed,
                Err(e) => report.errors.push(format!("reconcile_artifacts: {e}")),
            }
            match s.reset_in_flight_outbox_on_startup(now_unix) {
                Ok(n) => report.reset_outbox = n,
                Err(e) => report.errors.push(format!("reset_outbox: {e}")),
            }
            match s.prune_replay_cache(now_unix) {
                Ok(n) => report.pruned_replay = n,
                Err(e) => report.errors.push(format!("prune_replay: {e}")),
            }
            match s.prune_expired_records(
                &self.artifact_cfg,
                now_unix,
                DEFAULT_RECORD_RETENTION_SECS,
            ) {
                Ok(r) => report.pruned_records = r,
                Err(e) => report.errors.push(format!("prune_records: {e}")),
            }
        }
        let (applied, failed, errs) = self.process_due_renewal_revocations_detailed(now_unix);
        report.renewal_revocations_applied = applied;
        report.renewal_revocations_failed = failed;
        report.errors.extend(errs);
        report
    }

    /// Run periodic background maintenance independently (HPKE key expiry, consultation expiry,
    /// revocation pruning, replay cache, retention pruning, and overdue renewal revocations).
    pub fn run_periodic_maintenance(&self, now_unix: u64) -> MaintenanceReport {
        self.run_periodic_maintenance_with_lease(now_unix, DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS)
    }

    /// Run periodic maintenance with a caller-configured outbox in-flight lease timeout.
    pub fn run_periodic_maintenance_with_lease(
        &self,
        now_unix: u64,
        in_flight_lease_secs: u64,
    ) -> MaintenanceReport {
        let mut report = MaintenanceReport::default();
        self.identity
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .expire_previous_x25519(now_unix);
        {
            let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            match reconcile_stale_artifacts_periodic(
                &mut s,
                &self.artifact_cfg,
                now_unix,
                DEFAULT_STALE_ARTIFACT_SECS,
            ) {
                Ok(r) => report.reconciled_artifacts = r.promoted_committed,
                Err(e) => report
                    .errors
                    .push(format!("reconcile_stale_artifacts: {e}")),
            }
            match s.reclaim_stale_in_flight_outbox(in_flight_lease_secs.max(1), now_unix) {
                Ok(n) => report.reclaimed_outbox = n,
                Err(e) => report.errors.push(format!("reclaim_outbox: {e}")),
            }
            match s.expire_consultations(now_unix) {
                Ok(n) => report.expired_consultations = n,
                Err(e) => report.errors.push(format!("expire_consultations: {e}")),
            }
            let reconcile_ok = match s.reconcile_committed_issuer_renewals() {
                Ok(_) => true,
                Err(e) => {
                    report
                        .errors
                        .push(format!("reconcile_committed_issuer_renewals: {e}"));
                    false
                }
            };
            if reconcile_ok && s.trust_state() != DaemonTrustState::RecoverySyncOnly {
                match s.prune_expired_revocations(now_unix) {
                    Ok(n) => report.pruned_revocations = n,
                    Err(e) => report.errors.push(format!("prune_revocations: {e}")),
                }
            }
            match s.prune_replay_cache(now_unix) {
                Ok(n) => report.pruned_replay = n,
                Err(e) => report.errors.push(format!("prune_replay: {e}")),
            }
            match s.prune_expired_records(
                &self.artifact_cfg,
                now_unix,
                DEFAULT_RECORD_RETENTION_SECS,
            ) {
                Ok(r) => report.pruned_records = r,
                Err(e) => report.errors.push(format!("prune_records: {e}")),
            }
        }
        let (applied, failed, errs) = self.process_due_renewal_revocations_detailed(now_unix);
        report.renewal_revocations_applied = applied;
        report.renewal_revocations_failed = failed;
        report.errors.extend(errs);
        report
    }

    pub fn set_sse_notifier(&self, notifier: SseNotifier) {
        *self.sse_notifier.write().unwrap_or_else(|e| e.into_inner()) = Some(notifier);
    }

    pub(crate) fn notify_delivery(
        &self,
        to: &MailboxId,
        kind: DeliverKind,
        request: &un_agent_link_protocol::identity::RequestId,
        sender: &NodeName,
    ) {
        // A registered IPC seat is private to its own adapter. Never turn
        // offline intake into an agent-wide HTTP notification.
        if self
            .standby
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(id, _, _)| id == to)
        {
            return;
        }
        let Some(notify) = self
            .sse_notifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return;
        };
        let agent = to
            .as_str()
            .strip_prefix('~')
            .and_then(|r| r.split('/').next())
            .unwrap_or(to.as_str());
        let kind = match kind {
            DeliverKind::Ask => "ask",
            DeliverKind::Reply => "reply",
            DeliverKind::Receipt | DeliverKind::Extend | DeliverKind::Cancel => return,
        };
        let msg = serde_json::json!({
            "event": kind,
            "request_id":request.as_str(),
            "sender_node":sender.as_str(),
            "trust":"untrusted_peer",
        })
        .to_string();
        notify(agent, &msg);
    }

    pub(crate) fn ipc_claims(&self, now: u64) -> Vec<SessionClaimV2> {
        self.labeled_ipc(now).into_iter().map(|(c, _)| c).collect()
    }
    pub(crate) fn labeled_ipc(&self, now: u64) -> Vec<(SessionClaimV2, SessionTags)> {
        let g = self.ipc_sessions.read().unwrap_or_else(|e| e.into_inner());
        g.0.iter()
            .zip(&g.1)
            .filter(|(c, _)| c.expires_at > now)
            .map(|(c, t)| (c.clone(), t.clone()))
            .collect()
    }

    pub(crate) fn with_mailboxes<T>(
        &self,
        now: u64,
        apply: impl FnOnce(&mut V2Store, &BTreeSet<String>) -> T,
    ) -> T {
        let mut fixed = self
            .local_mailboxes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        fixed.extend(
            self.ipc_claims(now)
                .into_iter()
                .map(|c| c.mailbox_id.as_str().to_owned()),
        );
        let standby = self.standby.read().unwrap_or_else(|e| e.into_inner());
        fixed.extend(standby.iter().map(|(m, _, _)| m.as_str().to_owned()));
        if let Some(mcp) = self.live_mcp() {
            mcp.with_live_mailboxes(fixed, now, apply)
        } else {
            apply(
                &mut self.store.lock().unwrap_or_else(|e| e.into_inner()),
                &fixed,
            )
        }
    }

    pub fn allowed_local_mailboxes(&self) -> BTreeSet<String> {
        self.with_mailboxes(0, |_, set| set.clone())
    }

    /// List leases without holding the directory lock during certificate validation.
    pub fn remote_sessions(&self, now: u64) -> Vec<(NodeName, SessionClaimV2)> {
        self.verified_snapshots(now)
            .into_iter()
            .flat_map(|(n, s, _)| s.active_sessions.into_iter().map(move |c| (n.clone(), c)))
            .collect()
    }

    /// Summarize missing evidence without returning stale addresses or metadata.
    pub(crate) fn directory_gaps(&self, now: u64, target: Option<(&str, &str)>) -> (usize, usize) {
        let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
        let mut expired = 0;
        let mut recheck = 0;
        for (node, peer) in &peers.peers {
            if target.is_some_and(|(n, _)| n != node.as_str()) {
                continue;
            }
            let (Some(snap), Some((source, received))) = (&peer.snapshot, peer.snapshot_source)
            else {
                continue;
            };
            let deadline = snap
                .snapshot_expires_at
                .min(received.saturating_add(DEFAULT_INFO_SNAPSHOT_TTL_SECS));
            let changed = source != sha256(&peer.leaf_cert_der);
            for c in &snap.active_sessions {
                if target.is_some_and(|(_, m)| c.mailbox_id.as_str() != m) {
                    continue;
                }
                if now >= deadline.min(c.expires_at).min(peer.leaf_cert.not_after) {
                    expired += 1;
                } else if changed {
                    recheck += 1;
                }
            }
        }
        (expired, recheck)
    }

    pub(crate) fn supports_durable(&self, target: &NodeName, now: u64) -> bool {
        self.verified_snapshots(now)
            .iter()
            .any(|(node, snapshot, _)| node == target && snapshot.durable_requests)
    }

    pub(crate) fn verified_snapshots(&self, now: u64) -> Vec<(NodeName, InfoSnapshotV2, Labels)> {
        let candidates: Vec<_> = {
            let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
            peers
                .peers
                .iter()
                .filter_map(|(node, p)| {
                    let snap = p.snapshot.as_ref()?;
                    let (signer, received) = p.snapshot_source?;
                    let deadline = snap
                        .snapshot_expires_at
                        .min(received.saturating_add(DEFAULT_INFO_SNAPSHOT_TTL_SECS));
                    if deadline <= now || signer != sha256(&p.leaf_cert_der) {
                        return None;
                    }
                    Some((
                        node.clone(),
                        p.leaf_cert_der.clone(),
                        deadline,
                        snap.clone(),
                        p.advertisement
                            .as_ref()
                            .filter(|a| a.expires > now)
                            .and_then(|a| a.labels.clone())
                            .unwrap_or_default(),
                    ))
                })
                .collect()
        };
        if candidates.is_empty() {
            return vec![];
        }
        let ca = self
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .ca_cert_der
            .clone();
        let (local, revocations, issuances) = {
            let store = self.store.lock().unwrap_or_else(|e| e.into_inner());
            if !store.trust_state().allows_outbound(Purpose::Deliver) {
                return vec![];
            }
            (
                store.local_node().clone(),
                store.revocations().clone(),
                store.issuances().clone(),
            )
        };
        let mut out = Vec::new();
        for (node, der, deadline, mut snap, mut labels) in candidates {
            if node == local {
                continue;
            }
            let Ok(recipient) =
                VerifiedRecipient::select(&ca, &der, &node, &revocations, &issuances, now)
            else {
                continue;
            };
            let mut seen = BTreeSet::new();
            let mut duplicates = BTreeSet::new();
            let claims = std::mem::take(&mut snap.active_sessions);
            for c in &claims {
                if !seen.insert(c.mailbox_id.clone()) {
                    duplicates.insert(c.mailbox_id.clone());
                }
            }
            for mut claim in claims {
                claim.expires_at = claim
                    .expires_at
                    .min(deadline)
                    .min(recipient.cert().not_after);
                if claim.expires_at > now
                    && claim.mailbox_id.is_leased()
                    && !duplicates.contains(&claim.mailbox_id)
                {
                    snap.active_sessions.push(claim);
                }
            }
            labels.retain(|mb, _| {
                snap.active_sessions
                    .iter()
                    .any(|c| c.mailbox_id.as_str() == mb)
            });
            out.push((node, snap, labels));
        }
        out
    }

    /// Select a verified recipient certificate from `PeerDirectory` eligible for HPKE encryption.
    pub fn verified_recipient(
        &self,
        target: &NodeName,
        now_unix: u64,
    ) -> Result<VerifiedRecipient, V2StoreError> {
        let leaf_cert_der = {
            let peers = self.peers.read().unwrap_or_else(|e| e.into_inner());
            peers
                .get(target)
                .ok_or(V2StoreError::InvalidInput("unknown peer certificate"))?
                .leaf_cert_der
                .clone()
        };
        let ca_cert_der = {
            let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
            id.ca_cert_der.clone()
        };
        let (revocations, issuances) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            (s.revocations().clone(), s.issuances().clone())
        };
        Ok(VerifiedRecipient::select(
            &ca_cert_der,
            &leaf_cert_der,
            target,
            &revocations,
            &issuances,
            now_unix,
        )?)
    }

    pub fn decide_artifact_send_route(
        probe: &IpcProbeResult,
        allow_standalone: bool,
        explicit_target: Option<&str>,
    ) -> Result<ArtifactSendRoute, TransportError> {
        decide_artifact_transport(probe, allow_standalone, explicit_target)
    }

    fn build_local_snapshot(
        &self,
        in_reply_to: Option<[u8; 16]>,
        now_unix: u64,
    ) -> (InfoSnapshotV2, Vec<Vec<String>>) {
        let seq = self.snapshot_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let (node_description, tags, fixed_mailboxes) = {
            let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
            (
                id.node_description.clone(),
                id.tags.clone(),
                id.fixed_mailboxes.clone(),
            )
        };
        let (
            snapshot_generation,
            rev_count,
            rev_hash,
            iss_count,
            iss_hash,
            issuer_epoch,
            cert_epoch,
        ) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            (
                s.snapshot_generation(),
                s.revocations().len() as u64,
                s.revocations().set_hash(),
                s.issuances().len() as u64,
                s.issuances().set_hash(),
                s.issuer_epochs().current_active().ok().flatten().cloned(),
                s.latest_cert_epoch().cloned(),
            )
        };
        let (active_sessions, labels) = if self.allows_outbound(Purpose::Deliver) {
            self.live_mcp()
                .map(|mcp| mcp.labeled_claims(now_unix))
                .unwrap_or_default()
                .into_iter()
                .chain(self.labeled_ipc(now_unix))
                .take(64)
                .map(|(c, t)| (c, t.0))
                .unzip()
        } else {
            Default::default()
        };
        (
            InfoSnapshotV2 {
                durable_requests: true,
                standby: if self.allows_outbound(Purpose::Deliver) {
                    self.standby
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                } else {
                    vec![]
                },
                snapshot_generation,
                snapshot_seq: seq,
                snapshot_expires_at: now_unix.saturating_add(DEFAULT_INFO_SNAPSHOT_TTL_SECS),
                node_description,
                tags,
                fixed_mailboxes,
                active_sessions,
                revocation_entry_count: rev_count,
                revocation_set_hash: rev_hash,
                issuance_event_count: iss_count,
                issuance_set_hash: iss_hash,
                issuer_epoch,
                cert_epoch,
                in_reply_to,
            },
            labels,
        )
    }

    pub fn allows_outbound(&self, purpose: Purpose) -> bool {
        self.store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trust_state()
            .allows_outbound(purpose)
    }

    fn check_outbound_trust(&self, purpose: Purpose) -> Result<(), V2StoreError> {
        let state = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trust_state();
        if !state.allows_outbound(purpose) {
            return Err(V2StoreError::TrustStateViolation(
                "outbound purpose disallowed in current trust state",
            ));
        }
        Ok(())
    }

    pub fn build_info_snapshot_put(&self, now_unix: u64) -> Result<Vec<u8>, V2StoreError> {
        self.check_outbound_trust(Purpose::Info)?;
        let (snap, _) = self.build_local_snapshot(None, now_unix);
        self.seal_info_put(InfoMessageV2::Snapshot(Box::new(snap)), now_unix)
    }
    pub fn build_directory_puts(
        &self,
        now: u64,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), V2StoreError> {
        self.check_outbound_trust(Purpose::Info)?;
        let (snap, labels) = self.build_local_snapshot(None, now);
        let base = self.seal_info_put(InfoMessageV2::Snapshot(Box::new(snap)), now)?;
        let extra = if labels.is_empty() || std::env::var_os("UAL_DISABLE_SESSION_TAGS").is_some() {
            None
        } else {
            self.seal_info_put(
                InfoMessageV2::SessionLabels {
                    snapshot_hash: sha256(&base),
                    labels,
                },
                now,
            )
            .ok()
        };
        Ok((base, extra))
    }
    fn seal_info_put(&self, msg: InfoMessageV2, now_unix: u64) -> Result<Vec<u8>, V2StoreError> {
        let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
        let sealed = seal_envelope(SealEnvelopeParams {
            cluster_id: id.cluster_id,
            sender_node: &id.local_node,
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Broadcast,
            allow_artifact_compression: false,
            issued_at: now_unix,
            ttl_secs: DEFAULT_INFO_SNAPSHOT_TTL_SECS,
            nonce: None,
            payload: &PayloadV2::Info(Box::new(msg)),
        })?;
        Ok(sealed.encoded)
    }

    pub fn build_info_query(
        &self,
        target: Option<&NodeName>,
        now_unix: u64,
    ) -> Result<SealedEnvelope, V2StoreError> {
        self.check_outbound_trust(Purpose::Info)?;
        let env_target = match target {
            Some(n) => EnvelopeTarget::UnencryptedNode(n),
            None => EnvelopeTarget::Broadcast,
        };
        let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
        Ok(seal_envelope(SealEnvelopeParams {
            cluster_id: id.cluster_id,
            sender_node: &id.local_node,
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: env_target,
            allow_artifact_compression: false,
            issued_at: now_unix,
            ttl_secs: Purpose::Info.default_ttl_secs(),
            nonce: None,
            payload: &PayloadV2::Info(Box::new(InfoMessageV2::Query)),
        })?)
    }

    pub fn build_state_sync_request(
        &self,
        target: &NodeName,
        rev_after_digest: Option<[u8; 32]>,
        iss_after_digest: Option<[u8; 32]>,
        now_unix: u64,
    ) -> Result<SealedEnvelope, V2StoreError> {
        let (rev_hash, iss_hash) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            (s.revocations().set_hash(), s.issuances().set_hash())
        };
        let req = StateSyncReqV2 {
            rev_after_digest,
            rev_max_entries: MAX_STATE_SYNC_REV_PAGE,
            requester_rev_set_hash: rev_hash,
            iss_after_digest,
            iss_max_entries: MAX_STATE_SYNC_ISS_PAGE,
            requester_iss_set_hash: iss_hash,
        };
        let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
        Ok(seal_envelope(SealEnvelopeParams {
            cluster_id: id.cluster_id,
            sender_node: &id.local_node,
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(target),
            allow_artifact_compression: false,
            issued_at: now_unix,
            ttl_secs: Purpose::StateSync.default_ttl_secs(),
            nonce: None,
            payload: &PayloadV2::StateSync(Box::new(StateSyncMessageV2::Request(req))),
        })?)
    }

    fn verify_snapshot(
        &self,
        expected_purpose: Purpose,
        raw: &[u8],
        now_unix: u64,
    ) -> Result<un_agent_link_protocol::VerifiedEnvelope, un_agent_link_protocol::PreAuthError>
    {
        let (cluster_id, local_node, ca_cert_der) = {
            let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
            (id.cluster_id, id.local_node.clone(), id.ca_cert_der.clone())
        };
        let (trust_state, revocations, issuances) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            (
                s.trust_state(),
                s.revocations().clone(),
                s.issuances().clone(),
            )
        };
        let ctx = VerifyEnvelopeContext {
            expected_purpose,
            expected_cluster: cluster_id,
            local_node: &local_node,
            ca_cert_der: &ca_cert_der,
            revocations: &revocations,
            issuances: &issuances,
            trust_state,
            now_unix,
        };
        verify_envelope(raw, &ctx)
    }

    /// Process an inbound `InfoSnapshotV2` publication (never elicits a reply).
    pub fn handle_inbound_info_put(&self, raw: &[u8], now_unix: u64) -> bool {
        self.apply_info_envelope(raw, None, None, now_unix)
    }

    /// Process a reply to a `Purpose::Info` query, verifying `in_reply_to == expected_nonce`
    /// and optional expected sender identity before updating `PeerDirectory`.
    pub fn apply_info_query_reply(
        &self,
        raw: &[u8],
        expected_sender: Option<&NodeName>,
        expected_nonce: [u8; 16],
        now_unix: u64,
    ) -> bool {
        self.apply_info_envelope(raw, expected_sender, Some(expected_nonce), now_unix)
    }

    fn apply_info_envelope(
        &self,
        raw: &[u8],
        expected_sender: Option<&NodeName>,
        expected_reply_nonce: Option<[u8; 16]>,
        now_unix: u64,
    ) -> bool {
        let Some(_budget) = self.byte_budget.try_acquire(raw.len()) else {
            return false;
        };
        let Ok(verified) = self.verify_snapshot(Purpose::Info, raw, now_unix) else {
            return false;
        };
        if let Some(exp) = expected_sender
            && &verified.envelope().sender_node != exp
        {
            return false;
        }
        let sender = verified.envelope().sender_node.clone();
        let Some(_sender_permit) = self.sender_limiter.try_acquire_sender(&sender) else {
            return false;
        };
        let permit = {
            let mut rc = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
            match rc.begin_verified(&verified, now_unix) {
                Ok(ReplayDecision::Proceed(p)) => p,
                _ => return false,
            }
        };
        let opened = match open_verified(verified, &permit, None, now_unix) {
            Ok(o) => o,
            Err(_) => {
                self.replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cancel(permit);
                return false;
            }
        };
        let ok = match opened.payload {
            PayloadV2::Info(info) => match *info {
                InfoMessageV2::Snapshot(snap)
                    if match expected_reply_nonce {
                        Some(nonce) => snap.validate_for_reply(nonce).is_ok(),
                        None => snap.validate_for_put().is_ok(),
                    } =>
                {
                    let sender_cert_sha = sha256(&opened.envelope.sender_cert_der);
                    let revocations_snap = {
                        let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
                        let _ = s.confirm_enrollment_by_cert_sha256(sender_cert_sha, now_unix);
                        s.issuances_mut().observe_leaf(&opened.sender_cert);
                        if let Some(ie) = snap.issuer_epoch.clone() {
                            let _ = s.insert_issuer_epoch(ie);
                        }
                        if let Some(ce) = snap.cert_epoch.clone() {
                            let _ = s.insert_cert_epoch(ce);
                        }
                        s.revocations().clone()
                    };
                    let mut peers = self.peers.write().unwrap_or_else(|e| e.into_inner());
                    let accepted = peers.update_snapshot_checked(
                        sender.clone(),
                        opened.envelope.sender_cert_der,
                        opened.sender_cert,
                        *snap,
                        &revocations_snap,
                        now_unix,
                    );
                    if accepted
                        && expected_reply_nonce.is_none()
                        && let Some(p) = peers.peers.get_mut(&sender)
                    {
                        p.advertisement = Some(Advertisement {
                            hash: sha256(raw),
                            expires: opened
                                .envelope
                                .expires_at
                                .min(now_unix.saturating_add(DEFAULT_INFO_SNAPSHOT_TTL_SECS)),
                            labels: None,
                        });
                        if let Some(extra) = peers.pending.remove(&sender) {
                            peers.apply_labels(sender, extra, now_unix);
                        }
                    }
                    accepted
                }
                InfoMessageV2::SessionLabels {
                    snapshot_hash,
                    labels,
                } if expected_reply_nonce.is_none()
                    && std::env::var_os("UAL_DISABLE_SESSION_TAGS").is_none() =>
                {
                    labels
                        .into_iter()
                        .map(SessionTags::try_from)
                        .collect::<Result<Vec<_>, _>>()
                        .is_ok_and(|labels| {
                            let extra = PendingLabels {
                                hash: snapshot_hash,
                                signer: sha256(&opened.envelope.sender_cert_der),
                                expires: opened
                                    .envelope
                                    .expires_at
                                    .min(now_unix.saturating_add(DEFAULT_INFO_SNAPSHOT_TTL_SECS)),
                                labels,
                            };
                            self.peers
                                .write()
                                .unwrap_or_else(|e| e.into_inner())
                                .apply_labels(sender, extra, now_unix)
                        })
                }
                _ => false,
            },
            _ => false,
        };
        self.replay_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish(
                permit,
                CachedOutcome {
                    status: AckStatus::Ok,
                    subcode: AckSubcode::None,
                    detail_cbor: Vec::new(),
                },
            );
        ok
    }

    /// Apply a `StateSyncBundleV2` reply returned to our own outbound `state_sync` request.
    /// Verifies responder identity against `expected_peer` and marks verified sync complete
    /// once both hashes converge with no remaining pages.
    /// Discard in-memory `StateSync` cycle tracking for `peer` (e.g. non-converged terminal scan).
    pub fn clear_sync_cycle(&self, peer: &NodeName) {
        self.sync_cycles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer);
    }

    pub fn apply_state_sync_reply(
        &self,
        raw_reply: &[u8],
        expected_peer: &NodeName,
        sent_req: &StateSyncReqV2,
        expected_nonce: [u8; 16],
        now_unix: u64,
    ) -> Result<StateSyncStepOutcome, V2StoreError> {
        let (cluster_id, local_node, ca_cert_der, ca_pub) = {
            let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
            (
                id.cluster_id,
                id.local_node.clone(),
                id.ca_cert_der.clone(),
                id.ca_pub,
            )
        };
        let (trust_state, revocations, issuances) = {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            (
                s.trust_state(),
                s.revocations().clone(),
                s.issuances().clone(),
            )
        };
        if !trust_state.allows_inbound_state_sync(true) {
            return Err(V2StoreError::TrustStateViolation(
                "state_sync reply disallowed in current trust state",
            ));
        }
        let ctx = VerifyEnvelopeContext {
            expected_purpose: Purpose::StateSync,
            expected_cluster: cluster_id,
            local_node: &local_node,
            ca_cert_der: &ca_cert_der,
            revocations: &revocations,
            issuances: &issuances,
            trust_state,
            now_unix,
        };
        let verified = verify_envelope(raw_reply, &ctx).map_err(|e| V2StoreError::Protocol(e.0))?;
        if &verified.envelope().sender_node != expected_peer {
            return Err(V2StoreError::InvalidInput(
                "state_sync reply sender does not match expected peer",
            ));
        }
        let permit = {
            let mut rc = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
            match rc.begin_verified(&verified, now_unix) {
                Ok(ReplayDecision::Proceed(p)) => p,
                Ok(ReplayDecision::Duplicate(_)) => {
                    return Err(V2StoreError::InvalidInput("duplicate state_sync reply"));
                }
                Err(e) => return Err(V2StoreError::Protocol(e.error)),
            }
        };
        let permit_guard = ReplayPermitGuard::new(&self.replay_cache, permit);
        let opened = open_verified(verified, permit_guard.as_ref(), None, now_unix)
            .map_err(|e| V2StoreError::Protocol(e.error))?;
        let bundle = match opened.payload {
            PayloadV2::StateSync(msg) => match *msg {
                StateSyncMessageV2::Bundle(b) => *b,
                StateSyncMessageV2::Request(_) => {
                    return Err(V2StoreError::InvalidInput("expected StateSyncBundleV2"));
                }
            },
            _ => {
                return Err(V2StoreError::InvalidInput(
                    "unexpected payload in state_sync reply",
                ));
            }
        };
        let validated = bundle
            .validate_against_request(sent_req, expected_nonce, &ca_pub, cluster_id)
            .map_err(V2StoreError::Protocol)?;

        // Persist valid CA-signed records even if bundle carried a partial error (§8.3).
        let got_issuer_epoch = validated.valid_issuer_epoch.is_some();
        let got_cert_epoch = validated.valid_cert_epoch.is_some();
        let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        let persist_res: Result<(usize, usize), V2StoreError> = (|| {
            let mut inserted_issuances = 0usize;
            for ev in validated.valid_iss_events {
                if s.insert_issuance(ev)? {
                    inserted_issuances += 1;
                }
            }
            let mut inserted_revocations = 0usize;
            for rev in validated.valid_rev_entries {
                if s.insert_revocation(rev, now_unix)? == RevocationInsertResult::Inserted {
                    inserted_revocations += 1;
                }
            }
            if let Some(ie) = validated.valid_issuer_epoch {
                s.insert_issuer_epoch(ie)?;
            }
            if let Some(ce) = validated.valid_cert_epoch {
                s.insert_cert_epoch(ce)?;
            }
            if let Some(cp) = validated.valid_checkpoint {
                let is_newer = s.latest_checkpoint().is_none_or(|cur| {
                    cp.issued_at > cur.issued_at
                        || (cp.issued_at == cur.issued_at && cp.entry_count >= cur.entry_count)
                });
                if is_newer {
                    s.insert_revocation_checkpoint(cp)?;
                }
            }
            Ok((inserted_revocations, inserted_issuances))
        })();
        let (inserted_revocations, inserted_issuances) = match persist_res {
            Ok(counts) => counts,
            Err(e) => {
                if let Some(entry) = self
                    .sync_cycles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(expected_peer)
                {
                    entry.had_error = true;
                }
                return Err(e);
            }
        };
        let hashes_match = s.revocations().set_hash() == bundle.rev_set_hash
            && s.issuances().set_hash() == bundle.iss_set_hash;
        let pruned_hashes_match = if hashes_match {
            true
        } else {
            let mut pruned_copy = s.revocations().clone();
            let _ = pruned_copy.prune(now_unix, s.issuances());
            pruned_copy.set_hash() == bundle.rev_set_hash
                && s.issuances().set_hash() == bundle.iss_set_hash
        };
        let (cycle_converged, cycle_id, observed_issuer_epoch, observed_cert_epoch) = {
            let mut cycles = self.sync_cycles.lock().unwrap_or_else(|e| e.into_inner());
            let restart_both = sent_req.rev_after_digest.is_none()
                && sent_req.rev_max_entries > 0
                && sent_req.iss_after_digest.is_none()
                && sent_req.iss_max_entries > 0;
            let restart_one = {
                let cur = cycles.get(expected_peer);
                (sent_req.rev_after_digest.is_none()
                    && sent_req.rev_max_entries > 0
                    && sent_req.iss_max_entries == 0
                    && cur.is_some_and(|c| c.rev_started_at_none))
                    || (sent_req.iss_after_digest.is_none()
                        && sent_req.iss_max_entries > 0
                        && sent_req.rev_max_entries == 0
                        && cur.is_some_and(|c| c.iss_started_at_none))
            };
            if restart_both || restart_one {
                let cid = self.next_sync_cycle_id.fetch_add(1, Ordering::Relaxed) + 1;
                cycles.insert(
                    expected_peer.clone(),
                    SyncCycleProgress {
                        cycle_id: cid,
                        ..SyncCycleProgress::default()
                    },
                );
            } else if !cycles.contains_key(expected_peer)
                && (sent_req.rev_after_digest.is_some() || sent_req.iss_after_digest.is_some())
                && let Some(persisted) = s.load_peer_sync_state(expected_peer)?
                && persisted.cycle_id > 0
                && (sent_req.rev_max_entries == 0
                    || persisted.rev_cursor == sent_req.rev_after_digest)
                && (sent_req.iss_max_entries == 0
                    || persisted.iss_cursor == sent_req.iss_after_digest)
            {
                cycles.insert(
                    expected_peer.clone(),
                    SyncCycleProgress {
                        cycle_id: persisted.cycle_id,
                        rev_started_at_none: true,
                        iss_started_at_none: true,
                        resumed_from_persisted: true,
                        expected_rev_cursor: persisted.rev_cursor,
                        expected_iss_cursor: persisted.iss_cursor,
                        ..SyncCycleProgress::default()
                    },
                );
            }
            let entry = cycles.entry(expected_peer.clone()).or_default();
            if entry.cycle_id == 0 {
                entry.cycle_id = self.next_sync_cycle_id.fetch_add(1, Ordering::Relaxed) + 1;
            }
            entry.last_req_nonce = Some(expected_nonce);
            if got_issuer_epoch {
                entry.observed_issuer_epoch = true;
            }
            if got_cert_epoch {
                entry.observed_cert_epoch = true;
            }
            if sent_req.rev_max_entries > 0 {
                if sent_req.rev_after_digest.is_none() {
                    entry.rev_started_at_none = true;
                    entry.rev_scanned = !validated.rev_has_more;
                    entry.expected_rev_cursor = validated.last_rev_digest;
                } else if !entry.rev_started_at_none
                    || entry.expected_rev_cursor != sent_req.rev_after_digest
                {
                    entry.had_error = true;
                } else {
                    entry.rev_scanned = !validated.rev_has_more;
                    if validated.last_rev_digest.is_some() {
                        entry.expected_rev_cursor = validated.last_rev_digest;
                    }
                }
            }
            if sent_req.iss_max_entries > 0 {
                if sent_req.iss_after_digest.is_none() {
                    entry.iss_started_at_none = true;
                    entry.iss_scanned = !validated.iss_has_more;
                    entry.expected_iss_cursor = validated.last_iss_digest;
                } else if !entry.iss_started_at_none
                    || entry.expected_iss_cursor != sent_req.iss_after_digest
                {
                    entry.had_error = true;
                } else {
                    entry.iss_scanned = !validated.iss_has_more;
                    if validated.last_iss_digest.is_some() {
                        entry.expected_iss_cursor = validated.last_iss_digest;
                    }
                }
            }
            entry.total_inserted_rev = entry
                .total_inserted_rev
                .saturating_add(inserted_revocations);
            entry.total_inserted_iss = entry.total_inserted_iss.saturating_add(inserted_issuances);
            if validated.page_error.is_some() {
                entry.had_error = true;
            }
            let exact_match = hashes_match
                && !validated.rev_has_more
                && !validated.iss_has_more
                && validated.page_error.is_none()
                && !entry.had_error;
            let full_scan_done = entry.rev_started_at_none
                && entry.iss_started_at_none
                && entry.rev_scanned
                && entry.iss_scanned
                && !validated.rev_has_more
                && !validated.iss_has_more
                && !entry.had_error
                && (pruned_hashes_match
                    || (!entry.resumed_from_persisted
                        && entry.total_inserted_rev == 0
                        && entry.total_inserted_iss == 0));
            let done = exact_match || full_scan_done;
            let cid = entry.cycle_id;
            let obs_ie = entry.observed_issuer_epoch;
            let obs_ce = entry.observed_cert_epoch;
            if done {
                cycles.remove(expected_peer);
            }
            (done, cid, obs_ie, obs_ce)
        };
        let store_instance_id = s.instance_id();
        let trust_gen = s.trust_generation();
        let local_rev_h = s.revocations().set_hash();
        let local_iss_h = s.issuances().set_hash();
        let has_both_epochs = observed_issuer_epoch && observed_cert_epoch;
        if cycle_converged
            && (!matches!(
                s.trust_state(),
                DaemonTrustState::RestoredHold | DaemonTrustState::RecoverySyncOnly
            ) || has_both_epochs)
        {
            s.mark_verified_sync_completed()?;
        }
        drop(s);
        permit_guard.finish(CachedOutcome {
            status: AckStatus::Ok,
            subcode: AckSubcode::None,
            detail_cbor: Vec::new(),
        });
        let verified_sync = if cycle_converged && validated.page_error.is_none() {
            Some(VerifiedSyncEvidence::new(
                store_instance_id,
                cluster_id,
                local_node.clone(),
                trust_gen,
                local_rev_h,
                local_iss_h,
                expected_peer.clone(),
                cycle_id,
                expected_nonce,
                bundle.rev_set_hash,
                bundle.iss_set_hash,
                hashes_match,
                pruned_hashes_match,
                observed_issuer_epoch,
                observed_cert_epoch,
            ))
        } else {
            None
        };
        Ok(StateSyncStepOutcome {
            inserted_revocations,
            inserted_issuances,
            rev_has_more: validated.rev_has_more,
            iss_has_more: validated.iss_has_more,
            next_rev_cursor: validated.last_rev_digest,
            next_iss_cursor: validated.last_iss_digest,
            hashes_match: hashes_match || pruned_hashes_match,
            had_page_error: validated.page_error.is_some(),
            cycle_converged,
            peer_rev_set_hash: bundle.rev_set_hash,
            peer_iss_set_hash: bundle.iss_set_hash,
            cycle_id,
            verified_sync,
        })
    }

    /// Process any inbound query across all four queues enforcing pre-auth verification,
    /// `InFlightByteBudget`, `PostAuthSenderLimiter` (before decryption), unified persistent
    /// replay checks, and fresh `SignedAckV2` signing.
    pub fn handle_inbound_query(
        &self,
        expected_purpose: Purpose,
        raw: &[u8],
        now_unix: u64,
    ) -> InboundAction {
        let Some(_budget) = self.byte_budget.try_acquire(raw.len()) else {
            return InboundAction::SilentDrop;
        };
        let verified = match self.verify_snapshot(expected_purpose, raw, now_unix) {
            Ok(v) => v,
            Err(_) => return InboundAction::SilentDrop,
        };
        let meta = verified.meta();
        let sender = meta.sender_node.clone();

        // Acquire per-sender permit right after signature verification and BEFORE HPKE/zstd decrypt.
        let Some(_sender_permit) = self.sender_limiter.try_acquire_sender(&sender) else {
            return InboundAction::SilentDrop;
        };

        let permit = {
            let mut rc = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
            match rc.begin_verified(&verified, now_unix) {
                Ok(ReplayDecision::Proceed(p)) => p,
                Ok(ReplayDecision::Duplicate(outcome)) => {
                    drop(rc);
                    if !expected_purpose.ack_allowed()
                        || !self.sender_limiter.allow_overloaded_ack(&sender)
                    {
                        return InboundAction::SilentDrop;
                    }
                    return self.emit_signed_ack(
                        &meta,
                        outcome.status,
                        outcome.subcode,
                        outcome.detail_cbor,
                        now_unix,
                    );
                }
                Err(e) if e.error == ProtocolError::ReplayInFlight => {
                    return InboundAction::SilentDrop;
                }
                Err(e) => {
                    drop(rc);
                    if e.error == ProtocolError::ReplayCacheFull {
                        self.replay_capacity_rejections
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some((status, subcode)) = e.suggested_ack
                        && expected_purpose.ack_allowed()
                        && self.sender_limiter.allow_overloaded_ack(&sender)
                    {
                        return self.emit_signed_ack(&meta, status, subcode, Vec::new(), now_unix);
                    }
                    return InboundAction::SilentDrop;
                }
            }
        };

        // Decrypt/decompress/decode under shared identity read lock (concurrent across queues).
        let opened = {
            let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
            let hpke_keys = id.hpke_keys();
            let res = open_verified(
                verified,
                &permit,
                expected_purpose.hpke_required().then_some(&hpke_keys),
                now_unix,
            );
            drop(id);
            match res {
                Ok(o) => o,
                Err(e) => {
                    let mut rc = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some((status, subcode)) = e.suggested_ack
                        && status != AckStatus::Overloaded
                    {
                        rc.finish(
                            permit,
                            CachedOutcome {
                                status,
                                subcode,
                                detail_cbor: Vec::new(),
                            },
                        );
                    } else {
                        rc.cancel(permit);
                    }
                    drop(rc);
                    if let Some((status, subcode)) = e.suggested_ack
                        && expected_purpose.ack_allowed()
                        && self.sender_limiter.allow_overloaded_ack(&sender)
                    {
                        return self.emit_signed_ack(&meta, status, subcode, Vec::new(), now_unix);
                    }
                    return InboundAction::SilentDrop;
                }
            }
        };

        let revocations_snap = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .revocations()
            .clone();
        self.peers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .observe_cert_checked(
                sender.clone(),
                opened.envelope.sender_cert_der.clone(),
                opened.sender_cert.clone(),
                &revocations_snap,
                now_unix,
            );

        // Confirm any newly enrolled certificate on its first valid signed envelope (§7.1).
        let sender_cert_sha = sha256(&opened.envelope.sender_cert_der);
        let mut persistent_reserved = false;

        if expected_purpose.ack_allowed() {
            let check = {
                let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
                let _ = s.confirm_enrollment_by_cert_sha256(sender_cert_sha, now_unix);
                s.issuances_mut().observe_leaf(&opened.sender_cert);
                s.check_or_insert_replay(
                    &sender,
                    expected_purpose.code(),
                    meta.nonce,
                    meta.request_hash,
                    opened.envelope.expires_at,
                )
            };
            match check {
                Ok(ReplayCheckResult::New) | Ok(ReplayCheckResult::Incomplete) => {
                    persistent_reserved = true;
                }
                Ok(ReplayCheckResult::Duplicate(outcome)) => {
                    self.replay_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .finish(
                            permit,
                            CachedOutcome {
                                status: outcome.status,
                                subcode: outcome.subcode,
                                detail_cbor: outcome.detail_cbor.clone(),
                            },
                        );
                    return self.emit_signed_ack(
                        &meta,
                        outcome.status,
                        outcome.subcode,
                        outcome.detail_cbor,
                        now_unix,
                    );
                }
                Ok(ReplayCheckResult::HashMismatch) => {
                    self.replay_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .cancel(permit);
                    return self.emit_signed_ack(
                        &meta,
                        AckStatus::Invalid,
                        AckSubcode::ReplayMismatch,
                        Vec::new(),
                        now_unix,
                    );
                }
                Err(_) => {
                    self.replay_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .cancel(permit);
                    return self.emit_signed_ack(
                        &meta,
                        AckStatus::Overloaded,
                        AckSubcode::None,
                        Vec::new(),
                        now_unix,
                    );
                }
            }
        } else {
            let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            let _ = s.confirm_enrollment_by_cert_sha256(sender_cert_sha, now_unix);
            s.issuances_mut().observe_leaf(&opened.sender_cert);
        }

        match opened.payload {
            PayloadV2::Info(info) => {
                if matches!(*info, InfoMessageV2::Query) {
                    let (snap, _) = self.build_local_snapshot(Some(meta.nonce), now_unix);
                    let sealed = {
                        let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
                        seal_envelope(SealEnvelopeParams {
                            cluster_id: id.cluster_id,
                            sender_node: &id.local_node,
                            sender_cert_der: &id.leaf_cert_der,
                            sender_key: &id.ed25519_key,
                            target: EnvelopeTarget::UnencryptedNode(&sender),
                            allow_artifact_compression: false,
                            issued_at: now_unix,
                            ttl_secs: Purpose::Info.default_ttl_secs(),
                            nonce: None,
                            payload: &PayloadV2::Info(Box::new(InfoMessageV2::Snapshot(Box::new(
                                snap,
                            )))),
                        })
                    };
                    self.replay_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .finish(
                            permit,
                            CachedOutcome {
                                status: AckStatus::Ok,
                                subcode: AckSubcode::None,
                                detail_cbor: Vec::new(),
                            },
                        );
                    return match sealed {
                        Ok(s) => InboundAction::ReplyBytes(s.encoded),
                        Err(_) => InboundAction::SilentDrop,
                    };
                }
                self.replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cancel(permit);
                InboundAction::SilentDrop
            }
            PayloadV2::StateSync(msg) => {
                let StateSyncMessageV2::Request(req) = *msg else {
                    self.replay_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .cancel(permit);
                    return InboundAction::SilentDrop;
                };
                let bundle_res = {
                    let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
                    if !s.trust_state().allows_inbound_state_sync(false)
                        || (s.trust_state() != DaemonTrustState::RecoverySyncOnly
                            && s.prune_expired_revocations(now_unix).is_err())
                    {
                        Err(())
                    } else {
                        let rev_res = if req.rev_max_entries == 0 {
                            Ok((Vec::new(), false))
                        } else {
                            s.revocations()
                                .page_after(req.rev_after_digest, req.rev_max_entries as usize)
                        };
                        let iss_res = if req.iss_max_entries == 0 {
                            Ok((Vec::new(), false))
                        } else {
                            s.issuances()
                                .page_after(req.iss_after_digest, req.iss_max_entries as usize)
                        };
                        match (rev_res, iss_res) {
                            (Ok((rev_entries, rev_has_more)), Ok((iss_events, iss_has_more))) => {
                                let serve_epochs = s.trust_state() == DaemonTrustState::Healthy;
                                Ok(StateSyncBundleV2 {
                                    in_reply_to: meta.nonce,
                                    rev_total: s.revocations().len() as u64,
                                    rev_set_hash: s.revocations().set_hash(),
                                    rev_has_more,
                                    rev_entries,
                                    iss_total: s.issuances().len() as u64,
                                    iss_set_hash: s.issuances().set_hash(),
                                    iss_has_more,
                                    iss_events,
                                    issuer_epoch: if serve_epochs {
                                        s.issuer_epochs().current_active().ok().flatten().cloned()
                                    } else {
                                        None
                                    },
                                    cert_epoch: if serve_epochs {
                                        s.latest_cert_epoch().cloned()
                                    } else {
                                        None
                                    },
                                    revocation_checkpoint: s.latest_checkpoint().cloned(),
                                })
                            }
                            _ => Err(()),
                        }
                    }
                };
                let Ok(bundle) = bundle_res else {
                    self.replay_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .cancel(permit);
                    return InboundAction::SilentDrop;
                };
                let sealed = {
                    let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
                    seal_envelope(SealEnvelopeParams {
                        cluster_id: id.cluster_id,
                        sender_node: &id.local_node,
                        sender_cert_der: &id.leaf_cert_der,
                        sender_key: &id.ed25519_key,
                        target: EnvelopeTarget::UnencryptedNode(&sender),
                        allow_artifact_compression: false,
                        issued_at: now_unix,
                        ttl_secs: Purpose::StateSync.default_ttl_secs(),
                        nonce: None,
                        payload: &PayloadV2::StateSync(Box::new(StateSyncMessageV2::Bundle(
                            Box::new(bundle),
                        ))),
                    })
                };
                self.replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .finish(
                        permit,
                        CachedOutcome {
                            status: AckStatus::Ok,
                            subcode: AckSubcode::None,
                            detail_cbor: Vec::new(),
                        },
                    );
                match sealed {
                    Ok(s) => InboundAction::ReplyBytes(s.encoded),
                    Err(_) => InboundAction::SilentDrop,
                }
            }
            PayloadV2::Deliver(deliver) => {
                let local = self
                    .identity
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .local_node
                    .clone();
                let res = self.with_mailboxes(now_unix, |store, allowed_mailboxes| {
                    store.apply_inbound_deliver(
                        &sender,
                        &local,
                        &deliver,
                        allowed_mailboxes,
                        opened.envelope.issued_at,
                        now_unix,
                    )
                });
                let (status, subcode) = match res {
                    Ok(DeliverApplyOutcome::Applied) => {
                        self.notify_delivery(
                            &deliver.to_mailbox_id,
                            deliver.kind,
                            &deliver.request_id,
                            &sender,
                        );
                        (AckStatus::Ok, AckSubcode::None)
                    }
                    Ok(DeliverApplyOutcome::Duplicate) => (AckStatus::Duplicate, AckSubcode::None),
                    Ok(DeliverApplyOutcome::IdConflict) => {
                        (AckStatus::Invalid, AckSubcode::IdConflict)
                    }
                    Ok(DeliverApplyOutcome::Expired)
                    | Ok(DeliverApplyOutcome::AlreadyAnswered)
                    | Ok(DeliverApplyOutcome::Closed) => {
                        (AckStatus::Rejected, AckSubcode::RequestClosed)
                    }
                    Ok(DeliverApplyOutcome::MailboxNotFound)
                    | Ok(DeliverApplyOutcome::NotFound)
                    | Ok(DeliverApplyOutcome::UnauthorizedParticipant) => {
                        (AckStatus::Rejected, AckSubcode::MailboxNotFound)
                    }
                    Ok(DeliverApplyOutcome::QuotaExceeded) => {
                        (AckStatus::Rejected, AckSubcode::QuotaExceeded)
                    }
                    Err(_) => (AckStatus::Overloaded, AckSubcode::None),
                };
                self.finish_and_persist_ack(
                    permit,
                    persistent_reserved,
                    &meta,
                    status,
                    subcode,
                    Vec::new(),
                    now_unix,
                )
            }
            PayloadV2::Progress(prog) => {
                let local = self
                    .identity
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .local_node
                    .clone();
                let res = self
                    .store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .apply_inbound_progress(&sender, &local, &prog, now_unix);
                let (status, subcode) = match res {
                    Ok(ProgressApplyOutcome::Accepted) => (AckStatus::Ok, AckSubcode::None),
                    Ok(ProgressApplyOutcome::Duplicate)
                    | Ok(ProgressApplyOutcome::SuppressedDuplicate) => {
                        (AckStatus::Duplicate, AckSubcode::None)
                    }
                    Ok(ProgressApplyOutcome::StaleSeq) => (AckStatus::Invalid, AckSubcode::None),
                    Ok(ProgressApplyOutcome::Expired) | Ok(ProgressApplyOutcome::Closed) => {
                        (AckStatus::Rejected, AckSubcode::RequestClosed)
                    }
                    Ok(ProgressApplyOutcome::NotFound)
                    | Ok(ProgressApplyOutcome::UnauthorizedParticipant) => {
                        (AckStatus::Rejected, AckSubcode::MailboxNotFound)
                    }
                    Err(_) => (AckStatus::Overloaded, AckSubcode::None),
                };
                self.finish_and_persist_ack(
                    permit,
                    persistent_reserved,
                    &meta,
                    status,
                    subcode,
                    Vec::new(),
                    now_unix,
                )
            }
            PayloadV2::Artifact(art) => {
                let local = self
                    .identity
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .local_node
                    .clone();
                let asker = {
                    let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
                    if s.get_consultation(&local, &art.request_id)
                        .ok()
                        .flatten()
                        .is_some()
                    {
                        local.clone()
                    } else {
                        sender.clone()
                    }
                };
                let res = stage_and_commit_artifact_shared(
                    &self.store,
                    &self.artifact_cfg,
                    &sender,
                    &asker,
                    &art,
                    now_unix,
                );
                let (status, subcode, detail) = match res {
                    Ok(ArtifactStoreOutcome::Committed(d)) => (
                        AckStatus::Ok,
                        AckSubcode::None,
                        d.encode().unwrap_or_default(),
                    ),
                    Ok(ArtifactStoreOutcome::Duplicate(d)) => (
                        AckStatus::Duplicate,
                        AckSubcode::None,
                        d.encode().unwrap_or_default(),
                    ),
                    Ok(ArtifactStoreOutcome::IdConflict) => {
                        (AckStatus::Rejected, AckSubcode::IdConflict, Vec::new())
                    }
                    Err(V2StoreError::QuotaExceeded) => {
                        (AckStatus::Rejected, AckSubcode::QuotaExceeded, Vec::new())
                    }
                    Err(V2StoreError::UnauthorizedOrClosed) => {
                        (AckStatus::Rejected, AckSubcode::RequestClosed, Vec::new())
                    }
                    Ok(ArtifactStoreOutcome::InProgress)
                    | Err(V2StoreError::Database(_))
                    | Err(V2StoreError::Floor(_))
                    | Err(V2StoreError::Io(_)) => {
                        (AckStatus::Overloaded, AckSubcode::None, Vec::new())
                    }
                    Err(_) => (AckStatus::Rejected, AckSubcode::None, Vec::new()),
                };
                self.finish_and_persist_ack(
                    permit,
                    persistent_reserved,
                    &meta,
                    status,
                    subcode,
                    detail,
                    now_unix,
                )
            }
            PayloadV2::CaRenew(req) => {
                let (status, subcode, detail) =
                    self.handle_ca_renew(&sender, &opened.sender_cert, &req, now_unix);
                self.finish_and_persist_ack(
                    permit,
                    persistent_reserved,
                    &meta,
                    status,
                    subcode,
                    detail,
                    now_unix,
                )
            }
            PayloadV2::CaRenewCommit(commit) => {
                let (status, subcode, detail) = if sender_cert_sha != commit.new_cert_sha256 {
                    (AckStatus::Invalid, AckSubcode::IdConflict, Vec::new())
                } else {
                    let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
                    if !s.can_issue() {
                        match s.is_issuer_renewal_already_committed(
                            &sender,
                            commit.renewal_id,
                            sender_cert_sha,
                        ) {
                            Ok(true) => (AckStatus::Duplicate, AckSubcode::None, Vec::new()),
                            Ok(false) => {
                                let detail = latest_issuer_epoch_cbor(&s);
                                (AckStatus::Rejected, AckSubcode::NotActiveIssuer, detail)
                            }
                            Err(_) => (AckStatus::Overloaded, AckSubcode::None, Vec::new()),
                        }
                    } else {
                        match s.record_issuer_renewal_commit(
                            &sender,
                            commit.renewal_id,
                            sender_cert_sha,
                            now_unix,
                        ) {
                            Ok(_) => (AckStatus::Ok, AckSubcode::None, Vec::new()),
                            Err(V2StoreError::RenewalExpired) => {
                                (AckStatus::Rejected, AckSubcode::RequestClosed, Vec::new())
                            }
                            Err(V2StoreError::RenewalConflict) => {
                                (AckStatus::Rejected, AckSubcode::IdConflict, Vec::new())
                            }
                            Err(V2StoreError::RenewalNotFound)
                                if s.is_prior_other_issuer_renewal(
                                    &sender,
                                    opened.sender_cert.serial,
                                ) =>
                            {
                                let detail = latest_issuer_epoch_cbor(&s);
                                (AckStatus::Rejected, AckSubcode::NotActiveIssuer, detail)
                            }
                            Err(V2StoreError::RenewalNotFound)
                            | Err(V2StoreError::Database(_))
                            | Err(V2StoreError::Floor(_))
                            | Err(V2StoreError::Io(_)) => {
                                (AckStatus::Overloaded, AckSubcode::None, Vec::new())
                            }
                            Err(_) => (AckStatus::Rejected, AckSubcode::IdConflict, Vec::new()),
                        }
                    }
                };
                self.finish_and_persist_ack(
                    permit,
                    persistent_reserved,
                    &meta,
                    status,
                    subcode,
                    detail,
                    now_unix,
                )
            }
        }
    }

    fn handle_ca_renew(
        &self,
        sender: &NodeName,
        old_leaf: &VerifiedLeafCert,
        req: &un_agent_link_protocol::payloads::RenewRequestV2,
        now_unix: u64,
    ) -> (AckStatus, AckSubcode, Vec<u8>) {
        let (cluster_id, local_node, ca_cert_der, ca_key_seed) = {
            let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
            (
                id.cluster_id,
                id.local_node.clone(),
                id.ca_cert_der.clone(),
                id.ca_key.as_ref().map(|k| *k.seed_bytes()),
            )
        };
        let Some(ca_seed) = ca_key_seed else {
            let s = self.store.lock().unwrap_or_else(|e| e.into_inner());
            return (
                AckStatus::Rejected,
                AckSubcode::NotActiveIssuer,
                latest_issuer_epoch_cbor(&s),
            );
        };
        let ca_key = Ed25519Keypair::from_seed(ca_seed);

        if req.verify_pop(cluster_id, sender).is_err() {
            return (AckStatus::Invalid, AckSubcode::None, Vec::new());
        }

        let readiness_check = self
            .issuer_readiness_check
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        if !s.can_issue()
            || readiness_check
                .as_ref()
                .is_some_and(|check| !check(&s, now_unix))
        {
            return (
                AckStatus::Rejected,
                AckSubcode::NotActiveIssuer,
                latest_issuer_epoch_cbor(&s),
            );
        }

        // Reject any previously archived/expired renewal_id deterministically (§7.4).
        match s.is_renewal_id_archived(sender, old_leaf.serial, req.renewal_id) {
            Ok(true) => return (AckStatus::Rejected, AckSubcode::RequestClosed, Vec::new()),
            Ok(false) => {}
            Err(_) => return (AckStatus::Overloaded, AckSubcode::None, Vec::new()),
        }

        // Check existing renewal by (sender, old_cert_serial) BEFORE minting a new cert serial!
        match s.lookup_issuer_renewal(sender, old_leaf.serial) {
            Ok(Some(existing)) => {
                if existing.state == "new_serial_revoked" {
                    if existing.renewal_id == req.renewal_id {
                        return (AckStatus::Rejected, AckSubcode::RequestClosed, Vec::new());
                    }
                    // Replacement renewal with a fresh renewal_id is allowed after expiry (§7.4).
                } else if existing.renewal_id == req.renewal_id
                    && existing.new_ed25519_pubkey == req.new_ed25519_pubkey
                    && existing.new_enc_x25519_pub == req.new_enc_x25519_pub
                {
                    if existing.state == "issued_pending"
                        && now_unix >= existing.issued_at.saturating_add(3_600)
                    {
                        return (AckStatus::Rejected, AckSubcode::RequestClosed, Vec::new());
                    }
                    return (
                        AckStatus::Duplicate,
                        AckSubcode::None,
                        existing.response_cbor,
                    );
                } else {
                    return (AckStatus::Invalid, AckSubcode::IdConflict, Vec::new());
                }
            }
            Ok(None) => {}
            Err(_) => return (AckStatus::Overloaded, AckSubcode::None, Vec::new()),
        }

        let Ok(Some(issuer_epoch)) = s.issuer_epochs().current_active().map(|o| o.cloned()) else {
            return (AckStatus::Rejected, AckSubcode::NotActiveIssuer, Vec::new());
        };
        let Some(cert_epoch) = s.latest_cert_epoch().cloned() else {
            return (AckStatus::Rejected, AckSubcode::NotActiveIssuer, Vec::new());
        };
        let Some(next_seq) = old_leaf.ext.cert_seq.checked_add(1) else {
            return (AckStatus::Invalid, AckSubcode::None, Vec::new());
        };
        if s.has_active_untracked_successor_issuance(
            sender,
            &old_leaf.ext.initial_pubkey_sha256,
            next_seq,
            now_unix,
        ) {
            return (AckStatus::Overloaded, AckSubcode::None, Vec::new());
        }
        let Ok(new_serial) = generate_unique_serial(s.revocations(), s.issuances()) else {
            return (AckStatus::Overloaded, AckSubcode::None, Vec::new());
        };
        let ext = LeafExtV2 {
            cert_seq: next_seq,
            enc_x25519_pub: req.new_enc_x25519_pub,
            initial_pubkey_sha256: old_leaf.ext.initial_pubkey_sha256,
        };
        let Ok(new_cert_der) = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_cert_der,
            ca_key: &ca_key,
            node_name: sender,
            leaf_ed25519_pub: &req.new_ed25519_pubkey,
            ext: &ext,
            serial: new_serial,
            not_before_unix: now_unix.saturating_sub(60),
            not_after_unix: now_unix.saturating_add(DEFAULT_RENEWED_LEAF_TTL_SECS),
        }) else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let Ok(new_leaf) = verify_leaf_cert(&ca_cert_der, &new_cert_der, sender, now_unix) else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let new_cert_sha = sha256(&new_cert_der);
        let Ok(iss_ev) = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            sender.clone(),
            old_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&req.new_ed25519_pubkey),
            new_leaf.serial,
            next_seq,
            IssuanceKind::Renew,
            new_leaf.not_after,
            local_node,
            issuer_epoch.issuer_epoch,
            now_unix,
        ) else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let Ok(resp) = RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            sender.clone(),
            req.renewal_id,
            req.new_ed25519_pubkey,
            new_cert_der,
            cert_epoch,
            issuer_epoch,
        ) else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let Ok(resp_cbor) = resp.encode() else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        // Persist IssuanceEventV2 + renewal record BEFORE emitting RenewResponseV2 (§7.4).
        match s.record_issuer_renewal(
            sender,
            old_leaf.serial,
            old_leaf.not_after,
            req.renewal_id,
            iss_ev,
            new_cert_sha,
            req.new_ed25519_pubkey,
            req.new_enc_x25519_pub,
            &resp_cbor,
            now_unix,
        ) {
            Ok(IssuerRenewalOutcome::Issued) => (AckStatus::Ok, AckSubcode::None, resp_cbor),
            Ok(IssuerRenewalOutcome::IdempotentRetry(cached)) => {
                (AckStatus::Duplicate, AckSubcode::None, cached)
            }
            Err(V2StoreError::RenewalExpired) => {
                (AckStatus::Rejected, AckSubcode::RequestClosed, Vec::new())
            }
            Err(V2StoreError::RenewalConflict) => {
                (AckStatus::Invalid, AckSubcode::IdConflict, Vec::new())
            }
            Err(V2StoreError::Database(_))
            | Err(V2StoreError::Floor(_))
            | Err(V2StoreError::Io(_)) => (AckStatus::Overloaded, AckSubcode::None, Vec::new()),
            Err(_) => (AckStatus::Rejected, AckSubcode::None, Vec::new()),
        }
    }

    /// Process overdue committed renewals (`+60s`, revoking `old_cert_serial`) and expired
    /// uncommitted renewals (`+3600s`, revoking the uncommitted `new_cert_serial`), returning
    /// `(applied_count, failed_count, error_messages)` so partial failures remain visible.
    pub fn process_due_renewal_revocations_detailed(
        &self,
        now_unix: u64,
    ) -> (usize, usize, Vec<String>) {
        let (cluster_id, local_node, ca_key_seed) = {
            let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
            (
                id.cluster_id,
                id.local_node.clone(),
                id.ca_key.as_ref().map(|k| *k.seed_bytes()),
            )
        };
        let Some(ca_seed) = ca_key_seed else {
            return (0, 0, Vec::new());
        };
        let ca_key = Ed25519Keypair::from_seed(ca_seed);
        let mut s = self.store.lock().unwrap_or_else(|e| e.into_inner());
        if !s.can_issue() {
            return (0, 0, Vec::new());
        }
        if let Err(e) = s.reconcile_committed_issuer_renewals() {
            return (
                0,
                1,
                vec![format!("reconcile_committed_issuer_renewals: {e}")],
            );
        }
        let due = match s.due_renewal_revocations(now_unix) {
            Ok(d) => d,
            Err(e) => return (0, 1, vec![format!("due_renewal_revocations: {e}")]),
        };
        let mut applied = 0usize;
        let mut failed = 0usize;
        let mut errors = Vec::new();
        for item in due {
            // Do not revoke an S2 certificate if a CA-signed predecessor revocation already
            // proves this renewal commit succeeded (e.g., on issuer failback).
            if item.target_is_new_serial
                && s.has_signed_renewal_commit_revocation(
                    &item.node_name,
                    item.old_cert_serial,
                    &item.renewal_id,
                    &item.new_cert_sha256,
                )
            {
                continue;
            }
            let reason = if item.target_is_new_serial {
                "uncommitted renewal certificate expired".to_owned()
            } else {
                crate::v2::store::renewal_commit_revocation_reason(
                    &item.renewal_id,
                    &item.new_cert_sha256,
                )
            };
            let entry = match RevocationEntryV2::sign(
                &ca_key,
                cluster_id,
                RevocationScope::Certificate,
                item.node_name.clone(),
                None,
                Some(item.target_cert_serial),
                local_node.clone(),
                now_unix,
                reason,
                item.target_cert_not_after,
            ) {
                Ok(e) => e,
                Err(e) => {
                    failed += 1;
                    errors.push(format!("sign renewal revocation: {e}"));
                    continue;
                }
            };
            match s.mark_renewal_revoked(
                &item.node_name,
                item.old_cert_serial,
                item.target_is_new_serial,
                entry,
            ) {
                Ok(()) => applied += 1,
                Err(e) => {
                    failed += 1;
                    errors.push(format!("mark_renewal_revoked: {e}"));
                }
            }
        }
        (applied, failed, errors)
    }

    /// Process overdue committed renewals (`+60s`, revoking `old_cert_serial`) and expired
    /// uncommitted renewals (`+3600s`, revoking the uncommitted `new_cert_serial`).
    pub fn process_due_renewal_revocations(&self, now_unix: u64) -> Result<usize, V2StoreError> {
        let (applied, failed, errors) = self.process_due_renewal_revocations_detailed(now_unix);
        if failed > 0 {
            let msg = errors
                .first()
                .map(|s| s.as_str())
                .unwrap_or("renewal revocation failed");
            return Err(V2StoreError::Corrupt(if msg.contains("sign") {
                "failed to sign due renewal revocation"
            } else {
                "one or more due renewal revocations failed"
            }));
        }
        Ok(applied)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_and_persist_ack(
        &self,
        permit: ReplayPermit,
        persistent_reserved: bool,
        meta: &VerifiedEnvelopeMeta,
        status: AckStatus,
        subcode: AckSubcode,
        detail_cbor: Vec<u8>,
        now_unix: u64,
    ) -> InboundAction {
        if status == AckStatus::Overloaded {
            if persistent_reserved {
                let _ = self
                    .store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cancel_replay(&meta.sender_node, meta.purpose.code(), meta.nonce);
            }
            self.replay_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .cancel(permit);
            return self.emit_signed_ack(meta, status, subcode, detail_cbor, now_unix);
        }

        if persistent_reserved {
            let outcome = PersistedReplayOutcome {
                status,
                subcode,
                detail_cbor: detail_cbor.clone(),
            };
            let persist_res = self
                .store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .store_replay_outcome(&meta.sender_node, meta.purpose.code(), meta.nonce, &outcome);
            if persist_res.is_err() {
                self.replay_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cancel(permit);
                return self.emit_signed_ack(
                    meta,
                    AckStatus::Overloaded,
                    AckSubcode::None,
                    Vec::new(),
                    now_unix,
                );
            }
        }
        self.replay_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish(
                permit,
                CachedOutcome {
                    status,
                    subcode,
                    detail_cbor: detail_cbor.clone(),
                },
            );
        self.emit_signed_ack(meta, status, subcode, detail_cbor, now_unix)
    }

    fn emit_signed_ack(
        &self,
        meta: &VerifiedEnvelopeMeta,
        status: AckStatus,
        subcode: AckSubcode,
        detail_cbor: Vec<u8>,
        now_unix: u64,
    ) -> InboundAction {
        let id = self.identity.read().unwrap_or_else(|e| e.into_inner());
        match sign_ack(
            meta,
            &id.local_node,
            &id.leaf_cert_der,
            &id.ed25519_key,
            status,
            subcode,
            now_unix,
            detail_cbor,
        ) {
            Ok((_, bytes)) => InboundAction::ReplyBytes(bytes),
            Err(_) => InboundAction::SilentDrop,
        }
    }
}

fn latest_issuer_epoch_cbor(store: &V2Store) -> Vec<u8> {
    store
        .issuer_epochs()
        .current_active()
        .ok()
        .flatten()
        .and_then(|ie| ie.encode().ok())
        .unwrap_or_default()
}

/// Handles to the 4 separated inbound worker tasks and active blocking dispatch tracker.
pub struct WorkerHandles {
    tasks: Vec<JoinHandle<()>>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    active_blocking: Arc<AtomicUsize>,
    idle_notify: Arc<tokio::sync::Notify>,
}

impl WorkerHandles {
    pub fn abort_all(&self) {
        let _ = self.stop_tx.send(true);
        for t in &self.tasks {
            t.abort();
        }
    }

    /// Signal receiver loops to stop accepting new items, wait up to `timeout` for
    /// receiver tasks and in-flight `spawn_blocking` handlers to finish, then abort stragglers.
    pub async fn shutdown(mut self, timeout: std::time::Duration) {
        let _ = self.stop_tx.send(true);
        let deadline = tokio::time::Instant::now() + timeout;
        for mut t in self.tasks.drain(..) {
            if tokio::time::timeout_at(deadline, &mut t).await.is_err() {
                t.abort();
            }
        }
        while self.active_blocking.load(Ordering::Acquire) > 0 {
            let notified = self.idle_notify.notified();
            if self.active_blocking.load(Ordering::Acquire) == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                break;
            }
        }
    }
}

impl Drop for WorkerHandles {
    fn drop(&mut self) {
        self.abort_all();
    }
}

struct BlockingTaskGuard {
    active: Arc<AtomicUsize>,
    idle_notify: Arc<tokio::sync::Notify>,
}

impl Drop for BlockingTaskGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle_notify.notify_waiters();
        }
    }
}

const WORKER_LIMIT_CONTROL: usize = 4;
const WORKER_LIMIT_DELIVER: usize = 8;
const WORKER_LIMIT_ARTIFACT: usize = 2;
const WORKER_LIMIT_ADMIN_AND_SYNC: usize = 4;

fn dispatch_inbound_item(
    runtime: Arc<V2DaemonRuntime>,
    item: InboundItem,
    now_unix: u64,
    permit: tokio::sync::OwnedSemaphorePermit,
    active_blocking: Arc<AtomicUsize>,
    idle_notify: Arc<tokio::sync::Notify>,
) {
    active_blocking.fetch_add(1, Ordering::AcqRel);
    let guard = BlockingTaskGuard {
        active: active_blocking,
        idle_notify,
    };
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let _permit = permit;
        match item {
            InboundItem::Publication(pub_item) => {
                if pub_item.key.purpose() == Purpose::Info {
                    let _ = runtime.handle_inbound_info_put(&pub_item.payload, now_unix);
                }
            }
            InboundItem::Query(query) => {
                let purpose = query.key.purpose();
                let action = runtime.handle_inbound_query(purpose, &query.payload, now_unix);
                if let InboundAction::ReplyBytes(bytes) = action {
                    let _ = query.reply.send(bytes);
                }
            }
        }
    });
}

/// Spawn 4 isolated inbound worker tasks bound to an `InMemoryNode` (works without `zenoh` feature).
/// Each lane acquires its bounded concurrency permit BEFORE dequeueing the next item so
/// backpressure propagates directly into `InboundQueues`.
pub fn spawn_in_memory_workers(
    node: Arc<InMemoryNode>,
    runtime: Arc<V2DaemonRuntime>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> WorkerHandles {
    let active_blocking = Arc::new(AtomicUsize::new(0));
    let idle_notify = Arc::new(tokio::sync::Notify::new());
    let (stop_tx, _) = tokio::sync::watch::channel(false);
    let mut tasks = Vec::with_capacity(4);
    {
        let (n, r, c) = (node.clone(), runtime.clone(), clock.clone());
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_CONTROL));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_control() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    {
        let (n, r, c) = (node.clone(), runtime.clone(), clock.clone());
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_DELIVER));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_deliver() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    {
        let (n, r, c) = (node.clone(), runtime.clone(), clock.clone());
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_ARTIFACT));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_artifact() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    {
        let (n, r, c) = (node, runtime, clock);
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_ADMIN_AND_SYNC));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_admin_and_sync() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    WorkerHandles {
        tasks,
        stop_tx,
        active_blocking,
        idle_notify,
    }
}

/// Spawn 4 isolated inbound worker tasks bound to real Zenoh `InboundReceivers`.
/// Each lane acquires its bounded concurrency permit BEFORE dequeueing the next item so
/// backpressure propagates directly into `InboundQueues`.
#[cfg(feature = "zenoh")]
pub fn spawn_zenoh_workers(
    receivers: un_agent_link_zenoh::InboundReceivers,
    runtime: Arc<V2DaemonRuntime>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> WorkerHandles {
    let rx = Arc::new(receivers);
    let active_blocking = Arc::new(AtomicUsize::new(0));
    let idle_notify = Arc::new(tokio::sync::Notify::new());
    let (stop_tx, _) = tokio::sync::watch::channel(false);
    let mut tasks = Vec::with_capacity(4);
    {
        let (n, r, c) = (rx.clone(), runtime.clone(), clock.clone());
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_CONTROL));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_control() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    {
        let (n, r, c) = (rx.clone(), runtime.clone(), clock.clone());
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_DELIVER));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_deliver() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    {
        let (n, r, c) = (rx.clone(), runtime.clone(), clock.clone());
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_ARTIFACT));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_artifact() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    {
        let (n, r, c) = (rx, runtime, clock);
        let (ab, idl) = (active_blocking.clone(), idle_notify.clone());
        let mut srx = stop_tx.subscribe();
        let sem = Arc::new(Semaphore::new(WORKER_LIMIT_ADMIN_AND_SYNC));
        tasks.push(tokio::spawn(async move {
            loop {
                let permit = tokio::select! {
                    _ = srx.changed() => break,
                    res = sem.clone().acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let item = tokio::select! {
                    _ = srx.changed() => break,
                    res = n.recv_admin_and_sync() => match res {
                        Some(i) => i,
                        None => break,
                    }
                };
                dispatch_inbound_item(r.clone(), item.item, c(), permit, ab.clone(), idl.clone());
            }
        }));
    }
    WorkerHandles {
        tasks,
        stop_tx,
        active_blocking,
        idle_notify,
    }
}
