//! Protocol v2 Daemon runtime wiring `un-agent-link-protocol`, `un-agent-link-zenoh`,
//! `V2Store`, and `ArtifactJournal` across the four separated inbound queues
//! (`docs/protocol.md` §5.4–§8.5, `docs/zenoh-transport.md` §2–§4).

#![forbid(unsafe_code)]

use crate::v2::artifact_journal::{
    ArtifactJournalConfig, ArtifactStoreOutcome, stage_and_commit_artifact,
};
use crate::v2::store::{
    DeliverApplyOutcome, IssuerRenewalOutcome, ProgressApplyOutcome, ReplayCheckResult, V2Store,
    V2StoreError,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedLeafCert, VerifiedRecipient, issue_leaf_cert,
    verify_leaf_cert,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, sha256};
use un_agent_link_protocol::envelope::{
    CachedOutcome, EnvelopeTarget, PayloadV2, RecipientHpkeKeys, ReplayCache, SealEnvelopeParams,
    SealedEnvelope, VerifyEnvelopeContext, receive_envelope, seal_envelope, sign_ack,
    verify_envelope,
};
use un_agent_link_protocol::error::ReceiveDecision;
use un_agent_link_protocol::identity::{ClusterId, MailboxId, NodeName, pubkey_sha256};
use un_agent_link_protocol::payloads::{
    DeliverKind, InfoMessageV2, InfoSnapshotV2, RenewResponseV2, StateSyncBundleV2,
    StateSyncMessageV2, StateSyncReqV2,
};
use un_agent_link_protocol::state::{
    IssuanceEventV2, IssuanceKind, RevocationEntryV2, RevocationInsertResult,
    generate_unique_serial,
};
use un_agent_link_protocol::{AckStatus, AckSubcode, HPKE_KEY_GRACE_SECS, Purpose};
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

#[derive(Debug, Clone)]
pub struct PeerSnapshotRecord {
    pub leaf_cert_der: Vec<u8>,
    pub leaf_cert: VerifiedLeafCert,
    pub snapshot_generation: u64,
    pub snapshot_seq: u64,
    pub last_seen: u64,
    pub snapshot: Option<InfoSnapshotV2>,
}

/// Verified peer directory enforcing monotonic `(snapshot_generation, snapshot_seq)`.
#[derive(Debug, Default)]
pub struct PeerDirectory {
    peers: BTreeMap<NodeName, PeerSnapshotRecord>,
}

impl PeerDirectory {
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
                    },
                );
            }
        }
    }

    /// Update snapshot only if `(snapshot_generation, snapshot_seq)` strictly advances.
    pub fn update_snapshot(
        &mut self,
        node: NodeName,
        leaf_cert_der: Vec<u8>,
        leaf_cert: VerifiedLeafCert,
        snapshot: InfoSnapshotV2,
        now_unix: u64,
    ) -> bool {
        let incoming_ord = (snapshot.snapshot_generation, snapshot.snapshot_seq);
        if let Some(existing) = self.peers.get(&node)
            && incoming_ord <= (existing.snapshot_generation, existing.snapshot_seq)
        {
            return false;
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
            },
        );
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundAction {
    SilentDrop,
    ReplyBytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSyncStepOutcome {
    pub inserted_revocations: usize,
    pub inserted_issuances: usize,
    pub rev_has_more: bool,
    pub iss_has_more: bool,
    pub next_rev_cursor: Option<[u8; 32]>,
    pub next_iss_cursor: Option<[u8; 32]>,
    pub hashes_match: bool,
    pub had_page_error: bool,
}

pub type SseNotifier = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub struct V2DaemonRuntime {
    pub store: V2Store,
    pub identity: DaemonIdentity,
    pub artifact_cfg: ArtifactJournalConfig,
    pub replay_cache: ReplayCache,
    pub sender_limiter: PostAuthSenderLimiter,
    pub byte_budget: InFlightByteBudget,
    pub peers: PeerDirectory,
    snapshot_seq: u64,
    sse_notifier: Option<SseNotifier>,
}

impl V2DaemonRuntime {
    pub fn new(
        store: V2Store,
        identity: DaemonIdentity,
        artifact_cfg: ArtifactJournalConfig,
    ) -> Self {
        let clock = Arc::new(SystemClock::new());
        let sender_limiter = PostAuthSenderLimiter::new(PostAuthSenderConfig::default(), clock)
            .expect("default PostAuthSenderConfig is valid");
        let byte_budget = InFlightByteBudget::new(DEFAULT_INFLIGHT_BUDGET_BYTES)
            .expect("default InFlightByteBudget is valid");
        Self {
            store,
            identity,
            artifact_cfg,
            replay_cache: ReplayCache::new(DEFAULT_REPLAY_PER_SENDER),
            sender_limiter,
            byte_budget,
            peers: PeerDirectory::new(),
            snapshot_seq: 0,
            sse_notifier: None,
        }
    }

    pub fn set_sse_notifier(&mut self, notifier: SseNotifier) {
        self.sse_notifier = Some(notifier);
    }

    /// Select a verified recipient certificate from `PeerDirectory` eligible for HPKE encryption.
    pub fn verified_recipient(
        &self,
        target: &NodeName,
        now_unix: u64,
    ) -> Result<VerifiedRecipient, V2StoreError> {
        let rec = self
            .peers
            .get(target)
            .ok_or(V2StoreError::InvalidInput("unknown peer certificate"))?;
        Ok(VerifiedRecipient::select(
            &self.identity.ca_cert_der,
            &rec.leaf_cert_der,
            target,
            self.store.revocations(),
            self.store.issuances(),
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
        &mut self,
        in_reply_to: Option<[u8; 16]>,
        now_unix: u64,
    ) -> InfoSnapshotV2 {
        self.snapshot_seq = self.snapshot_seq.saturating_add(1);
        let issuer_epoch = self
            .store
            .issuer_epochs()
            .current_active()
            .ok()
            .flatten()
            .cloned();
        let cert_epoch = self.store.latest_cert_epoch().cloned();
        InfoSnapshotV2 {
            snapshot_generation: self.store.snapshot_generation(),
            snapshot_seq: self.snapshot_seq,
            snapshot_expires_at: now_unix.saturating_add(DEFAULT_INFO_SNAPSHOT_TTL_SECS),
            node_description: self.identity.node_description.clone(),
            tags: self.identity.tags.clone(),
            fixed_mailboxes: self.identity.fixed_mailboxes.clone(),
            active_sessions: Vec::new(),
            revocation_entry_count: self.store.revocations().len() as u64,
            revocation_set_hash: self.store.revocations().set_hash(),
            issuance_event_count: self.store.issuances().len() as u64,
            issuance_set_hash: self.store.issuances().set_hash(),
            issuer_epoch,
            cert_epoch,
            in_reply_to,
        }
    }

    pub fn build_info_snapshot_put(&mut self, now_unix: u64) -> Result<Vec<u8>, V2StoreError> {
        let snap = self.build_local_snapshot(None, now_unix);
        let sealed = seal_envelope(SealEnvelopeParams {
            cluster_id: self.identity.cluster_id,
            sender_node: &self.identity.local_node,
            sender_cert_der: &self.identity.leaf_cert_der,
            sender_key: &self.identity.ed25519_key,
            target: EnvelopeTarget::Broadcast,
            allow_artifact_compression: false,
            issued_at: now_unix,
            ttl_secs: DEFAULT_INFO_SNAPSHOT_TTL_SECS,
            nonce: None,
            payload: &PayloadV2::Info(Box::new(InfoMessageV2::Snapshot(Box::new(snap)))),
        })?;
        Ok(sealed.encoded)
    }

    pub fn build_info_query(
        &self,
        target: Option<&NodeName>,
        now_unix: u64,
    ) -> Result<SealedEnvelope, V2StoreError> {
        let env_target = match target {
            Some(n) => EnvelopeTarget::UnencryptedNode(n),
            None => EnvelopeTarget::Broadcast,
        };
        Ok(seal_envelope(SealEnvelopeParams {
            cluster_id: self.identity.cluster_id,
            sender_node: &self.identity.local_node,
            sender_cert_der: &self.identity.leaf_cert_der,
            sender_key: &self.identity.ed25519_key,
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
        let req = StateSyncReqV2 {
            rev_after_digest,
            rev_max_entries: MAX_STATE_SYNC_REV_PAGE,
            requester_rev_set_hash: self.store.revocations().set_hash(),
            iss_after_digest,
            iss_max_entries: MAX_STATE_SYNC_ISS_PAGE,
            requester_iss_set_hash: self.store.issuances().set_hash(),
        };
        Ok(seal_envelope(SealEnvelopeParams {
            cluster_id: self.identity.cluster_id,
            sender_node: &self.identity.local_node,
            sender_cert_der: &self.identity.leaf_cert_der,
            sender_key: &self.identity.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(target),
            allow_artifact_compression: false,
            issued_at: now_unix,
            ttl_secs: Purpose::StateSync.default_ttl_secs(),
            nonce: None,
            payload: &PayloadV2::StateSync(Box::new(StateSyncMessageV2::Request(req))),
        })?)
    }

    /// Process an inbound `InfoSnapshotV2` publication (never elicits a reply).
    pub fn handle_inbound_info_put(&mut self, raw: &[u8], now_unix: u64) -> bool {
        let Some(_budget) = self.byte_budget.try_acquire(raw.len()) else {
            return false;
        };
        let ctx = VerifyEnvelopeContext {
            expected_purpose: Purpose::Info,
            expected_cluster: self.identity.cluster_id,
            local_node: &self.identity.local_node,
            ca_cert_der: &self.identity.ca_cert_der,
            revocations: self.store.revocations(),
            issuances: self.store.issuances(),
            trust_state: self.store.trust_state(),
            now_unix,
        };
        let ReceiveDecision::Accepted { opened, permit } =
            receive_envelope(raw, &ctx, &mut self.replay_cache, None)
        else {
            return false;
        };
        let ok = match opened.payload {
            PayloadV2::Info(info) => match *info {
                InfoMessageV2::Snapshot(snap) if snap.validate_for_put().is_ok() => {
                    if let Some(ie) = snap.issuer_epoch.clone() {
                        let _ = self.store.insert_issuer_epoch(ie);
                    }
                    if let Some(ce) = snap.cert_epoch.clone() {
                        let _ = self.store.insert_cert_epoch(ce);
                    }
                    self.peers.update_snapshot(
                        opened.envelope.sender_node,
                        opened.envelope.sender_cert_der,
                        opened.sender_cert,
                        *snap,
                        now_unix,
                    )
                }
                _ => false,
            },
            _ => false,
        };
        self.replay_cache.finish(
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
    /// Accepted even in `RecoverySyncOnly` (§6.4).
    pub fn apply_state_sync_reply(
        &mut self,
        raw_reply: &[u8],
        sent_req: &StateSyncReqV2,
        expected_nonce: [u8; 16],
        now_unix: u64,
    ) -> Result<StateSyncStepOutcome, V2StoreError> {
        if !self.store.trust_state().allows_inbound_state_sync(true) {
            return Err(V2StoreError::TrustStateViolation(
                "state_sync reply disallowed in current trust state",
            ));
        }
        let ctx = VerifyEnvelopeContext {
            expected_purpose: Purpose::StateSync,
            expected_cluster: self.identity.cluster_id,
            local_node: &self.identity.local_node,
            ca_cert_der: &self.identity.ca_cert_der,
            revocations: self.store.revocations(),
            issuances: self.store.issuances(),
            trust_state: self.store.trust_state(),
            now_unix,
        };
        let verified = verify_envelope(raw_reply, &ctx).map_err(|e| V2StoreError::Protocol(e.0))?;
        let bundle =
            match PayloadV2::decode(Purpose::StateSync, &verified.envelope().payload_bytes)? {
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
        let validated = bundle.validate_against_request(
            sent_req,
            expected_nonce,
            &self.identity.ca_pub,
            self.identity.cluster_id,
        )?;
        // Persist valid CA-signed records even if bundle carried a partial error (§8.3).
        let mut inserted_issuances = 0usize;
        for ev in validated.valid_iss_events {
            if self.store.insert_issuance(ev)? {
                inserted_issuances += 1;
            }
        }
        let mut inserted_revocations = 0usize;
        for rev in validated.valid_rev_entries {
            if self.store.insert_revocation(rev, now_unix)? == RevocationInsertResult::Inserted {
                inserted_revocations += 1;
            }
        }
        if let Some(ie) = validated.valid_issuer_epoch {
            self.store.insert_issuer_epoch(ie)?;
        }
        if let Some(ce) = validated.valid_cert_epoch {
            self.store.insert_cert_epoch(ce)?;
        }
        if let Some(cp) = validated.valid_checkpoint {
            self.store.insert_revocation_checkpoint(cp)?;
        }
        let hashes_match = self.store.revocations().set_hash() == bundle.rev_set_hash
            && self.store.issuances().set_hash() == bundle.iss_set_hash;
        Ok(StateSyncStepOutcome {
            inserted_revocations,
            inserted_issuances,
            rev_has_more: validated.rev_has_more,
            iss_has_more: validated.iss_has_more,
            next_rev_cursor: validated.last_rev_digest,
            next_iss_cursor: validated.last_iss_digest,
            hashes_match,
            had_page_error: validated.page_error.is_some(),
        })
    }

    /// Process any inbound query across all four queues enforcing pre-auth verification,
    /// `InFlightByteBudget`, `PostAuthSenderLimiter`, persistent replay checks, and `SignedAckV2`.
    pub fn handle_inbound_query(
        &mut self,
        expected_purpose: Purpose,
        raw: &[u8],
        now_unix: u64,
    ) -> InboundAction {
        let Some(_budget) = self.byte_budget.try_acquire(raw.len()) else {
            return InboundAction::SilentDrop;
        };
        let hpke_keys = self.identity.hpke_keys();
        let ctx = VerifyEnvelopeContext {
            expected_purpose,
            expected_cluster: self.identity.cluster_id,
            local_node: &self.identity.local_node,
            ca_cert_der: &self.identity.ca_cert_der,
            revocations: self.store.revocations(),
            issuances: self.store.issuances(),
            trust_state: self.store.trust_state(),
            now_unix,
        };
        let decision = receive_envelope(
            raw,
            &ctx,
            &mut self.replay_cache,
            expected_purpose.hpke_required().then_some(&hpke_keys),
        );
        match decision {
            ReceiveDecision::Drop(_) | ReceiveDecision::InFlight(_) => InboundAction::SilentDrop,
            ReceiveDecision::Cached(meta, cached) => {
                if !expected_purpose.ack_allowed()
                    || !self.sender_limiter.allow_overloaded_ack(&meta.sender_node)
                {
                    return InboundAction::SilentDrop;
                }
                match sign_ack(
                    &meta,
                    &self.identity.local_node,
                    &self.identity.leaf_cert_der,
                    &self.identity.ed25519_key,
                    cached.status,
                    cached.subcode,
                    now_unix,
                    cached.detail_cbor,
                ) {
                    Ok((_, bytes)) => InboundAction::ReplyBytes(bytes),
                    Err(_) => InboundAction::SilentDrop,
                }
            }
            ReceiveDecision::Reject(post_err) => {
                if let Some((status, subcode)) = post_err.suggested_ack
                    && expected_purpose.ack_allowed()
                    && self
                        .sender_limiter
                        .allow_overloaded_ack(&post_err.meta.sender_node)
                {
                    return match sign_ack(
                        &post_err.meta,
                        &self.identity.local_node,
                        &self.identity.leaf_cert_der,
                        &self.identity.ed25519_key,
                        status,
                        subcode,
                        now_unix,
                        Vec::new(),
                    ) {
                        Ok((_, bytes)) => InboundAction::ReplyBytes(bytes),
                        Err(_) => InboundAction::SilentDrop,
                    };
                }
                InboundAction::SilentDrop
            }
            ReceiveDecision::Accepted { opened, permit } => {
                let sender = opened.envelope.sender_node.clone();
                let Some(_sender_permit) = self.sender_limiter.try_acquire_sender(&sender) else {
                    self.replay_cache.cancel(permit);
                    return InboundAction::SilentDrop;
                };
                self.peers.observe_cert(
                    sender.clone(),
                    opened.envelope.sender_cert_der.clone(),
                    opened.sender_cert.clone(),
                    now_unix,
                );
                let meta = un_agent_link_protocol::error::VerifiedEnvelopeMeta {
                    purpose: opened.envelope.purpose,
                    cluster_id: opened.envelope.cluster_id,
                    sender_node: sender.clone(),
                    nonce: opened.envelope.nonce,
                    request_hash: opened.request_hash,
                    issued_at: opened.envelope.issued_at,
                };

                // Persistent replay check across daemon restarts.
                if expected_purpose.ack_allowed() {
                    match self.store.check_or_insert_replay(
                        &sender,
                        meta.nonce,
                        expected_purpose.code(),
                        meta.request_hash,
                        opened.envelope.expires_at,
                    ) {
                        Ok(ReplayCheckResult::New) => {}
                        Ok(ReplayCheckResult::Duplicate {
                            ack_cbor: Some(bytes),
                        }) => {
                            self.replay_cache.finish(
                                permit,
                                CachedOutcome {
                                    status: AckStatus::Duplicate,
                                    subcode: AckSubcode::None,
                                    detail_cbor: Vec::new(),
                                },
                            );
                            return InboundAction::ReplyBytes(bytes);
                        }
                        Ok(ReplayCheckResult::Duplicate { ack_cbor: None }) => {
                            self.replay_cache.cancel(permit);
                            return InboundAction::SilentDrop;
                        }
                        Ok(ReplayCheckResult::HashMismatch) => {
                            self.replay_cache.cancel(permit);
                            return self.emit_signed_ack(
                                &meta,
                                AckStatus::Invalid,
                                AckSubcode::ReplayMismatch,
                                Vec::new(),
                                now_unix,
                            );
                        }
                        Err(_) => {
                            self.replay_cache.cancel(permit);
                            return InboundAction::SilentDrop;
                        }
                    }
                }

                match opened.payload {
                    PayloadV2::Info(info) => {
                        if matches!(*info, InfoMessageV2::Query) {
                            let snap = self.build_local_snapshot(Some(meta.nonce), now_unix);
                            let sealed = seal_envelope(SealEnvelopeParams {
                                cluster_id: self.identity.cluster_id,
                                sender_node: &self.identity.local_node,
                                sender_cert_der: &self.identity.leaf_cert_der,
                                sender_key: &self.identity.ed25519_key,
                                target: EnvelopeTarget::UnencryptedNode(&sender),
                                allow_artifact_compression: false,
                                issued_at: now_unix,
                                ttl_secs: Purpose::Info.default_ttl_secs(),
                                nonce: None,
                                payload: &PayloadV2::Info(Box::new(InfoMessageV2::Snapshot(
                                    Box::new(snap),
                                ))),
                            });
                            self.replay_cache.finish(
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
                        self.replay_cache.cancel(permit);
                        InboundAction::SilentDrop
                    }
                    PayloadV2::StateSync(msg) => {
                        if !self.store.trust_state().allows_inbound_state_sync(false) {
                            self.replay_cache.cancel(permit);
                            return InboundAction::SilentDrop;
                        }
                        let StateSyncMessageV2::Request(req) = *msg else {
                            self.replay_cache.cancel(permit);
                            return InboundAction::SilentDrop;
                        };
                        let rev_res = if req.rev_max_entries == 0 {
                            Ok((Vec::new(), false))
                        } else {
                            self.store
                                .revocations()
                                .page_after(req.rev_after_digest, req.rev_max_entries as usize)
                        };
                        let iss_res = if req.iss_max_entries == 0 {
                            Ok((Vec::new(), false))
                        } else {
                            self.store
                                .issuances()
                                .page_after(req.iss_after_digest, req.iss_max_entries as usize)
                        };
                        let (Ok((rev_entries, rev_has_more)), Ok((iss_events, iss_has_more))) =
                            (rev_res, iss_res)
                        else {
                            self.replay_cache.cancel(permit);
                            return InboundAction::SilentDrop;
                        };
                        let bundle = StateSyncBundleV2 {
                            in_reply_to: meta.nonce,
                            rev_total: self.store.revocations().len() as u64,
                            rev_set_hash: self.store.revocations().set_hash(),
                            rev_has_more,
                            rev_entries,
                            iss_total: self.store.issuances().len() as u64,
                            iss_set_hash: self.store.issuances().set_hash(),
                            iss_has_more,
                            iss_events,
                            issuer_epoch: self
                                .store
                                .issuer_epochs()
                                .current_active()
                                .ok()
                                .flatten()
                                .cloned(),
                            cert_epoch: self.store.latest_cert_epoch().cloned(),
                            revocation_checkpoint: self.store.latest_checkpoint().cloned(),
                        };
                        let sealed = seal_envelope(SealEnvelopeParams {
                            cluster_id: self.identity.cluster_id,
                            sender_node: &self.identity.local_node,
                            sender_cert_der: &self.identity.leaf_cert_der,
                            sender_key: &self.identity.ed25519_key,
                            target: EnvelopeTarget::UnencryptedNode(&sender),
                            allow_artifact_compression: false,
                            issued_at: now_unix,
                            ttl_secs: Purpose::StateSync.default_ttl_secs(),
                            nonce: None,
                            payload: &PayloadV2::StateSync(Box::new(StateSyncMessageV2::Bundle(
                                Box::new(bundle),
                            ))),
                        });
                        self.replay_cache.finish(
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
                        let local = self.identity.local_node.clone();
                        let res = self.store.apply_inbound_deliver(
                            &sender,
                            &local,
                            &deliver,
                            opened.envelope.issued_at,
                            now_unix,
                        );
                        let (status, subcode) = match res {
                            Ok(DeliverApplyOutcome::Applied) => {
                                if let Some(ref notify) = self.sse_notifier {
                                    let agent = deliver
                                        .to_mailbox_id
                                        .as_str()
                                        .strip_prefix('~')
                                        .and_then(|r| r.split('/').next())
                                        .unwrap_or(deliver.to_mailbox_id.as_str());
                                    let kind = match deliver.kind {
                                        DeliverKind::Ask => "ask",
                                        DeliverKind::Reply => "reply",
                                        DeliverKind::Receipt => "receipt",
                                    };
                                    let msg = serde_json::json!({
                                        "event": kind,
                                        "request_id": deliver.request_id.as_str(),
                                        "sender_node": sender.as_str(),
                                        "trust": "untrusted_peer",
                                    })
                                    .to_string();
                                    notify(agent, &msg);
                                }
                                (AckStatus::Ok, AckSubcode::None)
                            }
                            Ok(DeliverApplyOutcome::Duplicate) => {
                                (AckStatus::Duplicate, AckSubcode::None)
                            }
                            Ok(DeliverApplyOutcome::IdConflict) => {
                                (AckStatus::Invalid, AckSubcode::IdConflict)
                            }
                            Ok(DeliverApplyOutcome::Expired)
                            | Ok(DeliverApplyOutcome::AlreadyAnswered)
                            | Ok(DeliverApplyOutcome::Closed) => {
                                (AckStatus::Rejected, AckSubcode::RequestClosed)
                            }
                            Ok(DeliverApplyOutcome::NotFound)
                            | Ok(DeliverApplyOutcome::UnauthorizedParticipant) => {
                                (AckStatus::Rejected, AckSubcode::MailboxNotFound)
                            }
                            Err(_) => (AckStatus::Rejected, AckSubcode::RequestClosed),
                        };
                        self.finish_and_persist_ack(
                            permit,
                            &meta,
                            status,
                            subcode,
                            Vec::new(),
                            now_unix,
                        )
                    }
                    PayloadV2::Progress(prog) => {
                        let local = self.identity.local_node.clone();
                        let res = self
                            .store
                            .apply_inbound_progress(&sender, &local, &prog, now_unix);
                        let (status, subcode) = match res {
                            Ok(ProgressApplyOutcome::Accepted) => (AckStatus::Ok, AckSubcode::None),
                            Ok(ProgressApplyOutcome::Duplicate)
                            | Ok(ProgressApplyOutcome::SuppressedDuplicate) => {
                                (AckStatus::Duplicate, AckSubcode::None)
                            }
                            Ok(ProgressApplyOutcome::StaleSeq) => {
                                (AckStatus::Invalid, AckSubcode::None)
                            }
                            Ok(ProgressApplyOutcome::Expired)
                            | Ok(ProgressApplyOutcome::Closed) => {
                                (AckStatus::Rejected, AckSubcode::RequestClosed)
                            }
                            Ok(ProgressApplyOutcome::NotFound)
                            | Ok(ProgressApplyOutcome::UnauthorizedParticipant) => {
                                (AckStatus::Rejected, AckSubcode::MailboxNotFound)
                            }
                            Err(_) => (AckStatus::Rejected, AckSubcode::RequestClosed),
                        };
                        self.finish_and_persist_ack(
                            permit,
                            &meta,
                            status,
                            subcode,
                            Vec::new(),
                            now_unix,
                        )
                    }
                    PayloadV2::Artifact(art) => {
                        let local = self.identity.local_node.clone();
                        // Either asker or target may attach an artifact (§8.5):
                        // locate the consultation whether local_node or sender_node initiated it.
                        let asker = if self
                            .store
                            .get_consultation(&local, &art.request_id)
                            .ok()
                            .flatten()
                            .is_some()
                        {
                            local.clone()
                        } else {
                            sender.clone()
                        };
                        let res = stage_and_commit_artifact(
                            &mut self.store,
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
                                (AckStatus::Invalid, AckSubcode::IdConflict, Vec::new())
                            }
                            Ok(ArtifactStoreOutcome::InProgress)
                            | Err(V2StoreError::QuotaExceeded) => {
                                (AckStatus::Overloaded, AckSubcode::QuotaExceeded, Vec::new())
                            }
                            Err(V2StoreError::UnauthorizedOrClosed) => {
                                (AckStatus::Rejected, AckSubcode::RequestClosed, Vec::new())
                            }
                            Err(_) => (AckStatus::Rejected, AckSubcode::None, Vec::new()),
                        };
                        self.finish_and_persist_ack(
                            permit, &meta, status, subcode, detail, now_unix,
                        )
                    }
                    PayloadV2::CaRenew(req) => {
                        let (status, subcode, detail) =
                            self.handle_ca_renew(&sender, &opened.sender_cert, &req, now_unix);
                        self.finish_and_persist_ack(
                            permit, &meta, status, subcode, detail, now_unix,
                        )
                    }
                    PayloadV2::CaRenewCommit(commit) => {
                        let sender_cert_sha = sha256(&opened.envelope.sender_cert_der);
                        let (status, subcode) = if sender_cert_sha != commit.new_cert_sha256 {
                            (AckStatus::Invalid, AckSubcode::IdConflict)
                        } else {
                            match self.store.record_issuer_renewal_commit(
                                &sender,
                                commit.renewal_id,
                                sender_cert_sha,
                                now_unix,
                            ) {
                                Ok(_) => (AckStatus::Ok, AckSubcode::None),
                                Err(_) => (AckStatus::Rejected, AckSubcode::IdConflict),
                            }
                        };
                        self.finish_and_persist_ack(
                            permit,
                            &meta,
                            status,
                            subcode,
                            Vec::new(),
                            now_unix,
                        )
                    }
                }
            }
        }
    }

    fn handle_ca_renew(
        &mut self,
        sender: &NodeName,
        old_leaf: &VerifiedLeafCert,
        req: &un_agent_link_protocol::payloads::RenewRequestV2,
        now_unix: u64,
    ) -> (AckStatus, AckSubcode, Vec<u8>) {
        if !self.store.can_issue() {
            return (AckStatus::Rejected, AckSubcode::NotActiveIssuer, Vec::new());
        }
        let Some(ref ca_key) = self.identity.ca_key else {
            return (AckStatus::Rejected, AckSubcode::NotActiveIssuer, Vec::new());
        };
        if req.verify_pop(self.identity.cluster_id, sender).is_err() {
            return (AckStatus::Invalid, AckSubcode::None, Vec::new());
        }
        let Ok(Some(issuer_epoch)) = self
            .store
            .issuer_epochs()
            .current_active()
            .map(|o| o.cloned())
        else {
            return (AckStatus::Rejected, AckSubcode::NotActiveIssuer, Vec::new());
        };
        let Some(cert_epoch) = self.store.latest_cert_epoch().cloned() else {
            return (AckStatus::Rejected, AckSubcode::NotActiveIssuer, Vec::new());
        };
        let Ok(new_serial) =
            generate_unique_serial(self.store.revocations(), self.store.issuances())
        else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let Some(next_seq) = old_leaf.ext.cert_seq.checked_add(1) else {
            return (AckStatus::Invalid, AckSubcode::None, Vec::new());
        };
        let ext = LeafExtV2 {
            cert_seq: next_seq,
            enc_x25519_pub: req.new_enc_x25519_pub,
            initial_pubkey_sha256: old_leaf.ext.initial_pubkey_sha256,
        };
        let Ok(new_cert_der) = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &self.identity.ca_cert_der,
            ca_key,
            node_name: sender,
            leaf_ed25519_pub: &req.new_ed25519_pubkey,
            ext: &ext,
            serial: new_serial,
            not_before_unix: now_unix.saturating_sub(60),
            not_after_unix: now_unix.saturating_add(DEFAULT_RENEWED_LEAF_TTL_SECS),
        }) else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let Ok(new_leaf) =
            verify_leaf_cert(&self.identity.ca_cert_der, &new_cert_der, sender, now_unix)
        else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let new_cert_sha = sha256(&new_cert_der);
        let Ok(iss_ev) = IssuanceEventV2::sign(
            ca_key,
            self.identity.cluster_id,
            sender.clone(),
            old_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&req.new_ed25519_pubkey),
            new_leaf.serial,
            next_seq,
            IssuanceKind::Renew,
            new_leaf.not_after,
            self.identity.local_node.clone(),
            issuer_epoch.issuer_epoch,
            now_unix,
        ) else {
            return (AckStatus::Rejected, AckSubcode::None, Vec::new());
        };
        let Ok(resp) = RenewResponseV2::sign(
            ca_key,
            self.identity.cluster_id,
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
        match self.store.record_issuer_renewal(
            sender,
            old_leaf.serial,
            old_leaf.not_after,
            req.renewal_id,
            iss_ev,
            new_cert_sha,
            &resp_cbor,
            now_unix,
        ) {
            Ok(IssuerRenewalOutcome::Issued) => (AckStatus::Ok, AckSubcode::None, resp_cbor),
            Ok(IssuerRenewalOutcome::IdempotentRetry(cached)) => {
                (AckStatus::Duplicate, AckSubcode::None, cached)
            }
            Err(V2StoreError::RenewalConflict) => {
                (AckStatus::Invalid, AckSubcode::IdConflict, Vec::new())
            }
            Err(_) => (AckStatus::Rejected, AckSubcode::None, Vec::new()),
        }
    }

    /// Process overdue committed renewals (`+60s`) and expired uncommitted renewals (`+3600s`).
    pub fn process_due_renewal_revocations(
        &mut self,
        now_unix: u64,
    ) -> Result<usize, V2StoreError> {
        let Some(ref ca_key) = self.identity.ca_key else {
            return Ok(0);
        };
        let due = self.store.due_renewal_revocations(now_unix)?;
        let mut count = 0usize;
        for item in due {
            let entry = RevocationEntryV2::sign(
                ca_key,
                self.identity.cluster_id,
                un_agent_link_protocol::state::RevocationScope::Certificate,
                item.node_name.clone(),
                None,
                Some(item.old_cert_serial),
                self.identity.local_node.clone(),
                now_unix,
                "renewed predecessor certificate".to_owned(),
                item.old_cert_not_after,
            )?;
            self.store
                .mark_renewal_revoked(&item.node_name, item.old_cert_serial, entry)?;
            count += 1;
        }
        Ok(count)
    }

    fn finish_and_persist_ack(
        &mut self,
        permit: un_agent_link_protocol::envelope::ReplayPermit,
        meta: &un_agent_link_protocol::error::VerifiedEnvelopeMeta,
        status: AckStatus,
        subcode: AckSubcode,
        detail_cbor: Vec<u8>,
        now_unix: u64,
    ) -> InboundAction {
        let action = self.emit_signed_ack(meta, status, subcode, detail_cbor.clone(), now_unix);
        if let InboundAction::ReplyBytes(ref ack_bytes) = action {
            let _ = self
                .store
                .store_replay_ack(&meta.sender_node, meta.nonce, ack_bytes);
        }
        self.replay_cache.finish(
            permit,
            CachedOutcome {
                status,
                subcode,
                detail_cbor,
            },
        );
        action
    }

    fn emit_signed_ack(
        &self,
        meta: &un_agent_link_protocol::error::VerifiedEnvelopeMeta,
        status: AckStatus,
        subcode: AckSubcode,
        detail_cbor: Vec<u8>,
        now_unix: u64,
    ) -> InboundAction {
        match sign_ack(
            meta,
            &self.identity.local_node,
            &self.identity.leaf_cert_der,
            &self.identity.ed25519_key,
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

/// Handles to the 4 separated inbound worker tasks. Dropping or calling `abort_all` stops them.
pub struct WorkerHandles {
    tasks: Vec<JoinHandle<()>>,
}

impl WorkerHandles {
    pub fn abort_all(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for WorkerHandles {
    fn drop(&mut self) {
        self.abort_all();
    }
}

fn dispatch_inbound_item(runtime: &Arc<Mutex<V2DaemonRuntime>>, item: InboundItem, now_unix: u64) {
    match item {
        InboundItem::Publication(pub_item) => {
            if pub_item.key.purpose() == Purpose::Info {
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                let _ = rt.handle_inbound_info_put(&pub_item.payload, now_unix);
            }
        }
        InboundItem::Query(query) => {
            let purpose = query.key.purpose();
            let action = {
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.handle_inbound_query(purpose, &query.payload, now_unix)
            };
            if let InboundAction::ReplyBytes(bytes) = action {
                let _ = query.reply.send(bytes);
            }
        }
    }
}

/// Spawn 4 isolated inbound worker tasks bound to an `InMemoryNode` (works without `zenoh` feature).
pub fn spawn_in_memory_workers(
    node: Arc<InMemoryNode>,
    runtime: Arc<Mutex<V2DaemonRuntime>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> WorkerHandles {
    let mut tasks = Vec::with_capacity(4);
    {
        let (n, r, c) = (node.clone(), runtime.clone(), clock.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_control().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    {
        let (n, r, c) = (node.clone(), runtime.clone(), clock.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_deliver().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    {
        let (n, r, c) = (node.clone(), runtime.clone(), clock.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_artifact().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    {
        let (n, r, c) = (node, runtime, clock);
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_admin_and_sync().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    WorkerHandles { tasks }
}

/// Spawn 4 isolated inbound worker tasks bound to real Zenoh `InboundReceivers`.
#[cfg(feature = "zenoh")]
pub fn spawn_zenoh_workers(
    receivers: un_agent_link_zenoh::InboundReceivers,
    runtime: Arc<Mutex<V2DaemonRuntime>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> WorkerHandles {
    let rx = Arc::new(receivers);
    let mut tasks = Vec::with_capacity(4);
    {
        let (n, r, c) = (rx.clone(), runtime.clone(), clock.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_control().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    {
        let (n, r, c) = (rx.clone(), runtime.clone(), clock.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_deliver().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    {
        let (n, r, c) = (rx.clone(), runtime.clone(), clock.clone());
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_artifact().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    {
        let (n, r, c) = (rx, runtime, clock);
        tasks.push(tokio::spawn(async move {
            while let Some(item) = n.recv_admin_and_sync().await {
                dispatch_inbound_item(&r, item.item, c());
            }
        }));
    }
    WorkerHandles { tasks }
}
