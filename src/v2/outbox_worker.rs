//! Durable outbound delivery worker for Protocol v2 (`docs/zenoh-transport.md` §4).
//!
//! Claims pending `outbox` rows from `V2Store`, fans them out concurrently under bounded
//! concurrency and per-destination scheduler limits, never holds SQLite or identity locks
//! across `.await`, refreshes peer certificates on cache miss or `StaleRecipientKey`, and
//! validates `SignedAckV2` before committing terminal `delivered` / `failed` transitions.

#![forbid(unsafe_code)]

use crate::v2::artifact_journal::ARTIFACT_POST_ANSWER_WINDOW_SECS;
use crate::v2::mcp_http::OutboundMcpEvent;
use crate::v2::runtime::V2DaemonRuntime;
use crate::v2::store::{
    ConsultationState, DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS, OutboxItem, OutboxKind,
};
use serde::Deserialize;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use un_agent_link_protocol::crypto::sha256;
use un_agent_link_protocol::envelope::{
    EnvelopeTarget, PayloadV2, SealEnvelopeParams, seal_envelope, verify_ack,
};
use un_agent_link_protocol::identity::{MailboxId, SafeFilename};
use un_agent_link_protocol::payloads::{ArtifactAckDetailV2, ArtifactV2, DeliverKind, DeliverV2};
use un_agent_link_protocol::{AckStatus, AckSubcode, MAX_CONSULTATION_TTL_SECS, Purpose};
use un_agent_link_zenoh::{InMemoryNode, KeyExprV2, TransportError, WildcardReply};

const DEFAULT_REPLY_TTL_GRACE_SECS: u64 = 60;

/// Minimal async transport surface required by the durable outbox delivery worker.
pub trait V2OutboundTransport: Send + Sync + 'static {
    fn put_info<'a>(
        &'a self,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>>;

    fn get_unicast<'a>(
        &'a self,
        key: KeyExprV2,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a>>;

    fn get_wildcard_info<'a>(
        &'a self,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WildcardReply>, TransportError>> + Send + 'a>>;
}

/// Thread-safe handle allowing live TLS reload to swap the active outbound transport
/// without holding a lock across any `.await` boundary.
pub struct SwappableOutboundTransport {
    inner: std::sync::RwLock<Arc<dyn V2OutboundTransport>>,
}

impl SwappableOutboundTransport {
    pub fn new(initial: Arc<dyn V2OutboundTransport>) -> Self {
        Self {
            inner: std::sync::RwLock::new(initial),
        }
    }

    pub fn swap(&self, next: Arc<dyn V2OutboundTransport>) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = next;
    }

    fn current(&self) -> Arc<dyn V2OutboundTransport> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl V2OutboundTransport for SwappableOutboundTransport {
    fn put_info<'a>(
        &'a self,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>> {
        let t = self.current();
        Box::pin(async move { t.put_info(payload).await })
    }

    fn get_unicast<'a>(
        &'a self,
        key: KeyExprV2,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a>> {
        let t = self.current();
        Box::pin(async move { t.get_unicast(key, payload, timeout).await })
    }

    fn get_wildcard_info<'a>(
        &'a self,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WildcardReply>, TransportError>> + Send + 'a>> {
        let t = self.current();
        Box::pin(async move { t.get_wildcard_info(payload, timeout).await })
    }
}

impl V2OutboundTransport for InMemoryNode {
    fn put_info<'a>(
        &'a self,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>> {
        Box::pin(InMemoryNode::put_info(self, payload))
    }

    fn get_unicast<'a>(
        &'a self,
        key: KeyExprV2,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a>> {
        Box::pin(async move { InMemoryNode::get_unicast(self, &key, payload, timeout).await })
    }

    fn get_wildcard_info<'a>(
        &'a self,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WildcardReply>, TransportError>> + Send + 'a>> {
        Box::pin(InMemoryNode::get_wildcard_info(self, payload, timeout))
    }
}

#[cfg(feature = "zenoh")]
impl V2OutboundTransport for un_agent_link_zenoh::OutboundClient {
    fn put_info<'a>(
        &'a self,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>> {
        Box::pin(un_agent_link_zenoh::OutboundClient::put_info(self, payload))
    }

    fn get_unicast<'a>(
        &'a self,
        key: KeyExprV2,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a>> {
        Box::pin(async move {
            un_agent_link_zenoh::OutboundClient::get_unicast(self, &key, payload, timeout).await
        })
    }

    fn get_wildcard_info<'a>(
        &'a self,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WildcardReply>, TransportError>> + Send + 'a>> {
        Box::pin(un_agent_link_zenoh::OutboundClient::get_wildcard_info(
            self, payload, timeout,
        ))
    }
}

/// Tuning parameters for the durable outbox delivery worker.
#[derive(Debug, Clone)]
pub struct OutboxWorkerConfig {
    pub poll_interval: Duration,
    pub rpc_timeout: Duration,
    pub batch_size: usize,
    pub max_attempts: u64,
    pub base_backoff_secs: u64,
    pub max_backoff_secs: u64,
    pub max_concurrent_deliveries: usize,
    pub in_flight_lease_secs: u64,
}

impl Default for OutboxWorkerConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(1),
            rpc_timeout: Duration::from_secs(5),
            batch_size: 16,
            max_attempts: 10,
            base_backoff_secs: 1,
            max_backoff_secs: 60,
            max_concurrent_deliveries: 16,
            in_flight_lease_secs: DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS,
        }
    }
}

/// Outcome counters returned by `process_due_outbox_once`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OutboxDispatchStats {
    pub claimed: usize,
    pub delivered: usize,
    pub retried: usize,
    pub failed: usize,
    pub stale_discarded: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemOutcome {
    Delivered,
    Retried,
    Failed,
    StaleDiscarded,
}

/// Handle to a running background outbox delivery worker.
pub struct OutboxWorkerHandle {
    pub notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl OutboxWorkerHandle {
    pub fn abort_all(&self) {
        let _ = self.shutdown_tx.send(true);
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for OutboxWorkerHandle {
    fn drop(&mut self) {
        self.abort_all();
    }
}

#[derive(Debug, Deserialize)]
struct AskPayloadJson {
    from_mailbox_id: String,
    to_mailbox_id: String,
    body_utf8: String,
    #[serde(default)]
    from_banner: Option<String>,
    expires_at: u64,
}

#[derive(Debug, Deserialize)]
struct ReplyPayloadJson {
    from_mailbox_id: String,
    to_mailbox_id: String,
    body_utf8: String,
    #[serde(default)]
    consultation_expires_at: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ArtifactPayloadJson {
    sha256_hex: String,
}

enum PreparedDelivery {
    AlreadyDelivered,
    TerminalFail,
    RetryLater,
    Send {
        key: KeyExprV2,
        payload: Box<PayloadV2>,
        allow_artifact_compression: bool,
        ttl_secs: u64,
        deadline_unix: u64,
        expected_artifact_sha256: Option<[u8; 32]>,
    },
}

fn compute_backoff_secs(attempt: u64, base_secs: u64, max_secs: u64) -> u64 {
    let base = base_secs.max(1);
    let max = max_secs.max(base);
    let shift = attempt.saturating_sub(1).min(30) as u32;
    base.saturating_mul(1u64 << shift).min(max)
}

fn mark_delivered(runtime: &V2DaemonRuntime, item: &OutboxItem, now: u64) -> ItemOutcome {
    let updated = runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_outbox_delivered(item.id, item.attempts, now)
        .unwrap_or(false);
    if updated {
        ItemOutcome::Delivered
    } else {
        ItemOutcome::StaleDiscarded
    }
}

fn mark_failed(runtime: &V2DaemonRuntime, item: &OutboxItem, now: u64) -> ItemOutcome {
    let updated = runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_outbox_failed(item.id, item.attempts, now)
        .unwrap_or(false);
    if updated {
        ItemOutcome::Failed
    } else {
        ItemOutcome::StaleDiscarded
    }
}

fn defer_trust_hold(runtime: &V2DaemonRuntime, item: &OutboxItem, now: u64) -> ItemOutcome {
    let updated = runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .defer_outbox_trust_hold(item.id, item.attempts, now.saturating_add(5), now)
        .unwrap_or(false);
    if updated {
        ItemOutcome::Retried
    } else {
        ItemOutcome::StaleDiscarded
    }
}

fn mark_retry_until_deadline(
    runtime: &V2DaemonRuntime,
    item: &OutboxItem,
    cfg: &OutboxWorkerConfig,
    now: u64,
    deadline_unix: u64,
    override_delay_secs: Option<u64>,
) -> ItemOutcome {
    if now >= deadline_unix {
        return mark_failed(runtime, item, now);
    }
    let delay = override_delay_secs.unwrap_or_else(|| {
        compute_backoff_secs(item.attempts, cfg.base_backoff_secs, cfg.max_backoff_secs)
    });
    let next_at = now.saturating_add(delay).min(deadline_unix);
    let updated = runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_outbox_retry(item.id, item.attempts, next_at, now)
        .unwrap_or(false);
    if updated {
        ItemOutcome::Retried
    } else {
        ItemOutcome::StaleDiscarded
    }
}

fn mark_retry_or_fail(
    runtime: &V2DaemonRuntime,
    item: &OutboxItem,
    cfg: &OutboxWorkerConfig,
    now: u64,
    override_delay_secs: Option<u64>,
) -> ItemOutcome {
    if item.attempts >= cfg.max_attempts {
        return mark_failed(runtime, item, now);
    }
    let delay = override_delay_secs.unwrap_or_else(|| {
        compute_backoff_secs(item.attempts, cfg.base_backoff_secs, cfg.max_backoff_secs)
    });
    let next_at = now.saturating_add(delay);
    let updated = runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_outbox_retry(item.id, item.attempts, next_at, now)
        .unwrap_or(false);
    if updated {
        ItemOutcome::Retried
    } else {
        ItemOutcome::StaleDiscarded
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn refresh_peer_info<T: V2OutboundTransport>(
    runtime: &V2DaemonRuntime,
    transport: &T,
    target: &un_agent_link_protocol::NodeName,
    timeout: Duration,
    now: u64,
) -> bool {
    let cluster_id = runtime
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .cluster_id;
    let Ok(query_env) = runtime.build_info_query(Some(target), now) else {
        return false;
    };
    let query_nonce = query_env.envelope.nonce;
    let key = KeyExprV2::info(cluster_id, target.clone());
    let Ok(reply_bytes) = transport.get_unicast(key, query_env.encoded, timeout).await else {
        return false;
    };
    runtime.apply_info_query_reply(&reply_bytes, Some(target), query_nonce, now)
}

async fn prepare_delivery(
    runtime: &V2DaemonRuntime,
    item: &OutboxItem,
    cluster_id: un_agent_link_protocol::ClusterId,
    now: u64,
) -> PreparedDelivery {
    match item.kind {
        OutboxKind::Ask => {
            let Ok(p) = serde_json::from_str::<AskPayloadJson>(&item.payload_json) else {
                return PreparedDelivery::TerminalFail;
            };
            if p.expires_at <= now {
                return PreparedDelivery::TerminalFail;
            }
            let Some(transfer_id) = item.transfer_id else {
                return PreparedDelivery::TerminalFail;
            };
            let (Ok(from_mb), Ok(to_mb)) = (
                MailboxId::parse(&p.from_mailbox_id),
                MailboxId::parse(&p.to_mailbox_id),
            ) else {
                return PreparedDelivery::TerminalFail;
            };
            let state = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                match s.get_consultation(&item.asker_node, &item.request_id) {
                    Ok(opt) => opt.map(|c| c.effective_state(now)),
                    Err(_) => return PreparedDelivery::RetryLater,
                }
            };
            match state {
                Some(ConsultationState::Answered) => return PreparedDelivery::AlreadyDelivered,
                Some(ConsultationState::Expired | ConsultationState::Cancelled) | None => {
                    return PreparedDelivery::TerminalFail;
                }
                Some(ConsultationState::Open) => {}
            }
            let deliver = DeliverV2 {
                kind: DeliverKind::Ask,
                transfer_id,
                request_id: item.request_id.clone(),
                from_mailbox_id: from_mb,
                to_mailbox_id: to_mb,
                body_utf8: p.body_utf8,
                consultation_expires_at: p.expires_at,
                from_banner: p.from_banner,
            };
            PreparedDelivery::Send {
                key: KeyExprV2::deliver(cluster_id, item.target_node.clone()),
                payload: Box::new(PayloadV2::Deliver(deliver)),
                allow_artifact_compression: false,
                ttl_secs: Purpose::Deliver.default_ttl_secs(),
                deadline_unix: p.expires_at,
                expected_artifact_sha256: None,
            }
        }
        OutboxKind::Reply => {
            let Ok(p) = serde_json::from_str::<ReplyPayloadJson>(&item.payload_json) else {
                return PreparedDelivery::TerminalFail;
            };
            let Some(transfer_id) = item.transfer_id else {
                return PreparedDelivery::TerminalFail;
            };
            let (Ok(from_mb), Ok(to_mb)) = (
                MailboxId::parse(&p.from_mailbox_id),
                MailboxId::parse(&p.to_mailbox_id),
            ) else {
                return PreparedDelivery::TerminalFail;
            };
            let c = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                match s.get_consultation(&item.asker_node, &item.request_id) {
                    Ok(Some(rec)) => rec,
                    Ok(None) => return PreparedDelivery::TerminalFail,
                    Err(_) => return PreparedDelivery::RetryLater,
                }
            };
            // Preserve the immutable enqueue-time `consultation_expires_at` so retries of the
            // same `transfer_id` keep an identical canonical `DeliverV2` plaintext hash.
            let expires_at = match p.consultation_expires_at {
                Some(ts) => ts,
                None => c
                    .expires_at
                    .min(now.saturating_add(MAX_CONSULTATION_TTL_SECS)),
            };
            if c.expires_at <= now && !(c.state == ConsultationState::Answered && expires_at > now)
            {
                return PreparedDelivery::TerminalFail;
            }
            let deliver = DeliverV2 {
                kind: DeliverKind::Reply,
                transfer_id,
                request_id: item.request_id.clone(),
                from_mailbox_id: from_mb,
                to_mailbox_id: to_mb,
                body_utf8: p.body_utf8,
                consultation_expires_at: expires_at,
                from_banner: None,
            };
            PreparedDelivery::Send {
                key: KeyExprV2::deliver(cluster_id, item.target_node.clone()),
                payload: Box::new(PayloadV2::Deliver(deliver)),
                allow_artifact_compression: false,
                ttl_secs: Purpose::Deliver.default_ttl_secs(),
                deadline_unix: c.expires_at.max(expires_at),
                expected_artifact_sha256: None,
            }
        }
        OutboxKind::Receipt => {
            let Ok(p) = serde_json::from_str::<ReplyPayloadJson>(&item.payload_json) else {
                return PreparedDelivery::TerminalFail;
            };
            let Some(transfer_id) = item.transfer_id else {
                return PreparedDelivery::TerminalFail;
            };
            let (Ok(from_mb), Ok(to_mb)) = (
                MailboxId::parse(&p.from_mailbox_id),
                MailboxId::parse(&p.to_mailbox_id),
            ) else {
                return PreparedDelivery::TerminalFail;
            };
            let expires_at = p
                .consultation_expires_at
                .unwrap_or_else(|| item.created_at.saturating_add(DEFAULT_REPLY_TTL_GRACE_SECS));
            let deliver = DeliverV2 {
                kind: DeliverKind::Receipt,
                transfer_id,
                request_id: item.request_id.clone(),
                from_mailbox_id: from_mb,
                to_mailbox_id: to_mb,
                body_utf8: String::new(),
                consultation_expires_at: expires_at,
                from_banner: None,
            };
            PreparedDelivery::Send {
                key: KeyExprV2::deliver(cluster_id, item.target_node.clone()),
                payload: Box::new(PayloadV2::Deliver(deliver)),
                allow_artifact_compression: false,
                ttl_secs: Purpose::Deliver.default_ttl_secs(),
                deadline_unix: expires_at,
                expected_artifact_sha256: None,
            }
        }
        OutboxKind::Artifact => {
            let Some(ref safe_name_s) = item.safe_filename else {
                return PreparedDelivery::TerminalFail;
            };
            let Ok(safe_filename) = SafeFilename::parse(safe_name_s) else {
                return PreparedDelivery::TerminalFail;
            };
            let Ok(p) = serde_json::from_str::<ArtifactPayloadJson>(&item.payload_json) else {
                return PreparedDelivery::TerminalFail;
            };
            let Some(expected_sha) = decode_hex_32(&p.sha256_hex) else {
                return PreparedDelivery::TerminalFail;
            };
            let (meta, deadline_unix) = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                let meta =
                    match s.get_committed_artifact(&item.asker_node, &item.request_id, safe_name_s)
                    {
                        Ok(Some(m)) => m,
                        Ok(None) => return PreparedDelivery::TerminalFail,
                        Err(_) => return PreparedDelivery::RetryLater,
                    };
                let deadline = match s.get_consultation(&item.asker_node, &item.request_id) {
                    Ok(Some(c)) => match (c.state, c.answered_at) {
                        (ConsultationState::Answered, Some(at)) => {
                            at.saturating_add(ARTIFACT_POST_ANSWER_WINDOW_SECS)
                        }
                        (ConsultationState::Open, _) => c.expires_at,
                        _ => return PreparedDelivery::TerminalFail,
                    },
                    Ok(None) => return PreparedDelivery::TerminalFail,
                    Err(_) => return PreparedDelivery::RetryLater,
                };
                (meta, deadline)
            };
            if meta.sha256 != expected_sha {
                return PreparedDelivery::TerminalFail;
            }
            let path = runtime.artifact_cfg.root_dir.join(&meta.opaque_name);
            let read_res = tokio::task::spawn_blocking(move || std::fs::read(path)).await;
            let bytes = match read_res {
                Ok(Ok(b)) => b,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                    return PreparedDelivery::TerminalFail;
                }
                _ => return PreparedDelivery::RetryLater,
            };
            if (bytes.len() as u64) != meta.size_bytes || sha256(&bytes) != expected_sha {
                return PreparedDelivery::TerminalFail;
            }
            let art = ArtifactV2 {
                request_id: item.request_id.clone(),
                safe_filename,
                sha256: expected_sha,
                content: bytes,
            };
            PreparedDelivery::Send {
                key: KeyExprV2::artifact(cluster_id, item.target_node.clone()),
                payload: Box::new(PayloadV2::Artifact(art)),
                allow_artifact_compression: true,
                ttl_secs: Purpose::Artifact.default_ttl_secs(),
                deadline_unix,
                expected_artifact_sha256: Some(expected_sha),
            }
        }
    }
}

async fn deliver_single_outbox_item<T: V2OutboundTransport>(
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<T>,
    cfg: OutboxWorkerConfig,
    item: OutboxItem,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> ItemOutcome {
    let now = clock();
    let cluster_id = runtime
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .cluster_id;
    let (key, payload, allow_artifact_compression, ttl_secs, deadline_unix, expected_art_sha) =
        match prepare_delivery(&runtime, &item, cluster_id, now).await {
            PreparedDelivery::AlreadyDelivered => return mark_delivered(&runtime, &item, now),
            PreparedDelivery::TerminalFail => return mark_failed(&runtime, &item, now),
            PreparedDelivery::RetryLater => {
                return mark_retry_or_fail(&runtime, &item, &cfg, now, None);
            }
            PreparedDelivery::Send {
                key,
                payload,
                allow_artifact_compression,
                ttl_secs,
                deadline_unix,
                expected_artifact_sha256,
            } => (
                key,
                payload,
                allow_artifact_compression,
                ttl_secs,
                deadline_unix,
                expected_artifact_sha256,
            ),
        };

    // Enforce outbound trust-state restrictions right before sealing/sending.
    if !runtime.allows_outbound(key.purpose()) {
        return defer_trust_hold(&runtime, &item, now);
    }

    // Ensure a verified recipient certificate is cached before HPKE sealing.
    let mut recipient = runtime.verified_recipient(&item.target_node, now).ok();
    if recipient.is_none() {
        let _ = refresh_peer_info(
            &runtime,
            transport.as_ref(),
            &item.target_node,
            cfg.rpc_timeout,
            now,
        )
        .await;
        recipient = runtime.verified_recipient(&item.target_node, clock()).ok();
    }
    let Some(recipient) = recipient else {
        return mark_retry_until_deadline(&runtime, &item, &cfg, clock(), deadline_unix, None);
    };

    let sealed_res = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        seal_envelope(SealEnvelopeParams {
            cluster_id: id.cluster_id,
            sender_node: &id.local_node,
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&recipient),
            allow_artifact_compression,
            issued_at: now,
            ttl_secs,
            nonce: None,
            payload: &payload,
        })
    };
    let Ok(sealed) = sealed_res else {
        return mark_failed(&runtime, &item, clock());
    };
    let Some(sent_ctx) = sealed.request_context else {
        return mark_failed(&runtime, &item, clock());
    };

    let raw_ack = match transport
        .get_unicast(key, sealed.encoded, cfg.rpc_timeout)
        .await
    {
        Ok(bytes) => bytes,
        Err(_) => {
            return mark_retry_until_deadline(&runtime, &item, &cfg, clock(), deadline_unix, None);
        }
    };

    let now_after = clock();
    let ca_cert_der = runtime
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .ca_cert_der
        .clone();
    let revocations = runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .revocations()
        .clone();
    let ack = match verify_ack(&raw_ack, &sent_ctx, &ca_cert_der, &revocations, now_after) {
        Ok(a) => a,
        Err(_) => return mark_retry_or_fail(&runtime, &item, &cfg, now_after, None),
    };

    match (ack.status, ack.subcode) {
        (AckStatus::Ok | AckStatus::Duplicate, _) => {
            if let Some(exp_sha) = expected_art_sha {
                let valid = ArtifactAckDetailV2::decode(&ack.detail_cbor)
                    .is_ok_and(|d| d.sha256 == exp_sha);
                if !valid {
                    return mark_retry_or_fail(&runtime, &item, &cfg, now_after, None);
                }
            }
            mark_delivered(&runtime, &item, now_after)
        }
        (AckStatus::Rejected, AckSubcode::StaleRecipientKey) => {
            let _ = refresh_peer_info(
                &runtime,
                transport.as_ref(),
                &item.target_node,
                cfg.rpc_timeout,
                now_after,
            )
            .await;
            mark_retry_until_deadline(&runtime, &item, &cfg, clock(), deadline_unix, Some(1))
        }
        (AckStatus::Overloaded, _)
        | (AckStatus::Rejected, AckSubcode::QuotaExceeded | AckSubcode::ClockSkew) => {
            mark_retry_until_deadline(&runtime, &item, &cfg, now_after, deadline_unix, None)
        }
        (AckStatus::Rejected | AckStatus::Invalid | AckStatus::Revoked, _) => {
            mark_failed(&runtime, &item, now_after)
        }
    }
}

/// Claim up to `cfg.batch_size` due outbox rows and deliver them concurrently without
/// holding SQLite or identity locks across network I/O.
pub async fn process_due_outbox_once<T: V2OutboundTransport>(
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<T>,
    cfg: &OutboxWorkerConfig,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> OutboxDispatchStats {
    let mut stats = OutboxDispatchStats::default();
    if !runtime.allows_outbound(Purpose::Deliver) && !runtime.allows_outbound(Purpose::Artifact) {
        return stats;
    }
    let now = clock();
    let items = {
        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        match s.claim_due_outbox(cfg.batch_size, now) {
            Ok(list) => list,
            Err(_) => return stats,
        }
    };
    stats.claimed = items.len();
    if items.is_empty() {
        return stats;
    }

    let sem = Arc::new(Semaphore::new(cfg.max_concurrent_deliveries.max(1)));
    let mut join_set = JoinSet::new();
    for item in items {
        let r = runtime.clone();
        let t = transport.clone();
        let c = cfg.clone();
        let clk = clock.clone();
        let s = sem.clone();
        join_set.spawn(async move {
            let Ok(_permit) = s.acquire_owned().await else {
                return ItemOutcome::StaleDiscarded;
            };
            deliver_single_outbox_item(r, t, c, item, clk).await
        });
    }

    while let Some(res) = join_set.join_next().await {
        match res.unwrap_or(ItemOutcome::StaleDiscarded) {
            ItemOutcome::Delivered => stats.delivered += 1,
            ItemOutcome::Retried => stats.retried += 1,
            ItemOutcome::Failed => stats.failed += 1,
            ItemOutcome::StaleDiscarded => stats.stale_discarded += 1,
        }
    }
    stats
}

/// Spawn the background durable outbox delivery worker.
/// Calls `reset_in_flight_outbox_on_startup` once on startup before polling.
pub fn spawn_outbox_worker<T: V2OutboundTransport>(
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<T>,
    cfg: OutboxWorkerConfig,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    outbound_rx: Option<mpsc::UnboundedReceiver<OutboundMcpEvent>>,
) -> OutboxWorkerHandle {
    let notify = Arc::new(Notify::new());
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    if let Some(mut rx) = outbound_rx {
        let n = notify.clone();
        let mut srx = shutdown_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = srx.changed() => break,
                    ev = rx.recv() => {
                        if ev.is_none() {
                            break;
                        }
                        n.notify_one();
                    }
                }
            }
        }));
    }

    {
        let n = notify.clone();
        let r = runtime;
        let t = transport;
        let c = cfg;
        let clk = clock;
        tasks.push(tokio::spawn(async move {
            {
                let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
                let _ = s.reset_in_flight_outbox_on_startup(clk());
            }
            let mut interval =
                tokio::time::interval(c.poll_interval.max(Duration::from_millis(20)));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = n.notified() => {}
                    _ = interval.tick() => {}
                }
                if *shutdown_rx.borrow() {
                    break;
                }
                let _ = process_due_outbox_once(r.clone(), t.clone(), &c, clk.clone()).await;
            }
        }));
    }

    OutboxWorkerHandle {
        notify,
        shutdown_tx,
        tasks,
    }
}
