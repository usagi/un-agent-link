//! Durable outbound delivery worker for Protocol v2 (`docs/zenoh-transport.md` §4).
//!
//! Claims pending `outbox` rows from `V2Store`, fans them out concurrently under bounded
//! concurrency and per-destination scheduler limits, never holds SQLite or identity locks
//! across `.await`, refreshes peer certificates on cache miss or `StaleRecipientKey`, and
//! validates `SignedAckV2` before committing terminal `delivered` / `failed` transitions.

#![forbid(unsafe_code)]

use super::cli_contract::{DeliveryAttempt, DeliveryIssue};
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
use std::sync::atomic::{AtomicU64, Ordering};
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
    pub db_errors: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemOutcome {
    Delivered,
    Retried,
    Failed,
    StaleDiscarded,
    DbError,
}

/// Handle to a running background outbox delivery worker.
pub struct OutboxWorkerHandle {
    pub notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    db_errors: Arc<AtomicU64>,
    tasks: Vec<JoinHandle<()>>,
}

impl OutboxWorkerHandle {
    pub fn db_error_count(&self) -> u64 {
        self.db_errors.load(Ordering::Relaxed)
    }

    pub fn db_error_counter(&self) -> Arc<AtomicU64> {
        self.db_errors.clone()
    }

    pub fn abort_all(&self) {
        let _ = self.shutdown_tx.send(true);
        for t in &self.tasks {
            t.abort();
        }
    }

    /// Signal stop and wait up to `timeout` for in-flight outbox work to finish before aborting.
    pub async fn shutdown(mut self, timeout: Duration) {
        let _ = self.shutdown_tx.send(true);
        let tasks = std::mem::take(&mut self.tasks);
        let deadline = tokio::time::Instant::now() + timeout;
        for mut t in tasks {
            if tokio::time::timeout_at(deadline, &mut t).await.is_err() {
                t.abort();
            }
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

impl V2DaemonRuntime {
    fn record_delivery_issue(&self, item: &OutboxItem, at: u64, issue: DeliveryIssue) {
        let mut recent = self
            .delivery_issues
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if recent.len() >= 32 {
            recent.pop_front();
        }
        recent.push_back(DeliveryAttempt {
            at,
            outbox_id: item.id,
            kind: item.kind.as_str().into(),
            attempt: item.attempts,
            issue,
        });
    }

    pub fn recent_delivery_issues(&self) -> Vec<DeliveryAttempt> {
        self.delivery_issues
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}

fn compute_backoff_secs(attempt: u64, base_secs: u64, max_secs: u64) -> u64 {
    let base = base_secs.max(1);
    let max = max_secs.max(base);
    let shift = attempt.saturating_sub(1).min(30) as u32;
    base.saturating_mul(1u64 << shift).min(max)
}

fn mark_delivered(runtime: &V2DaemonRuntime, item: &OutboxItem, now: u64) -> ItemOutcome {
    match runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_outbox_delivered(item.id, item.attempts, now)
    {
        Ok(true) => ItemOutcome::Delivered,
        Ok(false) => ItemOutcome::StaleDiscarded,
        Err(_) => ItemOutcome::DbError,
    }
}

fn mark_failed(
    runtime: &V2DaemonRuntime,
    item: &OutboxItem,
    now: u64,
    ack_missing: bool,
) -> ItemOutcome {
    match runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .finish_failed_outbox(item.id, item.attempts, now, ack_missing)
    {
        Ok(true) => ItemOutcome::Failed,
        Ok(false) => ItemOutcome::StaleDiscarded,
        Err(_) => ItemOutcome::DbError,
    }
}

fn defer_trust_hold(runtime: &V2DaemonRuntime, item: &OutboxItem, now: u64) -> ItemOutcome {
    match runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .defer_outbox_trust_hold(item.id, item.attempts, now.saturating_add(5), now)
    {
        Ok(true) => ItemOutcome::Retried,
        Ok(false) => ItemOutcome::StaleDiscarded,
        Err(_) => ItemOutcome::DbError,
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
        return mark_failed(runtime, item, now, true);
    }
    let delay = override_delay_secs.unwrap_or_else(|| {
        compute_backoff_secs(item.attempts, cfg.base_backoff_secs, cfg.max_backoff_secs)
    });
    let next_at = now.saturating_add(delay).min(deadline_unix);
    match runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_outbox_retry(item.id, item.attempts, next_at, now)
    {
        Ok(true) => ItemOutcome::Retried,
        Ok(false) => ItemOutcome::StaleDiscarded,
        Err(_) => ItemOutcome::DbError,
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
        return mark_failed(runtime, item, now, true);
    }
    let delay = override_delay_secs.unwrap_or_else(|| {
        compute_backoff_secs(item.attempts, cfg.base_backoff_secs, cfg.max_backoff_secs)
    });
    let next_at = now.saturating_add(delay);
    match runtime
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_outbox_retry(item.id, item.attempts, next_at, now)
    {
        Ok(true) => ItemOutcome::Retried,
        Ok(false) => ItemOutcome::StaleDiscarded,
        Err(_) => ItemOutcome::DbError,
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
            if let Ok(ext) = serde_json::from_str::<super::extension::Extension>(&item.payload_json)
            {
                let deadline = ext.previous;
                let Some(tid) = item.transfer_id else {
                    return PreparedDelivery::TerminalFail;
                };
                let Some(d) = ext.delivery(item.request_id.clone(), tid) else {
                    return PreparedDelivery::TerminalFail;
                };
                if now >= deadline {
                    return PreparedDelivery::TerminalFail;
                }
                return PreparedDelivery::Send {
                    key: KeyExprV2::deliver(cluster_id, item.target_node.clone()),
                    payload: Box::new(PayloadV2::Deliver(d)),
                    allow_artifact_compression: false,
                    ttl_secs: Purpose::Deliver.default_ttl_secs().min(deadline - now),
                    deadline_unix: deadline,
                    expected_artifact_sha256: None,
                };
            }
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
            PreparedDelivery::TerminalFail => return mark_failed(&runtime, &item, now, false),
            PreparedDelivery::RetryLater => {
                runtime.record_delivery_issue(&item, now, DeliveryIssue::Prepare);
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
        runtime.record_delivery_issue(&item, now, DeliveryIssue::TrustHold);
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
        runtime.record_delivery_issue(&item, clock(), DeliveryIssue::RecipientUnavailable);
        return mark_retry_until_deadline(&runtime, &item, &cfg, clock(), deadline_unix, None);
    };

    // Discovery may have waited for the remote queryable. Revalidate before
    // sealing, so the wait cannot extend the delivery deadline.
    let now = clock();
    if now >= deadline_unix {
        return mark_failed(&runtime, &item, now, false);
    }
    if !runtime.allows_outbound(key.purpose()) {
        runtime.record_delivery_issue(&item, now, DeliveryIssue::TrustHold);
        return defer_trust_hold(&runtime, &item, now);
    }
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
            ttl_secs: ttl_secs.min(deadline_unix - now),
            nonce: None,
            payload: &payload,
        })
    };
    let Ok(sealed) = sealed_res else {
        return mark_failed(&runtime, &item, clock(), false);
    };
    let Some(sent_ctx) = sealed.request_context else {
        return mark_failed(&runtime, &item, clock(), false);
    };

    let raw_ack = match transport
        .get_unicast(key, sealed.encoded, cfg.rpc_timeout)
        .await
    {
        Ok(bytes) => bytes,
        Err(err) => {
            let issue = match err {
                TransportError::NoResponder => DeliveryIssue::NoResponder,
                TransportError::RpcTimeout => DeliveryIssue::RpcTimeout,
                TransportError::QueueWaitTimeout => DeliveryIssue::QueueWait,
                TransportError::Draining => DeliveryIssue::Draining,
                _ => DeliveryIssue::Transport,
            };
            runtime.record_delivery_issue(&item, clock(), issue);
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
        Err(_) => {
            runtime.record_delivery_issue(&item, now_after, DeliveryIssue::InvalidAck);
            return mark_retry_or_fail(&runtime, &item, &cfg, now_after, None);
        }
    };

    match (ack.status, ack.subcode) {
        (AckStatus::Ok | AckStatus::Duplicate, _) => {
            if let Some(exp_sha) = expected_art_sha {
                let valid = ArtifactAckDetailV2::decode(&ack.detail_cbor)
                    .is_ok_and(|d| d.sha256 == exp_sha);
                if !valid {
                    runtime.record_delivery_issue(&item, now_after, DeliveryIssue::ArtifactAck);
                    return mark_retry_or_fail(&runtime, &item, &cfg, now_after, None);
                }
            }
            mark_delivered(&runtime, &item, now_after)
        }
        (AckStatus::Rejected, AckSubcode::StaleRecipientKey) => {
            runtime.record_delivery_issue(&item, now_after, DeliveryIssue::StaleRecipientKey);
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
        (AckStatus::Overloaded, _) => {
            runtime.record_delivery_issue(&item, now_after, DeliveryIssue::Overloaded);
            mark_retry_until_deadline(&runtime, &item, &cfg, now_after, deadline_unix, None)
        }
        (AckStatus::Rejected | AckStatus::Invalid | AckStatus::Revoked, _) => {
            mark_failed(&runtime, &item, now_after, false)
        }
    }
}

/// Claim up to `cfg.batch_size` due outbox rows and deliver them concurrently using
/// streaming slot refill so a stalled peer never blocks healthy destinations behind it.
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
    let max_conc = cfg.max_concurrent_deliveries.max(1);
    let max_total = cfg.batch_size.max(1);
    let initial_cap = max_conc.min(max_total);
    let now = clock();
    let initial_items = {
        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        match s.claim_due_outbox(initial_cap, now) {
            Ok(list) => list,
            Err(_) => {
                stats.db_errors += 1;
                return stats;
            }
        }
    };
    if initial_items.is_empty() {
        return stats;
    }

    let sem = Arc::new(Semaphore::new(max_conc));
    let mut join_set = JoinSet::new();
    let spawn_item = |js: &mut JoinSet<ItemOutcome>, item: OutboxItem| {
        let r = runtime.clone();
        let t = transport.clone();
        let c = cfg.clone();
        let clk = clock.clone();
        let s = sem.clone();
        js.spawn(async move {
            let Ok(_permit) = s.acquire_owned().await else {
                return ItemOutcome::StaleDiscarded;
            };
            deliver_single_outbox_item(r, t, c, item, clk).await
        });
    };

    for item in initial_items {
        stats.claimed += 1;
        spawn_item(&mut join_set, item);
    }

    let mut queue_empty = false;
    while let Some(res) = join_set.join_next().await {
        match res.unwrap_or(ItemOutcome::StaleDiscarded) {
            ItemOutcome::Delivered => stats.delivered += 1,
            ItemOutcome::Retried => stats.retried += 1,
            ItemOutcome::Failed => stats.failed += 1,
            ItemOutcome::StaleDiscarded => stats.stale_discarded += 1,
            ItemOutcome::DbError => stats.db_errors += 1,
        }
        while !queue_empty
            && stats.claimed < max_total
            && join_set.len() < max_conc
            && (runtime.allows_outbound(Purpose::Deliver)
                || runtime.allows_outbound(Purpose::Artifact))
        {
            let next_res = {
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                s.claim_due_outbox(1, clock())
            };
            match next_res {
                Ok(mut list) => {
                    if let Some(next_item) = list.pop() {
                        stats.claimed += 1;
                        spawn_item(&mut join_set, next_item);
                    } else {
                        queue_empty = true;
                    }
                }
                Err(_) => {
                    stats.db_errors += 1;
                    queue_empty = true;
                }
            }
        }
    }
    stats
}

/// Send a best-effort hint only for a still-open, matching generation.
async fn send_hint<T: V2OutboundTransport>(
    rt: Arc<V2DaemonRuntime>,
    transport: Arc<T>,
    hint: super::live_progress::Hint,
    now: u64,
    timeout: Duration,
) {
    if !rt.allows_outbound(Purpose::Progress) {
        return;
    }
    let Ok(peer) = rt.verified_recipient(&hint.target, now) else {
        return;
    };
    {
        let s = rt.store.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(Some(c)) = s.get_consultation(&hint.target, &hint.progress.request_id) else {
            return;
        };
        if c.ask_transfer_id != hint.generation || c.effective_state(now) != ConsultationState::Open
        {
            return;
        }
    }
    let (key, sealed) = {
        let id = rt.identity.read().unwrap_or_else(|e| e.into_inner());
        let Ok(sealed) = seal_envelope(SealEnvelopeParams {
            cluster_id: id.cluster_id,
            sender_node: &id.local_node,
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&peer),
            allow_artifact_compression: false,
            issued_at: now,
            ttl_secs: Purpose::Progress.default_ttl_secs(),
            nonce: None,
            payload: &PayloadV2::Progress(hint.progress),
        }) else {
            return;
        };
        (KeyExprV2::progress(id.cluster_id, hint.target), sealed)
    };
    // A hint never drives a delivery transition. Ignore the remote response.
    let _ = transport
        .get_unicast(key, sealed.encoded, timeout.min(Duration::from_secs(2)))
        .await;
}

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
    let db_errors = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();

    {
        let (tx, mut rx) = mpsc::channel(128);
        *runtime.hints.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        let mut stop = shutdown_tx.subscribe();
        let rt = runtime.clone();
        let transport = transport.clone();
        let clock = clock.clone();
        let timeout = cfg.rpc_timeout;
        tasks.push(tokio::spawn(async move {
            let mut calls = JoinSet::new();
            loop {
                let hint = tokio::select! {
                    _=stop.changed()=>break,
                    _=calls.join_next(),if !calls.is_empty()=>continue,
                    h=rx.recv(),if calls.len()<8=>match h{Some(h)=>h,None=>break}
                };
                let rt = rt.clone();
                let transport = transport.clone();
                let now = clock();
                calls.spawn(async move { send_hint(rt, transport, hint, now, timeout).await });
            }
        }));
    }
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
        let db_err_c = db_errors.clone();
        tasks.push(tokio::spawn(async move {
            {
                let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
                let _ = s.reset_in_flight_outbox_on_startup(clk());
            }
            let max_conc = c.max_concurrent_deliveries.max(1);
            let sem = Arc::new(Semaphore::new(max_conc));
            let mut join_set: JoinSet<ItemOutcome> = JoinSet::new();
            let mut interval =
                tokio::time::interval(c.poll_interval.max(Duration::from_millis(20)));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let refill = |js: &mut JoinSet<ItemOutcome>| {
                if !r.allows_outbound(Purpose::Deliver) && !r.allows_outbound(Purpose::Artifact) {
                    return;
                }
                while js.len() < max_conc {
                    let needed = 1usize;
                    let claim_res = {
                        let mut s = r.store.lock().unwrap_or_else(|e| e.into_inner());
                        s.claim_due_outbox(needed, clk())
                    };
                    match claim_res {
                        Ok(mut list) => {
                            let Some(item) = list.pop() else {
                                break;
                            };
                            let rr = r.clone();
                            let tt = t.clone();
                            let cc = c.clone();
                            let cclk = clk.clone();
                            let ss = sem.clone();
                            js.spawn(async move {
                                let Ok(_permit) = ss.acquire_owned().await else {
                                    return ItemOutcome::StaleDiscarded;
                                };
                                deliver_single_outbox_item(rr, tt, cc, item, cclk).await
                            });
                        }
                        Err(_) => {
                            db_err_c.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            };

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = n.notified() => {
                        refill(&mut join_set);
                    }
                    _ = interval.tick() => {
                        refill(&mut join_set);
                    }
                    res = join_set.join_next(), if !join_set.is_empty() => {
                        if let Some(Ok(ItemOutcome::DbError)) = res {
                            db_err_c.fetch_add(1, Ordering::Relaxed);
                        }
                        refill(&mut join_set);
                    }
                }
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !join_set.is_empty() {
                match tokio::time::timeout_at(drain_deadline, join_set.join_next()).await {
                    Ok(Some(Ok(ItemOutcome::DbError))) => {
                        db_err_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Some(_)) => {}
                    _ => {
                        join_set.abort_all();
                        break;
                    }
                }
            }
        }));
    }

    OutboxWorkerHandle {
        notify,
        shutdown_tx,
        db_errors,
        tasks,
    }
}
