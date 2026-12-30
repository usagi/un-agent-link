//! Real Zenoh 1.10.2 mTLS wire binding (`feature = "zenoh-transport"`).
//!
//! Implements `docs/zenoh-transport.md` §2–§4 with hardened defaults:
//! - Mandatory mTLS with fail-closed credential verification before `zenoh::open`
//! - Cluster-scoped, per-CN ACL rules restricting each peer to its own namespace
//! - Bounded `transport.link.rx.max_message_size` (3 MiB) and session caps
//! - Split ownership: `TransportController`, `InboundReceivers`, `OutboundClient`
//! - Coordinated drain accounting with explicit `DrainOutcome` and task tracking
//! - Phased `DualReloadSession` matching §3.4 (prepare -> swap & drain -> commit -> finish)
//! - Hardened `reload_stop_then_rebind` returning structured `StopRebindError`
//! - Note on pre-auth fairness: stable Zenoh 1.10.2 callbacks do not expose peer
//!   identities, so `PreAuthPeerLimiter` operates as a global per-purpose ingress cap.

use crate::backend::{
    ConnectionMode, InboundItem, InboundPublication, InboundQuery, MAX_WILDCARD_REPLIES,
    ReloadBackoffState, ReplyHandle, TransportConfig, WildcardReply,
};
use crate::error::{RebindPhase, StopRebindError, TransportError};
use crate::keys::{KeyExprV2, V2_PREFIX, max_reply_bytes};
use crate::queue::{
    Clock, InboundMetricsSnapshot, InboundQueueSet, PreAuthPeerLimiter, QueuedItem, SystemClock,
    TransportPeerId,
};
use crate::scheduler::{OutboundMetrics, OutboundScheduler};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot};
use un_agent_link_protocol::{ClusterId, NodeName, Purpose};
use zeroize::Zeroizing;

/// Upper bound on Zenoh link defragmentation buffer (just above max v2 envelope).
pub const MAX_ZENOH_RX_MESSAGE_SIZE: usize = 3 * 1024 * 1024;
/// Upper bound on simultaneous Zenoh unicast sessions.
pub const MAX_ZENOH_SESSIONS: usize = 128;
/// Upper bound on pending incoming TLS handshakes.
pub const MAX_ZENOH_ACCEPT_PENDING: usize = 32;
/// Maximum candidate replies inspected in `get_unicast_verified`.
pub const MAX_UNICAST_VERIFY_CANDIDATES: usize = 8;

/// Result of waiting for in-flight handlers and reply tasks to drain (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
    Complete,
    TimedOut { remaining: usize },
}

/// Consolidated diagnostics exported for `doctor` (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportDiagnostics {
    pub queues: InboundMetricsSnapshot,
    pub outbound: OutboundMetrics,
    pub active_cert_sha256: [u8; 32],
    pub active_acl_sha256: [u8; 32],
    pub is_active_issuer: bool,
    pub malformed_key_drops: u64,
    pub draining_drops: u64,
    pub reply_send_failures: u64,
    pub in_flight_replies: usize,
}

/// Builds a fail-closed Zenoh mTLS configuration JSON5 for Protocol v2 (§3.2).
///
/// Validates endpoints, credential chain, validity window, CN match, and Ed25519 key match
/// before constructing the Zenoh config. Uses per-CN ACL rules derived from
/// `cfg.effective_allowed_peers()`.
pub fn build_zenoh_config(
    cfg: &TransportConfig,
    now_unix: u64,
) -> Result<zenoh::Config, TransportError> {
    cfg.validate()?;
    cfg.tls.validate_for_node(&cfg.local_node, now_unix)?;

    let ca_b64 = BASE64.encode(cfg.tls.ca_pem.as_slice());
    let cert_b64 = BASE64.encode(cfg.tls.cert_pem.as_slice());
    let key_b64 = Zeroizing::new(BASE64.encode(cfg.tls.key_pem.as_slice()));

    // Base64-encoded PEM credentials avoid Zenoh endpoint-parameter parsing issues
    // with reserved characters in verbatim OS paths.
    let tls = json!({
        "listen_certificate_base64": cert_b64,
        "listen_private_key_base64": key_b64.as_str(),
        "connect_certificate_base64": cert_b64,
        "connect_private_key_base64": key_b64.as_str(),
        "root_ca_certificate_base64": ca_b64,
        "enable_mtls": true,
        "verify_name_on_connect": false,
        "close_link_on_expiration": true,
    });

    let access_control = build_per_cn_acl(cfg);

    let (listen_eps, connect_eps, multicast_enabled, mcast_addr, mcast_iface, gossip_enabled) =
        match &cfg.mode {
            ConnectionMode::Auto {
                multicast_address,
                multicast_interface,
            } => (
                vec!["tls/0.0.0.0:0".to_owned()],
                vec![],
                true,
                multicast_address.clone(),
                multicast_interface.clone(),
                true,
            ),
            ConnectionMode::ExplicitListen {
                listen,
                multicast,
                multicast_address,
                multicast_interface,
            } => (
                listen.clone(),
                vec![],
                *multicast,
                multicast_address.clone(),
                multicast_interface.clone(),
                *multicast,
            ),
            ConnectionMode::OutboundOnly { connect } => {
                (vec![], connect.clone(), false, None, None, false)
            }
            ConnectionMode::ExplicitBoth {
                listen,
                connect,
                multicast,
                multicast_address,
                multicast_interface,
            } => (
                listen.clone(),
                connect.clone(),
                *multicast,
                multicast_address.clone(),
                multicast_interface.clone(),
                *multicast,
            ),
        };

    let mut multicast = json!({
        "enabled": multicast_enabled,
        "autoconnect": {"router": [], "peer": ["router", "peer"]},
    });
    if let Some(addr) = mcast_addr {
        multicast["address"] = json!(addr);
    }
    if let Some(iface) = mcast_iface {
        multicast["interface"] = json!(iface);
    }

    let raw_json = Zeroizing::new(
        json!({
            "mode": "peer",
            "transport": {
                "unicast": {
                    "accept_pending": MAX_ZENOH_ACCEPT_PENDING,
                    "max_sessions": MAX_ZENOH_SESSIONS,
                },
                "link": {
                    "protocols": ["tls"],
                    "rx": {"max_message_size": MAX_ZENOH_RX_MESSAGE_SIZE},
                    "tls": tls,
                },
            },
            "access_control": access_control,
            "listen": {"endpoints": listen_eps},
            "connect": {
                "endpoints": connect_eps,
                "exit_on_failure": false,
                "timeout_ms": -1,
                "retry": {
                    "period_init_ms": 200,
                    "period_max_ms": 1000,
                    "period_increase_factor": 2,
                },
            },
            "scouting": {
                "multicast": multicast,
                "gossip": {"enabled": gossip_enabled},
            },
            "open": {"return_conditions": {"connect_scouted": false, "declares": false}},
        })
        .to_string(),
    );

    zenoh::Config::from_json5(&raw_json)
        .map_err(|_| TransportError::InvalidConfig("invalid Zenoh v2 TLS configuration"))
}

/// Builds strict per-CN ACL rules scoped to `ual/v2/c/<cluster_id_hex>/...`.
///
/// Each allowed remote peer `p` may ONLY:
/// - `put` on `node/<p>/info`
/// - `declare_queryable` / `reply` on `node/<p>/*` and `ca/<p>/*`
/// - `declare_subscriber` on `node/*/info`
/// - `query` on `node/<local>/*`, `node/*/info`, and `ca/<local>/*`
///
/// Reciprocal egress rules ensure local traffic also only flows to authorized peers.
/// Revoked peers are excluded completely (`default_permission: "deny"`).
fn build_per_cn_acl(cfg: &TransportConfig) -> serde_json::Value {
    let cid = cfg.cluster_id.to_hex();
    let local = &cfg.local_node;
    let allowed = cfg.effective_allowed_peers();

    let mut subjects = Vec::with_capacity(allowed.len());
    let mut rules = Vec::with_capacity(allowed.len() * 6);
    let mut policies = Vec::with_capacity(allowed.len());

    let local_info = format!("{V2_PREFIX}/{cid}/node/{local}/info");
    let local_node_prefix = format!("{V2_PREFIX}/{cid}/node/{local}/*");
    let local_ca_prefix = format!("{V2_PREFIX}/{cid}/ca/{local}/*");
    let wild_info = format!("{V2_PREFIX}/{cid}/node/*/info");

    for peer in allowed {
        let peer_str = peer.as_str();
        let peer_info = format!("{V2_PREFIX}/{cid}/node/{peer_str}/info");
        let peer_node_prefix = format!("{V2_PREFIX}/{cid}/node/{peer_str}/*");
        let peer_ca_prefix = format!("{V2_PREFIX}/{cid}/ca/{peer_str}/*");

        let sid = format!("peer-{peer_str}");
        subjects.push(json!({
            "id": sid,
            "cert_common_names": [peer_str],
            "link_protocols": ["tls"],
        }));

        let entries: [(&str, &str, Vec<&str>, Vec<&str>); 6] = [
            ("in-pub", "ingress", vec!["put"], vec![peer_info.as_str()]),
            (
                "in-sub",
                "ingress",
                vec!["declare_subscriber"],
                vec![wild_info.as_str()],
            ),
            (
                "in-qable",
                "ingress",
                vec!["declare_queryable", "reply"],
                vec![peer_node_prefix.as_str(), peer_ca_prefix.as_str()],
            ),
            (
                "in-query",
                "ingress",
                vec!["query"],
                vec![
                    local_node_prefix.as_str(),
                    local_ca_prefix.as_str(),
                    wild_info.as_str(),
                ],
            ),
            (
                "out-local",
                "egress",
                vec!["put", "declare_queryable", "reply"],
                vec![
                    local_info.as_str(),
                    local_node_prefix.as_str(),
                    local_ca_prefix.as_str(),
                ],
            ),
            (
                "out-client",
                "egress",
                vec!["declare_subscriber", "query"],
                vec![
                    wild_info.as_str(),
                    peer_node_prefix.as_str(),
                    peer_ca_prefix.as_str(),
                ],
            ),
        ];

        let mut rule_ids = Vec::with_capacity(entries.len());
        for (suffix, flow, msgs, exprs) in entries {
            let rid = format!("{sid}-{suffix}");
            rules.push(json!({
                "id": rid,
                "permission": "allow",
                "flows": [flow],
                "messages": msgs,
                "key_exprs": exprs,
            }));
            rule_ids.push(rid);
        }
        policies.push(json!({
            "subjects": [sid],
            "rules": rule_ids,
        }));
    }

    json!({
        "enabled": true,
        "default_permission": "deny",
        "subjects": subjects,
        "rules": rules,
        "policies": policies,
    })
}

struct DrainTracker {
    in_flight: std::sync::atomic::AtomicUsize,
    notify: Notify,
}

impl DrainTracker {
    fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            notify: Notify::new(),
        }
    }

    fn enter(self: &Arc<Self>) -> DrainGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        DrainGuard(Arc::clone(self))
    }

    fn current(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    async fn wait_for_zero(&self, timeout: Duration) -> DrainOutcome {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let remaining = self.current();
            if remaining == 0 {
                return DrainOutcome::Complete;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let left = self.current();
                return if left == 0 {
                    DrainOutcome::Complete
                } else {
                    DrainOutcome::TimedOut { remaining: left }
                };
            }
        }
    }
}

struct DrainGuard(Arc<DrainTracker>);

impl Drop for DrainGuard {
    fn drop(&mut self) {
        if self.0.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.notify.notify_waiters();
        }
    }
}

#[derive(Default)]
struct TransportCounters {
    malformed_key_drops: AtomicU64,
    draining_drops: AtomicU64,
    reply_send_failures: AtomicU64,
}

struct IssuerHandles {
    renew: zenoh::query::Queryable<()>,
    renew_commit: zenoh::query::Queryable<()>,
}

struct Registrations {
    node_queryables: Vec<zenoh::query::Queryable<()>>,
    info_sub: Option<zenoh::pubsub::Subscriber<()>>,
    issuer_handles: Option<IssuerHandles>,
}

/// Cloneable worker-facing receiver handle decoupled from controller lifecycle (§3.4).
#[derive(Clone)]
pub struct InboundReceivers {
    queues: InboundQueueSet<InboundItem>,
}

impl InboundReceivers {
    pub async fn recv_deliver(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.deliver.recv().await
    }

    pub async fn recv_control(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.control.recv().await
    }

    pub async fn recv_admin_and_sync(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.admin_and_sync.recv().await
    }

    pub async fn recv_artifact(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.artifact.recv().await
    }

    pub fn try_recv_deliver(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.deliver.try_recv()
    }

    pub fn try_recv_control(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.control.try_recv()
    }

    pub fn try_recv_admin_and_sync(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.admin_and_sync.try_recv()
    }

    pub fn try_recv_artifact(&self) -> Option<QueuedItem<InboundItem>> {
        self.queues.artifact.try_recv()
    }

    pub fn metrics(&self) -> InboundMetricsSnapshot {
        self.queues.metrics_snapshot()
    }
}

/// Cloneable outbound client handle enforcing per-destination scheduling and size bounds.
#[derive(Clone)]
pub struct OutboundClient {
    discovery_started: tokio::time::Instant,
    cluster_id: ClusterId,
    local_node: NodeName,
    is_outbound_only: bool,
    session: zenoh::Session,
    scheduler: Arc<OutboundScheduler>,
    draining: Arc<AtomicBool>,
}

impl OutboundClient {
    pub const fn cluster_id(&self) -> ClusterId {
        self.cluster_id
    }

    pub fn local_node(&self) -> &NodeName {
        &self.local_node
    }

    pub const fn is_outbound_only(&self) -> bool {
        self.is_outbound_only
    }

    pub fn outbound_metrics(&self) -> OutboundMetrics {
        self.scheduler.metrics()
    }

    fn ensure_active(&self) -> Result<(), TransportError> {
        if self.draining.load(Ordering::Acquire) {
            return Err(TransportError::Draining);
        }
        Ok(())
    }

    /// Publishes an `InfoSnapshotV2` envelope to `ual/v2/c/<cluster_id>/node/<self>/info`.
    pub async fn put_info(&self, payload: Vec<u8>) -> Result<(), TransportError> {
        self.ensure_active()?;
        let max = Purpose::Info.max_encoded_envelope_bytes();
        if payload.len() > max {
            return Err(TransportError::SizeLimit {
                purpose: Purpose::Info,
                actual: payload.len(),
                max,
            });
        }
        let key = KeyExprV2::info(self.cluster_id, self.local_node.clone()).to_key_string();
        self.session
            .put(&key, payload)
            .await
            .map_err(|e| TransportError::Backend(format!("zenoh put info failed: {e}")))
    }

    /// Sends a unicast query scheduled by `OutboundScheduler`.
    ///
    /// Gives the Zenoh query slightly more slack than `rpc_timeout` so the scheduler's
    /// timer authoritatively reports `RpcTimeout` instead of conflating timeouts with
    /// `NoResponder` (§2.2, §4.3).
    pub async fn get_unicast(
        &self,
        key: &KeyExprV2,
        payload: Vec<u8>,
        rpc_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        self.get_unicast_verified(key, payload, rpc_timeout, |bytes| Some(bytes.to_vec()))
            .await
    }

    /// Sends a unicast query to `QueryTarget::All` without consolidation, inspecting up to
    /// `MAX_UNICAST_VERIFY_CANDIDATES` replies and returning the first accepted by `verify`.
    /// Prevents a fast rogue responder from shadowing the genuine reply (§3.1).
    pub async fn get_unicast_verified<T, F>(
        &self,
        key: &KeyExprV2,
        payload: Vec<u8>,
        rpc_timeout: Duration,
        mut verify: F,
    ) -> Result<T, TransportError>
    where
        F: FnMut(&[u8]) -> Option<T> + Send,
    {
        self.ensure_active()?;
        if key.cluster_id != self.cluster_id {
            return Err(TransportError::InvalidKey("cluster_id mismatch"));
        }
        let dest = key
            .destination_node()
            .ok_or(TransportError::InvalidKey(
                "wildcard key not allowed for unicast",
            ))?
            .clone();
        let purpose = key.purpose();
        let max = purpose.max_encoded_envelope_bytes();
        if payload.len() > max {
            return Err(TransportError::SizeLimit {
                purpose,
                actual: payload.len(),
                max,
            });
        }
        let raw_key = key.to_key_string();
        let session = self.session.clone();
        // Keep Zenoh's internal timeout longer than scheduler's rpc_timeout so
        // scheduler timeout is authoritative and reliably maps to RpcTimeout.
        let zenoh_timeout = rpc_timeout.saturating_add(Duration::from_secs(1));
        // Peer sessions open before declarations arrive. Only the initial
        // directed certificate lookup needs to wait for a matching route.
        let discovering =
            purpose == Purpose::Info && self.discovery_started.elapsed() < rpc_timeout;
        let draining = self.draining.clone();
        self.scheduler
            .execute(&dest, None, Some(rpc_timeout), move || async move {
                if discovering {
                    // Subscribe before checking so a concurrent declaration cannot
                    // be missed. The scheduler bounds this wait and the RPC together.
                    let error = |e| TransportError::Backend(format!("info route: {e}"));
                    let probe = session
                        .declare_querier(raw_key.clone())
                        .target(zenoh::query::QueryTarget::All)
                        .await
                        .map_err(error)?;
                    let changes = probe.matching_listener().await.map_err(error)?;
                    if !probe.matching_status().await.map_err(error)?.matching() {
                        while !changes.recv_async().await.map_err(error)?.matching() {}
                    }
                    if draining.load(Ordering::Acquire) {
                        return Err(TransportError::Draining);
                    }
                }
                let replies = session
                    .get(&raw_key)
                    .target(zenoh::query::QueryTarget::All)
                    .consolidation(zenoh::query::ConsolidationMode::None)
                    .payload(payload)
                    .timeout(zenoh_timeout)
                    .await
                    .map_err(|e| TransportError::Backend(format!("zenoh get failed: {e}")))?;
                let max_rep = max_reply_bytes(purpose);
                let mut seen = 0usize;
                let mut oversize_seen: Option<usize> = None;
                while seen < MAX_UNICAST_VERIFY_CANDIDATES {
                    let Ok(reply) = replies.recv_async().await else {
                        break;
                    };
                    let Ok(sample) = reply.result() else {
                        continue;
                    };
                    seen += 1;
                    let actual_len = sample.payload().len();
                    if actual_len > max_rep {
                        oversize_seen = Some(actual_len);
                        continue;
                    }
                    let bytes = sample.payload().to_bytes();
                    if let Some(accepted) = verify(bytes.as_ref()) {
                        return Ok(accepted);
                    }
                }
                if seen > 0 {
                    return Err(TransportError::ReplyVerificationFailed { candidates: seen });
                }
                if let Some(actual) = oversize_seen {
                    return Err(TransportError::ReplySizeLimit {
                        actual,
                        max: max_rep,
                    });
                }
                Err(TransportError::NoResponder)
            })
            .await
    }

    /// Sends a wildcard `node/*/info` query, runs `verify` on each sized candidate,
    /// and deduplicates + excludes self strictly using the **verified** `sender_node` (§3.1).
    pub async fn get_wildcard_info_verified<T, F>(
        &self,
        payload: Vec<u8>,
        rpc_timeout: Duration,
        mut verify: F,
    ) -> Result<Vec<(NodeName, T)>, TransportError>
    where
        F: FnMut(&[u8]) -> Option<(NodeName, T)>,
    {
        self.ensure_active()?;
        let max = Purpose::Info.max_encoded_envelope_bytes();
        if payload.len() > max {
            return Err(TransportError::SizeLimit {
                purpose: Purpose::Info,
                actual: payload.len(),
                max,
            });
        }
        let _global = self.scheduler.acquire_global_permit(None).await?;
        let wild_key = KeyExprV2::info_wildcard(self.cluster_id).to_key_string();
        let replies = self
            .session
            .get(&wild_key)
            .target(zenoh::query::QueryTarget::All)
            .consolidation(zenoh::query::ConsolidationMode::None)
            .payload(payload)
            .timeout(rpc_timeout)
            .await
            .map_err(|e| TransportError::Backend(format!("zenoh wildcard get failed: {e}")))?;
        let max_rep = max_reply_bytes(Purpose::Info);
        let mut seen_verified = HashSet::new();
        let mut out = Vec::new();
        let mut inspected = 0usize;
        while out.len() < MAX_WILDCARD_REPLIES && inspected < MAX_WILDCARD_REPLIES * 4 {
            let Ok(reply) = replies.recv_async().await else {
                break;
            };
            let Ok(sample) = reply.result() else {
                continue;
            };
            inspected += 1;
            if sample.payload().len() > max_rep {
                continue;
            }
            let bytes = sample.payload().to_bytes();
            let Some((verified_node, val)) = verify(bytes.as_ref()) else {
                continue;
            };
            if verified_node == self.local_node || !seen_verified.insert(verified_node.clone()) {
                continue;
            }
            out.push((verified_node, val));
        }
        Ok(out)
    }

    /// Sends a wildcard `node/*/info` query bounded by global outbound concurrency,
    /// excluding self, checking payload length before copying, and capping to one
    /// reply per responder key and `MAX_WILDCARD_REPLIES` total (§3.1, §4.3).
    pub async fn get_wildcard_info(
        &self,
        payload: Vec<u8>,
        rpc_timeout: Duration,
    ) -> Result<Vec<WildcardReply>, TransportError> {
        self.ensure_active()?;
        let max = Purpose::Info.max_encoded_envelope_bytes();
        if payload.len() > max {
            return Err(TransportError::SizeLimit {
                purpose: Purpose::Info,
                actual: payload.len(),
                max,
            });
        }
        let _global = self.scheduler.acquire_global_permit(None).await?;
        let wild_key = KeyExprV2::info_wildcard(self.cluster_id).to_key_string();
        let replies = self
            .session
            .get(&wild_key)
            .target(zenoh::query::QueryTarget::All)
            .consolidation(zenoh::query::ConsolidationMode::None)
            .payload(payload)
            .timeout(rpc_timeout)
            .await
            .map_err(|e| TransportError::Backend(format!("zenoh wildcard get failed: {e}")))?;
        let max_rep = max_reply_bytes(Purpose::Info);
        let mut seen_nodes = HashSet::new();
        let mut out = Vec::new();
        while out.len() < MAX_WILDCARD_REPLIES {
            let Ok(reply) = replies.recv_async().await else {
                break;
            };
            let Ok(sample) = reply.result() else {
                continue;
            };
            let raw_key = sample.key_expr().as_str().to_owned();
            let Ok(key) = KeyExprV2::parse(&raw_key) else {
                continue;
            };
            if key.cluster_id != self.cluster_id || key.purpose() != Purpose::Info {
                continue;
            }
            let Some(node) = key.destination_node() else {
                continue;
            };
            if sample.payload().len() > max_rep {
                continue;
            }
            if node == &self.local_node || !seen_nodes.insert(node.clone()) {
                continue;
            }
            let bytes = sample.payload().to_bytes().to_vec();
            out.push(WildcardReply {
                key,
                raw_key,
                payload: bytes,
            });
        }
        Ok(out)
    }
}

/// Shared lifecycle controller for a Zenoh 1.10.2 mTLS Protocol v2 session.
///
/// Decoupled from `InboundReceivers` so daemon workers can keep draining closed queues
/// while reloads/shutdowns proceed without ownership deadlocks (§3.4).
pub struct TransportController {
    discovery_started: tokio::time::Instant,
    cluster_id: ClusterId,
    local_node: NodeName,
    is_outbound_only: bool,
    listen_endpoints: Vec<String>,
    active_cert_sha256: [u8; 32],
    active_acl_sha256: [u8; 32],
    session: zenoh::Session,
    queues: InboundQueueSet<InboundItem>,
    pre_auth: Arc<PreAuthPeerLimiter>,
    scheduler: Arc<OutboundScheduler>,
    drain: Arc<DrainTracker>,
    draining: Arc<AtomicBool>,
    counters: Arc<TransportCounters>,
    regs: AsyncMutex<Registrations>,
    active_issuer: AtomicBool,
}

impl TransportController {
    /// Opens a mTLS Zenoh session, verifies credentials fail-closed, registers v2 endpoints
    /// (unless `OutboundOnly`), and returns `(controller, receivers)`.
    pub async fn open(
        cfg: &TransportConfig,
        now_unix: u64,
    ) -> Result<(Self, InboundReceivers), TransportError> {
        Self::open_with_clock(cfg, now_unix, Arc::new(SystemClock::new())).await
    }

    /// Opens a mTLS Zenoh session with an injected clock for deterministic queue/limiter metrics.
    pub async fn open_with_clock(
        cfg: &TransportConfig,
        now_unix: u64,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, InboundReceivers), TransportError> {
        let zenoh_cfg = build_zenoh_config(cfg, now_unix)?;
        let queues = InboundQueueSet::new(&cfg.queues, Arc::clone(&clock))?;
        let pre_auth = Arc::new(PreAuthPeerLimiter::new(cfg.pre_auth_limiter, clock)?);
        let scheduler = Arc::new(OutboundScheduler::new(cfg.outbound)?);
        let drain = Arc::new(DrainTracker::new());
        let draining = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(TransportCounters::default());
        let active_cert_sha256 = cfg.tls.cert_fingerprint_sha256_strict()?;
        let active_acl_sha256 = cfg.acl_fingerprint_sha256();
        let is_outbound_only = cfg.mode.is_outbound_only();
        let listen_endpoints = match &cfg.mode {
            ConnectionMode::Auto { .. } => vec!["tls/0.0.0.0:0".to_owned()],
            ConnectionMode::ExplicitListen { listen, .. }
            | ConnectionMode::ExplicitBoth { listen, .. } => listen.clone(),
            ConnectionMode::OutboundOnly { .. } => Vec::new(),
        };

        let session = zenoh::open(zenoh_cfg)
            .await
            .map_err(|e| TransportError::Backend(format!("zenoh open failed: {e}")))?;

        let mut node_queryables = Vec::new();
        let mut info_sub = None;

        if !is_outbound_only {
            let endpoints = [
                KeyExprV2::info(cfg.cluster_id, cfg.local_node.clone()),
                KeyExprV2::deliver(cfg.cluster_id, cfg.local_node.clone()),
                KeyExprV2::progress(cfg.cluster_id, cfg.local_node.clone()),
                KeyExprV2::artifact(cfg.cluster_id, cfg.local_node.clone()),
                KeyExprV2::state_sync(cfg.cluster_id, cfg.local_node.clone()),
            ];
            for ep in endpoints {
                let q = declare_v2_queryable(
                    &session,
                    cfg.cluster_id,
                    ep,
                    queues.clone(),
                    Arc::clone(&pre_auth),
                    Arc::clone(&drain),
                    Arc::clone(&draining),
                    Arc::clone(&counters),
                )
                .await?;
                node_queryables.push(q);
            }

            let wild_key = KeyExprV2::info_wildcard(cfg.cluster_id).to_key_string();
            let sub_queues = queues.clone();
            let sub_pre_auth = Arc::clone(&pre_auth);
            let sub_draining = Arc::clone(&draining);
            let sub_counters = Arc::clone(&counters);
            let cid = cfg.cluster_id;
            let self_node = cfg.local_node.clone();
            let sub = session
                .declare_subscriber(&wild_key)
                .callback(move |sample| {
                    if sub_draining.load(Ordering::Acquire) {
                        sub_counters.draining_drops.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    let raw_key = sample.key_expr().as_str().to_owned();
                    let Ok(parsed) = KeyExprV2::parse(&raw_key) else {
                        sub_counters
                            .malformed_key_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    if parsed.cluster_id != cid || parsed.purpose() != Purpose::Info {
                        sub_counters
                            .malformed_key_drops
                            .fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    if parsed.destination_node() == Some(&self_node) {
                        return;
                    }
                    let raw_len = sample.payload().len();
                    if raw_len > Purpose::Info.max_encoded_envelope_bytes() {
                        sub_queues.control.record_oversize();
                        return;
                    }
                    // Keyed by ACL-bound sender node segment for per-peer pre-auth fairness.
                    let peer_id = match parsed.destination_node() {
                        Some(node) => TransportPeerId(format!("zenoh:info-pub:{node}")),
                        None => TransportPeerId("zenoh:ingress:info-pub".into()),
                    };
                    if !sub_pre_auth.allow(&peer_id) {
                        sub_queues.control.record_rate_limited();
                        return;
                    }
                    let bytes = sample.payload().to_bytes().to_vec();
                    let _ = sub_queues.try_enqueue(
                        Purpose::Info,
                        raw_len,
                        InboundItem::Publication(InboundPublication {
                            key: parsed,
                            raw_key,
                            peer_id,
                            payload: bytes,
                        }),
                    );
                })
                .await
                .map_err(|e| TransportError::Backend(format!("subscribe info failed: {e}")))?;
            info_sub = Some(sub);
        }

        let receivers = InboundReceivers {
            queues: queues.clone(),
        };
        let controller = Self {
            discovery_started: tokio::time::Instant::now(),
            cluster_id: cfg.cluster_id,
            local_node: cfg.local_node.clone(),
            is_outbound_only,
            listen_endpoints,
            active_cert_sha256,
            active_acl_sha256,
            session,
            queues,
            pre_auth,
            scheduler,
            drain,
            draining,
            counters,
            regs: AsyncMutex::new(Registrations {
                node_queryables,
                info_sub,
                issuer_handles: None,
            }),
            active_issuer: AtomicBool::new(false),
        };
        Ok((controller, receivers))
    }

    pub fn outbound(&self) -> OutboundClient {
        OutboundClient {
            discovery_started: self.discovery_started,
            cluster_id: self.cluster_id,
            local_node: self.local_node.clone(),
            is_outbound_only: self.is_outbound_only,
            session: self.session.clone(),
            scheduler: Arc::clone(&self.scheduler),
            draining: Arc::clone(&self.draining),
        }
    }

    pub const fn cluster_id(&self) -> ClusterId {
        self.cluster_id
    }

    pub fn local_node(&self) -> &NodeName {
        &self.local_node
    }

    pub const fn is_outbound_only(&self) -> bool {
        self.is_outbound_only
    }

    pub const fn active_cert_sha256(&self) -> [u8; 32] {
        self.active_cert_sha256
    }

    pub const fn active_acl_sha256(&self) -> [u8; 32] {
        self.active_acl_sha256
    }

    pub fn is_active_issuer(&self) -> bool {
        self.active_issuer.load(Ordering::Acquire)
    }

    /// Returns configured listen endpoints (empty for `OutboundOnly`).
    pub fn configured_listen_endpoints(&self) -> &[String] {
        &self.listen_endpoints
    }

    /// Returns consolidated metrics for `doctor`.
    pub fn diagnostics(&self) -> TransportDiagnostics {
        TransportDiagnostics {
            queues: self.queues.metrics_snapshot(),
            outbound: self.scheduler.metrics(),
            active_cert_sha256: self.active_cert_sha256,
            active_acl_sha256: self.active_acl_sha256,
            is_active_issuer: self.is_active_issuer(),
            malformed_key_drops: self.counters.malformed_key_drops.load(Ordering::Relaxed),
            draining_drops: self.counters.draining_drops.load(Ordering::Relaxed),
            reply_send_failures: self.counters.reply_send_failures.load(Ordering::Relaxed),
            in_flight_replies: self.drain.current(),
        }
    }

    /// Registers or undeclares active-issuer queryables (`ca/<admin>/renew` and
    /// `ca/<admin>/renew_commit`) via `&self` so shared daemon controllers can toggle
    /// issuer role cleanly (§2.2).
    pub async fn set_active_issuer(&self, active: bool) -> Result<(), TransportError> {
        let mut regs = self.regs.lock().await;
        if active {
            if self.draining.load(Ordering::Acquire) {
                return Err(TransportError::Draining);
            }
            if self.is_outbound_only {
                return Err(TransportError::InvalidConfig(
                    "outbound-only node cannot register active-issuer queryables",
                ));
            }
            if regs.issuer_handles.is_some() {
                return Ok(());
            }
            let renew = declare_v2_queryable(
                &self.session,
                self.cluster_id,
                KeyExprV2::ca_renew(self.cluster_id, self.local_node.clone()),
                self.queues.clone(),
                Arc::clone(&self.pre_auth),
                Arc::clone(&self.drain),
                Arc::clone(&self.draining),
                Arc::clone(&self.counters),
            )
            .await?;
            let renew_commit = declare_v2_queryable(
                &self.session,
                self.cluster_id,
                KeyExprV2::ca_renew_commit(self.cluster_id, self.local_node.clone()),
                self.queues.clone(),
                Arc::clone(&self.pre_auth),
                Arc::clone(&self.drain),
                Arc::clone(&self.draining),
                Arc::clone(&self.counters),
            )
            .await?;
            regs.issuer_handles = Some(IssuerHandles {
                renew,
                renew_commit,
            });
            self.active_issuer.store(true, Ordering::Release);
            Ok(())
        } else {
            self.active_issuer.store(false, Ordering::Release);
            let Some(handles) = regs.issuer_handles.take() else {
                return Ok(());
            };
            let r1 = handles.renew.undeclare().await;
            let r2 = handles.renew_commit.undeclare().await;
            if let Err(e) = r1 {
                return Err(TransportError::Backend(format!(
                    "undeclare ca_renew failed: {e}"
                )));
            }
            if let Err(e) = r2 {
                return Err(TransportError::Backend(format!(
                    "undeclare ca_renew_commit failed: {e}"
                )));
            }
            Ok(())
        }
    }

    /// Stops accepting new inbound messages, undeclares queryables/subscribers,
    /// and closes queues while allowing workers holding `InboundReceivers` to finish
    /// draining queued items (§3.4).
    pub async fn begin_drain(&self) -> Result<(), TransportError> {
        self.draining.store(true, Ordering::Release);
        let mut regs = self.regs.lock().await;
        let mut first_err: Option<TransportError> = None;
        if let Some(handles) = regs.issuer_handles.take() {
            self.active_issuer.store(false, Ordering::Release);
            if let Err(e) = handles.renew.undeclare().await {
                first_err.get_or_insert_with(|| {
                    TransportError::Backend(format!("undeclare ca_renew failed: {e}"))
                });
            }
            if let Err(e) = handles.renew_commit.undeclare().await {
                first_err.get_or_insert_with(|| {
                    TransportError::Backend(format!("undeclare ca_renew_commit failed: {e}"))
                });
            }
        }
        for q in regs.node_queryables.drain(..) {
            if let Err(e) = q.undeclare().await {
                first_err.get_or_insert_with(|| {
                    TransportError::Backend(format!("undeclare queryable failed: {e}"))
                });
            }
        }
        if let Some(sub) = regs.info_sub.take()
            && let Err(e) = sub.undeclare().await
        {
            first_err.get_or_insert_with(|| {
                TransportError::Backend(format!("undeclare info sub failed: {e}"))
            });
        }
        self.queues.close_all();
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Waits up to `drain_timeout` for all admitted in-flight reply tasks to finish.
    pub async fn wait_drained(&self, drain_timeout: Duration) -> DrainOutcome {
        self.drain.wait_for_zero(drain_timeout).await
    }

    /// Closes the underlying Zenoh session after draining.
    pub async fn close(self) -> Result<(), TransportError> {
        self.session
            .close()
            .await
            .map_err(|e| TransportError::Backend(format!("zenoh close failed: {e}")))
    }

    /// Convenience shutdown: `begin_drain` -> `wait_drained` -> `close`.
    pub async fn drain_and_close(
        self,
        drain_timeout: Duration,
    ) -> Result<DrainOutcome, TransportError> {
        let drain_err = self.begin_drain().await.err();
        let outcome = self.wait_drained(drain_timeout).await;
        let close_res = self.close().await;
        if let Some(err) = close_res.err().or(drain_err) {
            return Err(err);
        }
        Ok(outcome)
    }

    /// Exposes the raw Zenoh session strictly for tests and isolation verification.
    #[cfg(any(test, feature = "test-helpers"))]
    pub const fn raw_session(&self) -> &zenoh::Session {
        &self.session
    }
}

impl Drop for TransportController {
    fn drop(&mut self) {
        // Ensure workers holding InboundReceivers never hang indefinitely on dropped controller.
        self.draining.store(true, Ordering::Release);
        self.queues.close_all();
    }
}

#[allow(clippy::too_many_arguments)]
async fn declare_v2_queryable(
    session: &zenoh::Session,
    cluster_id: ClusterId,
    endpoint: KeyExprV2,
    queues: InboundQueueSet<InboundItem>,
    pre_auth: Arc<PreAuthPeerLimiter>,
    drain: Arc<DrainTracker>,
    draining: Arc<AtomicBool>,
    counters: Arc<TransportCounters>,
) -> Result<zenoh::query::Queryable<()>, TransportError> {
    let raw_ep = endpoint.to_key_string();
    let reply_key = raw_ep.clone();
    let expected_purpose = endpoint.purpose();
    let rt_handle = tokio::runtime::Handle::current();
    session
        .declare_queryable(&raw_ep)
        .callback(move |query| {
            if draining.load(Ordering::Acquire) {
                counters.draining_drops.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let raw_key = query.key_expr().as_str().to_owned();
            let Ok(parsed) = KeyExprV2::parse(&raw_key) else {
                counters.malformed_key_drops.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if parsed.cluster_id != cluster_id || parsed.purpose() != expected_purpose {
                counters.malformed_key_drops.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let raw_len = query.payload().map_or(0, |p| p.len());
            if raw_len > expected_purpose.max_encoded_envelope_bytes() {
                queues.queue_for(expected_purpose).record_oversize();
                // Silent drop without allocating or signing on oversize frame.
                return;
            }
            // Global per-purpose ingress cap (Zenoh 1.10.2 callbacks do not expose peer ID).
            let peer_id = TransportPeerId(format!("zenoh:ingress:{expected_purpose:?}"));
            if !pre_auth.allow(&peer_id) {
                queues.queue_for(expected_purpose).record_rate_limited();
                // Silent drop without signing on unverified overload (§4.2).
                return;
            }
            let payload = query
                .payload()
                .map(|p| p.to_bytes().to_vec())
                .unwrap_or_default();
            // Enter drain tracker BEFORE enqueue so a concurrent drain cannot observe 0 early.
            let guard = drain.enter();
            let (tx, rx) = oneshot::channel::<Vec<u8>>();
            let item = InboundItem::Query(InboundQuery {
                key: parsed,
                raw_key,
                peer_id,
                payload,
                reply: ReplyHandle::new(expected_purpose, tx),
            });
            if queues.try_enqueue(expected_purpose, raw_len, item).is_ok() {
                let reply_key = reply_key.clone();
                let counters = Arc::clone(&counters);
                rt_handle.spawn(async move {
                    let _guard = guard;
                    if let Ok(bytes) = rx.await {
                        if bytes.len() > max_reply_bytes(expected_purpose) {
                            counters.reply_send_failures.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        if query.reply(&reply_key, bytes).await.is_err() {
                            counters.reply_send_failures.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            } else {
                drop(guard);
            }
        })
        .await
        .map_err(|e| TransportError::Backend(format!("declare queryable failed: {e}")))
}

/// Stage 1 of typestate dual-session reload (§3.4).
///
/// Rollback via `abort()` is ONLY available before calling `swap_and_drain()`, which
/// irreversibly stops admission on `old` and returns `SwappedReload`.
pub struct PreparedReload {
    old: TransportController,
    new: TransportController,
}

/// Stage 2 of typestate dual-session reload (§3.4): `old` has stopped admission and drained.
/// Caller sends `RenewCommitV2` via `self.replacement().outbound()`, then calls `finish()`.
/// No `abort()` is provided because `old` cannot be resumed once drained.
pub struct SwappedReload {
    old: TransportController,
    new: TransportController,
    drain: DrainOutcome,
}

/// Outcome of completing a dual-session reload. Always returns the live replacement
/// controller even if closing the old session returned an error.
pub struct FinishedReload {
    pub controller: TransportController,
    pub drain: DrainOutcome,
    pub old_close_error: Option<TransportError>,
}

impl PreparedReload {
    pub async fn prepare(
        old: TransportController,
        new_cfg: &TransportConfig,
        now_unix: u64,
        backoff: &mut ReloadBackoffState,
        now_ms: u64,
    ) -> Result<(Self, InboundReceivers), Box<(TransportController, TransportError)>> {
        let was_issuer = old.is_active_issuer();
        let (new, new_rx) = match TransportController::open(new_cfg, now_unix).await {
            Ok(pair) => pair,
            Err(err) => {
                backoff.record_failure(now_ms);
                return Err(Box::new((old, err)));
            }
        };
        if was_issuer && let Err(err) = new.set_active_issuer(true).await {
            let _ = new.drain_and_close(Duration::from_secs(1)).await;
            backoff.record_failure(now_ms);
            return Err(Box::new((old, err)));
        }
        Ok((Self { old, new }, new_rx))
    }

    /// Replacement controller before swap.
    pub const fn replacement(&self) -> &TransportController {
        &self.new
    }

    /// Stops admission on `old`, re-syncs issuer role if it changed after `prepare()`,
    /// drains `old`, and transitions irreversibly to `SwappedReload` (§3.4).
    pub async fn swap_and_drain(
        self,
        drain_timeout: Duration,
    ) -> (SwappedReload, DrainOutcome, Option<TransportError>) {
        let old_was_issuer = self.old.is_active_issuer();
        let mut drain_err = self.old.begin_drain().await.err();
        if old_was_issuer != self.new.is_active_issuer()
            && let Err(e) = self.new.set_active_issuer(old_was_issuer).await
        {
            drain_err.get_or_insert(e);
        }
        let drain = self.old.wait_drained(drain_timeout).await;
        (
            SwappedReload {
                old: self.old,
                new: self.new,
                drain,
            },
            drain,
            drain_err,
        )
    }

    /// Aborts before swap: drains the unused replacement and retains the live `old` controller.
    pub async fn abort(
        self,
        drain_timeout: Duration,
        backoff: &mut ReloadBackoffState,
        now_ms: u64,
    ) -> TransportController {
        let _ = self.new.drain_and_close(drain_timeout).await;
        backoff.record_failure(now_ms);
        self.old
    }
}

impl SwappedReload {
    /// Replacement controller to hand to daemon workers and `RenewCommitV2`.
    pub const fn replacement(&self) -> &TransportController {
        &self.new
    }

    pub const fn drain_outcome(&self) -> DrainOutcome {
        self.drain
    }

    /// Closes the old session, records active cert + ACL fingerprints on `backoff`,
    /// and ALWAYS returns the live replacement controller.
    pub async fn finish(self, backoff: &mut ReloadBackoffState) -> FinishedReload {
        let new_cert = self.new.active_cert_sha256();
        let new_acl = self.new.active_acl_sha256();
        let old_close_error = self.old.close().await.err();
        backoff.record_success_with_acl(new_cert, new_acl);
        FinishedReload {
            controller: self.new,
            drain: self.drain,
            old_close_error,
        }
    }
}

/// Hardened stop-then-rebind reload for fixed `listen` endpoints where dual bind is unsupported (§3.4).
/// Records failures on every error path and marks `backoff` inactive if reopening fails.
pub async fn reload_stop_then_rebind(
    old: TransportController,
    new_cfg: &TransportConfig,
    now_unix: u64,
    drain_timeout: Duration,
    backoff: &mut ReloadBackoffState,
    now_ms: u64,
) -> Result<(TransportController, InboundReceivers, DrainOutcome), StopRebindError> {
    let was_issuer = old.is_active_issuer();
    let outcome = match old.drain_and_close(drain_timeout).await {
        Ok(o) => o,
        Err(source) => {
            backoff.mark_inactive();
            backoff.record_failure(now_ms);
            return Err(StopRebindError {
                phase: RebindPhase::CloseOld,
                was_issuer,
                source,
            });
        }
    };
    let (new, new_rx) = match TransportController::open(new_cfg, now_unix).await {
        Ok(pair) => pair,
        Err(source) => {
            backoff.mark_inactive();
            backoff.record_failure(now_ms);
            return Err(StopRebindError {
                phase: RebindPhase::OpenNew,
                was_issuer,
                source,
            });
        }
    };
    if was_issuer && let Err(source) = new.set_active_issuer(true).await {
        let _ = new.drain_and_close(drain_timeout).await;
        backoff.mark_inactive();
        backoff.record_failure(now_ms);
        return Err(StopRebindError {
            phase: RebindPhase::RestoreIssuer,
            was_issuer,
            source,
        });
    }
    backoff.record_success_with_acl(new.active_cert_sha256(), new.active_acl_sha256());
    Ok((new, new_rx, outcome))
}
