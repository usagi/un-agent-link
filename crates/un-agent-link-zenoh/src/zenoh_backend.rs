//! Real Zenoh 1.10.2 mTLS wire binding (`feature = "zenoh-transport"`).
//!
//! Implements `docs/zenoh-transport.md` §2–§4:
//! - Mandatory mTLS (`enable_mtls = true`, `verify_name_on_connect = false`,
//!   `close_link_on_expiration = true`) with base64-encoded PEM credentials
//! - Cluster-scoped ACLs (`ual/v2/c/<cluster_id_hex>/**`) covering `put`,
//!   `declare_subscriber`, `query`, `declare_queryable`, and `reply`
//! - All four `ConnectionMode` variants including zero-listener `OutboundOnly`
//! - Active-issuer `ca/<admin_node>/renew` & `renew_commit` register/undeclare
//! - Pre-enqueue raw size checks, bounded queues, silent drop on overload
//! - Dual-session swap and stop-then-rebind live certificate reload helpers

use crate::backend::{
    ConnectionMode, InboundItem, InboundPublication, InboundQuery, ReloadBackoffState, ReplyHandle,
    TransportConfig, WildcardReply,
};
use crate::error::TransportError;
use crate::keys::{KeyExprV2, max_reply_bytes};
use crate::queue::{
    Clock, InboundMetricsSnapshot, InboundQueueSet, PreAuthPeerLimiter, QueuedItem, SystemClock,
    TransportPeerId,
};
use crate::scheduler::{OutboundMetrics, OutboundScheduler};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, oneshot};
use un_agent_link_protocol::{ClusterId, NodeName, Purpose};
use zeroize::Zeroizing;

/// Default hard cap on replies collected from a wildcard `node/*/info` query.
pub const MAX_WILDCARD_REPLIES: usize = 256;

/// Builds a fail-closed Zenoh mTLS configuration JSON5 for Protocol v2 (§3.2).
pub fn build_zenoh_config(cfg: &TransportConfig) -> Result<zenoh::Config, TransportError> {
    cfg.validate()?;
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

    let prefix = KeyExprV2::cluster_acl_prefix(&cfg.cluster_id);
    let access_control = json!({
        "enabled": true,
        "default_permission": "deny",
        "subjects": [{"id": "cluster", "link_protocols": ["tls"]}],
        "rules": [{
            "id": "cluster-v2-rw",
            "permission": "allow",
            "flows": ["ingress", "egress"],
            "messages": ["put", "declare_subscriber", "query", "declare_queryable", "reply"],
            "key_exprs": [prefix],
        }],
        "policies": [{"subjects": ["cluster"], "rules": ["cluster-v2-rw"]}],
    });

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
            "transport": {"link": {"protocols": ["tls"], "tls": tls}},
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

struct DrainTracker {
    in_flight: AtomicUsize,
    notify: Notify,
}

impl DrainTracker {
    fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            notify: Notify::new(),
        }
    }

    fn enter(self: &Arc<Self>) -> DrainGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        DrainGuard(Arc::clone(self))
    }

    async fn wait_for_zero(&self, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            if self.in_flight.load(Ordering::Acquire) == 0 {
                return;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return;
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

struct IssuerHandles {
    renew: zenoh::query::Queryable<()>,
    renew_commit: zenoh::query::Queryable<()>,
}

/// Active Zenoh 1.10.2 mTLS transport node for Protocol v2.
pub struct ZenohTransport {
    cluster_id: ClusterId,
    local_node: NodeName,
    is_outbound_only: bool,
    active_cert_sha256: [u8; 32],
    session: zenoh::Session,
    queues: InboundQueueSet<InboundItem>,
    pre_auth: Arc<PreAuthPeerLimiter>,
    scheduler: OutboundScheduler,
    drain: Arc<DrainTracker>,
    draining: Arc<AtomicBool>,
    node_queryables: Vec<zenoh::query::Queryable<()>>,
    info_sub: Option<zenoh::pubsub::Subscriber<()>>,
    issuer_handles: Option<IssuerHandles>,
}

impl ZenohTransport {
    /// Opens a mTLS Zenoh session and registers v2 endpoints (unless `OutboundOnly`).
    /// Fails closed if mTLS or session initialization fails (§3.2).
    pub async fn open(cfg: &TransportConfig) -> Result<Self, TransportError> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        Self::open_with_clock(cfg, clock).await
    }

    /// Opens a mTLS Zenoh session with an injected clock for queue/rate-limit metrics.
    pub async fn open_with_clock(
        cfg: &TransportConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        let zenoh_cfg = build_zenoh_config(cfg)?;
        let queues = InboundQueueSet::new(&cfg.queues, Arc::clone(&clock))?;
        let pre_auth = Arc::new(PreAuthPeerLimiter::new(cfg.pre_auth_limiter, clock)?);
        let scheduler = OutboundScheduler::new(cfg.outbound)?;
        let drain = Arc::new(DrainTracker::new());
        let draining = Arc::new(AtomicBool::new(false));
        let active_cert_sha256 = cfg.tls.cert_fingerprint_sha256();
        let is_outbound_only = cfg.mode.is_outbound_only();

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
                )
                .await?;
                node_queryables.push(q);
            }

            let wild_key = KeyExprV2::info_wildcard(cfg.cluster_id).to_key_string();
            let sub_queues = queues.clone();
            let sub_pre_auth = Arc::clone(&pre_auth);
            let sub_draining = Arc::clone(&draining);
            let cid = cfg.cluster_id;
            let self_node = cfg.local_node.clone();
            let sub = session
                .declare_subscriber(&wild_key)
                .callback(move |sample| {
                    if sub_draining.load(Ordering::Acquire) {
                        return;
                    }
                    let raw_key = sample.key_expr().as_str().to_owned();
                    let Ok(parsed) = KeyExprV2::parse(&raw_key) else {
                        return;
                    };
                    if parsed.cluster_id != cid || parsed.purpose() != Purpose::Info {
                        return;
                    }
                    // Skip self-echoed publications.
                    if parsed.destination_node() == Some(&self_node) {
                        return;
                    }
                    let raw_len = sample.payload().len();
                    if raw_len > Purpose::Info.max_encoded_envelope_bytes() {
                        sub_queues.control.record_oversize();
                        return;
                    }
                    let peer_id = TransportPeerId("zenoh:info-pub".into());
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

        Ok(Self {
            cluster_id: cfg.cluster_id,
            local_node: cfg.local_node.clone(),
            is_outbound_only,
            active_cert_sha256,
            session,
            queues,
            pre_auth,
            scheduler,
            drain,
            draining,
            node_queryables,
            info_sub,
            issuer_handles: None,
        })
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

    pub fn is_active_issuer(&self) -> bool {
        self.issuer_handles.is_some()
    }

    pub fn queue_metrics(&self) -> InboundMetricsSnapshot {
        self.queues.metrics_snapshot()
    }

    pub fn outbound_metrics(&self) -> OutboundMetrics {
        self.scheduler.metrics()
    }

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

    /// Registers or undeclares active-issuer queryables (`ca/<admin>/renew` and
    /// `ca/<admin>/renew_commit`) (§2.2).
    pub async fn set_active_issuer(&mut self, active: bool) -> Result<(), TransportError> {
        if active {
            if self.is_outbound_only {
                return Err(TransportError::InvalidConfig(
                    "outbound-only node cannot register active-issuer queryables",
                ));
            }
            if self.issuer_handles.is_some() {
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
            )
            .await?;
            self.issuer_handles = Some(IssuerHandles {
                renew,
                renew_commit,
            });
        } else if let Some(handles) = self.issuer_handles.take() {
            let _ = handles.renew.undeclare().await;
            let _ = handles.renew_commit.undeclare().await;
        }
        Ok(())
    }

    /// Publishes an `InfoSnapshotV2` envelope to `ual/v2/c/<cluster_id>/node/<self>/info`.
    pub async fn put_info(&self, payload: Vec<u8>) -> Result<(), TransportError> {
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

    /// Sends a unicast query scheduled by `OutboundScheduler` with strict reply size checks.
    pub async fn get_unicast(
        &self,
        key: &KeyExprV2,
        payload: Vec<u8>,
        rpc_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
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
        self.scheduler
            .execute(&dest, None, Some(rpc_timeout), move || async move {
                let replies = session
                    .get(&raw_key)
                    .payload(payload)
                    .timeout(rpc_timeout)
                    .await
                    .map_err(|e| TransportError::Backend(format!("zenoh get failed: {e}")))?;
                let reply = replies
                    .recv_async()
                    .await
                    .map_err(|_| TransportError::NoResponder)?;
                let sample = reply.result().map_err(|_| TransportError::NoResponder)?;
                let bytes = sample.payload().to_bytes().to_vec();
                let max_rep = max_reply_bytes(purpose);
                if bytes.len() > max_rep {
                    return Err(TransportError::ReplySizeLimit {
                        actual: bytes.len(),
                        max: max_rep,
                    });
                }
                Ok(bytes)
            })
            .await
    }

    /// Sends a wildcard `node/*/info` query and collects bounded replies within `rpc_timeout`.
    pub async fn get_wildcard_info(
        &self,
        payload: Vec<u8>,
        rpc_timeout: Duration,
    ) -> Result<Vec<WildcardReply>, TransportError> {
        let max = Purpose::Info.max_encoded_envelope_bytes();
        if payload.len() > max {
            return Err(TransportError::SizeLimit {
                purpose: Purpose::Info,
                actual: payload.len(),
                max,
            });
        }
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
            let bytes = sample.payload().to_bytes().to_vec();
            if bytes.len() <= max_rep {
                out.push(WildcardReply {
                    key,
                    raw_key,
                    payload: bytes,
                });
            }
        }
        Ok(out)
    }

    /// Access underlying Zenoh session (e.g., for diagnostics or isolation tests).
    pub const fn session(&self) -> &zenoh::Session {
        &self.session
    }

    /// Undeclares listeners, closes inbound queues, waits up to `drain_timeout` for
    /// in-flight query replies, and closes the Zenoh session (§3.4).
    pub async fn drain_and_close(mut self, drain_timeout: Duration) -> Result<(), TransportError> {
        self.draining.store(true, Ordering::Release);
        if let Some(handles) = self.issuer_handles.take() {
            let _ = handles.renew.undeclare().await;
            let _ = handles.renew_commit.undeclare().await;
        }
        for q in self.node_queryables.drain(..) {
            let _ = q.undeclare().await;
        }
        if let Some(sub) = self.info_sub.take() {
            let _ = sub.undeclare().await;
        }
        self.queues.close_all();
        self.drain.wait_for_zero(drain_timeout).await;
        self.session
            .close()
            .await
            .map_err(|e| TransportError::Backend(format!("zenoh close failed: {e}")))
    }
}

async fn declare_v2_queryable(
    session: &zenoh::Session,
    cluster_id: ClusterId,
    endpoint: KeyExprV2,
    queues: InboundQueueSet<InboundItem>,
    pre_auth: Arc<PreAuthPeerLimiter>,
    drain: Arc<DrainTracker>,
    draining: Arc<AtomicBool>,
) -> Result<zenoh::query::Queryable<()>, TransportError> {
    let raw_ep = endpoint.to_key_string();
    let reply_key = raw_ep.clone();
    let expected_purpose = endpoint.purpose();
    let rt_handle = tokio::runtime::Handle::current();
    session
        .declare_queryable(&raw_ep)
        .callback(move |query| {
            if draining.load(Ordering::Acquire) {
                return;
            }
            let raw_key = query.key_expr().as_str().to_owned();
            let Ok(parsed) = KeyExprV2::parse(&raw_key) else {
                return;
            };
            if parsed.cluster_id != cluster_id || parsed.purpose() != expected_purpose {
                return;
            }
            let raw_len = query.payload().map_or(0, |p| p.len());
            if raw_len > expected_purpose.max_encoded_envelope_bytes() {
                queues.queue_for(expected_purpose).record_oversize();
                // Silent drop without allocating or signing on oversize frame.
                return;
            }
            let peer_id = TransportPeerId(format!("zenoh:query:{expected_purpose:?}"));
            if !pre_auth.allow(&peer_id) {
                queues.queue_for(expected_purpose).record_rate_limited();
                // Silent drop without signing on unverified overload (§4.2).
                return;
            }
            let payload = query
                .payload()
                .map(|p| p.to_bytes().to_vec())
                .unwrap_or_default();
            let (tx, rx) = oneshot::channel::<Vec<u8>>();
            let item = InboundItem::Query(InboundQuery {
                key: parsed,
                raw_key,
                peer_id,
                payload,
                reply: ReplyHandle::new(tx),
            });
            // Only spawn a reply task after enqueue succeeds; full/closed drops silently (§4.2).
            if queues.try_enqueue(expected_purpose, raw_len, item).is_ok() {
                let guard = drain.enter();
                let reply_key = reply_key.clone();
                rt_handle.spawn(async move {
                    let _guard = guard;
                    if let Ok(bytes) = rx.await {
                        let _ = query.reply(&reply_key, bytes).await;
                    }
                });
            }
        })
        .await
        .map_err(|e| TransportError::Backend(format!("declare queryable failed: {e}")))
}

/// Dual-session swap reload for ephemeral listeners (§3.4).
/// Opens the new TLS session alongside the old one, records backoff state,
/// drains the old session, and returns the replacement transport.
pub async fn reload_dual_session<F, Fut>(
    old: ZenohTransport,
    new_cfg: &TransportConfig,
    drain_timeout: Duration,
    backoff: &mut ReloadBackoffState,
    now_ms: u64,
    on_new_session_ready: F,
) -> Result<ZenohTransport, Box<(ZenohTransport, TransportError)>>
where
    F: FnOnce(&ZenohTransport) -> Fut,
    Fut: std::future::Future<Output = Result<(), TransportError>>,
{
    let was_issuer = old.is_active_issuer();
    let mut next = match ZenohTransport::open(new_cfg).await {
        Ok(t) => t,
        Err(err) => {
            backoff.record_failure(now_ms);
            return Err(Box::new((old, err)));
        }
    };
    if was_issuer && let Err(err) = next.set_active_issuer(true).await {
        let _ = next.drain_and_close(drain_timeout).await;
        backoff.record_failure(now_ms);
        return Err(Box::new((old, err)));
    }
    if let Err(err) = on_new_session_ready(&next).await {
        let _ = next.drain_and_close(drain_timeout).await;
        backoff.record_failure(now_ms);
        return Err(Box::new((old, err)));
    }
    backoff.record_success(next.active_cert_sha256());
    let _ = old.drain_and_close(drain_timeout).await;
    Ok(next)
}

/// Stop-then-rebind reload for fixed `listen` endpoints where dual bind is unsupported (§3.4).
pub async fn reload_stop_then_rebind(
    old: ZenohTransport,
    new_cfg: &TransportConfig,
    drain_timeout: Duration,
    backoff: &mut ReloadBackoffState,
    now_ms: u64,
) -> Result<ZenohTransport, TransportError> {
    let was_issuer = old.is_active_issuer();
    old.drain_and_close(drain_timeout).await?;
    let mut next = match ZenohTransport::open(new_cfg).await {
        Ok(t) => t,
        Err(err) => {
            backoff.record_failure(now_ms);
            return Err(err);
        }
    };
    if was_issuer && let Err(err) = next.set_active_issuer(true).await {
        let _ = next.drain_and_close(drain_timeout).await;
        backoff.record_failure(now_ms);
        return Err(err);
    }
    backoff.record_success(next.active_cert_sha256());
    Ok(next)
}
