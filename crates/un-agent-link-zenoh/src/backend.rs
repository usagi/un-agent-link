//! Shared transport types, connection modes, credential verification, standalone policy,
//! live-reload backoff, and the deterministic `InMemoryBackend` fault-injection harness
//! (`docs/zenoh-transport.md` §3, §5.1).

use crate::error::TransportError;
use crate::keys::{KeyExprV2, max_reply_bytes};
use crate::queue::{
    Clock, InboundMetricsSnapshot, InboundQueueSet, InboundQueuesConfig, PreAuthPeerLimiter,
    PreAuthRateLimitConfig, QueuedItem, SystemClock, TransportPeerId,
};
use crate::scheduler::{OutboundMetrics, OutboundScheduler, OutboundSchedulerConfig};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::{SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use un_agent_link_protocol::cert::{
    VerifiedLeafCert, parse_single_cert_pem, verify_ca_cert, verify_leaf_cert,
};
use un_agent_link_protocol::crypto::sha256;
use un_agent_link_protocol::{ClusterId, NodeName, Purpose};
use zeroize::Zeroizing;

/// Default hard cap on replies collected from a wildcard `node/*/info` query.
pub const MAX_WILDCARD_REPLIES: usize = 256;

/// Strategy for reloading renewed TLS credentials (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadStrategy {
    /// Ephemeral listener: open new TLS session alongside old session, swap, drain, close old.
    DualSessionSwap,
    /// Fixed listener: stop/drain old session cleanly, re-bind with new TLS credentials.
    StopThenRebind,
}

/// Zenoh link connection mode matrix (`docs/zenoh-transport.md` §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionMode {
    /// Default zero-config LAN: ephemeral `tls/` listener + multicast scouting.
    Auto {
        multicast_address: Option<String>,
        multicast_interface: Option<String>,
    },
    /// Explicit `tls/` listener(s) + optional multicast scouting.
    ExplicitListen {
        listen: Vec<String>,
        multicast: bool,
        multicast_address: Option<String>,
        multicast_interface: Option<String>,
    },
    /// Outbound-only `tls/` client with zero listeners and zero queryables.
    OutboundOnly { connect: Vec<String> },
    /// Explicit `tls/` listener(s) + explicit `connect` peer(s).
    ExplicitBoth {
        listen: Vec<String>,
        connect: Vec<String>,
        multicast: bool,
        multicast_address: Option<String>,
        multicast_interface: Option<String>,
    },
}

impl Default for ConnectionMode {
    fn default() -> Self {
        Self::Auto {
            multicast_address: None,
            multicast_interface: None,
        }
    }
}

impl ConnectionMode {
    /// Validates that all endpoints are strict `tls/<host>:<port>` without query or
    /// fragment overrides (`?`, `#`, `@`, whitespace, control characters) (§3.2).
    pub fn validate(&self) -> Result<(), TransportError> {
        match self {
            Self::Auto { .. } => Ok(()),
            Self::ExplicitListen { listen, .. } => {
                if listen.is_empty() {
                    return Err(TransportError::InvalidConfig(
                        "ExplicitListen requires at least one listen endpoint",
                    ));
                }
                for ep in listen {
                    validate_tls_endpoint(ep, true)?;
                }
                Ok(())
            }
            Self::OutboundOnly { connect } => {
                if connect.is_empty() {
                    return Err(TransportError::InvalidConfig(
                        "OutboundOnly requires at least one connect endpoint",
                    ));
                }
                for ep in connect {
                    validate_tls_endpoint(ep, false)?;
                }
                Ok(())
            }
            Self::ExplicitBoth {
                listen, connect, ..
            } => {
                if listen.is_empty() || connect.is_empty() {
                    return Err(TransportError::InvalidConfig(
                        "ExplicitBoth requires non-empty listen and connect endpoints",
                    ));
                }
                for ep in listen {
                    validate_tls_endpoint(ep, true)?;
                }
                for ep in connect {
                    validate_tls_endpoint(ep, false)?;
                }
                Ok(())
            }
        }
    }

    /// Returns `true` when this node must open zero listeners and zero queryables.
    pub const fn is_outbound_only(&self) -> bool {
        matches!(self, Self::OutboundOnly { .. })
    }

    /// Returns the recommended live certificate reload strategy (§3.4).
    pub fn reload_strategy(&self) -> ReloadStrategy {
        match self {
            Self::Auto { .. } | Self::OutboundOnly { .. } => ReloadStrategy::DualSessionSwap,
            Self::ExplicitListen { listen, .. } | Self::ExplicitBoth { listen, .. } => {
                if !listen.is_empty()
                    && listen
                        .iter()
                        .all(|ep| parse_tls_port(ep).is_ok_and(|port| port == 0))
                {
                    ReloadStrategy::DualSessionSwap
                } else {
                    ReloadStrategy::StopThenRebind
                }
            }
        }
    }
}

/// Strictly parses `tls/<host>:<port>` and rejects any `?`/`#`/`@`/`/` suffix that
/// could override Zenoh TLS configuration parameters such as `#enable_mtls=false` (§3.2).
pub fn validate_tls_endpoint(ep: &str, allow_port_zero: bool) -> Result<u16, TransportError> {
    let port = parse_tls_port(ep)?;
    if !allow_port_zero && port == 0 {
        return Err(TransportError::InvalidConfig(
            "connect endpoint port must be non-zero",
        ));
    }
    Ok(port)
}

fn parse_tls_port(ep: &str) -> Result<u16, TransportError> {
    let Some(authority) = ep.strip_prefix("tls/") else {
        return Err(TransportError::InvalidConfig(
            "all endpoints must start with tls/",
        ));
    };
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '@' | '/'))
    {
        return Err(TransportError::InvalidConfig(
            "invalid characters or parameter suffix in tls/ endpoint",
        ));
    }
    let (_, port_str) = authority
        .rsplit_once(':')
        .ok_or(TransportError::InvalidConfig(
            "tls/ endpoint must include :port",
        ))?;
    // Reject leading zeros or signs (e.g. "+7447", "007447") for all address families.
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || (port_str.len() > 1 && port_str.starts_with('0'))
    {
        return Err(TransportError::InvalidConfig(
            "non-canonical port in tls/ endpoint",
        ));
    }
    if authority.parse::<SocketAddrV4>().is_ok() {
        return port_str
            .parse::<u16>()
            .map_err(|_| TransportError::InvalidConfig("invalid port in tls/ endpoint"));
    }
    if authority.parse::<SocketAddrV6>().is_ok() {
        return Err(TransportError::InvalidConfig(
            "IPv6 endpoints are not supported by Zenoh 1.10.2 TLS server-name parser",
        ));
    }
    // Hostname:port (strict RFC-1123 ASCII labels; reject all-digit final label).
    let (host, _) = authority
        .rsplit_once(':')
        .ok_or(TransportError::InvalidConfig(
            "tls/ endpoint must include :port",
        ))?;
    if !is_valid_hostname(host) {
        return Err(TransportError::InvalidConfig(
            "invalid hostname in tls/ endpoint",
        ));
    }
    port_str
        .parse::<u16>()
        .map_err(|_| TransportError::InvalidConfig("invalid port in tls/ endpoint"))
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let last_label = host.rsplit('.').next().unwrap_or("");
    if last_label.is_empty() || last_label.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Mutual TLS PEM credentials for Protocol v2 links.
/// `key_pem` is zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct TlsCredentials {
    pub ca_pem: Zeroizing<Vec<u8>>,
    pub cert_pem: Zeroizing<Vec<u8>>,
    pub key_pem: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for TlsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCredentials")
            .field("ca_pem_len", &self.ca_pem.len())
            .field("cert_pem_len", &self.cert_pem.len())
            .field("cert_sha256", &self.cert_fingerprint_sha256())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl TlsCredentials {
    pub fn new(ca_pem: Vec<u8>, cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        Self {
            ca_pem: Zeroizing::new(ca_pem),
            cert_pem: Zeroizing::new(cert_pem),
            key_pem: Zeroizing::new(key_pem),
        }
    }

    /// Basic non-empty check used by config validation.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.ca_pem.is_empty() || self.cert_pem.is_empty() || self.key_pem.is_empty() {
            return Err(TransportError::InvalidConfig(
                "TLS CA, certificate, and private key PEMs must be non-empty",
            ));
        }
        Ok(())
    }

    /// Strictly validates CA cert, leaf cert chain, validity window, expected CN,
    /// and private-key match before opening a TLS session (fail closed, §3.2, §3.4).
    pub fn validate_for_node(
        &self,
        expected_node: &NodeName,
        now_unix: u64,
    ) -> Result<VerifiedLeafCert, TransportError> {
        self.validate()?;
        let ca_der = parse_single_cert_pem(&self.ca_pem)?;
        let _ca_pub = verify_ca_cert(&ca_der, now_unix)?;
        let leaf_der = parse_single_cert_pem(&self.cert_pem)?;
        let leaf = verify_leaf_cert(&ca_der, &leaf_der, expected_node, now_unix)?;
        let key_der = parse_single_pkcs8_key_pem(&self.key_pem)?;
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&key_der)
            .map_err(|_| TransportError::InvalidConfig("invalid Ed25519 PKCS#8 private key"))?;
        if kp.public_key().as_ref() != leaf.ed25519_pub.as_slice() {
            return Err(TransportError::InvalidConfig(
                "TLS private key does not match leaf certificate public key",
            ));
        }
        Ok(leaf)
    }

    /// Computes canonical SHA-256 fingerprint of the leaf certificate DER.
    /// Fails closed if `cert_pem` is not a valid single certificate PEM.
    pub fn cert_fingerprint_sha256_strict(&self) -> Result<[u8; 32], TransportError> {
        let der = parse_single_cert_pem(&self.cert_pem)?;
        Ok(sha256(&der))
    }

    /// Computes SHA-256 fingerprint of leaf DER when valid PEM, falling back to raw PEM
    /// bytes for non-fatal `Debug` formatting.
    pub fn cert_fingerprint_sha256(&self) -> [u8; 32] {
        self.cert_fingerprint_sha256_strict()
            .unwrap_or_else(|_| sha256(&self.cert_pem))
    }
}

fn parse_single_pkcs8_key_pem(pem_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, TransportError> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|_| TransportError::InvalidConfig("private key PEM must be valid UTF-8"))?;
    let mut b64 = Zeroizing::new(String::new());
    let mut in_block = false;
    let mut saw_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PRIVATE KEY-----" {
            if saw_block || in_block {
                return Err(TransportError::InvalidConfig(
                    "multiple private key blocks in PEM",
                ));
            }
            in_block = true;
            continue;
        }
        if trimmed == "-----END PRIVATE KEY-----" {
            if !in_block {
                return Err(TransportError::InvalidConfig(
                    "unexpected END PRIVATE KEY marker",
                ));
            }
            in_block = false;
            saw_block = true;
            continue;
        }
        if in_block {
            b64.push_str(trimmed);
        } else if !trimmed.is_empty() {
            return Err(TransportError::InvalidConfig(
                "unexpected content outside PKCS#8 PRIVATE KEY PEM block",
            ));
        }
    }
    if !saw_block || in_block || b64.is_empty() {
        return Err(TransportError::InvalidConfig(
            "expected a single PKCS#8 PRIVATE KEY PEM block",
        ));
    }
    let der = BASE64
        .decode(b64.as_bytes())
        .map_err(|_| TransportError::InvalidConfig("invalid base64 in private key PEM"))?;
    Ok(Zeroizing::new(der))
}

/// Complete configuration for opening a Protocol v2 transport node.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub cluster_id: ClusterId,
    pub local_node: NodeName,
    pub mode: ConnectionMode,
    pub tls: TlsCredentials,
    /// Known cluster member CNs permitted by per-CN ACL rules (§3.2).
    pub allowed_peers: BTreeSet<NodeName>,
    /// Revoked cluster member CNs excluded from ACL rules (§3.2).
    pub revoked_peers: BTreeSet<NodeName>,
    pub queues: InboundQueuesConfig,
    pub pre_auth_limiter: PreAuthRateLimitConfig,
    pub outbound: OutboundSchedulerConfig,
}

impl TransportConfig {
    pub fn validate(&self) -> Result<(), TransportError> {
        self.mode.validate()?;
        self.tls.validate()?;
        self.queues.validate()?;
        self.pre_auth_limiter.validate()?;
        self.outbound.validate()?;
        Ok(())
    }

    /// Returns `allowed_peers` minus `revoked_peers` and `local_node`.
    pub fn effective_allowed_peers(&self) -> BTreeSet<NodeName> {
        self.allowed_peers
            .iter()
            .filter(|n| *n != &self.local_node && !self.revoked_peers.contains(*n))
            .cloned()
            .collect()
    }

    /// Canonical SHA-256 fingerprint of the active ACL membership set.
    pub fn acl_fingerprint_sha256(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.cluster_id.0);
        buf.push(0);
        buf.extend_from_slice(self.local_node.as_str().as_bytes());
        for peer in self.effective_allowed_peers() {
            buf.push(0);
            buf.extend_from_slice(peer.as_str().as_bytes());
        }
        sha256(&buf)
    }
}

/// Result of probing the local daemon IPC endpoint (§3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcProbeResult {
    DaemonAvailable,
    DaemonAbsent,
    IpcError(String),
}

/// Chosen route for `artifact send` (§3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactSendRoute {
    DelegateIpc,
    StandaloneOutboundOnly,
}

/// Enforces the `artifact send` non-listening rule (§3.3).
///
/// - Never silently bypasses a live daemon on `IpcError`.
/// - Standalone mode requires `DaemonAbsent`, explicit opt-in, and an explicit non-zero target.
pub fn decide_artifact_transport(
    probe: &IpcProbeResult,
    allow_standalone: bool,
    explicit_target: Option<&str>,
) -> Result<ArtifactSendRoute, TransportError> {
    match probe {
        IpcProbeResult::DaemonAvailable => Ok(ArtifactSendRoute::DelegateIpc),
        IpcProbeResult::IpcError(_) => Err(TransportError::StandaloneNotPermitted(
            "local daemon IPC returned an error; refusing standalone bypass",
        )),
        IpcProbeResult::DaemonAbsent => {
            if !allow_standalone {
                return Err(TransportError::StandaloneNotPermitted(
                    "daemon is absent and standalone mode is disabled",
                ));
            }
            let Some(target) = explicit_target else {
                return Err(TransportError::StandaloneNotPermitted(
                    "standalone mode requires an explicit tls/ target endpoint",
                ));
            };
            validate_tls_endpoint(target, false)?;
            Ok(ArtifactSendRoute::StandaloneOutboundOnly)
        }
    }
}

/// Serializable snapshot of `ReloadBackoffState` persisted outside the session object (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReloadBackoffSnapshot {
    pub active_cert_sha256: Option<[u8; 32]>,
    pub persisted_cert_sha256: [u8; 32],
    pub active_acl_sha256: Option<[u8; 32]>,
    pub persisted_acl_sha256: [u8; 32],
    pub consecutive_failures: u32,
    pub next_retry_at_ms: Option<u64>,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
}

/// Persisted-outside-session backoff and mismatch state for live TLS & ACL reload (§3.4).
#[derive(Debug, Clone)]
pub struct ReloadBackoffState {
    active_cert_sha256: Option<[u8; 32]>,
    persisted_cert_sha256: [u8; 32],
    active_acl_sha256: Option<[u8; 32]>,
    persisted_acl_sha256: [u8; 32],
    consecutive_failures: u32,
    next_retry_at_ms: Option<u64>,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
}

impl ReloadBackoffState {
    pub fn new(initial_cert_sha256: [u8; 32], base_backoff_ms: u64, max_backoff_ms: u64) -> Self {
        let base = base_backoff_ms.max(1);
        let max = max_backoff_ms.max(base);
        Self {
            active_cert_sha256: Some(initial_cert_sha256),
            persisted_cert_sha256: initial_cert_sha256,
            active_acl_sha256: Some([0u8; 32]),
            persisted_acl_sha256: [0u8; 32],
            consecutive_failures: 0,
            next_retry_at_ms: None,
            base_backoff_ms: base,
            max_backoff_ms: max,
        }
    }

    pub fn from_snapshot(snap: ReloadBackoffSnapshot) -> Self {
        let base = snap.base_backoff_ms.max(1);
        let max = snap.max_backoff_ms.max(base);
        Self {
            active_cert_sha256: snap.active_cert_sha256,
            persisted_cert_sha256: snap.persisted_cert_sha256,
            active_acl_sha256: snap.active_acl_sha256,
            persisted_acl_sha256: snap.persisted_acl_sha256,
            consecutive_failures: snap.consecutive_failures,
            next_retry_at_ms: snap.next_retry_at_ms,
            base_backoff_ms: base,
            max_backoff_ms: max,
        }
    }

    /// Restores persisted backoff after process restart: clears active fingerprints
    /// (no session is running yet) and clamps `next_retry_at_ms` to `now_ms + max_backoff_ms`.
    pub fn from_snapshot_for_restart(snap: ReloadBackoffSnapshot, now_ms: u64) -> Self {
        let mut state = Self::from_snapshot(snap);
        state.active_cert_sha256 = None;
        state.active_acl_sha256 = None;
        let max_deadline = now_ms.saturating_add(state.max_backoff_ms);
        state.next_retry_at_ms = state.next_retry_at_ms.map(|t| t.min(max_deadline));
        state
    }

    pub const fn snapshot(&self) -> ReloadBackoffSnapshot {
        ReloadBackoffSnapshot {
            active_cert_sha256: self.active_cert_sha256,
            persisted_cert_sha256: self.persisted_cert_sha256,
            active_acl_sha256: self.active_acl_sha256,
            persisted_acl_sha256: self.persisted_acl_sha256,
            consecutive_failures: self.consecutive_failures,
            next_retry_at_ms: self.next_retry_at_ms,
            base_backoff_ms: self.base_backoff_ms,
            max_backoff_ms: self.max_backoff_ms,
        }
    }

    pub fn set_persisted_cert_sha256(&mut self, sha: [u8; 32]) {
        self.persisted_cert_sha256 = sha;
    }

    pub fn set_persisted_acl_sha256(&mut self, sha: [u8; 32]) {
        self.persisted_acl_sha256 = sha;
    }

    pub const fn active_cert_sha256(&self) -> Option<[u8; 32]> {
        self.active_cert_sha256
    }

    pub const fn active_acl_sha256(&self) -> Option<[u8; 32]> {
        self.active_acl_sha256
    }

    pub const fn persisted_cert_sha256(&self) -> [u8; 32] {
        self.persisted_cert_sha256
    }

    pub const fn persisted_acl_sha256(&self) -> [u8; 32] {
        self.persisted_acl_sha256
    }

    pub const fn next_retry_at_ms(&self) -> Option<u64> {
        self.next_retry_at_ms
    }

    /// Returns `true` when persisted credentials differ from the active TLS session (`doctor`).
    pub fn has_credential_mismatch(&self) -> bool {
        self.active_cert_sha256 != Some(self.persisted_cert_sha256)
    }

    /// Returns `true` when persisted ACL membership differs from the active session.
    pub fn has_acl_mismatch(&self) -> bool {
        self.active_acl_sha256 != Some(self.persisted_acl_sha256)
    }

    /// Returns `true` when either credentials or ACL membership require reload.
    pub fn has_config_mismatch(&self) -> bool {
        self.has_credential_mismatch() || self.has_acl_mismatch()
    }

    pub fn should_attempt_reload(&self, now_ms: u64) -> bool {
        if !self.has_config_mismatch() {
            return false;
        }
        self.next_retry_at_ms.is_none_or(|t| now_ms >= t)
    }

    /// Marks the active session stopped (e.g., after closing old session before a failed rebind).
    pub fn mark_inactive(&mut self) {
        self.active_cert_sha256 = None;
        self.active_acl_sha256 = None;
    }

    pub fn record_failure(&mut self, now_ms: u64) {
        let shift = self.consecutive_failures.min(16);
        let factor = 1u64 << shift;
        let delay = self
            .base_backoff_ms
            .saturating_mul(factor)
            .min(self.max_backoff_ms);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.next_retry_at_ms = Some(now_ms.saturating_add(delay));
    }

    /// Records the newly activated session certificate fingerprint WITHOUT overwriting
    /// `persisted_cert_sha256` (so a concurrent newer persistence update stays visible).
    pub fn record_success(&mut self, active_cert_sha256: [u8; 32]) {
        self.active_cert_sha256 = Some(active_cert_sha256);
        if !self.has_config_mismatch() {
            self.consecutive_failures = 0;
            self.next_retry_at_ms = None;
        }
    }

    /// Records both active certificate and ACL fingerprints without overwriting persisted values.
    pub fn record_success_with_acl(
        &mut self,
        active_cert_sha256: [u8; 32],
        active_acl_sha256: [u8; 32],
    ) {
        self.active_cert_sha256 = Some(active_cert_sha256);
        self.active_acl_sha256 = Some(active_acl_sha256);
        if !self.has_config_mismatch() {
            self.consecutive_failures = 0;
            self.next_retry_at_ms = None;
        }
    }

    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }
}

/// Reply handle for a single inbound query.
///
/// Dropping this handle without calling `send` performs a silent transport drop
/// without signing `SignedAckV2` (§4.2). Calling `send` submits the encoded reply
/// locally to the transport reply channel; it does not guarantee network delivery.
#[derive(Clone)]
pub struct ReplyHandle {
    purpose: Purpose,
    tx: Arc<Mutex<Option<oneshot::Sender<Vec<u8>>>>>,
}

impl fmt::Debug for ReplyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplyHandle")
            .field("purpose", &self.purpose)
            .finish()
    }
}

impl ReplyHandle {
    pub fn new(purpose: Purpose, tx: oneshot::Sender<Vec<u8>>) -> Self {
        Self {
            purpose,
            tx: Arc::new(Mutex::new(Some(tx))),
        }
    }

    /// Wraps a shared first-winner reply sender (used for duplicate query fault simulation).
    pub fn shared(purpose: Purpose, tx: Arc<Mutex<Option<oneshot::Sender<Vec<u8>>>>>) -> Self {
        Self { purpose, tx }
    }

    /// Validates reply size against the normative limit and submits bytes locally
    /// to the transport reply queue. Returns `Err(TransportError::Backend(_))` if
    /// the local receiver has already been dropped or another duplicate already replied.
    pub fn send(self, bytes: Vec<u8>) -> Result<(), TransportError> {
        let max = max_reply_bytes(self.purpose);
        if bytes.len() > max {
            return Err(TransportError::ReplySizeLimit {
                actual: bytes.len(),
                max,
            });
        }
        let sender = self
            .tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| TransportError::Backend("reply already sent".into()))?;
        sender
            .send(bytes)
            .map_err(|_| TransportError::Backend("reply receiver closed".into()))
    }
}

/// Inbound request received via a queryable endpoint.
#[derive(Debug)]
pub struct InboundQuery {
    pub key: KeyExprV2,
    pub raw_key: String,
    pub peer_id: TransportPeerId,
    pub payload: Vec<u8>,
    pub reply: ReplyHandle,
}

/// Inbound publication received via `node/*/info` subscription.
#[derive(Debug)]
pub struct InboundPublication {
    pub key: KeyExprV2,
    pub raw_key: String,
    pub peer_id: TransportPeerId,
    pub payload: Vec<u8>,
}

/// Unified item stored in the four bounded inbound queues.
#[derive(Debug)]
pub enum InboundItem {
    Query(InboundQuery),
    Publication(InboundPublication),
}

/// Single reply collected from a wildcard `node/*/info` discovery query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WildcardReply {
    pub key: KeyExprV2,
    pub raw_key: String,
    pub payload: Vec<u8>,
}

/// Fault-injection actions supported by `InMemoryBus` (§5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultAction {
    Drop {
        purpose: Option<Purpose>,
    },
    Duplicate {
        purpose: Option<Purpose>,
        copies: usize,
    },
    Delay {
        purpose: Option<Purpose>,
        delay: Duration,
    },
    Reorder {
        purpose: Purpose,
        batch_size: usize,
    },
    SpoofKey {
        purpose: Option<Purpose>,
        raw_key: String,
    },
    DropReply {
        purpose: Option<Purpose>,
    },
}

impl FaultAction {
    fn matches(&self, purpose: Purpose) -> bool {
        match self {
            Self::Drop { purpose: p }
            | Self::Duplicate { purpose: p, .. }
            | Self::Delay { purpose: p, .. }
            | Self::SpoofKey { purpose: p, .. }
            | Self::DropReply { purpose: p } => p.is_none_or(|x| x == purpose),
            Self::Reorder { purpose: p, .. } => *p == purpose,
        }
    }
}

/// Fault plan applied per delivery inside `InMemoryBus`.
#[derive(Debug, Clone, Default)]
pub struct FaultPlan {
    actions: Vec<FaultAction>,
}

impl FaultPlan {
    pub fn new(actions: Vec<FaultAction>) -> Self {
        Self { actions }
    }

    pub fn push(&mut self, action: FaultAction) {
        self.actions.push(action);
    }

    pub fn clear(&mut self) {
        self.actions.clear();
    }
}

enum PacketOp {
    Publication,
    Query(Arc<Mutex<Option<oneshot::Sender<Vec<u8>>>>>),
}

struct PendingPacket {
    target: NodeName,
    raw_key: String,
    sender_peer: TransportPeerId,
    payload: Vec<u8>,
    op: PacketOp,
}

struct NodeSlot {
    is_outbound_only: bool,
    active_issuer: AtomicBool,
    queues: InboundQueueSet<InboundItem>,
    pre_auth: PreAuthPeerLimiter,
}

struct BusState {
    nodes: HashMap<NodeName, Arc<NodeSlot>>,
    partitions: BTreeSet<(NodeName, NodeName)>,
    faults: FaultPlan,
    reorder_buffers: HashMap<(NodeName, Purpose), Vec<PendingPacket>>,
}

/// Deterministic in-process cluster bus with fault injection (no sockets, §5.1).
pub struct InMemoryBus {
    cluster_id: ClusterId,
    clock: Arc<dyn Clock>,
    state: Mutex<BusState>,
}

impl InMemoryBus {
    pub fn new(cluster_id: ClusterId) -> Arc<Self> {
        Self::with_clock(cluster_id, Arc::new(SystemClock::new()))
    }

    pub fn with_clock(cluster_id: ClusterId, clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            cluster_id,
            clock,
            state: Mutex::new(BusState {
                nodes: HashMap::new(),
                partitions: BTreeSet::new(),
                faults: FaultPlan::default(),
                reorder_buffers: HashMap::new(),
            }),
        })
    }

    pub const fn cluster_id(&self) -> ClusterId {
        self.cluster_id
    }

    pub fn register_node(
        self: &Arc<Self>,
        node_name: NodeName,
        is_outbound_only: bool,
        queues_cfg: &InboundQueuesConfig,
        pre_auth_cfg: PreAuthRateLimitConfig,
        outbound_cfg: OutboundSchedulerConfig,
    ) -> Result<InMemoryNode, TransportError> {
        let queues = InboundQueueSet::new(queues_cfg, Arc::clone(&self.clock))?;
        let pre_auth = PreAuthPeerLimiter::new(pre_auth_cfg, Arc::clone(&self.clock))?;
        let scheduler = OutboundScheduler::new(outbound_cfg)?;
        let slot = Arc::new(NodeSlot {
            is_outbound_only,
            active_issuer: AtomicBool::new(false),
            queues: queues.clone(),
            pre_auth,
        });
        let previous = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.nodes.insert(node_name.clone(), Arc::clone(&slot))
        };
        if let Some(old_slot) = previous {
            old_slot.queues.close_all();
        }
        Ok(InMemoryNode {
            bus: Arc::clone(self),
            name: node_name,
            slot,
            scheduler,
        })
    }

    /// Removes `node` from the bus registry and closes its inbound queues.
    pub fn unregister_node(&self, node: &NodeName) {
        let removed = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.reorder_buffers.retain(|(n, _), _| n != node);
            state.nodes.remove(node)
        };
        if let Some(slot) = removed {
            slot.queues.close_all();
        }
    }

    /// Flushes any partially filled reorder buffers in reverse order.
    pub fn flush_reorder_buffers(&self) {
        let pending: Vec<(Arc<NodeSlot>, PendingPacket)> = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            let drained = std::mem::take(&mut state.reorder_buffers);
            for ((target, _), mut buf) in drained {
                if let Some(slot) = state.nodes.get(&target).cloned() {
                    buf.reverse();
                    for pkt in buf {
                        out.push((Arc::clone(&slot), pkt));
                    }
                }
            }
            out
        };
        for (slot, pkt) in pending {
            let _ = deliver_one(&slot, self.cluster_id, pkt);
        }
    }

    pub fn set_faults(&self, plan: FaultPlan) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).faults = plan;
    }

    pub fn partition(&self, a: &NodeName, b: &NodeName) {
        let key = ordered_pair(a, b);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .partitions
            .insert(key);
    }

    pub fn heal(&self, a: &NodeName, b: &NodeName) {
        let key = ordered_pair(a, b);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .partitions
            .remove(&key);
    }

    fn is_partitioned(&self, a: &NodeName, b: &NodeName) -> bool {
        let key = ordered_pair(a, b);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .partitions
            .contains(&key)
    }

    /// Directly injects a raw frame into `target` (useful for spoofed-key and queue tests).
    pub fn inject_raw_publication(
        &self,
        target: &NodeName,
        raw_key: &str,
        peer_id: TransportPeerId,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        let slot = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .nodes
            .get(target)
            .cloned()
            .ok_or(TransportError::NoResponder)?;
        deliver_publication(&slot, self.cluster_id, raw_key, peer_id, payload)
    }
}

fn ordered_pair(a: &NodeName, b: &NodeName) -> (NodeName, NodeName) {
    if a <= b {
        (a.clone(), b.clone())
    } else {
        (b.clone(), a.clone())
    }
}

fn deliver_publication(
    slot: &NodeSlot,
    cluster_id: ClusterId,
    raw_key: &str,
    peer_id: TransportPeerId,
    payload: Vec<u8>,
) -> Result<(), TransportError> {
    if slot.is_outbound_only {
        return Err(TransportError::NoResponder);
    }
    let key = KeyExprV2::parse(raw_key)?;
    if key.cluster_id != cluster_id {
        return Err(TransportError::InvalidKey("cluster_id mismatch"));
    }
    let purpose = key.purpose();
    let max_bytes = purpose.max_encoded_envelope_bytes();
    if payload.len() > max_bytes {
        return slot.queues.try_enqueue(
            purpose,
            payload.len(),
            InboundItem::Publication(InboundPublication {
                key,
                raw_key: raw_key.to_owned(),
                peer_id,
                payload,
            }),
        );
    }
    if !slot.pre_auth.allow(&peer_id) {
        slot.queues.queue_for(purpose).record_rate_limited();
        return Err(TransportError::RateLimited);
    }
    let raw_len = payload.len();
    slot.queues.try_enqueue(
        purpose,
        raw_len,
        InboundItem::Publication(InboundPublication {
            key,
            raw_key: raw_key.to_owned(),
            peer_id,
            payload,
        }),
    )
}

fn deliver_query(
    slot: &NodeSlot,
    cluster_id: ClusterId,
    raw_key: &str,
    peer_id: TransportPeerId,
    payload: Vec<u8>,
    reply_tx: Arc<Mutex<Option<oneshot::Sender<Vec<u8>>>>>,
) -> Result<(), TransportError> {
    if slot.is_outbound_only {
        return Err(TransportError::NoResponder);
    }
    let key = KeyExprV2::parse(raw_key)?;
    if key.cluster_id != cluster_id {
        return Err(TransportError::InvalidKey("cluster_id mismatch"));
    }
    let purpose = key.purpose();
    if matches!(purpose, Purpose::CaRenew | Purpose::CaRenewCommit)
        && !slot.active_issuer.load(Ordering::Acquire)
    {
        return Err(TransportError::NoResponder);
    }
    let raw_len = payload.len();
    if raw_len > purpose.max_encoded_envelope_bytes() {
        slot.queues.queue_for(purpose).record_oversize();
        return Err(TransportError::SizeLimit {
            purpose,
            actual: raw_len,
            max: purpose.max_encoded_envelope_bytes(),
        });
    }
    if !slot.pre_auth.allow(&peer_id) {
        slot.queues.queue_for(purpose).record_rate_limited();
        return Err(TransportError::RateLimited);
    }
    slot.queues.try_enqueue(
        purpose,
        raw_len,
        InboundItem::Query(InboundQuery {
            key,
            raw_key: raw_key.to_owned(),
            peer_id,
            payload,
            reply: ReplyHandle::shared(purpose, reply_tx),
        }),
    )
}

/// Handle to a simulated node connected to an `InMemoryBus`.
pub struct InMemoryNode {
    bus: Arc<InMemoryBus>,
    name: NodeName,
    slot: Arc<NodeSlot>,
    scheduler: OutboundScheduler,
}

impl InMemoryNode {
    pub fn name(&self) -> &NodeName {
        &self.name
    }

    pub fn is_outbound_only(&self) -> bool {
        self.slot.is_outbound_only
    }

    pub fn set_active_issuer(&self, active: bool) -> Result<(), TransportError> {
        if active && self.slot.is_outbound_only {
            return Err(TransportError::InvalidConfig(
                "outbound-only node cannot register active-issuer queryables",
            ));
        }
        self.slot.active_issuer.store(active, Ordering::Release);
        Ok(())
    }

    pub fn is_active_issuer(&self) -> bool {
        self.slot.active_issuer.load(Ordering::Acquire)
    }

    pub fn queue_metrics(&self) -> InboundMetricsSnapshot {
        self.slot.queues.metrics_snapshot()
    }

    pub fn outbound_metrics(&self) -> OutboundMetrics {
        self.scheduler.metrics()
    }

    pub fn close(&self) {
        self.slot.queues.close_all();
    }

    pub async fn recv_deliver(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.deliver.recv().await
    }

    pub async fn recv_control(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.control.recv().await
    }

    pub async fn recv_admin_and_sync(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.admin_and_sync.recv().await
    }

    pub async fn recv_artifact(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.artifact.recv().await
    }

    pub fn try_recv_deliver(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.deliver.try_recv()
    }

    pub fn try_recv_control(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.control.try_recv()
    }

    pub fn try_recv_admin_and_sync(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.admin_and_sync.try_recv()
    }

    pub fn try_recv_artifact(&self) -> Option<QueuedItem<InboundItem>> {
        self.slot.queues.artifact.try_recv()
    }

    /// Publishes `InfoSnapshotV2` bytes to `node/<self>/info` across all reachable peers.
    pub async fn put_info(&self, payload: Vec<u8>) -> Result<(), TransportError> {
        let max = Purpose::Info.max_encoded_envelope_bytes();
        if payload.len() > max {
            return Err(TransportError::SizeLimit {
                purpose: Purpose::Info,
                actual: payload.len(),
                max,
            });
        }
        let key = KeyExprV2::info(self.bus.cluster_id, self.name.clone()).to_key_string();
        let peer_id = TransportPeerId(format!("inmem:{}", self.name));
        let targets: Vec<NodeName> = self
            .bus
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .nodes
            .iter()
            .filter(|(n, s)| **n != self.name && !s.is_outbound_only)
            .map(|(n, _)| n.clone())
            .collect();
        for target in targets {
            if self.bus.is_partitioned(&self.name, &target) {
                continue;
            }
            self.dispatch_packet(PendingPacket {
                target,
                raw_key: key.clone(),
                sender_peer: peer_id.clone(),
                payload: payload.clone(),
                op: PacketOp::Publication,
            })
            .await;
        }
        Ok(())
    }

    /// Sends a unicast query scheduled via `OutboundScheduler` with strict size checks.
    ///
    /// Receiver-side `QueueFull`, `QueueClosed`, and `RateLimited` silently drop without
    /// signing and appear to the caller as `NoResponder`, matching real Zenoh behavior (§4.2).
    pub async fn get_unicast(
        &self,
        key: &KeyExprV2,
        payload: Vec<u8>,
        rpc_timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        if key.cluster_id != self.bus.cluster_id {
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
        let peer_id = TransportPeerId(format!("inmem:{}", self.name));
        let bus = Arc::clone(&self.bus);
        let me = self.name.clone();
        let dest_ref = dest.clone();
        self.scheduler
            .execute(&dest_ref, None, Some(rpc_timeout), move || async move {
                if bus.is_partitioned(&me, &dest) {
                    return Err(TransportError::NoResponder);
                }
                let (reply_tx, reply_rx) = oneshot::channel();
                let drop_reply = bus
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .faults
                    .actions
                    .iter()
                    .any(|a| matches!(a, FaultAction::DropReply { .. }) && a.matches(purpose));
                if let Err(err) = deliver_with_faults(
                    &bus,
                    PendingPacket {
                        target: dest,
                        raw_key,
                        sender_peer: peer_id,
                        payload,
                        op: PacketOp::Query(Arc::new(Mutex::new(Some(reply_tx)))),
                    },
                    purpose,
                )
                .await
                {
                    return Err(match err {
                        TransportError::QueueFull { .. }
                        | TransportError::QueueClosed { .. }
                        | TransportError::RateLimited
                        | TransportError::InvalidKey(_) => TransportError::NoResponder,
                        other => other,
                    });
                }
                let bytes = reply_rx.await.map_err(|_| TransportError::NoResponder)?;
                if drop_reply {
                    return Err(TransportError::NoResponder);
                }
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
    /// Deadline starts before dispatch so injected delays count against `rpc_timeout`.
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
        let _global = self.scheduler.acquire_global_permit(None).await?;
        let deadline = tokio::time::Instant::now() + rpc_timeout;
        let wild_raw = KeyExprV2::info_wildcard(self.bus.cluster_id).to_key_string();
        let drop_reply = self
            .bus
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .faults
            .actions
            .iter()
            .any(|a| matches!(a, FaultAction::DropReply { .. }) && a.matches(Purpose::Info));
        let mut targets: Vec<NodeName> = self
            .bus
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .nodes
            .iter()
            .filter(|(n, s)| **n != self.name && !s.is_outbound_only)
            .map(|(n, _)| n.clone())
            .collect();
        targets.sort();
        let peer_id = TransportPeerId(format!("inmem:{}", self.name));
        let mut join_set = tokio::task::JoinSet::new();
        for target in targets {
            if self.bus.is_partitioned(&self.name, &target) {
                continue;
            }
            let bus = Arc::clone(&self.bus);
            let wild_raw = wild_raw.clone();
            let peer_id = peer_id.clone();
            let payload = payload.clone();
            join_set.spawn(async move {
                let reply_key = KeyExprV2::info(bus.cluster_id, target.clone());
                let reply_raw = reply_key.to_key_string();
                let (reply_tx, reply_rx) = oneshot::channel();
                let shared_tx = Arc::new(Mutex::new(Some(reply_tx)));
                let delivered = tokio::time::timeout_at(
                    deadline,
                    deliver_with_faults(
                        &bus,
                        PendingPacket {
                            target,
                            raw_key: wild_raw,
                            sender_peer: peer_id,
                            payload,
                            op: PacketOp::Query(shared_tx),
                        },
                        Purpose::Info,
                    ),
                )
                .await;
                if !matches!(delivered, Ok(Ok(()))) {
                    return None;
                }
                if let Ok(Ok(bytes)) = tokio::time::timeout_at(deadline, reply_rx).await {
                    Some((reply_key, reply_raw, bytes))
                } else {
                    None
                }
            });
        }
        let max_rep = max_reply_bytes(Purpose::Info);
        let mut replies = Vec::new();
        while let Ok(Some(joined)) = tokio::time::timeout_at(deadline, join_set.join_next()).await {
            if drop_reply || replies.len() >= MAX_WILDCARD_REPLIES {
                continue;
            }
            if let Ok(Some((key, raw_key, bytes))) = joined
                && bytes.len() <= max_rep
            {
                replies.push(WildcardReply {
                    key,
                    raw_key,
                    payload: bytes,
                });
            }
        }
        Ok(replies)
    }

    async fn dispatch_packet(&self, pkt: PendingPacket) {
        let Ok(key) = KeyExprV2::parse(&pkt.raw_key) else {
            return;
        };
        let _ = deliver_with_faults(&self.bus, pkt, key.purpose()).await;
    }
}

async fn deliver_with_faults(
    bus: &Arc<InMemoryBus>,
    mut pkt: PendingPacket,
    purpose: Purpose,
) -> Result<(), TransportError> {
    let (actions, slot) = {
        let state = bus.state.lock().unwrap_or_else(|e| e.into_inner());
        let actions: Vec<FaultAction> = state
            .faults
            .actions
            .iter()
            .filter(|a| a.matches(purpose))
            .cloned()
            .collect();
        let slot = state.nodes.get(&pkt.target).cloned();
        (actions, slot)
    };
    let Some(slot) = slot else {
        return Err(TransportError::NoResponder);
    };
    let mut copies = 1usize;
    let mut delay = Duration::ZERO;
    let mut reorder_batch: Option<usize> = None;
    for action in actions {
        match action {
            FaultAction::Drop { .. } => return Err(TransportError::NoResponder),
            FaultAction::Duplicate { copies: c, .. } => copies = copies.max(c.max(1)),
            FaultAction::Delay { delay: d, .. } => delay = delay.max(d),
            FaultAction::Reorder { batch_size, .. } => reorder_batch = Some(batch_size.max(2)),
            FaultAction::SpoofKey { raw_key, .. } => pkt.raw_key = raw_key,
            FaultAction::DropReply { .. } => {}
        }
    }
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    // Expand duplicate copies BEFORE reordering so Duplicate + Reorder compose cleanly.
    let mut packets = Vec::with_capacity(copies);
    if copies > 1 {
        for _ in 0..(copies - 1) {
            let dup_op = match &pkt.op {
                PacketOp::Query(shared_tx) => PacketOp::Query(Arc::clone(shared_tx)),
                PacketOp::Publication => PacketOp::Publication,
            };
            packets.push(PendingPacket {
                target: pkt.target.clone(),
                raw_key: pkt.raw_key.clone(),
                sender_peer: pkt.sender_peer.clone(),
                payload: pkt.payload.clone(),
                op: dup_op,
            });
        }
    }
    packets.push(pkt);

    if let Some(batch_size) = reorder_batch {
        let flush = {
            let mut state = bus.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut ready_all = Vec::new();
            for item in packets {
                let buf = state
                    .reorder_buffers
                    .entry((item.target.clone(), purpose))
                    .or_default();
                buf.push(item);
                if buf.len() >= batch_size {
                    let mut ready = std::mem::take(buf);
                    ready.reverse();
                    ready_all.extend(ready);
                }
            }
            ready_all
        };
        for item in flush {
            let _ = deliver_one(&slot, bus.cluster_id, item);
        }
        return Ok(());
    }

    let mut last_res = Ok(());
    for item in packets {
        last_res = deliver_one(&slot, bus.cluster_id, item);
    }
    last_res
}

fn deliver_one(
    slot: &NodeSlot,
    cluster_id: ClusterId,
    pkt: PendingPacket,
) -> Result<(), TransportError> {
    match pkt.op {
        PacketOp::Query(tx) => deliver_query(
            slot,
            cluster_id,
            &pkt.raw_key,
            pkt.sender_peer,
            pkt.payload,
            tx,
        ),
        PacketOp::Publication => {
            deliver_publication(slot, cluster_id, &pkt.raw_key, pkt.sender_peer, pkt.payload)
        }
    }
}
