//! Versioned worker CLI JSON contract (`docs/mcp-http.md` §6.1) and v2 `doctor`
//! diagnostics (`docs/zenoh-transport.md` §4.2).
//!
//! Strictly excludes raw Bearer tokens, private keys, and full `Mcp-Session-Id` values.

#![forbid(unsafe_code)]

use crate::v2::reload::load_reload_backoff;
use crate::v2::store::V2Store;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use un_agent_link_protocol::identity::to_lower_hex;
use un_agent_link_protocol::state::DaemonTrustState;

pub const CLI_CONTRACT_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerJsonError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerJsonResponse<T> {
    pub schema_version: u32,
    pub ok: bool,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<WorkerJsonError>,
}

impl<T> WorkerJsonResponse<T> {
    pub fn ok(command: impl Into<String>, data: T) -> Self {
        Self {
            schema_version: CLI_CONTRACT_VERSION,
            ok: true,
            command: command.into(),
            data: Some(data),
            error: None,
        }
    }

    pub fn err(
        command: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: CLI_CONTRACT_VERSION,
            ok: false,
            command: command.into(),
            data: None,
            error: Some(WorkerJsonError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueMetricsSummary {
    pub dropped_full: u64,
    pub dropped_closed: u64,
    pub dropped_oversize: u64,
    pub dropped_rate_limited: u64,
    pub current_depth: usize,
    pub max_depth: usize,
    pub bytes_used: usize,
    pub max_bytes_used: usize,
    pub last_queue_wait_ms: u64,
    pub max_queue_wait_ms: u64,
}

#[cfg(feature = "zenoh")]
impl From<un_agent_link_zenoh::QueueMetrics> for QueueMetricsSummary {
    fn from(m: un_agent_link_zenoh::QueueMetrics) -> Self {
        Self {
            dropped_full: m.dropped_full,
            dropped_closed: m.dropped_closed,
            dropped_oversize: m.dropped_oversize,
            dropped_rate_limited: m.dropped_rate_limited,
            current_depth: m.current_depth,
            max_depth: m.max_depth,
            bytes_used: m.bytes_used,
            max_bytes_used: m.max_bytes_used,
            last_queue_wait_ms: m.last_queue_wait_ms,
            max_queue_wait_ms: m.max_queue_wait_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportDiagSummary {
    pub active_cert_sha256_hex: String,
    pub active_acl_sha256_hex: String,
    pub is_active_issuer: bool,
    pub malformed_key_drops: u64,
    pub draining_drops: u64,
    pub reply_send_failures: u64,
    pub in_flight_replies: usize,
    pub outbound_in_flight: usize,
    pub deliver_queue: QueueMetricsSummary,
    pub control_queue: QueueMetricsSummary,
    pub admin_and_sync_queue: QueueMetricsSummary,
    pub artifact_queue: QueueMetricsSummary,
}

#[cfg(feature = "zenoh")]
impl From<un_agent_link_zenoh::TransportDiagnostics> for TransportDiagSummary {
    fn from(d: un_agent_link_zenoh::TransportDiagnostics) -> Self {
        Self {
            active_cert_sha256_hex: to_lower_hex(&d.active_cert_sha256),
            active_acl_sha256_hex: to_lower_hex(&d.active_acl_sha256),
            is_active_issuer: d.is_active_issuer,
            malformed_key_drops: d.malformed_key_drops,
            draining_drops: d.draining_drops,
            reply_send_failures: d.reply_send_failures,
            in_flight_replies: d.in_flight_replies,
            outbound_in_flight: d.outbound.global_in_flight,
            deliver_queue: d.queues.deliver.into(),
            control_queue: d.queues.control.into(),
            admin_and_sync_queue: d.queues.admin_and_sync.into(),
            artifact_queue: d.queues.artifact.into(),
        }
    }
}

/// Local, bounded diagnostics. Never serialize transport error strings or message data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryIssue {
    Prepare,
    TrustHold,
    RecipientUnavailable,
    NoResponder,
    QueueWait,
    RpcTimeout,
    Draining,
    Transport,
    InvalidAck,
    ArtifactAck,
    StaleRecipientKey,
    Overloaded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryAttempt {
    pub at: u64,
    pub outbox_id: i64,
    pub kind: String,
    pub attempt: u64,
    pub issue: DeliveryIssue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorV2Report {
    pub schema_version: u32,
    pub cluster_id_hex: String,
    pub local_node: String,
    pub initialized: bool,
    pub trust_state: String,
    pub standby_until_promoted: bool,
    pub can_issue: bool,
    pub snapshot_generation: u64,
    pub revocation_count: u64,
    pub revocation_floor: u64,
    pub revocation_set_hash_hex: String,
    pub issuance_count: u64,
    pub issuance_floor: u64,
    pub issuance_set_hash_hex: String,
    pub active_issuer_node: Option<String>,
    pub issuer_epoch: Option<u64>,
    pub issuer_epoch_conflict: bool,
    pub latest_cert_epoch: Option<u64>,
    pub applied_cert_epoch: u64,
    pub credential_reload_mismatch: bool,
    pub mcp_http_bind: Option<String>,
    pub transport: Option<TransportDiagSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_delivery_issues: Vec<DeliveryAttempt>,
    #[serde(default)]
    pub replay_capacity_rejections: u64,
    pub warnings: Vec<String>,
}

pub fn build_doctor_v2_report(
    store: &V2Store,
    mcp_http_addr: Option<SocketAddr>,
    transport: Option<TransportDiagSummary>,
) -> DoctorV2Report {
    let mut warnings = Vec::new();
    let trust_state_str = match store.trust_state() {
        DaemonTrustState::Healthy => "healthy",
        DaemonTrustState::BootstrapSyncRequired => {
            warnings.push("bootstrap_sync_required".to_owned());
            "bootstrap_sync_required"
        }
        DaemonTrustState::RecoverySyncOnly => {
            warnings.push("recovery_sync_only".to_owned());
            "recovery_sync_only"
        }
        DaemonTrustState::RestoredHold => {
            warnings.push("restored_hold".to_owned());
            "restored_hold"
        }
    };
    let issuer_conflict = store.issuer_epochs().is_conflicted();
    if issuer_conflict {
        warnings.push("issuer_epoch_split_brain_conflict".to_owned());
    }
    let (active_issuer_node, issuer_epoch) = match store.issuer_epochs().current_active() {
        Ok(Some(e)) => (
            Some(e.active_issuer_node.as_str().to_owned()),
            Some(e.issuer_epoch),
        ),
        _ => (None, None),
    };
    let latest_cert_epoch = store.latest_cert_epoch().map(|c| c.cert_epoch);
    if let Some(ep) = latest_cert_epoch
        && ep > store.applied_cert_epoch()
    {
        warnings.push("cert_epoch_renewal_pending".to_owned());
    }
    if store.is_standby() {
        warnings.push("issuer_standby_requires_promote".to_owned());
    }

    let credential_reload_mismatch = match (&transport, load_reload_backoff(store, 0)) {
        (Some(diag), Ok(Some(bo))) => {
            let snap = bo.snapshot();
            let cert_mismatch = snap
                .active_cert_sha256
                .map(|h| to_lower_hex(&h))
                .is_some_and(|hex| hex != diag.active_cert_sha256_hex)
                || to_lower_hex(&snap.persisted_cert_sha256) != diag.active_cert_sha256_hex;
            let acl_mismatch = snap
                .active_acl_sha256
                .map(|h| to_lower_hex(&h))
                .is_some_and(|hex| hex != diag.active_acl_sha256_hex)
                || to_lower_hex(&snap.persisted_acl_sha256) != diag.active_acl_sha256_hex;
            cert_mismatch || acl_mismatch
        }
        (_, Err(_)) => {
            warnings.push("reload_backoff_unreadable".to_owned());
            false
        }
        _ => false,
    };
    if credential_reload_mismatch {
        warnings.push("reload_credentials_mismatch".to_owned());
    }

    DoctorV2Report {
        schema_version: CLI_CONTRACT_VERSION,
        cluster_id_hex: store.cluster_id().to_hex(),
        local_node: store.local_node().as_str().to_owned(),
        initialized: store.is_initialized(),
        trust_state: trust_state_str.to_owned(),
        standby_until_promoted: store.is_standby(),
        can_issue: store.can_issue(),
        snapshot_generation: store.snapshot_generation(),
        revocation_count: store.revocations().len() as u64,
        revocation_floor: store.revocation_floor(),
        revocation_set_hash_hex: to_lower_hex(&store.revocations().set_hash()),
        issuance_count: store.issuances().len() as u64,
        issuance_floor: store.issuance_floor(),
        issuance_set_hash_hex: to_lower_hex(&store.issuances().set_hash()),
        active_issuer_node,
        issuer_epoch,
        issuer_epoch_conflict: issuer_conflict,
        latest_cert_epoch,
        applied_cert_epoch: store.applied_cert_epoch(),
        credential_reload_mismatch,
        mcp_http_bind: mcp_http_addr.map(|a| a.to_string()),
        transport,
        recent_delivery_issues: Vec::new(),
        replay_capacity_rejections: 0,
        warnings,
    }
}
