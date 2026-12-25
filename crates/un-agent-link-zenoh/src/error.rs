//! Error types for the Protocol v2 Zenoh transport binding.

use crate::queue::QueueKind;
use un_agent_link_protocol::{ProtocolError, Purpose, SignedAckV2};

/// Reason why a caller must rediscover `IssuerEpochV2` (§2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RediscoveryReason {
    /// Responder returned `SignedAckV2 { status: Rejected, subcode: NotActiveIssuer }`.
    /// The verified ACK is preserved so callers can inspect `detail_cbor` for the latest epoch.
    NotActiveIssuer { ack: Box<SignedAckV2> },
    /// Renewal request timed out (e.g., queryable already undeclared after step-down).
    Timeout,
    /// No active queryable answered the renewal request.
    NoResponder,
}

/// Stage at which a stop-then-rebind live certificate reload failed (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebindPhase {
    CloseOld,
    OpenNew,
    RestoreIssuer,
}

/// Structured error returned by `reload_stop_then_rebind` so callers know
/// exact session state and whether active-issuer role must be restored (§3.4).
#[derive(Debug, thiserror::Error)]
#[error("stop-then-rebind reload failed during {phase:?} (was_issuer={was_issuer}): {source}")]
pub struct StopRebindError {
    pub phase: RebindPhase,
    pub was_issuer: bool,
    #[source]
    pub source: TransportError,
}

/// Transport-layer error returned by queue, scheduler, key, and backend operations.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("invalid v2 key expression: {0}")]
    InvalidKey(&'static str),

    #[error("encoded payload for {purpose:?} exceeds limit ({actual} > {max} bytes)")]
    SizeLimit {
        purpose: Purpose,
        actual: usize,
        max: usize,
    },

    #[error("reply payload exceeds limit ({actual} > {max} bytes)")]
    ReplySizeLimit { actual: usize, max: usize },

    #[error("inbound queue {queue:?} is full")]
    QueueFull { queue: QueueKind },

    #[error("inbound queue {queue:?} is closed")]
    QueueClosed { queue: QueueKind },

    #[error("request dropped by pre-auth rate limit")]
    RateLimited,

    #[error("outbound queue wait deadline expired")]
    QueueWaitTimeout,

    #[error("outbound RPC timeout expired after dispatch")]
    RpcTimeout,

    #[error("outbound destination registry is at capacity")]
    TooManyDestinations,

    #[error("transport is draining and no longer accepts this operation")]
    Draining,

    #[error("reply verification failed after inspecting {candidates} candidate(s)")]
    ReplyVerificationFailed { candidates: usize },

    #[error("no responder replied to query")]
    NoResponder,

    #[error("responder is not the active issuer")]
    NotActiveIssuer,

    #[error("active issuer rediscovery required ({reason:?})")]
    RediscoveryRequired { reason: RediscoveryReason },

    #[error("invalid transport configuration: {0}")]
    InvalidConfig(&'static str),

    #[error("standalone artifact transport not permitted: {0}")]
    StandaloneNotPermitted(&'static str),

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("transport backend error: {0}")]
    Backend(String),
}

impl TransportError {
    /// Returns `true` when a **classified** renewal error requires triggering
    /// `IssuerEpochV2` rediscovery (§2.2). Raw `RpcTimeout` / `NoResponder` errors
    /// must be passed through `classify_active_issuer_reply(purpose, ...)` first.
    pub const fn should_rediscover_active_issuer(&self) -> bool {
        matches!(
            self,
            Self::NotActiveIssuer | Self::RediscoveryRequired { .. }
        )
    }

    /// Returns the preserved `SignedAckV2` when rejected as `NotActiveIssuer`.
    pub fn not_active_issuer_ack(&self) -> Option<&SignedAckV2> {
        match self {
            Self::RediscoveryRequired {
                reason: RediscoveryReason::NotActiveIssuer { ack },
            } => Some(ack),
            _ => None,
        }
    }
}
