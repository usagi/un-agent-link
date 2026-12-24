//! Error types for the Protocol v2 Zenoh transport binding.

use crate::queue::QueueKind;
use un_agent_link_protocol::{ProtocolError, Purpose};

/// Reason why a caller must rediscover `IssuerEpochV2` (§2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RediscoveryReason {
    /// Responder returned `SignedAckV2 { status: Rejected, subcode: NotActiveIssuer }`.
    NotActiveIssuer,
    /// Renewal request timed out (e.g., queryable already undeclared after step-down).
    Timeout,
    /// No active queryable answered the renewal request.
    NoResponder,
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

    #[error("request dropped by pre-auth peer rate limit")]
    RateLimited,

    #[error("outbound queue wait deadline expired")]
    QueueWaitTimeout,

    #[error("outbound RPC timeout expired after dispatch")]
    RpcTimeout,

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
    /// Returns `true` when the error requires triggering `IssuerEpochV2` rediscovery (§2.2).
    pub const fn should_rediscover_active_issuer(&self) -> bool {
        matches!(
            self,
            Self::NotActiveIssuer
                | Self::RpcTimeout
                | Self::NoResponder
                | Self::RediscoveryRequired { .. }
        )
    }
}
