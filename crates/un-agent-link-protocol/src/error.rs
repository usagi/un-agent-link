//! Errors and decision types produced by U.N. AgentLink Protocol v2 encoding, crypto, and validation checks.

use crate::envelope::{CachedOutcome, OpenedEnvelope};
use crate::identity::{ClusterId, NodeName};
use crate::{AckStatus, AckSubcode, Purpose};
use thiserror::Error;

/// Unified error type for `un-agent-link-protocol`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("cbor error: {0}")]
    Cbor(&'static str),
    #[error("size limit exceeded: {0}")]
    SizeLimit(&'static str),
    #[error("unsupported protocol version or magic")]
    UnsupportedVersion,
    #[error("unexpected purpose: expected {expected}, got {actual}")]
    PurposeMismatch { expected: u64, actual: u64 },
    #[error("cluster id mismatch")]
    ClusterMismatch,
    #[error("target node mismatch")]
    TargetMismatch,
    #[error("timestamp or ttl invalid: {0}")]
    Timestamp(&'static str),
    #[error("certificate invalid: {0}")]
    Certificate(&'static str),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("peer or credential is revoked")]
    Revoked,
    #[error("node name is under duplicate-name conflict")]
    NodeConflicted,
    #[error("replay nonce reused with different request hash")]
    ReplayMismatch,
    #[error("duplicate replay nonce still in flight")]
    ReplayInFlight,
    #[error("replay cache capacity exhausted")]
    ReplayCacheFull,
    #[error("local configuration unavailable: {0}")]
    LocalConfig(&'static str),
    #[error("stale or unknown recipient HPKE key id")]
    StaleRecipientKey,
    #[error("hpke operation failed: {0}")]
    Hpke(&'static str),
    #[error("compression error: {0}")]
    Compression(&'static str),
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(&'static str),
    #[error("invalid payload: {0}")]
    InvalidPayload(&'static str),
    #[error("invalid inner payload: {0}")]
    InvalidInnerPayload(&'static str),
    #[error("trust state denied operation: {0}")]
    TrustStateDenied(&'static str),
    #[error("onboarding error: {0}")]
    Onboarding(&'static str),
    #[error("onboarding attempts exhausted")]
    AttemptsExhausted,
    #[error("crypto error: {0}")]
    Crypto(&'static str),
    #[error("id conflict: {0}")]
    IdConflict(&'static str),
    #[error("issuer epoch conflict")]
    EpochConflict,
}

/// Authenticated metadata carried after Step 7 for ACK generation and replay tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvelopeMeta {
    pub purpose: Purpose,
    pub cluster_id: ClusterId,
    pub sender_node: NodeName,
    pub nonce: [u8; 16],
    pub request_hash: [u8; 32],
    pub issued_at: u64,
}

/// Error raised before envelope sender authentication completes (Steps 0–7).
/// Callers MUST silently drop the frame and MUST NOT emit a `SignedAckV2`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("pre-auth envelope rejected: {0}")]
pub struct PreAuthError(#[from] pub ProtocolError);

/// Error raised after envelope sender authentication completes (Steps 8–10).
/// Carries the authenticated request context and whether a `SignedAckV2` may be emitted.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("post-auth envelope rejected: {error}")]
pub struct PostAuthError {
    pub meta: VerifiedEnvelopeMeta,
    #[source]
    pub error: ProtocolError,
    pub suggested_ack: Option<(AckStatus, AckSubcode)>,
}

impl PostAuthError {
    pub fn new(meta: VerifiedEnvelopeMeta, error: ProtocolError) -> Self {
        let suggested_ack = if meta.purpose.ack_allowed() {
            match &error {
                ProtocolError::StaleRecipientKey => {
                    Some((AckStatus::Rejected, AckSubcode::StaleRecipientKey))
                }
                ProtocolError::ReplayMismatch => {
                    Some((AckStatus::Invalid, AckSubcode::ReplayMismatch))
                }
                ProtocolError::ReplayCacheFull => Some((AckStatus::Overloaded, AckSubcode::None)),
                ProtocolError::ReplayInFlight | ProtocolError::LocalConfig(_) => None,
                _ => Some((AckStatus::Invalid, AckSubcode::None)),
            }
        } else {
            None
        };
        Self {
            meta,
            error,
            suggested_ack,
        }
    }
}

/// High-level classification for inbound envelope handling by transports and daemons.
#[derive(Debug)]
pub enum ReceiveDecision {
    /// Failed before authentication (Steps 0–7); silently drop with no ACK.
    Drop(PreAuthError),
    /// Identical authenticated request is currently being processed.
    InFlight(VerifiedEnvelopeMeta),
    /// Authenticated duplicate retry; regenerate a fresh `SignedAckV2` from `CachedOutcome`.
    Cached(VerifiedEnvelopeMeta, CachedOutcome),
    /// Failed after authentication (Steps 8–10); emit `suggested_ack` when present.
    Reject(PostAuthError),
    /// Fully verified, decrypted, decompressed, and decoded payload.
    /// Caller MUST call `replay_cache.finish(permit, actual_outcome)` after committing
    /// business state, or `replay_cache.cancel(permit)` on transient failure.
    Accepted {
        opened: Box<OpenedEnvelope>,
        permit: crate::envelope::ReplayPermit,
    },
}
