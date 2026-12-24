//! Errors produced by UN-AgentLink Protocol v2 encoding, crypto, and validation checks.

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
