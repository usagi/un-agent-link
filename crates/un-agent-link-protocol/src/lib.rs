//! Transport-agnostic U.N. AgentLink Protocol v2 reference implementation.
//!
//! Implements the normative rules from `docs/protocol.md`:
//! - Strict RFC 8949 §4.2 Deterministic CBOR codec
//! - Single-frame `zstd` decompression with strict bounds
//! - Ed25519 strict signatures, X25519, RFC 9180 HPKE Mode Base, RFC 9382 SPAKE2
//! - X.509 v3 leaf certificate profile with `LeafExtV2`
//! - `SignedEnvelopeV2`, `SignedAckV2`, `HpkeInnerV2`, and `ReplayCache`
//! - Multi-admin failover (`IssuerEpochV2`, `IssuanceEventV2`) & G-Set CRDT revocation
//! - TCP onboarding framing (SPAKE2 invite & 3-stage attempt-capped SAS approval)
//! - Consultation, discovery, state sync, progress, artifact, renewal, and backup payloads

#![forbid(unsafe_code)]

pub mod cbor;
pub mod cert;
pub mod compression;
pub mod crypto;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod onboarding;
pub mod payloads;
pub mod state;

pub use cert::{VerifiedLeafCert, VerifiedRecipient};
pub use envelope::{
    CachedOutcome, EnvelopeTarget, OpenedEnvelope, PayloadV2, ReplayCache, ReplayDecision,
    ReplayPermit, SealedEnvelope, SentRequestContext, SignedAckV2, SignedEnvelopeV2,
    VerifiedEnvelope,
};
pub use error::{
    PostAuthError, PreAuthError, ProtocolError, ReceiveDecision, VerifiedEnvelopeMeta,
};
pub use identity::{
    CertSerial, ClusterId, MailboxId, MailboxKey, NodeName, RequestId, SafeFilename,
};
pub use state::{
    DaemonTrustState, IssuanceSet, IssuerEpochStore, RevocationInsertResult, RevocationSet,
};

/// Protocol magic bytes (`"UALP"`).
pub const PROTOCOL_MAGIC: [u8; 4] = *b"UALP";
/// Protocol major version.
pub const PROTOCOL_MAJOR: u64 = 2;
/// Protocol minor version emitted by this implementation.
pub const PROTOCOL_MINOR: u64 = 0;

/// Maximum CBOR nesting depth (§3.1).
pub const MAX_CBOR_DEPTH: usize = 16;
/// Default maximum cumulative element budget during CBOR decoding (§3.1).
pub const MAX_CBOR_ELEMENTS: usize = 16_384;
/// Maximum encrypted CA backup blob size in bytes (§7.5).
pub const MAX_CA_BACKUP_BYTES: usize = 16 * 1024 * 1024;
/// Maximum cumulative CBOR element budget for `CaBackupV2` plaintext (§7.5).
pub const MAX_CA_BACKUP_ELEMENTS: usize = 2_000_000;

/// Clock skew forward tolerance in seconds (§5.4).
pub const CLOCK_SKEW_FORWARD_SECS: u64 = 300;
/// In-flight envelope expiry grace in seconds (§5.4).
pub const EXPIRY_GRACE_SECS: u64 = 60;
/// Superseded X25519 secret key retention grace in seconds (§5.4).
pub const HPKE_KEY_GRACE_SECS: u64 = 2_160;
/// Default consultation TTL in seconds (§8.1).
pub const DEFAULT_CONSULTATION_TTL_SECS: u64 = 1_800;
/// Reserved wire and storage value for a request with no user deadline.
/// Fits SQLite integers and JSON safe integers. Envelope lifetimes remain bounded.
pub const UNTIL_CLOSED: u64 = 253_402_300_799;
/// Maximum extended consultation TTL in seconds (§8.1).
pub const MAX_CONSULTATION_TTL_SECS: u64 = 14_400;
/// Window after `Answered` during which participants may send artifacts (§8.5).
pub const ARTIFACT_RECENT_ANSWER_GRACE_SECS: u64 = 300;
/// Pruning grace past `cert_not_after` for `scope = 3` revocation entries (§6.4).
pub const REVOCATION_CERT_PRUNE_GRACE_SECS: u64 = 86_400;
/// Maximum `zstd` window size in bytes (§3.3).
pub const MAX_ZSTD_WINDOW_BYTES: u64 = 4_194_304;
/// Maximum raw artifact content size in bytes (§8.5).
pub const MAX_ARTIFACT_RAW_BYTES: usize = 2_097_152;
/// Maximum `SignedAckV2.detail_cbor` length in bytes (§5.5).
pub const MAX_ACK_DETAIL_BYTES: usize = 16_384;
/// Maximum encoded `SignedAckV2` length in bytes (§5.5).
pub const MAX_ENCODED_ACK_BYTES: usize = 20_480;

/// Non-critical X.509 v3 extension OID for `LeafExtV2` (placeholder arc, §6.1).
pub const LEAF_EXT_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 59999, 2, 1];

/// Normative domain-separation prefixes (§4.2).
pub mod domains {
    pub const ENVELOPE: &[u8] = b"UAL-v2-envelope\0";
    pub const HPKE_INFO: &[u8] = b"UAL-v2-hpke\0";
    pub const ACK: &[u8] = b"UAL-v2-ack\0";
    pub const PAKE_PW: &[u8] = b"UAL-v2-pake-pw\0";
    pub const PAKE_AEAD: &[u8] = b"UAL-v2-pake-aead\0";
    pub const INVITE_CERT: &[u8] = b"UAL-v2-invite-cert\0";
    pub const INVITE_POP: &[u8] = b"UAL-v2-invite-pop\0";
    pub const APPROVE_COMMIT: &[u8] = b"UAL-v2-approve-commit\0";
    pub const APPROVE_POP: &[u8] = b"UAL-v2-approve-pop\0";
    pub const APPROVE_AEAD: &[u8] = b"UAL-v2-approve-aead\0";
    pub const APPROVE_CONFIRM: &[u8] = b"UAL-v2-approve-confirm\0";
    pub const ENROLL_COMMIT: &[u8] = b"UAL-v2-enroll-commit\0";
    pub const SAS: &[u8] = b"UAL-v2-sas\0";
    pub const RENEW_POP: &[u8] = b"UAL-v2-renew-pop\0";
    pub const RENEW_RESP: &[u8] = b"UAL-v2-renew-resp\0";
    pub const REVOCATION_ENTRY: &[u8] = b"UAL-v2-revocation-entry\0";
    pub const REVOCATION_CHECKPOINT: &[u8] = b"UAL-v2-revocation-checkpoint\0";
    pub const SET_HASH: &[u8] = b"UAL-v2-set-hash\0";
    pub const ISSUER_EPOCH: &[u8] = b"UAL-v2-issuer-epoch\0";
    pub const ISSUANCE_EVENT: &[u8] = b"UAL-v2-issuance-event\0";
    pub const CERT_EPOCH: &[u8] = b"UAL-v2-cert-epoch\0";
    pub const CA_BACKUP: &[u8] = b"UAL-v2-ca-backup\0";
}

/// Normative purpose registry (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum Purpose {
    Info = 1,
    Deliver = 2,
    Progress = 3,
    Artifact = 4,
    CaRenew = 5,
    StateSync = 6,
    CaRenewCommit = 7,
}

impl Purpose {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Info),
            2 => Ok(Self::Deliver),
            3 => Ok(Self::Progress),
            4 => Ok(Self::Artifact),
            5 => Ok(Self::CaRenew),
            6 => Ok(Self::StateSync),
            7 => Ok(Self::CaRenewCommit),
            _ => Err(ProtocolError::InvalidPayload("unknown purpose code")),
        }
    }

    pub const fn code(self) -> u64 {
        self as u64
    }

    pub const fn broadcast_allowed(self) -> bool {
        matches!(self, Self::Info)
    }

    pub const fn hpke_required(self) -> bool {
        matches!(self, Self::Deliver | Self::Progress | Self::Artifact)
    }

    pub const fn compression_allowed(self) -> bool {
        !matches!(self, Self::Deliver | Self::Progress)
    }

    pub const fn ack_allowed(self) -> bool {
        matches!(
            self,
            Self::Deliver | Self::Progress | Self::Artifact | Self::CaRenew | Self::CaRenewCommit
        )
    }

    pub const fn default_ttl_secs(self) -> u64 {
        match self {
            Self::Info | Self::Progress | Self::StateSync => 120,
            Self::Deliver => 1_800,
            Self::Artifact => 300,
            Self::CaRenew | Self::CaRenewCommit => 60,
        }
    }

    pub const fn max_ttl_secs(self) -> u64 {
        match self {
            Self::Info | Self::Progress | Self::StateSync => 300,
            Self::Deliver => 14_400,
            Self::Artifact => 600,
            Self::CaRenew | Self::CaRenewCommit => 180,
        }
    }

    pub const fn max_encoded_envelope_bytes(self) -> usize {
        match self {
            Self::Info => 40_960,
            Self::Deliver => 81_920,
            Self::Progress => 12_288,
            Self::Artifact => 2_752_512,
            Self::CaRenew => 20_480,
            Self::StateSync => 139_264,
            Self::CaRenewCommit => 16_384,
        }
    }

    pub const fn max_decoded_payload_bytes(self) -> usize {
        match self {
            Self::Info => 32_768,
            Self::Deliver => 65_536,
            Self::Progress => 8_192,
            Self::Artifact => 2_621_440,
            Self::CaRenew => 16_384,
            Self::StateSync => 131_072,
            Self::CaRenewCommit => 8_192,
        }
    }
}

/// Envelope/payload compression flag (§3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Compression {
    None = 0,
    Zstd = 1,
}

impl Compression {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Zstd),
            _ => Err(ProtocolError::Compression("unknown compression code")),
        }
    }
}

/// Envelope encryption mode (§5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Encryption {
    None = 0,
    HpkeX25519Aes256Gcm = 1,
}

impl Encryption {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::HpkeX25519Aes256Gcm),
            _ => Err(ProtocolError::InvalidPayload("unknown encryption code")),
        }
    }
}

/// `SignedAckV2` status codes (§5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum AckStatus {
    Ok = 0,
    Duplicate = 1,
    Rejected = 2,
    Overloaded = 3,
    Revoked = 4,
    Invalid = 5,
}

impl AckStatus {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Duplicate),
            2 => Ok(Self::Rejected),
            3 => Ok(Self::Overloaded),
            4 => Ok(Self::Revoked),
            5 => Ok(Self::Invalid),
            _ => Err(ProtocolError::InvalidPayload("unknown ack status")),
        }
    }
}

/// `SignedAckV2` subcodes (§5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum AckSubcode {
    None = 0,
    RequestClosed = 1,
    QuotaExceeded = 2,
    IdConflict = 3,
    MailboxNotFound = 4,
    NotActiveIssuer = 5,
    ReplayMismatch = 6,
    ClockSkew = 7,
    StaleRecipientKey = 8,
}

impl AckSubcode {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::RequestClosed),
            2 => Ok(Self::QuotaExceeded),
            3 => Ok(Self::IdConflict),
            4 => Ok(Self::MailboxNotFound),
            5 => Ok(Self::NotActiveIssuer),
            6 => Ok(Self::ReplayMismatch),
            7 => Ok(Self::ClockSkew),
            8 => Ok(Self::StaleRecipientKey),
            _ => Err(ProtocolError::InvalidPayload("unknown ack subcode")),
        }
    }
}

/// Session delivery mode advertised in `InfoSnapshotV2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum DeliveryMode {
    InboxOnly = 0,
    Auto = 1,
}

impl DeliveryMode {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            0 => Ok(Self::InboxOnly),
            1 => Ok(Self::Auto),
            _ => Err(ProtocolError::InvalidPayload("unknown delivery mode")),
        }
    }
}

/// Compute auto-renewal trigger remaining seconds (§7.4).
pub const fn auto_renew_threshold_secs(validity_secs: u64) -> u64 {
    let fourteen_days = 14 * 86_400;
    let thirty_days = 30 * 86_400;
    if validity_secs <= fourteen_days {
        validity_secs / 2
    } else {
        let third = validity_secs / 3;
        if third < thirty_days {
            third
        } else {
            thirty_days
        }
    }
}
