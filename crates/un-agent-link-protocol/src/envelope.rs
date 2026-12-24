//! `HpkeInnerV2`, `SignedEnvelopeV2` (staged 10-step verification pipeline), `SignedAckV2`,
//! and bounded `ReplayCache` with permit ownership (§3.3, §5.3–§5.5).

use crate::cbor::{CborValue, ClosedMap, decode, encode_map_entries};
use crate::cert::{VerifiedLeafCert, VerifiedRecipient, validate_cert_der_len, verify_leaf_cert};
use crate::compression::{compress_single_frame_bounded, decompress_strict};
use crate::crypto::{
    Ed25519Keypair, X25519Secret, ed25519_verify_strict, hpke_open_base, hpke_seal_base,
    random_bytes, sha256,
};
use crate::error::{PostAuthError, PreAuthError, ReceiveDecision, VerifiedEnvelopeMeta};
use crate::identity::{ClusterId, NodeName};
use crate::payloads::{
    ArtifactV2, DeliverV2, InfoMessageV2, ProgressV2, RenewCommitV2, RenewRequestV2,
    StateSyncMessageV2,
};
use crate::state::{DaemonTrustState, IssuanceSet, RevocationSet};
use crate::{
    AckStatus, AckSubcode, CLOCK_SKEW_FORWARD_SECS, Compression, EXPIRY_GRACE_SECS, Encryption,
    MAX_ACK_DETAIL_BYTES, MAX_ENCODED_ACK_BYTES, PROTOCOL_MAGIC, PROTOCOL_MAJOR, PROTOCOL_MINOR,
    ProtocolError, Purpose, domains,
};
use std::collections::HashMap;

/// Typed inner payload union mapped 1:1 with `Purpose`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadV2 {
    Info(Box<InfoMessageV2>),
    Deliver(DeliverV2),
    Progress(ProgressV2),
    Artifact(ArtifactV2),
    CaRenew(RenewRequestV2),
    StateSync(Box<StateSyncMessageV2>),
    CaRenewCommit(RenewCommitV2),
}

impl PayloadV2 {
    pub const fn purpose(&self) -> Purpose {
        match self {
            Self::Info(_) => Purpose::Info,
            Self::Deliver(_) => Purpose::Deliver,
            Self::Progress(_) => Purpose::Progress,
            Self::Artifact(_) => Purpose::Artifact,
            Self::CaRenew(_) => Purpose::CaRenew,
            Self::StateSync(_) => Purpose::StateSync,
            Self::CaRenewCommit(_) => Purpose::CaRenewCommit,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Info(m) => m.encode(),
            Self::Deliver(d) => d.encode(),
            Self::Progress(p) => p.encode(),
            Self::Artifact(a) => a.encode(),
            Self::CaRenew(r) => r.encode(),
            Self::StateSync(s) => s.encode(),
            Self::CaRenewCommit(c) => c.encode(),
        }
    }

    pub fn decode(purpose: Purpose, bytes: &[u8]) -> Result<Self, ProtocolError> {
        match purpose {
            Purpose::Info => Ok(Self::Info(Box::new(InfoMessageV2::decode(bytes)?))),
            Purpose::Deliver => Ok(Self::Deliver(DeliverV2::decode(bytes)?)),
            Purpose::Progress => Ok(Self::Progress(ProgressV2::decode(bytes)?)),
            Purpose::Artifact => Ok(Self::Artifact(ArtifactV2::decode(bytes)?)),
            Purpose::CaRenew => Ok(Self::CaRenew(RenewRequestV2::decode(bytes)?)),
            Purpose::StateSync => Ok(Self::StateSync(Box::new(StateSyncMessageV2::decode(
                bytes,
            )?))),
            Purpose::CaRenewCommit => Ok(Self::CaRenewCommit(RenewCommitV2::decode(bytes)?)),
        }
    }
}

/// Closed map placed inside HPKE ciphertext so compression metadata stays hidden (§3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkeInnerV2 {
    pub compression: Compression,
    pub uncompressed_len: u64,
    pub data: Vec<u8>,
}

impl HpkeInnerV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Uint(self.compression as u64)),
            (2, CborValue::Uint(self.uncompressed_len)),
            (3, CborValue::Bytes(self.data.clone())),
        ])
    }

    pub fn decode(bytes: &[u8], max_len: usize) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(decode(bytes, max_len)?)?;
        let compression = Compression::from_u64(map.require(1)?.as_uint()?)?;
        let uncompressed_len = map.require(2)?.as_uint()?;
        let data = map.require(3)?.into_bytes()?;
        map.finish()?;
        Ok(Self {
            compression,
            uncompressed_len,
            data,
        })
    }
}

/// Outer `SignedEnvelopeV2` (closed map `1..18`, signature over `1..17`, §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnvelopeV2 {
    pub version_minor: u64,
    pub purpose: Purpose,
    pub cluster_id: ClusterId,
    pub sender_node: NodeName,
    /// `None` encodes `"*"` (permitted only for `Purpose::Info`).
    pub target_node: Option<NodeName>,
    pub sender_cert_der: Vec<u8>,
    pub nonce: [u8; 16],
    pub issued_at: u64,
    pub expires_at: u64,
    pub compression: Compression,
    pub uncompressed_len: u64,
    pub encryption: Encryption,
    pub hpke_enc: Vec<u8>,
    pub recipient_key_id: Vec<u8>,
    pub payload_bytes: Vec<u8>,
    pub signature: [u8; 64],
}

fn hpke_info(cluster_id: ClusterId) -> Vec<u8> {
    let mut out = Vec::with_capacity(domains::HPKE_INFO.len() + 16);
    out.extend_from_slice(domains::HPKE_INFO);
    out.extend_from_slice(&cluster_id.0);
    out
}

fn hpke_aad(
    cluster_id: ClusterId,
    purpose: Purpose,
    sender_node: &NodeName,
    target_node: &NodeName,
    nonce: &[u8; 16],
    recipient_key_id: &[u8; 32],
) -> Result<Vec<u8>, ProtocolError> {
    crate::cbor::encode(&CborValue::Array(vec![
        CborValue::Bytes(cluster_id.0.to_vec()),
        CborValue::Uint(purpose.code()),
        CborValue::Text(sender_node.as_str().to_owned()),
        CborValue::Text(target_node.as_str().to_owned()),
        CborValue::Bytes(nonce.to_vec()),
        CborValue::Bytes(recipient_key_id.to_vec()),
    ]))
}

fn envelope_signed_body(env: &SignedEnvelopeV2) -> Result<Vec<u8>, ProtocolError> {
    let target = env
        .target_node
        .as_ref()
        .map_or("*", NodeName::as_str)
        .to_owned();
    encode_map_entries(vec![
        (1, CborValue::Bytes(PROTOCOL_MAGIC.to_vec())),
        (2, CborValue::Uint(PROTOCOL_MAJOR)),
        (3, CborValue::Uint(env.version_minor)),
        (4, CborValue::Uint(env.purpose.code())),
        (5, CborValue::Bytes(env.cluster_id.0.to_vec())),
        (6, CborValue::Text(env.sender_node.as_str().to_owned())),
        (7, CborValue::Text(target)),
        (8, CborValue::Bytes(env.sender_cert_der.clone())),
        (9, CborValue::Bytes(env.nonce.to_vec())),
        (10, CborValue::Uint(env.issued_at)),
        (11, CborValue::Uint(env.expires_at)),
        (12, CborValue::Uint(env.compression as u64)),
        (13, CborValue::Uint(env.uncompressed_len)),
        (14, CborValue::Uint(env.encryption as u64)),
        (15, CborValue::Bytes(env.hpke_enc.clone())),
        (16, CborValue::Bytes(env.recipient_key_id.clone())),
        (17, CborValue::Bytes(env.payload_bytes.clone())),
    ])
}

/// Request context derived from `seal_envelope` for verifying the corresponding `SignedAckV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentRequestContext {
    pub purpose: Purpose,
    pub cluster_id: ClusterId,
    pub requester_node: NodeName,
    pub responder_node: NodeName,
    pub nonce: [u8; 16],
    pub request_hash: [u8; 32],
    pub sent_at: u64,
}

/// Output of `seal_envelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub envelope: SignedEnvelopeV2,
    pub encoded: Vec<u8>,
    pub request_context: Option<SentRequestContext>,
}

/// Outbound envelope target typed to distinguish broadcast, unencrypted unicast, and HPKE-encrypted recipients.
#[derive(Debug, Clone, Copy)]
pub enum EnvelopeTarget<'a> {
    /// Wildcard `"*"` (permitted only for `Purpose::Info`).
    Broadcast,
    /// Unencrypted unicast node target (e.g., `Info`, `StateSync`, `CaRenew`, `CaRenewCommit`).
    UnencryptedNode(&'a NodeName),
    /// Verified recipient certificate required for HPKE-encrypted purposes (`Deliver`, `Progress`, `Artifact`).
    Encrypted(&'a VerifiedRecipient),
}

impl<'a> EnvelopeTarget<'a> {
    pub fn node_name(self) -> Option<&'a NodeName> {
        match self {
            Self::Broadcast => None,
            Self::UnencryptedNode(n) => Some(n),
            Self::Encrypted(r) => Some(r.node_name()),
        }
    }
}

/// Parameters for building and signing a `SignedEnvelopeV2`.
pub struct SealEnvelopeParams<'a> {
    pub cluster_id: ClusterId,
    pub sender_node: &'a NodeName,
    pub sender_cert_der: &'a [u8],
    pub sender_key: &'a Ed25519Keypair,
    pub target: EnvelopeTarget<'a>,
    pub allow_artifact_compression: bool,
    pub issued_at: u64,
    pub ttl_secs: u64,
    pub nonce: Option<[u8; 16]>,
    pub payload: &'a PayloadV2,
}

/// Build, validate, optionally compress, HPKE-encrypt (when required), and sign a `SignedEnvelopeV2`.
pub fn seal_envelope(p: SealEnvelopeParams<'_>) -> Result<SealedEnvelope, ProtocolError> {
    let purpose = p.payload.purpose();
    let target_node = p.target.node_name();
    if target_node.is_none() && !purpose.broadcast_allowed() {
        return Err(ProtocolError::TargetMismatch);
    }
    if p.ttl_secs == 0 || p.ttl_secs > purpose.max_ttl_secs() {
        return Err(ProtocolError::Timestamp("ttl out of bounds for purpose"));
    }
    let expires_at = p
        .issued_at
        .checked_add(p.ttl_secs)
        .ok_or(ProtocolError::Timestamp("expires_at overflow"))?;
    if let PayloadV2::Deliver(d) = p.payload {
        d.validate_with_envelope(p.issued_at)?;
    }
    let inner_cbor = p.payload.encode()?;
    if inner_cbor.len() > purpose.max_decoded_payload_bytes() {
        return Err(ProtocolError::SizeLimit(
            "inner payload exceeds purpose limit",
        ));
    }
    let nonce = match p.nonce {
        Some(n) => n,
        None => random_bytes::<16>()?,
    };

    let (compression, uncompressed_len, encryption, hpke_enc, recipient_key_id, payload_bytes) =
        if purpose.hpke_required() {
            let EnvelopeTarget::Encrypted(recipient) = p.target else {
                return Err(ProtocolError::Hpke(
                    "encrypted purpose requires EnvelopeTarget::Encrypted(VerifiedRecipient)",
                ));
            };
            if p.issued_at > recipient.cert().not_after {
                return Err(ProtocolError::Certificate(
                    "recipient certificate expired at send time",
                ));
            }
            let rpk = recipient.enc_x25519_pub();
            let (inner_comp, inner_data) = if purpose == Purpose::Artifact
                && p.allow_artifact_compression
                && inner_cbor.len() > 1024
                && let Some(c) =
                    compress_single_frame_bounded(&inner_cbor, purpose.max_decoded_payload_bytes())
            {
                (Compression::Zstd, c)
            } else {
                (Compression::None, inner_cbor.clone())
            };
            let hpke_inner = HpkeInnerV2 {
                compression: inner_comp,
                uncompressed_len: inner_cbor.len() as u64,
                data: inner_data,
            }
            .encode()?;
            let key_id = sha256(rpk);
            let info = hpke_info(p.cluster_id);
            let aad = hpke_aad(
                p.cluster_id,
                purpose,
                p.sender_node,
                recipient.node_name(),
                &nonce,
                &key_id,
            )?;
            let (enc, ct) = hpke_seal_base(rpk, &info, &aad, &hpke_inner)?;
            (
                Compression::None,
                0u64,
                Encryption::HpkeX25519Aes256Gcm,
                enc.to_vec(),
                key_id.to_vec(),
                ct,
            )
        } else {
            let (comp, data) = if purpose.compression_allowed()
                && inner_cbor.len() > 1024
                && let Some(c) =
                    compress_single_frame_bounded(&inner_cbor, purpose.max_decoded_payload_bytes())
            {
                (Compression::Zstd, c)
            } else {
                (Compression::None, inner_cbor.clone())
            };
            (
                comp,
                inner_cbor.len() as u64,
                Encryption::None,
                Vec::new(),
                Vec::new(),
                data,
            )
        };

    let mut env = SignedEnvelopeV2 {
        version_minor: PROTOCOL_MINOR,
        purpose,
        cluster_id: p.cluster_id,
        sender_node: p.sender_node.clone(),
        target_node: target_node.cloned(),
        sender_cert_der: p.sender_cert_der.to_vec(),
        nonce,
        issued_at: p.issued_at,
        expires_at,
        compression,
        uncompressed_len,
        encryption,
        hpke_enc,
        recipient_key_id,
        payload_bytes,
        signature: [0u8; 64],
    };
    let body = envelope_signed_body(&env)?;
    let mut sig_input = Vec::with_capacity(domains::ENVELOPE.len() + body.len());
    sig_input.extend_from_slice(domains::ENVELOPE);
    sig_input.extend_from_slice(&body);
    env.signature = p.sender_key.sign(&sig_input);

    let encoded = env.encode()?;
    if encoded.len() > purpose.max_encoded_envelope_bytes() {
        return Err(ProtocolError::SizeLimit(
            "encoded envelope exceeds purpose cap",
        ));
    }
    let request_context = if purpose.ack_allowed() {
        target_node.map(|responder| SentRequestContext {
            purpose,
            cluster_id: p.cluster_id,
            requester_node: p.sender_node.clone(),
            responder_node: responder.clone(),
            nonce,
            request_hash: sha256(&encoded),
            sent_at: p.issued_at,
        })
    } else {
        None
    };

    Ok(SealedEnvelope {
        envelope: env,
        encoded,
        request_context,
    })
}

impl SignedEnvelopeV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let target = self
            .target_node
            .as_ref()
            .map_or("*", NodeName::as_str)
            .to_owned();
        encode_map_entries(vec![
            (1, CborValue::Bytes(PROTOCOL_MAGIC.to_vec())),
            (2, CborValue::Uint(PROTOCOL_MAJOR)),
            (3, CborValue::Uint(self.version_minor)),
            (4, CborValue::Uint(self.purpose.code())),
            (5, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (6, CborValue::Text(self.sender_node.as_str().to_owned())),
            (7, CborValue::Text(target)),
            (8, CborValue::Bytes(self.sender_cert_der.clone())),
            (9, CborValue::Bytes(self.nonce.to_vec())),
            (10, CborValue::Uint(self.issued_at)),
            (11, CborValue::Uint(self.expires_at)),
            (12, CborValue::Uint(self.compression as u64)),
            (13, CborValue::Uint(self.uncompressed_len)),
            (14, CborValue::Uint(self.encryption as u64)),
            (15, CborValue::Bytes(self.hpke_enc.clone())),
            (16, CborValue::Bytes(self.recipient_key_id.clone())),
            (17, CborValue::Bytes(self.payload_bytes.clone())),
            (18, CborValue::Bytes(self.signature.to_vec())),
        ])
    }

    pub fn decode_closed(raw: &[u8], expected_purpose: Purpose) -> Result<Self, ProtocolError> {
        if raw.len() > expected_purpose.max_encoded_envelope_bytes() {
            return Err(ProtocolError::SizeLimit("raw envelope exceeds purpose cap"));
        }
        let mut map =
            ClosedMap::from_value(decode(raw, expected_purpose.max_encoded_envelope_bytes())?)?;
        let magic = map.require(1)?.into_bytes()?;
        let major = map.require(2)?.as_uint()?;
        if magic != PROTOCOL_MAGIC || major != PROTOCOL_MAJOR {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let version_minor = map.require(3)?.as_uint()?;
        let purpose = Purpose::from_u64(map.require(4)?.as_uint()?)?;
        let cid: [u8; 16] = map
            .require(5)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let sender_node = NodeName::parse(map.require(6)?.as_text()?)?;
        let target_raw = map.require(7)?.into_text()?;
        let target_node = if target_raw == "*" {
            None
        } else {
            Some(NodeName::parse(&target_raw)?)
        };
        let sender_cert_der = map.require(8)?.into_bytes()?;
        validate_cert_der_len(&sender_cert_der)?;
        let nonce: [u8; 16] = map
            .require(9)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad nonce"))?;
        let issued_at = map.require(10)?.as_uint()?;
        let expires_at = map.require(11)?.as_uint()?;
        let compression = Compression::from_u64(map.require(12)?.as_uint()?)?;
        let uncompressed_len = map.require(13)?.as_uint()?;
        let encryption = Encryption::from_u64(map.require(14)?.as_uint()?)?;
        let hpke_enc = map.require(15)?.into_bytes()?;
        let recipient_key_id = map.require(16)?.into_bytes()?;
        let payload_bytes = map.require(17)?.into_bytes()?;
        let signature: [u8; 64] = map
            .require(18)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        Ok(Self {
            version_minor,
            purpose,
            cluster_id: ClusterId(cid),
            sender_node,
            target_node,
            sender_cert_der,
            nonce,
            issued_at,
            expires_at,
            compression,
            uncompressed_len,
            encryption,
            hpke_enc,
            recipient_key_id,
            payload_bytes,
            signature,
        })
    }
}

/// Local recipient HPKE keys (current active key + optional superseded key within `2_160 s` grace).
pub struct RecipientHpkeKeys<'a> {
    pub active: &'a X25519Secret,
    /// `(previous_secret, retain_until_unix)`.
    pub previous: Option<(&'a X25519Secret, u64)>,
}

/// Context required for pre-auth verification (Steps 0–7).
pub struct VerifyEnvelopeContext<'a> {
    pub expected_purpose: Purpose,
    pub expected_cluster: ClusterId,
    pub local_node: &'a NodeName,
    pub ca_cert_der: &'a [u8],
    pub revocations: &'a RevocationSet,
    pub issuances: &'a IssuanceSet,
    pub trust_state: DaemonTrustState,
    pub now_unix: u64,
}

/// Envelope authenticated through Steps 0–7. Must pass `ReplayCache::begin_verified` before opening.
#[derive(Debug)]
pub struct VerifiedEnvelope {
    envelope: SignedEnvelopeV2,
    sender_cert: VerifiedLeafCert,
    request_hash: [u8; 32],
    clock_skew_warning: bool,
}

impl VerifiedEnvelope {
    pub fn envelope(&self) -> &SignedEnvelopeV2 {
        &self.envelope
    }

    pub fn sender_cert(&self) -> &VerifiedLeafCert {
        &self.sender_cert
    }

    pub fn request_hash(&self) -> [u8; 32] {
        self.request_hash
    }

    pub fn clock_skew_warning(&self) -> bool {
        self.clock_skew_warning
    }

    pub fn meta(&self) -> VerifiedEnvelopeMeta {
        VerifiedEnvelopeMeta {
            purpose: self.envelope.purpose,
            cluster_id: self.envelope.cluster_id,
            sender_node: self.envelope.sender_node.clone(),
            nonce: self.envelope.nonce,
            request_hash: self.request_hash,
            issued_at: self.envelope.issued_at,
        }
    }
}

/// Fully verified, decrypted, decompressed, and typed payload (Steps 0–10 complete).
#[derive(Debug, Clone)]
pub struct OpenedEnvelope {
    pub envelope: SignedEnvelopeV2,
    pub sender_cert: VerifiedLeafCert,
    pub request_hash: [u8; 32],
    pub inner_cbor: Vec<u8>,
    pub payload: PayloadV2,
    pub clock_skew_warning: bool,
}

/// Stage 1 (Steps 0–7): authenticate envelope sender before replay tracking or decryption.
pub fn verify_envelope(
    raw: &[u8],
    ctx: &VerifyEnvelopeContext<'_>,
) -> Result<VerifiedEnvelope, PreAuthError> {
    // Step 0: trust state gate.
    if !ctx.trust_state.allows_inbound(ctx.expected_purpose) {
        return Err(PreAuthError(ProtocolError::TrustStateDenied(
            "inbound purpose disallowed in current trust state",
        )));
    }

    // Steps 1–2: size check + strict closed CBOR decode.
    let env = SignedEnvelopeV2::decode_closed(raw, ctx.expected_purpose)?;

    // Step 3: header, purpose, encryption, cluster, target checks.
    if env.purpose != ctx.expected_purpose {
        return Err(PreAuthError(ProtocolError::PurposeMismatch {
            expected: ctx.expected_purpose.code(),
            actual: env.purpose.code(),
        }));
    }
    if env.cluster_id != ctx.expected_cluster {
        return Err(PreAuthError(ProtocolError::ClusterMismatch));
    }
    match &env.target_node {
        Some(t) if t == ctx.local_node => {}
        None if ctx.expected_purpose.broadcast_allowed() => {}
        _ => return Err(PreAuthError(ProtocolError::TargetMismatch)),
    }
    let expect_enc = if ctx.expected_purpose.hpke_required() {
        Encryption::HpkeX25519Aes256Gcm
    } else {
        Encryption::None
    };
    if env.encryption != expect_enc {
        return Err(PreAuthError(ProtocolError::InvalidPayload(
            "encryption mode mismatch for purpose",
        )));
    }
    if env.encryption == Encryption::HpkeX25519Aes256Gcm {
        if env.hpke_enc.len() != 32 || env.recipient_key_id.len() != 32 {
            return Err(PreAuthError(ProtocolError::InvalidPayload(
                "invalid hpke field length",
            )));
        }
        if env.compression != Compression::None || env.uncompressed_len != 0 {
            return Err(PreAuthError(ProtocolError::InvalidPayload(
                "outer compression fields must be 0 when encrypted",
            )));
        }
    } else if !env.hpke_enc.is_empty() || !env.recipient_key_id.is_empty() {
        return Err(PreAuthError(ProtocolError::InvalidPayload(
            "hpke fields must be empty when unencrypted",
        )));
    }

    // Step 4: timestamp and TTL bounds.
    if env.expires_at <= env.issued_at
        || env.expires_at - env.issued_at > ctx.expected_purpose.max_ttl_secs()
    {
        return Err(PreAuthError(ProtocolError::Timestamp(
            "envelope ttl invalid",
        )));
    }
    if env.issued_at > ctx.now_unix.saturating_add(CLOCK_SKEW_FORWARD_SECS) {
        return Err(PreAuthError(ProtocolError::Timestamp(
            "issued_at too far in future",
        )));
    }
    if env.expires_at < ctx.now_unix.saturating_sub(EXPIRY_GRACE_SECS) {
        return Err(PreAuthError(ProtocolError::Timestamp("envelope expired")));
    }
    let clock_skew_warning = env.issued_at.abs_diff(ctx.now_unix) > 60;

    // Step 5: leaf certificate validation.
    let sender_cert = verify_leaf_cert(
        ctx.ca_cert_der,
        &env.sender_cert_der,
        &env.sender_node,
        ctx.now_unix,
    )?;

    // Step 6: side-effect-free revocation & lineage-aware conflict check.
    if ctx.revocations.is_revoked(
        &sender_cert.node_name,
        &sender_cert.ed25519_pubkey_sha256,
        sender_cert.serial,
    ) {
        return Err(PreAuthError(ProtocolError::Revoked));
    }
    if matches!(
        ctx.expected_purpose,
        Purpose::Deliver | Purpose::Progress | Purpose::Artifact | Purpose::CaRenew
    ) && ctx
        .issuances
        .is_conflicted_with_leaf(&sender_cert, ctx.revocations, ctx.now_unix)
    {
        return Err(PreAuthError(ProtocolError::NodeConflicted));
    }

    // Step 7: strict Ed25519 signature check over keys 1..17.
    let body = envelope_signed_body(&env)?;
    let mut sig_input = Vec::with_capacity(domains::ENVELOPE.len() + body.len());
    sig_input.extend_from_slice(domains::ENVELOPE);
    sig_input.extend_from_slice(&body);
    ed25519_verify_strict(&sender_cert.ed25519_pub, &sig_input, &env.signature)?;

    Ok(VerifiedEnvelope {
        envelope: env,
        sender_cert,
        request_hash: sha256(raw),
        clock_skew_warning,
    })
}

/// Stage 3 (Steps 9–10): decrypt, decompress, and strictly decode payload after Step 8 replay reservation.
pub fn open_verified(
    verified: VerifiedEnvelope,
    permit: &ReplayPermit,
    hpke_keys: Option<&RecipientHpkeKeys<'_>>,
    now_unix: u64,
) -> Result<OpenedEnvelope, Box<PostAuthError>> {
    let meta = verified.meta();
    if !permit.matches(&verified) {
        return Err(Box::new(PostAuthError::new(
            meta,
            ProtocolError::ReplayMismatch,
        )));
    }
    let env = &verified.envelope;
    let expected_purpose = env.purpose;
    let inner_cbor = if env.encryption == Encryption::HpkeX25519Aes256Gcm {
        let Some(keys) = hpke_keys else {
            return Err(Box::new(PostAuthError::new(
                meta,
                ProtocolError::LocalConfig("missing recipient hpke keys"),
            )));
        };
        let key_id: [u8; 32] = match env.recipient_key_id.as_slice().try_into() {
            Ok(v) => v,
            Err(_) => {
                return Err(Box::new(PostAuthError::new(
                    meta,
                    ProtocolError::Hpke("invalid recipient_key_id"),
                )));
            }
        };
        let enc: [u8; 32] = match env.hpke_enc.as_slice().try_into() {
            Ok(v) => v,
            Err(_) => {
                return Err(Box::new(PostAuthError::new(
                    meta,
                    ProtocolError::Hpke("invalid hpke_enc"),
                )));
            }
        };
        let active_id = sha256(&keys.active.public_bytes());
        let selected_sk = if key_id == active_id {
            keys.active
        } else if let Some((prev, until)) = keys.previous
            && now_unix <= until
            && key_id == sha256(&prev.public_bytes())
        {
            prev
        } else {
            return Err(Box::new(PostAuthError::new(
                meta,
                ProtocolError::StaleRecipientKey,
            )));
        };
        let Some(target) = env.target_node.as_ref() else {
            return Err(Box::new(PostAuthError::new(
                meta,
                ProtocolError::TargetMismatch,
            )));
        };
        let info = hpke_info(env.cluster_id);
        let aad = match hpke_aad(
            env.cluster_id,
            env.purpose,
            &env.sender_node,
            target,
            &env.nonce,
            &key_id,
        ) {
            Ok(v) => v,
            Err(e) => return Err(Box::new(PostAuthError::new(meta, e))),
        };
        let inner_raw = match hpke_open_base(selected_sk, &enc, &info, &aad, &env.payload_bytes) {
            Ok(v) => v,
            Err(e) => return Err(Box::new(PostAuthError::new(meta, e))),
        };
        let hpke_inner = match HpkeInnerV2::decode(
            &inner_raw,
            expected_purpose.max_decoded_payload_bytes() + 64,
        ) {
            Ok(v) => v,
            Err(e) => return Err(Box::new(PostAuthError::new(meta, e))),
        };
        if !expected_purpose.compression_allowed() && hpke_inner.compression != Compression::None {
            return Err(Box::new(PostAuthError::new(
                meta,
                ProtocolError::Compression("compression forbidden for purpose"),
            )));
        }
        match decode_maybe_compressed(
            hpke_inner.compression,
            hpke_inner.data,
            hpke_inner.uncompressed_len,
            expected_purpose.max_decoded_payload_bytes(),
        ) {
            Ok(v) => v,
            Err(e) => return Err(Box::new(PostAuthError::new(meta, e))),
        }
    } else {
        if !expected_purpose.compression_allowed() && env.compression != Compression::None {
            return Err(Box::new(PostAuthError::new(
                meta,
                ProtocolError::Compression("compression forbidden for purpose"),
            )));
        }
        match decode_maybe_compressed(
            env.compression,
            env.payload_bytes.clone(),
            env.uncompressed_len,
            expected_purpose.max_decoded_payload_bytes(),
        ) {
            Ok(v) => v,
            Err(e) => return Err(Box::new(PostAuthError::new(meta, e))),
        }
    };

    let payload = match PayloadV2::decode(expected_purpose, &inner_cbor) {
        Ok(p) => p,
        Err(e) => {
            return Err(Box::new(PostAuthError::new(
                meta,
                match e {
                    ProtocolError::InvalidPayload(msg) => ProtocolError::InvalidInnerPayload(msg),
                    other => other,
                },
            )));
        }
    };
    if let PayloadV2::Deliver(d) = &payload
        && let Err(e) = d.validate_with_envelope(env.issued_at)
    {
        return Err(Box::new(PostAuthError::new(meta, e)));
    }

    Ok(OpenedEnvelope {
        envelope: verified.envelope,
        sender_cert: verified.sender_cert,
        request_hash: verified.request_hash,
        inner_cbor,
        payload,
        clock_skew_warning: verified.clock_skew_warning,
    })
}

/// Convenience wrapper executing all 10 verification steps in exact normative order.
pub fn receive_envelope(
    raw: &[u8],
    ctx: &VerifyEnvelopeContext<'_>,
    replay_cache: &mut ReplayCache,
    hpke_keys: Option<&RecipientHpkeKeys<'_>>,
) -> ReceiveDecision {
    let verified = match verify_envelope(raw, ctx) {
        Ok(v) => v,
        Err(e) => return ReceiveDecision::Drop(e),
    };
    let meta = verified.meta();
    let permit = match replay_cache.begin_verified(&verified, ctx.now_unix) {
        Ok(ReplayDecision::Proceed(p)) => p,
        Ok(ReplayDecision::Duplicate(outcome)) => return ReceiveDecision::Cached(meta, outcome),
        Err(e) if e.error == ProtocolError::ReplayInFlight => {
            return ReceiveDecision::InFlight(meta);
        }
        Err(e) => return ReceiveDecision::Reject(*e),
    };
    match open_verified(verified, &permit, hpke_keys, ctx.now_unix) {
        Ok(opened) => ReceiveDecision::Accepted {
            opened: Box::new(opened),
            permit,
        },
        Err(e) => {
            if let Some((status, subcode)) = e.suggested_ack {
                replay_cache.finish(
                    permit,
                    CachedOutcome {
                        status,
                        subcode,
                        detail_cbor: Vec::new(),
                    },
                );
            } else {
                replay_cache.cancel(permit);
            }
            ReceiveDecision::Reject(*e)
        }
    }
}

fn decode_maybe_compressed(
    compression: Compression,
    data: Vec<u8>,
    uncompressed_len: u64,
    max_decoded_size: usize,
) -> Result<Vec<u8>, ProtocolError> {
    let expected = usize::try_from(uncompressed_len)
        .map_err(|_| ProtocolError::SizeLimit("uncompressed_len overflow"))?;
    if expected > max_decoded_size {
        return Err(ProtocolError::SizeLimit(
            "uncompressed_len exceeds purpose limit",
        ));
    }
    match compression {
        Compression::None => {
            if data.len() != expected {
                return Err(ProtocolError::Compression("uncompressed length mismatch"));
            }
            Ok(data)
        }
        Compression::Zstd => decompress_strict(&data, expected, max_decoded_size),
    }
}

/// Signed response acknowledgement (`SignedAckV2`, closed map `1..15`, §5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAckV2 {
    /// Received minor version preserved for canonical signature verification (§3.2).
    pub version_minor: u64,
    pub purpose: Purpose,
    pub cluster_id: ClusterId,
    pub responder_node: NodeName,
    pub requester_node: NodeName,
    pub responder_cert_der: Vec<u8>,
    pub request_nonce: [u8; 16],
    pub request_hash: [u8; 32],
    pub status: AckStatus,
    pub subcode: AckSubcode,
    pub issued_at: u64,
    pub detail_cbor: Vec<u8>,
    pub signature: [u8; 64],
}

fn ack_signed_body(ack: &SignedAckV2) -> Result<Vec<u8>, ProtocolError> {
    if !ack.purpose.ack_allowed() {
        return Err(ProtocolError::InvalidPayload(
            "purpose does not use SignedAckV2",
        ));
    }
    if ack.detail_cbor.len() > MAX_ACK_DETAIL_BYTES {
        return Err(ProtocolError::SizeLimit(
            "ack detail_cbor exceeds 16384 bytes",
        ));
    }
    encode_map_entries(vec![
        (1, CborValue::Bytes(PROTOCOL_MAGIC.to_vec())),
        (2, CborValue::Uint(PROTOCOL_MAJOR)),
        (3, CborValue::Uint(ack.version_minor)),
        (4, CborValue::Uint(ack.purpose.code())),
        (5, CborValue::Bytes(ack.cluster_id.0.to_vec())),
        (6, CborValue::Text(ack.responder_node.as_str().to_owned())),
        (7, CborValue::Text(ack.requester_node.as_str().to_owned())),
        (8, CborValue::Bytes(ack.responder_cert_der.clone())),
        (9, CborValue::Bytes(ack.request_nonce.to_vec())),
        (10, CborValue::Bytes(ack.request_hash.to_vec())),
        (11, CborValue::Uint(ack.status as u64)),
        (12, CborValue::Uint(ack.subcode as u64)),
        (13, CborValue::Uint(ack.issued_at)),
        (14, CborValue::Bytes(ack.detail_cbor.clone())),
    ])
}

/// Sign a `SignedAckV2` bound to `meta` (`requester_node`, `request_nonce`, `request_hash`).
#[allow(clippy::too_many_arguments)]
pub fn sign_ack(
    meta: &VerifiedEnvelopeMeta,
    responder_node: &NodeName,
    responder_cert_der: &[u8],
    responder_key: &Ed25519Keypair,
    status: AckStatus,
    subcode: AckSubcode,
    issued_at: u64,
    detail_cbor: Vec<u8>,
) -> Result<(SignedAckV2, Vec<u8>), ProtocolError> {
    let mut ack = SignedAckV2 {
        version_minor: PROTOCOL_MINOR,
        purpose: meta.purpose,
        cluster_id: meta.cluster_id,
        responder_node: responder_node.clone(),
        requester_node: meta.sender_node.clone(),
        responder_cert_der: responder_cert_der.to_vec(),
        request_nonce: meta.nonce,
        request_hash: meta.request_hash,
        status,
        subcode,
        issued_at,
        detail_cbor,
        signature: [0u8; 64],
    };
    let body = ack_signed_body(&ack)?;
    let mut input = Vec::with_capacity(domains::ACK.len() + body.len());
    input.extend_from_slice(domains::ACK);
    input.extend_from_slice(&body);
    ack.signature = responder_key.sign(&input);
    let encoded = ack.encode()?;
    if encoded.len() > MAX_ENCODED_ACK_BYTES {
        return Err(ProtocolError::SizeLimit("encoded ack exceeds 20480 bytes"));
    }
    Ok((ack, encoded))
}

impl SignedAckV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(PROTOCOL_MAGIC.to_vec())),
            (2, CborValue::Uint(PROTOCOL_MAJOR)),
            (3, CborValue::Uint(self.version_minor)),
            (4, CborValue::Uint(self.purpose.code())),
            (5, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (6, CborValue::Text(self.responder_node.as_str().to_owned())),
            (7, CborValue::Text(self.requester_node.as_str().to_owned())),
            (8, CborValue::Bytes(self.responder_cert_der.clone())),
            (9, CborValue::Bytes(self.request_nonce.to_vec())),
            (10, CborValue::Bytes(self.request_hash.to_vec())),
            (11, CborValue::Uint(self.status as u64)),
            (12, CborValue::Uint(self.subcode as u64)),
            (13, CborValue::Uint(self.issued_at)),
            (14, CborValue::Bytes(self.detail_cbor.clone())),
            (15, CborValue::Bytes(self.signature.to_vec())),
        ])
    }

    pub fn decode_closed(raw: &[u8]) -> Result<Self, ProtocolError> {
        if raw.len() > MAX_ENCODED_ACK_BYTES {
            return Err(ProtocolError::SizeLimit("raw ack exceeds 20480 bytes"));
        }
        let mut map = ClosedMap::from_value(decode(raw, MAX_ENCODED_ACK_BYTES)?)?;
        let magic = map.require(1)?.into_bytes()?;
        let major = map.require(2)?.as_uint()?;
        if magic != PROTOCOL_MAGIC || major != PROTOCOL_MAJOR {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let version_minor = map.require(3)?.as_uint()?;
        let purpose = Purpose::from_u64(map.require(4)?.as_uint()?)?;
        if !purpose.ack_allowed() {
            return Err(ProtocolError::InvalidPayload("invalid ack purpose"));
        }
        let cid: [u8; 16] = map
            .require(5)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let responder_node = NodeName::parse(map.require(6)?.as_text()?)?;
        let requester_node = NodeName::parse(map.require(7)?.as_text()?)?;
        let responder_cert_der = map.require(8)?.into_bytes()?;
        validate_cert_der_len(&responder_cert_der)?;
        let request_nonce: [u8; 16] = map
            .require(9)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad request_nonce"))?;
        let request_hash: [u8; 32] = map
            .require(10)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad request_hash"))?;
        let status = AckStatus::from_u64(map.require(11)?.as_uint()?)?;
        let subcode = AckSubcode::from_u64(map.require(12)?.as_uint()?)?;
        let issued_at = map.require(13)?.as_uint()?;
        let detail_cbor = map.require(14)?.into_bytes()?;
        let signature: [u8; 64] = map
            .require(15)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        if detail_cbor.len() > MAX_ACK_DETAIL_BYTES {
            return Err(ProtocolError::SizeLimit("ack detail_cbor exceeds limit"));
        }
        Ok(Self {
            version_minor,
            purpose,
            cluster_id: ClusterId(cid),
            responder_node,
            requester_node,
            responder_cert_der,
            request_nonce,
            request_hash,
            status,
            subcode,
            issued_at,
            detail_cbor,
            signature,
        })
    }
}

/// Mandatory requester-side `SignedAckV2` verification pipeline (§5.5).
pub fn verify_ack(
    raw: &[u8],
    ctx: &SentRequestContext,
    ca_cert_der: &[u8],
    revocations: &RevocationSet,
    now_unix: u64,
) -> Result<SignedAckV2, ProtocolError> {
    let ack = SignedAckV2::decode_closed(raw)?;
    if ack.purpose != ctx.purpose {
        return Err(ProtocolError::PurposeMismatch {
            expected: ctx.purpose.code(),
            actual: ack.purpose.code(),
        });
    }
    if ack.cluster_id != ctx.cluster_id {
        return Err(ProtocolError::ClusterMismatch);
    }
    if ack.requester_node != ctx.requester_node || ack.responder_node != ctx.responder_node {
        return Err(ProtocolError::TargetMismatch);
    }
    if ack.request_nonce != ctx.nonce || ack.request_hash != ctx.request_hash {
        return Err(ProtocolError::ReplayMismatch);
    }
    if ack.issued_at > now_unix.saturating_add(CLOCK_SKEW_FORWARD_SECS)
        || ack.issued_at < now_unix.saturating_sub(CLOCK_SKEW_FORWARD_SECS)
        || ack.issued_at < ctx.sent_at.saturating_sub(CLOCK_SKEW_FORWARD_SECS)
    {
        return Err(ProtocolError::Timestamp("ack issued_at out of bounds"));
    }
    let cert = verify_leaf_cert(
        ca_cert_der,
        &ack.responder_cert_der,
        &ctx.responder_node,
        now_unix,
    )?;
    if revocations.is_revoked(&cert.node_name, &cert.ed25519_pubkey_sha256, cert.serial) {
        return Err(ProtocolError::Revoked);
    }
    let body = ack_signed_body(&ack)?;
    let mut input = Vec::with_capacity(domains::ACK.len() + body.len());
    input.extend_from_slice(domains::ACK);
    input.extend_from_slice(&body);
    ed25519_verify_strict(&cert.ed25519_pub, &input, &ack.signature)?;
    Ok(ack)
}

/// Cached outcome stored in `ReplayCache` (regenerated into a fresh `SignedAckV2` on retry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedOutcome {
    pub status: AckStatus,
    pub subcode: AckSubcode,
    pub detail_cbor: Vec<u8>,
}

#[derive(Debug, Clone)]
enum ReplayEntryState {
    InFlight { generation: u64 },
    Completed(CachedOutcome),
}

#[derive(Debug, Clone)]
struct ReplayEntry {
    request_hash: [u8; 32],
    retain_until: u64,
    state: ReplayEntryState,
}

/// Proof token issued by `ReplayCache::begin_verified` required to open a verified envelope.
#[must_use = "call replay_cache.finish(permit, outcome) or replay_cache.cancel(permit)"]
#[derive(Debug)]
pub struct ReplayPermit {
    sender: NodeName,
    purpose: Purpose,
    nonce: [u8; 16],
    request_hash: [u8; 32],
    generation: u64,
}

impl ReplayPermit {
    pub fn matches(&self, verified: &VerifiedEnvelope) -> bool {
        self.sender == verified.envelope.sender_node
            && self.purpose == verified.envelope.purpose
            && self.nonce == verified.envelope.nonce
            && self.request_hash == verified.request_hash
    }
}

/// Replay check result for `ReplayCache::begin_verified`.
#[derive(Debug)]
pub enum ReplayDecision {
    Proceed(ReplayPermit),
    Duplicate(CachedOutcome),
}

/// Bounded per-sender and global replay cache (§5.4 step 8).
/// Never evicts unexpired entries; never caches transient `Overloaded`.
pub struct ReplayCache {
    per_sender_cap: usize,
    global_cap: usize,
    next_generation: u64,
    entries: HashMap<(NodeName, Purpose, [u8; 16]), ReplayEntry>,
    per_sender_counts: HashMap<NodeName, usize>,
}

impl ReplayCache {
    pub fn new(per_sender_cap: usize) -> Self {
        Self::with_limits(
            per_sender_cap,
            per_sender_cap.saturating_mul(64).max(per_sender_cap),
        )
    }

    pub fn with_limits(per_sender_cap: usize, global_cap: usize) -> Self {
        Self {
            per_sender_cap,
            global_cap,
            next_generation: 1,
            entries: HashMap::new(),
            per_sender_counts: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn prune(&mut self, now_unix: u64) {
        let counts = &mut self.per_sender_counts;
        self.entries.retain(|(sender, _, _), entry| {
            if now_unix > entry.retain_until {
                if let Some(c) = counts.get_mut(sender) {
                    *c = c.saturating_sub(1);
                }
                false
            } else {
                true
            }
        });
        counts.retain(|_, c| *c > 0);
    }

    /// Execute Step 8 replay check against an authenticated `VerifiedEnvelope`.
    pub fn begin_verified(
        &mut self,
        verified: &VerifiedEnvelope,
        now_unix: u64,
    ) -> Result<ReplayDecision, Box<PostAuthError>> {
        self.prune(now_unix);
        let env = &verified.envelope;
        let key = (env.sender_node.clone(), env.purpose, env.nonce);
        if let Some(existing) = self.entries.get(&key) {
            if existing.request_hash != verified.request_hash {
                return Err(Box::new(PostAuthError::new(
                    verified.meta(),
                    ProtocolError::ReplayMismatch,
                )));
            }
            return match &existing.state {
                ReplayEntryState::InFlight { .. } => Err(Box::new(PostAuthError::new(
                    verified.meta(),
                    ProtocolError::ReplayInFlight,
                ))),
                ReplayEntryState::Completed(outcome) => {
                    Ok(ReplayDecision::Duplicate(outcome.clone()))
                }
            };
        }
        let sender_count = self
            .per_sender_counts
            .get(&env.sender_node)
            .copied()
            .unwrap_or(0);
        if sender_count >= self.per_sender_cap || self.entries.len() >= self.global_cap {
            return Err(Box::new(PostAuthError::new(
                verified.meta(),
                ProtocolError::ReplayCacheFull,
            )));
        }
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        self.entries.insert(
            key,
            ReplayEntry {
                request_hash: verified.request_hash,
                retain_until: env.expires_at.saturating_add(EXPIRY_GRACE_SECS),
                state: ReplayEntryState::InFlight { generation },
            },
        );
        *self
            .per_sender_counts
            .entry(env.sender_node.clone())
            .or_insert(0) += 1;
        Ok(ReplayDecision::Proceed(ReplayPermit {
            sender: env.sender_node.clone(),
            purpose: env.purpose,
            nonce: env.nonce,
            request_hash: verified.request_hash,
            generation,
        }))
    }

    /// Consume `permit` and finalize the cached outcome (removes entry if `Overloaded`).
    pub fn finish(&mut self, permit: ReplayPermit, outcome: CachedOutcome) {
        let key = (permit.sender.clone(), permit.purpose, permit.nonce);
        let matches_gen = matches!(
            self.entries.get(&key),
            Some(entry)
                if entry.request_hash == permit.request_hash
                    && matches!(entry.state, ReplayEntryState::InFlight { generation } if generation == permit.generation)
        );
        if !matches_gen {
            return;
        }
        if outcome.status == AckStatus::Overloaded {
            if self.entries.remove(&key).is_some()
                && let Some(c) = self.per_sender_counts.get_mut(&permit.sender)
            {
                *c = c.saturating_sub(1);
            }
            return;
        }
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.state = ReplayEntryState::Completed(outcome);
        }
    }

    /// Cancel an `InFlight` reservation without caching (for pre-side-effect aborts or panics).
    pub fn cancel(&mut self, permit: ReplayPermit) {
        let key = (permit.sender.clone(), permit.purpose, permit.nonce);
        let matches_gen = matches!(
            self.entries.get(&key),
            Some(entry)
                if entry.request_hash == permit.request_hash
                    && matches!(entry.state, ReplayEntryState::InFlight { generation } if generation == permit.generation)
        );
        if matches_gen
            && self.entries.remove(&key).is_some()
            && let Some(c) = self.per_sender_counts.get_mut(&permit.sender)
        {
            *c = c.saturating_sub(1);
        }
    }
}
