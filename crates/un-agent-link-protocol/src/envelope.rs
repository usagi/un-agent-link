//! `HpkeInnerV2`, `SignedEnvelopeV2` (10-step verification pipeline), `SignedAckV2`,
//! and bounded `ReplayCache` (§3.3, §5.3–§5.5).

use crate::cbor::{CborValue, ClosedMap, decode, encode_map_entries};
use crate::cert::{VerifiedLeafCert, verify_leaf_cert};
use crate::compression::{compress_single_frame, decompress_strict};
use crate::crypto::{
    Ed25519Keypair, X25519Secret, ed25519_verify_strict, hpke_open_base, hpke_seal_base,
    random_bytes, sha256,
};
use crate::identity::{ClusterId, NodeName};
use crate::state::{IssuanceSet, RevocationSet};
use crate::{
    AckStatus, AckSubcode, CLOCK_SKEW_FORWARD_SECS, Compression, EXPIRY_GRACE_SECS, Encryption,
    MAX_ACK_DETAIL_BYTES, MAX_ENCODED_ACK_BYTES, PROTOCOL_MAGIC, PROTOCOL_MAJOR, PROTOCOL_MINOR,
    ProtocolError, Purpose, domains,
};
use std::collections::HashMap;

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
        let data = map.require(3)?.as_bytes()?.to_vec();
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

/// Parameters for building and signing a `SignedEnvelopeV2`.
pub struct SealEnvelopeParams<'a> {
    pub purpose: Purpose,
    pub cluster_id: ClusterId,
    pub sender_node: &'a NodeName,
    pub sender_cert_der: &'a [u8],
    pub sender_key: &'a Ed25519Keypair,
    pub target_node: Option<&'a NodeName>,
    pub recipient_x25519_pub: Option<&'a [u8; 32]>,
    pub allow_artifact_compression: bool,
    pub issued_at: u64,
    pub ttl_secs: u64,
    pub nonce: Option<[u8; 16]>,
    pub inner_cbor: &'a [u8],
}

/// Build, optionally compress, HPKE-encrypt (when required by `Purpose`), and sign a `SignedEnvelopeV2`.
pub fn seal_envelope(
    p: SealEnvelopeParams<'_>,
) -> Result<(SignedEnvelopeV2, Vec<u8>), ProtocolError> {
    if p.target_node.is_none() && !p.purpose.broadcast_allowed() {
        return Err(ProtocolError::TargetMismatch);
    }
    if p.ttl_secs == 0 || p.ttl_secs > p.purpose.max_ttl_secs() {
        return Err(ProtocolError::Timestamp("ttl out of bounds for purpose"));
    }
    if p.inner_cbor.len() > p.purpose.max_decoded_payload_bytes() {
        return Err(ProtocolError::SizeLimit(
            "inner payload exceeds purpose limit",
        ));
    }
    let nonce = match p.nonce {
        Some(n) => n,
        None => random_bytes::<16>()?,
    };
    let expires_at = p.issued_at.saturating_add(p.ttl_secs);

    let (compression, uncompressed_len, encryption, hpke_enc, recipient_key_id, payload_bytes) =
        if p.purpose.hpke_required() {
            let target = p.target_node.ok_or(ProtocolError::TargetMismatch)?;
            let rpk = p
                .recipient_x25519_pub
                .ok_or(ProtocolError::Hpke("recipient x25519 key required"))?;
            let (inner_comp, inner_data) = if p.purpose == Purpose::Artifact
                && p.allow_artifact_compression
                && p.inner_cbor.len() > 1024
            {
                let c = compress_single_frame(p.inner_cbor);
                if c.len() < p.inner_cbor.len() {
                    (Compression::Zstd, c)
                } else {
                    (Compression::None, p.inner_cbor.to_vec())
                }
            } else {
                (Compression::None, p.inner_cbor.to_vec())
            };
            let hpke_inner = HpkeInnerV2 {
                compression: inner_comp,
                uncompressed_len: p.inner_cbor.len() as u64,
                data: inner_data,
            }
            .encode()?;
            let key_id = sha256(rpk);
            let info = hpke_info(p.cluster_id);
            let aad = hpke_aad(
                p.cluster_id,
                p.purpose,
                p.sender_node,
                target,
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
            let (comp, data) = if p.purpose.compression_allowed() && p.inner_cbor.len() > 1024 {
                let c = compress_single_frame(p.inner_cbor);
                if c.len() < p.inner_cbor.len() {
                    (Compression::Zstd, c)
                } else {
                    (Compression::None, p.inner_cbor.to_vec())
                }
            } else {
                (Compression::None, p.inner_cbor.to_vec())
            };
            (
                comp,
                p.inner_cbor.len() as u64,
                Encryption::None,
                Vec::new(),
                Vec::new(),
                data,
            )
        };

    let mut env = SignedEnvelopeV2 {
        version_minor: PROTOCOL_MINOR,
        purpose: p.purpose,
        cluster_id: p.cluster_id,
        sender_node: p.sender_node.clone(),
        target_node: p.target_node.cloned(),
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
    if encoded.len() > p.purpose.max_encoded_envelope_bytes() {
        return Err(ProtocolError::SizeLimit(
            "encoded envelope exceeds purpose cap",
        ));
    }
    Ok((env, encoded))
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
        let magic = map.require(1)?.as_bytes()?.to_vec();
        let major = map.require(2)?.as_uint()?;
        if magic != PROTOCOL_MAGIC || major != PROTOCOL_MAJOR {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let version_minor = map.require(3)?.as_uint()?;
        let purpose = Purpose::from_u64(map.require(4)?.as_uint()?)?;
        let cid: [u8; 16] = map
            .require(5)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let sender_node = NodeName::parse(map.require(6)?.as_text()?)?;
        let target_raw = map.require(7)?.as_text()?.to_owned();
        let target_node = if target_raw == "*" {
            None
        } else {
            Some(NodeName::parse(&target_raw)?)
        };
        let sender_cert_der = map.require(8)?.as_bytes()?.to_vec();
        let nonce: [u8; 16] = map
            .require(9)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad nonce"))?;
        let issued_at = map.require(10)?.as_uint()?;
        let expires_at = map.require(11)?.as_uint()?;
        let compression = Compression::from_u64(map.require(12)?.as_uint()?)?;
        let uncompressed_len = map.require(13)?.as_uint()?;
        let encryption = Encryption::from_u64(map.require(14)?.as_uint()?)?;
        let hpke_enc = map.require(15)?.as_bytes()?.to_vec();
        let recipient_key_id = map.require(16)?.as_bytes()?.to_vec();
        let payload_bytes = map.require(17)?.as_bytes()?.to_vec();
        let signature: [u8; 64] = map
            .require(18)?
            .as_bytes()?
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

/// Verified and opened envelope returned by `verify_and_open_envelope`.
#[derive(Debug, Clone)]
pub struct OpenedEnvelope {
    pub envelope: SignedEnvelopeV2,
    pub sender_cert: VerifiedLeafCert,
    pub request_hash: [u8; 32],
    pub inner_cbor: Vec<u8>,
    pub clock_skew_warning: bool,
}

/// Execute the mandatory 10-step verification pipeline (§5.4).
#[allow(clippy::too_many_arguments)]
pub fn verify_and_open_envelope(
    raw: &[u8],
    expected_purpose: Purpose,
    expected_cluster: ClusterId,
    local_node: &NodeName,
    ca_cert_der: &[u8],
    revocations: &RevocationSet,
    issuances: &IssuanceSet,
    hpke_keys: Option<&RecipientHpkeKeys<'_>>,
    now_unix: u64,
) -> Result<OpenedEnvelope, ProtocolError> {
    // Steps 1–2: size check + strict closed CBOR decode.
    let env = SignedEnvelopeV2::decode_closed(raw, expected_purpose)?;

    // Step 3: header, purpose, encryption, cluster, target checks.
    if env.purpose != expected_purpose {
        return Err(ProtocolError::PurposeMismatch {
            expected: expected_purpose.code(),
            actual: env.purpose.code(),
        });
    }
    if env.cluster_id != expected_cluster {
        return Err(ProtocolError::ClusterMismatch);
    }
    match &env.target_node {
        Some(t) if t == local_node => {}
        None if expected_purpose.broadcast_allowed() => {}
        _ => return Err(ProtocolError::TargetMismatch),
    }
    let expect_enc = if expected_purpose.hpke_required() {
        Encryption::HpkeX25519Aes256Gcm
    } else {
        Encryption::None
    };
    if env.encryption != expect_enc {
        return Err(ProtocolError::InvalidPayload(
            "encryption mode mismatch for purpose",
        ));
    }
    if env.encryption == Encryption::HpkeX25519Aes256Gcm {
        if env.hpke_enc.len() != 32 || env.recipient_key_id.len() != 32 {
            return Err(ProtocolError::InvalidPayload("invalid hpke field length"));
        }
        if env.compression != Compression::None || env.uncompressed_len != 0 {
            return Err(ProtocolError::InvalidPayload(
                "outer compression fields must be 0 when encrypted",
            ));
        }
    } else if !env.hpke_enc.is_empty() || !env.recipient_key_id.is_empty() {
        return Err(ProtocolError::InvalidPayload(
            "hpke fields must be empty when unencrypted",
        ));
    }

    // Step 4: timestamp and TTL bounds.
    if env.expires_at <= env.issued_at
        || env.expires_at - env.issued_at > expected_purpose.max_ttl_secs()
    {
        return Err(ProtocolError::Timestamp("envelope ttl invalid"));
    }
    if env.issued_at > now_unix.saturating_add(CLOCK_SKEW_FORWARD_SECS) {
        return Err(ProtocolError::Timestamp("issued_at too far in future"));
    }
    if env.expires_at < now_unix.saturating_sub(EXPIRY_GRACE_SECS) {
        return Err(ProtocolError::Timestamp("envelope expired"));
    }
    let clock_skew_warning = env.issued_at.abs_diff(now_unix) > 60;

    // Step 5: leaf certificate validation.
    let sender_cert = verify_leaf_cert(
        ca_cert_der,
        &env.sender_cert_der,
        &env.sender_node,
        now_unix,
    )?;

    // Step 6: side-effect-free revocation & conflict check.
    if revocations.is_revoked(
        &sender_cert.node_name,
        &sender_cert.ed25519_pubkey_sha256,
        sender_cert.serial,
        now_unix,
    ) {
        return Err(ProtocolError::Revoked);
    }
    if matches!(
        expected_purpose,
        Purpose::Deliver | Purpose::Progress | Purpose::Artifact | Purpose::CaRenew
    ) && issuances.is_conflicted(&sender_cert.node_name)
    {
        return Err(ProtocolError::NodeConflicted);
    }

    // Step 7: strict Ed25519 signature check over keys 1..17.
    let body = envelope_signed_body(&env)?;
    let mut sig_input = Vec::with_capacity(domains::ENVELOPE.len() + body.len());
    sig_input.extend_from_slice(domains::ENVELOPE);
    sig_input.extend_from_slice(&body);
    ed25519_verify_strict(&sender_cert.ed25519_pub, &sig_input, &env.signature)?;

    let request_hash = sha256(raw);

    // Step 9–10 (caller runs Step 8 ReplayCache between 7 and 9 or right after): HPKE open + decompress.
    let inner_cbor = if env.encryption == Encryption::HpkeX25519Aes256Gcm {
        let keys = hpke_keys.ok_or(ProtocolError::Hpke("missing recipient hpke keys"))?;
        let key_id: [u8; 32] = env
            .recipient_key_id
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::Hpke("invalid recipient_key_id"))?;
        let enc: [u8; 32] = env
            .hpke_enc
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::Hpke("invalid hpke_enc"))?;
        let active_id = sha256(&keys.active.public_bytes());
        let selected_sk = if key_id == active_id {
            keys.active
        } else if let Some((prev, until)) = keys.previous
            && now_unix <= until
            && key_id == sha256(&prev.public_bytes())
        {
            prev
        } else {
            return Err(ProtocolError::StaleRecipientKey);
        };
        let target = env
            .target_node
            .as_ref()
            .ok_or(ProtocolError::TargetMismatch)?;
        let info = hpke_info(env.cluster_id);
        let aad = hpke_aad(
            env.cluster_id,
            env.purpose,
            &env.sender_node,
            target,
            &env.nonce,
            &key_id,
        )?;
        let inner_raw = hpke_open_base(selected_sk, &enc, &info, &aad, &env.payload_bytes)?;
        let hpke_inner = HpkeInnerV2::decode(
            &inner_raw,
            expected_purpose.max_decoded_payload_bytes() + 64,
        )?;
        if !expected_purpose.compression_allowed() && hpke_inner.compression != Compression::None {
            return Err(ProtocolError::Compression(
                "compression forbidden for purpose",
            ));
        }
        decode_maybe_compressed(
            hpke_inner.compression,
            &hpke_inner.data,
            hpke_inner.uncompressed_len,
            expected_purpose.max_decoded_payload_bytes(),
        )?
    } else {
        if !expected_purpose.compression_allowed() && env.compression != Compression::None {
            return Err(ProtocolError::Compression(
                "compression forbidden for purpose",
            ));
        }
        decode_maybe_compressed(
            env.compression,
            &env.payload_bytes,
            env.uncompressed_len,
            expected_purpose.max_decoded_payload_bytes(),
        )?
    };

    Ok(OpenedEnvelope {
        envelope: env,
        sender_cert,
        request_hash,
        inner_cbor,
        clock_skew_warning,
    })
}

fn decode_maybe_compressed(
    compression: Compression,
    data: &[u8],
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
            Ok(data.to_vec())
        }
        Compression::Zstd => decompress_strict(data, expected, max_decoded_size),
    }
}

/// Signed response acknowledgement (`SignedAckV2`, closed map `1..15`, §5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAckV2 {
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
        (3, CborValue::Uint(PROTOCOL_MINOR)),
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

/// Sign a `SignedAckV2` bound to `requester_node`, `request_nonce`, and `request_hash`.
#[allow(clippy::too_many_arguments)]
pub fn sign_ack(
    purpose: Purpose,
    cluster_id: ClusterId,
    responder_node: &NodeName,
    responder_cert_der: &[u8],
    responder_key: &Ed25519Keypair,
    requester_node: &NodeName,
    request_nonce: [u8; 16],
    request_hash: [u8; 32],
    status: AckStatus,
    subcode: AckSubcode,
    issued_at: u64,
    detail_cbor: Vec<u8>,
) -> Result<(SignedAckV2, Vec<u8>), ProtocolError> {
    let mut ack = SignedAckV2 {
        purpose,
        cluster_id,
        responder_node: responder_node.clone(),
        requester_node: requester_node.clone(),
        responder_cert_der: responder_cert_der.to_vec(),
        request_nonce,
        request_hash,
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
            (3, CborValue::Uint(PROTOCOL_MINOR)),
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
        let magic = map.require(1)?.as_bytes()?.to_vec();
        let major = map.require(2)?.as_uint()?;
        if magic != PROTOCOL_MAGIC || major != PROTOCOL_MAJOR {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let _minor = map.require(3)?.as_uint()?;
        let purpose = Purpose::from_u64(map.require(4)?.as_uint()?)?;
        if !purpose.ack_allowed() {
            return Err(ProtocolError::InvalidPayload("invalid ack purpose"));
        }
        let cid: [u8; 16] = map
            .require(5)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let responder_node = NodeName::parse(map.require(6)?.as_text()?)?;
        let requester_node = NodeName::parse(map.require(7)?.as_text()?)?;
        let responder_cert_der = map.require(8)?.as_bytes()?.to_vec();
        let request_nonce: [u8; 16] = map
            .require(9)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad request_nonce"))?;
        let request_hash: [u8; 32] = map
            .require(10)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad request_hash"))?;
        let status = AckStatus::from_u64(map.require(11)?.as_uint()?)?;
        let subcode = AckSubcode::from_u64(map.require(12)?.as_uint()?)?;
        let issued_at = map.require(13)?.as_uint()?;
        let detail_cbor = map.require(14)?.as_bytes()?.to_vec();
        let signature: [u8; 64] = map
            .require(15)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        if detail_cbor.len() > MAX_ACK_DETAIL_BYTES {
            return Err(ProtocolError::SizeLimit("ack detail_cbor exceeds limit"));
        }
        Ok(Self {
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
#[allow(clippy::too_many_arguments)]
pub fn verify_ack(
    raw: &[u8],
    expected_purpose: Purpose,
    expected_cluster: ClusterId,
    local_node: &NodeName,
    expected_responder: &NodeName,
    sent_nonce: [u8; 16],
    sent_request_hash: [u8; 32],
    sent_at: u64,
    ca_cert_der: &[u8],
    revocations: &RevocationSet,
    now_unix: u64,
) -> Result<SignedAckV2, ProtocolError> {
    let ack = SignedAckV2::decode_closed(raw)?;
    if ack.purpose != expected_purpose {
        return Err(ProtocolError::PurposeMismatch {
            expected: expected_purpose.code(),
            actual: ack.purpose.code(),
        });
    }
    if ack.cluster_id != expected_cluster {
        return Err(ProtocolError::ClusterMismatch);
    }
    if &ack.requester_node != local_node || &ack.responder_node != expected_responder {
        return Err(ProtocolError::TargetMismatch);
    }
    if ack.request_nonce != sent_nonce || ack.request_hash != sent_request_hash {
        return Err(ProtocolError::ReplayMismatch);
    }
    if ack.issued_at > now_unix.saturating_add(CLOCK_SKEW_FORWARD_SECS)
        || ack.issued_at < now_unix.saturating_sub(CLOCK_SKEW_FORWARD_SECS)
        || ack.issued_at < sent_at.saturating_sub(CLOCK_SKEW_FORWARD_SECS)
    {
        return Err(ProtocolError::Timestamp("ack issued_at out of bounds"));
    }
    let cert = verify_leaf_cert(
        ca_cert_der,
        &ack.responder_cert_der,
        expected_responder,
        now_unix,
    )?;
    if revocations.is_revoked(
        &cert.node_name,
        &cert.ed25519_pubkey_sha256,
        cert.serial,
        now_unix,
    ) {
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
    InFlight,
    Completed(CachedOutcome),
}

#[derive(Debug, Clone)]
struct ReplayEntry {
    request_hash: [u8; 32],
    retain_until: u64,
    state: ReplayEntryState,
}

/// Replay check result for `ReplayCache::begin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayCheck {
    Proceed,
    Duplicate(CachedOutcome),
}

/// Bounded per-sender replay cache (§5.4 step 8).
/// Never evicts unexpired entries; never caches transient `Overloaded`.
pub struct ReplayCache {
    per_sender_cap: usize,
    entries: HashMap<(NodeName, Purpose, [u8; 16]), ReplayEntry>,
    per_sender_counts: HashMap<NodeName, usize>,
}

impl ReplayCache {
    pub fn new(per_sender_cap: usize) -> Self {
        Self {
            per_sender_cap,
            entries: HashMap::new(),
            per_sender_counts: HashMap::new(),
        }
    }

    pub fn prune(&mut self, now_unix: u64) {
        let mut counts = &mut self.per_sender_counts;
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
        counts = &mut self.per_sender_counts;
        counts.retain(|_, c| *c > 0);
    }

    pub fn begin(
        &mut self,
        sender: &NodeName,
        purpose: Purpose,
        nonce: [u8; 16],
        request_hash: [u8; 32],
        expires_at: u64,
        now_unix: u64,
    ) -> Result<ReplayCheck, ProtocolError> {
        self.prune(now_unix);
        let key = (sender.clone(), purpose, nonce);
        if let Some(existing) = self.entries.get(&key) {
            if existing.request_hash != request_hash {
                return Err(ProtocolError::ReplayMismatch);
            }
            return match &existing.state {
                ReplayEntryState::InFlight => Err(ProtocolError::ReplayInFlight),
                ReplayEntryState::Completed(outcome) => Ok(ReplayCheck::Duplicate(outcome.clone())),
            };
        }
        let count = self.per_sender_counts.get(sender).copied().unwrap_or(0);
        if count >= self.per_sender_cap {
            return Err(ProtocolError::SizeLimit("sender replay cache full"));
        }
        self.entries.insert(
            key,
            ReplayEntry {
                request_hash,
                retain_until: expires_at.saturating_add(EXPIRY_GRACE_SECS),
                state: ReplayEntryState::InFlight,
            },
        );
        *self.per_sender_counts.entry(sender.clone()).or_insert(0) += 1;
        Ok(ReplayCheck::Proceed)
    }

    pub fn finish(
        &mut self,
        sender: &NodeName,
        purpose: Purpose,
        nonce: [u8; 16],
        outcome: CachedOutcome,
    ) {
        let key = (sender.clone(), purpose, nonce);
        if outcome.status == AckStatus::Overloaded {
            if self.entries.remove(&key).is_some()
                && let Some(c) = self.per_sender_counts.get_mut(sender)
            {
                *c = c.saturating_sub(1);
            }
            return;
        }
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.state = ReplayEntryState::Completed(outcome);
        }
    }
}
