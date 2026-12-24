//! TCP onboarding framing, RFC 9382 SPAKE2 invite flow, 3-stage attempt-capped SAS
//! approval flow, and joiner verification checklist (§7.0–§7.3).

use crate::cbor::{CborValue, ClosedMap, decode, encode, encode_map_entries};
use crate::cert::{extract_raw_ed25519_pubkey, verify_leaf_cert};
use crate::crypto::{
    Ed25519Keypair, X25519Secret, aes_256_gcm_open, aes_256_gcm_seal, ct_eq_32,
    ed25519_verify_strict, hkdf_sha256, hmac_sha256, hmac_sha256_verify, random_bytes, sha256,
};
use crate::identity::{ClusterId, NodeName, pubkey_sha256};
use crate::state::{CertEpochV2, IssuerEpochV2};
use crate::{ProtocolError, domains};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroize;

/// Maximum pre-authentication onboarding CBOR payload size (§7.0).
pub const MAX_PREAUTH_FRAME_BYTES: usize = 4_096;
/// Maximum encrypted certificate response onboarding CBOR payload size (§7.0).
pub const MAX_CERT_FRAME_BYTES: usize = 65_536;
/// Maximum attempt slots per operator-initiated LAN approval waiting session (§7.2).
pub const MAX_APPROVE_ATTEMPTS: u8 = 3;

/// RFC 9382 SPAKE2 `edwards25519` generator constant `M`.
pub const SPAKE2_M_BYTES: [u8; 32] = [
    0xd0, 0x48, 0x03, 0x2c, 0x6e, 0xa0, 0xb6, 0xd6, 0x97, 0xdd, 0xc2, 0xe8, 0x6b, 0xda, 0x85, 0xa3,
    0x3a, 0xda, 0xc9, 0x20, 0xf1, 0xbf, 0x18, 0xe1, 0xb0, 0xc6, 0xd1, 0x66, 0xa5, 0xce, 0xcd, 0xaf,
];

/// RFC 9382 SPAKE2 `edwards25519` generator constant `N`.
pub const SPAKE2_N_BYTES: [u8; 32] = [
    0xd3, 0xbf, 0xb5, 0x18, 0xf4, 0x4f, 0x34, 0x30, 0xf2, 0x9d, 0x0c, 0x92, 0xaf, 0x50, 0x38, 0x65,
    0xa1, 0xed, 0x32, 0x81, 0xdc, 0x69, 0xb3, 0x5d, 0xd8, 0x68, 0xba, 0x85, 0xf8, 0x86, 0xc4, 0xab,
];

/// AES-256-GCM encrypted blob (`EncryptedBlobV2`, §7.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedBlobV2 {
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl EncryptedBlobV2 {
    pub fn to_cbor_value(&self) -> CborValue {
        CborValue::Map(vec![
            (1, CborValue::Bytes(self.nonce.to_vec())),
            (2, CborValue::Bytes(self.ciphertext.clone())),
        ])
    }

    pub fn from_cbor_value(val: CborValue) -> Result<Self, ProtocolError> {
        let mut m = ClosedMap::from_value(val)?;
        let nonce: [u8; 12] = m
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::Onboarding("bad blob nonce"))?;
        let ct = m.require(2)?.as_bytes()?.to_vec();
        m.finish()?;
        if !(16..=65_000).contains(&ct.len()) {
            return Err(ProtocolError::SizeLimit("encrypted blob out of bounds"));
        }
        Ok(Self {
            nonce,
            ciphertext: ct,
        })
    }
}

/// Decrypted certificate bundle returned at the end of Invite or Approve (§7.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertBundlePlaintextV2 {
    pub cluster_id: ClusterId,
    pub admin_node: NodeName,
    pub ca_pem: Vec<u8>,
    pub node_cert_der: Vec<u8>,
    pub issuer_epoch: IssuerEpochV2,
    pub cert_epoch: CertEpochV2,
    pub revocation_entry_count: u64,
    pub revocation_set_hash: [u8; 32],
    pub issuance_event_count: u64,
    pub issuance_set_hash: [u8; 32],
    pub cluster_description: String,
}

impl CertBundlePlaintextV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.cluster_description.len() > 256
            || self.ca_pem.is_empty()
            || self.ca_pem.len() > 2048
        {
            return Err(ProtocolError::SizeLimit("cert bundle field out of bounds"));
        }
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Text(self.admin_node.as_str().to_owned())),
            (3, CborValue::Bytes(self.ca_pem.clone())),
            (4, CborValue::Bytes(self.node_cert_der.clone())),
            (5, self.issuer_epoch.to_cbor_value()),
            (6, self.cert_epoch.to_cbor_value()),
            (7, CborValue::Uint(self.revocation_entry_count)),
            (8, CborValue::Bytes(self.revocation_set_hash.to_vec())),
            (9, CborValue::Uint(self.issuance_event_count)),
            (10, CborValue::Bytes(self.issuance_set_hash.to_vec())),
            (11, CborValue::Text(self.cluster_description.clone())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut m = ClosedMap::from_value(decode(bytes, MAX_CERT_FRAME_BYTES)?)?;
        let cid: [u8; 16] = m
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::Onboarding("bad cluster_id"))?;
        let admin_node = NodeName::parse(m.require(2)?.as_text()?)?;
        let ca_pem = m.require(3)?.as_bytes()?.to_vec();
        let node_cert_der = m.require(4)?.as_bytes()?.to_vec();
        let issuer_epoch = IssuerEpochV2::from_cbor_value(m.require(5)?)?;
        let cert_epoch = CertEpochV2::from_cbor_value(m.require(6)?)?;
        let revocation_entry_count = m.require(7)?.as_uint()?;
        let revocation_set_hash: [u8; 32] = m
            .require(8)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::Onboarding("bad rev hash"))?;
        let issuance_event_count = m.require(9)?.as_uint()?;
        let issuance_set_hash: [u8; 32] = m
            .require(10)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::Onboarding("bad iss hash"))?;
        let cluster_description = m.require(11)?.as_text()?.to_owned();
        m.finish()?;
        Ok(Self {
            cluster_id: ClusterId(cid),
            admin_node,
            ca_pem,
            node_cert_der,
            issuer_epoch,
            cert_epoch,
            revocation_entry_count,
            revocation_set_hash,
            issuance_event_count,
            issuance_set_hash,
            cluster_description,
        })
    }
}

/// Complete tagged union of TCP onboarding messages (`msg_type = 1..=13, 16`, §7.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardingFrame {
    InviteInfoReq {
        invite_id: Option<[u8; 16]>,
    },
    InviteInfoResp {
        cluster_id: ClusterId,
        invite_id: [u8; 16],
        admin_node: NodeName,
        expires_at: u64,
    },
    PakeHello {
        invite_id: [u8; 16],
        joiner_node: NodeName,
        joiner_ed25519_pub: [u8; 32],
        joiner_enc_x25519_pub: [u8; 32],
        pa: [u8; 32],
        enroll_pop_sig: [u8; 64],
    },
    PakeReply {
        pb: [u8; 32],
        ca_pubkey_hash: [u8; 32],
        server_nonce: [u8; 16],
    },
    PakeConfirm {
        ca: [u8; 32],
    },
    PakeCertResponse {
        cb: [u8; 32],
        blob: EncryptedBlobV2,
    },
    ApproveCommit {
        request_id: [u8; 16],
        admin_node: NodeName,
        cluster_id: ClusterId,
        ca_pubkey_hash: [u8; 32],
        commit: [u8; 32],
    },
    ApproveReply {
        joiner_node: NodeName,
        joiner_x25519_pub: [u8; 32],
        joiner_ed25519_pub: [u8; 32],
        joiner_enc_x25519_pub: [u8; 32],
        r_j: [u8; 32],
        enroll_pop_sig: [u8; 64],
    },
    ApproveOpen {
        admin_x25519_pub: [u8; 32],
        r_a: [u8; 32],
    },
    JoinerConfirm {
        confirm_mac: [u8; 32],
    },
    ApproveCertResponse {
        blob: EncryptedBlobV2,
    },
    EnrollCommit {
        cert_sha256: [u8; 32],
        commit_mac: [u8; 32],
    },
    EnrollCommitAck {
        cert_sha256: [u8; 32],
    },
    Error {
        code: u64,
        message: String,
    },
}

impl OnboardingFrame {
    pub fn msg_type(&self) -> u64 {
        match self {
            Self::InviteInfoReq { .. } => 1,
            Self::InviteInfoResp { .. } => 2,
            Self::PakeHello { .. } => 3,
            Self::PakeReply { .. } => 4,
            Self::PakeConfirm { .. } => 5,
            Self::PakeCertResponse { .. } => 6,
            Self::ApproveCommit { .. } => 7,
            Self::ApproveReply { .. } => 8,
            Self::ApproveOpen { .. } => 9,
            Self::JoinerConfirm { .. } => 10,
            Self::ApproveCertResponse { .. } => 11,
            Self::EnrollCommit { .. } => 12,
            Self::EnrollCommitAck { .. } => 13,
            Self::Error { .. } => 16,
        }
    }

    pub fn is_cert_response(&self) -> bool {
        matches!(
            self,
            Self::PakeCertResponse { .. } | Self::ApproveCertResponse { .. }
        )
    }

    pub fn encode_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        let body = match self {
            Self::InviteInfoReq { invite_id } => {
                let mut e = Vec::new();
                if let Some(id) = invite_id {
                    e.push((1, CborValue::Bytes(id.to_vec())));
                }
                CborValue::Map(e)
            }
            Self::InviteInfoResp {
                cluster_id,
                invite_id,
                admin_node,
                expires_at,
            } => CborValue::Map(vec![
                (1, CborValue::Bytes(cluster_id.0.to_vec())),
                (2, CborValue::Bytes(invite_id.to_vec())),
                (3, CborValue::Text(admin_node.as_str().to_owned())),
                (4, CborValue::Uint(*expires_at)),
            ]),
            Self::PakeHello {
                invite_id,
                joiner_node,
                joiner_ed25519_pub,
                joiner_enc_x25519_pub,
                pa,
                enroll_pop_sig,
            } => CborValue::Map(vec![
                (1, CborValue::Bytes(invite_id.to_vec())),
                (2, CborValue::Text(joiner_node.as_str().to_owned())),
                (3, CborValue::Bytes(joiner_ed25519_pub.to_vec())),
                (4, CborValue::Bytes(joiner_enc_x25519_pub.to_vec())),
                (5, CborValue::Bytes(pa.to_vec())),
                (6, CborValue::Bytes(enroll_pop_sig.to_vec())),
            ]),
            Self::PakeReply {
                pb,
                ca_pubkey_hash,
                server_nonce,
            } => CborValue::Map(vec![
                (1, CborValue::Bytes(pb.to_vec())),
                (2, CborValue::Bytes(ca_pubkey_hash.to_vec())),
                (3, CborValue::Bytes(server_nonce.to_vec())),
            ]),
            Self::PakeConfirm { ca } => CborValue::Map(vec![(1, CborValue::Bytes(ca.to_vec()))]),
            Self::PakeCertResponse { cb, blob } => CborValue::Map(vec![
                (1, CborValue::Bytes(cb.to_vec())),
                (2, blob.to_cbor_value()),
            ]),
            Self::ApproveCommit {
                request_id,
                admin_node,
                cluster_id,
                ca_pubkey_hash,
                commit,
            } => CborValue::Map(vec![
                (1, CborValue::Bytes(request_id.to_vec())),
                (2, CborValue::Text(admin_node.as_str().to_owned())),
                (3, CborValue::Bytes(cluster_id.0.to_vec())),
                (4, CborValue::Bytes(ca_pubkey_hash.to_vec())),
                (5, CborValue::Bytes(commit.to_vec())),
            ]),
            Self::ApproveReply {
                joiner_node,
                joiner_x25519_pub,
                joiner_ed25519_pub,
                joiner_enc_x25519_pub,
                r_j,
                enroll_pop_sig,
            } => CborValue::Map(vec![
                (1, CborValue::Text(joiner_node.as_str().to_owned())),
                (2, CborValue::Bytes(joiner_x25519_pub.to_vec())),
                (3, CborValue::Bytes(joiner_ed25519_pub.to_vec())),
                (4, CborValue::Bytes(joiner_enc_x25519_pub.to_vec())),
                (5, CborValue::Bytes(r_j.to_vec())),
                (6, CborValue::Bytes(enroll_pop_sig.to_vec())),
            ]),
            Self::ApproveOpen {
                admin_x25519_pub,
                r_a,
            } => CborValue::Map(vec![
                (1, CborValue::Bytes(admin_x25519_pub.to_vec())),
                (2, CborValue::Bytes(r_a.to_vec())),
            ]),
            Self::JoinerConfirm { confirm_mac } => {
                CborValue::Map(vec![(1, CborValue::Bytes(confirm_mac.to_vec()))])
            }
            Self::ApproveCertResponse { blob } => CborValue::Map(vec![(1, blob.to_cbor_value())]),
            Self::EnrollCommit {
                cert_sha256,
                commit_mac,
            } => CborValue::Map(vec![
                (1, CborValue::Bytes(cert_sha256.to_vec())),
                (2, CborValue::Bytes(commit_mac.to_vec())),
            ]),
            Self::EnrollCommitAck { cert_sha256 } => {
                CborValue::Map(vec![(1, CborValue::Bytes(cert_sha256.to_vec()))])
            }
            Self::Error { code, message } => {
                if !(1..=10).contains(code) || message.len() > 128 {
                    return Err(ProtocolError::Onboarding("invalid error frame"));
                }
                CborValue::Map(vec![
                    (1, CborValue::Uint(*code)),
                    (2, CborValue::Text(message.clone())),
                ])
            }
        };
        encode_map_entries(vec![(1, CborValue::Uint(self.msg_type())), (2, body)])
    }

    /// Encode with `u32_be(cbor_len) || cbor_bytes` TCP framing (§7.0).
    pub fn encode_framed(&self) -> Result<Vec<u8>, ProtocolError> {
        let cbor = self.encode_cbor()?;
        let cap = if self.is_cert_response() {
            MAX_CERT_FRAME_BYTES
        } else {
            MAX_PREAUTH_FRAME_BYTES
        };
        if cbor.len() > cap {
            return Err(ProtocolError::SizeLimit("onboarding frame exceeds cap"));
        }
        let mut out = Vec::with_capacity(4 + cbor.len());
        out.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
        out.extend_from_slice(&cbor);
        Ok(out)
    }

    /// Decode a length-prefixed TCP onboarding frame enforcing `max_cbor_len`.
    pub fn decode_framed(raw: &[u8], max_cbor_len: usize) -> Result<Self, ProtocolError> {
        if raw.len() < 4 {
            return Err(ProtocolError::Onboarding("truncated frame length"));
        }
        let cbor_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if cbor_len > max_cbor_len {
            return Err(ProtocolError::SizeLimit("onboarding frame exceeds limit"));
        }
        if raw.len() != 4 + cbor_len {
            return Err(ProtocolError::Onboarding("frame length mismatch"));
        }
        Self::decode_cbor(&raw[4..], max_cbor_len)
    }

    pub fn decode_cbor(bytes: &[u8], max_len: usize) -> Result<Self, ProtocolError> {
        let mut outer = ClosedMap::from_value(decode(bytes, max_len)?)?;
        let msg_type = outer.require(1)?.as_uint()?;
        let mut b = ClosedMap::from_value(outer.require(2)?)?;
        outer.finish()?;

        let frame = match msg_type {
            1 => {
                let invite_id = b.take(1).map(|v| fix16(v.as_bytes()?)).transpose()?;
                Self::InviteInfoReq { invite_id }
            }
            2 => Self::InviteInfoResp {
                cluster_id: ClusterId(fix16(b.require(1)?.as_bytes()?)?),
                invite_id: fix16(b.require(2)?.as_bytes()?)?,
                admin_node: NodeName::parse(b.require(3)?.as_text()?)?,
                expires_at: b.require(4)?.as_uint()?,
            },
            3 => Self::PakeHello {
                invite_id: fix16(b.require(1)?.as_bytes()?)?,
                joiner_node: NodeName::parse(b.require(2)?.as_text()?)?,
                joiner_ed25519_pub: fix32(b.require(3)?.as_bytes()?)?,
                joiner_enc_x25519_pub: fix32(b.require(4)?.as_bytes()?)?,
                pa: fix32(b.require(5)?.as_bytes()?)?,
                enroll_pop_sig: fix64(b.require(6)?.as_bytes()?)?,
            },
            4 => Self::PakeReply {
                pb: fix32(b.require(1)?.as_bytes()?)?,
                ca_pubkey_hash: fix32(b.require(2)?.as_bytes()?)?,
                server_nonce: fix16(b.require(3)?.as_bytes()?)?,
            },
            5 => Self::PakeConfirm {
                ca: fix32(b.require(1)?.as_bytes()?)?,
            },
            6 => Self::PakeCertResponse {
                cb: fix32(b.require(1)?.as_bytes()?)?,
                blob: EncryptedBlobV2::from_cbor_value(b.require(2)?)?,
            },
            7 => Self::ApproveCommit {
                request_id: fix16(b.require(1)?.as_bytes()?)?,
                admin_node: NodeName::parse(b.require(2)?.as_text()?)?,
                cluster_id: ClusterId(fix16(b.require(3)?.as_bytes()?)?),
                ca_pubkey_hash: fix32(b.require(4)?.as_bytes()?)?,
                commit: fix32(b.require(5)?.as_bytes()?)?,
            },
            8 => Self::ApproveReply {
                joiner_node: NodeName::parse(b.require(1)?.as_text()?)?,
                joiner_x25519_pub: fix32(b.require(2)?.as_bytes()?)?,
                joiner_ed25519_pub: fix32(b.require(3)?.as_bytes()?)?,
                joiner_enc_x25519_pub: fix32(b.require(4)?.as_bytes()?)?,
                r_j: fix32(b.require(5)?.as_bytes()?)?,
                enroll_pop_sig: fix64(b.require(6)?.as_bytes()?)?,
            },
            9 => Self::ApproveOpen {
                admin_x25519_pub: fix32(b.require(1)?.as_bytes()?)?,
                r_a: fix32(b.require(2)?.as_bytes()?)?,
            },
            10 => Self::JoinerConfirm {
                confirm_mac: fix32(b.require(1)?.as_bytes()?)?,
            },
            11 => Self::ApproveCertResponse {
                blob: EncryptedBlobV2::from_cbor_value(b.require(1)?)?,
            },
            12 => Self::EnrollCommit {
                cert_sha256: fix32(b.require(1)?.as_bytes()?)?,
                commit_mac: fix32(b.require(2)?.as_bytes()?)?,
            },
            13 => Self::EnrollCommitAck {
                cert_sha256: fix32(b.require(1)?.as_bytes()?)?,
            },
            16 => {
                let code = b.require(1)?.as_uint()?;
                let message = b.require(2)?.as_text()?.to_owned();
                if !(1..=10).contains(&code) || message.len() > 128 {
                    return Err(ProtocolError::Onboarding("invalid error frame"));
                }
                Self::Error { code, message }
            }
            _ => return Err(ProtocolError::Onboarding("unknown onboarding msg_type")),
        };
        b.finish()?;
        Ok(frame)
    }
}

fn fix16(s: &[u8]) -> Result<[u8; 16], ProtocolError> {
    s.try_into()
        .map_err(|_| ProtocolError::Onboarding("expected 16 bytes"))
}
fn fix32(s: &[u8]) -> Result<[u8; 32], ProtocolError> {
    s.try_into()
        .map_err(|_| ProtocolError::Onboarding("expected 32 bytes"))
}
fn fix64(s: &[u8]) -> Result<[u8; 64], ProtocolError> {
    s.try_into()
        .map_err(|_| ProtocolError::Onboarding("expected 64 bytes"))
}

/// Normalize invite code: strip ASCII whitespace & `-`, uppercase ASCII letters (§7.1).
pub fn normalize_invite_code(raw: &str) -> Result<String, ProtocolError> {
    let norm: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let is_digits6 = norm.len() == 6 && norm.bytes().all(|b| b.is_ascii_digit());
    let is_base32_long = norm.len() >= 10
        && norm
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b));
    if is_digits6 || is_base32_long {
        Ok(norm)
    } else {
        Err(ProtocolError::Onboarding("invalid invite code format"))
    }
}

/// Check multi-use invite pinning rule (§7.1): `max_uses > 1` requires full 32-byte CA pin.
pub fn validate_invite_pin(
    max_uses: u32,
    pinned_ca_hash: Option<[u8; 32]>,
) -> Result<(), ProtocolError> {
    if max_uses > 1 && pinned_ca_hash.is_none() {
        return Err(ProtocolError::Onboarding(
            "multi-use invite requires full ca_pubkey_hash pin",
        ));
    }
    Ok(())
}

/// Output of RFC 9382 SPAKE2 transcript and key schedule (§3.3, §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spake2Schedule {
    pub tt: Vec<u8>,
    pub hash_tt: [u8; 32],
    pub ke: [u8; 16],
    pub ka: [u8; 16],
    pub kc_a: [u8; 16],
    pub kc_b: [u8; 16],
    pub c_a: [u8; 32],
    pub c_b: [u8; 32],
}

/// Compute exact RFC 9382 §3.3 transcript `TT` and §4 key confirmation schedule.
pub fn spake2_transcript_and_keys(
    id_a: &[u8],
    id_b: &[u8],
    pa: &[u8],
    pb: &[u8],
    k: &[u8],
    w_be: &[u8],
    aad: &[u8],
) -> Result<Spake2Schedule, ProtocolError> {
    let mut tt = Vec::new();
    for part in [id_a, id_b, pa, pb, k, w_be] {
        tt.extend_from_slice(&(part.len() as u64).to_le_bytes());
        tt.extend_from_slice(part);
    }
    let hash_tt = sha256(&tt);
    let mut ke = [0u8; 16];
    let mut ka = [0u8; 16];
    ke.copy_from_slice(&hash_tt[..16]);
    ka.copy_from_slice(&hash_tt[16..]);

    let mut info = Vec::with_capacity(16 + aad.len());
    info.extend_from_slice(b"ConfirmationKeys");
    info.extend_from_slice(aad);
    let kc = hkdf_sha256(b"", &ka, &info, 32)?;
    let mut kc_a = [0u8; 16];
    let mut kc_b = [0u8; 16];
    kc_a.copy_from_slice(&kc[..16]);
    kc_b.copy_from_slice(&kc[16..]);

    let c_a = hmac_sha256(&kc_a, &tt);
    let c_b = hmac_sha256(&kc_b, &tt);
    Ok(Spake2Schedule {
        tt,
        hash_tt,
        ke,
        ka,
        kc_a,
        kc_b,
        c_a,
        c_b,
    })
}

fn decode_spake2_point(bytes: &[u8; 32]) -> Result<EdwardsPoint, ProtocolError> {
    let pt = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or(ProtocolError::Crypto("invalid edwards25519 point"))?;
    if pt.is_small_order() {
        return Err(ProtocolError::Crypto(
            "small-order edwards25519 point rejected",
        ));
    }
    Ok(pt)
}

fn spake2_m() -> EdwardsPoint {
    CompressedEdwardsY(SPAKE2_M_BYTES)
        .decompress()
        .expect("RFC 9382 M constant")
}

fn spake2_n() -> EdwardsPoint {
    CompressedEdwardsY(SPAKE2_N_BYTES)
        .decompress()
        .expect("RFC 9382 N constant")
}

fn derive_spake2_w(
    cluster_id: ClusterId,
    invite_id: &[u8; 16],
    normalized_code: &str,
) -> Result<Scalar, ProtocolError> {
    let mut ikm_in = Vec::with_capacity(domains::PAKE_PW.len() + 32 + normalized_code.len());
    ikm_in.extend_from_slice(domains::PAKE_PW);
    ikm_in.extend_from_slice(&cluster_id.0);
    ikm_in.extend_from_slice(invite_id);
    ikm_in.extend_from_slice(normalized_code.as_bytes());
    let ikm = sha256(&ikm_in);
    let wide_vec = hkdf_sha256(invite_id, &ikm, domains::PAKE_PW, 64)?;
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&wide_vec);
    let w = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    Ok(w)
}

fn scalar_to_be32(s: &Scalar) -> [u8; 32] {
    let mut b = s.to_bytes();
    b.reverse();
    b
}

#[allow(clippy::too_many_arguments)]
fn invite_context(
    cluster_id: ClusterId,
    invite_id: &[u8; 16],
    joiner_node: &NodeName,
    admin_node: &NodeName,
    joiner_ed: &[u8; 32],
    joiner_enc: &[u8; 32],
    ca_pubkey_hash: &[u8; 32],
    server_nonce: &[u8; 16],
) -> Result<Vec<u8>, ProtocolError> {
    encode(&CborValue::Array(vec![
        CborValue::Uint(2),
        CborValue::Bytes(cluster_id.0.to_vec()),
        CborValue::Bytes(invite_id.to_vec()),
        CborValue::Text(joiner_node.as_str().to_owned()),
        CborValue::Text(admin_node.as_str().to_owned()),
        CborValue::Bytes(joiner_ed.to_vec()),
        CborValue::Bytes(joiner_enc.to_vec()),
        CborValue::Bytes(ca_pubkey_hash.to_vec()),
        CborValue::Bytes(server_nonce.to_vec()),
    ]))
}

fn invite_pop_input(
    cluster_id: ClusterId,
    invite_id: &[u8; 16],
    joiner_node: &NodeName,
    joiner_ed: &[u8; 32],
    joiner_enc: &[u8; 32],
    pa: &[u8; 32],
) -> Result<Vec<u8>, ProtocolError> {
    let arr = encode(&CborValue::Array(vec![
        CborValue::Bytes(cluster_id.0.to_vec()),
        CborValue::Bytes(invite_id.to_vec()),
        CborValue::Text(joiner_node.as_str().to_owned()),
        CborValue::Bytes(joiner_ed.to_vec()),
        CborValue::Bytes(joiner_enc.to_vec()),
        CborValue::Bytes(pa.to_vec()),
    ]))?;
    let mut out = Vec::with_capacity(domains::INVITE_POP.len() + arr.len());
    out.extend_from_slice(domains::INVITE_POP);
    out.extend_from_slice(&arr);
    Ok(out)
}

/// Derived symmetric keys from a completed invite or approval handshake.
pub struct EnrollSessionKeys {
    pub k_aead: [u8; 32],
    pub k_commit: [u8; 32],
    pub context_hash: [u8; 32],
    pub expected_cb: [u8; 32],
}

/// Joiner-side RFC 9382 SPAKE2 invite state machine (§7.1).
pub struct Spake2Joiner {
    cluster_id: ClusterId,
    invite_id: [u8; 16],
    joiner_node: NodeName,
    admin_node: NodeName,
    joiner_ed: [u8; 32],
    joiner_enc: [u8; 32],
    w: Scalar,
    x: Scalar,
    pa: [u8; 32],
    pinned_ca_hash: Option<[u8; 32]>,
}

impl Spake2Joiner {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        cluster_id: ClusterId,
        invite_id: [u8; 16],
        joiner_node: NodeName,
        admin_node: NodeName,
        joiner_ed_key: &Ed25519Keypair,
        joiner_enc_x25519_pub: [u8; 32],
        code: &str,
        pinned_ca_hash: Option<[u8; 32]>,
    ) -> Result<(Self, OnboardingFrame), ProtocolError> {
        let norm = normalize_invite_code(code)?;
        let w = derive_spake2_w(cluster_id, &invite_id, &norm)?;
        let mut x_wide = random_bytes::<64>()?;
        let x = Scalar::from_bytes_mod_order_wide(&x_wide);
        x_wide.zeroize();
        let big_x = &x * ED25519_BASEPOINT_TABLE;
        let pa = (big_x + w * spake2_m()).compress().to_bytes();
        let joiner_ed = joiner_ed_key.public_bytes();
        let pop_in = invite_pop_input(
            cluster_id,
            &invite_id,
            &joiner_node,
            &joiner_ed,
            &joiner_enc_x25519_pub,
            &pa,
        )?;
        let enroll_pop_sig = joiner_ed_key.sign(&pop_in);
        let hello = OnboardingFrame::PakeHello {
            invite_id,
            joiner_node: joiner_node.clone(),
            joiner_ed25519_pub: joiner_ed,
            joiner_enc_x25519_pub,
            pa,
            enroll_pop_sig,
        };
        Ok((
            Self {
                cluster_id,
                invite_id,
                joiner_node,
                admin_node,
                joiner_ed,
                joiner_enc: joiner_enc_x25519_pub,
                w,
                x,
                pa,
                pinned_ca_hash,
            },
            hello,
        ))
    }

    pub fn handle_reply(
        self,
        pb: [u8; 32],
        ca_pubkey_hash: [u8; 32],
        server_nonce: [u8; 16],
    ) -> Result<(OnboardingFrame, EnrollSessionKeys), ProtocolError> {
        if let Some(pin) = self.pinned_ca_hash
            && !ct_eq_32(&pin, &ca_pubkey_hash)
        {
            return Err(ProtocolError::Certificate(
                "ca_pubkey_hash does not match pin",
            ));
        }
        let pb_pt = decode_spake2_point(&pb)?;
        let k_pt = (self.x * (pb_pt - self.w * spake2_n())).mul_by_cofactor();
        if k_pt.is_small_order() {
            return Err(ProtocolError::Crypto("degenerate spake2 shared element"));
        }
        let k_bytes = k_pt.compress().to_bytes();
        let context = invite_context(
            self.cluster_id,
            &self.invite_id,
            &self.joiner_node,
            &self.admin_node,
            &self.joiner_ed,
            &self.joiner_enc,
            &ca_pubkey_hash,
            &server_nonce,
        )?;
        let context_hash = sha256(&context);
        let sched = spake2_transcript_and_keys(
            self.joiner_node.as_str().as_bytes(),
            self.admin_node.as_str().as_bytes(),
            &self.pa,
            &pb,
            &k_bytes,
            &scalar_to_be32(&self.w),
            &context,
        )?;
        let k_aead_vec = hkdf_sha256(
            &self.invite_id,
            &sched.ke,
            &[domains::PAKE_AEAD, &context_hash].concat(),
            32,
        )?;
        let k_commit_vec = hkdf_sha256(
            &self.invite_id,
            &sched.ke,
            &[domains::ENROLL_COMMIT, &context_hash].concat(),
            32,
        )?;
        let mut k_aead = [0u8; 32];
        let mut k_commit = [0u8; 32];
        k_aead.copy_from_slice(&k_aead_vec);
        k_commit.copy_from_slice(&k_commit_vec);
        Ok((
            OnboardingFrame::PakeConfirm { ca: sched.c_a },
            EnrollSessionKeys {
                k_aead,
                k_commit,
                context_hash,
                expected_cb: sched.c_b,
            },
        ))
    }

    pub fn open_cert_response(
        keys: &EnrollSessionKeys,
        cb: [u8; 32],
        blob: &EncryptedBlobV2,
    ) -> Result<CertBundlePlaintextV2, ProtocolError> {
        if !ct_eq_32(&keys.expected_cb, &cb) {
            return Err(ProtocolError::InvalidSignature);
        }
        let aad = [domains::INVITE_CERT, &keys.context_hash].concat();
        let plain = aes_256_gcm_open(&keys.k_aead, &blob.nonce, &aad, &blob.ciphertext)?;
        CertBundlePlaintextV2::decode(&plain)
    }

    pub fn build_enroll_commit(keys: &EnrollSessionKeys, node_cert_der: &[u8]) -> OnboardingFrame {
        let cert_sha256 = sha256(node_cert_der);
        let mac_in = [domains::ENROLL_COMMIT, &keys.context_hash, &cert_sha256].concat();
        let commit_mac = hmac_sha256(&keys.k_commit, &mac_in);
        OnboardingFrame::EnrollCommit {
            cert_sha256,
            commit_mac,
        }
    }
}

/// Issuer-side RFC 9382 SPAKE2 invite state machine (§7.1).
pub struct Spake2Issuer {
    expected_ca: [u8; 32],
    cb: [u8; 32],
    k_aead: [u8; 32],
    k_commit: [u8; 32],
    context_hash: [u8; 32],
    attempts_left: u8,
}

impl Spake2Issuer {
    #[allow(clippy::too_many_arguments)]
    pub fn accept_hello(
        cluster_id: ClusterId,
        invite_id: [u8; 16],
        admin_node: &NodeName,
        ca_pubkey_hash: [u8; 32],
        code: &str,
        hello: &OnboardingFrame,
        attempts_left: u8,
    ) -> Result<(Self, OnboardingFrame), ProtocolError> {
        if attempts_left == 0 {
            return Err(ProtocolError::AttemptsExhausted);
        }
        let OnboardingFrame::PakeHello {
            invite_id: h_id,
            joiner_node,
            joiner_ed25519_pub,
            joiner_enc_x25519_pub,
            pa,
            enroll_pop_sig,
        } = hello
        else {
            return Err(ProtocolError::Onboarding("expected PakeHello"));
        };
        if *h_id != invite_id {
            return Err(ProtocolError::Onboarding("invite_id mismatch"));
        }
        let pop_in = invite_pop_input(
            cluster_id,
            &invite_id,
            joiner_node,
            joiner_ed25519_pub,
            joiner_enc_x25519_pub,
            pa,
        )?;
        ed25519_verify_strict(joiner_ed25519_pub, &pop_in, enroll_pop_sig)?;

        let norm = normalize_invite_code(code)?;
        let w = derive_spake2_w(cluster_id, &invite_id, &norm)?;
        let pa_pt = decode_spake2_point(pa)?;
        let mut y_wide = random_bytes::<64>()?;
        let y = Scalar::from_bytes_mod_order_wide(&y_wide);
        y_wide.zeroize();
        let big_y = &y * ED25519_BASEPOINT_TABLE;
        let pb = (big_y + w * spake2_n()).compress().to_bytes();
        let k_pt = (y * (pa_pt - w * spake2_m())).mul_by_cofactor();
        if k_pt.is_small_order() {
            return Err(ProtocolError::Crypto("degenerate spake2 shared element"));
        }
        let k_bytes = k_pt.compress().to_bytes();
        let server_nonce = random_bytes::<16>()?;
        let context = invite_context(
            cluster_id,
            &invite_id,
            joiner_node,
            admin_node,
            joiner_ed25519_pub,
            joiner_enc_x25519_pub,
            &ca_pubkey_hash,
            &server_nonce,
        )?;
        let context_hash = sha256(&context);
        let sched = spake2_transcript_and_keys(
            joiner_node.as_str().as_bytes(),
            admin_node.as_str().as_bytes(),
            pa,
            &pb,
            &k_bytes,
            &scalar_to_be32(&w),
            &context,
        )?;
        let k_aead_vec = hkdf_sha256(
            &invite_id,
            &sched.ke,
            &[domains::PAKE_AEAD, &context_hash].concat(),
            32,
        )?;
        let k_commit_vec = hkdf_sha256(
            &invite_id,
            &sched.ke,
            &[domains::ENROLL_COMMIT, &context_hash].concat(),
            32,
        )?;
        let mut k_aead = [0u8; 32];
        let mut k_commit = [0u8; 32];
        k_aead.copy_from_slice(&k_aead_vec);
        k_commit.copy_from_slice(&k_commit_vec);

        Ok((
            Self {
                expected_ca: sched.c_a,
                cb: sched.c_b,
                k_aead,
                k_commit,
                context_hash,
                attempts_left: attempts_left.saturating_sub(1),
            },
            OnboardingFrame::PakeReply {
                pb,
                ca_pubkey_hash,
                server_nonce,
            },
        ))
    }

    pub fn verify_confirm_and_seal_bundle(
        &mut self,
        confirm: &OnboardingFrame,
        bundle: &CertBundlePlaintextV2,
    ) -> Result<OnboardingFrame, ProtocolError> {
        let OnboardingFrame::PakeConfirm { ca } = confirm else {
            return Err(ProtocolError::Onboarding("expected PakeConfirm"));
        };
        if !ct_eq_32(&self.expected_ca, ca) {
            return Err(ProtocolError::InvalidSignature);
        }
        // Refund slot on success.
        self.attempts_left = self.attempts_left.saturating_add(1);
        let pt = bundle.encode()?;
        let nonce = random_bytes::<12>()?;
        let aad = [domains::INVITE_CERT, &self.context_hash].concat();
        let (nonce, ciphertext) = aes_256_gcm_seal(&self.k_aead, nonce, &aad, &pt)?;
        Ok(OnboardingFrame::PakeCertResponse {
            cb: self.cb,
            blob: EncryptedBlobV2 { nonce, ciphertext },
        })
    }

    pub fn verify_enroll_commit(
        &self,
        commit: &OnboardingFrame,
        expected_cert_der: &[u8],
    ) -> Result<OnboardingFrame, ProtocolError> {
        let OnboardingFrame::EnrollCommit {
            cert_sha256,
            commit_mac,
        } = commit
        else {
            return Err(ProtocolError::Onboarding("expected EnrollCommit"));
        };
        let expected_sha = sha256(expected_cert_der);
        if *cert_sha256 != expected_sha {
            return Err(ProtocolError::InvalidPayload("cert hash mismatch"));
        }
        let mac_in = [domains::ENROLL_COMMIT, &self.context_hash, &expected_sha].concat();
        hmac_sha256_verify(&self.k_commit, &mac_in, commit_mac)?;
        Ok(OnboardingFrame::EnrollCommitAck {
            cert_sha256: expected_sha,
        })
    }
}

/// Complete §7.3 joiner verification checklist before storing enrolled credentials.
#[allow(clippy::too_many_arguments)]
pub fn verify_enrolled_bundle(
    bundle: &CertBundlePlaintextV2,
    expected_cluster: ClusterId,
    expected_ca_hash: [u8; 32],
    expected_node: &NodeName,
    expected_ed25519_pub: &[u8; 32],
    expected_enc_x25519_pub: &[u8; 32],
    ca_cert_der: &[u8],
    now_unix: u64,
) -> Result<(), ProtocolError> {
    if bundle.cluster_id != expected_cluster {
        return Err(ProtocolError::ClusterMismatch);
    }
    let ca_pub = extract_raw_ed25519_pubkey(ca_cert_der)?;
    if !ct_eq_32(&pubkey_sha256(&ca_pub), &expected_ca_hash) {
        return Err(ProtocolError::Certificate("ca_pubkey_hash mismatch"));
    }
    let leaf = verify_leaf_cert(ca_cert_der, &bundle.node_cert_der, expected_node, now_unix)?;
    if leaf.ed25519_pub != *expected_ed25519_pub {
        return Err(ProtocolError::Certificate("leaf ed25519 pubkey mismatch"));
    }
    if leaf.ext.enc_x25519_pub != *expected_enc_x25519_pub {
        return Err(ProtocolError::Certificate("leaf x25519 pubkey mismatch"));
    }
    bundle.issuer_epoch.verify(&ca_pub, expected_cluster)?;
    bundle.cert_epoch.verify(&ca_pub, expected_cluster)?;
    Ok(())
}

// --- 3-stage committed X25519 + attempt-capped SAS approval (§7.2) ---

#[allow(clippy::too_many_arguments)]
fn approve_commit_hash(
    request_id: &[u8; 16],
    admin_node: &NodeName,
    cluster_id: ClusterId,
    ca_pubkey_hash: &[u8; 32],
    admin_x25519_pub: &[u8; 32],
    r_a: &[u8; 32],
) -> Result<[u8; 32], ProtocolError> {
    let arr = encode(&CborValue::Array(vec![
        CborValue::Bytes(request_id.to_vec()),
        CborValue::Text(admin_node.as_str().to_owned()),
        CborValue::Bytes(cluster_id.0.to_vec()),
        CborValue::Bytes(ca_pubkey_hash.to_vec()),
        CborValue::Bytes(admin_x25519_pub.to_vec()),
        CborValue::Bytes(r_a.to_vec()),
    ]))?;
    Ok(sha256(&[domains::APPROVE_COMMIT, &arr].concat()))
}

#[allow(clippy::too_many_arguments)]
fn approve_pop_input(
    commit: &[u8; 32],
    joiner_node: &NodeName,
    joiner_x25519_pub: &[u8; 32],
    joiner_ed: &[u8; 32],
    joiner_enc: &[u8; 32],
    r_j: &[u8; 32],
) -> Result<Vec<u8>, ProtocolError> {
    let arr = encode(&CborValue::Array(vec![
        CborValue::Bytes(commit.to_vec()),
        CborValue::Text(joiner_node.as_str().to_owned()),
        CborValue::Bytes(joiner_x25519_pub.to_vec()),
        CborValue::Bytes(joiner_ed.to_vec()),
        CborValue::Bytes(joiner_enc.to_vec()),
        CborValue::Bytes(r_j.to_vec()),
    ]))?;
    Ok([domains::APPROVE_POP, &arr].concat())
}

#[allow(clippy::too_many_arguments)]
fn approve_transcript(
    request_id: &[u8; 16],
    cluster_id: ClusterId,
    ca_pubkey_hash: &[u8; 32],
    admin_node: &NodeName,
    joiner_node: &NodeName,
    commit: &[u8; 32],
    r_a: &[u8; 32],
    r_j: &[u8; 32],
    admin_x25519_pub: &[u8; 32],
    joiner_x25519_pub: &[u8; 32],
    joiner_ed: &[u8; 32],
    joiner_enc: &[u8; 32],
) -> Result<[u8; 32], ProtocolError> {
    let arr = encode(&CborValue::Array(vec![
        CborValue::Bytes(request_id.to_vec()),
        CborValue::Bytes(cluster_id.0.to_vec()),
        CborValue::Bytes(ca_pubkey_hash.to_vec()),
        CborValue::Text(admin_node.as_str().to_owned()),
        CborValue::Text(joiner_node.as_str().to_owned()),
        CborValue::Bytes(commit.to_vec()),
        CborValue::Bytes(r_a.to_vec()),
        CborValue::Bytes(r_j.to_vec()),
        CborValue::Bytes(admin_x25519_pub.to_vec()),
        CborValue::Bytes(joiner_x25519_pub.to_vec()),
        CborValue::Bytes(joiner_ed.to_vec()),
        CborValue::Bytes(joiner_enc.to_vec()),
    ]))?;
    Ok(sha256(&arr))
}

fn format_sas(
    request_id: &[u8; 16],
    shared: &[u8; 32],
    transcript: &[u8; 32],
) -> Result<String, ProtocolError> {
    let b = hkdf_sha256(request_id, shared, &[domains::SAS, transcript].concat(), 4)?;
    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    Ok(format!("{:03}-{:03}", n / 1000, n % 1000))
}

/// Waiting-session attempt limiter enforcing §7.2 (max 3 slots, never refunded on abort).
#[derive(Debug, Clone)]
pub struct ApproveWaiterSession {
    pub request_id: [u8; 16],
    pub joiner_node: NodeName,
    attempts_remaining: u8,
    stage_active: bool,
    stopped: bool,
}

pub struct PendingApproveWaiter {
    request_id: [u8; 16],
    admin_node: NodeName,
    cluster_id: ClusterId,
    ca_pubkey_hash: [u8; 32],
    commit: [u8; 32],
    joiner_x_sk: X25519Secret,
    joiner_ed: [u8; 32],
    joiner_enc: [u8; 32],
    r_j: [u8; 32],
}

pub struct VerifiedApproveSas {
    pub sas_code: String,
    pub admin_node: NodeName,
    pub ca_pubkey_hash: [u8; 32],
    pub k_aead: [u8; 32],
    pub k_confirm_j: [u8; 32],
    pub transcript: [u8; 32],
}

impl ApproveWaiterSession {
    pub fn new(request_id: [u8; 16], joiner_node: NodeName) -> Self {
        Self {
            request_id,
            joiner_node,
            attempts_remaining: MAX_APPROVE_ATTEMPTS,
            stage_active: false,
            stopped: false,
        }
    }

    pub fn attempts_remaining(&self) -> u8 {
        self.attempts_remaining
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Consume 1 slot atomically BEFORE emitting `ApproveReply`.
    /// Aborting before a valid `ApproveOpen` MUST NOT refund the slot.
    pub fn accept_commit(
        &mut self,
        frame: &OnboardingFrame,
        joiner_ed_key: &Ed25519Keypair,
        joiner_enc_x25519_pub: [u8; 32],
    ) -> Result<(PendingApproveWaiter, OnboardingFrame), ProtocolError> {
        if self.stopped || self.attempts_remaining == 0 {
            self.stopped = true;
            return Err(ProtocolError::AttemptsExhausted);
        }
        if self.stage_active {
            return Err(ProtocolError::Onboarding(
                "another approval handshake is active",
            ));
        }
        let OnboardingFrame::ApproveCommit {
            request_id,
            admin_node,
            cluster_id,
            ca_pubkey_hash,
            commit,
        } = frame
        else {
            return Err(ProtocolError::Onboarding("expected ApproveCommit"));
        };
        if *request_id != self.request_id {
            return Err(ProtocolError::Onboarding("request_id mismatch"));
        }

        // Consume slot BEFORE sending ApproveReply; never refunded on abort.
        self.attempts_remaining -= 1;
        if self.attempts_remaining == 0 {
            self.stopped = true;
        }
        self.stage_active = true;

        let joiner_x_sk = X25519Secret::generate()?;
        let joiner_x_pub = joiner_x_sk.public_bytes();
        let joiner_ed = joiner_ed_key.public_bytes();
        let r_j = random_bytes::<32>()?;
        let pop_in = approve_pop_input(
            commit,
            &self.joiner_node,
            &joiner_x_pub,
            &joiner_ed,
            &joiner_enc_x25519_pub,
            &r_j,
        )?;
        let enroll_pop_sig = joiner_ed_key.sign(&pop_in);

        Ok((
            PendingApproveWaiter {
                request_id: self.request_id,
                admin_node: admin_node.clone(),
                cluster_id: *cluster_id,
                ca_pubkey_hash: *ca_pubkey_hash,
                commit: *commit,
                joiner_x_sk,
                joiner_ed,
                joiner_enc: joiner_enc_x25519_pub,
                r_j,
            },
            OnboardingFrame::ApproveReply {
                joiner_node: self.joiner_node.clone(),
                joiner_x25519_pub: joiner_x_pub,
                joiner_ed25519_pub: joiner_ed,
                joiner_enc_x25519_pub,
                r_j,
                enroll_pop_sig,
            },
        ))
    }

    /// Call when a connection closes or fails before valid `ApproveOpen` (slot is NOT refunded).
    pub fn abort_active(&mut self) {
        self.stage_active = false;
    }

    /// Verify `ApproveOpen` against `ApproveCommit` BEFORE computing or displaying SAS.
    pub fn verify_open(
        &mut self,
        pending: &PendingApproveWaiter,
        open: &OnboardingFrame,
    ) -> Result<VerifiedApproveSas, ProtocolError> {
        let OnboardingFrame::ApproveOpen {
            admin_x25519_pub,
            r_a,
        } = open
        else {
            return Err(ProtocolError::Onboarding("expected ApproveOpen"));
        };
        let expected_commit = approve_commit_hash(
            &pending.request_id,
            &pending.admin_node,
            pending.cluster_id,
            &pending.ca_pubkey_hash,
            admin_x25519_pub,
            r_a,
        )?;
        if !ct_eq_32(&expected_commit, &pending.commit) {
            self.stage_active = false;
            return Err(ProtocolError::InvalidSignature);
        }
        let shared = pending.joiner_x_sk.diffie_hellman(admin_x25519_pub)?;
        let transcript = approve_transcript(
            &pending.request_id,
            pending.cluster_id,
            &pending.ca_pubkey_hash,
            &pending.admin_node,
            &self.joiner_node,
            &pending.commit,
            r_a,
            &pending.r_j,
            admin_x25519_pub,
            &pending.joiner_x_sk.public_bytes(),
            &pending.joiner_ed,
            &pending.joiner_enc,
        )?;
        let k_aead_v = hkdf_sha256(
            &pending.request_id,
            shared.as_ref(),
            &[domains::APPROVE_AEAD, &transcript].concat(),
            32,
        )?;
        let k_conf_v = hkdf_sha256(
            &pending.request_id,
            shared.as_ref(),
            &[domains::APPROVE_CONFIRM, &transcript].concat(),
            32,
        )?;
        let mut k_aead = [0u8; 32];
        let mut k_confirm_j = [0u8; 32];
        k_aead.copy_from_slice(&k_aead_v);
        k_confirm_j.copy_from_slice(&k_conf_v);
        let sas_code = format_sas(&pending.request_id, &shared, &transcript)?;
        Ok(VerifiedApproveSas {
            sas_code,
            admin_node: pending.admin_node.clone(),
            ca_pubkey_hash: pending.ca_pubkey_hash,
            k_aead,
            k_confirm_j,
            transcript,
        })
    }

    pub fn build_joiner_confirm(sas: &VerifiedApproveSas) -> OnboardingFrame {
        let confirm_mac = hmac_sha256(
            &sas.k_confirm_j,
            &[domains::APPROVE_CONFIRM, &sas.transcript].concat(),
        );
        OnboardingFrame::JoinerConfirm { confirm_mac }
    }

    pub fn open_cert_response(
        sas: &VerifiedApproveSas,
        frame: &OnboardingFrame,
    ) -> Result<CertBundlePlaintextV2, ProtocolError> {
        let OnboardingFrame::ApproveCertResponse { blob } = frame else {
            return Err(ProtocolError::Onboarding("expected ApproveCertResponse"));
        };
        let aad = [domains::APPROVE_AEAD, &sas.transcript].concat();
        let plain = aes_256_gcm_open(&sas.k_aead, &blob.nonce, &aad, &blob.ciphertext)?;
        CertBundlePlaintextV2::decode(&plain)
    }
}

struct DerivedApproveState {
    sas: String,
    k_aead: [u8; 32],
    k_confirm_j: [u8; 32],
    transcript: [u8; 32],
}

/// Admin-side 3-stage committed X25519 + dual SAS state machine (§7.2).
pub struct ApproveAdmin {
    request_id: [u8; 16],
    admin_node: NodeName,
    expected_joiner: NodeName,
    cluster_id: ClusterId,
    ca_pubkey_hash: [u8; 32],
    admin_x_sk: X25519Secret,
    r_a: [u8; 32],
    commit: [u8; 32],
    derived: Option<DerivedApproveState>,
}

impl ApproveAdmin {
    pub fn start(
        request_id: [u8; 16],
        admin_node: NodeName,
        expected_joiner: NodeName,
        cluster_id: ClusterId,
        ca_pubkey_hash: [u8; 32],
    ) -> Result<(Self, OnboardingFrame), ProtocolError> {
        let admin_x_sk = X25519Secret::generate()?;
        let r_a = random_bytes::<32>()?;
        let commit = approve_commit_hash(
            &request_id,
            &admin_node,
            cluster_id,
            &ca_pubkey_hash,
            &admin_x_sk.public_bytes(),
            &r_a,
        )?;
        let frame = OnboardingFrame::ApproveCommit {
            request_id,
            admin_node: admin_node.clone(),
            cluster_id,
            ca_pubkey_hash,
            commit,
        };
        Ok((
            Self {
                request_id,
                admin_node,
                expected_joiner,
                cluster_id,
                ca_pubkey_hash,
                admin_x_sk,
                r_a,
                commit,
                derived: None,
            },
            frame,
        ))
    }

    pub fn handle_reply(
        &mut self,
        reply: &OnboardingFrame,
    ) -> Result<(String, OnboardingFrame), ProtocolError> {
        let OnboardingFrame::ApproveReply {
            joiner_node,
            joiner_x25519_pub,
            joiner_ed25519_pub,
            joiner_enc_x25519_pub,
            r_j,
            enroll_pop_sig,
        } = reply
        else {
            return Err(ProtocolError::Onboarding("expected ApproveReply"));
        };
        if joiner_node != &self.expected_joiner {
            return Err(ProtocolError::TargetMismatch);
        }
        let pop_in = approve_pop_input(
            &self.commit,
            joiner_node,
            joiner_x25519_pub,
            joiner_ed25519_pub,
            joiner_enc_x25519_pub,
            r_j,
        )?;
        ed25519_verify_strict(joiner_ed25519_pub, &pop_in, enroll_pop_sig)?;

        let shared = self.admin_x_sk.diffie_hellman(joiner_x25519_pub)?;
        let admin_x_pub = self.admin_x_sk.public_bytes();
        let transcript = approve_transcript(
            &self.request_id,
            self.cluster_id,
            &self.ca_pubkey_hash,
            &self.admin_node,
            joiner_node,
            &self.commit,
            &self.r_a,
            r_j,
            &admin_x_pub,
            joiner_x25519_pub,
            joiner_ed25519_pub,
            joiner_enc_x25519_pub,
        )?;
        let k_aead_v = hkdf_sha256(
            &self.request_id,
            shared.as_ref(),
            &[domains::APPROVE_AEAD, &transcript].concat(),
            32,
        )?;
        let k_conf_v = hkdf_sha256(
            &self.request_id,
            shared.as_ref(),
            &[domains::APPROVE_CONFIRM, &transcript].concat(),
            32,
        )?;
        let mut k_aead = [0u8; 32];
        let mut k_confirm_j = [0u8; 32];
        k_aead.copy_from_slice(&k_aead_v);
        k_confirm_j.copy_from_slice(&k_conf_v);
        let sas_code = format_sas(&self.request_id, &shared, &transcript)?;
        self.derived = Some(DerivedApproveState {
            sas: sas_code.clone(),
            k_aead,
            k_confirm_j,
            transcript,
        });

        Ok((
            sas_code,
            OnboardingFrame::ApproveOpen {
                admin_x25519_pub: admin_x_pub,
                r_a: self.r_a,
            },
        ))
    }

    pub fn confirm_and_seal_bundle(
        &self,
        joiner_confirm: &OnboardingFrame,
        operator_entered_sas: &str,
        bundle: &CertBundlePlaintextV2,
    ) -> Result<OnboardingFrame, ProtocolError> {
        let DerivedApproveState {
            sas,
            k_aead,
            k_confirm_j,
            transcript,
        } = self
            .derived
            .as_ref()
            .ok_or(ProtocolError::Onboarding("approval not opened yet"))?;
        if operator_entered_sas != sas {
            return Err(ProtocolError::Onboarding("sas mismatch"));
        }
        let OnboardingFrame::JoinerConfirm { confirm_mac } = joiner_confirm else {
            return Err(ProtocolError::Onboarding("expected JoinerConfirm"));
        };
        hmac_sha256_verify(
            k_confirm_j,
            &[domains::APPROVE_CONFIRM, transcript].concat(),
            confirm_mac,
        )?;
        let pt = bundle.encode()?;
        let nonce = random_bytes::<12>()?;
        let aad = [domains::APPROVE_AEAD, transcript].concat();
        let (nonce, ciphertext) = aes_256_gcm_seal(k_aead, nonce, &aad, &pt)?;
        Ok(OnboardingFrame::ApproveCertResponse {
            blob: EncryptedBlobV2 { nonce, ciphertext },
        })
    }
}
