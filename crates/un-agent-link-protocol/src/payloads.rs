//! Protocol v2 inner payload codecs and semantic validators (§7.4–§7.5, §8.1–§8.5).

use crate::cbor::{CborValue, ClosedMap, OpenMap, decode, encode, encode_map_entries};
use crate::crypto::{
    Ed25519Keypair, aes_256_gcm_open, aes_256_gcm_seal, ed25519_verify_strict, pbkdf2_hmac_sha256,
    random_bytes,
};
use crate::identity::{
    ClusterId, MailboxId, NodeName, RequestId, SafeFilename, reject_forbidden_control_chars,
};
use crate::state::{
    CertEpochV2, IssuanceEventV2, IssuerEpochV2, RevocationCheckpointV2, RevocationEntryV2,
};
use crate::{DeliveryMode, MAX_ARTIFACT_RAW_BYTES, ProtocolError, Purpose, domains};
use zeroize::Zeroize;

/// `DeliverV2.kind` (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum DeliverKind {
    Ask = 1,
    Reply = 2,
    Receipt = 3,
}

impl DeliverKind {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Ask),
            2 => Ok(Self::Reply),
            3 => Ok(Self::Receipt),
            _ => Err(ProtocolError::InvalidPayload("unknown deliver kind")),
        }
    }
}

/// `DeliverV2` payload (`purpose = 2`, open top-level map, §8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverV2 {
    pub kind: DeliverKind,
    pub transfer_id: [u8; 16],
    pub request_id: RequestId,
    pub from_mailbox_id: MailboxId,
    pub to_mailbox_id: MailboxId,
    pub body_utf8: String,
    pub consultation_expires_at: u64,
    pub from_banner: Option<String>,
}

impl DeliverV2 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.body_utf8.len() > 16_384 {
            return Err(ProtocolError::SizeLimit("deliver body exceeds 16384 bytes"));
        }
        if self.kind == DeliverKind::Receipt && !self.body_utf8.is_empty() {
            return Err(ProtocolError::InvalidPayload("receipt body must be empty"));
        }
        if let Some(b) = &self.from_banner
            && b.len() > 128
        {
            return Err(ProtocolError::SizeLimit("from_banner exceeds 128 bytes"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let mut entries = vec![
            (1, CborValue::Uint(self.kind as u64)),
            (2, CborValue::Bytes(self.transfer_id.to_vec())),
            (3, CborValue::Text(self.request_id.as_str().to_owned())),
            (4, CborValue::Text(self.from_mailbox_id.as_str().to_owned())),
            (5, CborValue::Text(self.to_mailbox_id.as_str().to_owned())),
            (6, CborValue::Text(self.body_utf8.clone())),
            (7, CborValue::Uint(self.consultation_expires_at)),
        ];
        if let Some(b) = &self.from_banner {
            entries.push((8, CborValue::Text(b.clone())));
        }
        encode_map_entries(entries)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map =
            OpenMap::from_value(decode(bytes, Purpose::Deliver.max_decoded_payload_bytes())?)?;
        let kind = DeliverKind::from_u64(map.require(1)?.as_uint()?)?;
        let tid: [u8; 16] = map
            .require(2)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad transfer_id"))?;
        let request_id = RequestId::parse(map.require(3)?.as_text()?)?;
        let from_mailbox_id = MailboxId::parse(map.require(4)?.as_text()?)?;
        let to_mailbox_id = MailboxId::parse(map.require(5)?.as_text()?)?;
        let body_utf8 = map.require(6)?.as_text()?.to_owned();
        let consultation_expires_at = map.require(7)?.as_uint()?;
        let from_banner = map
            .take(8)
            .map(|v| v.as_text().map(str::to_owned))
            .transpose()?;
        let msg = Self {
            kind,
            transfer_id: tid,
            request_id,
            from_mailbox_id,
            to_mailbox_id,
            body_utf8,
            consultation_expires_at,
            from_banner,
        };
        msg.validate()?;
        Ok(msg)
    }
}

/// `SessionClaimV2` (nested closed map inside `InfoSnapshotV2`, §8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionClaimV2 {
    pub mailbox_id: MailboxId,
    pub banner: String,
    pub expires_at: u64,
    pub delivery_mode: DeliveryMode,
}

/// `InfoSnapshotV2` (`purpose = 1`, discriminant `2`, §8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoSnapshotV2 {
    pub snapshot_generation: u64,
    pub snapshot_seq: u64,
    pub snapshot_expires_at: u64,
    pub node_description: String,
    pub tags: Vec<String>,
    pub fixed_mailboxes: Vec<MailboxId>,
    pub active_sessions: Vec<SessionClaimV2>,
    pub revocation_entry_count: u64,
    pub revocation_set_hash: [u8; 32],
    pub issuance_event_count: u64,
    pub issuance_set_hash: [u8; 32],
    pub issuer_epoch: Option<IssuerEpochV2>,
    pub cert_epoch: Option<CertEpochV2>,
    pub in_reply_to: Option<[u8; 16]>,
}

/// `InfoQueryV2` or `InfoSnapshotV2` (`purpose = 1`, §8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InfoMessageV2 {
    Query,
    Snapshot(Box<InfoSnapshotV2>),
}

impl InfoMessageV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Query => encode_map_entries(vec![(1, CborValue::Uint(1))]),
            Self::Snapshot(s) => {
                if s.node_description.len() > 256
                    || s.tags.len() > 16
                    || s.fixed_mailboxes.len() > 64
                    || s.active_sessions.len() > 64
                {
                    return Err(ProtocolError::SizeLimit(
                        "InfoSnapshotV2 exceeds field limits",
                    ));
                }
                let mut entries = vec![
                    (1, CborValue::Uint(2)),
                    (2, CborValue::Uint(s.snapshot_generation)),
                    (3, CborValue::Uint(s.snapshot_seq)),
                    (4, CborValue::Uint(s.snapshot_expires_at)),
                    (5, CborValue::Text(s.node_description.clone())),
                    (
                        6,
                        CborValue::Array(
                            s.tags.iter().map(|t| CborValue::Text(t.clone())).collect(),
                        ),
                    ),
                    (
                        7,
                        CborValue::Array(
                            s.fixed_mailboxes
                                .iter()
                                .map(|m| CborValue::Text(m.as_str().to_owned()))
                                .collect(),
                        ),
                    ),
                    (
                        8,
                        CborValue::Array(
                            s.active_sessions
                                .iter()
                                .map(|c| {
                                    CborValue::Map(vec![
                                        (1, CborValue::Text(c.mailbox_id.as_str().to_owned())),
                                        (2, CborValue::Text(c.banner.clone())),
                                        (3, CborValue::Uint(c.expires_at)),
                                        (4, CborValue::Uint(c.delivery_mode as u64)),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (9, CborValue::Uint(s.revocation_entry_count)),
                    (10, CborValue::Bytes(s.revocation_set_hash.to_vec())),
                    (11, CborValue::Uint(s.issuance_event_count)),
                    (12, CborValue::Bytes(s.issuance_set_hash.to_vec())),
                ];
                if let Some(ie) = &s.issuer_epoch {
                    entries.push((13, ie.to_cbor_value()));
                }
                if let Some(ce) = &s.cert_epoch {
                    entries.push((14, ce.to_cbor_value()));
                }
                if let Some(n) = s.in_reply_to {
                    entries.push((15, CborValue::Bytes(n.to_vec())));
                }
                encode_map_entries(entries)
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map =
            OpenMap::from_value(decode(bytes, Purpose::Info.max_decoded_payload_bytes())?)?;
        match map.require(1)?.as_uint()? {
            1 => Ok(Self::Query),
            2 => {
                let snapshot_generation = map.require(2)?.as_uint()?;
                let snapshot_seq = map.require(3)?.as_uint()?;
                let snapshot_expires_at = map.require(4)?.as_uint()?;
                let node_description = map.require(5)?.as_text()?.to_owned();
                if node_description.len() > 256 {
                    return Err(ProtocolError::SizeLimit(
                        "node_description exceeds 256 bytes",
                    ));
                }
                let tags_arr = map.require(6)?.as_array()?.to_vec();
                if tags_arr.len() > 16 {
                    return Err(ProtocolError::SizeLimit("too many tags"));
                }
                let mut tags = Vec::with_capacity(tags_arr.len());
                for t in tags_arr {
                    let s = t.as_text()?.to_owned();
                    if s.is_empty() || s.len() > 32 {
                        return Err(ProtocolError::InvalidPayload("tag length must be 1..=32"));
                    }
                    tags.push(s);
                }
                let fixed_arr = map.require(7)?.as_array()?.to_vec();
                if fixed_arr.len() > 64 {
                    return Err(ProtocolError::SizeLimit("too many fixed mailboxes"));
                }
                let mut fixed_mailboxes = Vec::with_capacity(fixed_arr.len());
                for m in fixed_arr {
                    fixed_mailboxes.push(MailboxId::parse(m.as_text()?)?);
                }
                let sess_arr = map.require(8)?.as_array()?.to_vec();
                if sess_arr.len() > 64 {
                    return Err(ProtocolError::SizeLimit("too many active sessions"));
                }
                let mut active_sessions = Vec::with_capacity(sess_arr.len());
                for sv in sess_arr {
                    let mut cm = ClosedMap::from_value(sv)?;
                    let mailbox_id = MailboxId::parse(cm.require(1)?.as_text()?)?;
                    let banner = cm.require(2)?.as_text()?.to_owned();
                    if banner.len() > 128 {
                        return Err(ProtocolError::SizeLimit("session banner exceeds 128 bytes"));
                    }
                    let expires_at = cm.require(3)?.as_uint()?;
                    let delivery_mode = DeliveryMode::from_u64(cm.require(4)?.as_uint()?)?;
                    cm.finish()?;
                    active_sessions.push(SessionClaimV2 {
                        mailbox_id,
                        banner,
                        expires_at,
                        delivery_mode,
                    });
                }
                let revocation_entry_count = map.require(9)?.as_uint()?;
                let revocation_set_hash: [u8; 32] = map
                    .require(10)?
                    .as_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad rev hash"))?;
                let issuance_event_count = map.require(11)?.as_uint()?;
                let issuance_set_hash: [u8; 32] = map
                    .require(12)?
                    .as_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad iss hash"))?;
                let issuer_epoch = map
                    .take(13)
                    .map(IssuerEpochV2::from_cbor_value)
                    .transpose()?;
                let cert_epoch = map.take(14).map(CertEpochV2::from_cbor_value).transpose()?;
                let in_reply_to = map
                    .take(15)
                    .map(|v| {
                        v.as_bytes()?
                            .try_into()
                            .map_err(|_| ProtocolError::InvalidPayload("bad in_reply_to"))
                    })
                    .transpose()?;
                Ok(Self::Snapshot(Box::new(InfoSnapshotV2 {
                    snapshot_generation,
                    snapshot_seq,
                    snapshot_expires_at,
                    node_description,
                    tags,
                    fixed_mailboxes,
                    active_sessions,
                    revocation_entry_count,
                    revocation_set_hash,
                    issuance_event_count,
                    issuance_set_hash,
                    issuer_epoch,
                    cert_epoch,
                    in_reply_to,
                })))
            }
            _ => Err(ProtocolError::InvalidPayload(
                "unknown info message discriminant",
            )),
        }
    }
}

/// `StateSyncReqV2` (`purpose = 6`, discriminant `1`, §8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSyncReqV2 {
    pub rev_after_digest: Option<[u8; 32]>,
    pub rev_max_entries: u64,
    pub requester_rev_set_hash: [u8; 32],
    pub iss_after_digest: Option<[u8; 32]>,
    pub iss_max_entries: u64,
    pub requester_iss_set_hash: [u8; 32],
}

/// `StateSyncBundleV2` (`purpose = 6`, discriminant `2`, §8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSyncBundleV2 {
    pub in_reply_to: [u8; 16],
    pub rev_total: u64,
    pub rev_set_hash: [u8; 32],
    pub rev_has_more: bool,
    pub rev_entries: Vec<RevocationEntryV2>,
    pub iss_total: u64,
    pub iss_set_hash: [u8; 32],
    pub iss_has_more: bool,
    pub iss_events: Vec<IssuanceEventV2>,
    pub issuer_epoch: Option<IssuerEpochV2>,
    pub cert_epoch: Option<CertEpochV2>,
    pub revocation_checkpoint: Option<RevocationCheckpointV2>,
}

/// `purpose = 6` union message (§8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateSyncMessageV2 {
    Request(StateSyncReqV2),
    Bundle(Box<StateSyncBundleV2>),
}

impl StateSyncMessageV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Request(r) => {
                if r.rev_max_entries > 64 || r.iss_max_entries > 32 {
                    return Err(ProtocolError::InvalidPayload(
                        "sync max_entries out of bounds",
                    ));
                }
                encode_map_entries(vec![
                    (1, CborValue::Uint(1)),
                    (
                        2,
                        CborValue::Bytes(
                            r.rev_after_digest.map(|d| d.to_vec()).unwrap_or_default(),
                        ),
                    ),
                    (3, CborValue::Uint(r.rev_max_entries)),
                    (4, CborValue::Bytes(r.requester_rev_set_hash.to_vec())),
                    (
                        5,
                        CborValue::Bytes(
                            r.iss_after_digest.map(|d| d.to_vec()).unwrap_or_default(),
                        ),
                    ),
                    (6, CborValue::Uint(r.iss_max_entries)),
                    (7, CborValue::Bytes(r.requester_iss_set_hash.to_vec())),
                ])
            }
            Self::Bundle(b) => {
                if b.rev_entries.len() > 64 || b.iss_events.len() > 32 {
                    return Err(ProtocolError::SizeLimit("sync bundle exceeds page limits"));
                }
                let mut rev_vals = Vec::with_capacity(b.rev_entries.len());
                for e in &b.rev_entries {
                    rev_vals.push(e.to_cbor_value()?);
                }
                let iss_vals: Vec<CborValue> = b
                    .iss_events
                    .iter()
                    .map(IssuanceEventV2::to_cbor_value)
                    .collect();
                let mut entries = vec![
                    (1, CborValue::Uint(2)),
                    (2, CborValue::Bytes(b.in_reply_to.to_vec())),
                    (3, CborValue::Uint(b.rev_total)),
                    (4, CborValue::Bytes(b.rev_set_hash.to_vec())),
                    (5, CborValue::Bool(b.rev_has_more)),
                    (6, CborValue::Array(rev_vals)),
                    (7, CborValue::Uint(b.iss_total)),
                    (8, CborValue::Bytes(b.iss_set_hash.to_vec())),
                    (9, CborValue::Bool(b.iss_has_more)),
                    (10, CborValue::Array(iss_vals)),
                ];
                if let Some(ie) = &b.issuer_epoch {
                    entries.push((11, ie.to_cbor_value()));
                }
                if let Some(ce) = &b.cert_epoch {
                    entries.push((12, ce.to_cbor_value()));
                }
                if let Some(cp) = &b.revocation_checkpoint {
                    entries.push((13, cp.to_cbor_value()));
                }
                encode_map_entries(entries)
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = OpenMap::from_value(decode(
            bytes,
            Purpose::StateSync.max_decoded_payload_bytes(),
        )?)?;
        match map.require(1)?.as_uint()? {
            1 => {
                let rev_after = opt_digest32(map.require(2)?.as_bytes()?)?;
                let rev_max_entries = map.require(3)?.as_uint()?;
                let req_rev_hash: [u8; 32] = map
                    .require(4)?
                    .as_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad rev hash"))?;
                let iss_after = opt_digest32(map.require(5)?.as_bytes()?)?;
                let iss_max_entries = map.require(6)?.as_uint()?;
                let req_iss_hash: [u8; 32] = map
                    .require(7)?
                    .as_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad iss hash"))?;
                if rev_max_entries > 64 || iss_max_entries > 32 {
                    return Err(ProtocolError::InvalidPayload(
                        "sync max_entries out of bounds",
                    ));
                }
                Ok(Self::Request(StateSyncReqV2 {
                    rev_after_digest: rev_after,
                    rev_max_entries,
                    requester_rev_set_hash: req_rev_hash,
                    iss_after_digest: iss_after,
                    iss_max_entries,
                    requester_iss_set_hash: req_iss_hash,
                }))
            }
            2 => {
                let in_reply_to: [u8; 16] = map
                    .require(2)?
                    .as_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad in_reply_to"))?;
                let rev_total = map.require(3)?.as_uint()?;
                let rev_set_hash: [u8; 32] = map
                    .require(4)?
                    .as_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad rev hash"))?;
                let rev_has_more = map.require(5)?.as_bool()?;
                let rev_arr = map.require(6)?.as_array()?.to_vec();
                if rev_arr.len() > 64 {
                    return Err(ProtocolError::SizeLimit("too many rev entries"));
                }
                let mut rev_entries = Vec::with_capacity(rev_arr.len());
                for v in rev_arr {
                    rev_entries.push(RevocationEntryV2::from_cbor_value(v)?);
                }
                let iss_total = map.require(7)?.as_uint()?;
                let iss_set_hash: [u8; 32] = map
                    .require(8)?
                    .as_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad iss hash"))?;
                let iss_has_more = map.require(9)?.as_bool()?;
                let iss_arr = map.require(10)?.as_array()?.to_vec();
                if iss_arr.len() > 32 {
                    return Err(ProtocolError::SizeLimit("too many iss events"));
                }
                let mut iss_events = Vec::with_capacity(iss_arr.len());
                for v in iss_arr {
                    iss_events.push(IssuanceEventV2::from_cbor_value(v)?);
                }
                let issuer_epoch = map
                    .take(11)
                    .map(IssuerEpochV2::from_cbor_value)
                    .transpose()?;
                let cert_epoch = map.take(12).map(CertEpochV2::from_cbor_value).transpose()?;
                let revocation_checkpoint = map
                    .take(13)
                    .map(RevocationCheckpointV2::from_cbor_value)
                    .transpose()?;
                Ok(Self::Bundle(Box::new(StateSyncBundleV2 {
                    in_reply_to,
                    rev_total,
                    rev_set_hash,
                    rev_has_more,
                    rev_entries,
                    iss_total,
                    iss_set_hash,
                    iss_has_more,
                    iss_events,
                    issuer_epoch,
                    cert_epoch,
                    revocation_checkpoint,
                })))
            }
            _ => Err(ProtocolError::InvalidPayload(
                "unknown state_sync discriminant",
            )),
        }
    }
}

fn opt_digest32(raw: &[u8]) -> Result<Option<[u8; 32]>, ProtocolError> {
    if raw.is_empty() {
        Ok(None)
    } else {
        Ok(Some(raw.try_into().map_err(|_| {
            ProtocolError::InvalidPayload("bad digest")
        })?))
    }
}

/// `ProgressV2` (`purpose = 3`, §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressV2 {
    pub request_id: RequestId,
    pub seq: u64,
    pub percent: Option<u64>,
    pub message: String,
}

impl ProgressV2 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !(1..=64).contains(&self.seq) {
            return Err(ProtocolError::InvalidPayload("progress seq must be 1..=64"));
        }
        if let Some(p) = self.percent
            && p > 100
        {
            return Err(ProtocolError::InvalidPayload(
                "progress percent must be 0..=100",
            ));
        }
        if self.message.len() > 512 {
            return Err(ProtocolError::SizeLimit(
                "progress message exceeds 512 bytes",
            ));
        }
        reject_forbidden_control_chars(&self.message)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let mut entries = vec![
            (1, CborValue::Text(self.request_id.as_str().to_owned())),
            (2, CborValue::Uint(self.seq)),
        ];
        if let Some(p) = self.percent {
            entries.push((3, CborValue::Uint(p)));
        }
        entries.push((4, CborValue::Text(self.message.clone())));
        encode_map_entries(entries)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = OpenMap::from_value(decode(
            bytes,
            Purpose::Progress.max_decoded_payload_bytes(),
        )?)?;
        let request_id = RequestId::parse(map.require(1)?.as_text()?)?;
        let seq = map.require(2)?.as_uint()?;
        let percent = map.take(3).map(|v| v.as_uint()).transpose()?;
        let message = map.require(4)?.as_text()?.to_owned();
        let p = Self {
            request_id,
            seq,
            percent,
            message,
        };
        p.validate()?;
        Ok(p)
    }
}

/// `ArtifactV2` (`purpose = 4`, §8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactV2 {
    pub request_id: RequestId,
    pub safe_filename: SafeFilename,
    pub sha256: [u8; 32],
    pub content: Vec<u8>,
}

impl ArtifactV2 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.content.len() > MAX_ARTIFACT_RAW_BYTES {
            return Err(ProtocolError::SizeLimit("artifact content exceeds 2 MiB"));
        }
        if crate::crypto::sha256(&self.content) != self.sha256 {
            return Err(ProtocolError::InvalidPayload("artifact sha256 mismatch"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        encode_map_entries(vec![
            (1, CborValue::Text(self.request_id.as_str().to_owned())),
            (2, CborValue::Text(self.safe_filename.as_str().to_owned())),
            (3, CborValue::Bytes(self.sha256.to_vec())),
            (4, CborValue::Bytes(self.content.clone())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = OpenMap::from_value(decode(
            bytes,
            Purpose::Artifact.max_decoded_payload_bytes(),
        )?)?;
        let request_id = RequestId::parse(map.require(1)?.as_text()?)?;
        let safe_filename = SafeFilename::parse(map.require(2)?.as_text()?)?;
        let sha: [u8; 32] = map
            .require(3)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad artifact sha256"))?;
        let content = map.require(4)?.as_bytes()?.to_vec();
        let a = Self {
            request_id,
            safe_filename,
            sha256: sha,
            content,
        };
        a.validate()?;
        Ok(a)
    }
}

/// Closed `ArtifactAckDetailV2` (§8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactAckDetailV2 {
    pub relative_name: String,
    pub sha256: [u8; 32],
}

impl ArtifactAckDetailV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.relative_name.is_empty()
            || self.relative_name.len() > 128
            || self.relative_name.contains('/')
            || self.relative_name.contains('\\')
        {
            return Err(ProtocolError::InvalidPayload(
                "invalid relative_name in artifact ack",
            ));
        }
        encode_map_entries(vec![
            (1, CborValue::Text(self.relative_name.clone())),
            (2, CborValue::Bytes(self.sha256.to_vec())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(decode(bytes, 512)?)?;
        let relative_name = map.require(1)?.as_text()?.to_owned();
        let sha: [u8; 32] = map
            .require(2)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad artifact ack sha256"))?;
        map.finish()?;
        Ok(Self {
            relative_name,
            sha256: sha,
        })
    }
}

fn renew_pop_input(
    cluster_id: ClusterId,
    sender_node: &NodeName,
    renewal_id: &[u8; 16],
    new_ed: &[u8; 32],
    new_x25519: &[u8; 32],
) -> Result<Vec<u8>, ProtocolError> {
    let arr = encode(&CborValue::Array(vec![
        CborValue::Bytes(cluster_id.0.to_vec()),
        CborValue::Text(sender_node.as_str().to_owned()),
        CborValue::Bytes(renewal_id.to_vec()),
        CborValue::Bytes(new_ed.to_vec()),
        CborValue::Bytes(new_x25519.to_vec()),
    ]))?;
    let mut out = Vec::with_capacity(domains::RENEW_POP.len() + arr.len());
    out.extend_from_slice(domains::RENEW_POP);
    out.extend_from_slice(&arr);
    Ok(out)
}

/// `RenewRequestV2` (`purpose = 5`, §7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRequestV2 {
    pub renewal_id: [u8; 16],
    pub new_ed25519_pubkey: [u8; 32],
    pub new_enc_x25519_pub: [u8; 32],
    pub new_pubkey_pop_sig: [u8; 64],
    pub requested_epoch: u64,
}

impl RenewRequestV2 {
    pub fn sign(
        cluster_id: ClusterId,
        sender_node: &NodeName,
        renewal_id: [u8; 16],
        new_ed25519_key: &Ed25519Keypair,
        new_enc_x25519_pub: [u8; 32],
        requested_epoch: u64,
    ) -> Result<Self, ProtocolError> {
        let new_ed = new_ed25519_key.public_bytes();
        let pop_in = renew_pop_input(
            cluster_id,
            sender_node,
            &renewal_id,
            &new_ed,
            &new_enc_x25519_pub,
        )?;
        Ok(Self {
            renewal_id,
            new_ed25519_pubkey: new_ed,
            new_enc_x25519_pub,
            new_pubkey_pop_sig: new_ed25519_key.sign(&pop_in),
            requested_epoch,
        })
    }

    pub fn verify_pop(
        &self,
        cluster_id: ClusterId,
        sender_node: &NodeName,
    ) -> Result<(), ProtocolError> {
        let pop_in = renew_pop_input(
            cluster_id,
            sender_node,
            &self.renewal_id,
            &self.new_ed25519_pubkey,
            &self.new_enc_x25519_pub,
        )?;
        ed25519_verify_strict(&self.new_ed25519_pubkey, &pop_in, &self.new_pubkey_pop_sig)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.renewal_id.to_vec())),
            (2, CborValue::Bytes(self.new_ed25519_pubkey.to_vec())),
            (3, CborValue::Bytes(self.new_enc_x25519_pub.to_vec())),
            (4, CborValue::Bytes(self.new_pubkey_pop_sig.to_vec())),
            (5, CborValue::Uint(self.requested_epoch)),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map =
            OpenMap::from_value(decode(bytes, Purpose::CaRenew.max_decoded_payload_bytes())?)?;
        let renewal_id: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad renewal_id"))?;
        let new_ed25519_pubkey: [u8; 32] = map
            .require(2)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad new_ed25519_pubkey"))?;
        let new_enc_x25519_pub: [u8; 32] = map
            .require(3)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad new_enc_x25519_pub"))?;
        let new_pubkey_pop_sig: [u8; 64] = map
            .require(4)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        let requested_epoch = map.require(5)?.as_uint()?;
        Ok(Self {
            renewal_id,
            new_ed25519_pubkey,
            new_enc_x25519_pub,
            new_pubkey_pop_sig,
            requested_epoch,
        })
    }
}

/// CA-signed `RenewResponseV2` (closed map `1..8`, §7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewResponseV2 {
    pub cluster_id: ClusterId,
    pub node_name: NodeName,
    pub renewal_id: [u8; 16],
    pub issued_ed25519_pubkey: [u8; 32],
    pub new_cert_der: Vec<u8>,
    pub cert_epoch: CertEpochV2,
    pub issuer_epoch: IssuerEpochV2,
    pub ca_signature: [u8; 64],
}

impl RenewResponseV2 {
    fn body_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Text(self.node_name.as_str().to_owned())),
            (3, CborValue::Bytes(self.renewal_id.to_vec())),
            (4, CborValue::Bytes(self.issued_ed25519_pubkey.to_vec())),
            (5, CborValue::Bytes(self.new_cert_der.clone())),
            (6, self.cert_epoch.to_cbor_value()),
            (7, self.issuer_epoch.to_cbor_value()),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        node_name: NodeName,
        renewal_id: [u8; 16],
        issued_ed25519_pubkey: [u8; 32],
        new_cert_der: Vec<u8>,
        cert_epoch: CertEpochV2,
        issuer_epoch: IssuerEpochV2,
    ) -> Result<Self, ProtocolError> {
        let mut resp = Self {
            cluster_id,
            node_name,
            renewal_id,
            issued_ed25519_pubkey,
            new_cert_der,
            cert_epoch,
            issuer_epoch,
            ca_signature: [0u8; 64],
        };
        let body = resp.body_cbor()?;
        let mut input = Vec::with_capacity(domains::RENEW_RESP.len() + body.len());
        input.extend_from_slice(domains::RENEW_RESP);
        input.extend_from_slice(&body);
        resp.ca_signature = ca_key.sign(&input);
        Ok(resp)
    }

    pub fn verify(
        &self,
        ca_pub: &[u8; 32],
        expected_cluster: ClusterId,
    ) -> Result<(), ProtocolError> {
        if self.cluster_id != expected_cluster {
            return Err(ProtocolError::ClusterMismatch);
        }
        let body = self.body_cbor()?;
        let mut input = Vec::with_capacity(domains::RENEW_RESP.len() + body.len());
        input.extend_from_slice(domains::RENEW_RESP);
        input.extend_from_slice(&body);
        ed25519_verify_strict(ca_pub, &input, &self.ca_signature)?;
        self.cert_epoch.verify(ca_pub, expected_cluster)?;
        self.issuer_epoch.verify(ca_pub, expected_cluster)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Text(self.node_name.as_str().to_owned())),
            (3, CborValue::Bytes(self.renewal_id.to_vec())),
            (4, CborValue::Bytes(self.issued_ed25519_pubkey.to_vec())),
            (5, CborValue::Bytes(self.new_cert_der.clone())),
            (6, self.cert_epoch.to_cbor_value()),
            (7, self.issuer_epoch.to_cbor_value()),
            (8, CborValue::Bytes(self.ca_signature.to_vec())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(decode(bytes, 16_384)?)?;
        let cid: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let node = NodeName::parse(map.require(2)?.as_text()?)?;
        let renewal_id: [u8; 16] = map
            .require(3)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad renewal_id"))?;
        let issued_ed: [u8; 32] = map
            .require(4)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad issued pubkey"))?;
        let new_cert_der = map.require(5)?.as_bytes()?.to_vec();
        let cert_epoch = CertEpochV2::from_cbor_value(map.require(6)?)?;
        let issuer_epoch = IssuerEpochV2::from_cbor_value(map.require(7)?)?;
        let sig: [u8; 64] = map
            .require(8)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        Ok(Self {
            cluster_id: ClusterId(cid),
            node_name: node,
            renewal_id,
            issued_ed25519_pubkey: issued_ed,
            new_cert_der,
            cert_epoch,
            issuer_epoch,
            ca_signature: sig,
        })
    }
}

/// `RenewCommitV2` (`purpose = 7`, §7.4 — intentionally omits `old_cert_serial`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewCommitV2 {
    pub renewal_id: [u8; 16],
    pub new_cert_sha256: [u8; 32],
}

impl RenewCommitV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.renewal_id.to_vec())),
            (2, CborValue::Bytes(self.new_cert_sha256.to_vec())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = OpenMap::from_value(decode(
            bytes,
            Purpose::CaRenewCommit.max_decoded_payload_bytes(),
        )?)?;
        let renewal_id: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad renewal_id"))?;
        let new_cert_sha256: [u8; 32] = map
            .require(2)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad new_cert_sha256"))?;
        Ok(Self {
            renewal_id,
            new_cert_sha256,
        })
    }
}

/// Decrypted `CaBackupPlaintextV2` (§7.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaBackupPlaintextV2 {
    pub cluster_id: ClusterId,
    pub ca_pem: Vec<u8>,
    pub ca_key_pkcs8: Vec<u8>,
    pub issuer_epoch: IssuerEpochV2,
    pub cert_epoch: CertEpochV2,
    pub issuance_events: Vec<IssuanceEventV2>,
    pub revocation_entries: Vec<RevocationEntryV2>,
}

/// Encrypted `CaBackupV2` container (§7.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaBackupV2 {
    pub iterations: u32,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

fn ca_backup_aad(iterations: u32, salt: &[u8; 16]) -> Result<Vec<u8>, ProtocolError> {
    let arr = encode(&CborValue::Array(vec![
        CborValue::Uint(2),
        CborValue::Uint(iterations as u64),
        CborValue::Bytes(salt.to_vec()),
    ]))?;
    let mut out = Vec::with_capacity(domains::CA_BACKUP.len() + arr.len());
    out.extend_from_slice(domains::CA_BACKUP);
    out.extend_from_slice(&arr);
    Ok(out)
}

impl CaBackupV2 {
    pub fn seal(
        plain: &CaBackupPlaintextV2,
        passphrase: &str,
        iterations: u32,
    ) -> Result<Vec<u8>, ProtocolError> {
        if !(600_000..=5_000_000).contains(&iterations) {
            return Err(ProtocolError::Crypto(
                "backup iterations must be 600_000..=5_000_000",
            ));
        }
        if passphrase.chars().count() < 12 {
            return Err(ProtocolError::InvalidPayload(
                "passphrase must be at least 12 characters",
            ));
        }
        let mut rev_vals = Vec::with_capacity(plain.revocation_entries.len());
        for e in &plain.revocation_entries {
            rev_vals.push(e.to_cbor_value()?);
        }
        let mut pt_bytes = encode_map_entries(vec![
            (1, CborValue::Bytes(plain.cluster_id.0.to_vec())),
            (2, CborValue::Bytes(plain.ca_pem.clone())),
            (3, CborValue::Bytes(plain.ca_key_pkcs8.clone())),
            (4, plain.issuer_epoch.to_cbor_value()),
            (5, plain.cert_epoch.to_cbor_value()),
            (
                6,
                CborValue::Array(
                    plain
                        .issuance_events
                        .iter()
                        .map(IssuanceEventV2::to_cbor_value)
                        .collect(),
                ),
            ),
            (7, CborValue::Array(rev_vals)),
        ])?;
        let salt = random_bytes::<16>()?;
        let nonce = random_bytes::<12>()?;
        let mut key = pbkdf2_hmac_sha256(passphrase, &salt, iterations)?;
        let aad = ca_backup_aad(iterations, &salt)?;
        let sealed = aes_256_gcm_seal(&key, nonce, &aad, &pt_bytes);
        pt_bytes.zeroize();
        key.zeroize();
        let (nonce, ct) = sealed?;
        encode_map_entries(vec![
            (1, CborValue::Uint(2)),
            (2, CborValue::Uint(iterations as u64)),
            (3, CborValue::Bytes(salt.to_vec())),
            (
                4,
                CborValue::Map(vec![
                    (1, CborValue::Bytes(nonce.to_vec())),
                    (2, CborValue::Bytes(ct)),
                ]),
            ),
        ])
    }

    pub fn open(raw: &[u8], passphrase: &str) -> Result<CaBackupPlaintextV2, ProtocolError> {
        let mut outer = ClosedMap::from_value(decode(raw, 16 * 1024 * 1024)?)?;
        let ver = outer.require(1)?.as_uint()?;
        if ver != 2 {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let iter_u64 = outer.require(2)?.as_uint()?;
        if !(600_000..=5_000_000).contains(&iter_u64) {
            return Err(ProtocolError::Crypto("backup iterations out of bounds"));
        }
        let iterations = iter_u64 as u32;
        let salt: [u8; 16] = outer
            .require(3)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad salt"))?;
        let mut blob = ClosedMap::from_value(outer.require(4)?)?;
        let nonce: [u8; 12] = blob
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad nonce"))?;
        let ct = blob.require(2)?.as_bytes()?.to_vec();
        blob.finish()?;
        outer.finish()?;

        let mut key = pbkdf2_hmac_sha256(passphrase, &salt, iterations)?;
        let aad = ca_backup_aad(iterations, &salt)?;
        let pt = aes_256_gcm_open(&key, &nonce, &aad, &ct);
        key.zeroize();
        let mut pt = pt?;
        let parsed = (|| -> Result<CaBackupPlaintextV2, ProtocolError> {
            let mut m = ClosedMap::from_value(decode(&pt, 16 * 1024 * 1024)?)?;
            let cid: [u8; 16] = m
                .require(1)?
                .as_bytes()?
                .try_into()
                .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
            let ca_pem = m.require(2)?.as_bytes()?.to_vec();
            let ca_key_pkcs8 = m.require(3)?.as_bytes()?.to_vec();
            let issuer_epoch = IssuerEpochV2::from_cbor_value(m.require(4)?)?;
            let cert_epoch = CertEpochV2::from_cbor_value(m.require(5)?)?;
            let iss_arr = m.require(6)?.as_array()?.to_vec();
            let mut issuance_events = Vec::with_capacity(iss_arr.len());
            for v in iss_arr {
                issuance_events.push(IssuanceEventV2::from_cbor_value(v)?);
            }
            let rev_arr = m.require(7)?.as_array()?.to_vec();
            let mut revocation_entries = Vec::with_capacity(rev_arr.len());
            for v in rev_arr {
                revocation_entries.push(RevocationEntryV2::from_cbor_value(v)?);
            }
            m.finish()?;
            Ok(CaBackupPlaintextV2 {
                cluster_id: ClusterId(cid),
                ca_pem,
                ca_key_pkcs8,
                issuer_epoch,
                cert_epoch,
                issuance_events,
                revocation_entries,
            })
        })();
        pt.zeroize();
        parsed
    }
}
