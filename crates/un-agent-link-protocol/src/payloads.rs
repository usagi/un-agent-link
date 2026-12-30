//! Protocol v2 inner payload codecs and semantic validators (§7.4–§7.5, §8.1–§8.5).

use crate::cbor::{
    CborValue, ClosedMap, OpenMap, count_cbor_elements, decode, decode_with_budget, encode,
    encode_map_entries,
};
use crate::cert::{
    VerifiedLeafCert, parse_single_cert_pem, validate_cert_der_len, verify_ca_cert,
    verify_leaf_cert,
};
use crate::crypto::{
    Ed25519Keypair, aes_256_gcm_open, aes_256_gcm_seal, ed25519_verify_strict, pbkdf2_hmac_sha256,
    random_bytes,
};
use crate::identity::{
    ClusterId, MailboxId, NodeName, RequestId, SafeFilename, pubkey_sha256,
    reject_forbidden_control_chars,
};
use crate::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuerEpochV2, RevocationCheckpointV2,
    RevocationEntryV2,
};
use crate::{
    DeliveryMode, MAX_ARTIFACT_RAW_BYTES, MAX_CA_BACKUP_BYTES, MAX_CA_BACKUP_ELEMENTS,
    MAX_CONSULTATION_TTL_SECS, ProtocolError, Purpose, domains,
};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// `DeliverV2.kind` (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum DeliverKind {
    Ask = 1,
    Reply = 2,
    Receipt = 3,
    Extend = 4,
    Cancel = 5,
}

impl DeliverKind {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Ask),
            2 => Ok(Self::Reply),
            3 => Ok(Self::Receipt),
            4 => Ok(Self::Extend),
            5 => Ok(Self::Cancel),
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

    /// Validate `DeliverV2` fields including bounded consultation TTL relative to `envelope_issued_at`.
    pub fn validate_with_envelope(&self, envelope_issued_at: u64) -> Result<(), ProtocolError> {
        self.validate()?;
        if self.consultation_expires_at <= envelope_issued_at {
            return Err(ProtocolError::Timestamp(
                "consultation_expires_at must exceed envelope issued_at",
            ));
        }
        if self.consultation_expires_at == crate::UNTIL_CLOSED
            && matches!(
                self.kind,
                DeliverKind::Ask | DeliverKind::Receipt | DeliverKind::Cancel
            )
        {
            return Ok(());
        }
        if self.consultation_expires_at - envelope_issued_at > MAX_CONSULTATION_TTL_SECS {
            return Err(ProtocolError::Timestamp(
                "consultation_expires_at exceeds max consultation TTL",
            ));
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad transfer_id"))?;
        let request_id = RequestId::parse(map.require(3)?.as_text()?)?;
        let from_mailbox_id = MailboxId::parse(map.require(4)?.as_text()?)?;
        let to_mailbox_id = MailboxId::parse(map.require(5)?.as_text()?)?;
        let body_utf8 = map.require(6)?.into_text()?;
        let consultation_expires_at = map.require(7)?.as_uint()?;
        let from_banner = map.take(8).map(CborValue::into_text).transpose()?;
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
    pub durable_requests: bool,
    pub snapshot_generation: u64,
    pub snapshot_seq: u64,
    pub snapshot_expires_at: u64,
    pub node_description: String,
    pub tags: Vec<String>,
    pub fixed_mailboxes: Vec<MailboxId>,
    pub active_sessions: Vec<SessionClaimV2>,
    /// Optional durable addresses, never live claims. Last contact is peer-reported.
    pub standby: Vec<(MailboxId, String, u64)>,
    pub revocation_entry_count: u64,
    pub revocation_set_hash: [u8; 32],
    pub issuance_event_count: u64,
    pub issuance_set_hash: [u8; 32],
    pub issuer_epoch: Option<IssuerEpochV2>,
    pub cert_epoch: Option<CertEpochV2>,
    pub in_reply_to: Option<[u8; 16]>,
}

impl InfoSnapshotV2 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.node_description.len() > 256 {
            return Err(ProtocolError::SizeLimit(
                "node_description exceeds 256 bytes",
            ));
        }
        if self.tags.len() > 16 {
            return Err(ProtocolError::SizeLimit("too many tags"));
        }
        for t in &self.tags {
            if t.is_empty() || t.len() > 32 {
                return Err(ProtocolError::InvalidPayload("tag length must be 1..=32"));
            }
        }
        if self.fixed_mailboxes.len() > 64 {
            return Err(ProtocolError::SizeLimit("too many fixed mailboxes"));
        }
        let mut seen = std::collections::BTreeSet::new();
        if self.standby.len() > 32
            || self.standby.iter().any(|(id, b, t)| {
                !id.is_leased()
                    || !seen.insert(id.as_str())
                    || b.is_empty()
                    || b.len() > 128
                    || b.chars().any(char::is_control)
                    || *t > self.snapshot_expires_at
            })
        {
            return Err(ProtocolError::InvalidPayload("invalid standby directory"));
        }
        if self.active_sessions.len() > 64 {
            return Err(ProtocolError::SizeLimit("too many active sessions"));
        }
        for c in &self.active_sessions {
            if c.banner.len() > 128 {
                return Err(ProtocolError::SizeLimit("session banner exceeds 128 bytes"));
            }
        }
        Ok(())
    }

    /// Validate that `in_reply_to` is absent on unsolicited puts (§8.2).
    pub fn validate_for_put(&self) -> Result<(), ProtocolError> {
        self.validate()?;
        if self.in_reply_to.is_some() {
            return Err(ProtocolError::InvalidPayload(
                "in_reply_to forbidden on InfoSnapshot put",
            ));
        }
        Ok(())
    }

    /// Validate that `in_reply_to` matches the expected query nonce (§8.2).
    pub fn validate_for_reply(&self, expected_nonce: [u8; 16]) -> Result<(), ProtocolError> {
        self.validate()?;
        match self.in_reply_to {
            Some(n) if n == expected_nonce => Ok(()),
            _ => Err(ProtocolError::ReplayMismatch),
        }
    }
}

/// `InfoQueryV2` or `InfoSnapshotV2` (`purpose = 1`, §8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InfoMessageV2 {
    Query,
    Snapshot(Box<InfoSnapshotV2>),
    /// Separate public advertisement, indexed by the signed snapshot's claim order.
    SessionLabels {
        snapshot_hash: [u8; 32],
        labels: Vec<Vec<String>>,
    },
}

fn validate_label_rows(labels: &[Vec<String>]) -> Result<(), ProtocolError> {
    if labels.len() > 64
        || labels
            .iter()
            .any(|r| r.len() > 8 || r.iter().any(|t| t.is_empty() || t.len() > 48))
    {
        return Err(ProtocolError::SizeLimit("invalid session labels"));
    }
    Ok(())
}

impl InfoMessageV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Query => encode_map_entries(vec![(1, CborValue::Uint(1))]),
            Self::SessionLabels {
                snapshot_hash,
                labels,
            } => {
                validate_label_rows(labels)?;
                encode_map_entries(vec![
                    (1, CborValue::Uint(3)),
                    (2, CborValue::Bytes(snapshot_hash.to_vec())),
                    (
                        3,
                        CborValue::Array(
                            labels
                                .iter()
                                .map(|row| {
                                    CborValue::Array(
                                        row.iter().cloned().map(CborValue::Text).collect(),
                                    )
                                })
                                .collect(),
                        ),
                    ),
                ])
            }
            Self::Snapshot(s) => {
                s.validate()?;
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
                if !s.standby.is_empty() {
                    entries.push((
                        16,
                        CborValue::Array(
                            s.standby
                                .iter()
                                .map(|(m, b, t)| {
                                    CborValue::Map(vec![
                                        (1, CborValue::Text(m.as_str().into())),
                                        (2, CborValue::Text(b.clone())),
                                        (3, CborValue::Uint(*t)),
                                    ])
                                })
                                .collect(),
                        ),
                    ));
                }
                if s.durable_requests {
                    entries.push((17, CborValue::Uint(1)));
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
            3 => {
                let snapshot_hash = map
                    .require(2)?
                    .into_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("invalid snapshot digest"))?;
                let rows = map.require(3)?.into_array()?;
                if rows.len() > 64 {
                    return Err(ProtocolError::SizeLimit("too many sessions"));
                }
                let mut labels = Vec::with_capacity(rows.len());
                for row in rows {
                    let row = row.into_array()?;
                    if row.len() > 8 {
                        return Err(ProtocolError::SizeLimit("too many labels"));
                    }
                    labels.push(
                        row.into_iter()
                            .map(CborValue::into_text)
                            .collect::<Result<Vec<_>, _>>()?,
                    );
                }
                validate_label_rows(&labels)?;
                Ok(Self::SessionLabels {
                    snapshot_hash,
                    labels,
                })
            }
            2 => {
                let snapshot_generation = map.require(2)?.as_uint()?;
                let snapshot_seq = map.require(3)?.as_uint()?;
                let snapshot_expires_at = map.require(4)?.as_uint()?;
                let node_description = map.require(5)?.into_text()?;
                let tags_arr = map.require(6)?.into_array()?;
                if tags_arr.len() > 16 {
                    return Err(ProtocolError::SizeLimit("too many tags"));
                }
                let mut tags = Vec::with_capacity(tags_arr.len());
                for t in tags_arr {
                    tags.push(t.into_text()?);
                }
                let fixed_arr = map.require(7)?.into_array()?;
                if fixed_arr.len() > 64 {
                    return Err(ProtocolError::SizeLimit("too many fixed mailboxes"));
                }
                let mut fixed_mailboxes = Vec::with_capacity(fixed_arr.len());
                for m in fixed_arr {
                    fixed_mailboxes.push(MailboxId::parse(m.as_text()?)?);
                }
                let sess_arr = map.require(8)?.into_array()?;
                if sess_arr.len() > 64 {
                    return Err(ProtocolError::SizeLimit("too many active sessions"));
                }
                let mut active_sessions = Vec::with_capacity(sess_arr.len());
                for sv in sess_arr {
                    let mut cm = ClosedMap::from_value(sv)?;
                    let mailbox_id = MailboxId::parse(cm.require(1)?.as_text()?)?;
                    let banner = cm.require(2)?.into_text()?;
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
                    .into_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad rev hash"))?;
                let issuance_event_count = map.require(11)?.as_uint()?;
                let issuance_set_hash: [u8; 32] = map
                    .require(12)?
                    .into_bytes()?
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
                        v.into_bytes()?
                            .try_into()
                            .map_err(|_| ProtocolError::InvalidPayload("bad in_reply_to"))
                    })
                    .transpose()?;
                let mut standby = Vec::new();
                if let Some(rows) = map.take(16) {
                    for row in rows.into_array()? {
                        if standby.len() >= 32 {
                            return Err(ProtocolError::SizeLimit("too many standby addresses"));
                        }
                        let mut entry = OpenMap::from_value(row)?;
                        standby.push((
                            MailboxId::parse(&entry.require(1)?.into_text()?)?,
                            entry.require(2)?.into_text()?,
                            entry.require(3)?.as_uint()?,
                        ));
                    }
                }
                let snap = InfoSnapshotV2 {
                    durable_requests: map.take(17).is_some_and(|v| v == CborValue::Uint(1)),
                    standby,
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
                };
                snap.validate()?;
                Ok(Self::Snapshot(Box::new(snap)))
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

/// Validated sync bundle separating page integrity from individually valid CA-signed records (§8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSyncBundle {
    pub valid_rev_entries: Vec<RevocationEntryV2>,
    pub valid_iss_events: Vec<IssuanceEventV2>,
    pub valid_issuer_epoch: Option<IssuerEpochV2>,
    pub valid_cert_epoch: Option<CertEpochV2>,
    pub valid_checkpoint: Option<RevocationCheckpointV2>,
    pub rev_has_more: bool,
    pub iss_has_more: bool,
    pub last_rev_digest: Option<[u8; 32]>,
    pub last_iss_digest: Option<[u8; 32]>,
    pub page_error: Option<ProtocolError>,
}

impl StateSyncBundleV2 {
    /// Validate reply nonce, page bounds, strict ascending digest order, and CA signatures.
    ///
    /// Per §8.3, valid CA-signed entries are retained even when a bundle has a partial error.
    pub fn validate_against_request(
        &self,
        req: &StateSyncReqV2,
        expected_nonce: [u8; 16],
        ca_pub: &[u8; 32],
        expected_cluster: ClusterId,
    ) -> Result<ValidatedSyncBundle, ProtocolError> {
        if self.in_reply_to != expected_nonce {
            return Err(ProtocolError::ReplayMismatch);
        }
        let mut page_error: Option<ProtocolError> = None;

        if self.rev_entries.len() as u64 > req.rev_max_entries {
            page_error.get_or_insert(ProtocolError::SizeLimit(
                "revocation page exceeded requested limit",
            ));
        }
        if self.rev_has_more && self.rev_entries.is_empty() {
            page_error.get_or_insert(ProtocolError::InvalidPayload(
                "revocation page claimed has_more with zero entries",
            ));
        }
        let mut valid_rev_entries = Vec::new();
        let mut prev_rev = req.rev_after_digest;
        for entry in &self.rev_entries {
            if entry.verify(ca_pub, expected_cluster).is_ok() {
                valid_rev_entries.push(entry.clone());
            } else {
                page_error.get_or_insert(ProtocolError::InvalidSignature);
                continue;
            }
            let d = entry.entry_digest()?;
            if let Some(prev) = prev_rev
                && d <= prev
            {
                page_error.get_or_insert(ProtocolError::InvalidPayload(
                    "revocation digests not strictly ascending past cursor",
                ));
            }
            prev_rev = Some(prev_rev.map_or(d, |p| p.max(d)));
        }

        if self.iss_events.len() as u64 > req.iss_max_entries {
            page_error.get_or_insert(ProtocolError::SizeLimit(
                "issuance page exceeded requested limit",
            ));
        }
        if self.iss_has_more && self.iss_events.is_empty() {
            page_error.get_or_insert(ProtocolError::InvalidPayload(
                "issuance page claimed has_more with zero entries",
            ));
        }
        let mut valid_iss_events = Vec::new();
        let mut prev_iss = req.iss_after_digest;
        for ev in &self.iss_events {
            if ev.verify(ca_pub, expected_cluster).is_ok() {
                valid_iss_events.push(ev.clone());
            } else {
                page_error.get_or_insert(ProtocolError::InvalidSignature);
                continue;
            }
            let d = ev.entry_digest()?;
            if let Some(prev) = prev_iss
                && d <= prev
            {
                page_error.get_or_insert(ProtocolError::InvalidPayload(
                    "issuance digests not strictly ascending past cursor",
                ));
            }
            prev_iss = Some(prev_iss.map_or(d, |p| p.max(d)));
        }

        let valid_issuer_epoch = match &self.issuer_epoch {
            Some(ie) if ie.verify(ca_pub, expected_cluster).is_ok() => Some(ie.clone()),
            Some(_) => {
                page_error.get_or_insert(ProtocolError::InvalidSignature);
                None
            }
            None => None,
        };
        let valid_cert_epoch = match &self.cert_epoch {
            Some(ce) if ce.verify(ca_pub, expected_cluster).is_ok() => Some(ce.clone()),
            Some(_) => {
                page_error.get_or_insert(ProtocolError::InvalidSignature);
                None
            }
            None => None,
        };
        let valid_checkpoint = match &self.revocation_checkpoint {
            Some(cp) if cp.verify(ca_pub, expected_cluster).is_ok() => Some(cp.clone()),
            Some(_) => {
                page_error.get_or_insert(ProtocolError::InvalidSignature);
                None
            }
            None => None,
        };

        Ok(ValidatedSyncBundle {
            last_rev_digest: if valid_rev_entries.is_empty() {
                req.rev_after_digest
            } else {
                prev_rev
            },
            last_iss_digest: if valid_iss_events.is_empty() {
                req.iss_after_digest
            } else {
                prev_iss
            },
            valid_rev_entries,
            valid_iss_events,
            valid_issuer_epoch,
            valid_cert_epoch,
            valid_checkpoint,
            rev_has_more: self.rev_has_more,
            iss_has_more: self.iss_has_more,
            page_error,
        })
    }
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
                    .into_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad rev hash"))?;
                let iss_after = opt_digest32(map.require(5)?.as_bytes()?)?;
                let iss_max_entries = map.require(6)?.as_uint()?;
                let req_iss_hash: [u8; 32] = map
                    .require(7)?
                    .into_bytes()?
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
                    .into_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad in_reply_to"))?;
                let rev_total = map.require(3)?.as_uint()?;
                let rev_set_hash: [u8; 32] = map
                    .require(4)?
                    .into_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad rev hash"))?;
                let rev_has_more = map.require(5)?.as_bool()?;
                let rev_arr = map.require(6)?.into_array()?;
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
                    .into_bytes()?
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad iss hash"))?;
                let iss_has_more = map.require(9)?.as_bool()?;
                let iss_arr = map.require(10)?.into_array()?;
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
        let message = map.require(4)?.into_text()?;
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad artifact sha256"))?;
        let content = map.require(4)?.into_bytes()?;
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

/// Closed `ArtifactAckDetailV2` (§8.5) enforcing `SafeFilename` on both encode and decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactAckDetailV2 {
    pub relative_name: SafeFilename,
    pub sha256: [u8; 32],
}

impl ArtifactAckDetailV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Text(self.relative_name.as_str().to_owned())),
            (2, CborValue::Bytes(self.sha256.to_vec())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(decode(bytes, 512)?)?;
        let relative_name = SafeFilename::parse(map.require(1)?.as_text()?)?;
        let sha: [u8; 32] = map
            .require(2)?
            .into_bytes()?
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad renewal_id"))?;
        let new_ed25519_pubkey: [u8; 32] = map
            .require(2)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad new_ed25519_pubkey"))?;
        let new_enc_x25519_pub: [u8; 32] = map
            .require(3)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad new_enc_x25519_pub"))?;
        let new_pubkey_pop_sig: [u8; 64] = map
            .require(4)?
            .into_bytes()?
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
        validate_cert_der_len(&new_cert_der)?;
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

    /// Verify CA signatures on the response envelope and embedded epoch objects only.
    pub fn verify_ca_signatures(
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

    /// Full semantic verification of a `RenewResponseV2` against the pending request and predecessor leaf (§7.4).
    pub fn verify_for_request(
        &self,
        request: &RenewRequestV2,
        old_leaf: &VerifiedLeafCert,
        ca_cert_der: &[u8],
        expected_cluster: ClusterId,
        now_unix: u64,
    ) -> Result<VerifiedLeafCert, ProtocolError> {
        let ca_pub = verify_ca_cert(ca_cert_der, now_unix)?;
        self.verify_ca_signatures(&ca_pub, expected_cluster)?;
        if self.node_name != old_leaf.node_name {
            return Err(ProtocolError::TargetMismatch);
        }
        if self.renewal_id != request.renewal_id {
            return Err(ProtocolError::IdConflict("renewal_id mismatch"));
        }
        if self.issued_ed25519_pubkey != request.new_ed25519_pubkey {
            return Err(ProtocolError::Certificate(
                "issued_ed25519_pubkey does not match request",
            ));
        }
        let new_leaf = verify_leaf_cert(
            ca_cert_der,
            &self.new_cert_der,
            &old_leaf.node_name,
            now_unix,
        )?;
        if new_leaf.ed25519_pub != request.new_ed25519_pubkey {
            return Err(ProtocolError::Certificate(
                "new leaf ed25519 pubkey mismatch",
            ));
        }
        if new_leaf.ext.enc_x25519_pub != request.new_enc_x25519_pub {
            return Err(ProtocolError::Certificate(
                "new leaf x25519 pubkey mismatch",
            ));
        }
        if new_leaf.ext.initial_pubkey_sha256 != old_leaf.ext.initial_pubkey_sha256 {
            return Err(ProtocolError::Certificate(
                "renewal changed initial_pubkey_sha256 lineage",
            ));
        }
        let expected_seq = old_leaf
            .ext
            .cert_seq
            .checked_add(1)
            .ok_or(ProtocolError::Certificate("cert_seq overflow"))?;
        if new_leaf.ext.cert_seq != expected_seq {
            return Err(ProtocolError::Certificate(
                "renewal cert_seq must equal old cert_seq + 1",
            ));
        }
        if new_leaf.serial == old_leaf.serial {
            return Err(ProtocolError::Certificate(
                "renewal must issue a new certificate serial",
            ));
        }
        Ok(new_leaf)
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let node = NodeName::parse(map.require(2)?.as_text()?)?;
        let renewal_id: [u8; 16] = map
            .require(3)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad renewal_id"))?;
        let issued_ed: [u8; 32] = map
            .require(4)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad issued pubkey"))?;
        let new_cert_der = map.require(5)?.into_bytes()?;
        validate_cert_der_len(&new_cert_der)?;
        let cert_epoch = CertEpochV2::from_cbor_value(map.require(6)?)?;
        let issuer_epoch = IssuerEpochV2::from_cbor_value(map.require(7)?)?;
        let sig: [u8; 64] = map
            .require(8)?
            .into_bytes()?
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad renewal_id"))?;
        let new_cert_sha256: [u8; 32] = map
            .require(2)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad new_cert_sha256"))?;
        Ok(Self {
            renewal_id,
            new_cert_sha256,
        })
    }
}

/// Decrypted `CaBackupPlaintextV2` (§7.5). Secret key is zeroized on drop and redacted in `Debug`.
#[derive(PartialEq, Eq)]
pub struct CaBackupPlaintextV2 {
    pub cluster_id: ClusterId,
    pub ca_pem: Vec<u8>,
    pub ca_key_pkcs8: Vec<u8>,
    pub issuer_epoch: IssuerEpochV2,
    pub cert_epoch: CertEpochV2,
    pub issuance_events: Vec<IssuanceEventV2>,
    pub revocation_entries: Vec<RevocationEntryV2>,
}

impl Drop for CaBackupPlaintextV2 {
    fn drop(&mut self) {
        self.ca_key_pkcs8.zeroize();
    }
}

impl fmt::Debug for CaBackupPlaintextV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaBackupPlaintextV2")
            .field("cluster_id", &self.cluster_id)
            .field("ca_pem_len", &self.ca_pem.len())
            .field("ca_key_pkcs8", &"[REDACTED]")
            .field("issuer_epoch", &self.issuer_epoch.issuer_epoch)
            .field("cert_epoch", &self.cert_epoch.cert_epoch)
            .field("issuance_events", &self.issuance_events.len())
            .field("revocation_entries", &self.revocation_entries.len())
            .finish()
    }
}

/// Unverified backup returned by `CaBackupV2::open`; call `verify()` before restoring.
pub struct UnverifiedCaBackup {
    plain: CaBackupPlaintextV2,
}

/// Verified CA backup that enforces `DaemonTrustState::RestoredHold` on restore (§7.5).
pub struct RestoredCaBackup {
    pub plain: CaBackupPlaintextV2,
    pub ca_cert_der: Vec<u8>,
    pub ca_pubkey: [u8; 32],
    initial_trust_state: DaemonTrustState,
}

impl RestoredCaBackup {
    pub const fn initial_trust_state(&self) -> DaemonTrustState {
        self.initial_trust_state
    }
}

impl UnverifiedCaBackup {
    /// Verify CA PEM/key match, cluster IDs, epochs, and every issuance/revocation signature.
    pub fn verify(self, now_unix: u64) -> Result<RestoredCaBackup, ProtocolError> {
        let ca_cert_der = parse_single_cert_pem(&self.plain.ca_pem)?;
        let ca_pub = verify_ca_cert(&ca_cert_der, now_unix)?;
        let ca_key = Ed25519Keypair::from_pkcs8_der(&self.plain.ca_key_pkcs8)?;
        if pubkey_sha256(&ca_key.public_bytes()) != pubkey_sha256(&ca_pub) {
            return Err(ProtocolError::Certificate(
                "backup ca_key_pkcs8 does not match ca_pem",
            ));
        }
        self.plain
            .issuer_epoch
            .verify(&ca_pub, self.plain.cluster_id)?;
        self.plain
            .cert_epoch
            .verify(&ca_pub, self.plain.cluster_id)?;
        for ev in &self.plain.issuance_events {
            ev.verify(&ca_pub, self.plain.cluster_id)?;
        }
        for rev in &self.plain.revocation_entries {
            rev.verify(&ca_pub, self.plain.cluster_id)?;
        }
        Ok(RestoredCaBackup {
            plain: self.plain,
            ca_cert_der,
            ca_pubkey: ca_pub,
            initial_trust_state: DaemonTrustState::RestoredHold,
        })
    }
}

/// Encrypted `CaBackupV2` container (§7.5, `BackupEncryptedBlobV2` up to 16 MiB).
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
        if plain.ca_pem.is_empty() || plain.ca_pem.len() > 2048 {
            return Err(ProtocolError::SizeLimit(
                "backup ca_pem must be 1..=2048 bytes",
            ));
        }
        if plain.ca_key_pkcs8.is_empty() || plain.ca_key_pkcs8.len() > 2048 {
            return Err(ProtocolError::SizeLimit(
                "backup ca_key_pkcs8 must be 1..=2048 bytes",
            ));
        }
        let mut rev_vals = Vec::with_capacity(plain.revocation_entries.len());
        for e in &plain.revocation_entries {
            rev_vals.push(e.to_cbor_value()?);
        }
        let tree = CborValue::Map(vec![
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
        ]);
        if count_cbor_elements(&tree) > MAX_CA_BACKUP_ELEMENTS {
            return Err(ProtocolError::SizeLimit(
                "backup plaintext exceeds element budget",
            ));
        }
        let pt_bytes = Zeroizing::new(encode(&tree)?);
        if pt_bytes.len().saturating_add(16) > MAX_CA_BACKUP_BYTES {
            return Err(ProtocolError::SizeLimit(
                "backup ciphertext exceeds 16 MiB limit",
            ));
        }
        let salt = random_bytes::<16>()?;
        let nonce = random_bytes::<12>()?;
        let key = Zeroizing::new(pbkdf2_hmac_sha256(passphrase, &salt, iterations)?);
        let aad = ca_backup_aad(iterations, &salt)?;
        let (nonce, ct) = aes_256_gcm_seal(&key, nonce, &aad, &pt_bytes)?;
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

    /// Decrypt and structurally decode a `CaBackupV2` container.
    /// Call `UnverifiedCaBackup::verify()` to validate signatures and obtain a `RestoredHold` backup.
    pub fn open(raw: &[u8], passphrase: &str) -> Result<UnverifiedCaBackup, ProtocolError> {
        let mut outer = ClosedMap::from_value(decode(raw, MAX_CA_BACKUP_BYTES + 1024)?)?;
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad salt"))?;
        let mut blob = ClosedMap::from_value(outer.require(4)?)?;
        let nonce: [u8; 12] = blob
            .require(1)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad nonce"))?;
        let ct = blob.require(2)?.into_bytes()?;
        blob.finish()?;
        outer.finish()?;
        if !(16..=MAX_CA_BACKUP_BYTES).contains(&ct.len()) {
            return Err(ProtocolError::SizeLimit(
                "backup ciphertext size out of bounds",
            ));
        }

        let key = Zeroizing::new(pbkdf2_hmac_sha256(passphrase, &salt, iterations)?);
        let aad = ca_backup_aad(iterations, &salt)?;
        let pt = Zeroizing::new(aes_256_gcm_open(&key, &nonce, &aad, &ct)?);
        let mut m = ClosedMap::from_value(decode_with_budget(
            &pt,
            MAX_CA_BACKUP_BYTES,
            MAX_CA_BACKUP_ELEMENTS,
        )?)?;
        let cid: [u8; 16] = m
            .require(1)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let ca_pem = m.require(2)?.into_bytes()?;
        let ca_key_pkcs8 = Zeroizing::new(m.require(3)?.into_bytes()?);
        if ca_pem.is_empty() || ca_pem.len() > 2048 {
            return Err(ProtocolError::SizeLimit(
                "backup ca_pem must be 1..=2048 bytes",
            ));
        }
        if ca_key_pkcs8.is_empty() || ca_key_pkcs8.len() > 2048 {
            return Err(ProtocolError::SizeLimit(
                "backup ca_key_pkcs8 must be 1..=2048 bytes",
            ));
        }
        let issuer_epoch = IssuerEpochV2::from_cbor_value(m.require(4)?)?;
        let cert_epoch = CertEpochV2::from_cbor_value(m.require(5)?)?;
        let iss_arr = m.require(6)?.into_array()?;
        let mut issuance_events = Vec::with_capacity(iss_arr.len());
        for v in iss_arr {
            issuance_events.push(IssuanceEventV2::from_cbor_value(v)?);
        }
        let rev_arr = m.require(7)?.into_array()?;
        let mut revocation_entries = Vec::with_capacity(rev_arr.len());
        for v in rev_arr {
            revocation_entries.push(RevocationEntryV2::from_cbor_value(v)?);
        }
        m.finish()?;
        Ok(UnverifiedCaBackup {
            plain: CaBackupPlaintextV2 {
                cluster_id: ClusterId(cid),
                ca_pem,
                ca_key_pkcs8: ca_key_pkcs8.to_vec(),
                issuer_epoch,
                cert_epoch,
                issuance_events,
                revocation_entries,
            },
        })
    }
}
