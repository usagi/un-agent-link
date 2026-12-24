//! Multi-admin failover (`IssuerEpochV2`, `IssuanceEventV2`, `CertEpochV2`) and
//! G-Set CRDT revocation store (`RevocationEntryV2`, `RevocationCheckpointV2`) (§6.3–§6.4).

use crate::cbor::{CborValue, ClosedMap, decode, encode_map_entries};
use crate::crypto::{Ed25519Keypair, ed25519_verify_strict, sha256};
use crate::identity::{CertSerial, ClusterId, NodeName, reject_forbidden_control_chars};
use crate::{ProtocolError, REVOCATION_CERT_PRUNE_GRACE_SECS, domains};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ENTRY_CBOR: usize = 1024;

/// Daemon trust state machine (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonTrustState {
    Healthy,
    BootstrapSyncRequired,
    RecoverySyncOnly,
    RestoredHold,
}

/// Revocation scope (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum RevocationScope {
    Node = 1,
    Pubkey = 2,
    Certificate = 3,
}

impl RevocationScope {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Node),
            2 => Ok(Self::Pubkey),
            3 => Ok(Self::Certificate),
            _ => Err(ProtocolError::InvalidPayload("unknown revocation scope")),
        }
    }
}

/// Issuance event kind (§6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum IssuanceKind {
    Enroll = 1,
    Renew = 2,
    Reissue = 3,
}

impl IssuanceKind {
    pub fn from_u64(v: u64) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Enroll),
            2 => Ok(Self::Renew),
            3 => Ok(Self::Reissue),
            _ => Err(ProtocolError::InvalidPayload("unknown issuance kind")),
        }
    }
}

/// Canonical `set_hash = SHA-256(b"UAL-v2-set-hash\0" || sorted_unique_digests)` (§6.4).
pub fn compute_set_hash(digests: impl IntoIterator<Item = [u8; 32]>) -> [u8; 32] {
    let mut set = BTreeSet::new();
    for d in digests {
        set.insert(d);
    }
    let mut buf = Vec::with_capacity(domains::SET_HASH.len() + set.len() * 32);
    buf.extend_from_slice(domains::SET_HASH);
    for d in set {
        buf.extend_from_slice(&d);
    }
    sha256(&buf)
}

/// Individually CA-signed `RevocationEntryV2` (closed map `1..10`, §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEntryV2 {
    pub cluster_id: ClusterId,
    pub scope: RevocationScope,
    pub target_node: NodeName,
    pub pubkey_sha256: Option<[u8; 32]>,
    pub cert_serial: Option<CertSerial>,
    pub revoked_by_admin: NodeName,
    pub revoked_at: u64,
    pub reason: String,
    pub cert_not_after: u64,
    pub ca_signature: [u8; 64],
}

impl RevocationEntryV2 {
    fn body_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        let pk_bytes = match (self.scope, self.pubkey_sha256) {
            (RevocationScope::Pubkey, Some(h)) => h.to_vec(),
            (RevocationScope::Pubkey, None) => {
                return Err(ProtocolError::InvalidPayload(
                    "pubkey scope requires pubkey_sha256",
                ));
            }
            (_, None) => Vec::new(),
            (_, Some(_)) => {
                return Err(ProtocolError::InvalidPayload(
                    "unexpected pubkey_sha256 for scope",
                ));
            }
        };
        let serial_bytes = match (self.scope, self.cert_serial) {
            (RevocationScope::Certificate, Some(s)) => s.0.to_vec(),
            (RevocationScope::Certificate, None) => {
                return Err(ProtocolError::InvalidPayload(
                    "certificate scope requires cert_serial",
                ));
            }
            (_, None) => Vec::new(),
            (_, Some(_)) => {
                return Err(ProtocolError::InvalidPayload(
                    "unexpected cert_serial for scope",
                ));
            }
        };
        if self.scope == RevocationScope::Certificate && self.cert_not_after == 0 {
            return Err(ProtocolError::InvalidPayload(
                "certificate scope requires cert_not_after > 0",
            ));
        }
        if self.scope != RevocationScope::Certificate && self.cert_not_after != 0 {
            return Err(ProtocolError::InvalidPayload(
                "cert_not_after must be 0 unless scope == certificate",
            ));
        }
        if self.reason.len() > 128 {
            return Err(ProtocolError::InvalidPayload(
                "revocation reason exceeds 128 bytes",
            ));
        }
        reject_forbidden_control_chars(&self.reason)?;
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.scope as u64)),
            (3, CborValue::Text(self.target_node.as_str().to_owned())),
            (4, CborValue::Bytes(pk_bytes)),
            (5, CborValue::Bytes(serial_bytes)),
            (
                6,
                CborValue::Text(self.revoked_by_admin.as_str().to_owned()),
            ),
            (7, CborValue::Uint(self.revoked_at)),
            (8, CborValue::Text(self.reason.clone())),
            (9, CborValue::Uint(self.cert_not_after)),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        scope: RevocationScope,
        target_node: NodeName,
        pubkey_sha256: Option<[u8; 32]>,
        cert_serial: Option<CertSerial>,
        revoked_by_admin: NodeName,
        revoked_at: u64,
        reason: String,
        cert_not_after: u64,
    ) -> Result<Self, ProtocolError> {
        let mut entry = Self {
            cluster_id,
            scope,
            target_node,
            pubkey_sha256,
            cert_serial,
            revoked_by_admin,
            revoked_at,
            reason,
            cert_not_after,
            ca_signature: [0u8; 64],
        };
        let body = entry.body_cbor()?;
        let mut input = Vec::with_capacity(domains::REVOCATION_ENTRY.len() + body.len());
        input.extend_from_slice(domains::REVOCATION_ENTRY);
        input.extend_from_slice(&body);
        entry.ca_signature = ca_key.sign(&input);
        Ok(entry)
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
        let mut input = Vec::with_capacity(domains::REVOCATION_ENTRY.len() + body.len());
        input.extend_from_slice(domains::REVOCATION_ENTRY);
        input.extend_from_slice(&body);
        ed25519_verify_strict(ca_pub, &input, &self.ca_signature)
    }

    pub fn to_cbor_value(&self) -> Result<CborValue, ProtocolError> {
        let pk_bytes = self.pubkey_sha256.map(|h| h.to_vec()).unwrap_or_default();
        let serial_bytes = self.cert_serial.map(|s| s.0.to_vec()).unwrap_or_default();
        Ok(CborValue::Map(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.scope as u64)),
            (3, CborValue::Text(self.target_node.as_str().to_owned())),
            (4, CborValue::Bytes(pk_bytes)),
            (5, CborValue::Bytes(serial_bytes)),
            (
                6,
                CborValue::Text(self.revoked_by_admin.as_str().to_owned()),
            ),
            (7, CborValue::Uint(self.revoked_at)),
            (8, CborValue::Text(self.reason.clone())),
            (9, CborValue::Uint(self.cert_not_after)),
            (10, CborValue::Bytes(self.ca_signature.to_vec())),
        ]))
    }

    pub fn from_cbor_value(val: CborValue) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(val)?;
        let cluster_id: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let scope = RevocationScope::from_u64(map.require(2)?.as_uint()?)?;
        let target_node = NodeName::parse(map.require(3)?.as_text()?)?;
        let pk_raw = map.require(4)?.as_bytes()?.to_vec();
        let serial_raw = map.require(5)?.as_bytes()?.to_vec();
        let revoked_by_admin = NodeName::parse(map.require(6)?.as_text()?)?;
        let revoked_at = map.require(7)?.as_uint()?;
        let reason = map.require(8)?.as_text()?.to_owned();
        let cert_not_after = map.require(9)?.as_uint()?;
        let ca_signature: [u8; 64] = map
            .require(10)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;

        let pubkey_sha256 = if pk_raw.is_empty() {
            None
        } else {
            Some(
                pk_raw
                    .try_into()
                    .map_err(|_| ProtocolError::InvalidPayload("bad pubkey_sha256"))?,
            )
        };
        let cert_serial = if serial_raw.is_empty() {
            None
        } else {
            let b: [u8; 16] = serial_raw
                .try_into()
                .map_err(|_| ProtocolError::InvalidPayload("bad cert_serial"))?;
            Some(CertSerial::from_bytes(b)?)
        };
        let entry = Self {
            cluster_id: ClusterId(cluster_id),
            scope,
            target_node,
            pubkey_sha256,
            cert_serial,
            revoked_by_admin,
            revoked_at,
            reason,
            cert_not_after,
            ca_signature,
        };
        let _ = entry.body_cbor()?;
        Ok(entry)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::cbor::encode(&self.to_cbor_value()?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        Self::from_cbor_value(decode(bytes, MAX_ENTRY_CBOR)?)
    }

    pub fn entry_digest(&self) -> Result<[u8; 32], ProtocolError> {
        Ok(sha256(&self.encode()?))
    }

    pub fn is_prunable(&self, now_unix: u64) -> bool {
        self.scope == RevocationScope::Certificate
            && now_unix
                > self
                    .cert_not_after
                    .saturating_add(REVOCATION_CERT_PRUNE_GRACE_SECS)
    }

    pub fn matches(&self, node: &NodeName, pubkey_sha256: &[u8; 32], serial: CertSerial) -> bool {
        match self.scope {
            RevocationScope::Node => &self.target_node == node,
            RevocationScope::Pubkey => self.pubkey_sha256.as_ref() == Some(pubkey_sha256),
            RevocationScope::Certificate => self.cert_serial == Some(serial),
        }
    }
}

/// CA-signed `RevocationCheckpointV2` (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationCheckpointV2 {
    pub cluster_id: ClusterId,
    pub entry_count: u64,
    pub revocation_set_hash: [u8; 32],
    pub issued_at: u64,
    pub ca_signature: [u8; 64],
}

impl RevocationCheckpointV2 {
    fn body_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.entry_count)),
            (3, CborValue::Bytes(self.revocation_set_hash.to_vec())),
            (4, CborValue::Uint(self.issued_at)),
        ])
    }

    pub fn sign(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        entry_count: u64,
        revocation_set_hash: [u8; 32],
        issued_at: u64,
    ) -> Result<Self, ProtocolError> {
        let mut cp = Self {
            cluster_id,
            entry_count,
            revocation_set_hash,
            issued_at,
            ca_signature: [0u8; 64],
        };
        let body = cp.body_cbor()?;
        let mut input = Vec::with_capacity(domains::REVOCATION_CHECKPOINT.len() + body.len());
        input.extend_from_slice(domains::REVOCATION_CHECKPOINT);
        input.extend_from_slice(&body);
        cp.ca_signature = ca_key.sign(&input);
        Ok(cp)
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
        let mut input = Vec::with_capacity(domains::REVOCATION_CHECKPOINT.len() + body.len());
        input.extend_from_slice(domains::REVOCATION_CHECKPOINT);
        input.extend_from_slice(&body);
        ed25519_verify_strict(ca_pub, &input, &self.ca_signature)
    }

    pub fn to_cbor_value(&self) -> CborValue {
        CborValue::Map(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.entry_count)),
            (3, CborValue::Bytes(self.revocation_set_hash.to_vec())),
            (4, CborValue::Uint(self.issued_at)),
            (5, CborValue::Bytes(self.ca_signature.to_vec())),
        ])
    }

    pub fn from_cbor_value(val: CborValue) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(val)?;
        let cluster_id: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let entry_count = map.require(2)?.as_uint()?;
        let hash: [u8; 32] = map
            .require(3)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad set hash"))?;
        let issued_at = map.require(4)?.as_uint()?;
        let sig: [u8; 64] = map
            .require(5)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        Ok(Self {
            cluster_id: ClusterId(cluster_id),
            entry_count,
            revocation_set_hash: hash,
            issued_at,
            ca_signature: sig,
        })
    }
}

/// G-Set CRDT store of verified `RevocationEntryV2` records (§6.4).
#[derive(Debug, Default, Clone)]
pub struct RevocationSet {
    entries: BTreeMap<[u8; 32], RevocationEntryV2>,
}

impl RevocationSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_verified(
        &mut self,
        entry: RevocationEntryV2,
        ca_pub: &[u8; 32],
        cluster_id: ClusterId,
    ) -> Result<bool, ProtocolError> {
        entry.verify(ca_pub, cluster_id)?;
        let digest = entry.entry_digest()?;
        Ok(self.entries.insert(digest, entry).is_none())
    }

    pub fn prune(&mut self, now_unix: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| !e.is_prunable(now_unix));
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn set_hash(&self) -> [u8; 32] {
        compute_set_hash(self.entries.keys().copied())
    }

    pub fn is_revoked(
        &self,
        node: &NodeName,
        pubkey_sha256: &[u8; 32],
        serial: CertSerial,
        now_unix: u64,
    ) -> bool {
        self.entries
            .values()
            .filter(|e| !e.is_prunable(now_unix))
            .any(|e| e.matches(node, pubkey_sha256, serial))
    }

    /// Digest keyset pagination: returns `(page, has_more)` strictly after `after_digest`.
    pub fn page_after(
        &self,
        after_digest: Option<[u8; 32]>,
        max_entries: usize,
    ) -> (Vec<RevocationEntryV2>, bool) {
        if max_entries == 0 {
            return (Vec::new(), false);
        }
        let mut page = Vec::new();
        let mut has_more = false;
        for (digest, entry) in &self.entries {
            if let Some(after) = after_digest
                && *digest <= after
            {
                continue;
            }
            if page.len() < max_entries {
                page.push(entry.clone());
            } else {
                has_more = true;
                break;
            }
        }
        (page, has_more)
    }
}

/// CA-signed `IssuerEpochV2` (§6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerEpochV2 {
    pub cluster_id: ClusterId,
    pub issuer_epoch: u64,
    pub active_issuer_node: NodeName,
    pub issued_at: u64,
    pub ca_signature: [u8; 64],
}

impl IssuerEpochV2 {
    fn body_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.issuer_epoch)),
            (
                3,
                CborValue::Text(self.active_issuer_node.as_str().to_owned()),
            ),
            (4, CborValue::Uint(self.issued_at)),
        ])
    }

    pub fn sign(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        issuer_epoch: u64,
        active_issuer_node: NodeName,
        issued_at: u64,
    ) -> Result<Self, ProtocolError> {
        let mut e = Self {
            cluster_id,
            issuer_epoch,
            active_issuer_node,
            issued_at,
            ca_signature: [0u8; 64],
        };
        let body = e.body_cbor()?;
        let mut input = Vec::with_capacity(domains::ISSUER_EPOCH.len() + body.len());
        input.extend_from_slice(domains::ISSUER_EPOCH);
        input.extend_from_slice(&body);
        e.ca_signature = ca_key.sign(&input);
        Ok(e)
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
        let mut input = Vec::with_capacity(domains::ISSUER_EPOCH.len() + body.len());
        input.extend_from_slice(domains::ISSUER_EPOCH);
        input.extend_from_slice(&body);
        ed25519_verify_strict(ca_pub, &input, &self.ca_signature)
    }

    pub fn to_cbor_value(&self) -> CborValue {
        CborValue::Map(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.issuer_epoch)),
            (
                3,
                CborValue::Text(self.active_issuer_node.as_str().to_owned()),
            ),
            (4, CborValue::Uint(self.issued_at)),
            (5, CborValue::Bytes(self.ca_signature.to_vec())),
        ])
    }

    pub fn from_cbor_value(val: CborValue) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(val)?;
        let cid: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let epoch = map.require(2)?.as_uint()?;
        let node = NodeName::parse(map.require(3)?.as_text()?)?;
        let issued_at = map.require(4)?.as_uint()?;
        let sig: [u8; 64] = map
            .require(5)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        Ok(Self {
            cluster_id: ClusterId(cid),
            issuer_epoch: epoch,
            active_issuer_node: node,
            issued_at,
            ca_signature: sig,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::cbor::encode(&self.to_cbor_value())
    }

    /// Deterministic total-order rank key `(issuer_epoch, SHA-256(canonical_cbor))` (§6.3).
    pub fn rank_key(&self) -> Result<(u64, [u8; 32]), ProtocolError> {
        Ok((self.issuer_epoch, sha256(&self.encode()?)))
    }

    /// Returns true if two `IssuerEpochV2` objects share the same epoch with different admins.
    pub fn conflicts_with(&self, other: &Self) -> bool {
        self.issuer_epoch == other.issuer_epoch
            && self.active_issuer_node != other.active_issuer_node
    }
}

/// CA-signed `IssuanceEventV2` (§6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuanceEventV2 {
    pub cluster_id: ClusterId,
    pub node_name: NodeName,
    pub initial_pubkey_sha256: [u8; 32],
    pub current_pubkey_sha256: [u8; 32],
    pub cert_serial: CertSerial,
    pub cert_seq: u64,
    pub event_kind: IssuanceKind,
    pub not_after: u64,
    pub issued_by_admin: NodeName,
    pub issuer_epoch: u64,
    pub issued_at: u64,
    pub ca_signature: [u8; 64],
}

impl IssuanceEventV2 {
    fn body_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Text(self.node_name.as_str().to_owned())),
            (3, CborValue::Bytes(self.initial_pubkey_sha256.to_vec())),
            (4, CborValue::Bytes(self.current_pubkey_sha256.to_vec())),
            (5, CborValue::Bytes(self.cert_serial.0.to_vec())),
            (6, CborValue::Uint(self.cert_seq)),
            (7, CborValue::Uint(self.event_kind as u64)),
            (8, CborValue::Uint(self.not_after)),
            (9, CborValue::Text(self.issued_by_admin.as_str().to_owned())),
            (10, CborValue::Uint(self.issuer_epoch)),
            (11, CborValue::Uint(self.issued_at)),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        node_name: NodeName,
        initial_pubkey_sha256: [u8; 32],
        current_pubkey_sha256: [u8; 32],
        cert_serial: CertSerial,
        cert_seq: u64,
        event_kind: IssuanceKind,
        not_after: u64,
        issued_by_admin: NodeName,
        issuer_epoch: u64,
        issued_at: u64,
    ) -> Result<Self, ProtocolError> {
        let mut ev = Self {
            cluster_id,
            node_name,
            initial_pubkey_sha256,
            current_pubkey_sha256,
            cert_serial,
            cert_seq,
            event_kind,
            not_after,
            issued_by_admin,
            issuer_epoch,
            issued_at,
            ca_signature: [0u8; 64],
        };
        let body = ev.body_cbor()?;
        let mut input = Vec::with_capacity(domains::ISSUANCE_EVENT.len() + body.len());
        input.extend_from_slice(domains::ISSUANCE_EVENT);
        input.extend_from_slice(&body);
        ev.ca_signature = ca_key.sign(&input);
        Ok(ev)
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
        let mut input = Vec::with_capacity(domains::ISSUANCE_EVENT.len() + body.len());
        input.extend_from_slice(domains::ISSUANCE_EVENT);
        input.extend_from_slice(&body);
        ed25519_verify_strict(ca_pub, &input, &self.ca_signature)
    }

    pub fn to_cbor_value(&self) -> CborValue {
        CborValue::Map(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Text(self.node_name.as_str().to_owned())),
            (3, CborValue::Bytes(self.initial_pubkey_sha256.to_vec())),
            (4, CborValue::Bytes(self.current_pubkey_sha256.to_vec())),
            (5, CborValue::Bytes(self.cert_serial.0.to_vec())),
            (6, CborValue::Uint(self.cert_seq)),
            (7, CborValue::Uint(self.event_kind as u64)),
            (8, CborValue::Uint(self.not_after)),
            (9, CborValue::Text(self.issued_by_admin.as_str().to_owned())),
            (10, CborValue::Uint(self.issuer_epoch)),
            (11, CborValue::Uint(self.issued_at)),
            (12, CborValue::Bytes(self.ca_signature.to_vec())),
        ])
    }

    pub fn from_cbor_value(val: CborValue) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(val)?;
        let cid: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let node = NodeName::parse(map.require(2)?.as_text()?)?;
        let init_pk: [u8; 32] = map
            .require(3)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad initial_pubkey_sha256"))?;
        let curr_pk: [u8; 32] = map
            .require(4)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad current_pubkey_sha256"))?;
        let sb: [u8; 16] = map
            .require(5)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cert_serial"))?;
        let cert_seq = map.require(6)?.as_uint()?;
        let event_kind = IssuanceKind::from_u64(map.require(7)?.as_uint()?)?;
        let not_after = map.require(8)?.as_uint()?;
        let issued_by_admin = NodeName::parse(map.require(9)?.as_text()?)?;
        let issuer_epoch = map.require(10)?.as_uint()?;
        let issued_at = map.require(11)?.as_uint()?;
        let sig: [u8; 64] = map
            .require(12)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        Ok(Self {
            cluster_id: ClusterId(cid),
            node_name: node,
            initial_pubkey_sha256: init_pk,
            current_pubkey_sha256: curr_pk,
            cert_serial: CertSerial::from_bytes(sb)?,
            cert_seq,
            event_kind,
            not_after,
            issued_by_admin,
            issuer_epoch,
            issued_at,
            ca_signature: sig,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::cbor::encode(&self.to_cbor_value())
    }

    pub fn entry_digest(&self) -> Result<[u8; 32], ProtocolError> {
        Ok(sha256(&self.encode()?))
    }
}

/// G-Set CRDT store of verified `IssuanceEventV2` records with duplicate-name conflict detection.
#[derive(Debug, Default, Clone)]
pub struct IssuanceSet {
    events: BTreeMap<[u8; 32], IssuanceEventV2>,
    initial_keys_by_node: BTreeMap<NodeName, BTreeSet<[u8; 32]>>,
}

impl IssuanceSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_verified(
        &mut self,
        event: IssuanceEventV2,
        ca_pub: &[u8; 32],
        cluster_id: ClusterId,
    ) -> Result<bool, ProtocolError> {
        event.verify(ca_pub, cluster_id)?;
        let digest = event.entry_digest()?;
        if self.events.contains_key(&digest) {
            return Ok(false);
        }
        self.initial_keys_by_node
            .entry(event.node_name.clone())
            .or_default()
            .insert(event.initial_pubkey_sha256);
        self.events.insert(digest, event);
        Ok(true)
    }

    /// Observe a leaf certificate's `initial_pubkey_sha256` to catch unbroadcast conflicts.
    pub fn observe_leaf_lineage(&mut self, node: &NodeName, initial_pubkey_sha256: [u8; 32]) {
        self.initial_keys_by_node
            .entry(node.clone())
            .or_default()
            .insert(initial_pubkey_sha256);
    }

    pub fn is_conflicted(&self, node: &NodeName) -> bool {
        self.initial_keys_by_node
            .get(node)
            .is_some_and(|keys| keys.len() > 1)
    }

    pub fn highest_cert_seq(&self, node: &NodeName) -> Option<u64> {
        self.events
            .values()
            .filter(|e| &e.node_name == node)
            .map(|e| e.cert_seq)
            .max()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn set_hash(&self) -> [u8; 32] {
        compute_set_hash(self.events.keys().copied())
    }

    pub fn page_after(
        &self,
        after_digest: Option<[u8; 32]>,
        max_entries: usize,
    ) -> (Vec<IssuanceEventV2>, bool) {
        if max_entries == 0 {
            return (Vec::new(), false);
        }
        let mut page = Vec::new();
        let mut has_more = false;
        for (digest, ev) in &self.events {
            if let Some(after) = after_digest
                && *digest <= after
            {
                continue;
            }
            if page.len() < max_entries {
                page.push(ev.clone());
            } else {
                has_more = true;
                break;
            }
        }
        (page, has_more)
    }
}

/// CA-signed `CertEpochV2` (§6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertEpochV2 {
    pub cluster_id: ClusterId,
    pub cert_epoch: u64,
    pub issued_at: u64,
    pub ca_signature: [u8; 64],
}

impl CertEpochV2 {
    fn body_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.cert_epoch)),
            (3, CborValue::Uint(self.issued_at)),
        ])
    }

    pub fn sign(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        cert_epoch: u64,
        issued_at: u64,
    ) -> Result<Self, ProtocolError> {
        let mut ce = Self {
            cluster_id,
            cert_epoch,
            issued_at,
            ca_signature: [0u8; 64],
        };
        let body = ce.body_cbor()?;
        let mut input = Vec::with_capacity(domains::CERT_EPOCH.len() + body.len());
        input.extend_from_slice(domains::CERT_EPOCH);
        input.extend_from_slice(&body);
        ce.ca_signature = ca_key.sign(&input);
        Ok(ce)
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
        let mut input = Vec::with_capacity(domains::CERT_EPOCH.len() + body.len());
        input.extend_from_slice(domains::CERT_EPOCH);
        input.extend_from_slice(&body);
        ed25519_verify_strict(ca_pub, &input, &self.ca_signature)
    }

    pub fn to_cbor_value(&self) -> CborValue {
        CborValue::Map(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Uint(self.cert_epoch)),
            (3, CborValue::Uint(self.issued_at)),
            (4, CborValue::Bytes(self.ca_signature.to_vec())),
        ])
    }

    pub fn from_cbor_value(val: CborValue) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(val)?;
        let cid: [u8; 16] = map
            .require(1)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let epoch = map.require(2)?.as_uint()?;
        let issued_at = map.require(3)?.as_uint()?;
        let sig: [u8; 64] = map
            .require(4)?
            .as_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        Ok(Self {
            cluster_id: ClusterId(cid),
            cert_epoch: epoch,
            issued_at,
            ca_signature: sig,
        })
    }
}
