//! Multi-admin failover (`IssuerEpochV2`, `IssuanceEventV2`, `CertEpochV2`) and
//! G-Set CRDT revocation store (`RevocationEntryV2`, `RevocationCheckpointV2`) (§6.3–§6.4).

use crate::cbor::{CborValue, ClosedMap, decode, encode_map_entries};
use crate::cert::VerifiedLeafCert;
use crate::crypto::{Ed25519Keypair, ed25519_verify_strict, random_bytes, sha256};
use crate::identity::{CertSerial, ClusterId, NodeName, reject_forbidden_control_chars};
use crate::{ProtocolError, Purpose, REVOCATION_CERT_PRUNE_GRACE_SECS, domains};
use ring::digest::{Context, SHA256};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

const MAX_ENTRY_CBOR: usize = 1024;

/// Daemon trust state machine (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonTrustState {
    Healthy,
    BootstrapSyncRequired,
    RecoverySyncOnly,
    RestoredHold,
}

impl DaemonTrustState {
    /// Returns whether inbound messages for `purpose` are permitted in this state (§6.4).
    pub const fn allows_inbound(self, purpose: Purpose) -> bool {
        match self {
            Self::Healthy => true,
            Self::BootstrapSyncRequired | Self::RestoredHold => {
                matches!(purpose, Purpose::Info | Purpose::StateSync)
            }
            Self::RecoverySyncOnly => matches!(purpose, Purpose::StateSync),
        }
    }

    /// Returns whether outbound messages for `purpose` are permitted in this state (§6.4).
    pub const fn allows_outbound(self, purpose: Purpose) -> bool {
        match self {
            Self::Healthy => true,
            Self::BootstrapSyncRequired | Self::RestoredHold => {
                matches!(purpose, Purpose::Info | Purpose::StateSync)
            }
            Self::RecoverySyncOnly => matches!(purpose, Purpose::StateSync),
        }
    }

    /// Evaluate whether inbound `state_sync` traffic is allowed in this state (§6.4).
    /// `RecoverySyncOnly` permits replies to our own outbound requests only.
    pub const fn allows_inbound_state_sync(self, is_reply_to_outbound: bool) -> bool {
        match self {
            Self::Healthy | Self::BootstrapSyncRequired | Self::RestoredHold => true,
            Self::RecoverySyncOnly => is_reply_to_outbound,
        }
    }

    /// Returns whether certificate issuance is permitted in this trust state.
    pub const fn allows_issuance(self) -> bool {
        matches!(self, Self::Healthy)
    }

    /// Apply persisted floor checks without promoting `RestoredHold` or `BootstrapSyncRequired` to `Healthy`.
    pub const fn apply_floor(
        self,
        local_rev_count: u64,
        floor_rev_count: u64,
        local_iss_count: u64,
        floor_iss_count: u64,
    ) -> Self {
        if local_rev_count < floor_rev_count || local_iss_count < floor_iss_count {
            Self::RecoverySyncOnly
        } else {
            self
        }
    }

    /// Evaluate whether persisted counts meet external floor markers (§6.4).
    pub const fn evaluate_floor_recovery(
        local_rev_count: u64,
        floor_rev_count: u64,
        local_iss_count: u64,
        floor_iss_count: u64,
    ) -> Self {
        Self::Healthy.apply_floor(
            local_rev_count,
            floor_rev_count,
            local_iss_count,
            floor_iss_count,
        )
    }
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

fn streaming_set_hash_sorted<'a>(digests: impl IntoIterator<Item = &'a [u8; 32]>) -> [u8; 32] {
    let mut ctx = Context::new(&SHA256);
    ctx.update(domains::SET_HASH);
    for d in digests {
        ctx.update(d);
    }
    let out = ctx.finish();
    let mut h = [0u8; 32];
    h.copy_from_slice(out.as_ref());
    h
}

/// Canonical `set_hash = SHA-256(b"UAL-v2-set-hash\0" || sorted_unique_digests)` (§6.4).
pub fn compute_set_hash(digests: impl IntoIterator<Item = [u8; 32]>) -> [u8; 32] {
    let mut set = BTreeSet::new();
    for d in digests {
        set.insert(d);
    }
    streaming_set_hash_sorted(set.iter())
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
            (RevocationScope::Certificate, Some(s)) => s.as_bytes().to_vec(),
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

    /// Sign a `scope = 3 (certificate)` revocation deriving serial and `not_after` directly from a verified leaf certificate.
    pub fn sign_for_leaf_cert(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        leaf: &VerifiedLeafCert,
        revoked_by_admin: NodeName,
        revoked_at: u64,
        reason: String,
    ) -> Result<Self, ProtocolError> {
        Self::sign(
            ca_key,
            cluster_id,
            RevocationScope::Certificate,
            leaf.node_name.clone(),
            None,
            Some(leaf.serial),
            revoked_by_admin,
            revoked_at,
            reason,
            leaf.not_after,
        )
    }

    /// Sign a `scope = 3 (certificate)` revocation deriving serial and `not_after` directly from an `IssuanceEventV2`.
    pub fn sign_for_issuance_event(
        ca_key: &Ed25519Keypair,
        cluster_id: ClusterId,
        event: &IssuanceEventV2,
        revoked_by_admin: NodeName,
        revoked_at: u64,
        reason: String,
    ) -> Result<Self, ProtocolError> {
        Self::sign(
            ca_key,
            cluster_id,
            RevocationScope::Certificate,
            event.node_name.clone(),
            None,
            Some(event.cert_serial),
            revoked_by_admin,
            revoked_at,
            reason,
            event.not_after,
        )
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
        let serial_bytes = self
            .cert_serial
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default();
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let scope = RevocationScope::from_u64(map.require(2)?.as_uint()?)?;
        let target_node = NodeName::parse(map.require(3)?.as_text()?)?;
        let pk_raw = map.require(4)?.into_bytes()?;
        let serial_raw = map.require(5)?.into_bytes()?;
        let revoked_by_admin = NodeName::parse(map.require(6)?.as_text()?)?;
        let revoked_at = map.require(7)?.as_uint()?;
        let reason = map.require(8)?.into_text()?;
        let cert_not_after = map.require(9)?.as_uint()?;
        let ca_signature: [u8; 64] = map
            .require(10)?
            .into_bytes()?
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let entry_count = map.require(2)?.as_uint()?;
        let hash: [u8; 32] = map
            .require(3)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad set hash"))?;
        let issued_at = map.require(4)?.as_uint()?;
        let sig: [u8; 64] = map
            .require(5)?
            .into_bytes()?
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

/// Outcome of `RevocationSet::insert_verified_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationInsertResult {
    Inserted,
    Duplicate,
    IgnoredExpired,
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

    /// Insert a verified revocation entry without expiry filtering.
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

    /// Insert a verified revocation entry, ignoring `scope = 3` entries only when
    /// the authoritative `IssuanceEventV2` confirms `max(cert_not_after, ev.not_after) + 86_400 < now_unix`.
    pub fn insert_verified_at(
        &mut self,
        entry: RevocationEntryV2,
        ca_pub: &[u8; 32],
        cluster_id: ClusterId,
        issuances: &IssuanceSet,
        now_unix: u64,
    ) -> Result<RevocationInsertResult, ProtocolError> {
        entry.verify(ca_pub, cluster_id)?;
        if entry.scope == RevocationScope::Certificate
            && let Some(serial) = entry.cert_serial
            && let Some(auth_not_after) = issuances.max_not_after_for_serial(serial)
        {
            let eff_not_after = entry.cert_not_after.max(auth_not_after);
            if now_unix > eff_not_after.saturating_add(REVOCATION_CERT_PRUNE_GRACE_SECS) {
                return Ok(RevocationInsertResult::IgnoredExpired);
            }
        }
        let digest = entry.entry_digest()?;
        if self.entries.insert(digest, entry).is_none() {
            Ok(RevocationInsertResult::Inserted)
        } else {
            Ok(RevocationInsertResult::Duplicate)
        }
    }

    /// Prune expired `scope = 3` entries using authoritative `IssuanceEventV2.not_after`.
    /// Entries without a matching issuance record are retained conservatively.
    pub fn prune(&mut self, now_unix: u64, issuances: &IssuanceSet) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| {
            if e.scope != RevocationScope::Certificate {
                return true;
            }
            let Some(serial) = e.cert_serial else {
                return true;
            };
            let Some(auth_not_after) = issuances.max_not_after_for_serial(serial) else {
                return true;
            };
            let eff_not_after = e.cert_not_after.max(auth_not_after);
            now_unix <= eff_not_after.saturating_add(REVOCATION_CERT_PRUNE_GRACE_SECS)
        });
        before - self.entries.len()
    }

    pub fn contains_serial(&self, serial: CertSerial) -> bool {
        self.entries.values().any(|e| e.cert_serial == Some(serial))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn set_hash(&self) -> [u8; 32] {
        streaming_set_hash_sorted(self.entries.keys())
    }

    /// Honors every retained revocation entry regardless of self-reported `cert_not_after`.
    pub fn is_revoked(
        &self,
        node: &NodeName,
        pubkey_sha256: &[u8; 32],
        serial: CertSerial,
    ) -> bool {
        self.entries
            .values()
            .any(|e| e.matches(node, pubkey_sha256, serial))
    }

    /// Digest keyset pagination: returns `(page, has_more)` strictly after `after_digest`.
    pub fn page_after(
        &self,
        after_digest: Option<[u8; 32]>,
        max_entries: usize,
    ) -> Result<(Vec<RevocationEntryV2>, bool), ProtocolError> {
        if max_entries == 0 {
            return Err(ProtocolError::InvalidPayload(
                "page_after max_entries must be >= 1",
            ));
        }
        let start = match after_digest {
            Some(d) => Bound::Excluded(d),
            None => Bound::Unbounded,
        };
        let mut page = Vec::with_capacity(max_entries.min(64));
        let mut has_more = false;
        for (_, entry) in self.entries.range((start, Bound::Unbounded)) {
            if page.len() < max_entries {
                page.push(entry.clone());
            } else {
                has_more = true;
                break;
            }
        }
        Ok((page, has_more))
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let epoch = map.require(2)?.as_uint()?;
        let node = NodeName::parse(map.require(3)?.as_text()?)?;
        let issued_at = map.require(4)?.as_uint()?;
        let sig: [u8; 64] = map
            .require(5)?
            .into_bytes()?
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

/// Failover state tracker for verified `IssuerEpochV2` objects (§6.3).
#[derive(Debug, Default, Clone)]
pub struct IssuerEpochStore {
    highest_epoch: Option<u64>,
    highest_entries: Vec<((u64, [u8; 32]), IssuerEpochV2)>,
    standby_until_promoted: bool,
}

impl IssuerEpochStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark the node as standby after restoring a CA backup until explicit `ca promote`.
    pub fn mark_restored_standby(&mut self) {
        self.standby_until_promoted = true;
    }

    /// Clear restored standby hold after an explicit `ca promote` completes.
    pub fn clear_standby_on_promote(&mut self) {
        self.standby_until_promoted = false;
    }

    pub fn is_standby(&self) -> bool {
        self.standby_until_promoted
    }

    /// Verify and record an `IssuerEpochV2`, updating the highest known epoch deterministically.
    pub fn insert_verified(
        &mut self,
        entry: IssuerEpochV2,
        ca_pub: &[u8; 32],
        expected_cluster: ClusterId,
    ) -> Result<(), ProtocolError> {
        entry.verify(ca_pub, expected_cluster)?;
        let rank = entry.rank_key()?;
        match self.highest_epoch {
            None => {
                self.highest_epoch = Some(entry.issuer_epoch);
                self.highest_entries.push((rank, entry));
            }
            Some(cur) if entry.issuer_epoch > cur => {
                self.highest_epoch = Some(entry.issuer_epoch);
                self.highest_entries.clear();
                self.highest_entries.push((rank, entry));
            }
            Some(cur) if entry.issuer_epoch == cur => {
                if !self.highest_entries.iter().any(|(r, _)| r == &rank) {
                    self.highest_entries.push((rank, entry));
                    self.highest_entries.sort_by_key(|a| a.0);
                }
            }
            Some(_) => {}
        }
        Ok(())
    }

    /// Returns true if two distinct `active_issuer_node` values share the highest known epoch.
    pub fn is_conflicted(&self) -> bool {
        if self.highest_entries.len() < 2 {
            return false;
        }
        let first = &self.highest_entries[0].1.active_issuer_node;
        self.highest_entries
            .iter()
            .any(|(_, e)| &e.active_issuer_node != first)
    }

    /// Select the deterministic winning `IssuerEpochV2`, or `Err(EpochConflict)` when split-brain exists.
    pub fn current_active(&self) -> Result<Option<&IssuerEpochV2>, ProtocolError> {
        if self.is_conflicted() {
            return Err(ProtocolError::EpochConflict);
        }
        Ok(self.highest_entries.last().map(|(_, e)| e))
    }

    /// Returns true iff `trust_state` allows issuance, not held in restored standby,
    /// no conflict exists, and `local_node` is the active issuer.
    pub fn can_issue(&self, local_node: &NodeName, trust_state: DaemonTrustState) -> bool {
        !self.standby_until_promoted
            && trust_state.allows_issuance()
            && matches!(self.current_active(), Ok(Some(e)) if &e.active_issuer_node == local_node)
    }

    /// Compute the next `issuer_epoch` for `ca promote` using checked arithmetic.
    pub fn next_promote_epoch(&self) -> Result<u64, ProtocolError> {
        self.highest_epoch
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(ProtocolError::InvalidPayload("issuer_epoch overflow"))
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
    pub fn validate_semantics(&self) -> Result<(), ProtocolError> {
        if self.not_after == 0 {
            return Err(ProtocolError::InvalidPayload(
                "issuance event not_after must be > 0",
            ));
        }
        match self.event_kind {
            IssuanceKind::Enroll => {
                if self.cert_seq != 0 {
                    return Err(ProtocolError::InvalidPayload(
                        "enroll issuance event must have cert_seq == 0",
                    ));
                }
                if self.initial_pubkey_sha256 != self.current_pubkey_sha256 {
                    return Err(ProtocolError::InvalidPayload(
                        "enroll issuance event must have initial == current pubkey hash",
                    ));
                }
            }
            IssuanceKind::Renew | IssuanceKind::Reissue => {
                if self.cert_seq == 0 {
                    return Err(ProtocolError::InvalidPayload(
                        "renew/reissue issuance event must have cert_seq >= 1",
                    ));
                }
            }
        }
        Ok(())
    }

    fn body_cbor(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate_semantics()?;
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.cluster_id.0.to_vec())),
            (2, CborValue::Text(self.node_name.as_str().to_owned())),
            (3, CborValue::Bytes(self.initial_pubkey_sha256.to_vec())),
            (4, CborValue::Bytes(self.current_pubkey_sha256.to_vec())),
            (5, CborValue::Bytes(self.cert_serial.as_bytes().to_vec())),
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
            (5, CborValue::Bytes(self.cert_serial.as_bytes().to_vec())),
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let node = NodeName::parse(map.require(2)?.as_text()?)?;
        let init_pk: [u8; 32] = map
            .require(3)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad initial_pubkey_sha256"))?;
        let curr_pk: [u8; 32] = map
            .require(4)?
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad current_pubkey_sha256"))?;
        let sb: [u8; 16] = map
            .require(5)?
            .into_bytes()?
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidSignature)?;
        map.finish()?;
        let ev = Self {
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
        };
        ev.validate_semantics()?;
        Ok(ev)
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        crate::cbor::encode(&self.to_cbor_value())
    }

    pub fn entry_digest(&self) -> Result<[u8; 32], ProtocolError> {
        Ok(sha256(&self.encode()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedLeaf {
    node_name: NodeName,
    serial: CertSerial,
    initial_pubkey_sha256: [u8; 32],
    current_pubkey_sha256: [u8; 32],
    cert_seq: u64,
    not_after: u64,
}

/// G-Set CRDT store of verified `IssuanceEventV2` records with resolvable duplicate-name conflict detection.
#[derive(Debug, Default, Clone)]
pub struct IssuanceSet {
    events: BTreeMap<[u8; 32], IssuanceEventV2>,
    observed_leaves: BTreeMap<(NodeName, CertSerial, [u8; 32]), ObservedLeaf>,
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
        self.events.insert(digest, event);
        Ok(true)
    }

    pub fn contains_serial(&self, serial: CertSerial) -> bool {
        self.events.values().any(|e| e.cert_serial == serial)
            || self.observed_leaves.values().any(|o| o.serial == serial)
    }

    /// Observe an authenticated leaf certificate without overwriting conflicting records sharing a serial.
    pub fn observe_leaf(&mut self, leaf: &VerifiedLeafCert) {
        let mut h = Context::new(&SHA256);
        h.update(leaf.node_name.as_str().as_bytes());
        h.update(leaf.serial.as_bytes());
        h.update(&leaf.ext.initial_pubkey_sha256);
        h.update(&leaf.ed25519_pubkey_sha256);
        h.update(&leaf.ext.cert_seq.to_be_bytes());
        h.update(&leaf.not_after.to_be_bytes());
        let d = h.finish();
        let mut key_hash = [0u8; 32];
        key_hash.copy_from_slice(d.as_ref());
        self.observed_leaves.insert(
            (leaf.node_name.clone(), leaf.serial, key_hash),
            ObservedLeaf {
                node_name: leaf.node_name.clone(),
                serial: leaf.serial,
                initial_pubkey_sha256: leaf.ext.initial_pubkey_sha256,
                current_pubkey_sha256: leaf.ed25519_pubkey_sha256,
                cert_seq: leaf.ext.cert_seq,
                not_after: leaf.not_after,
            },
        );
    }

    fn max_not_after_for_serial(&self, serial: CertSerial) -> Option<u64> {
        self.events
            .values()
            .filter(|e| e.cert_serial == serial)
            .map(|e| e.not_after)
            .max()
    }

    fn active_records_for_node(
        &self,
        node: &NodeName,
        revocations: &RevocationSet,
        now_unix: u64,
    ) -> Vec<ObservedLeaf> {
        let mut out = Vec::new();
        for ev in self.events.values() {
            if &ev.node_name != node || ev.not_after < now_unix {
                continue;
            }
            if revocations.is_revoked(node, &ev.current_pubkey_sha256, ev.cert_serial) {
                continue;
            }
            out.push(ObservedLeaf {
                node_name: ev.node_name.clone(),
                serial: ev.cert_serial,
                initial_pubkey_sha256: ev.initial_pubkey_sha256,
                current_pubkey_sha256: ev.current_pubkey_sha256,
                cert_seq: ev.cert_seq,
                not_after: ev.not_after,
            });
        }
        for obs in self.observed_leaves.values() {
            if &obs.node_name != node || obs.not_after < now_unix {
                continue;
            }
            if revocations.is_revoked(node, &obs.current_pubkey_sha256, obs.serial) {
                continue;
            }
            out.push(obs.clone());
        }
        out
    }

    fn records_have_conflict(records: &[ObservedLeaf]) -> bool {
        let mut lineages = BTreeSet::new();
        let mut by_serial: BTreeMap<CertSerial, (&[u8; 32], &[u8; 32], u64)> = BTreeMap::new();
        let mut by_seq: BTreeMap<u64, CertSerial> = BTreeMap::new();
        for r in records {
            lineages.insert(r.initial_pubkey_sha256);
            if lineages.len() > 1 {
                return true;
            }
            if let Some(prev) = by_serial.insert(
                r.serial,
                (
                    &r.initial_pubkey_sha256,
                    &r.current_pubkey_sha256,
                    r.cert_seq,
                ),
            ) && prev
                != (
                    &r.initial_pubkey_sha256,
                    &r.current_pubkey_sha256,
                    r.cert_seq,
                )
            {
                return true;
            }
            if let Some(prev_serial) = by_seq.insert(r.cert_seq, r.serial)
                && prev_serial != r.serial
            {
                return true;
            }
        }
        false
    }

    /// Evaluate conflict for `node` considering only active (unrevoked and unexpired) records.
    /// Revoking or letting an unwanted certificate expire clears the conflict.
    pub fn is_conflicted_at(
        &self,
        node: &NodeName,
        revocations: &RevocationSet,
        now_unix: u64,
    ) -> bool {
        let active = self.active_records_for_node(node, revocations, now_unix);
        Self::records_have_conflict(&active)
    }

    /// Side-effect-free conflict check adding a candidate verified leaf certificate against active records.
    pub fn is_conflicted_with_leaf(
        &self,
        leaf: &VerifiedLeafCert,
        revocations: &RevocationSet,
        now_unix: u64,
    ) -> bool {
        let mut active = self.active_records_for_node(&leaf.node_name, revocations, now_unix);
        active.push(ObservedLeaf {
            node_name: leaf.node_name.clone(),
            serial: leaf.serial,
            initial_pubkey_sha256: leaf.ext.initial_pubkey_sha256,
            current_pubkey_sha256: leaf.ed25519_pubkey_sha256,
            cert_seq: leaf.ext.cert_seq,
            not_after: leaf.not_after,
        });
        Self::records_have_conflict(&active)
    }

    /// Highest known active (unrevoked and unexpired) `cert_seq` for `node`.
    pub fn highest_active_cert_seq(
        &self,
        node: &NodeName,
        revocations: &RevocationSet,
        now_unix: u64,
    ) -> Option<u64> {
        self.active_records_for_node(node, revocations, now_unix)
            .into_iter()
            .map(|r| r.cert_seq)
            .max()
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
        streaming_set_hash_sorted(self.events.keys())
    }

    pub fn page_after(
        &self,
        after_digest: Option<[u8; 32]>,
        max_entries: usize,
    ) -> Result<(Vec<IssuanceEventV2>, bool), ProtocolError> {
        if max_entries == 0 {
            return Err(ProtocolError::InvalidPayload(
                "page_after max_entries must be >= 1",
            ));
        }
        let start = match after_digest {
            Some(d) => Bound::Excluded(d),
            None => Bound::Unbounded,
        };
        let mut page = Vec::with_capacity(max_entries.min(32));
        let mut has_more = false;
        for (_, ev) in self.events.range((start, Bound::Unbounded)) {
            if page.len() < max_entries {
                page.push(ev.clone());
            } else {
                has_more = true;
                break;
            }
        }
        Ok((page, has_more))
    }
}

/// Generate a random positive 128-bit serial unique across known issuance and revocation records (§6.1).
pub fn generate_unique_serial(
    revocations: &RevocationSet,
    issuances: &IssuanceSet,
) -> Result<CertSerial, ProtocolError> {
    for _ in 0..16 {
        let mut bytes = random_bytes::<16>()?;
        bytes[0] &= 0x7F;
        if bytes.iter().all(|b| *b == 0) {
            continue;
        }
        let serial = CertSerial::from_bytes(bytes)?;
        if !revocations.contains_serial(serial) && !issuances.contains_serial(serial) {
            return Ok(serial);
        }
    }
    Err(ProtocolError::Certificate(
        "failed to allocate unique certificate serial",
    ))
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
            .into_bytes()?
            .try_into()
            .map_err(|_| ProtocolError::InvalidPayload("bad cluster_id"))?;
        let epoch = map.require(2)?.as_uint()?;
        let issued_at = map.require(3)?.as_uint()?;
        let sig: [u8; 64] = map
            .require(4)?
            .into_bytes()?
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
