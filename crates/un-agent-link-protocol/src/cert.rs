//! X.509 v3 CA and leaf certificate profile with `LeafExtV2` (§6.1).

use crate::cbor::{CborValue, ClosedMap, decode, encode_map_entries};
use crate::crypto::{Ed25519Keypair, ed25519_verify_strict};
use crate::identity::{CertSerial, ClusterId, NodeName, pubkey_sha256};
use crate::state::{IssuanceSet, RevocationSet};
use crate::{CLOCK_SKEW_FORWARD_SECS, EXPIRY_GRACE_SECS, LEAF_EXT_OID, ProtocolError};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SerialNumber,
};
use time::OffsetDateTime;
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::{FromDer, X509Certificate, X509Version};

const MAX_LEAF_EXT_BYTES: usize = 256;
const MAX_CERT_DER_BYTES: usize = 2048;

const OID_ED25519: &[u64] = &[1, 3, 101, 112];
const OID_BASIC_CONSTRAINTS: &[u64] = &[2, 5, 29, 19];
const OID_KEY_USAGE: &[u64] = &[2, 5, 29, 15];
const OID_EXT_KEY_USAGE: &[u64] = &[2, 5, 29, 37];
const OID_SKI: &[u64] = &[2, 5, 29, 14];
const OID_AKI: &[u64] = &[2, 5, 29, 35];

/// `LeafExtV2` encoded inside the non-critical X.509 extension `LEAF_EXT_OID` (§6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafExtV2 {
    pub enc_x25519_pub: [u8; 32],
    pub cert_seq: u64,
    pub initial_pubkey_sha256: [u8; 32],
}

impl LeafExtV2 {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        encode_map_entries(vec![
            (1, CborValue::Bytes(self.enc_x25519_pub.to_vec())),
            (2, CborValue::Uint(self.cert_seq)),
            (3, CborValue::Bytes(self.initial_pubkey_sha256.to_vec())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut map = ClosedMap::from_value(decode(bytes, MAX_LEAF_EXT_BYTES)?)?;
        let enc: [u8; 32] =
            map.require(1)?.as_bytes()?.try_into().map_err(|_| {
                ProtocolError::Certificate("invalid LeafExtV2 enc_x25519_pub length")
            })?;
        let cert_seq = map.require(2)?.as_uint()?;
        let init_hash: [u8; 32] =
            map.require(3)?.as_bytes()?.try_into().map_err(|_| {
                ProtocolError::Certificate("invalid LeafExtV2 initial_pubkey_sha256")
            })?;
        map.finish()?;
        Ok(Self {
            enc_x25519_pub: enc,
            cert_seq,
            initial_pubkey_sha256: init_hash,
        })
    }
}

/// Verified attributes extracted from a CA-signed leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLeafCert {
    pub node_name: NodeName,
    pub ed25519_pub: [u8; 32],
    pub ed25519_pubkey_sha256: [u8; 32],
    pub serial: CertSerial,
    pub not_before: u64,
    pub not_after: u64,
    pub ext: LeafExtV2,
}

/// Verified recipient certificate eligible for encrypting outbound envelopes (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRecipient {
    cert: VerifiedLeafCert,
    verified_at: u64,
}

impl VerifiedRecipient {
    /// Validate that `recipient_cert_der` chains to the CA, is unrevoked, is not conflicted,
    /// and is at least as current as the highest active known `cert_seq` for `expected_target`.
    pub fn select(
        ca_cert_der: &[u8],
        recipient_cert_der: &[u8],
        expected_target: &NodeName,
        revocations: &RevocationSet,
        issuances: &IssuanceSet,
        now_unix: u64,
    ) -> Result<Self, ProtocolError> {
        let cert = verify_leaf_cert(ca_cert_der, recipient_cert_der, expected_target, now_unix)?;
        if revocations.is_revoked(&cert.node_name, &cert.ed25519_pubkey_sha256, cert.serial) {
            return Err(ProtocolError::Revoked);
        }
        if issuances.is_conflicted_with_leaf(&cert, revocations, now_unix) {
            return Err(ProtocolError::NodeConflicted);
        }
        if let Some(highest) =
            issuances.highest_active_cert_seq(&cert.node_name, revocations, now_unix)
            && cert.ext.cert_seq < highest
        {
            return Err(ProtocolError::Certificate(
                "recipient certificate is superseded by a newer active cert_seq",
            ));
        }
        Ok(Self {
            cert,
            verified_at: now_unix,
        })
    }

    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }

    pub fn cert(&self) -> &VerifiedLeafCert {
        &self.cert
    }

    pub fn node_name(&self) -> &NodeName {
        &self.cert.node_name
    }

    pub fn enc_x25519_pub(&self) -> &[u8; 32] {
        &self.cert.ext.enc_x25519_pub
    }
}

/// Validate `CertDerV2` byte length bounds (`1..=2048`).
pub fn validate_cert_der_len(cert_der: &[u8]) -> Result<(), ProtocolError> {
    if cert_der.is_empty() || cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(ProtocolError::Certificate("certificate size out of bounds"));
    }
    Ok(())
}

/// Parameters for issuing a Protocol v2 leaf certificate.
pub struct LeafIssueParams<'a> {
    pub ca_cert_der: &'a [u8],
    pub ca_key: &'a Ed25519Keypair,
    pub node_name: &'a NodeName,
    pub leaf_ed25519_pub: &'a [u8; 32],
    pub ext: &'a LeafExtV2,
    pub serial: CertSerial,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
}

/// Generated cluster Ed25519 Certificate Authority.
pub struct GeneratedCa {
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    pub keypair: Ed25519Keypair,
}

fn rcgen_keypair(kp: &Ed25519Keypair) -> Result<KeyPair, ProtocolError> {
    let der = kp.to_pkcs8_der();
    KeyPair::from_pkcs8_der_and_sign_algo(&der.as_slice().into(), &PKCS_ED25519)
        .map_err(|_| ProtocolError::Certificate("rcgen keypair load failed"))
}

fn to_odt(unix_secs: u64) -> Result<OffsetDateTime, ProtocolError> {
    let s = i64::try_from(unix_secs).map_err(|_| ProtocolError::Timestamp("timestamp overflow"))?;
    OffsetDateTime::from_unix_timestamp(s)
        .map_err(|_| ProtocolError::Timestamp("invalid unix timestamp"))
}

/// Generate a cluster-scoped Ed25519 CA certificate and keypair.
pub fn generate_ca(
    cluster_id: ClusterId,
    not_before_unix: u64,
    not_after_unix: u64,
) -> Result<GeneratedCa, ProtocolError> {
    let keypair = Ed25519Keypair::generate()?;
    let rc_key = rcgen_keypair(&keypair)?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("un-agent-link-ca-{}", cluster_id.to_hex()),
    );
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = to_odt(not_before_unix)?;
    params.not_after = to_odt(not_after_unix)?;
    let cert = params
        .self_signed(&rc_key)
        .map_err(|_| ProtocolError::Certificate("ca self-sign failed"))?;
    Ok(GeneratedCa {
        cert_der: cert.der().to_vec(),
        cert_pem: cert.pem(),
        keypair,
    })
}

/// Issue a Protocol v2 leaf certificate signed by the cluster CA.
pub fn issue_leaf_cert(p: LeafIssueParams<'_>) -> Result<Vec<u8>, ProtocolError> {
    if p.not_after_unix <= p.not_before_unix {
        return Err(ProtocolError::Timestamp("not_after must exceed not_before"));
    }
    let ca_rc_key = rcgen_keypair(p.ca_key)?;
    let issuer = Issuer::from_ca_cert_der(&p.ca_cert_der.into(), ca_rc_key)
        .map_err(|_| ProtocolError::Certificate("invalid ca certificate der"))?;

    // Construct RFC 8410 Ed25519 SubjectPublicKeyInfo DER (12-byte header + 32-byte raw pubkey).
    const SPKI_ED25519_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let mut spki = Vec::with_capacity(44);
    spki.extend_from_slice(&SPKI_ED25519_PREFIX);
    spki.extend_from_slice(p.leaf_ed25519_pub);
    let subject_pub = rcgen::SubjectPublicKeyInfo::from_der(&spki)
        .map_err(|_| ProtocolError::Certificate("invalid leaf ed25519 spki"))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, p.node_name.as_str());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    params.serial_number = Some(SerialNumber::from_slice(&p.serial.to_der_integer_bytes()));
    params.not_before = to_odt(p.not_before_unix)?;
    params.not_after = to_odt(p.not_after_unix)?;
    let mut ce = CustomExtension::from_oid_content(LEAF_EXT_OID, p.ext.encode()?);
    ce.set_criticality(false);
    params.custom_extensions = vec![ce];

    let cert = params
        .signed_by(&subject_pub, &issuer)
        .map_err(|_| ProtocolError::Certificate("leaf cert signing failed"))?;
    Ok(cert.der().to_vec())
}

/// Parse an X.509 certificate requiring exact DER consumption (no trailing bytes).
pub fn parse_x509_der_exact(cert_der: &[u8]) -> Result<X509Certificate<'_>, ProtocolError> {
    let (rem, cert) = X509Certificate::from_der(cert_der)
        .map_err(|_| ProtocolError::Certificate("invalid x509 der"))?;
    if !rem.is_empty() {
        return Err(ProtocolError::Certificate(
            "trailing bytes after x509 certificate der",
        ));
    }
    Ok(cert)
}

/// Decode a strict single `CERTIFICATE` PEM block (`1..=2048` bytes) to DER.
pub fn parse_single_cert_pem(pem_bytes: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if pem_bytes.is_empty() || pem_bytes.len() > MAX_CERT_DER_BYTES {
        return Err(ProtocolError::Certificate("ca pem size out of bounds"));
    }
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|_| ProtocolError::Certificate("ca pem is not valid utf-8"))?;
    let trimmed = text.trim();
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let rest = trimmed
        .strip_prefix(BEGIN)
        .ok_or(ProtocolError::Certificate("missing PEM begin marker"))?;
    let (body, tail) = rest
        .split_once(END)
        .ok_or(ProtocolError::Certificate("missing PEM end marker"))?;
    if !tail.trim().is_empty() || body.contains("-----") {
        return Err(ProtocolError::Certificate(
            "PEM must contain exactly one CERTIFICATE block",
        ));
    }
    let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = decode_base64_strict(&b64)?;
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return Err(ProtocolError::Certificate("ca der size out of bounds"));
    }
    let _ = parse_x509_der_exact(&der)?;
    Ok(der)
}

fn decode_base64_strict(input: &str) -> Result<Vec<u8>, ProtocolError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(ProtocolError::Certificate("invalid base64 length in pem"));
    }
    let val = |b: u8| -> Result<u8, ProtocolError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(ProtocolError::Certificate(
                "invalid base64 character in pem",
            )),
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = i + 1 == bytes.len() / 4;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0F) != 0 {
                return Err(ProtocolError::Certificate("invalid base64 padding in pem"));
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(ProtocolError::Certificate("invalid base64 padding in pem"));
            }
            let c = val(chunk[2])?;
            if (c & 0x03) != 0 {
                return Err(ProtocolError::Certificate("invalid base64 padding in pem"));
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

/// Extract raw 32-byte Ed25519 public key from a DER certificate's SubjectPublicKeyInfo.
pub fn extract_raw_ed25519_pubkey(cert_der: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let cert = parse_x509_der_exact(cert_der)?;
    let ed_oid = Oid::from(OID_ED25519)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    if cert.public_key().algorithm.algorithm != ed_oid {
        return Err(ProtocolError::Certificate("certificate key is not ed25519"));
    }
    cert.public_key()
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| ProtocolError::Certificate("invalid ed25519 public key length"))
}

/// Strictly verify a self-signed Ed25519 CA certificate and return its raw 32-byte public key.
pub fn verify_ca_cert(ca_cert_der: &[u8], now_unix: u64) -> Result<[u8; 32], ProtocolError> {
    if ca_cert_der.is_empty() || ca_cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(ProtocolError::Certificate("ca cert size out of bounds"));
    }
    let ca = parse_x509_der_exact(ca_cert_der)?;
    if ca.version() != X509Version::V3 {
        return Err(ProtocolError::Certificate("ca cert must be x509 v3"));
    }
    if ca.issuer() != ca.subject() {
        return Err(ProtocolError::Certificate(
            "ca certificate must be self-issued (issuer == subject)",
        ));
    }
    let ed_oid = Oid::from(OID_ED25519)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    if ca.signature_algorithm.algorithm != ed_oid || ca.public_key().algorithm.algorithm != ed_oid {
        return Err(ProtocolError::Certificate("ca cert must use ed25519"));
    }
    let ca_pub: [u8; 32] = ca
        .public_key()
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| ProtocolError::Certificate("invalid ca ed25519 pubkey"))?;
    let sig_bytes: [u8; 64] = ca
        .signature_value
        .data
        .as_ref()
        .try_into()
        .map_err(|_| ProtocolError::InvalidSignature)?;
    ed25519_verify_strict(&ca_pub, ca.tbs_certificate.as_ref(), &sig_bytes)?;

    match ca.basic_constraints() {
        Ok(Some(bc)) if bc.value.ca => {}
        _ => {
            return Err(ProtocolError::Certificate(
                "ca BasicConstraints must be CA:TRUE",
            ));
        }
    }
    match ca.key_usage() {
        Ok(Some(ku)) if ku.value.key_cert_sign() => {}
        _ => {
            return Err(ProtocolError::Certificate(
                "ca KeyUsage must include keyCertSign",
            ));
        }
    }
    let bc_oid = Oid::from(OID_BASIC_CONSTRAINTS)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let ku_oid = Oid::from(OID_KEY_USAGE)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let eku_oid = Oid::from(OID_EXT_KEY_USAGE)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let ski_oid =
        Oid::from(OID_SKI).map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let aki_oid =
        Oid::from(OID_AKI).map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    for ext in ca.extensions() {
        if ext.critical
            && ext.oid != bc_oid
            && ext.oid != ku_oid
            && ext.oid != eku_oid
            && ext.oid != ski_oid
            && ext.oid != aki_oid
        {
            return Err(ProtocolError::Certificate(
                "unknown critical x509 extension forbidden on CA cert",
            ));
        }
    }
    let nb = u64::try_from(ca.validity().not_before.timestamp())
        .map_err(|_| ProtocolError::Certificate("invalid ca not_before"))?;
    let na = u64::try_from(ca.validity().not_after.timestamp())
        .map_err(|_| ProtocolError::Certificate("invalid ca not_after"))?;
    if nb > now_unix.saturating_add(CLOCK_SKEW_FORWARD_SECS) {
        return Err(ProtocolError::Certificate("ca certificate not yet valid"));
    }
    if now_unix.saturating_sub(EXPIRY_GRACE_SECS) > na {
        return Err(ProtocolError::Certificate("ca certificate expired"));
    }
    Ok(ca_pub)
}

/// Verify a leaf certificate against the cluster CA following §5.4 step 5 and §6.1.
pub fn verify_leaf_cert(
    ca_cert_der: &[u8],
    leaf_cert_der: &[u8],
    expected_node: &NodeName,
    now_unix: u64,
) -> Result<VerifiedLeafCert, ProtocolError> {
    if leaf_cert_der.is_empty() || leaf_cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(ProtocolError::Certificate("leaf cert size out of bounds"));
    }
    let ca_pub = verify_ca_cert(ca_cert_der, now_unix)?;
    let ca = parse_x509_der_exact(ca_cert_der)?;
    let leaf = parse_x509_der_exact(leaf_cert_der)?;

    if leaf.version() != X509Version::V3 {
        return Err(ProtocolError::Certificate("leaf cert must be x509 v3"));
    }
    if leaf.issuer() != ca.subject() {
        return Err(ProtocolError::Certificate(
            "leaf issuer DN does not match CA subject DN",
        ));
    }

    let ed_oid = Oid::from(OID_ED25519)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    if leaf.signature_algorithm.algorithm != ed_oid {
        return Err(ProtocolError::Certificate(
            "leaf signature algorithm must be ed25519",
        ));
    }

    // Verify CA signature strictly using ed25519-dalek verify_strict.
    let sig_bytes: [u8; 64] = leaf
        .signature_value
        .data
        .as_ref()
        .try_into()
        .map_err(|_| ProtocolError::InvalidSignature)?;
    ed25519_verify_strict(&ca_pub, leaf.tbs_certificate.as_ref(), &sig_bytes)?;

    // BasicConstraints: CA:FALSE.
    match leaf.basic_constraints() {
        Ok(Some(bc)) if !bc.value.ca => {}
        _ => {
            return Err(ProtocolError::Certificate(
                "leaf BasicConstraints must be CA:FALSE",
            ));
        }
    }

    // KeyUsage: strictly digitalSignature only (semantic accessors only).
    match leaf.key_usage() {
        Ok(Some(ku))
            if ku.value.digital_signature()
                && !ku.value.non_repudiation()
                && !ku.value.key_encipherment()
                && !ku.value.data_encipherment()
                && !ku.value.key_agreement()
                && !ku.value.key_cert_sign()
                && !ku.value.crl_sign()
                && !ku.value.encipher_only()
                && !ku.value.decipher_only() => {}
        _ => {
            return Err(ProtocolError::Certificate(
                "leaf KeyUsage must be digitalSignature only",
            ));
        }
    }

    // EKU: strictly clientAuth + serverAuth only.
    match leaf.extended_key_usage() {
        Ok(Some(eku))
            if eku.value.client_auth
                && eku.value.server_auth
                && !eku.value.any
                && !eku.value.code_signing
                && !eku.value.email_protection
                && !eku.value.time_stamping
                && !eku.value.ocsp_signing
                && eku.value.other.is_empty() => {}
        _ => {
            return Err(ProtocolError::Certificate(
                "leaf EKU must be clientAuth and serverAuth only",
            ));
        }
    }

    // Exactly one CN matching expected_node.
    let mut cns = leaf.subject().iter_common_name();
    let cn = cns
        .next()
        .ok_or(ProtocolError::Certificate("missing subject CN"))?
        .as_str()
        .map_err(|_| ProtocolError::Certificate("non-utf8 subject CN"))?;
    if cns.next().is_some() {
        return Err(ProtocolError::Certificate("multiple subject CNs forbidden"));
    }
    if cn != expected_node.as_str() {
        return Err(ProtocolError::Certificate(
            "subject CN does not match sender_node",
        ));
    }

    // Validity window with skew/grace.
    let nb = u64::try_from(leaf.validity().not_before.timestamp())
        .map_err(|_| ProtocolError::Certificate("invalid not_before"))?;
    let na = u64::try_from(leaf.validity().not_after.timestamp())
        .map_err(|_| ProtocolError::Certificate("invalid not_after"))?;
    if nb > now_unix.saturating_add(CLOCK_SKEW_FORWARD_SECS) {
        return Err(ProtocolError::Certificate("certificate not yet valid"));
    }
    if now_unix.saturating_sub(EXPIRY_GRACE_SECS) > na {
        return Err(ProtocolError::Certificate("certificate expired"));
    }

    // Serial normalization.
    let serial = CertSerial::from_asn1_integer_bytes(leaf.raw_serial())?;

    // Leaf public key.
    let leaf_pub: [u8; 32] = leaf
        .public_key()
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| ProtocolError::Certificate("invalid leaf ed25519 pubkey"))?;
    if leaf.public_key().algorithm.algorithm != ed_oid {
        return Err(ProtocolError::Certificate("leaf pubkey is not ed25519"));
    }

    // Walk extensions: enforce non-critical unique LeafExtV2 and reject unknown critical extensions.
    let ext_oid = Oid::from(LEAF_EXT_OID)
        .map_err(|_| ProtocolError::Certificate("leaf ext oid construction failed"))?;
    let bc_oid = Oid::from(OID_BASIC_CONSTRAINTS)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let ku_oid = Oid::from(OID_KEY_USAGE)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let eku_oid = Oid::from(OID_EXT_KEY_USAGE)
        .map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let ski_oid =
        Oid::from(OID_SKI).map_err(|_| ProtocolError::Certificate("oid construction failed"))?;
    let aki_oid =
        Oid::from(OID_AKI).map_err(|_| ProtocolError::Certificate("oid construction failed"))?;

    let mut found_ext: Option<&[u8]> = None;
    for ext in leaf.extensions() {
        if ext.oid == ext_oid {
            if ext.critical {
                return Err(ProtocolError::Certificate(
                    "LeafExtV2 extension must be non-critical",
                ));
            }
            if found_ext.is_some() {
                return Err(ProtocolError::Certificate("duplicate LeafExtV2 extension"));
            }
            found_ext = Some(ext.value);
        } else if ext.critical
            && ext.oid != bc_oid
            && ext.oid != ku_oid
            && ext.oid != eku_oid
            && ext.oid != ski_oid
            && ext.oid != aki_oid
        {
            return Err(ProtocolError::Certificate(
                "unknown critical x509 extension forbidden",
            ));
        }
    }
    let ext_bytes = found_ext.ok_or(ProtocolError::Certificate("missing LeafExtV2 extension"))?;
    let ext = LeafExtV2::decode(ext_bytes)?;

    Ok(VerifiedLeafCert {
        node_name: expected_node.clone(),
        ed25519_pub: leaf_pub,
        ed25519_pubkey_sha256: pubkey_sha256(&leaf_pub),
        serial,
        not_before: nb,
        not_after: na,
        ext,
    })
}
