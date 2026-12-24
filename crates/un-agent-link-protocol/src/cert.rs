//! X.509 v3 CA and leaf certificate profile with `LeafExtV2` (§6.1).

use crate::cbor::{CborValue, ClosedMap, decode, encode_map_entries};
use crate::crypto::{Ed25519Keypair, ed25519_verify_strict};
use crate::identity::{CertSerial, ClusterId, NodeName, pubkey_sha256};
use crate::{CLOCK_SKEW_FORWARD_SECS, EXPIRY_GRACE_SECS, LEAF_EXT_OID, ProtocolError};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SerialNumber,
};
use time::OffsetDateTime;
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::{FromDer, X509Certificate, X509Version};

const MAX_LEAF_EXT_BYTES: usize = 256;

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
#[allow(clippy::too_many_arguments)]
pub fn issue_leaf_cert(
    ca_cert_der: &[u8],
    ca_key: &Ed25519Keypair,
    node_name: &NodeName,
    leaf_ed25519_pub: &[u8; 32],
    ext: &LeafExtV2,
    serial: CertSerial,
    not_before_unix: u64,
    not_after_unix: u64,
) -> Result<Vec<u8>, ProtocolError> {
    if not_after_unix <= not_before_unix {
        return Err(ProtocolError::Timestamp("not_after must exceed not_before"));
    }
    let ca_rc_key = rcgen_keypair(ca_key)?;
    let issuer = Issuer::from_ca_cert_der(&ca_cert_der.into(), ca_rc_key)
        .map_err(|_| ProtocolError::Certificate("invalid ca certificate der"))?;

    // Construct RFC 8410 Ed25519 SubjectPublicKeyInfo DER (12-byte header + 32-byte raw pubkey).
    const SPKI_ED25519_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let mut spki = Vec::with_capacity(44);
    spki.extend_from_slice(&SPKI_ED25519_PREFIX);
    spki.extend_from_slice(leaf_ed25519_pub);
    let subject_pub = rcgen::SubjectPublicKeyInfo::from_der(&spki)
        .map_err(|_| ProtocolError::Certificate("invalid leaf ed25519 spki"))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, node_name.as_str());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    params.serial_number = Some(SerialNumber::from_slice(&serial.to_der_integer_bytes()));
    params.not_before = to_odt(not_before_unix)?;
    params.not_after = to_odt(not_after_unix)?;
    let mut ce = CustomExtension::from_oid_content(LEAF_EXT_OID, ext.encode()?);
    ce.set_criticality(false);
    params.custom_extensions = vec![ce];

    let cert = params
        .signed_by(&subject_pub, &issuer)
        .map_err(|_| ProtocolError::Certificate("leaf cert signing failed"))?;
    Ok(cert.der().to_vec())
}

/// Extract raw 32-byte Ed25519 public key from a DER certificate's SubjectPublicKeyInfo.
pub fn extract_raw_ed25519_pubkey(cert_der: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|_| ProtocolError::Certificate("invalid x509 der"))?;
    // OID 1.3.101.112 = id-Ed25519
    let ed_oid = Oid::from(&[1, 3, 101, 112])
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

/// Verify a leaf certificate against the cluster CA following §5.4 step 5 and §6.1.
pub fn verify_leaf_cert(
    ca_cert_der: &[u8],
    leaf_cert_der: &[u8],
    expected_node: &NodeName,
    now_unix: u64,
) -> Result<VerifiedLeafCert, ProtocolError> {
    if leaf_cert_der.is_empty() || leaf_cert_der.len() > 2048 {
        return Err(ProtocolError::Certificate("leaf cert size out of bounds"));
    }
    let ca_pub = extract_raw_ed25519_pubkey(ca_cert_der)?;
    let (_, leaf) = X509Certificate::from_der(leaf_cert_der)
        .map_err(|_| ProtocolError::Certificate("invalid leaf x509 der"))?;

    if leaf.version() != X509Version::V3 {
        return Err(ProtocolError::Certificate("leaf cert must be x509 v3"));
    }

    let ed_oid = Oid::from(&[1, 3, 101, 112])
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

    // KeyUsage: digitalSignature.
    match leaf.key_usage() {
        Ok(Some(ku)) if ku.value.digital_signature() => {}
        _ => {
            return Err(ProtocolError::Certificate(
                "leaf KeyUsage must include digitalSignature",
            ));
        }
    }

    // EKU: clientAuth + serverAuth.
    match leaf.extended_key_usage() {
        Ok(Some(eku)) if eku.value.client_auth && eku.value.server_auth => {}
        _ => {
            return Err(ProtocolError::Certificate(
                "leaf EKU must include clientAuth and serverAuth",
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

    // LeafExtV2 extension (must exist exactly once and be valid).
    let ext_oid = Oid::from(LEAF_EXT_OID)
        .map_err(|_| ProtocolError::Certificate("leaf ext oid construction failed"))?;
    let mut found_ext: Option<&[u8]> = None;
    for ext in leaf.extensions() {
        if ext.oid == ext_oid {
            if found_ext.is_some() {
                return Err(ProtocolError::Certificate("duplicate LeafExtV2 extension"));
            }
            found_ext = Some(ext.value);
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
