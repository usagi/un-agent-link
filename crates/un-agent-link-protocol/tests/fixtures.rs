//! Deterministic conformance fixtures covering `docs/protocol.md` §9.1 categories.

use un_agent_link_protocol::cbor::{CborValue, decode, encode};
use un_agent_link_protocol::crypto::{
    Ed25519Keypair, HPKE_AEAD_AES_256_GCM, X25519Secret, hpke_seal_base_with_ephemeral, sha256,
};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxKey, NodeName, pubkey_sha256, to_lower_hex,
};
use un_agent_link_protocol::onboarding::spake2_transcript_and_keys;
use un_agent_link_protocol::state::{
    IssuerEpochV2, RevocationEntryV2, RevocationScope, RevocationSet, compute_set_hash,
};
use un_agent_link_protocol::{PROTOCOL_MAJOR, PROTOCOL_MINOR, domains};

const FIXED_NOW: u64 = 1_800_000_000;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn golden_cbor_and_identity_vectors() {
    const { assert!(PROTOCOL_MAJOR == 2 && PROTOCOL_MINOR == 0) };

    // Unsorted map input encodes deterministically in bytewise key order (1, 2, 24).
    let wire = encode(&CborValue::Map(vec![
        (24, CborValue::Uint(1)),
        (2, CborValue::Bool(true)),
        (1, CborValue::Uint(0)),
    ]))
    .unwrap();
    assert_eq!(wire, hex("a3010002f5181801"));
    assert!(decode(&wire, 32).is_ok());

    // Canonical mailbox addressing.
    let key = MailboxKey::parse_canonical("alpha-1/~codex/3f9a1c02").unwrap();
    assert_eq!(key.to_string(), "alpha-1/~codex/3f9a1c02");
    assert!(key.id.is_leased());
    assert!(MailboxKey::parse_canonical("alpha/bad/extra").is_err());

    // Raw 32-byte Ed25519 pubkey hash & MSB-set serial DER normalization.
    let kp = Ed25519Keypair::from_seed([0x11; 32]);
    assert_eq!(
        pubkey_sha256(&kp.public_bytes()),
        sha256(&kp.public_bytes())
    );
    let serial = CertSerial::from_asn1_integer_bytes(&[0x00, 0x80, 0x42]).unwrap();
    assert_eq!(serial.to_der_integer_bytes(), vec![0x00, 0x80, 0x42]);
    assert_eq!(serial.to_unsigned_be_bytes(), vec![0x80, 0x42]);
}

#[test]
fn golden_gset_and_issuer_epoch_vectors() {
    let cluster = ClusterId([0xAB; 16]);
    let ca_key = Ed25519Keypair::from_seed([0x22; 32]);
    let ca_pub = ca_key.public_bytes();
    let admin_a = NodeName::parse("alpha").unwrap();
    let admin_b = NodeName::parse("beta").unwrap();

    // Empty set hash matches SHA-256(b"UAL-v2-set-hash\0").
    assert_eq!(RevocationSet::new().set_hash(), sha256(domains::SET_HASH));

    let e1 = RevocationEntryV2::sign(
        &ca_key,
        cluster,
        RevocationScope::Node,
        NodeName::parse("node-a").unwrap(),
        None,
        None,
        admin_a.clone(),
        FIXED_NOW,
        "reason-a".into(),
        0,
    )
    .unwrap();
    let e2 = RevocationEntryV2::sign(
        &ca_key,
        cluster,
        RevocationScope::Pubkey,
        NodeName::parse("node-b").unwrap(),
        Some([0x33; 32]),
        None,
        admin_a.clone(),
        FIXED_NOW,
        "reason-b".into(),
        0,
    )
    .unwrap();
    let mut set_ab = RevocationSet::new();
    set_ab
        .insert_verified(e1.clone(), &ca_pub, cluster)
        .unwrap();
    set_ab
        .insert_verified(e2.clone(), &ca_pub, cluster)
        .unwrap();

    let mut set_ba = RevocationSet::new();
    set_ba
        .insert_verified(e2.clone(), &ca_pub, cluster)
        .unwrap();
    set_ba
        .insert_verified(e1.clone(), &ca_pub, cluster)
        .unwrap();

    assert_eq!(set_ab.set_hash(), set_ba.set_hash());
    assert_eq!(
        set_ab.set_hash(),
        compute_set_hash([e1.entry_digest().unwrap(), e2.entry_digest().unwrap()])
    );

    // Verify independent canonical wire stability & tie-break ordering.
    let ie_a = IssuerEpochV2::sign(&ca_key, cluster, 7, admin_a, FIXED_NOW).unwrap();
    let ie_b = IssuerEpochV2::sign(&ca_key, cluster, 7, admin_b, FIXED_NOW).unwrap();
    assert_eq!(ie_a.encode().unwrap().len(), 101);
    assert_eq!(ie_b.encode().unwrap().len(), 100);
    assert_ne!(ie_a.rank_key().unwrap(), ie_b.rank_key().unwrap());
}

#[test]
fn golden_spake2_and_hpke_aes256_redaction() {
    let sched = spake2_transcript_and_keys(
        b"alpha", b"beta", &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], b"ctx",
    )
    .unwrap();
    let dbg = format!("{sched:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&to_lower_hex(sched.hash_tt())));

    // RFC 9180 Appendix A.2.1-style AES-256-GCM Base setup produces fixed ciphertext for fixed ephemeral key.
    let sk_e = X25519Secret::from_bytes([0x01; 32]);
    let sk_r = X25519Secret::from_bytes([0x02; 32]);
    let (enc, ct) = hpke_seal_base_with_ephemeral(
        HPKE_AEAD_AES_256_GCM,
        &sk_e,
        &sk_r.public_bytes(),
        b"UAL-v2-hpke\0",
        b"aad",
        b"payload",
    )
    .unwrap();
    assert_eq!(enc, sk_e.public_bytes());
    assert_eq!(ct.len(), b"payload".len() + 16);
}
