//! Deterministic conformance fixtures covering `docs/protocol.md` §9.1 categories.

use un_agent_link_protocol::cbor::{CborValue, decode, encode};
use un_agent_link_protocol::crypto::{Ed25519Keypair, sha256};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxKey, NodeName, pubkey_sha256,
};
use un_agent_link_protocol::onboarding::spake2_transcript_and_keys;
use un_agent_link_protocol::state::{
    IssuerEpochV2, RevocationEntryV2, RevocationScope, RevocationSet, compute_set_hash,
};
use un_agent_link_protocol::{PROTOCOL_MAJOR, PROTOCOL_MINOR, domains};

struct Fixture<'a> {
    fixture_id: &'a str,
    protocol_revision: &'a str,
    fixed_now: u64,
}

const FIXED_NOW: u64 = 1_800_000_000;
const REV: &str = "2.0.0-draft.3";

#[test]
fn deterministic_fixtures_cbor_and_identity() {
    let f = Fixture {
        fixture_id: "cbor-canonical-map-v2",
        protocol_revision: REV,
        fixed_now: FIXED_NOW,
    };
    let _ = (f.fixture_id, f.protocol_revision, f.fixed_now);
    const { assert!(PROTOCOL_MAJOR == 2 && PROTOCOL_MINOR == 0) };

    // Unsorted map input encodes deterministically in bytewise key order (1, 2, 24).
    let wire = encode(&CborValue::Map(vec![
        (24, CborValue::Uint(1)),
        (2, CborValue::Bool(true)),
        (1, CborValue::Uint(0)),
    ]))
    .unwrap();
    assert_eq!(wire, vec![0xA3, 0x01, 0x00, 0x02, 0xF5, 0x18, 0x18, 0x01]);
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
fn deterministic_fixtures_gset_and_issuer_epoch() {
    let f = Fixture {
        fixture_id: "gset-epoch-v2",
        protocol_revision: REV,
        fixed_now: FIXED_NOW,
    };
    let _ = (f.fixture_id, f.protocol_revision, f.fixed_now);

    let cluster = ClusterId([0xAB; 16]);
    let ca_key = Ed25519Keypair::from_seed([0x22; 32]);
    let ca_pub = ca_key.public_bytes();
    let admin_a = NodeName::parse("alpha").unwrap();
    let admin_b = NodeName::parse("beta").unwrap();

    // Empty set hash matches SHA-256(b"UAL-v2-set-hash\0").
    assert_eq!(RevocationSet::new().set_hash(), sha256(domains::SET_HASH));

    // Deterministic entry digest & set_hash across insertion order.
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

    // Deterministic IssuerEpochV2 tie-break.
    let ie_a = IssuerEpochV2::sign(&ca_key, cluster, 7, admin_a, FIXED_NOW).unwrap();
    let ie_b = IssuerEpochV2::sign(&ca_key, cluster, 7, admin_b, FIXED_NOW).unwrap();
    assert_eq!(ie_a.encode().unwrap(), ie_a.encode().unwrap());
    assert_ne!(ie_a.rank_key().unwrap(), ie_b.rank_key().unwrap());
}

#[test]
fn deterministic_fixture_spake2_schedule_stability() {
    let f = Fixture {
        fixture_id: "spake2-stability-v2",
        protocol_revision: REV,
        fixed_now: FIXED_NOW,
    };
    let _ = (f.fixture_id, f.protocol_revision, f.fixed_now);

    let s1 = spake2_transcript_and_keys(
        b"alpha", b"beta", &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], b"ctx",
    )
    .unwrap();
    let s2 = spake2_transcript_and_keys(
        b"alpha", b"beta", &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], b"ctx",
    )
    .unwrap();
    assert_eq!(s1.hash_tt(), s2.hash_tt());
    assert_eq!(s1.c_a(), s2.c_a());
    assert_eq!(s1.c_b(), s2.c_b());
    assert!(format!("{s1:?}").contains("[REDACTED]"));
}
