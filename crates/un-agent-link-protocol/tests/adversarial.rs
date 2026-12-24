//! Conformance and adversarial tests for UN-AgentLink Protocol v2 (`docs/protocol.md` §9).

use un_agent_link_protocol::cbor::{CborValue, decode, encode};
use un_agent_link_protocol::cert::{LeafExtV2, generate_ca, issue_leaf_cert, verify_leaf_cert};
use un_agent_link_protocol::compression::{compress_single_frame, decompress_strict};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes, sha256};
use un_agent_link_protocol::envelope::{
    CachedOutcome, RecipientHpkeKeys, ReplayCache, ReplayCheck, SealEnvelopeParams,
    SignedEnvelopeV2, seal_envelope, sign_ack, verify_ack, verify_and_open_envelope,
};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, SafeFilename, pubkey_sha256,
};
use un_agent_link_protocol::onboarding::{
    ApproveAdmin, ApproveWaiterSession, CertBundlePlaintextV2, OnboardingFrame, Spake2Issuer,
    Spake2Joiner, validate_invite_pin, verify_enrolled_bundle,
};
use un_agent_link_protocol::payloads::{
    ArtifactV2, CaBackupPlaintextV2, CaBackupV2, DeliverKind, DeliverV2, ProgressV2, RenewCommitV2,
    RenewRequestV2, RenewResponseV2,
};
use un_agent_link_protocol::state::{
    CertEpochV2, IssuanceEventV2, IssuanceKind, IssuanceSet, IssuerEpochV2, RevocationEntryV2,
    RevocationScope, RevocationSet,
};
use un_agent_link_protocol::{
    AckStatus, AckSubcode, HPKE_KEY_GRACE_SECS, ProtocolError, Purpose, auto_renew_threshold_secs,
};

struct TestNode {
    name: NodeName,
    ed: Ed25519Keypair,
    enc: X25519Secret,
    serial: CertSerial,
    cert_der: Vec<u8>,
}

struct TestCluster {
    id: ClusterId,
    ca_der: Vec<u8>,
    ca_pem: String,
    ca_pub: [u8; 32],
    ca_key: Ed25519Keypair,
    now: u64,
}

impl TestCluster {
    fn new(now: u64) -> Self {
        let id = ClusterId(random_bytes::<16>().unwrap());
        let ca = generate_ca(id, now - 60, now + 86_400 * 365).unwrap();
        let ca_pub = ca.keypair.public_bytes();
        Self {
            id,
            ca_der: ca.cert_der,
            ca_pem: ca.cert_pem,
            ca_pub,
            ca_key: ca.keypair,
            now,
        }
    }

    fn issue_node(&self, name: &str, cert_seq: u64) -> TestNode {
        let node_name = NodeName::parse(name).unwrap();
        let ed = Ed25519Keypair::generate().unwrap();
        let enc = X25519Secret::generate().unwrap();
        let mut sb = random_bytes::<16>().unwrap();
        sb[0] &= 0x7F;
        if sb.iter().all(|b| *b == 0) {
            sb[15] = 1;
        }
        let serial = CertSerial::from_bytes(sb).unwrap();
        let ext = LeafExtV2 {
            enc_x25519_pub: enc.public_bytes(),
            cert_seq,
            initial_pubkey_sha256: pubkey_sha256(&ed.public_bytes()),
        };
        let cert_der = issue_leaf_cert(
            &self.ca_der,
            &self.ca_key,
            &node_name,
            &ed.public_bytes(),
            &ext,
            serial,
            self.now - 60,
            self.now + 86_400 * 30,
        )
        .unwrap();
        TestNode {
            name: node_name,
            ed,
            enc,
            serial,
            cert_der,
        }
    }
}

#[test]
fn strict_cbor_rejections() {
    // Non-shortest uint (23 encoded as 0x18 0x17).
    assert!(decode(&[0x18, 0x17], 64).is_err());
    // Indefinite array.
    assert!(decode(&[0x9F, 0x01, 0xFF], 64).is_err());
    // Negative integer.
    assert!(decode(&[0x20], 64).is_err());
    // CBOR tag.
    assert!(decode(&[0xC0, 0x60], 64).is_err());
    // null & undefined & float.
    assert!(decode(&[0xF6], 64).is_err());
    assert!(decode(&[0xF7], 64).is_err());
    assert!(decode(&[0xF9, 0x00, 0x00], 64).is_err());
    // Unsorted map keys {2: 1, 1: 1}.
    assert!(decode(&[0xA2, 0x02, 0x01, 0x01, 0x01], 64).is_err());
    // Duplicate map keys {1: 1, 1: 2}.
    assert!(decode(&[0xA2, 0x01, 0x01, 0x01, 0x02], 64).is_err());
    // Trailing bytes.
    assert!(decode(&[0x01, 0x02], 64).is_err());
    // Nesting depth 16 allowed, 17 rejected.
    let mut d16 = CborValue::Uint(1);
    for _ in 0..16 {
        d16 = CborValue::Array(vec![d16]);
    }
    let e16 = encode(&d16).unwrap();
    assert!(decode(&e16, 128).is_ok());
    let mut d17 = e16.clone();
    d17.insert(0, 0x81);
    assert!(decode(&d17, 128).is_err());
}

#[test]
fn strict_zstd_rejections_and_roundtrip() {
    let input = vec![b'A'; 4096];
    let comp = compress_single_frame(&input);
    assert!(comp.len() < input.len());
    assert_eq!(
        decompress_strict(
            &comp,
            input.len(),
            Purpose::Artifact.max_decoded_payload_bytes()
        )
        .unwrap(),
        input
    );

    // Trailing bytes rejected.
    let mut with_tail = comp.clone();
    with_tail.push(0x00);
    assert!(
        decompress_strict(
            &with_tail,
            input.len(),
            Purpose::Artifact.max_decoded_payload_bytes()
        )
        .is_err()
    );

    // Skippable frame rejected.
    assert!(decompress_strict(&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0], 100, 1024).is_err());

    // Non-shrinking rejected.
    assert!(
        decompress_strict(
            &comp,
            comp.len(),
            Purpose::Artifact.max_decoded_payload_bytes()
        )
        .is_err()
    );

    // Mismatched expected_len rejected.
    assert!(
        decompress_strict(
            &comp,
            input.len() - 1,
            Purpose::Artifact.max_decoded_payload_bytes()
        )
        .is_err()
    );

    // Oversized window rejected when max_decoded_size < frame window.
    assert!(decompress_strict(&comp, input.len(), 8_192).is_err());
}

#[test]
fn envelope_hpke_rotation_ack_reuse_and_revocation() {
    let c = TestCluster::new(1_798_000_000);
    let alpha = c.issue_node("alpha", 0);
    let beta_old = c.issue_node("beta", 0);
    let gamma = c.issue_node("gamma", 0);
    let beta_new = c.issue_node("beta", 1);

    let req_id = RequestId::parse("0123456789abcdef0123456789abcdef").unwrap();
    let deliver = DeliverV2 {
        kind: DeliverKind::Ask,
        transfer_id: random_bytes::<16>().unwrap(),
        request_id: req_id,
        from_mailbox_id: MailboxId::parse("codex").unwrap(),
        to_mailbox_id: MailboxId::parse("antigravity").unwrap(),
        body_utf8: "confidential consultation".into(),
        consultation_expires_at: c.now + 1800,
        from_banner: Some("Alpha".into()),
    };
    let inner = deliver.encode().unwrap();

    // Encrypt to beta_old X25519 key.
    let (env, raw) = seal_envelope(SealEnvelopeParams {
        purpose: Purpose::Deliver,
        cluster_id: c.id,
        sender_node: &alpha.name,
        sender_cert_der: &alpha.cert_der,
        sender_key: &alpha.ed,
        target_node: Some(&beta_old.name),
        recipient_x25519_pub: Some(&beta_old.enc.public_bytes()),
        allow_artifact_compression: false,
        issued_at: c.now,
        ttl_secs: 3600,
        nonce: None,
        inner_cbor: &inner,
    })
    .unwrap();

    // Unknown outer key rejected.
    let mut bad_outer = raw.clone();
    assert!(SignedEnvelopeV2::decode_closed(&bad_outer, Purpose::Deliver).is_ok());
    bad_outer.push(0x00);
    assert!(SignedEnvelopeV2::decode_closed(&bad_outer, Purpose::Deliver).is_err());

    let mut rev = RevocationSet::new();
    let iss = IssuanceSet::new();

    // Gamma cannot decrypt beta's HPKE payload.
    let gamma_keys = RecipientHpkeKeys {
        active: &gamma.enc,
        previous: None,
    };
    assert!(matches!(
        verify_and_open_envelope(
            &raw,
            Purpose::Deliver,
            c.id,
            &beta_new.name,
            &c.ca_der,
            &rev,
            &iss,
            Some(&gamma_keys),
            c.now
        ),
        Err(ProtocolError::StaleRecipientKey)
    ));

    // Beta CAN decrypt within 2_160 s grace window after rotation.
    let beta_keys = RecipientHpkeKeys {
        active: &beta_new.enc,
        previous: Some((&beta_old.enc, c.now + HPKE_KEY_GRACE_SECS)),
    };
    let opened = verify_and_open_envelope(
        &raw,
        Purpose::Deliver,
        c.id,
        &beta_new.name,
        &c.ca_der,
        &rev,
        &iss,
        Some(&beta_keys),
        c.now + 600,
    )
    .unwrap();
    assert_eq!(DeliverV2::decode(&opened.inner_cbor).unwrap(), deliver);

    // After grace expires, returns StaleRecipientKey.
    assert!(matches!(
        verify_and_open_envelope(
            &raw,
            Purpose::Deliver,
            c.id,
            &beta_new.name,
            &c.ca_der,
            &rev,
            &iss,
            Some(&beta_keys),
            c.now + HPKE_KEY_GRACE_SECS + 1
        ),
        Err(ProtocolError::StaleRecipientKey)
    ));

    // Three-party ACK reuse rejected (matching request_nonce, wrong request_hash).
    let (_, ack_raw) = sign_ack(
        Purpose::Deliver,
        c.id,
        &beta_new.name,
        &beta_new.cert_der,
        &beta_new.ed,
        &alpha.name,
        env.nonce,
        opened.request_hash,
        AckStatus::Ok,
        AckSubcode::None,
        c.now,
        Vec::new(),
    )
    .unwrap();
    assert!(
        verify_ack(
            &ack_raw,
            Purpose::Deliver,
            c.id,
            &alpha.name,
            &beta_new.name,
            env.nonce,
            opened.request_hash,
            c.now,
            &c.ca_der,
            &rev,
            c.now
        )
        .is_ok()
    );
    assert!(matches!(
        verify_ack(
            &ack_raw,
            Purpose::Deliver,
            c.id,
            &alpha.name,
            &beta_new.name,
            env.nonce,
            [0xAA; 32],
            c.now,
            &c.ca_der,
            &rev,
            c.now
        ),
        Err(ProtocolError::ReplayMismatch)
    ));

    // Replay cache rejects differing request_hash and never caches Overloaded.
    let mut rc = ReplayCache::new(4);
    assert_eq!(
        rc.begin(
            &alpha.name,
            Purpose::Deliver,
            env.nonce,
            opened.request_hash,
            env.expires_at,
            c.now
        )
        .unwrap(),
        ReplayCheck::Proceed
    );
    rc.finish(
        &alpha.name,
        Purpose::Deliver,
        env.nonce,
        CachedOutcome {
            status: AckStatus::Overloaded,
            subcode: AckSubcode::None,
            detail_cbor: vec![],
        },
    );
    assert_eq!(
        rc.begin(
            &alpha.name,
            Purpose::Deliver,
            env.nonce,
            opened.request_hash,
            env.expires_at,
            c.now
        )
        .unwrap(),
        ReplayCheck::Proceed
    );
    rc.finish(
        &alpha.name,
        Purpose::Deliver,
        env.nonce,
        CachedOutcome {
            status: AckStatus::Ok,
            subcode: AckSubcode::None,
            detail_cbor: vec![],
        },
    );
    assert!(matches!(
        rc.begin(
            &alpha.name,
            Purpose::Deliver,
            env.nonce,
            [0xBB; 32],
            env.expires_at,
            c.now
        ),
        Err(ProtocolError::ReplayMismatch)
    ));

    // Revoking beta_old's serial rejects old cert only, NOT beta_new.
    let rev_old = RevocationEntryV2::sign(
        &c.ca_key,
        c.id,
        RevocationScope::Certificate,
        beta_old.name.clone(),
        None,
        Some(beta_old.serial),
        NodeName::parse("alpha").unwrap(),
        c.now,
        "rotated".into(),
        c.now + 86_400,
    )
    .unwrap();
    rev.insert_verified(rev_old, &c.ca_pub, c.id).unwrap();
    assert!(rev.is_revoked(
        &beta_old.name,
        &pubkey_sha256(&beta_old.ed.public_bytes()),
        beta_old.serial,
        c.now
    ));
    assert!(!rev.is_revoked(
        &beta_new.name,
        &pubkey_sha256(&beta_new.ed.public_bytes()),
        beta_new.serial,
        c.now
    ));
    // Deterministic pruning past cert_not_after + 86_400.
    assert_eq!(rev.prune(c.now + 86_400 * 2 + 1), 1);
    assert!(rev.is_empty());
}

#[test]
fn spate2_invite_and_3stage_sas_cap() {
    let c = TestCluster::new(1_798_000_000);
    let admin = NodeName::parse("alpha").unwrap();
    let joiner_name = NodeName::parse("laptop").unwrap();
    let invite_id = random_bytes::<16>().unwrap();
    let ca_hash = pubkey_sha256(&c.ca_pub);
    let code = "482-917";

    // Multi-use invite requires CA pin.
    assert!(validate_invite_pin(5, None).is_err());
    assert!(validate_invite_pin(5, Some(ca_hash)).is_ok());

    let j_ed = Ed25519Keypair::generate().unwrap();
    let j_enc = X25519Secret::generate().unwrap();
    let (joiner, hello) = Spake2Joiner::start(
        c.id,
        invite_id,
        joiner_name.clone(),
        admin.clone(),
        &j_ed,
        j_enc.public_bytes(),
        code,
        Some(ca_hash),
    )
    .unwrap();

    // Framing roundtrip check.
    let framed = hello.encode_framed().unwrap();
    assert_eq!(
        OnboardingFrame::decode_framed(&framed, 4096).unwrap(),
        hello
    );

    // Wrong code fails at PakeConfirm without releasing cert.
    let (mut bad_issuer, bad_reply) =
        Spake2Issuer::accept_hello(c.id, invite_id, &admin, ca_hash, "999-999", &hello, 5).unwrap();
    let OnboardingFrame::PakeReply {
        pb,
        ca_pubkey_hash,
        server_nonce,
    } = bad_reply
    else {
        panic!()
    };
    let (confirm, keys) = joiner
        .handle_reply(pb, ca_pubkey_hash, server_nonce)
        .unwrap();
    let node_cert = c.issue_node("laptop", 0).cert_der;
    let dummy_bundle = CertBundlePlaintextV2 {
        cluster_id: c.id,
        admin_node: admin.clone(),
        ca_pem: c.ca_pem.as_bytes().to_vec(),
        node_cert_der: node_cert,
        issuer_epoch: IssuerEpochV2::sign(&c.ca_key, c.id, 1, admin.clone(), c.now).unwrap(),
        cert_epoch: CertEpochV2::sign(&c.ca_key, c.id, 1, c.now).unwrap(),
        revocation_entry_count: 0,
        revocation_set_hash: RevocationSet::new().set_hash(),
        issuance_event_count: 0,
        issuance_set_hash: IssuanceSet::new().set_hash(),
        cluster_description: "test".into(),
    };
    assert!(
        bad_issuer
            .verify_confirm_and_seal_bundle(&confirm, &dummy_bundle)
            .is_err()
    );
    let _ = keys;

    // Valid SPAKE2 invite roundtrip.
    let (joiner2, hello2) = Spake2Joiner::start(
        c.id,
        invite_id,
        joiner_name.clone(),
        admin.clone(),
        &j_ed,
        j_enc.public_bytes(),
        code,
        Some(ca_hash),
    )
    .unwrap();
    let (mut issuer, reply) =
        Spake2Issuer::accept_hello(c.id, invite_id, &admin, ca_hash, code, &hello2, 5).unwrap();
    let OnboardingFrame::PakeReply {
        pb,
        ca_pubkey_hash,
        server_nonce,
    } = reply
    else {
        panic!()
    };
    let (confirm2, keys2) = joiner2
        .handle_reply(pb, ca_pubkey_hash, server_nonce)
        .unwrap();
    let ext = LeafExtV2 {
        enc_x25519_pub: j_enc.public_bytes(),
        cert_seq: 0,
        initial_pubkey_sha256: pubkey_sha256(&j_ed.public_bytes()),
    };
    let cert_der = issue_leaf_cert(
        &c.ca_der,
        &c.ca_key,
        &joiner_name,
        &j_ed.public_bytes(),
        &ext,
        CertSerial::from_bytes([1; 16]).unwrap(),
        c.now - 60,
        c.now + 86_400,
    )
    .unwrap();
    let bundle = CertBundlePlaintextV2 {
        node_cert_der: cert_der.clone(),
        ..dummy_bundle.clone()
    };
    let cert_resp = issuer
        .verify_confirm_and_seal_bundle(&confirm2, &bundle)
        .unwrap();
    let OnboardingFrame::PakeCertResponse { cb, blob } = cert_resp else {
        panic!()
    };
    let opened_bundle = Spake2Joiner::open_cert_response(&keys2, cb, &blob).unwrap();
    verify_enrolled_bundle(
        &opened_bundle,
        c.id,
        ca_hash,
        &joiner_name,
        &j_ed.public_bytes(),
        &j_enc.public_bytes(),
        &c.ca_der,
        c.now,
    )
    .unwrap();
    let ec = Spake2Joiner::build_enroll_commit(&keys2, &cert_der);
    assert!(issuer.verify_enroll_commit(&ec, &cert_der).is_ok());

    // 3-stage SAS: repeated abort before ApproveOpen exhausts 3 slots and stops listener!
    let req = random_bytes::<16>().unwrap();
    let mut waiter = ApproveWaiterSession::new(req, joiner_name.clone());
    for i in 0..3 {
        let (_, commit) =
            ApproveAdmin::start(req, admin.clone(), joiner_name.clone(), c.id, ca_hash).unwrap();
        let _ = waiter
            .accept_commit(&commit, &j_ed, j_enc.public_bytes())
            .unwrap();
        waiter.abort_active();
        assert_eq!(waiter.attempts_remaining(), 2 - i);
    }
    assert!(waiter.is_stopped());
    let (_, commit4) =
        ApproveAdmin::start(req, admin.clone(), joiner_name.clone(), c.id, ca_hash).unwrap();
    assert!(matches!(
        waiter.accept_commit(&commit4, &j_ed, j_enc.public_bytes()),
        Err(ProtocolError::AttemptsExhausted)
    ));

    // Happy-path 3-stage committed SAS approval.
    let mut waiter2 = ApproveWaiterSession::new(req, joiner_name.clone());
    let (mut adm, commit) =
        ApproveAdmin::start(req, admin.clone(), joiner_name.clone(), c.id, ca_hash).unwrap();
    let (pending, reply) = waiter2
        .accept_commit(&commit, &j_ed, j_enc.public_bytes())
        .unwrap();
    let (admin_sas, open) = adm.handle_reply(&reply).unwrap();
    let joiner_sas = waiter2.verify_open(&pending, &open).unwrap();
    assert_eq!(admin_sas, joiner_sas.sas_code);
    let jc = ApproveWaiterSession::build_joiner_confirm(&joiner_sas);
    let resp = adm
        .confirm_and_seal_bundle(&jc, &admin_sas, &bundle)
        .unwrap();
    assert_eq!(
        ApproveWaiterSession::open_cert_response(&joiner_sas, &resp)
            .unwrap()
            .node_cert_der,
        cert_der
    );
}

#[test]
fn state_failover_backup_and_validation() {
    let c = TestCluster::new(1_798_000_000);
    let alpha = NodeName::parse("alpha").unwrap();
    let beta = NodeName::parse("beta").unwrap();

    // Equal issuer_epoch tie-break and conflict detection.
    let e_a = IssuerEpochV2::sign(&c.ca_key, c.id, 5, alpha.clone(), c.now).unwrap();
    let e_b = IssuerEpochV2::sign(&c.ca_key, c.id, 5, beta.clone(), c.now).unwrap();
    assert!(e_a.conflicts_with(&e_b));
    assert_ne!(e_a.rank_key().unwrap(), e_b.rank_key().unwrap());

    // IssuanceSet duplicate-name conflict detection.
    let mut iset = IssuanceSet::new();
    let ev1 = IssuanceEventV2::sign(
        &c.ca_key,
        c.id,
        beta.clone(),
        [1; 32],
        [1; 32],
        CertSerial::from_bytes([1; 16]).unwrap(),
        0,
        IssuanceKind::Enroll,
        c.now + 1000,
        alpha.clone(),
        1,
        c.now,
    )
    .unwrap();
    let ev2 = IssuanceEventV2::sign(
        &c.ca_key,
        c.id,
        beta.clone(),
        [2; 32],
        [2; 32],
        CertSerial::from_bytes([2; 16]).unwrap(),
        0,
        IssuanceKind::Enroll,
        c.now + 1000,
        alpha.clone(),
        1,
        c.now,
    )
    .unwrap();
    iset.insert_verified(ev1, &c.ca_pub, c.id).unwrap();
    assert!(!iset.is_conflicted(&beta));
    iset.insert_verified(ev2, &c.ca_pub, c.id).unwrap();
    assert!(iset.is_conflicted(&beta));

    // Serial normalization (leading zero pad & MSB pad).
    assert_eq!(
        CertSerial::from_asn1_integer_bytes(&[0x00, 0x80, 0x01])
            .unwrap()
            .0[14..],
        [0x80, 0x01]
    );
    assert!(CertSerial::from_asn1_integer_bytes(&[0x80, 0x01]).is_err());
    assert!(CertSerial::from_asn1_integer_bytes(&[0x00]).is_err());

    // SafeFilename rejections.
    assert!(SafeFilename::parse("report.md").is_ok());
    assert!(SafeFilename::parse("CON.txt").is_err());
    assert!(SafeFilename::parse("../secret").is_err());
    assert!(SafeFilename::parse("bad\u{202E}name.txt").is_err());
    assert!(SafeFilename::parse("a.").is_err());
    assert!(SafeFilename::parse("e\u{0301}.txt").is_err()); // non-NFC

    // Progress control chars rejection.
    let rid = RequestId::parse("0123456789abcdef0123456789abcdef").unwrap();
    assert!(
        ProgressV2 {
            request_id: rid.clone(),
            seq: 1,
            percent: Some(50),
            message: "ok".into()
        }
        .encode()
        .is_ok()
    );
    assert!(
        ProgressV2 {
            request_id: rid.clone(),
            seq: 1,
            percent: None,
            message: "bad\x1b[31m".into()
        }
        .encode()
        .is_err()
    );

    // Artifact SHA-256 verification.
    let data = b"hello artifact".to_vec();
    let art = ArtifactV2 {
        request_id: rid,
        safe_filename: SafeFilename::parse("diff.patch").unwrap(),
        sha256: sha256(&data),
        content: data,
    };
    assert_eq!(ArtifactV2::decode(&art.encode().unwrap()).unwrap(), art);

    // Renewal PoP & RenewCommitV2 omits old_cert_serial.
    let new_ed = Ed25519Keypair::generate().unwrap();
    let new_enc = X25519Secret::generate().unwrap();
    let rreq =
        RenewRequestV2::sign(c.id, &beta, [9; 16], &new_ed, new_enc.public_bytes(), 0).unwrap();
    rreq.verify_pop(c.id, &beta).unwrap();
    let rcommit = RenewCommitV2 {
        renewal_id: [9; 16],
        new_cert_sha256: [7; 32],
    };
    assert_eq!(
        RenewCommitV2::decode(&rcommit.encode().unwrap()).unwrap(),
        rcommit
    );
    let cert_epoch = CertEpochV2::sign(&c.ca_key, c.id, 1, c.now).unwrap();
    let rresp = RenewResponseV2::sign(
        &c.ca_key,
        c.id,
        beta.clone(),
        [9; 16],
        new_ed.public_bytes(),
        vec![1, 2, 3],
        cert_epoch.clone(),
        e_a.clone(),
    )
    .unwrap();
    rresp.verify(&c.ca_pub, c.id).unwrap();

    // Auto-renew threshold check.
    assert_eq!(auto_renew_threshold_secs(7 * 86_400), 7 * 43_200);
    assert_eq!(auto_renew_threshold_secs(90 * 86_400), 30 * 86_400);

    // CaBackupV2 roundtrip & policy checks.
    let backup_plain = CaBackupPlaintextV2 {
        cluster_id: c.id,
        ca_pem: c.ca_pem.as_bytes().to_vec(),
        ca_key_pkcs8: c.ca_key.to_pkcs8_der().to_vec(),
        issuer_epoch: e_a,
        cert_epoch,
        issuance_events: vec![],
        revocation_entries: vec![],
    };
    assert!(CaBackupV2::seal(&backup_plain, "short", 600_000).is_err());
    assert!(CaBackupV2::seal(&backup_plain, "long-enough-passphrase", 200_000).is_err());
    let sealed = CaBackupV2::seal(&backup_plain, "long-enough-passphrase", 600_000).unwrap();
    assert_eq!(
        CaBackupV2::open(&sealed, "long-enough-passphrase").unwrap(),
        backup_plain
    );
    assert!(CaBackupV2::open(&sealed, "wrong-passphrase-123").is_err());

    // Leaf cert verification.
    let bn = c.issue_node("gamma", 0);
    verify_leaf_cert(&c.ca_der, &bn.cert_der, &bn.name, c.now).unwrap();

    // Digest keyset pagination converges cleanly even with concurrent forward insertion.
    let mut rset = RevocationSet::new();
    for i in [2u8, 4, 6, 8] {
        let e = RevocationEntryV2::sign(
            &c.ca_key,
            c.id,
            RevocationScope::Node,
            NodeName::parse(&format!("node-{i}")).unwrap(),
            None,
            None,
            alpha.clone(),
            c.now,
            "test".into(),
            0,
        )
        .unwrap();
        rset.insert_verified(e, &c.ca_pub, c.id).unwrap();
    }
    let (p1, more1) = rset.page_after(None, 2);
    assert_eq!(p1.len(), 2);
    assert!(more1);
    let last_d = p1.last().unwrap().entry_digest().unwrap();
    let old_hash = rset.set_hash();
    // Insert a new entry concurrently during pagination.
    let extra = RevocationEntryV2::sign(
        &c.ca_key,
        c.id,
        RevocationScope::Node,
        NodeName::parse("node-extra").unwrap(),
        None,
        None,
        alpha,
        c.now,
        "concurrent".into(),
        0,
    )
    .unwrap();
    rset.insert_verified(extra, &c.ca_pub, c.id).unwrap();
    let (p2, _) = rset.page_after(Some(last_d), 10);
    assert!(p2.iter().all(|e| e.entry_digest().unwrap() > last_d));
    // Changed set_hash detects any insertion that sorted before `last_d`.
    assert_ne!(rset.set_hash(), old_hash);
}
