//! Conformance and adversarial tests for UN-AgentLink Protocol v2 (`docs/protocol.md` §9).

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SerialNumber,
};
use time::OffsetDateTime;
use un_agent_link_protocol::cbor::{CborValue, decode, decode_with_budget, encode};
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedRecipient, generate_ca, issue_leaf_cert, verify_leaf_cert,
};
use un_agent_link_protocol::compression::{compress_single_frame_bounded, decompress_strict};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes, sha256};
use un_agent_link_protocol::envelope::{
    CachedOutcome, PayloadV2, RecipientHpkeKeys, ReplayCache, ReplayDecision, SealEnvelopeParams,
    SignedAckV2, SignedEnvelopeV2, VerifyEnvelopeContext, open_verified, receive_envelope,
    seal_envelope, sign_ack, verify_ack, verify_envelope,
};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, SafeFilename, pubkey_sha256,
};
use un_agent_link_protocol::onboarding::{
    ApproveAdmin, ApproveWaiterSession, CertBundlePlaintextV2, EnrollmentExpectation,
    InviteAttemptLimiter, InviteMode, OnboardingFrame, OnboardingFrameStage, Spake2Issuer,
    Spake2Joiner, validate_invite_pin, verify_enrolled_bundle,
};
use un_agent_link_protocol::payloads::{
    ArtifactAckDetailV2, ArtifactV2, CaBackupPlaintextV2, CaBackupV2, DeliverKind, DeliverV2,
    InfoMessageV2, InfoSnapshotV2, ProgressV2, RenewCommitV2, RenewRequestV2, RenewResponseV2,
    SessionClaimV2, StateSyncBundleV2, StateSyncReqV2,
};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceKind, IssuanceSet, IssuerEpochStore,
    IssuerEpochV2, RevocationEntryV2, RevocationScope, RevocationSet,
};
use un_agent_link_protocol::{
    AckStatus, AckSubcode, DeliveryMode, HPKE_KEY_GRACE_SECS, LEAF_EXT_OID,
    MAX_CONSULTATION_TTL_SECS, ProtocolError, Purpose, ReceiveDecision, auto_renew_threshold_secs,
    domains,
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

    fn issue_node_with_lineage(
        &self,
        name: &str,
        cert_seq: u64,
        ed: Ed25519Keypair,
        enc: X25519Secret,
        initial_hash: [u8; 32],
        serial: CertSerial,
    ) -> TestNode {
        let node_name = NodeName::parse(name).unwrap();
        let ext = LeafExtV2 {
            enc_x25519_pub: enc.public_bytes(),
            cert_seq,
            initial_pubkey_sha256: initial_hash,
        };
        let cert_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &self.ca_der,
            ca_key: &self.ca_key,
            node_name: &node_name,
            leaf_ed25519_pub: &ed.public_bytes(),
            ext: &ext,
            serial,
            not_before_unix: self.now - 60,
            not_after_unix: self.now + 86_400 * 30,
        })
        .unwrap();
        TestNode {
            name: node_name,
            ed,
            enc,
            serial,
            cert_der,
        }
    }

    fn issue_node(&self, name: &str, cert_seq: u64) -> TestNode {
        let ed = Ed25519Keypair::generate().unwrap();
        let enc = X25519Secret::generate().unwrap();
        let mut sb = random_bytes::<16>().unwrap();
        sb[0] &= 0x7F;
        if sb.iter().all(|b| *b == 0) {
            sb[15] = 1;
        }
        let init_hash = pubkey_sha256(&ed.public_bytes());
        self.issue_node_with_lineage(
            name,
            cert_seq,
            ed,
            enc,
            init_hash,
            CertSerial::from_bytes(sb).unwrap(),
        )
    }
}

#[test]
fn strict_cbor_rejections_and_budget() {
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

    // Cumulative element budget stops oversized element counts before OOM.
    let many = CborValue::Array((0..100).map(CborValue::Uint).collect());
    let many_raw = encode(&many).unwrap();
    assert!(decode_with_budget(&many_raw, 1024, 50).is_err());
    assert!(decode_with_budget(&many_raw, 1024, 200).is_ok());
}

#[test]
fn strict_zstd_boundaries_and_rle_bomb() {
    // Roundtrip across critical boundaries (16 KiB±1, 128 KiB±1, and small purpose limits).
    for (size, cap) in [
        (4_096, Purpose::CaRenewCommit.max_decoded_payload_bytes()),
        (8_192, Purpose::CaRenewCommit.max_decoded_payload_bytes()),
        (16_383, Purpose::CaRenew.max_decoded_payload_bytes()),
        (16_384, Purpose::CaRenew.max_decoded_payload_bytes()),
        (16_385, Purpose::Info.max_decoded_payload_bytes()),
        (32_768, Purpose::Info.max_decoded_payload_bytes()),
        (131_071, Purpose::StateSync.max_decoded_payload_bytes()),
        (131_072, Purpose::StateSync.max_decoded_payload_bytes()),
        (131_073, Purpose::Artifact.max_decoded_payload_bytes()),
    ] {
        let input: Vec<u8> = (0..size).map(|i| (i % 7) as u8).collect();
        let comp = compress_single_frame_bounded(&input, cap).expect("must compress under cap");
        assert!(comp.len() < input.len());
        let dec = decompress_strict(&comp, input.len(), cap).expect("must roundtrip");
        assert_eq!(dec, input);
    }

    // Trailing bytes rejected.
    let sample = vec![b'A'; 4096];
    let comp = compress_single_frame_bounded(&sample, 8_192).unwrap();
    let mut with_tail = comp.clone();
    with_tail.push(0x00);
    assert!(decompress_strict(&with_tail, sample.len(), 8_192).is_err());

    // Skippable frame rejected.
    assert!(decompress_strict(&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0], 100, 1024).is_err());

    // Non-shrinking rejected.
    assert!(decompress_strict(&comp, comp.len(), 8_192).is_err());

    // Mismatched expected_len rejected.
    assert!(decompress_strict(&comp, sample.len() - 1, 8_192).is_err());

    // Crafted RLE bomb claiming 16 KiB single_segment window but decoding 64 KiB RLE block.
    let mut bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00]; // magic, fhd=0, wd=0 (1024B window)
    let block_size = 65_536u32;
    let bh = (block_size << 3) | (1 << 1) | 1; // RLE=1, last=1
    bomb.push((bh & 0xFF) as u8);
    bomb.push(((bh >> 8) & 0xFF) as u8);
    bomb.push(((bh >> 16) & 0xFF) as u8);
    bomb.push(b'Z');
    assert!(decompress_strict(&bomb, 4_096, 8_192).is_err());
}

#[test]
fn envelope_pipeline_unknown_key_minor_ack_and_revocation() {
    let c = TestCluster::new(1_798_000_000);
    let alpha = c.issue_node("alpha", 0);
    let beta_old = c.issue_node("beta", 0);
    let beta_new_ed = Ed25519Keypair::generate().unwrap();
    let beta_new_enc = X25519Secret::generate().unwrap();
    let beta_new = c.issue_node_with_lineage(
        "beta",
        1,
        beta_new_ed,
        beta_new_enc,
        pubkey_sha256(&beta_old.ed.public_bytes()),
        CertSerial::from_bytes([0x02; 16]).unwrap(),
    );
    let gamma = c.issue_node("gamma", 0);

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
    let payload = PayloadV2::Deliver(deliver.clone());

    let mut rev = RevocationSet::new();
    let mut iss = IssuanceSet::new();

    // Select verified recipient for beta_old (before revocation).
    let beta_old_rcpt = VerifiedRecipient::select(
        &c.ca_der,
        &beta_old.cert_der,
        &beta_old.name,
        &rev,
        &iss,
        c.now,
    )
    .unwrap();
    let sealed = seal_envelope(SealEnvelopeParams {
        cluster_id: c.id,
        sender_node: &alpha.name,
        sender_cert_der: &alpha.cert_der,
        sender_key: &alpha.ed,
        recipient: Some(&beta_old_rcpt),
        allow_artifact_compression: false,
        issued_at: c.now,
        ttl_secs: 3600,
        nonce: None,
        payload: &payload,
    })
    .unwrap();

    // Saturated timestamp overflow rejected at seal time.
    assert!(matches!(
        seal_envelope(SealEnvelopeParams {
            cluster_id: c.id,
            sender_node: &alpha.name,
            sender_cert_der: &alpha.cert_der,
            sender_key: &alpha.ed,
            recipient: Some(&beta_old_rcpt),
            allow_artifact_compression: false,
            issued_at: u64::MAX,
            ttl_secs: 60,
            nonce: None,
            payload: &payload,
        }),
        Err(ProtocolError::Timestamp(_))
    ));

    // Distinct tests: (a) trailing bytes rejected, (b) unknown outer key 19 rejected.
    let mut with_tail = sealed.encoded.clone();
    with_tail.push(0x00);
    assert!(SignedEnvelopeV2::decode_closed(&with_tail, Purpose::Deliver).is_err());

    let mut map_entries = decode(
        &sealed.encoded,
        Purpose::Deliver.max_encoded_envelope_bytes(),
    )
    .unwrap()
    .into_map()
    .unwrap();
    map_entries.push((19, CborValue::Uint(1)));
    let bad_outer_key = encode(&CborValue::Map(map_entries)).unwrap();
    assert!(SignedEnvelopeV2::decode_closed(&bad_outer_key, Purpose::Deliver).is_err());

    // Gamma cannot decrypt beta's HPKE payload; PostAuthError suggests StaleRecipientKey ACK.
    let gamma_keys = RecipientHpkeKeys {
        active: &gamma.enc,
        previous: None,
    };
    let mut rc_gamma = ReplayCache::new(4);
    let v_ctx_beta = VerifyEnvelopeContext {
        expected_purpose: Purpose::Deliver,
        expected_cluster: c.id,
        local_node: &beta_new.name,
        ca_cert_der: &c.ca_der,
        revocations: &rev,
        issuances: &iss,
        trust_state: DaemonTrustState::Healthy,
        now_unix: c.now,
    };
    match receive_envelope(
        &sealed.encoded,
        &v_ctx_beta,
        &mut rc_gamma,
        Some(&gamma_keys),
    ) {
        ReceiveDecision::Reject(post) => {
            assert_eq!(post.error, ProtocolError::StaleRecipientKey);
            assert_eq!(
                post.suggested_ack,
                Some((AckStatus::Rejected, AckSubcode::StaleRecipientKey))
            );
        }
        other => panic!("expected Reject, got {other:?}"),
    }

    // Beta CAN decrypt within 2_160 s grace window using staged verify -> replay -> open pipeline.
    let beta_keys = RecipientHpkeKeys {
        active: &beta_new.enc,
        previous: Some((&beta_old.enc, c.now + HPKE_KEY_GRACE_SECS)),
    };
    let mut rc_beta = ReplayCache::new(4);
    let v_ctx_grace = VerifyEnvelopeContext {
        now_unix: c.now + 600,
        ..v_ctx_beta
    };
    let verified = verify_envelope(&sealed.encoded, &v_ctx_grace).unwrap();
    let permit = match rc_beta.begin_verified(&verified, c.now + 600).unwrap() {
        ReplayDecision::Proceed(p) => p,
        _ => panic!("expected Proceed"),
    };
    let opened = open_verified(verified, &permit, Some(&beta_keys), c.now + 600).unwrap();
    assert_eq!(opened.payload, payload);
    rc_beta.finish(
        permit,
        CachedOutcome {
            status: AckStatus::Ok,
            subcode: AckSubcode::None,
            detail_cbor: Vec::new(),
        },
    );

    // Trust state gate blocks Deliver during BootstrapSyncRequired / RestoredHold.
    let v_ctx_hold = VerifyEnvelopeContext {
        expected_purpose: Purpose::Deliver,
        expected_cluster: c.id,
        local_node: &beta_new.name,
        ca_cert_der: &c.ca_der,
        revocations: &rev,
        issuances: &iss,
        trust_state: DaemonTrustState::RestoredHold,
        now_unix: c.now,
    };
    assert!(matches!(
        verify_envelope(&sealed.encoded, &v_ctx_hold),
        Err(e) if e.0 == ProtocolError::TrustStateDenied("inbound purpose disallowed in current trust state")
    ));

    // Three-party ACK reuse rejected and minor version preserved on wire & signature.
    let req_ctx = sealed.request_context.as_ref().unwrap();
    let meta = opened.envelope.nonce;
    let (_, ack_raw) = sign_ack(
        &un_agent_link_protocol::VerifiedEnvelopeMeta {
            purpose: Purpose::Deliver,
            cluster_id: c.id,
            sender_node: alpha.name.clone(),
            nonce: meta,
            request_hash: opened.request_hash,
            issued_at: c.now,
        },
        &beta_new.name,
        &beta_new.cert_der,
        &beta_new.ed,
        AckStatus::Ok,
        AckSubcode::None,
        c.now,
        Vec::new(),
    )
    .unwrap();
    verify_ack(&ack_raw, req_ctx, &c.ca_der, &rev, c.now).unwrap();

    // Non-zero version_minor ACK signed by a hypothetical v2.1 node MUST verify cleanly.
    let mut ack_v21 = SignedAckV2::decode_closed(&ack_raw).unwrap();
    ack_v21.version_minor = 1;
    let body_entries = vec![
        (1, CborValue::Bytes(b"UALP".to_vec())),
        (2, CborValue::Uint(2)),
        (3, CborValue::Uint(1)),
        (4, CborValue::Uint(ack_v21.purpose.code())),
        (5, CborValue::Bytes(ack_v21.cluster_id.0.to_vec())),
        (
            6,
            CborValue::Text(ack_v21.responder_node.as_str().to_owned()),
        ),
        (
            7,
            CborValue::Text(ack_v21.requester_node.as_str().to_owned()),
        ),
        (8, CborValue::Bytes(ack_v21.responder_cert_der.clone())),
        (9, CborValue::Bytes(ack_v21.request_nonce.to_vec())),
        (10, CborValue::Bytes(ack_v21.request_hash.to_vec())),
        (11, CborValue::Uint(ack_v21.status as u64)),
        (12, CborValue::Uint(ack_v21.subcode as u64)),
        (13, CborValue::Uint(ack_v21.issued_at)),
        (14, CborValue::Bytes(ack_v21.detail_cbor.clone())),
    ];
    let body = encode(&CborValue::Map(body_entries)).unwrap();
    let sig_in = [domains::ACK, &body].concat();
    ack_v21.signature = beta_new.ed.sign(&sig_in);
    let ack_v21_raw = ack_v21.encode().unwrap();
    let verified_v21 = verify_ack(&ack_v21_raw, req_ctx, &c.ca_der, &rev, c.now).unwrap();
    assert_eq!(verified_v21.version_minor, 1);

    // Revocation honors retained entries even past self-reported cert_not_after,
    // and authoritative pruning checks IssuanceEventV2.not_after.
    let beta_old_ev = IssuanceEventV2::sign(
        &c.ca_key,
        c.id,
        beta_old.name.clone(),
        pubkey_sha256(&beta_old.ed.public_bytes()),
        pubkey_sha256(&beta_old.ed.public_bytes()),
        beta_old.serial,
        0,
        IssuanceKind::Enroll,
        c.now + 86_400 * 30,
        alpha.name.clone(),
        1,
        c.now,
    )
    .unwrap();
    iss.insert_verified(beta_old_ev, &c.ca_pub, c.id).unwrap();
    let rev_early_self_report = RevocationEntryV2::sign(
        &c.ca_key,
        c.id,
        RevocationScope::Certificate,
        beta_old.name.clone(),
        None,
        Some(beta_old.serial),
        alpha.name.clone(),
        c.now,
        "rotated".into(),
        c.now + 10, // erroneously early self-reported expiry
    )
    .unwrap();
    rev.insert_verified(rev_early_self_report, &c.ca_pub, c.id)
        .unwrap();
    // Still revoked!
    assert!(rev.is_revoked(
        &beta_old.name,
        &pubkey_sha256(&beta_old.ed.public_bytes()),
        beta_old.serial
    ));
    // Authoritative prune does NOT drop it while IssuanceEventV2 says cert lives for 30 days.
    assert_eq!(rev.prune(c.now + 86_400 * 2, Some(&iss)), 0);
    // Past authoritative not_after + 86_400 it prunes cleanly.
    assert_eq!(rev.prune(c.now + 86_400 * 32, Some(&iss)), 1);
    assert!(rev.is_empty());

    // DeliverV2 consultation TTL cap enforced.
    let bad_deliver = DeliverV2 {
        consultation_expires_at: c.now + MAX_CONSULTATION_TTL_SECS + 1,
        ..deliver
    };
    assert!(bad_deliver.validate_with_envelope(c.now).is_err());

    // VerifiedRecipient rejects revoked or superseded certificates.
    let rev_old = RevocationEntryV2::sign(
        &c.ca_key,
        c.id,
        RevocationScope::Certificate,
        beta_old.name.clone(),
        None,
        Some(beta_old.serial),
        alpha.name,
        c.now,
        "rotated".into(),
        c.now + 86_400 * 30,
    )
    .unwrap();
    rev.insert_verified(rev_old, &c.ca_pub, c.id).unwrap();
    assert!(matches!(
        VerifiedRecipient::select(
            &c.ca_der,
            &beta_old.cert_der,
            &beta_old.name,
            &rev,
            &iss,
            c.now
        ),
        Err(ProtocolError::Revoked)
    ));
    assert!(
        VerifiedRecipient::select(
            &c.ca_der,
            &beta_new.cert_der,
            &beta_new.name,
            &rev,
            &iss,
            c.now
        )
        .is_ok()
    );
}

#[test]
fn onboarding_spake2_limiter_joiner_checklist_and_typestate_sas() {
    let c = TestCluster::new(1_798_000_000);
    let admin = NodeName::parse("alpha").unwrap();
    let joiner_name = NodeName::parse("laptop").unwrap();
    let invite_id = random_bytes::<16>().unwrap();
    let ca_hash = pubkey_sha256(&c.ca_pub);
    let code = "482-917";

    // Multi-use invite requires CA pin (both helper and InviteInfoResp validation).
    assert!(validate_invite_pin(5, None).is_err());
    assert!(validate_invite_pin(5, Some(ca_hash)).is_ok());
    let multi_info = OnboardingFrame::InviteInfoResp {
        cluster_id: c.id,
        invite_id,
        admin_node: admin.clone(),
        expires_at: c.now + 600,
        max_uses: 5,
    };
    assert!(
        Spake2Joiner::validate_invite_info(
            InviteMode::SingleUse {
                ca_pubkey_hash: None
            },
            &multi_info
        )
        .is_err()
    );
    assert!(
        Spake2Joiner::validate_invite_info(
            InviteMode::MultiUse {
                ca_pubkey_hash: ca_hash
            },
            &multi_info
        )
        .is_ok()
    );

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
        InviteMode::MultiUse {
            ca_pubkey_hash: ca_hash,
        },
    )
    .unwrap();

    // Framing roundtrip with stage cap.
    let framed = hello.encode_framed().unwrap();
    assert_eq!(
        OnboardingFrame::decode_framed_for_stage(&framed, OnboardingFrameStage::PreAuth).unwrap(),
        hello
    );

    // Mixed-order (non-torsion-free) SPAKE2 point MUST be rejected.
    let mut bad_limiter = InviteAttemptLimiter::new(invite_id, 5);
    let low_order = CompressedEdwardsY([0x00; 32]).decompress().unwrap();
    let mut one_wide = [0u8; 64];
    one_wide[0] = 1;
    let valid_pt = &Scalar::from_bytes_mod_order_wide(&one_wide) * ED25519_BASEPOINT_TABLE;
    let mixed_pt = (valid_pt + low_order).compress().to_bytes();
    let mixed_hello = OnboardingFrame::PakeHello {
        invite_id,
        joiner_node: joiner_name.clone(),
        joiner_ed25519_pub: j_ed.public_bytes(),
        joiner_enc_x25519_pub: j_enc.public_bytes(),
        pa: mixed_pt,
        enroll_pop_sig: [0u8; 64],
    };
    let p_mix = bad_limiter.reserve().unwrap();
    assert!(
        Spake2Issuer::accept_hello(c.id, invite_id, &admin, ca_hash, code, &mixed_hello, p_mix)
            .is_err()
    );

    // Shared limiter enforces max attempts across failures.
    let mut limiter = InviteAttemptLimiter::new(invite_id, 2);
    let permit1 = limiter.reserve().unwrap();
    let (bad_issuer, bad_reply) =
        Spake2Issuer::accept_hello(c.id, invite_id, &admin, ca_hash, "999-999", &hello, permit1)
            .unwrap();
    let OnboardingFrame::PakeReply {
        pb,
        ca_pubkey_hash,
        server_nonce,
    } = bad_reply
    else {
        panic!()
    };
    let (confirm, _keys) = joiner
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
    assert_eq!(limiter.remaining(), 1);

    // Valid SPAKE2 invite roundtrip & complete §7.3 joiner verification checklist.
    let (joiner2, hello2) = Spake2Joiner::start(
        c.id,
        invite_id,
        joiner_name.clone(),
        admin.clone(),
        &j_ed,
        j_enc.public_bytes(),
        code,
        InviteMode::MultiUse {
            ca_pubkey_hash: ca_hash,
        },
    )
    .unwrap();
    let permit2 = limiter.reserve().unwrap();
    let (issuer, reply) =
        Spake2Issuer::accept_hello(c.id, invite_id, &admin, ca_hash, code, &hello2, permit2)
            .unwrap();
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
    let cert_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &c.ca_der,
        ca_key: &c.ca_key,
        node_name: &joiner_name,
        leaf_ed25519_pub: &j_ed.public_bytes(),
        ext: &ext,
        serial: CertSerial::from_bytes([1; 16]).unwrap(),
        not_before_unix: c.now - 60,
        not_after_unix: c.now + 86_400,
    })
    .unwrap();
    let bundle = CertBundlePlaintextV2 {
        node_cert_der: cert_der.clone(),
        ..dummy_bundle
    };
    let (issued, cert_resp, refund_permit) = issuer
        .verify_confirm_and_seal_bundle(&confirm2, &bundle)
        .unwrap();
    limiter.refund(refund_permit);
    let OnboardingFrame::PakeCertResponse { cb, blob } = cert_resp else {
        panic!()
    };
    let opened_bundle = Spake2Joiner::open_cert_response(&keys2, cb, &blob).unwrap();
    let expect = EnrollmentExpectation {
        cluster_id: c.id,
        admin_node: &admin,
        ca_pubkey_hash: ca_hash,
        joiner_node: &joiner_name,
        joiner_ed25519_pub: &j_ed.public_bytes(),
        joiner_enc_x25519_pub: &j_enc.public_bytes(),
        expected_cert_seq: 0,
        expected_initial_pubkey_sha256: pubkey_sha256(&j_ed.public_bytes()),
        now_unix: c.now,
    };
    let verified_enr = verify_enrolled_bundle(&opened_bundle, &expect).unwrap();
    assert_eq!(
        verified_enr.initial_trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );
    // Reject wrong admin_node / cert_seq / initial_pubkey_sha256 / tampered ca_pem.
    let bad_admin = NodeName::parse("beta").unwrap();
    assert!(
        verify_enrolled_bundle(
            &opened_bundle,
            &EnrollmentExpectation {
                admin_node: &bad_admin,
                ..expect
            }
        )
        .is_err()
    );
    assert!(
        verify_enrolled_bundle(
            &opened_bundle,
            &EnrollmentExpectation {
                expected_cert_seq: 1,
                ..expect
            }
        )
        .is_err()
    );
    assert!(
        verify_enrolled_bundle(
            &opened_bundle,
            &EnrollmentExpectation {
                expected_initial_pubkey_sha256: [0xEE; 32],
                ..expect
            }
        )
        .is_err()
    );
    let other_ca = generate_ca(c.id, c.now - 60, c.now + 86_400).unwrap();
    let mut bad_pem_bundle = opened_bundle;
    bad_pem_bundle.ca_pem = other_ca.cert_pem.as_bytes().to_vec();
    assert!(verify_enrolled_bundle(&bad_pem_bundle, &expect).is_err());

    let ec = Spake2Joiner::build_enroll_commit(&keys2, &cert_der);
    assert!(issued.verify_enroll_commit(&ec, &cert_der).is_ok());

    // 3-stage SAS: repeated abort before ApproveOpen exhausts 3 slots and stops listener.
    let req = random_bytes::<16>().unwrap();
    let mut waiter = ApproveWaiterSession::new(req, joiner_name.clone());
    for i in 0..3 {
        let (_, commit) =
            ApproveAdmin::start(req, admin.clone(), joiner_name.clone(), c.id, ca_hash).unwrap();
        let (pending, _) = waiter
            .accept_commit(&commit, &j_ed, j_enc.public_bytes())
            .unwrap();
        if i == 2 {
            assert!(waiter.is_exhausted());
            assert!(!waiter.is_stopped()); // 3rd handshake still active!
        }
        // Invalid open clears active generation automatically.
        let bad_open = OnboardingFrame::ApproveOpen {
            admin_x25519_pub: [0x00; 32],
            r_a: [0x00; 32],
        };
        assert!(waiter.verify_open(pending, &bad_open).is_err());
        assert_eq!(waiter.attempts_remaining(), 2 - i);
    }
    assert!(waiter.is_stopped());
    let (_, commit4) =
        ApproveAdmin::start(req, admin.clone(), joiner_name.clone(), c.id, ca_hash).unwrap();
    assert!(matches!(
        waiter.accept_commit(&commit4, &j_ed, j_enc.public_bytes()),
        Err(ProtocolError::AttemptsExhausted)
    ));

    // Happy-path 3-stage committed SAS approval with typestate single-use reply & k_commit.
    let mut waiter2 = ApproveWaiterSession::new(req, joiner_name.clone());
    let (adm, commit) = ApproveAdmin::start(req, admin, joiner_name, c.id, ca_hash).unwrap();
    let (pending, reply) = waiter2
        .accept_commit(&commit, &j_ed, j_enc.public_bytes())
        .unwrap();
    let (adm_opened, admin_sas, open) = adm.handle_reply(&reply).unwrap();
    let joiner_sas = waiter2.verify_open(pending, &open).unwrap();
    assert_eq!(admin_sas, joiner_sas.sas_code);
    let jc = ApproveWaiterSession::build_joiner_confirm(&joiner_sas);
    let (adm_issued, resp) = adm_opened
        .confirm_and_seal_bundle(&jc, &admin_sas, &bundle)
        .unwrap();
    assert_eq!(
        ApproveWaiterSession::open_cert_response(&joiner_sas, &resp)
            .unwrap()
            .node_cert_der,
        cert_der
    );
    let approve_ec = ApproveWaiterSession::build_enroll_commit(&joiner_sas, &cert_der);
    assert!(
        adm_issued
            .verify_enroll_commit(&approve_ec, &cert_der)
            .is_ok()
    );
}

#[test]
fn state_conflict_resolution_failover_backup_cert_and_validation() {
    let c = TestCluster::new(1_798_000_000);
    let alpha = NodeName::parse("alpha").unwrap();
    let beta = NodeName::parse("beta").unwrap();

    // IssuerEpochStore deterministic tie-break, conflict halt, and next_promote_epoch.
    let e_a = IssuerEpochV2::sign(&c.ca_key, c.id, 5, alpha.clone(), c.now).unwrap();
    let e_b = IssuerEpochV2::sign(&c.ca_key, c.id, 5, beta.clone(), c.now).unwrap();
    assert!(e_a.conflicts_with(&e_b));
    let mut store = IssuerEpochStore::new();
    store.insert_verified(e_a.clone(), &c.ca_pub, c.id).unwrap();
    assert!(store.can_issue(&alpha, DaemonTrustState::Healthy));
    assert!(!store.can_issue(&alpha, DaemonTrustState::RestoredHold));
    store.insert_verified(e_b, &c.ca_pub, c.id).unwrap();
    assert!(matches!(
        store.current_active(),
        Err(ProtocolError::EpochConflict)
    ));
    assert!(!store.can_issue(&alpha, DaemonTrustState::Healthy));
    assert_eq!(store.next_promote_epoch().unwrap(), 6);

    // IssuanceSet duplicate-name conflict clears once unwanted cert is revoked!
    let mut rev = RevocationSet::new();
    let mut iset = IssuanceSet::new();
    let s1 = CertSerial::from_bytes([1; 16]).unwrap();
    let s2 = CertSerial::from_bytes([2; 16]).unwrap();
    let ev1 = IssuanceEventV2::sign(
        &c.ca_key,
        c.id,
        beta.clone(),
        [1; 32],
        [1; 32],
        s1,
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
        s2,
        0,
        IssuanceKind::Enroll,
        c.now + 1000,
        alpha.clone(),
        1,
        c.now,
    )
    .unwrap();
    iset.insert_verified(ev1, &c.ca_pub, c.id).unwrap();
    assert!(!iset.is_conflicted_at(&beta, &rev, c.now));
    iset.insert_verified(ev2.clone(), &c.ca_pub, c.id).unwrap();
    assert!(iset.is_conflicted_at(&beta, &rev, c.now));
    let revoke_ev2 = RevocationEntryV2::sign_for_issuance_event(
        &c.ca_key,
        c.id,
        &ev2,
        alpha.clone(),
        c.now,
        "resolved duplicate".into(),
    )
    .unwrap();
    rev.insert_verified(revoke_ev2, &c.ca_pub, c.id).unwrap();
    assert!(!iset.is_conflicted_at(&beta, &rev, c.now));

    // Serial normalization & true DER INTEGER padding when top byte has MSB set.
    let s_msb = CertSerial::from_asn1_integer_bytes(&[0x00, 0x80, 0x01]).unwrap();
    assert_eq!(&s_msb.as_bytes()[14..], &[0x80, 0x01]);
    assert_eq!(s_msb.to_unsigned_be_bytes(), vec![0x80, 0x01]);
    assert_eq!(s_msb.to_der_integer_bytes(), vec![0x00, 0x80, 0x01]);
    assert!(CertSerial::from_asn1_integer_bytes(&[0x80, 0x01]).is_err());
    assert!(CertSerial::from_asn1_integer_bytes(&[0x00]).is_err());

    // SafeFilename & invisible/reserved Windows device names.
    assert!(SafeFilename::parse("report.md").is_ok());
    assert!(SafeFilename::parse("CON.txt").is_err());
    assert!(SafeFilename::parse("CON .txt").is_err());
    assert!(SafeFilename::parse("CONIN$").is_err());
    assert!(SafeFilename::parse("COM\u{00B9}.txt").is_err());
    assert!(SafeFilename::parse("../secret").is_err());
    assert!(SafeFilename::parse("bad\u{202E}name.txt").is_err());
    assert!(SafeFilename::parse("bad\u{2060}name.txt").is_err());
    assert!(SafeFilename::parse("a.").is_err());
    assert!(SafeFilename::parse("e\u{0301}.txt").is_err()); // non-NFC

    // ArtifactAckDetailV2 enforces SafeFilename on decode as well.
    let bad_ack_detail = encode(&CborValue::Map(vec![
        (1, CborValue::Text("../../etc/passwd".into())),
        (2, CborValue::Bytes(vec![0; 32])),
    ]))
    .unwrap();
    assert!(ArtifactAckDetailV2::decode(&bad_ack_detail).is_err());

    // InfoSnapshotV2 encode/decode symmetry & reply nonce validation.
    let snap = InfoSnapshotV2 {
        snapshot_generation: 1,
        snapshot_seq: 1,
        snapshot_expires_at: c.now + 120,
        node_description: "demo".into(),
        tags: vec!["lab".into()],
        fixed_mailboxes: vec![MailboxId::parse("codex").unwrap()],
        active_sessions: vec![SessionClaimV2 {
            mailbox_id: MailboxId::parse("codex").unwrap(),
            banner: "ok".into(),
            expires_at: c.now + 60,
            delivery_mode: DeliveryMode::InboxOnly,
        }],
        revocation_entry_count: 0,
        revocation_set_hash: RevocationSet::new().set_hash(),
        issuance_event_count: 0,
        issuance_set_hash: IssuanceSet::new().set_hash(),
        issuer_epoch: None,
        cert_epoch: None,
        in_reply_to: Some([0x42; 16]),
    };
    assert!(snap.validate_for_put().is_err());
    assert!(snap.validate_for_reply([0x42; 16]).is_ok());
    let snap_raw = InfoMessageV2::Snapshot(Box::new(snap.clone()))
        .encode()
        .unwrap();
    assert_eq!(
        InfoMessageV2::decode(&snap_raw).unwrap(),
        InfoMessageV2::Snapshot(Box::new(snap))
    );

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

    // Full semantic RenewResponseV2 verification against a real CA-issued renewed certificate.
    let old_beta = c.issue_node("beta", 0);
    let old_leaf = verify_leaf_cert(&c.ca_der, &old_beta.cert_der, &beta, c.now).unwrap();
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
    let new_cert = c.issue_node_with_lineage(
        "beta",
        1,
        Ed25519Keypair::from_seed(*new_ed.seed_bytes()),
        X25519Secret::from_bytes(*new_enc.to_bytes()),
        old_leaf.ext.initial_pubkey_sha256,
        CertSerial::from_bytes([0x09; 16]).unwrap(),
    );
    let cert_epoch = CertEpochV2::sign(&c.ca_key, c.id, 1, c.now).unwrap();
    let rresp = RenewResponseV2::sign(
        &c.ca_key,
        c.id,
        beta,
        [9; 16],
        new_ed.public_bytes(),
        new_cert.cert_der,
        cert_epoch.clone(),
        e_a.clone(),
    )
    .unwrap();
    let verified_new = rresp
        .verify_for_request(&rreq, &old_leaf, &c.ca_der, c.id, c.now)
        .unwrap();
    assert_eq!(verified_new.ext.cert_seq, 1);

    // Dummy bytes MUST fail verify_for_request.
    let bad_resp = RenewResponseV2::sign(
        &c.ca_key,
        c.id,
        old_beta.name,
        [9; 16],
        new_ed.public_bytes(),
        vec![1, 2, 3],
        cert_epoch.clone(),
        e_a.clone(),
    )
    .unwrap();
    assert!(
        bad_resp
            .verify_for_request(&rreq, &old_leaf, &c.ca_der, c.id, c.now)
            .is_err()
    );

    // Auto-renew threshold check.
    assert_eq!(auto_renew_threshold_secs(7 * 86_400), 7 * 43_200);
    assert_eq!(auto_renew_threshold_secs(90 * 86_400), 30 * 86_400);

    // CaBackupV2 verify enforces CA key match and RestoredHold state.
    let backup_plain = CaBackupPlaintextV2 {
        cluster_id: c.id,
        ca_pem: c.ca_pem.as_bytes().to_vec(),
        ca_key_pkcs8: c.ca_key.to_pkcs8_der().to_vec(),
        issuer_epoch: e_a,
        cert_epoch,
        issuance_events: vec![],
        revocation_entries: vec![],
    };
    assert!(format!("{backup_plain:?}").contains("[REDACTED]"));
    assert!(CaBackupV2::seal(&backup_plain, "short", 600_000).is_err());
    assert!(CaBackupV2::seal(&backup_plain, "long-enough-passphrase", 200_000).is_err());
    let sealed = CaBackupV2::seal(&backup_plain, "long-enough-passphrase", 600_000).unwrap();
    let restored = CaBackupV2::open(&sealed, "long-enough-passphrase")
        .unwrap()
        .verify(c.now)
        .unwrap();
    assert_eq!(
        restored.initial_trust_state(),
        DaemonTrustState::RestoredHold
    );
    assert!(CaBackupV2::open(&sealed, "wrong-passphrase-123").is_err());

    // X.509 strictness: trailing DER, critical LeafExtV2, and extra KeyUsage rejected.
    let bn = c.issue_node("gamma", 0);
    let mut cert_with_tail = bn.cert_der.clone();
    cert_with_tail.push(0x00);
    assert!(verify_leaf_cert(&c.ca_der, &cert_with_tail, &bn.name, c.now).is_err());

    let ca_rc_key = KeyPair::from_pkcs8_der_and_sign_algo(
        &c.ca_key.to_pkcs8_der().as_slice().into(),
        &PKCS_ED25519,
    )
    .unwrap();
    let issuer = Issuer::from_ca_cert_der(&c.ca_der.as_slice().into(), ca_rc_key).unwrap();
    let bad_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut bad_params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "delta");
    bad_params.distinguished_name = dn;
    bad_params.is_ca = IsCa::ExplicitNoCa;
    bad_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    bad_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    bad_params.serial_number = Some(SerialNumber::from_slice(&[3]));
    bad_params.not_before = OffsetDateTime::from_unix_timestamp((c.now - 60) as i64).unwrap();
    bad_params.not_after = OffsetDateTime::from_unix_timestamp((c.now + 3600) as i64).unwrap();
    let ext_bytes = LeafExtV2 {
        enc_x25519_pub: [1; 32],
        cert_seq: 0,
        initial_pubkey_sha256: [2; 32],
    }
    .encode()
    .unwrap();
    let mut ce = CustomExtension::from_oid_content(LEAF_EXT_OID, ext_bytes);
    ce.set_criticality(true);
    bad_params.custom_extensions = vec![ce];
    let bad_cert = bad_params.signed_by(&bad_kp, &issuer).unwrap();
    assert!(
        verify_leaf_cert(
            &c.ca_der,
            bad_cert.der(),
            &NodeName::parse("delta").unwrap(),
            c.now
        )
        .is_err()
    );

    // Digest keyset pagination: max_entries == 0 rejected, cursor-forward insertion caught by set_hash.
    let mut rset = RevocationSet::new();
    assert!(rset.page_after(None, 0).is_err());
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
    let (p1, more1) = rset.page_after(None, 2).unwrap();
    assert_eq!(p1.len(), 2);
    assert!(more1);
    let last_d = p1.last().unwrap().entry_digest().unwrap();
    let old_hash = rset.set_hash();
    let req = StateSyncReqV2 {
        rev_after_digest: Some(last_d),
        rev_max_entries: 10,
        requester_rev_set_hash: old_hash,
        iss_after_digest: None,
        iss_max_entries: 0,
        requester_iss_set_hash: IssuanceSet::new().set_hash(),
    };
    let (p2, more2) = rset.page_after(Some(last_d), 10).unwrap();
    let bundle = StateSyncBundleV2 {
        in_reply_to: [0x55; 16],
        rev_total: rset.len() as u64,
        rev_set_hash: rset.set_hash(),
        rev_has_more: more2,
        rev_entries: p2,
        iss_total: 0,
        iss_set_hash: IssuanceSet::new().set_hash(),
        iss_has_more: false,
        iss_events: vec![],
        issuer_epoch: None,
        cert_epoch: None,
        revocation_checkpoint: None,
    };
    let val = bundle
        .validate_against_request(&req, [0x55; 16], &c.ca_pub, c.id)
        .unwrap();
    assert!(val.page_error.is_none());
    // Out-of-order page surfaces page_error while keeping valid CA-signed entries.
    let mut ooo_bundle = bundle;
    ooo_bundle.rev_entries.reverse();
    let ooo_val = ooo_bundle
        .validate_against_request(&req, [0x55; 16], &c.ca_pub, c.id)
        .unwrap();
    assert!(ooo_val.page_error.is_some());
    assert!(!ooo_val.valid_rev_entries.is_empty());

    // Insert concurrent entry and confirm set_hash change.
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
    assert_ne!(rset.set_hash(), old_hash);
}
