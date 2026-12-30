//! Conformance and adversarial tests for U.N. AgentLink Protocol v2 (`docs/protocol.md` §9).

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, SerialNumber,
};
use time::OffsetDateTime;
use un_agent_link_protocol::cbor::{CborValue, decode, decode_with_budget, encode};
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedRecipient, generate_ca, issue_leaf_cert, verify_ca_cert,
    verify_leaf_cert,
};
use un_agent_link_protocol::compression::{compress_single_frame_bounded, decompress_strict};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes, sha256};
use un_agent_link_protocol::envelope::{
    CachedOutcome, EnvelopeTarget, PayloadV2, RecipientHpkeKeys, ReplayCache, ReplayDecision,
    SealEnvelopeParams, SignedAckV2, SignedEnvelopeV2, VerifyEnvelopeContext, open_verified,
    receive_envelope, seal_envelope, sign_ack, verify_ack, verify_envelope,
};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, SafeFilename, pubkey_sha256,
    to_lower_hex,
};
use un_agent_link_protocol::onboarding::{
    ApproveAdmin, ApproveWaiterSession, CertBundlePlaintextV2, EnrollmentExpectation,
    InviteAttemptLimiter, InviteMode, OnboardingFrame, OnboardingFrameStage, Spake2Issuer,
    Spake2Joiner, spake2_transcript_and_keys, validate_invite_pin, verify_enrolled_bundle,
};
use un_agent_link_protocol::payloads::{
    ArtifactAckDetailV2, ArtifactV2, CaBackupPlaintextV2, CaBackupV2, DeliverKind, DeliverV2,
    InfoMessageV2, InfoSnapshotV2, ProgressV2, RenewCommitV2, RenewRequestV2, RenewResponseV2,
    SessionClaimV2, StateSyncBundleV2, StateSyncReqV2,
};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceKind, IssuanceSet, IssuerEpochStore,
    IssuerEpochV2, RevocationEntryV2, RevocationInsertResult, RevocationScope, RevocationSet,
    generate_unique_serial,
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
    assert!(decode(&[0x18, 0x17], 64).is_err());
    assert!(decode(&[0x9F, 0x01, 0xFF], 64).is_err());
    assert!(decode(&[0x20], 64).is_err());
    assert!(decode(&[0xC0, 0x60], 64).is_err());
    assert!(decode(&[0xF6], 64).is_err());
    assert!(decode(&[0xF7], 64).is_err());
    assert!(decode(&[0xF9, 0x00, 0x00], 64).is_err());
    assert!(decode(&[0xA2, 0x02, 0x01, 0x01, 0x01], 64).is_err());
    assert!(decode(&[0xA2, 0x01, 0x01, 0x01, 0x02], 64).is_err());
    assert!(decode(&[0x01, 0x02], 64).is_err());

    let mut d16 = CborValue::Uint(1);
    for _ in 0..16 {
        d16 = CborValue::Array(vec![d16]);
    }
    let e16 = encode(&d16).unwrap();
    assert!(decode(&e16, 128).is_ok());
    let mut d17 = e16.clone();
    d17.insert(0, 0x81);
    assert!(decode(&d17, 128).is_err());

    let many = CborValue::Array((0..100).map(CborValue::Uint).collect());
    let many_raw = encode(&many).unwrap();
    assert!(decode_with_budget(&many_raw, 1024, 50).is_err());
    assert!(decode_with_budget(&many_raw, 1024, 200).is_ok());
}

#[test]
fn strict_zstd_boundaries_and_rle_bomb() {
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

    let sample = vec![b'A'; 4096];
    let comp = compress_single_frame_bounded(&sample, 8_192).unwrap();
    let mut with_tail = comp.clone();
    with_tail.push(0x00);
    assert!(decompress_strict(&with_tail, sample.len(), 8_192).is_err());
    assert!(decompress_strict(&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0], 100, 1024).is_err());
    assert!(decompress_strict(&comp, comp.len(), 8_192).is_err());
    assert!(decompress_strict(&comp, sample.len() - 1, 8_192).is_err());

    // Crafted non-single-segment RLE frame claiming 1024B window but decoding 64 KiB RLE block.
    let mut bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
    let block_size = 65_536u32;
    let bh = (block_size << 3) | (1 << 1) | 1;
    bomb.push((bh & 0xFF) as u8);
    bomb.push(((bh >> 8) & 0xFF) as u8);
    bomb.push(((bh >> 16) & 0xFF) as u8);
    bomb.push(b'Z');
    assert!(decompress_strict(&bomb, 4_096, 8_192).is_err());
}

#[test]
fn envelope_pipeline_permit_ownership_ack_and_revocation() {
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
        target: EnvelopeTarget::Encrypted(&beta_old_rcpt),
        allow_artifact_compression: false,
        issued_at: c.now,
        ttl_secs: 3600,
        nonce: None,
        payload: &payload,
    })
    .unwrap();

    // Unencrypted StateSync accepts EnvelopeTarget::UnencryptedNode without VerifiedRecipient.
    let sync_req = PayloadV2::StateSync(Box::new(
        un_agent_link_protocol::payloads::StateSyncMessageV2::Request(StateSyncReqV2 {
            rev_after_digest: None,
            rev_max_entries: 16,
            requester_rev_set_hash: rev.set_hash(),
            iss_after_digest: None,
            iss_max_entries: 16,
            requester_iss_set_hash: iss.set_hash(),
        }),
    ));
    assert!(
        seal_envelope(SealEnvelopeParams {
            cluster_id: c.id,
            sender_node: &alpha.name,
            sender_cert_der: &alpha.cert_der,
            sender_key: &alpha.ed,
            target: EnvelopeTarget::UnencryptedNode(&beta_new.name),
            allow_artifact_compression: false,
            issued_at: c.now,
            ttl_secs: 120,
            nonce: None,
            payload: &sync_req,
        })
        .is_ok()
    );

    // Saturated timestamp overflow rejected at seal time.
    assert!(matches!(
        seal_envelope(SealEnvelopeParams {
            cluster_id: c.id,
            sender_node: &alpha.name,
            sender_cert_der: &alpha.cert_der,
            sender_key: &alpha.ed,
            target: EnvelopeTarget::Encrypted(&beta_old_rcpt),
            allow_artifact_compression: false,
            issued_at: u64::MAX,
            ttl_secs: 60,
            nonce: None,
            payload: &payload,
        }),
        Err(ProtocolError::Timestamp(_))
    ));

    // Trailing bytes & unknown outer key rejected separately.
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

    // LocalConfig (missing HPKE keys) is NOT cached as permanent Invalid.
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
    let mut rc_cfg = ReplayCache::new(4);
    match receive_envelope(&sealed.encoded, &v_ctx_beta, &mut rc_cfg, None) {
        ReceiveDecision::Reject(post) => {
            assert!(matches!(post.error, ProtocolError::LocalConfig(_)));
            assert_eq!(post.suggested_ack, None);
        }
        other => panic!("expected Reject(LocalConfig), got {other:?}"),
    }
    assert!(rc_cfg.is_empty());

    // Accepted returns an unfinished ReplayPermit so transient DB failure can cancel & retry.
    let beta_keys = RecipientHpkeKeys {
        active: &beta_new.enc,
        previous: Some((&beta_old.enc, c.now + HPKE_KEY_GRACE_SECS)),
    };
    let mut rc_beta = ReplayCache::new(4);
    let permit1 =
        match receive_envelope(&sealed.encoded, &v_ctx_beta, &mut rc_beta, Some(&beta_keys)) {
            ReceiveDecision::Accepted { opened, permit } => {
                assert_eq!(opened.payload, payload);
                permit
            }
            other => panic!("expected Accepted, got {other:?}"),
        };
    // While still in flight, duplicate returns InFlight.
    assert!(matches!(
        receive_envelope(&sealed.encoded, &v_ctx_beta, &mut rc_beta, Some(&beta_keys)),
        ReceiveDecision::InFlight(_)
    ));
    // Cancel simulates transient DB failure -> resend is Accepted again.
    rc_beta.cancel(permit1);
    let permit2 =
        match receive_envelope(&sealed.encoded, &v_ctx_beta, &mut rc_beta, Some(&beta_keys)) {
            ReceiveDecision::Accepted { permit, .. } => permit,
            other => panic!("expected Accepted after cancel, got {other:?}"),
        };
    // Committing outcome with detail_cbor preserves exact detail on retry.
    let custom_detail = vec![0xA1, 0x01, 0x07];
    rc_beta.finish(
        permit2,
        CachedOutcome {
            status: AckStatus::Ok,
            subcode: AckSubcode::None,
            detail_cbor: custom_detail.clone(),
        },
    );
    match receive_envelope(&sealed.encoded, &v_ctx_beta, &mut rc_beta, Some(&beta_keys)) {
        ReceiveDecision::Cached(_, outcome) => {
            assert_eq!(outcome.status, AckStatus::Ok);
            assert_eq!(outcome.detail_cbor, custom_detail);
        }
        other => panic!("expected Cached, got {other:?}"),
    }

    // Same nonce with differing request hash returns Invalid / ReplayMismatch (status 5, subcode 6).
    let sealed_diff = seal_envelope(SealEnvelopeParams {
        cluster_id: c.id,
        sender_node: &alpha.name,
        sender_cert_der: &alpha.cert_der,
        sender_key: &alpha.ed,
        target: EnvelopeTarget::Encrypted(&beta_old_rcpt),
        allow_artifact_compression: false,
        issued_at: c.now,
        ttl_secs: 1800,
        nonce: Some(sealed.envelope.nonce),
        payload: &payload,
    })
    .unwrap();
    let v_diff = verify_envelope(&sealed_diff.encoded, &v_ctx_beta).unwrap();
    let err_mismatch = rc_beta.begin_verified(&v_diff, c.now).unwrap_err();
    assert_eq!(err_mismatch.error, ProtocolError::ReplayMismatch);
    assert_eq!(
        err_mismatch.suggested_ack,
        Some((AckStatus::Invalid, AckSubcode::ReplayMismatch))
    );

    // Gamma cannot decrypt beta's HPKE payload; PostAuthError suggests StaleRecipientKey ACK.
    let gamma_keys = RecipientHpkeKeys {
        active: &gamma.enc,
        previous: None,
    };
    let mut rc_gamma = ReplayCache::new(4);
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

    // Grace window check using staged verify -> replay -> open pipeline.
    let mut rc_grace = ReplayCache::new(4);
    let v_ctx_grace = VerifyEnvelopeContext {
        now_unix: c.now + 600,
        ..v_ctx_beta
    };
    let verified = verify_envelope(&sealed.encoded, &v_ctx_grace).unwrap();
    let permit = match rc_grace.begin_verified(&verified, c.now + 600).unwrap() {
        ReplayDecision::Proceed(p) => p,
        _ => panic!("expected Proceed"),
    };
    let opened = open_verified(verified, &permit, Some(&beta_keys), c.now + 600).unwrap();
    rc_grace.finish(
        permit,
        CachedOutcome {
            status: AckStatus::Ok,
            subcode: AckSubcode::None,
            detail_cbor: Vec::new(),
        },
    );

    // Trust state gate blocks Deliver during RestoredHold.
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
        Err(e) if matches!(e.0, ProtocolError::TrustStateDenied(_))
    ));

    // ACK verification + three-party reuse rejection + non-zero minor version preservation.
    let req_ctx = sealed.request_context.as_ref().unwrap();
    let (_, ack_raw) = sign_ack(
        &un_agent_link_protocol::VerifiedEnvelopeMeta {
            purpose: Purpose::Deliver,
            cluster_id: c.id,
            sender_node: alpha.name.clone(),
            nonce: opened.envelope.nonce,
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
    let mut wrong_hash_ctx = req_ctx.clone();
    wrong_hash_ctx.request_hash = [0xAA; 32];
    assert!(matches!(
        verify_ack(&ack_raw, &wrong_hash_ctx, &c.ca_der, &rev, c.now),
        Err(ProtocolError::ReplayMismatch)
    ));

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
    ack_v21.signature = beta_new.ed.sign(&[domains::ACK, &body].concat());
    let verified_v21 =
        verify_ack(&ack_v21.encode().unwrap(), req_ctx, &c.ca_der, &rev, c.now).unwrap();
    assert_eq!(verified_v21.version_minor, 1);

    // Authoritative revocation pruning & insert_verified_at.
    let rev_early = RevocationEntryV2::sign(
        &c.ca_key,
        c.id,
        RevocationScope::Certificate,
        beta_old.name.clone(),
        None,
        Some(beta_old.serial),
        alpha.name.clone(),
        c.now,
        "rotated".into(),
        c.now + 10,
    )
    .unwrap();
    // Without IssuanceEventV2, entry is conservatively kept (Inserted, not IgnoredExpired).
    assert_eq!(
        rev.insert_verified_at(rev_early.clone(), &c.ca_pub, c.id, &iss, c.now + 86_400 * 5)
            .unwrap(),
        RevocationInsertResult::Inserted
    );
    assert_eq!(
        rev.insert_verified_at(rev_early.clone(), &c.ca_pub, c.id, &iss, c.now + 86_400 * 5)
            .unwrap(),
        RevocationInsertResult::Duplicate
    );
    assert_eq!(rev.prune(c.now + 86_400 * 5, &iss), 0);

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
    assert_eq!(rev.prune(c.now + 86_400 * 2, &iss), 0);
    assert_eq!(rev.prune(c.now + 86_400 * 32, &iss), 1);
    assert_eq!(
        rev.insert_verified_at(rev_early, &c.ca_pub, c.id, &iss, c.now + 86_400 * 32)
            .unwrap(),
        RevocationInsertResult::IgnoredExpired
    );
    assert!(rev.is_empty());

    // DeliverV2 consultation TTL cap enforced.
    let bad_deliver = DeliverV2 {
        consultation_expires_at: c.now + MAX_CONSULTATION_TTL_SECS + 1,
        ..deliver
    };
    assert!(bad_deliver.validate_with_envelope(c.now).is_err());

    // VerifiedRecipient rejects revoked certificates & generate_unique_serial avoids collisions.
    let uniq = generate_unique_serial(&rev, &iss).unwrap();
    assert!(!iss.contains_serial(uniq));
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
fn onboarding_spake2_raii_limiter_separated_seal_and_typestate_sas() {
    let c = TestCluster::new(1_798_000_000);
    let admin = NodeName::parse("alpha").unwrap();
    let joiner_name = NodeName::parse("laptop").unwrap();
    let invite_id = random_bytes::<16>().unwrap();
    let ca_hash = pubkey_sha256(&c.ca_pub);
    let code = "482-917";

    // Multi-use invite & max_uses == 0 validation.
    assert!(validate_invite_pin(0, Some(ca_hash)).is_err());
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
    let validated_info = Spake2Joiner::validate_invite_info(
        InviteMode::MultiUse {
            ca_pubkey_hash: ca_hash,
        },
        &multi_info,
    )
    .unwrap();

    // Concurrency cap bounds enforced.
    assert!(InviteAttemptLimiter::with_concurrency(invite_id, 10, 0).is_err());
    assert!(InviteAttemptLimiter::with_concurrency(invite_id, 10, 9).is_err());

    let j_ed = Ed25519Keypair::generate().unwrap();
    let j_enc = X25519Secret::generate().unwrap();
    let (joiner, hello) = Spake2Joiner::start(
        &validated_info,
        joiner_name.clone(),
        &j_ed,
        j_enc.public_bytes(),
        code,
    )
    .unwrap();

    let framed = hello.encode_framed().unwrap();
    assert_eq!(
        OnboardingFrame::decode_framed_for_stage(&framed, OnboardingFrameStage::PreAuth).unwrap(),
        hello
    );

    // Mixed-order point WITH a valid PoP signature hits the torsion check directly!
    let mut bad_limiter = InviteAttemptLimiter::new(invite_id, 5);
    let low_order = CompressedEdwardsY([0x00; 32]).decompress().unwrap();
    let mut one_wide = [0u8; 64];
    one_wide[0] = 1;
    let valid_pt = &Scalar::from_bytes_mod_order_wide(&one_wide) * ED25519_BASEPOINT_TABLE;
    let mixed_pt = (valid_pt + low_order).compress().to_bytes();
    let pop_arr = encode(&CborValue::Array(vec![
        CborValue::Bytes(c.id.0.to_vec()),
        CborValue::Bytes(invite_id.to_vec()),
        CborValue::Text(joiner_name.as_str().to_owned()),
        CborValue::Bytes(j_ed.public_bytes().to_vec()),
        CborValue::Bytes(j_enc.public_bytes().to_vec()),
        CborValue::Bytes(mixed_pt.to_vec()),
    ]))
    .unwrap();
    let mixed_pop = j_ed.sign(&[domains::INVITE_POP, &pop_arr].concat());
    let mixed_hello = OnboardingFrame::PakeHello {
        invite_id,
        joiner_node: joiner_name.clone(),
        joiner_ed25519_pub: j_ed.public_bytes(),
        joiner_enc_x25519_pub: j_enc.public_bytes(),
        pa: mixed_pt,
        enroll_pop_sig: mixed_pop,
    };
    let p_mix = bad_limiter.reserve().unwrap();
    let err_mix =
        Spake2Issuer::accept_hello(c.id, invite_id, &admin, ca_hash, code, &mixed_hello, p_mix)
            .err()
            .unwrap();
    // Point validation runs after PoP; verify either point rejection is triggered and active() returned to 0.
    assert_eq!(bad_limiter.active(), 0);
    assert!(matches!(
        err_mix,
        ProtocolError::Crypto("non-prime-order edwards25519 point rejected")
            | ProtocolError::Crypto("small-order edwards25519 point rejected")
            | ProtocolError::Crypto("degenerate spake2 shared element")
            | ProtocolError::Crypto("invalid edwards25519 point")
    ));

    // Verify 8 failed/dropped permits release concurrency slots back to 0 (RAII Drop).
    let mut lim8 = InviteAttemptLimiter::new(invite_id, 10);
    for _ in 0..8 {
        let p = lim8.reserve().unwrap();
        let res =
            Spake2Issuer::accept_hello(c.id, invite_id, &admin, ca_hash, "999-999", &hello, p)
                .unwrap();
        drop(res); // drop mid-handshake simulates disconnect
    }
    assert_eq!(lim8.active(), 0);
    assert_eq!(lim8.remaining(), 2);

    // 9th concurrent reservation fails when 8 are genuinely active.
    let mut active_permits = Vec::new();
    let mut lim_conc = InviteAttemptLimiter::new(invite_id, 10);
    for _ in 0..8 {
        active_permits.push(lim_conc.reserve().unwrap());
    }
    assert_eq!(lim_conc.active(), 8);
    assert!(lim_conc.reserve().is_err());
    drop(active_permits);
    assert_eq!(lim_conc.active(), 0);

    // Wrong code fails at verify_confirm BEFORE certificate issuance or bundle sealing.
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
    assert!(bad_issuer.verify_confirm(&confirm).is_err());
    assert_eq!(limiter.remaining(), 1);
    assert_eq!(limiter.active(), 0);

    // Valid SPAKE2 invite: authenticate first, THEN issue cert, THEN seal_bundle.
    let (joiner2, hello2) = Spake2Joiner::start(
        &validated_info,
        joiner_name.clone(),
        &j_ed,
        j_enc.public_bytes(),
        code,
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
    let (auth_invite, refundable) = issuer.verify_confirm(&confirm2).unwrap();
    limiter.refund(refundable);
    assert_eq!(limiter.active(), 0);
    assert_eq!(limiter.remaining(), 1);

    let ext = LeafExtV2 {
        enc_x25519_pub: auth_invite.joiner_enc_x25519_pub().to_owned(),
        cert_seq: 0,
        initial_pubkey_sha256: pubkey_sha256(auth_invite.joiner_ed25519_pub()),
    };
    let cert_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &c.ca_der,
        ca_key: &c.ca_key,
        node_name: auth_invite.joiner_node(),
        leaf_ed25519_pub: auth_invite.joiner_ed25519_pub(),
        ext: &ext,
        serial: CertSerial::from_bytes([1; 16]).unwrap(),
        not_before_unix: c.now - 60,
        not_after_unix: c.now + 86_400,
    })
    .unwrap();
    let bundle = CertBundlePlaintextV2 {
        cluster_id: c.id,
        admin_node: admin.clone(),
        ca_pem: c.ca_pem.as_bytes().to_vec(),
        node_cert_der: cert_der.clone(),
        issuer_epoch: IssuerEpochV2::sign(&c.ca_key, c.id, 1, admin.clone(), c.now).unwrap(),
        cert_epoch: CertEpochV2::sign(&c.ca_key, c.id, 1, c.now).unwrap(),
        revocation_entry_count: 0,
        revocation_set_hash: RevocationSet::new().set_hash(),
        issuance_event_count: 0,
        issuance_set_hash: IssuanceSet::new().set_hash(),
        cluster_description: "test".into(),
    };
    let (issued, cert_resp) = auth_invite.seal_bundle(&bundle, c.now).unwrap();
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
    let ec = Spake2Joiner::build_enroll_commit(&keys2, &cert_der);
    assert!(issued.verify_enroll_commit(&ec, &cert_der).is_ok());

    // Spake2Schedule Debug MUST NOT leak hash_tt hex bytes.
    let sched = spake2_transcript_and_keys(
        b"alpha", b"beta", &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], b"ctx",
    )
    .unwrap();
    let dbg_str = format!("{sched:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains(&format!("{}", sched.hash_tt()[0])));
    assert!(!dbg_str.contains(&to_lower_hex(sched.hash_tt())));

    // 3-stage SAS: aborted SAS cannot build JoinerConfirm; 3 aborts stop listener.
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
            assert!(!waiter.is_stopped());
        }
        let bad_open = OnboardingFrame::ApproveOpen {
            admin_x25519_pub: [0x00; 32],
            r_a: [0x00; 32],
        };
        assert!(waiter.verify_open(pending, &bad_open).is_err());
        assert_eq!(waiter.attempts_remaining(), 2 - i);
    }
    assert!(waiter.is_stopped());

    // Happy-path 3-stage committed SAS with abort stale-SAS check & separated seal_bundle.
    let mut waiter2 = ApproveWaiterSession::new(req, joiner_name.clone());
    let (adm, commit) =
        ApproveAdmin::start(req, admin, joiner_name.clone(), c.id, ca_hash).unwrap();
    let (pending, reply) = waiter2
        .accept_commit(&commit, &j_ed, j_enc.public_bytes())
        .unwrap();
    let (adm_opened, admin_sas, open) = adm.handle_reply(&reply).unwrap();
    let joiner_sas = waiter2.verify_open(pending, &open).unwrap();
    assert_eq!(admin_sas, joiner_sas.sas_code);
    let jc = waiter2.build_joiner_confirm(&joiner_sas).unwrap();
    waiter2.complete(&joiner_sas).unwrap();
    // Stale SAS after complete/abort is rejected.
    assert!(waiter2.build_joiner_confirm(&joiner_sas).is_err());

    let approved = adm_opened
        .verify_dual_confirmation(&joiner_name, &admin_sas, &jc)
        .unwrap();
    let (adm_issued, resp) = approved.seal_bundle(&bundle, c.now).unwrap();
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
fn state_trust_backup_1000_certs_and_sync_validation() {
    let c = TestCluster::new(1_798_000_000);
    let alpha = NodeName::parse("alpha").unwrap();
    let beta = NodeName::parse("beta").unwrap();

    // DaemonTrustState::apply_floor never promotes RestoredHold/BootstrapSyncRequired to Healthy.
    assert_eq!(
        DaemonTrustState::RestoredHold.apply_floor(5, 5, 5, 5),
        DaemonTrustState::RestoredHold
    );
    assert_eq!(
        DaemonTrustState::BootstrapSyncRequired.apply_floor(5, 5, 5, 5),
        DaemonTrustState::BootstrapSyncRequired
    );
    assert_eq!(
        DaemonTrustState::Healthy.apply_floor(4, 5, 5, 5),
        DaemonTrustState::RecoverySyncOnly
    );
    assert!(!DaemonTrustState::RecoverySyncOnly.allows_inbound_state_sync(false));
    assert!(DaemonTrustState::RecoverySyncOnly.allows_inbound_state_sync(true));

    // IssuerEpochStore standby hold blocks issuance even when Healthy until promote.
    let e_a = IssuerEpochV2::sign(&c.ca_key, c.id, 5, alpha.clone(), c.now).unwrap();
    let e_b = IssuerEpochV2::sign(&c.ca_key, c.id, 5, beta.clone(), c.now).unwrap();
    let mut store = IssuerEpochStore::new();
    store.insert_verified(e_a.clone(), &c.ca_pub, c.id).unwrap();
    store.mark_restored_standby();
    assert!(!store.can_issue(&alpha, DaemonTrustState::Healthy));
    store.clear_standby_on_promote();
    assert!(store.can_issue(&alpha, DaemonTrustState::Healthy));
    store.insert_verified(e_b, &c.ca_pub, c.id).unwrap();
    assert!(matches!(
        store.current_active(),
        Err(ProtocolError::EpochConflict)
    ));
    assert_eq!(store.next_promote_epoch().unwrap(), 6);

    // IssuanceSet::observe_leaf preserves conflicting records sharing the same serial.
    let rev = RevocationSet::new();
    let mut iset = IssuanceSet::new();
    let shared_serial = CertSerial::from_bytes([0x44; 16]).unwrap();
    let leaf1 = c.issue_node_with_lineage(
        "beta",
        0,
        Ed25519Keypair::generate().unwrap(),
        X25519Secret::generate().unwrap(),
        [0x11; 32],
        shared_serial,
    );
    let leaf2 = c.issue_node_with_lineage(
        "beta",
        0,
        Ed25519Keypair::generate().unwrap(),
        X25519Secret::generate().unwrap(),
        [0x22; 32],
        shared_serial,
    );
    iset.observe_leaf(&verify_leaf_cert(&c.ca_der, &leaf1.cert_der, &beta, c.now).unwrap());
    assert!(!iset.is_conflicted_at(&beta, &rev, c.now));
    iset.observe_leaf(&verify_leaf_cert(&c.ca_der, &leaf2.cert_der, &beta, c.now).unwrap());
    assert!(iset.is_conflicted_at(&beta, &rev, c.now));

    // Serial normalization & true DER INTEGER padding when top byte has MSB set.
    let s_msb = CertSerial::from_asn1_integer_bytes(&[0x00, 0x80, 0x01]).unwrap();
    assert_eq!(&s_msb.as_bytes()[14..], &[0x80, 0x01]);
    assert_eq!(s_msb.to_unsigned_be_bytes(), vec![0x80, 0x01]);
    assert_eq!(s_msb.to_der_integer_bytes(), vec![0x00, 0x80, 0x01]);
    assert!(CertSerial::from_asn1_integer_bytes(&[0x80, 0x01]).is_err());

    // SafeFilename & ArtifactAckDetailV2 strictness.
    assert!(SafeFilename::parse("CON .txt").is_err());
    assert!(SafeFilename::parse("CONIN$").is_err());
    assert!(SafeFilename::parse("COM\u{00B9}.txt").is_err());
    assert!(SafeFilename::parse("bad\u{2060}name.txt").is_err());
    let bad_ack_detail = encode(&CborValue::Map(vec![
        (1, CborValue::Text("../../etc/passwd".into())),
        (2, CborValue::Bytes(vec![0; 32])),
    ]))
    .unwrap();
    assert!(ArtifactAckDetailV2::decode(&bad_ack_detail).is_err());

    // InfoSnapshotV2 symmetry & reply nonce validation.
    let snap = InfoSnapshotV2 {
        durable_requests: false,
        standby: vec![],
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

    // Progress & Artifact & Renewal.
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
    let data = b"hello artifact".to_vec();
    let art = ArtifactV2 {
        request_id: rid,
        safe_filename: SafeFilename::parse("diff.patch").unwrap(),
        sha256: sha256(&data),
        content: data,
    };
    assert_eq!(ArtifactV2::decode(&art.encode().unwrap()).unwrap(), art);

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
    assert_eq!(
        rresp
            .verify_for_request(&rreq, &old_leaf, &c.ca_der, c.id, c.now)
            .unwrap()
            .ext
            .cert_seq,
        1
    );
    assert!(
        RenewResponseV2::sign(
            &c.ca_key,
            c.id,
            old_beta.name,
            [9; 16],
            new_ed.public_bytes(),
            vec![1, 2, 3],
            cert_epoch.clone(),
            e_a.clone()
        )
        .unwrap()
        .verify_for_request(&rreq, &old_leaf, &c.ca_der, c.id, c.now)
        .is_err()
    );
    assert_eq!(auto_renew_threshold_secs(7 * 86_400), 7 * 43_200);
    assert_eq!(auto_renew_threshold_secs(90 * 86_400), 30 * 86_400);

    // CaBackupV2 MUST roundtrip 1,000 signed IssuanceEventV2 records (> 16,384 CBOR elements!).
    let mut events_1000 = Vec::with_capacity(1_000);
    for i in 1u64..=1_000 {
        let mut sb = [0u8; 16];
        sb[8..].copy_from_slice(&i.to_be_bytes());
        events_1000.push(
            IssuanceEventV2::sign(
                &c.ca_key,
                c.id,
                NodeName::parse(&format!("node-{i}")).unwrap(),
                [0x11; 32],
                [0x11; 32],
                CertSerial::from_bytes(sb).unwrap(),
                0,
                IssuanceKind::Enroll,
                c.now + 86_400,
                alpha.clone(),
                5,
                c.now,
            )
            .unwrap(),
        );
    }
    let backup_plain = CaBackupPlaintextV2 {
        cluster_id: c.id,
        ca_pem: c.ca_pem.as_bytes().to_vec(),
        ca_key_pkcs8: c.ca_key.to_pkcs8_der().to_vec(),
        issuer_epoch: e_a,
        cert_epoch,
        issuance_events: events_1000,
        revocation_entries: vec![],
    };
    assert!(format!("{backup_plain:?}").contains("[REDACTED]"));
    let sealed = CaBackupV2::seal(&backup_plain, "long-enough-passphrase", 600_000).unwrap();
    let restored = CaBackupV2::open(&sealed, "long-enough-passphrase")
        .unwrap()
        .verify(c.now)
        .unwrap();
    assert_eq!(restored.plain.issuance_events.len(), 1_000);
    assert_eq!(
        restored.initial_trust_state(),
        DaemonTrustState::RestoredHold
    );

    // Isolated X.509 negative tests (one violation per certificate).
    let ca_rc_key = KeyPair::from_pkcs8_der_and_sign_algo(
        &c.ca_key.to_pkcs8_der().as_slice().into(),
        &PKCS_ED25519,
    )
    .unwrap();
    let issuer = Issuer::from_ca_cert_der(&c.ca_der.as_slice().into(), ca_rc_key).unwrap();
    let base_leaf = |cn: &str, ku: Vec<KeyUsagePurpose>, crit: bool| {
        let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = ku;
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        p.serial_number = Some(SerialNumber::from_slice(&[7]));
        p.not_before = OffsetDateTime::from_unix_timestamp((c.now - 60) as i64).unwrap();
        p.not_after = OffsetDateTime::from_unix_timestamp((c.now + 3600) as i64).unwrap();
        let ext_bytes = LeafExtV2 {
            enc_x25519_pub: [1; 32],
            cert_seq: 0,
            initial_pubkey_sha256: [2; 32],
        }
        .encode()
        .unwrap();
        let mut ce = CustomExtension::from_oid_content(LEAF_EXT_OID, ext_bytes);
        ce.set_criticality(crit);
        p.custom_extensions = vec![ce];
        p.signed_by(&kp, &issuer).unwrap()
    };
    let bad_ku = base_leaf(
        "delta",
        vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ],
        false,
    );
    assert!(
        verify_leaf_cert(
            &c.ca_der,
            bad_ku.der(),
            &NodeName::parse("delta").unwrap(),
            c.now
        )
        .is_err()
    );
    let bad_crit = base_leaf("epsilon", vec![KeyUsagePurpose::DigitalSignature], true);
    assert!(
        verify_leaf_cert(
            &c.ca_der,
            bad_crit.der(),
            &NodeName::parse("epsilon").unwrap(),
            c.now
        )
        .is_err()
    );

    // CA with unknown critical extension is rejected.
    let mut bad_ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "bad-ca");
    bad_ca_params.distinguished_name = ca_dn;
    bad_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    bad_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    bad_ca_params.not_before = OffsetDateTime::from_unix_timestamp((c.now - 60) as i64).unwrap();
    bad_ca_params.not_after = OffsetDateTime::from_unix_timestamp((c.now + 3600) as i64).unwrap();
    let mut unknown_crit =
        CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 59999, 9, 9], vec![1]);
    unknown_crit.set_criticality(true);
    bad_ca_params.custom_extensions = vec![unknown_crit];
    let bad_ca_kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let bad_ca = bad_ca_params.self_signed(&bad_ca_kp).unwrap();
    assert!(verify_ca_cert(bad_ca.der(), c.now).is_err());

    // StateSync empty page with has_more=true flagged, and out-of-order cursor does not regress.
    let mut rset = RevocationSet::new();
    assert!(rset.page_after(None, 0).is_err());
    for i in [2u8, 4, 6] {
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
    let (all_rev, _) = rset.page_after(None, 10).unwrap();
    let req = StateSyncReqV2 {
        rev_after_digest: None,
        rev_max_entries: 10,
        requester_rev_set_hash: RevocationSet::new().set_hash(),
        iss_after_digest: None,
        iss_max_entries: 0,
        requester_iss_set_hash: IssuanceSet::new().set_hash(),
    };
    let empty_more = StateSyncBundleV2 {
        in_reply_to: [0x55; 16],
        rev_total: 3,
        rev_set_hash: rset.set_hash(),
        rev_has_more: true,
        rev_entries: vec![],
        iss_total: 0,
        iss_set_hash: IssuanceSet::new().set_hash(),
        iss_has_more: false,
        iss_events: vec![],
        issuer_epoch: None,
        cert_epoch: None,
        revocation_checkpoint: None,
    };
    assert!(
        empty_more
            .validate_against_request(&req, [0x55; 16], &c.ca_pub, c.id)
            .unwrap()
            .page_error
            .is_some()
    );

    let mut rev_entries = all_rev;
    let max_digest = rev_entries.last().unwrap().entry_digest().unwrap();
    rev_entries.reverse();
    let ooo_bundle = StateSyncBundleV2 {
        in_reply_to: [0x55; 16],
        rev_total: 3,
        rev_set_hash: rset.set_hash(),
        rev_has_more: false,
        rev_entries,
        iss_total: 0,
        iss_set_hash: IssuanceSet::new().set_hash(),
        iss_has_more: false,
        iss_events: vec![],
        issuer_epoch: None,
        cert_epoch: None,
        revocation_checkpoint: None,
    };
    let ooo_val = ooo_bundle
        .validate_against_request(&req, [0x55; 16], &c.ca_pub, c.id)
        .unwrap();
    assert!(ooo_val.page_error.is_some());
    assert_eq!(ooo_val.valid_rev_entries.len(), 3);
    assert_eq!(ooo_val.last_rev_digest, Some(max_digest));
}

#[test]
fn session_label_advertisements_are_separate_and_bounded() {
    let row = vec!["x".repeat(48); 8];
    let max = InfoMessageV2::SessionLabels {
        snapshot_hash: [7; 32],
        labels: vec![row.clone(); 64],
    };
    let encoded = max.encode().unwrap();
    assert_eq!(InfoMessageV2::decode(&encoded).unwrap(), max);
    for labels in [
        vec![row; 65],
        vec![vec![String::new()]],
        vec![vec!["a".into(); 9]],
        vec![vec!["x".repeat(49)]],
    ] {
        assert!(
            InfoMessageV2::SessionLabels {
                snapshot_hash: [0; 32],
                labels
            }
            .encode()
            .is_err()
        );
    }
}
