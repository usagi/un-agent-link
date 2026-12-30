//! Phase 3C end-to-end integration tests:
//! - Multi-node `InMemoryBus` 4-queue E2E (`InfoSnapshotV2`, HPKE `DeliverV2` + SSE notifier,
//!   `ProgressV2`, zstd-compressed `ArtifactV2`, `StateSync` convergence from
//!   `BootstrapSyncRequired` and `RecoverySyncOnly`, two-phase `CaRenew` + `CaRenewCommit`
//!   with `2_160 s` X25519 grace + `StaleRecipientKey`, revoked-cert silent drop)
//! - Real TCP onboarding E2E (RFC 9382 SPAKE2 invite + 3-stage attempt-capped SAS approval)
//! - Auto-renewal thresholds, persisted `ReloadBackoffState`, non-listening artifact CLI route,
//!   `DoctorV2Report`, and versioned worker CLI JSON contract
//! - Real Zenoh mTLS loopback E2E (`#[cfg(feature = "zenoh")]`) + live `DualSessionSwap` reload

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use un_agent_link::v2::{
    ApproveAdminParams, ArtifactJournalConfig, CLI_CONTRACT_VERSION, DaemonIdentity, InboundAction,
    InviteIssuerParams, InviteJoinerParams, V2DaemonRuntime, V2Store, WorkerJsonResponse,
    build_doctor_v2_report, load_reload_backoff, run_approve_admin_tcp_offline,
    run_approve_waiter_tcp, run_invite_issuer_tcp, run_invite_joiner_tcp, save_reload_backoff,
    should_auto_renew, spawn_in_memory_workers,
};
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedRecipient, generate_ca, issue_leaf_cert, verify_leaf_cert,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, sha256};
use un_agent_link_protocol::envelope::{
    EnvelopeTarget, PayloadV2, SealEnvelopeParams, SignedAckV2, seal_envelope,
};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, SafeFilename, pubkey_sha256,
};
use un_agent_link_protocol::onboarding::{
    ApproveWaiterSession, InviteAttemptLimiter, InviteMode, MAX_APPROVE_ATTEMPTS,
};
use un_agent_link_protocol::payloads::{
    ArtifactAckDetailV2, ArtifactV2, DeliverKind, DeliverV2, ProgressV2, RenewCommitV2,
    RenewRequestV2, RenewResponseV2, StateSyncReqV2,
};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuerEpochV2, RevocationEntryV2, RevocationScope,
};
use un_agent_link_protocol::{AckStatus, AckSubcode, HPKE_KEY_GRACE_SECS, Purpose};
use un_agent_link_zenoh::{
    ArtifactSendRoute, InMemoryBus, InboundQueuesConfig, IpcProbeResult, KeyExprV2,
    OutboundSchedulerConfig, PreAuthRateLimitConfig, ReloadBackoffState,
};

const NOW: u64 = 1_800_000_000;

fn cluster_id() -> ClusterId {
    ClusterId([0x55; 16])
}

fn node(name: &str) -> NodeName {
    NodeName::parse(name).unwrap()
}

fn mb(name: &str) -> MailboxId {
    MailboxId::parse(name).unwrap()
}

fn rid(hex32: &str) -> RequestId {
    RequestId::parse(hex32).unwrap()
}

fn serial(n: u8) -> CertSerial {
    let mut b = [0u8; 16];
    b[15] = n;
    CertSerial::from_bytes(b).unwrap()
}

fn make_identity(
    ca: &un_agent_link_protocol::cert::GeneratedCa,
    name: &str,
    ser: u8,
    include_ca_key: bool,
) -> DaemonIdentity {
    let ed = Ed25519Keypair::generate().unwrap();
    let x = X25519Secret::generate().unwrap();
    let init_pk = pubkey_sha256(&ed.public_bytes());
    let ext = LeafExtV2 {
        cert_seq: 0,
        enc_x25519_pub: x.public_bytes(),
        initial_pubkey_sha256: init_pk,
    };
    let leaf_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &ca.cert_der,
        ca_key: &ca.keypair,
        node_name: &node(name),
        leaf_ed25519_pub: &ed.public_bytes(),
        ext: &ext,
        serial: serial(ser),
        not_before_unix: NOW - 60,
        not_after_unix: NOW + 90 * 86_400,
    })
    .unwrap();
    let ca_key = include_ca_key.then(|| Ed25519Keypair::from_seed(*ca.keypair.seed_bytes()));
    DaemonIdentity {
        cluster_id: cluster_id(),
        local_node: node(name),
        ca_cert_der: ca.cert_der.clone(),
        ca_pub: ca.keypair.public_bytes(),
        leaf_cert_der: leaf_der,
        ed25519_key: ed,
        active_x25519: x,
        previous_x25519: None,
        ca_key,
        node_description: format!("{name} test node"),
        tags: vec!["lab".to_owned()],
        fixed_mailboxes: vec![mb("codex"), mb("claude")],
    }
}

fn make_runtime(
    dir: &tempfile::TempDir,
    subdir: &str,
    id: DaemonIdentity,
    trust_state: DaemonTrustState,
) -> Arc<V2DaemonRuntime> {
    let base = dir.path().join(subdir);
    let store = V2Store::open(
        base.join("ual-v2.sqlite3"),
        base.join("trust-floor.json"),
        id.cluster_id,
        id.local_node.clone(),
        id.ca_pub,
        trust_state,
    )
    .unwrap();
    let art_cfg = ArtifactJournalConfig::new(base.join("artifacts"));
    Arc::new(V2DaemonRuntime::new(store, id, art_cfg))
}

#[tokio::test]
async fn multi_node_in_memory_bus_4queue_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let admin_id = make_identity(&ca, "alpha-admin", 1, true);
    let beta_id = make_identity(&ca, "beta", 2, false);
    let beta_initial_cert = beta_id.leaf_cert_der.clone();

    let admin_rt = make_runtime(&dir, "admin", admin_id, DaemonTrustState::Healthy);
    let beta_rt = make_runtime(
        &dir,
        "beta",
        beta_id,
        DaemonTrustState::BootstrapSyncRequired,
    );

    // Promote alpha-admin and seed an issuance + revocation for StateSync.
    let epoch1 =
        IssuerEpochV2::sign(&ca.keypair, cluster_id(), 1, node("alpha-admin"), NOW).unwrap();
    let ce1 = CertEpochV2::sign(&ca.keypair, cluster_id(), 1, NOW).unwrap();
    let rev_old = RevocationEntryV2::sign(
        &ca.keypair,
        cluster_id(),
        RevocationScope::Node,
        node("decommissioned"),
        None,
        None,
        node("alpha-admin"),
        NOW,
        "retired".to_owned(),
        0,
    )
    .unwrap();
    {
        let mut a = admin_rt.store.lock().unwrap();
        a.mark_initialized().unwrap();
        a.insert_cert_epoch(ce1.clone()).unwrap();
        a.promote_active_issuer(epoch1.clone()).unwrap();
        a.insert_revocation(rev_old, NOW).unwrap();
        assert!(a.can_issue());
    }

    // Track SSE advisory notifications on beta.
    let sse_events: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let sse_clone = sse_events.clone();
    beta_rt.set_sse_notifier(Arc::new(move |agent, msg| {
        sse_clone
            .lock()
            .unwrap()
            .push((agent.to_owned(), msg.to_owned()));
    }));

    let bus = InMemoryBus::new(cluster_id());
    let admin_bus = Arc::new(
        bus.register_node(
            node("alpha-admin"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    admin_bus.set_active_issuer(true).unwrap();
    let beta_bus = Arc::new(
        bus.register_node(
            node("beta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );

    let clock_val = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
    let clock_a = clock_val.clone();
    let clock_b = clock_val.clone();
    let _w_admin = spawn_in_memory_workers(
        admin_bus.clone(),
        admin_rt.clone(),
        Arc::new(move || clock_a.load(std::sync::atomic::Ordering::Relaxed)),
    );
    let _w_beta = spawn_in_memory_workers(
        beta_bus.clone(),
        beta_rt.clone(),
        Arc::new(move || clock_b.load(std::sync::atomic::Ordering::Relaxed)),
    );

    // 1. StateSync: beta starts in BootstrapSyncRequired, pulls revocation + epochs from alpha-admin, becomes Healthy.
    let (sync_sealed, sync_req_payload) = {
        let (rev_h, iss_h) = {
            let s = beta_rt.store.lock().unwrap();
            (s.revocations().set_hash(), s.issuances().set_hash())
        };
        let req = StateSyncReqV2 {
            rev_after_digest: None,
            rev_max_entries: 64,
            requester_rev_set_hash: rev_h,
            iss_after_digest: None,
            iss_max_entries: 32,
            requester_iss_set_hash: iss_h,
        };
        let sealed = beta_rt
            .build_state_sync_request(&node("alpha-admin"), None, None, NOW)
            .unwrap();
        (sealed, req)
    };
    let sync_reply = beta_bus
        .get_unicast(
            &KeyExprV2::state_sync(cluster_id(), node("alpha-admin")),
            sync_sealed.encoded,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    {
        // Mismatched expected_peer must be rejected.
        assert!(
            beta_rt
                .apply_state_sync_reply(
                    &sync_reply,
                    &node("impostor"),
                    &sync_req_payload,
                    sync_sealed.envelope.nonce,
                    NOW,
                )
                .is_err()
        );
        let step = beta_rt
            .apply_state_sync_reply(
                &sync_reply,
                &node("alpha-admin"),
                &sync_req_payload,
                sync_sealed.envelope.nonce,
                NOW,
            )
            .unwrap();
        assert_eq!(step.inserted_revocations, 1);
        assert!(step.hashes_match);
        let ev = step.verified_sync.expect("expected verified sync evidence");
        let mut s = beta_rt.store.lock().unwrap();
        s.complete_bootstrap_sync_verified(&ev).unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::Healthy);
    }

    // 2. Discovery via InfoSnapshotV2 put populates PeerDirectory.
    let admin_put = admin_rt.build_info_snapshot_put(NOW).unwrap();
    let beta_put = beta_rt.build_info_snapshot_put(NOW).unwrap();
    admin_bus.put_info(admin_put).await.unwrap();
    beta_bus.put_info(beta_put).await.unwrap();
    let peer_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < peer_deadline {
        let beta_has_admin = beta_rt
            .peers
            .read()
            .unwrap()
            .get(&node("alpha-admin"))
            .is_some();
        let admin_has_beta = admin_rt.peers.read().unwrap().get(&node("beta")).is_some();
        if beta_has_admin && admin_has_beta {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        beta_rt
            .peers
            .read()
            .unwrap()
            .get(&node("alpha-admin"))
            .is_some()
    );
    assert!(admin_rt.peers.read().unwrap().get(&node("beta")).is_some());

    // 3. HPKE-encrypted DeliverV2 (`ask`) + SignedAckV2 + SSE notifier hook.
    let req_id = rid("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let ask_sealed = {
        let recip = admin_rt.verified_recipient(&node("beta"), NOW).unwrap();
        let id = admin_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&recip),
            allow_artifact_compression: false,
            issued_at: NOW,
            ttl_secs: 600,
            nonce: None,
            payload: &PayloadV2::Deliver(DeliverV2 {
                kind: DeliverKind::Ask,
                transfer_id: [0x11; 16],
                request_id: req_id.clone(),
                from_mailbox_id: mb("codex"),
                to_mailbox_id: mb("claude"),
                body_utf8: "phase3c hello".to_owned(),
                consultation_expires_at: NOW + 600,
                from_banner: Some("admin".to_owned()),
            }),
        })
        .unwrap()
    };
    let ask_ack_bytes = admin_bus
        .get_unicast(
            &KeyExprV2::deliver(cluster_id(), node("beta")),
            ask_sealed.encoded,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let ask_ack = SignedAckV2::decode_closed(&ask_ack_bytes).unwrap();
    assert_eq!(ask_ack.status, AckStatus::Ok);
    assert_eq!(sse_events.lock().unwrap().len(), 1);
    assert_eq!(sse_events.lock().unwrap()[0].0, "claude");

    // 4. ProgressV2 and zstd-compressed ArtifactV2 over dedicated queues.
    let prog_from_beta = {
        let recip = beta_rt
            .verified_recipient(&node("alpha-admin"), NOW + 1)
            .unwrap();
        let id = beta_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&recip),
            allow_artifact_compression: false,
            issued_at: NOW + 1,
            ttl_secs: 120,
            nonce: None,
            payload: &PayloadV2::Progress(ProgressV2 {
                request_id: req_id.clone(),
                seq: 1,
                percent: Some(50),
                message: "halfway".to_owned(),
            }),
        })
        .unwrap()
    };
    // First record matching ask on admin so progress participant check succeeds.
    admin_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(un_agent_link::v2::AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req_id,
            transfer_id: [0x11; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "phase3c hello",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    let prog_ack_bytes = beta_bus
        .get_unicast(
            &KeyExprV2::progress(cluster_id(), node("alpha-admin")),
            prog_from_beta.encoded,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(
        SignedAckV2::decode_closed(&prog_ack_bytes).unwrap().status,
        AckStatus::Ok
    );

    // Send compressible ArtifactV2 from admin -> beta.
    let art_content = vec![b'Z'; 4096];
    let art_sealed = {
        let recip = admin_rt.verified_recipient(&node("beta"), NOW + 2).unwrap();
        let id = admin_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&recip),
            allow_artifact_compression: true,
            issued_at: NOW + 2,
            ttl_secs: 300,
            nonce: None,
            payload: &PayloadV2::Artifact(ArtifactV2 {
                request_id: req_id.clone(),
                safe_filename: SafeFilename::parse("bundle.log").unwrap(),
                sha256: sha256(&art_content),
                content: art_content.clone(),
            }),
        })
        .unwrap()
    };
    let art_ack_bytes = admin_bus
        .get_unicast(
            &KeyExprV2::artifact(cluster_id(), node("beta")),
            art_sealed.encoded,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let art_ack = SignedAckV2::decode_closed(&art_ack_bytes).unwrap();
    assert_eq!(art_ack.status, AckStatus::Ok);
    let detail = ArtifactAckDetailV2::decode(&art_ack.detail_cbor).unwrap();
    assert_eq!(detail.sha256, sha256(&art_content));

    // Conflicting artifact digest for same filename returns Rejected / IdConflict (not Invalid/Overloaded).
    let art_conflict = {
        let recip = admin_rt.verified_recipient(&node("beta"), NOW + 3).unwrap();
        let id = admin_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&recip),
            allow_artifact_compression: false,
            issued_at: NOW + 3,
            ttl_secs: 300,
            nonce: None,
            payload: &PayloadV2::Artifact(ArtifactV2 {
                request_id: req_id.clone(),
                safe_filename: SafeFilename::parse("bundle.log").unwrap(),
                sha256: sha256(b"different"),
                content: b"different".to_vec(),
            }),
        })
        .unwrap()
    };
    let conflict_ack = SignedAckV2::decode_closed(
        &admin_bus
            .get_unicast(
                &KeyExprV2::artifact(cluster_id(), node("beta")),
                art_conflict.encoded,
                Duration::from_secs(2),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(conflict_ack.status, AckStatus::Rejected);
    assert_eq!(conflict_ack.subcode, AckSubcode::IdConflict);

    // Unknown mailbox returns Rejected / MailboxNotFound.
    let bad_mb_ask = {
        let recip = admin_rt.verified_recipient(&node("beta"), NOW + 4).unwrap();
        let id = admin_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&recip),
            allow_artifact_compression: false,
            issued_at: NOW + 4,
            ttl_secs: 600,
            nonce: None,
            payload: &PayloadV2::Deliver(DeliverV2 {
                kind: DeliverKind::Ask,
                transfer_id: [0x12; 16],
                request_id: rid("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2"),
                from_mailbox_id: mb("codex"),
                to_mailbox_id: mb("unknown-box"),
                body_utf8: "no box".to_owned(),
                consultation_expires_at: NOW + 604,
                from_banner: None,
            }),
        })
        .unwrap()
    };
    let bad_mb_ack = SignedAckV2::decode_closed(
        &admin_bus
            .get_unicast(
                &KeyExprV2::deliver(cluster_id(), node("beta")),
                bad_mb_ask.encoded,
                Duration::from_secs(2),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bad_mb_ack.status, AckStatus::Rejected);
    assert_eq!(bad_mb_ack.subcode, AckSubcode::MailboxNotFound);

    // 5. Two-phase CaRenew (including idempotent retry with fresh nonce!) + CaRenewCommit
    //    + 2_160s old X25519 grace + StaleRecipientKey.
    let new_ed = Ed25519Keypair::generate().unwrap();
    let new_x = X25519Secret::generate().unwrap();
    let renewal_id = [0x99; 16];
    let renew_req = RenewRequestV2::sign(
        cluster_id(),
        &node("beta"),
        renewal_id,
        &new_ed,
        new_x.public_bytes(),
        1,
    )
    .unwrap();
    let make_renew_env = |req: &RenewRequestV2, ts: u64| {
        let id = beta_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(&node("alpha-admin")),
            allow_artifact_compression: false,
            issued_at: ts,
            ttl_secs: 60,
            nonce: None,
            payload: &PayloadV2::CaRenew(req.clone()),
        })
        .unwrap()
    };
    let renew_sealed = make_renew_env(&renew_req, NOW + 5);
    let renew_ack_bytes = beta_bus
        .get_unicast(
            &KeyExprV2::ca_renew(cluster_id(), node("alpha-admin")),
            renew_sealed.encoded,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let renew_ack = SignedAckV2::decode_closed(&renew_ack_bytes).unwrap();
    assert_eq!(renew_ack.status, AckStatus::Ok);
    let renew_resp = RenewResponseV2::decode(&renew_ack.detail_cbor).unwrap();
    let new_cert_der = renew_resp.new_cert_der.clone();
    let new_cert_sha = sha256(&new_cert_der);

    // Identical retry with a NEW envelope nonce returns Duplicate with the exact same RenewResponseV2!
    let renew_retry_sealed = make_renew_env(&renew_req, NOW + 5);
    let renew_retry_ack = SignedAckV2::decode_closed(
        &beta_bus
            .get_unicast(
                &KeyExprV2::ca_renew(cluster_id(), node("alpha-admin")),
                renew_retry_sealed.encoded,
                Duration::from_secs(2),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(renew_retry_ack.status, AckStatus::Duplicate);
    assert_eq!(renew_retry_ack.detail_cbor, renew_ack.detail_cbor);

    // Conflicting renewal_id for the same predecessor cert returns Invalid / IdConflict.
    let other_renew = RenewRequestV2::sign(
        cluster_id(),
        &node("beta"),
        [0x88; 16],
        &new_ed,
        new_x.public_bytes(),
        1,
    )
    .unwrap();
    let conflict_renew_ack = SignedAckV2::decode_closed(
        &beta_bus
            .get_unicast(
                &KeyExprV2::ca_renew(cluster_id(), node("alpha-admin")),
                make_renew_env(&other_renew, NOW + 5).encoded,
                Duration::from_secs(2),
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(conflict_renew_ack.status, AckStatus::Invalid);
    assert_eq!(conflict_renew_ack.subcode, AckSubcode::IdConflict);

    // Rotate beta identity keeping old X25519 key in 2_160s grace.
    let old_beta_recip = VerifiedRecipient::select(
        &ca.cert_der,
        &beta_initial_cert,
        &node("beta"),
        &un_agent_link_protocol::state::RevocationSet::new(),
        &un_agent_link_protocol::state::IssuanceSet::new(),
        NOW + 5,
    )
    .unwrap();
    beta_rt
        .identity
        .write()
        .unwrap()
        .rotate_identity(new_cert_der.clone(), new_ed, new_x, NOW + 5);

    // Send RenewCommitV2 using the NEW cert.
    let commit_sealed = {
        let id = beta_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(&node("alpha-admin")),
            allow_artifact_compression: false,
            issued_at: NOW + 6,
            ttl_secs: 60,
            nonce: None,
            payload: &PayloadV2::CaRenewCommit(RenewCommitV2 {
                renewal_id,
                new_cert_sha256: new_cert_sha,
            }),
        })
        .unwrap()
    };
    // Sending CaRenewCommit to non-issuer beta returns NotActiveIssuer with latest IssuerEpochV2 detail!
    let commit_to_beta = {
        let id = beta_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(&node("beta")),
            allow_artifact_compression: false,
            issued_at: NOW + 6,
            ttl_secs: 60,
            nonce: None,
            payload: &PayloadV2::CaRenewCommit(RenewCommitV2 {
                renewal_id,
                new_cert_sha256: new_cert_sha,
            }),
        })
        .unwrap()
    };
    let not_issuer_res =
        beta_rt.handle_inbound_query(Purpose::CaRenewCommit, &commit_to_beta.encoded, NOW + 6);
    let InboundAction::ReplyBytes(not_issuer_bytes) = not_issuer_res else {
        panic!("expected NotActiveIssuer ACK");
    };
    let not_issuer_ack = SignedAckV2::decode_closed(&not_issuer_bytes).unwrap();
    assert_eq!(not_issuer_ack.status, AckStatus::Rejected);
    assert_eq!(not_issuer_ack.subcode, AckSubcode::NotActiveIssuer);
    assert!(!not_issuer_ack.detail_cbor.is_empty());

    let commit_ack_bytes = beta_bus
        .get_unicast(
            &KeyExprV2::ca_renew_commit(cluster_id(), node("alpha-admin")),
            commit_sealed.encoded,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(
        SignedAckV2::decode_closed(&commit_ack_bytes)
            .unwrap()
            .status,
        AckStatus::Ok
    );

    // Admin revokes old beta serial after +60s.
    let revoked_count = admin_rt
        .process_due_renewal_revocations(NOW + 6 + 60)
        .unwrap();
    assert_eq!(revoked_count, 1);

    // Envelope encrypted to beta's OLD X25519 key succeeds WITHIN 2_160s grace.
    let send_old_key = |ts: u64, tid: u8, req: &str| {
        let id = admin_rt.identity.read().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&old_beta_recip),
            allow_artifact_compression: false,
            issued_at: ts,
            ttl_secs: 600,
            nonce: None,
            payload: &PayloadV2::Deliver(DeliverV2 {
                kind: DeliverKind::Ask,
                transfer_id: [tid; 16],
                request_id: rid(req),
                from_mailbox_id: mb("codex"),
                to_mailbox_id: mb("claude"),
                body_utf8: "grace test".to_owned(),
                consultation_expires_at: ts + 600,
                from_banner: None,
            }),
        })
        .unwrap()
    };
    let grace_ok = beta_rt.handle_inbound_query(
        Purpose::Deliver,
        &send_old_key(NOW + 100, 0x41, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").encoded,
        NOW + 100,
    );
    let InboundAction::ReplyBytes(ack_ok) = grace_ok else {
        panic!("expected ReplyBytes within HPKE grace");
    };
    assert_eq!(
        SignedAckV2::decode_closed(&ack_ok).unwrap().status,
        AckStatus::Ok
    );

    // Past 2_160s grace, beta returns SignedAckV2(StaleRecipientKey).
    let after_grace = NOW + 5 + HPKE_KEY_GRACE_SECS + 10;
    let stale_res = beta_rt.handle_inbound_query(
        Purpose::Deliver,
        &send_old_key(after_grace, 0x42, "cccccccccccccccccccccccccccccccc").encoded,
        after_grace,
    );
    let InboundAction::ReplyBytes(ack_stale) = stale_res else {
        panic!("expected SignedAckV2(StaleRecipientKey)");
    };
    let parsed_stale = SignedAckV2::decode_closed(&ack_stale).unwrap();
    assert_eq!(parsed_stale.subcode, AckSubcode::StaleRecipientKey);

    // 6. Real validly-signed envelope from a revoked certificate MUST drop silently.
    let revoked_ed = Ed25519Keypair::generate().unwrap();
    let revoked_x = X25519Secret::generate().unwrap();
    let revoked_leaf_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &ca.cert_der,
        ca_key: &ca.keypair,
        node_name: &node("evicted"),
        leaf_ed25519_pub: &revoked_ed.public_bytes(),
        ext: &LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: revoked_x.public_bytes(),
            initial_pubkey_sha256: pubkey_sha256(&revoked_ed.public_bytes()),
        },
        serial: serial(77),
        not_before_unix: NOW - 60,
        not_after_unix: NOW + 90 * 86_400,
    })
    .unwrap();
    let revoked_leaf =
        verify_leaf_cert(&ca.cert_der, &revoked_leaf_der, &node("evicted"), NOW).unwrap();
    let rev_s77 = RevocationEntryV2::sign(
        &ca.keypair,
        cluster_id(),
        RevocationScope::Certificate,
        node("evicted"),
        None,
        Some(serial(77)),
        node("alpha-admin"),
        NOW + 70,
        "evicted".to_owned(),
        revoked_leaf.not_after,
    )
    .unwrap();
    beta_rt
        .store
        .lock()
        .unwrap()
        .insert_revocation(rev_s77, NOW + 70)
        .unwrap();
    let beta_recip = {
        let id = beta_rt.identity.read().unwrap();
        let s = beta_rt.store.lock().unwrap();
        VerifiedRecipient::select(
            &ca.cert_der,
            &id.leaf_cert_der,
            &node("beta"),
            s.revocations(),
            s.issuances(),
            NOW + 75,
        )
        .unwrap()
    };
    let valid_from_revoked = seal_envelope(SealEnvelopeParams {
        cluster_id: cluster_id(),
        sender_node: &node("evicted"),
        sender_cert_der: &revoked_leaf_der,
        sender_key: &revoked_ed,
        target: EnvelopeTarget::Encrypted(&beta_recip),
        allow_artifact_compression: false,
        issued_at: NOW + 75,
        ttl_secs: 600,
        nonce: None,
        payload: &PayloadV2::Deliver(DeliverV2 {
            kind: DeliverKind::Ask,
            transfer_id: [0x77; 16],
            request_id: rid("77777777777777777777777777777777"),
            from_mailbox_id: mb("codex"),
            to_mailbox_id: mb("claude"),
            body_utf8: "should drop".to_owned(),
            consultation_expires_at: NOW + 675,
            from_banner: None,
        }),
    })
    .unwrap();
    assert_eq!(
        beta_rt.handle_inbound_query(Purpose::Deliver, &valid_from_revoked.encoded, NOW + 75),
        InboundAction::SilentDrop
    );
    // Outbound Info must be denied while in RecoverySyncOnly.
    let rec_dir = tempfile::tempdir().unwrap();
    let rec_id = make_identity(&ca, "rec-node", 88, false);
    let rec_rt = make_runtime(&rec_dir, "rec", rec_id, DaemonTrustState::RecoverySyncOnly);
    assert!(rec_rt.build_info_snapshot_put(NOW).is_err());
    assert!(rec_rt.build_info_query(None, NOW).is_err());
}

#[tokio::test]
async fn tcp_onboarding_invite_and_attempt_capped_sas_approve() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let ca_hash = pubkey_sha256(&ca.keypair.public_bytes());
    let mut admin_store = V2Store::open(
        dir.path().join("admin.sqlite3"),
        dir.path().join("admin-floor.json"),
        cluster_id(),
        node("alpha-admin"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    admin_store.mark_initialized().unwrap();
    let ep1 = IssuerEpochV2::sign(&ca.keypair, cluster_id(), 1, node("alpha-admin"), NOW).unwrap();
    let ce1 = CertEpochV2::sign(&ca.keypair, cluster_id(), 1, NOW).unwrap();
    admin_store.insert_cert_epoch(ce1).unwrap();
    admin_store.promote_active_issuer(ep1).unwrap();

    // 1. SPAKE2 Invite flow over real loopback TCP with persisted invite, max_uses,
    //    idempotent replay after exhaustion, and node-name conflict protection.
    let invite_id = [0x33; 16];
    let code = "ABCDEFGH23";
    admin_store
        .create_invite(invite_id, code, NOW + 600, 1, NOW)
        .unwrap();
    let admin_store = Arc::new(Mutex::new(admin_store));
    let limiter = Arc::new(Mutex::new(InviteAttemptLimiter::new(invite_id, 3)));

    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();
    let ca_der = ca.cert_der.clone();
    let ca_pem = ca.cert_pem.as_bytes().to_vec();
    let ca_key_bytes = *ca.keypair.seed_bytes();

    let s1 = admin_store.clone();
    let l1 = limiter.clone();
    let ca_der_s1 = ca_der.clone();
    let ca_pem_s1 = ca_pem.clone();
    let lst1 = listener.clone();
    let server_task = tokio::spawn(async move {
        let (mut sock, _) = lst1.accept().await.unwrap();
        let ca_kp = Ed25519Keypair::from_seed(ca_key_bytes);
        run_invite_issuer_tcp(
            &mut sock,
            s1,
            l1,
            InviteIssuerParams {
                invite_id,
                ca_cert_der: &ca_der_s1,
                ca_pem: &ca_pem_s1,
                ca_key: &ca_kp,
                cluster_description: "test cluster",
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(|| NOW),
            },
        )
        .await
        .unwrap()
    });

    let joiner_ed = Ed25519Keypair::generate().unwrap();
    let joiner_x = X25519Secret::generate().unwrap();
    let joiner_enc_pub = joiner_x.public_bytes();
    let mut client = TcpStream::connect(addr).await.unwrap();
    let enrolled = run_invite_joiner_tcp(
        &mut client,
        InviteJoinerParams {
            invite_id: Some(invite_id),
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(ca_hash),
            },
            code,
            joiner_node: node("gamma"),
            joiner_ed_key: &joiner_ed,
            joiner_enc_x25519_pub: joiner_enc_pub,
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        enrolled.initial_trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );
    let joined_name = server_task.await.unwrap();
    assert_eq!(joined_name, node("gamma"));
    assert_eq!(admin_store.lock().unwrap().issuances().len(), 1);

    // 1b. Idempotent retry by the SAME (invite_id, gamma, ed_pub, enc_pub) succeeds even
    //     after max_uses = 1 is consumed and returns the identical certificate!
    let s1b = admin_store.clone();
    let l1b = limiter.clone();
    let ca_der_s1b = ca_der.clone();
    let ca_pem_s1b = ca_pem.clone();
    let lst1b = listener.clone();
    let retry_srv = tokio::spawn(async move {
        let (mut sock, _) = lst1b.accept().await.unwrap();
        let ca_kp = Ed25519Keypair::from_seed(ca_key_bytes);
        run_invite_issuer_tcp(
            &mut sock,
            s1b,
            l1b,
            InviteIssuerParams {
                invite_id,
                ca_cert_der: &ca_der_s1b,
                ca_pem: &ca_pem_s1b,
                ca_key: &ca_kp,
                cluster_description: "test cluster",
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(|| NOW + 1),
            },
        )
        .await
        .unwrap()
    });
    let mut client_retry = TcpStream::connect(addr).await.unwrap();
    let enrolled_retry = run_invite_joiner_tcp(
        &mut client_retry,
        InviteJoinerParams {
            invite_id: Some(invite_id),
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(ca_hash),
            },
            code,
            joiner_node: node("gamma"),
            joiner_ed_key: &joiner_ed,
            joiner_enc_x25519_pub: joiner_enc_pub,
            now_unix: NOW + 1,
        },
    )
    .await
    .unwrap();
    retry_srv.await.unwrap();
    assert_eq!(enrolled_retry.leaf.serial, enrolled.leaf.serial);
    assert_eq!(
        enrolled_retry.leaf.ed25519_pubkey_sha256,
        enrolled.leaf.ed25519_pubkey_sha256
    );
    assert_eq!(admin_store.lock().unwrap().issuances().len(), 1);

    // 1c. A second different node using the exhausted max_uses = 1 invite is rejected!
    let s1c = admin_store.clone();
    let l1c = limiter.clone();
    let ca_der_s1c = ca_der.clone();
    let ca_pem_s1c = ca_pem.clone();
    let lst1c = listener.clone();
    let exh_srv = tokio::spawn(async move {
        let (mut sock, _) = lst1c.accept().await.unwrap();
        let ca_kp = Ed25519Keypair::from_seed(ca_key_bytes);
        run_invite_issuer_tcp(
            &mut sock,
            s1c,
            l1c,
            InviteIssuerParams {
                invite_id,
                ca_cert_der: &ca_der_s1c,
                ca_pem: &ca_pem_s1c,
                ca_key: &ca_kp,
                cluster_description: "test cluster",
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(|| NOW + 2),
            },
        )
        .await
    });
    let intr_ed = Ed25519Keypair::generate().unwrap();
    let intr_x = X25519Secret::generate().unwrap();
    let mut client_exh = TcpStream::connect(addr).await.unwrap();
    assert!(
        run_invite_joiner_tcp(
            &mut client_exh,
            InviteJoinerParams {
                invite_id: Some(invite_id),
                mode: InviteMode::SingleUse {
                    ca_pubkey_hash: Some(ca_hash),
                },
                code,
                joiner_node: node("intruder"),
                joiner_ed_key: &intr_ed,
                joiner_enc_x25519_pub: intr_x.public_bytes(),
                now_unix: NOW + 2,
            },
        )
        .await
        .is_err()
    );
    assert!(exh_srv.await.unwrap().is_err());

    // 1d. Fresh invite attempting to enroll as `alpha-admin` (issuer name) MUST be rejected.
    let hijack_id = [0x35; 16];
    admin_store
        .lock()
        .unwrap()
        .create_invite(hijack_id, code, NOW + 600, 1, NOW)
        .unwrap();
    let s1d = admin_store.clone();
    let l1d = Arc::new(Mutex::new(InviteAttemptLimiter::new(hijack_id, 3)));
    let ca_der_s1d = ca_der.clone();
    let ca_pem_s1d = ca_pem.clone();
    let lst1d = listener.clone();
    let hijack_srv = tokio::spawn(async move {
        let (mut sock, _) = lst1d.accept().await.unwrap();
        let ca_kp = Ed25519Keypair::from_seed(ca_key_bytes);
        run_invite_issuer_tcp(
            &mut sock,
            s1d,
            l1d,
            InviteIssuerParams {
                invite_id: hijack_id,
                ca_cert_der: &ca_der_s1d,
                ca_pem: &ca_pem_s1d,
                ca_key: &ca_kp,
                cluster_description: "test cluster",
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(|| NOW),
            },
        )
        .await
    });
    let mut client_hijack = TcpStream::connect(addr).await.unwrap();
    let hijack_err = run_invite_joiner_tcp(
        &mut client_hijack,
        InviteJoinerParams {
            invite_id: Some(hijack_id),
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(ca_hash),
            },
            code,
            joiner_node: node("alpha-admin"),
            joiner_ed_key: &intr_ed,
            joiner_enc_x25519_pub: intr_x.public_bytes(),
            now_unix: NOW,
        },
    )
    .await;
    assert!(hijack_err.is_err());
    assert!(hijack_srv.await.unwrap().is_err());

    // 2. 3-stage committed X25519 + attempt-capped LAN SAS approval over real loopback TCP.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let req_id = [0x44; 16];
    let (sas_tx, sas_rx) = tokio::sync::oneshot::channel::<String>();
    let ca_der2 = ca.cert_der.clone();
    let ca_pem2 = ca.cert_pem.as_bytes().to_vec();
    let ca_key_bytes2 = *ca.keypair.seed_bytes();

    let waiter_ed = Ed25519Keypair::generate().unwrap();
    let waiter_x = X25519Secret::generate().unwrap();
    let waiter_enc_pub = waiter_x.public_bytes();
    let waiter_task = tokio::spawn(async move {
        let mut waiter = ApproveWaiterSession::new(req_id, node("delta"));
        assert_eq!(waiter.attempts_remaining(), MAX_APPROVE_ATTEMPTS);
        let (mut sock, _) = listener2.accept().await.unwrap();
        let enrolled = run_approve_waiter_tcp(
            &mut sock,
            &mut waiter,
            &waiter_ed,
            waiter_enc_pub,
            NOW,
            |sas, _admin, _pin| async move {
                let _ = sas_tx.send(sas);
                true
            },
        )
        .await
        .unwrap();
        (enrolled, waiter.attempts_remaining())
    });

    let mut admin_sock = TcpStream::connect(addr2).await.unwrap();
    let ca_kp2 = Ed25519Keypair::from_seed(ca_key_bytes2);
    let admin_pdir = un_agent_link::v2::V2ProfileDir::new(dir.path());
    let un_agent_link::v2::ProfileAccess::Offline(offline_lock) =
        un_agent_link::v2::acquire_profile_access(&admin_pdir).unwrap()
    else {
        panic!("expected offline profile lock");
    };
    let approved_name = run_approve_admin_tcp_offline(
        &mut admin_sock,
        admin_store.clone(),
        &offline_lock,
        ApproveAdminParams {
            request_id: req_id,
            expected_joiner: node("delta"),
            ca_cert_der: &ca_der2,
            ca_pem: &ca_pem2,
            ca_key: &ca_kp2,
            cluster_description: "test cluster",
            readiness_check: Arc::new(|_, _| true),
            clock: Arc::new(|| NOW),
        },
        |admin_sas, _joiner| async move {
            let waiter_sas = sas_rx.await.unwrap();
            assert_eq!(admin_sas, waiter_sas);
            Some(admin_sas)
        },
    )
    .await
    .unwrap();
    assert_eq!(approved_name, node("delta"));
    let (delta_enrolled, remaining) = waiter_task.await.unwrap();
    assert_eq!(
        delta_enrolled.initial_trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );
    assert_eq!(remaining, MAX_APPROVE_ATTEMPTS - 1);
    assert_eq!(admin_store.lock().unwrap().issuances().len(), 2);

    // 2b. Verify RAII waiter guard releases active slot on failure without refunding attempt counter.
    let mut bad_waiter = ApproveWaiterSession::new([0x55; 16], node("epsilon"));
    let bad_ed = Ed25519Keypair::generate().unwrap();
    let bad_x = X25519Secret::generate().unwrap();
    for expected_rem in [2u8, 1u8, 0u8] {
        let (mut w_sock, mut a_sock) = tokio::io::duplex(4096);
        let (_, commit) = un_agent_link_protocol::onboarding::ApproveAdmin::start(
            [0x55; 16],
            node("alpha-admin"),
            node("epsilon"),
            cluster_id(),
            ca_hash,
        )
        .unwrap();
        un_agent_link::v2::write_frame(&mut a_sock, &commit, Duration::from_secs(2))
            .await
            .unwrap();
        drop(a_sock); // abruptly close after sending commit -> waiter must abort active slot cleanly
        assert!(
            run_approve_waiter_tcp(
                &mut w_sock,
                &mut bad_waiter,
                &bad_ed,
                bad_x.public_bytes(),
                NOW,
                |_, _, _| async { false },
            )
            .await
            .is_err()
        );
        assert_eq!(bad_waiter.attempts_remaining(), expected_rem);
    }
    assert!(bad_waiter.is_exhausted());
}

#[test]
fn auto_renew_backoff_persistence_artifact_route_and_doctor_cli_json() {
    // 1. should_auto_renew boundaries.
    assert!(!should_auto_renew(NOW, NOW + 10 * 86_400, NOW + 4 * 86_400));
    assert!(should_auto_renew(NOW, NOW + 10 * 86_400, NOW + 5 * 86_400));
    assert!(!should_auto_renew(
        NOW,
        NOW + 90 * 86_400,
        NOW + 59 * 86_400
    ));
    assert!(should_auto_renew(NOW, NOW + 90 * 86_400, NOW + 60 * 86_400));

    // 2. ReloadBackoffState persists across V2Store reopen.
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let db = dir.path().join("doc.sqlite3");
    let floor = dir.path().join("doc-floor.json");
    let cert_sha = [0xAA; 32];
    let acl_sha = [0xBB; 32];
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        let mut bo = ReloadBackoffState::new(cert_sha, 10_000, 120_000);
        bo.set_persisted_cert_sha256([0xCC; 32]);
        bo.set_persisted_acl_sha256(acl_sha);
        bo.record_failure(NOW * 1_000);
        save_reload_backoff(&mut s, &bo).unwrap();
    }
    let reopened = V2Store::open(
        &db,
        &floor,
        cluster_id(),
        node("alpha"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    let restored = load_reload_backoff(&reopened, NOW * 1_000)
        .unwrap()
        .unwrap();
    assert!(!restored.should_attempt_reload(NOW * 1_000 + 1_000));
    assert!(restored.should_attempt_reload(NOW * 1_000 + 10_000));

    // 3. Non-listening artifact send rule.
    assert_eq!(
        V2DaemonRuntime::decide_artifact_send_route(&IpcProbeResult::DaemonAvailable, false, None)
            .unwrap(),
        ArtifactSendRoute::DelegateIpc
    );
    assert_eq!(
        V2DaemonRuntime::decide_artifact_send_route(
            &IpcProbeResult::DaemonAbsent,
            true,
            Some("tls/127.0.0.1:7447")
        )
        .unwrap(),
        ArtifactSendRoute::StandaloneOutboundOnly
    );
    assert!(
        V2DaemonRuntime::decide_artifact_send_route(&IpcProbeResult::DaemonAbsent, false, None)
            .is_err()
    );

    // 4. DoctorV2Report & WorkerJsonResponse v2 contract (including queue metrics & credential mismatch).
    let mismatch_diag = un_agent_link::v2::TransportDiagSummary {
        active_cert_sha256_hex: "00".repeat(32),
        active_acl_sha256_hex: "00".repeat(32),
        is_active_issuer: false,
        malformed_key_drops: 1,
        draining_drops: 0,
        reply_send_failures: 0,
        in_flight_replies: 0,
        outbound_in_flight: 0,
        deliver_queue: Default::default(),
        control_queue: Default::default(),
        admin_and_sync_queue: Default::default(),
        artifact_queue: Default::default(),
    };
    let report = build_doctor_v2_report(
        &reopened,
        Some("127.0.0.1:47890".parse().unwrap()),
        Some(mismatch_diag),
    );
    assert_eq!(report.schema_version, CLI_CONTRACT_VERSION);
    assert!(report.credential_reload_mismatch);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w == "reload_credentials_mismatch")
    );
    let resp = WorkerJsonResponse::ok("doctor", report);
    let json_text = serde_json::to_string(&resp).unwrap();
    assert!(json_text.contains("\"schema_version\":2"));
    assert!(json_text.contains("\"deliver_queue\""));
    assert!(json_text.contains("\"dropped_full\""));
    assert!(!json_text.contains("ual2_"));
    assert!(!json_text.contains("Mcp-Session-Id"));
}

#[cfg(feature = "zenoh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_zenoh_mtls_loopback_e2e_and_live_reload() {
    use un_agent_link::v2::{execute_live_reload, spawn_zenoh_workers};
    use un_agent_link_zenoh::{
        ConnectionMode, TlsCredentials, TransportConfig, TransportController,
    };

    let dir = tempfile::tempdir().unwrap();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ca = generate_ca(cluster_id(), now_unix - 3_600, now_unix + 365 * 86_400).unwrap();

    let to_pem = |der: &[u8], label: &str| -> Vec<u8> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out.into_bytes()
    };

    let make_creds = |name: &str, ser: u8| -> (DaemonIdentity, TlsCredentials) {
        let ed = Ed25519Keypair::generate().unwrap();
        let x = X25519Secret::generate().unwrap();
        let init_pk = pubkey_sha256(&ed.public_bytes());
        let ext = LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: x.public_bytes(),
            initial_pubkey_sha256: init_pk,
        };
        let leaf_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca.cert_der,
            ca_key: &ca.keypair,
            node_name: &node(name),
            leaf_ed25519_pub: &ed.public_bytes(),
            ext: &ext,
            serial: serial(ser),
            not_before_unix: now_unix - 60,
            not_after_unix: now_unix + 90 * 86_400,
        })
        .unwrap();
        let id = DaemonIdentity {
            cluster_id: cluster_id(),
            local_node: node(name),
            ca_cert_der: ca.cert_der.clone(),
            ca_pub: ca.keypair.public_bytes(),
            leaf_cert_der: leaf_der.clone(),
            ed25519_key: Ed25519Keypair::from_seed(*ed.seed_bytes()),
            active_x25519: x,
            previous_x25519: None,
            ca_key: None,
            node_description: name.to_owned(),
            tags: vec![],
            fixed_mailboxes: vec![mb("codex")],
        };
        let creds = TlsCredentials::new(
            ca.cert_pem.as_bytes().to_vec(),
            to_pem(&leaf_der, "CERTIFICATE"),
            to_pem(&ed.to_pkcs8_der(), "PRIVATE KEY"),
        );
        (id, creds)
    };

    let (id_a, creds_a) = make_creds("alpha", 10);
    let (id_b, creds_b) = make_creds("beta", 11);
    let cert_b_der = id_b.leaf_cert_der.clone();

    // Reserve a free loopback port for alpha listener.
    let port_a = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg_a = TransportConfig {
        cluster_id: cluster_id(),
        local_node: node("alpha"),
        mode: ConnectionMode::ExplicitListen {
            listen: vec![format!("tls/127.0.0.1:{port_a}")],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        tls: creds_a,
        allowed_peers: [node("beta")].into_iter().collect(),
        revoked_peers: Default::default(),
        queues: InboundQueuesConfig::default(),
        pre_auth_limiter: PreAuthRateLimitConfig::default(),
        outbound: OutboundSchedulerConfig::default(),
    };
    let cfg_b = TransportConfig {
        cluster_id: cluster_id(),
        local_node: node("beta"),
        mode: ConnectionMode::OutboundOnly {
            connect: vec![format!("tls/127.0.0.1:{port_a}")],
        },
        tls: creds_b,
        allowed_peers: [node("alpha")].into_iter().collect(),
        revoked_peers: Default::default(),
        queues: InboundQueuesConfig::default(),
        pre_auth_limiter: PreAuthRateLimitConfig::default(),
        outbound: OutboundSchedulerConfig::default(),
    };

    let rt_a = make_runtime(&dir, "z-alpha", id_a, DaemonTrustState::Healthy);
    let rt_b = make_runtime(&dir, "z-beta", id_b, DaemonTrustState::Healthy);
    rt_a.store.lock().unwrap().mark_initialized().unwrap();
    rt_b.store.lock().unwrap().mark_initialized().unwrap();

    let (ctrl_a, rx_a) = TransportController::open(&cfg_a, now_unix).await.unwrap();
    let (ctrl_b, _rx_b) = TransportController::open(&cfg_b, now_unix).await.unwrap();
    let out_b = ctrl_b.outbound();
    let _wa = spawn_zenoh_workers(rx_a, rt_a.clone(), Arc::new(move || now_unix));

    // Wait briefly for mTLS session establishment.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Send HPKE-encrypted DeliverV2 ask from beta -> alpha over real Zenoh mTLS.
    let ask_sealed = {
        let alpha_cert = rt_a.identity.read().unwrap().leaf_cert_der.clone();
        let b_id = rt_b.identity.read().unwrap();
        let b_store = rt_b.store.lock().unwrap();
        let recip_a = VerifiedRecipient::select(
            &ca.cert_der,
            &alpha_cert,
            &node("alpha"),
            b_store.revocations(),
            b_store.issuances(),
            now_unix,
        )
        .unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &cert_b_der,
            sender_key: &b_id.ed25519_key,
            target: EnvelopeTarget::Encrypted(&recip_a),
            allow_artifact_compression: false,
            issued_at: now_unix,
            ttl_secs: 600,
            nonce: None,
            payload: &PayloadV2::Deliver(DeliverV2 {
                kind: DeliverKind::Ask,
                transfer_id: [0x66; 16],
                request_id: rid("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                from_mailbox_id: mb("codex"),
                to_mailbox_id: mb("codex"),
                body_utf8: "real zenoh v2".to_owned(),
                consultation_expires_at: now_unix + 600,
                from_banner: None,
            }),
        })
        .unwrap()
    };
    let ack_bytes = out_b
        .get_unicast(
            &KeyExprV2::deliver(cluster_id(), node("alpha")),
            ask_sealed.encoded,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(
        SignedAckV2::decode_closed(&ack_bytes).unwrap().status,
        AckStatus::Ok
    );

    // Verify execute_live_reload DualSessionSwap succeeds cleanly on outbound-only beta.
    let mut backoff = ReloadBackoffState::new(cfg_b.tls.cert_fingerprint_sha256(), 10, 60);
    let (ctrl_b2, _rx_b2, _drain) = execute_live_reload(
        ctrl_b,
        &cfg_b,
        now_unix,
        now_unix * 1_000,
        Duration::from_secs(1),
        &mut backoff,
        || async { Ok(()) },
    )
    .await
    .map_err(|e| e.source)
    .unwrap();

    // Verify commit_hook failure preserves replacement controller + receivers and records backoff failure.
    let err = match execute_live_reload(
        ctrl_b2,
        &cfg_b,
        now_unix,
        now_unix * 1_000 + 100,
        Duration::from_secs(1),
        &mut backoff,
        || async {
            Err(un_agent_link_zenoh::TransportError::InvalidConfig(
                "simulated commit failure",
            ))
        },
    )
    .await
    {
        Ok(_) => panic!("commit_hook failure must return Err"),
        Err(e) => e,
    };
    assert!(err.controller.is_some());
    assert!(err.receivers.is_some());
    assert!(backoff.snapshot().consecutive_failures >= 1);
    let _ = ctrl_a;
}

#[test]
fn doctor_warns_on_corrupt_reload_backoff_and_peer_directory_preserves_higher_cert_seq() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 60, NOW + 365 * 86_400).unwrap();
    let mut store = V2Store::open(
        dir.path().join("doc.sqlite3"),
        dir.path().join("doc-floor.json"),
        cluster_id(),
        node("alpha"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    store.mark_initialized().unwrap();
    store.set_reload_backoff_json(Some("{not-json")).unwrap();
    let report = un_agent_link::v2::build_doctor_v2_report(&store, None, None);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w == "reload_backoff_unreadable"),
        "expected reload_backoff_unreadable warning, got {:?}",
        report.warnings
    );

    // PeerDirectory::update_snapshot must not downgrade a higher cert_seq leaf cert.
    let ed = Ed25519Keypair::generate().unwrap();
    let x = X25519Secret::generate().unwrap();
    let init_pk = pubkey_sha256(&ed.public_bytes());
    let old_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &ca.cert_der,
        ca_key: &ca.keypair,
        node_name: &node("beta"),
        leaf_ed25519_pub: &ed.public_bytes(),
        ext: &LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: x.public_bytes(),
            initial_pubkey_sha256: init_pk,
        },
        serial: serial(50),
        not_before_unix: NOW - 60,
        not_after_unix: NOW + 90 * 86_400,
    })
    .unwrap();
    let old_leaf = verify_leaf_cert(&ca.cert_der, &old_der, &node("beta"), NOW).unwrap();
    let new_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &ca.cert_der,
        ca_key: &ca.keypair,
        node_name: &node("beta"),
        leaf_ed25519_pub: &ed.public_bytes(),
        ext: &LeafExtV2 {
            cert_seq: 2,
            enc_x25519_pub: x.public_bytes(),
            initial_pubkey_sha256: init_pk,
        },
        serial: serial(51),
        not_before_unix: NOW - 60,
        not_after_unix: NOW + 90 * 86_400,
    })
    .unwrap();
    let new_leaf = verify_leaf_cert(&ca.cert_der, &new_der, &node("beta"), NOW).unwrap();
    let mut peers = un_agent_link::v2::PeerDirectory::new();
    peers.observe_cert(node("beta"), new_der, new_leaf, NOW);
    let snap = un_agent_link_protocol::payloads::InfoSnapshotV2 {
        durable_requests: false,
        standby: vec![],
        snapshot_generation: 1,
        snapshot_seq: 1,
        snapshot_expires_at: NOW + 120,
        node_description: "beta".to_owned(),
        tags: Vec::new(),
        fixed_mailboxes: Vec::new(),
        active_sessions: Vec::new(),
        revocation_entry_count: 0,
        revocation_set_hash: [0; 32],
        issuance_event_count: 0,
        issuance_set_hash: [0; 32],
        issuer_epoch: None,
        cert_epoch: None,
        in_reply_to: None,
    };
    assert!(peers.update_snapshot(
        node("beta"),
        old_der.clone(),
        old_leaf.clone(),
        snap,
        NOW + 1
    ));
    assert_eq!(peers.get(&node("beta")).unwrap().leaf_cert.ext.cert_seq, 2);

    // Older snapshot carrying a HIGHER cert_seq MUST still update the stored certificate.
    let newer_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &ca.cert_der,
        ca_key: &ca.keypair,
        node_name: &node("beta"),
        leaf_ed25519_pub: &ed.public_bytes(),
        ext: &LeafExtV2 {
            cert_seq: 3,
            enc_x25519_pub: x.public_bytes(),
            initial_pubkey_sha256: init_pk,
        },
        serial: serial(52),
        not_before_unix: NOW - 60,
        not_after_unix: NOW + 90 * 86_400,
    })
    .unwrap();
    let newer_leaf = verify_leaf_cert(&ca.cert_der, &newer_der, &node("beta"), NOW).unwrap();
    let stale_snap = un_agent_link_protocol::payloads::InfoSnapshotV2 {
        durable_requests: false,
        standby: vec![],
        snapshot_generation: 1,
        snapshot_seq: 1,
        snapshot_expires_at: NOW + 120,
        node_description: "beta-stale".to_owned(),
        tags: Vec::new(),
        fixed_mailboxes: Vec::new(),
        active_sessions: Vec::new(),
        revocation_entry_count: 0,
        revocation_set_hash: [0; 32],
        issuance_event_count: 0,
        issuance_set_hash: [0; 32],
        issuer_epoch: None,
        cert_epoch: None,
        in_reply_to: None,
    };
    assert!(!peers.update_snapshot(
        node("beta"),
        newer_der,
        newer_leaf.clone(),
        stale_snap,
        NOW + 2,
    ));
    assert_eq!(peers.get(&node("beta")).unwrap().leaf_cert.ext.cert_seq, 3);

    // When the held higher cert_seq is revoked, observe_cert_checked falls back to valid lower cert_seq.
    let mut revs = un_agent_link_protocol::state::RevocationSet::new();
    let rev_entry = RevocationEntryV2::sign(
        &ca.keypair,
        cluster_id(),
        RevocationScope::Certificate,
        node("beta"),
        None,
        Some(newer_leaf.serial),
        node("alpha"),
        NOW + 3,
        "revoked higher seq".to_owned(),
        newer_leaf.not_after,
    )
    .unwrap();
    revs.insert_verified(rev_entry, &ca.keypair.public_bytes(), cluster_id())
        .unwrap();
    peers.observe_cert_checked(node("beta"), old_der, old_leaf, &revs, NOW + 3);
    assert_eq!(peers.get(&node("beta")).unwrap().leaf_cert.ext.cert_seq, 0);
}

#[test]
fn zstd_compressed_state_sync_multipage_and_startup_renewal_maintenance() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 60, NOW + 365 * 86_400).unwrap();
    let ie = IssuerEpochV2::sign(&ca.keypair, cluster_id(), 1, node("alpha"), NOW).unwrap();
    let ce = CertEpochV2::sign(&ca.keypair, cluster_id(), 1, NOW).unwrap();

    let mut store_a = V2Store::open(
        dir.path().join("a.sqlite3"),
        dir.path().join("a-floor.json"),
        cluster_id(),
        node("alpha"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    store_a.mark_initialized().unwrap();
    store_a.insert_issuer_epoch(ie.clone()).unwrap();
    store_a.insert_cert_epoch(ce.clone()).unwrap();

    // Populate enough revocations (> 70) so the encoded StateSyncBundleV2 triggers Compression::Zstd.
    for i in 1..=72u8 {
        let rev = RevocationEntryV2::sign(
            &ca.keypair,
            cluster_id(),
            RevocationScope::Certificate,
            node(&format!("retired-{i}")),
            None,
            Some(serial(i)),
            node("alpha"),
            NOW,
            format!("revoked-reason-padding-for-zstd-compression-check-{i}"),
            NOW + 86_400,
        )
        .unwrap();
        store_a.insert_revocation(rev, NOW).unwrap();
    }
    // Also enqueue an overdue uncommitted renewal so run_startup_maintenance revokes it.
    let iss_overdue = un_agent_link_protocol::state::IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("gamma"),
        [0x77; 32],
        [0x88; 32],
        serial(200),
        1,
        un_agent_link_protocol::state::IssuanceKind::Renew,
        NOW + 86_400,
        node("alpha"),
        1,
        NOW - 4_000,
    )
    .unwrap();
    store_a
        .record_issuer_renewal(
            &node("gamma"),
            serial(199),
            NOW + 10_000,
            [0x66; 16],
            iss_overdue,
            [0x44; 32],
            [0x55; 32],
            [0x66; 32],
            b"resp",
            NOW - 4_000,
        )
        .unwrap();

    let id_a = make_identity(&ca, "alpha", 250, true);
    let rt_a = V2DaemonRuntime::new(
        store_a,
        id_a,
        ArtifactJournalConfig::new(dir.path().join("art-a")),
    );
    let maint = rt_a.run_startup_maintenance(NOW);
    assert_eq!(maint.renewal_revocations_applied, 1);
    assert_eq!(maint.renewal_revocations_failed, 0);
    assert!(
        maint.errors.is_empty(),
        "unexpected errors: {:?}",
        maint.errors
    );

    // Bootstrap node beta over multi-page Zstd-compressed StateSync replies.
    let store_b = V2Store::open(
        dir.path().join("b.sqlite3"),
        dir.path().join("b-floor.json"),
        cluster_id(),
        node("beta"),
        ca.keypair.public_bytes(),
        DaemonTrustState::BootstrapSyncRequired,
    )
    .unwrap();
    let id_b = make_identity(&ca, "beta", 251, false);
    let rt_b = V2DaemonRuntime::new(
        store_b,
        id_b,
        ArtifactJournalConfig::new(dir.path().join("art-b")),
    );
    // rt_b will be moved to Healthy after inserting extra_rev below.

    let mut rev_cursor = None;
    let mut iss_cursor = None;
    let mut saw_zstd = false;
    for _ in 0..8 {
        let req_env = rt_b
            .build_state_sync_request(&node("alpha"), rev_cursor, iss_cursor, NOW)
            .unwrap();
        let req_nonce = req_env.envelope.nonce;
        let (rev_h, iss_h) = {
            let s = rt_b.store.lock().unwrap();
            (s.revocations().set_hash(), s.issuances().set_hash())
        };
        let req_payload = StateSyncReqV2 {
            rev_after_digest: rev_cursor,
            rev_max_entries: 64,
            requester_rev_set_hash: rev_h,
            iss_after_digest: iss_cursor,
            iss_max_entries: 32,
            requester_iss_set_hash: iss_h,
        };
        let reply = match rt_a.handle_inbound_query(Purpose::StateSync, &req_env.encoded, NOW) {
            InboundAction::ReplyBytes(b) => b,
            InboundAction::SilentDrop => panic!("expected StateSync reply"),
        };
        let decoded_env = un_agent_link_protocol::envelope::SignedEnvelopeV2::decode_closed(
            &reply,
            Purpose::StateSync,
        )
        .unwrap();
        if decoded_env.compression == un_agent_link_protocol::Compression::Zstd {
            saw_zstd = true;
        }
        let step = rt_b
            .apply_state_sync_reply(&reply, &node("alpha"), &req_payload, req_nonce, NOW)
            .unwrap();
        rev_cursor = step.next_rev_cursor;
        iss_cursor = step.next_iss_cursor;
        if !step.rev_has_more && !step.iss_has_more {
            assert!(step.hashes_match);
            break;
        }
    }
    assert!(
        saw_zstd,
        "expected at least one Zstd-compressed StateSyncBundleV2"
    );
    assert_eq!(
        rt_b.store.lock().unwrap().revocations().len(),
        rt_a.store.lock().unwrap().revocations().len()
    );

    // Superset recovery convergence: add an extra local revocation on beta (absent on alpha),
    // simulate missing floor marker recovery, then verify full-scan convergence succeeds.
    let extra_rev = RevocationEntryV2::sign(
        &ca.keypair,
        cluster_id(),
        RevocationScope::Certificate,
        node("extra-local"),
        None,
        Some(serial(240)),
        node("alpha"),
        NOW,
        "local superset entry".to_owned(),
        NOW + 86_400,
    )
    .unwrap();
    rt_b.store
        .lock()
        .unwrap()
        .insert_revocation(extra_rev.clone(), NOW)
        .unwrap();
    {
        let pd = tempfile::tempdir().unwrap();
        let mut ps = V2Store::open(
            pd.path().join("p.sqlite3"),
            pd.path().join("p-floor.json"),
            cluster_id(),
            node("alpha"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        ps.mark_initialized().unwrap();
        {
            let bs = rt_b.store.lock().unwrap();
            let mut cur = None;
            while let Ok((page, more)) = bs.revocations().page_after(cur, 64) {
                for r in page {
                    cur = r.entry_digest().ok();
                    let _ = ps.insert_revocation(r, NOW);
                }
                if !more {
                    break;
                }
            }
            let mut icur = None;
            while let Ok((page, more)) = bs.issuances().page_after(icur, 64) {
                for ev in page {
                    icur = ev.entry_digest().ok();
                    let _ = ps.insert_issuance(ev);
                }
                if !more {
                    break;
                }
            }
        }
        let _ = extra_rev;
        ps.insert_issuer_epoch(
            IssuerEpochV2::sign(&ca.keypair, cluster_id(), 1, node("alpha"), NOW).unwrap(),
        )
        .unwrap();
        ps.insert_cert_epoch(CertEpochV2::sign(&ca.keypair, cluster_id(), 1, NOW).unwrap())
            .unwrap();
        let pid = make_identity(&ca, "alpha", 250, true);
        let prt = V2DaemonRuntime::new(ps, pid, ArtifactJournalConfig::new(pd.path().join("art")));
        let mut b_ev = None;
        let mut rcur = None;
        let mut icur = None;
        for _ in 0..8 {
            let b_req = rt_b
                .build_state_sync_request(&node("alpha"), rcur, icur, NOW)
                .unwrap();
            let (b_rev_h, b_iss_h) = {
                let g = rt_b.store.lock().unwrap();
                (g.revocations().set_hash(), g.issuances().set_hash())
            };
            let b_payload = StateSyncReqV2 {
                rev_after_digest: rcur,
                rev_max_entries: 64,
                requester_rev_set_hash: b_rev_h,
                iss_after_digest: icur,
                iss_max_entries: 32,
                requester_iss_set_hash: b_iss_h,
            };
            let b_reply = match prt.handle_inbound_query(Purpose::StateSync, &b_req.encoded, NOW) {
                InboundAction::ReplyBytes(b) => b,
                InboundAction::SilentDrop => panic!("expected peer reply"),
            };
            let b_step = rt_b
                .apply_state_sync_reply(
                    &b_reply,
                    &node("alpha"),
                    &b_payload,
                    b_req.envelope.nonce,
                    NOW,
                )
                .unwrap();
            rcur = b_step.next_rev_cursor;
            icur = b_step.next_iss_cursor;
            if b_step.verified_sync.is_some() {
                b_ev = b_step.verified_sync;
            }
            if !b_step.rev_has_more && !b_step.iss_has_more {
                break;
            }
        }
        let b_ev = b_ev.expect("bootstrap evidence");
        rt_b.store
            .lock()
            .unwrap()
            .complete_bootstrap_sync_verified(&b_ev)
            .unwrap();
    }
    assert_eq!(
        rt_b.store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy
    );
    drop(rt_b);
    std::fs::remove_file(dir.path().join("b-floor.json")).unwrap();
    let store_b2 = V2Store::open(
        dir.path().join("b.sqlite3"),
        dir.path().join("b-floor.json"),
        cluster_id(),
        node("beta"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    assert_eq!(store_b2.trust_state(), DaemonTrustState::RecoverySyncOnly);
    let id_b2 = make_identity(&ca, "beta", 251, false);
    let rt_b2 = V2DaemonRuntime::new(
        store_b2,
        id_b2,
        ArtifactJournalConfig::new(dir.path().join("art-b")),
    );
    let mut last_ev = None;
    let mut rev_cursor = None;
    let mut iss_cursor = None;
    for _ in 0..8 {
        let req_env = rt_b2
            .build_state_sync_request(&node("alpha"), rev_cursor, iss_cursor, NOW)
            .unwrap();
        let req_nonce = req_env.envelope.nonce;
        let (rev_h, iss_h) = {
            let s = rt_b2.store.lock().unwrap();
            (s.revocations().set_hash(), s.issuances().set_hash())
        };
        let req_payload = StateSyncReqV2 {
            rev_after_digest: rev_cursor,
            rev_max_entries: 64,
            requester_rev_set_hash: rev_h,
            iss_after_digest: iss_cursor,
            iss_max_entries: 32,
            requester_iss_set_hash: iss_h,
        };
        let reply = match rt_a.handle_inbound_query(Purpose::StateSync, &req_env.encoded, NOW) {
            InboundAction::ReplyBytes(b) => b,
            InboundAction::SilentDrop => panic!("expected StateSync reply"),
        };
        let step = rt_b2
            .apply_state_sync_reply(&reply, &node("alpha"), &req_payload, req_nonce, NOW)
            .unwrap();
        rev_cursor = step.next_rev_cursor;
        iss_cursor = step.next_iss_cursor;
        if step.verified_sync.is_some() {
            last_ev = step.verified_sync;
        }
        if !step.rev_has_more && !step.iss_has_more {
            break;
        }
    }
    let ev_b2 = last_ev.expect("expected verified sync evidence for superset recovery");
    assert_eq!(
        rt_b2
            .store
            .lock()
            .unwrap()
            .complete_recovery_sync_verified(&ev_b2, NOW)
            .unwrap(),
        un_agent_link::v2::RecoveryCompletion::Recovered
    );
    assert_eq!(
        rt_b2.store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy
    );
}

#[test]
fn peer_directory_accepts_first_zero_generation_snapshot_after_observe_cert() {
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let peer_id = make_identity(&ca, "beta", 2, false);
    let verified =
        verify_leaf_cert(&ca.cert_der, &peer_id.leaf_cert_der, &node("beta"), NOW).unwrap();
    let revs = un_agent_link_protocol::state::RevocationSet::new();
    let snap = un_agent_link_protocol::payloads::InfoSnapshotV2 {
        durable_requests: false,
        standby: vec![],
        snapshot_generation: 0,
        snapshot_seq: 0,
        snapshot_expires_at: NOW + 120,
        node_description: "beta initial".to_owned(),
        tags: vec!["lab".to_owned()],
        fixed_mailboxes: vec![mb("codex")],
        active_sessions: Vec::new(),
        revocation_entry_count: 0,
        revocation_set_hash: [0u8; 32],
        issuance_event_count: 0,
        issuance_set_hash: [0u8; 32],
        issuer_epoch: None,
        cert_epoch: None,
        in_reply_to: None,
    };

    let mut dir = un_agent_link::v2::PeerDirectory::new();
    dir.observe_cert_checked(
        node("beta"),
        peer_id.leaf_cert_der.clone(),
        verified.clone(),
        &revs,
        NOW,
    );
    assert!(dir.get(&node("beta")).unwrap().snapshot.is_none());
    assert!(dir.update_snapshot_checked(
        node("beta"),
        peer_id.leaf_cert_der.clone(),
        verified.clone(),
        snap.clone(),
        &revs,
        NOW + 1,
    ));
    assert!(dir.get(&node("beta")).unwrap().snapshot.is_some());
    // Duplicate (0, 0) snapshot MUST be rejected once a snapshot exists.
    assert!(!dir.update_snapshot_checked(
        node("beta"),
        peer_id.leaf_cert_der,
        verified,
        snap,
        &revs,
        NOW + 2,
    ));
}

#[test]
fn state_sync_rejects_skip_and_cursor_discontinuity_convergence() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let id_a = make_identity(&ca, "alpha", 250, true);
    let rt_a = make_runtime(&dir, "alpha", id_a, DaemonTrustState::Healthy);
    {
        let mut s = rt_a.store.lock().unwrap();
        s.mark_initialized().unwrap();
        for n in 1u8..=130 {
            let rev = RevocationEntryV2::sign(
                &ca.keypair,
                cluster_id(),
                RevocationScope::Certificate,
                node(&format!("node-{n}")),
                None,
                Some(serial(n)),
                node("alpha"),
                NOW,
                format!("rev-{n}"),
                NOW + 86_400,
            )
            .unwrap();
            s.insert_revocation(rev, NOW).unwrap();
        }
    }

    let id_b = make_identity(&ca, "beta", 200, false);
    let store_b = V2Store::open(
        dir.path().join("b.sqlite3"),
        dir.path().join("b-floor.json"),
        cluster_id(),
        node("beta"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    {
        let mut s = store_b;
        s.mark_initialized().unwrap();
        // Force RecoverySyncOnly by deleting external floor marker on reopen.
        drop(s);
    }
    std::fs::remove_file(dir.path().join("b-floor.json")).unwrap();
    let store_b = V2Store::open(
        dir.path().join("b.sqlite3"),
        dir.path().join("b-floor.json"),
        cluster_id(),
        node("beta"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    assert_eq!(store_b.trust_state(), DaemonTrustState::RecoverySyncOnly);
    let rt_b = V2DaemonRuntime::new(
        store_b,
        id_b,
        ArtifactJournalConfig::new(dir.path().join("art-b")),
    );
    // rt_b will be moved to Healthy after inserting extra_rev below.

    let seal_req = |req: &StateSyncReqV2, nonce: [u8; 16]| -> Vec<u8> {
        let id = rt_b.identity.read().unwrap();
        let target = node("alpha");
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &id.local_node,
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(&target),
            allow_artifact_compression: false,
            issued_at: NOW,
            ttl_secs: Purpose::StateSync.default_ttl_secs(),
            nonce: Some(nonce),
            payload: &PayloadV2::StateSync(Box::new(
                un_agent_link_protocol::payloads::StateSyncMessageV2::Request(req.clone()),
            )),
        })
        .unwrap()
        .encoded
    };

    // 1. Skip request (rev_max_entries=0, iss_max_entries=0) with divergent hashes MUST NOT verify.
    let (rev_h, iss_h) = {
        let s = rt_b.store.lock().unwrap();
        (s.revocations().set_hash(), s.issuances().set_hash())
    };
    let skip_req = StateSyncReqV2 {
        rev_after_digest: None,
        rev_max_entries: 0,
        requester_rev_set_hash: rev_h,
        iss_after_digest: None,
        iss_max_entries: 0,
        requester_iss_set_hash: iss_h,
    };
    let skip_nonce = [0x11; 16];
    let skip_env = seal_req(&skip_req, skip_nonce);
    let skip_reply = match rt_a.handle_inbound_query(Purpose::StateSync, &skip_env, NOW) {
        InboundAction::ReplyBytes(b) => b,
        InboundAction::SilentDrop => panic!("expected skip reply"),
    };
    let skip_out = rt_b
        .apply_state_sync_reply(&skip_reply, &node("alpha"), &skip_req, skip_nonce, NOW)
        .unwrap();
    assert!(!skip_out.hashes_match);
    assert!(skip_out.verified_sync.is_none());

    // 2. Cursor discontinuity (skipping from page 1 to a fabricated later cursor) MUST NOT verify.
    let p1_req = StateSyncReqV2 {
        rev_after_digest: None,
        rev_max_entries: 64,
        requester_rev_set_hash: rev_h,
        iss_after_digest: None,
        iss_max_entries: 32,
        requester_iss_set_hash: iss_h,
    };
    let p1_nonce = [0x22; 16];
    let p1_env = seal_req(&p1_req, p1_nonce);
    let p1_reply = match rt_a.handle_inbound_query(Purpose::StateSync, &p1_env, NOW) {
        InboundAction::ReplyBytes(b) => b,
        InboundAction::SilentDrop => panic!("expected p1 reply"),
    };
    let p1_out = rt_b
        .apply_state_sync_reply(&p1_reply, &node("alpha"), &p1_req, p1_nonce, NOW)
        .unwrap();
    assert!(p1_out.rev_has_more);

    // Jump straight past all remaining entries with a bogus cursor [0xFF; 32].
    let (rev_h2, iss_h2) = {
        let s = rt_b.store.lock().unwrap();
        (s.revocations().set_hash(), s.issuances().set_hash())
    };
    let jump_req = StateSyncReqV2 {
        rev_after_digest: Some([0xFF; 32]),
        rev_max_entries: 64,
        requester_rev_set_hash: rev_h2,
        iss_after_digest: p1_out.next_iss_cursor,
        iss_max_entries: 0,
        requester_iss_set_hash: iss_h2,
    };
    let jump_nonce = [0x33; 16];
    let jump_env = seal_req(&jump_req, jump_nonce);
    let jump_reply = match rt_a.handle_inbound_query(Purpose::StateSync, &jump_env, NOW) {
        InboundAction::ReplyBytes(b) => b,
        InboundAction::SilentDrop => panic!("expected jump reply"),
    };
    let jump_out = rt_b
        .apply_state_sync_reply(&jump_reply, &node("alpha"), &jump_req, jump_nonce, NOW)
        .unwrap();
    assert!(!jump_out.rev_has_more);
    assert!(jump_out.verified_sync.is_none());
}
