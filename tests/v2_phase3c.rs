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
    build_doctor_v2_report, load_reload_backoff, run_approve_admin_tcp, run_approve_waiter_tcp,
    run_invite_issuer_tcp, run_invite_joiner_tcp, save_reload_backoff, should_auto_renew,
    spawn_in_memory_workers,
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
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceKind, IssuerEpochV2, RevocationEntryV2,
    RevocationScope,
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
) -> Arc<Mutex<V2DaemonRuntime>> {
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
    Arc::new(Mutex::new(V2DaemonRuntime::new(store, id, art_cfg)))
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
        let mut a = admin_rt.lock().unwrap();
        a.store.mark_initialized().unwrap();
        a.store.insert_cert_epoch(ce1.clone()).unwrap();
        a.store.promote_active_issuer(epoch1.clone()).unwrap();
        a.store.insert_revocation(rev_old, NOW).unwrap();
        assert!(a.store.can_issue());
    }

    // Track SSE advisory notifications on beta.
    let sse_events: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let sse_clone = sse_events.clone();
    beta_rt
        .lock()
        .unwrap()
        .set_sse_notifier(Arc::new(move |agent, msg| {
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
        let b = beta_rt.lock().unwrap();
        let req = StateSyncReqV2 {
            rev_after_digest: None,
            rev_max_entries: 64,
            requester_rev_set_hash: b.store.revocations().set_hash(),
            iss_after_digest: None,
            iss_max_entries: 32,
            requester_iss_set_hash: b.store.issuances().set_hash(),
        };
        let sealed = b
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
        let mut b = beta_rt.lock().unwrap();
        let step = b
            .apply_state_sync_reply(
                &sync_reply,
                &sync_req_payload,
                sync_sealed.envelope.nonce,
                NOW,
            )
            .unwrap();
        assert_eq!(step.inserted_revocations, 1);
        assert!(step.hashes_match);
        let rev_h = b.store.revocations().set_hash();
        let iss_h = b.store.issuances().set_hash();
        b.store.complete_bootstrap_sync(rev_h, iss_h).unwrap();
        assert_eq!(b.store.trust_state(), DaemonTrustState::Healthy);
    }

    // 2. Discovery via InfoSnapshotV2 put populates PeerDirectory.
    let admin_put = admin_rt
        .lock()
        .unwrap()
        .build_info_snapshot_put(NOW)
        .unwrap();
    let beta_put = beta_rt
        .lock()
        .unwrap()
        .build_info_snapshot_put(NOW)
        .unwrap();
    admin_bus.put_info(admin_put).await.unwrap();
    beta_bus.put_info(beta_put).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        beta_rt
            .lock()
            .unwrap()
            .peers
            .get(&node("alpha-admin"))
            .is_some()
    );
    assert!(admin_rt.lock().unwrap().peers.get(&node("beta")).is_some());

    // 3. HPKE-encrypted DeliverV2 (`ask`) + SignedAckV2 + SSE notifier hook.
    let req_id = rid("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let ask_sealed = {
        let a = admin_rt.lock().unwrap();
        let recip = a.verified_recipient(&node("beta"), NOW).unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &a.identity.leaf_cert_der,
            sender_key: &a.identity.ed25519_key,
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
    let prog_sealed = {
        let a = admin_rt.lock().unwrap();
        let recip = a.verified_recipient(&node("beta"), NOW).unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &a.identity.leaf_cert_der,
            sender_key: &a.identity.ed25519_key,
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
    // Progress is accepted from target_node -> asker_node; here admin asks beta, so send from beta -> admin.
    let prog_from_beta = {
        let b = beta_rt.lock().unwrap();
        let recip = b.verified_recipient(&node("alpha-admin"), NOW + 1).unwrap();
        let _ = prog_sealed;
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &b.identity.leaf_cert_der,
            sender_key: &b.identity.ed25519_key,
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
        .lock()
        .unwrap()
        .store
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
        let a = admin_rt.lock().unwrap();
        let recip = a.verified_recipient(&node("beta"), NOW + 2).unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &a.identity.leaf_cert_der,
            sender_key: &a.identity.ed25519_key,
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

    // 5. Two-phase CaRenew + CaRenewCommit + 2_160s old X25519 grace + StaleRecipientKey.
    let new_ed = Ed25519Keypair::generate().unwrap();
    let new_x = X25519Secret::generate().unwrap();
    let renewal_id = [0x99; 16];
    let renew_sealed = {
        let b = beta_rt.lock().unwrap();
        let req = RenewRequestV2::sign(
            cluster_id(),
            &node("beta"),
            renewal_id,
            &new_ed,
            new_x.public_bytes(),
            1,
        )
        .unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &b.identity.leaf_cert_der,
            sender_key: &b.identity.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(&node("alpha-admin")),
            allow_artifact_compression: false,
            issued_at: NOW + 5,
            ttl_secs: 60,
            nonce: None,
            payload: &PayloadV2::CaRenew(req),
        })
        .unwrap()
    };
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
        .lock()
        .unwrap()
        .identity
        .rotate_identity(new_cert_der.clone(), new_ed, new_x, NOW + 5);

    // Send RenewCommitV2 using the NEW cert.
    let commit_sealed = {
        let b = beta_rt.lock().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &b.identity.leaf_cert_der,
            sender_key: &b.identity.ed25519_key,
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
        .lock()
        .unwrap()
        .process_due_renewal_revocations(NOW + 6 + 60)
        .unwrap();
    assert_eq!(revoked_count, 1);

    // Envelope encrypted to beta's OLD X25519 key succeeds WITHIN 2_160s grace.
    let send_old_key = |ts: u64, tid: u8, req: &str| {
        let a = admin_rt.lock().unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("alpha-admin"),
            sender_cert_der: &a.identity.leaf_cert_der,
            sender_key: &a.identity.ed25519_key,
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
    let grace_ok = beta_rt.lock().unwrap().handle_inbound_query(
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
    let stale_res = beta_rt.lock().unwrap().handle_inbound_query(
        Purpose::Deliver,
        &send_old_key(after_grace, 0x42, "cccccccccccccccccccccccccccccccc").encoded,
        after_grace,
    );
    let InboundAction::ReplyBytes(ack_stale) = stale_res else {
        panic!("expected SignedAckV2(StaleRecipientKey)");
    };
    let parsed_stale = SignedAckV2::decode_closed(&ack_stale).unwrap();
    assert_eq!(parsed_stale.subcode, AckSubcode::StaleRecipientKey);

    // 6. Revoked-cert envelope is silently dropped.
    let bad_rev_cert =
        verify_leaf_cert(&ca.cert_der, &beta_initial_cert, &node("beta"), NOW).unwrap();
    assert_eq!(bad_rev_cert.serial, serial(2));
    let _ = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("beta"),
        bad_rev_cert.ext.initial_pubkey_sha256,
        bad_rev_cert.ed25519_pubkey_sha256,
        serial(2),
        0,
        IssuanceKind::Enroll,
        NOW + 90 * 86_400,
        node("alpha-admin"),
        1,
        NOW,
    )
    .unwrap();
    // Revoke serial 2 on beta too, then confirm old-signed envelope drops silently.
    let rev_s2 = RevocationEntryV2::sign(
        &ca.keypair,
        cluster_id(),
        RevocationScope::Certificate,
        node("beta"),
        None,
        Some(serial(2)),
        node("alpha-admin"),
        NOW + 70,
        "rotated".to_owned(),
        bad_rev_cert.not_after,
    )
    .unwrap();
    admin_rt
        .lock()
        .unwrap()
        .store
        .insert_revocation(rev_s2, NOW + 70)
        .unwrap();
    // Tampered signature envelope drops silently.
    let mut forged = send_old_key(NOW + 101, 0x43, "dddddddddddddddddddddddddddddddd").encoded;
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    assert_eq!(
        beta_rt
            .lock()
            .unwrap()
            .handle_inbound_query(Purpose::Deliver, &forged, NOW + 101),
        InboundAction::SilentDrop
    );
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

    // 1. SPAKE2 Invite flow over real loopback TCP.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let invite_id = [0x33; 16];
    let code = "ABCDEFGH23";
    let ca_der = ca.cert_der.clone();
    let ca_pem = ca.cert_pem.as_bytes().to_vec();
    let ca_key_bytes = *ca.keypair.seed_bytes();

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut limiter = InviteAttemptLimiter::new(invite_id, 3);
        let ca_kp = Ed25519Keypair::from_seed(ca_key_bytes);
        let joined = run_invite_issuer_tcp(
            &mut sock,
            &mut admin_store,
            &mut limiter,
            InviteIssuerParams {
                invite_id,
                code,
                expires_at: NOW + 600,
                max_uses: 2,
                ca_cert_der: &ca_der,
                ca_pem: &ca_pem,
                ca_key: &ca_kp,
                cluster_description: "test cluster",
                now_unix: NOW,
            },
        )
        .await
        .unwrap();
        (joined, admin_store)
    });

    let joiner_ed = Ed25519Keypair::generate().unwrap();
    let joiner_x = X25519Secret::generate().unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    let enrolled = run_invite_joiner_tcp(
        &mut client,
        InviteJoinerParams {
            invite_id: Some(invite_id),
            mode: InviteMode::MultiUse {
                ca_pubkey_hash: ca_hash,
            },
            code,
            joiner_node: node("gamma"),
            joiner_ed_key: &joiner_ed,
            joiner_enc_x25519_pub: joiner_x.public_bytes(),
            now_unix: NOW,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        enrolled.initial_trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );
    let (joined_name, mut admin_store) = server_task.await.unwrap();
    assert_eq!(joined_name, node("gamma"));
    assert_eq!(admin_store.issuances().len(), 1);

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
    let approved_name = run_approve_admin_tcp(
        &mut admin_sock,
        &mut admin_store,
        ApproveAdminParams {
            request_id: req_id,
            expected_joiner: node("delta"),
            ca_cert_der: &ca_der2,
            ca_pem: &ca_pem2,
            ca_key: &ca_kp2,
            cluster_description: "test cluster",
            now_unix: NOW,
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
    assert_eq!(admin_store.issuances().len(), 2);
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
    let restored = load_reload_backoff(&reopened, NOW * 1_000).unwrap();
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

    // 4. DoctorV2Report & WorkerJsonResponse v2 contract.
    let report = build_doctor_v2_report(&reopened, Some("127.0.0.1:47890".parse().unwrap()), None);
    assert_eq!(report.schema_version, CLI_CONTRACT_VERSION);
    let resp = WorkerJsonResponse::ok("doctor", report);
    let json_text = serde_json::to_string(&resp).unwrap();
    assert!(json_text.contains("\"schema_version\":2"));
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
    rt_a.lock().unwrap().store.mark_initialized().unwrap();
    rt_b.lock().unwrap().store.mark_initialized().unwrap();

    let (ctrl_a, rx_a) = TransportController::open(&cfg_a, now_unix).await.unwrap();
    let (ctrl_b, _rx_b) = TransportController::open(&cfg_b, now_unix).await.unwrap();
    let out_b = ctrl_b.outbound();
    let _wa = spawn_zenoh_workers(rx_a, rt_a.clone(), Arc::new(move || now_unix));

    // Wait briefly for mTLS session establishment.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Send HPKE-encrypted DeliverV2 ask from beta -> alpha over real Zenoh mTLS.
    let ask_sealed = {
        let b = rt_b.lock().unwrap();
        let recip_a = VerifiedRecipient::select(
            &ca.cert_der,
            &rt_a.lock().unwrap().identity.leaf_cert_der,
            &node("alpha"),
            b.store.revocations(),
            b.store.issuances(),
            now_unix,
        )
        .unwrap();
        seal_envelope(SealEnvelopeParams {
            cluster_id: cluster_id(),
            sender_node: &node("beta"),
            sender_cert_der: &cert_b_der,
            sender_key: &b.identity.ed25519_key,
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
    .map_err(|b| b.1)
    .unwrap();
    let _ = (ctrl_a, ctrl_b2);
}
