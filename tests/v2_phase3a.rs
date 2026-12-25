//! Phase 3A tests: isolated v2 SQLite schema, external trust-floor rollback/deletion detection,
//! signature re-verification, RestoredHold/promote lifecycle, durable `retry_key` idempotency,
//! consultation/delivery/progress invariants, two-phase renewal issuer rules, and crash-safe
//! artifact journal reconciliation.

use rusqlite::Connection;
use std::collections::BTreeSet;
use std::fs;
use un_agent_link::sqlite::{Store as V1Store, StoreError as V1StoreError};
use un_agent_link::v2::{
    ARTIFACT_POST_ANSWER_WINDOW_SECS, ArtifactJournalConfig, ArtifactReconcileReport,
    ArtifactStoreOutcome, AskRetryRequest, ConsultationState, DeliverApplyOutcome, DeliveryState,
    ExternalFloorMarker, IssuerRenewalOutcome, MAX_INBOX_LIST_LIMIT,
    MAX_OPEN_CONSULTATIONS_PER_SENDER, NodeRenewalStage, PendingFloorMarker,
    PersistedReplayOutcome, ProgressApplyOutcome, RecoveryCompletion, ReplayCheckResult,
    RetryOutcome, V2Store, V2StoreError, read_floor, reconcile_artifacts_on_startup,
    stage_and_commit_artifact, stage_artifact_up_to_rename, write_floor_atomic,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, sha256};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, SafeFilename,
};
use un_agent_link_protocol::payloads::{ArtifactV2, DeliverKind, DeliverV2, ProgressV2};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceKind, IssuerEpochV2,
    RevocationCheckpointV2, RevocationEntryV2, RevocationInsertResult, RevocationScope,
};
use un_agent_link_protocol::{AckStatus, AckSubcode, EXPIRY_GRACE_SECS};

fn mailboxes(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| (*s).to_owned()).collect()
}

const NOW: u64 = 1_800_000_000;

fn cluster_id() -> ClusterId {
    ClusterId([0x42; 16])
}

fn node(name: &str) -> NodeName {
    NodeName::parse(name).unwrap()
}

fn mb(name: &str) -> MailboxId {
    MailboxId::parse(name).unwrap()
}

fn rid(s: &str) -> RequestId {
    RequestId::parse(s).unwrap()
}

fn serial(n: u8) -> CertSerial {
    let mut b = [0u8; 16];
    b[15] = n;
    CertSerial::from_bytes(b).unwrap()
}

fn sync_evidence_from_ca_peer(
    gen_ca: &un_agent_link_protocol::cert::GeneratedCa,
    local_name: &str,
    target_store: &mut V2Store,
    revs: &[RevocationEntryV2],
    iss: &[IssuanceEventV2],
    now: u64,
) -> un_agent_link::v2::VerifiedSyncEvidence {
    use un_agent_link::v2::{DaemonIdentity, InboundAction, V2DaemonRuntime};
    use un_agent_link_protocol::Purpose;
    use un_agent_link_protocol::cert::{LeafExtV2, LeafIssueParams, issue_leaf_cert};
    use un_agent_link_protocol::crypto::X25519Secret;
    use un_agent_link_protocol::identity::pubkey_sha256;
    use un_agent_link_protocol::payloads::StateSyncReqV2;

    let make_id = |name: &str, ser_byte: u8, has_ca: bool| {
        let ed = Ed25519Keypair::generate().unwrap();
        let x = X25519Secret::generate().unwrap();
        let ext = LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: x.public_bytes(),
            initial_pubkey_sha256: pubkey_sha256(&ed.public_bytes()),
        };
        let leaf = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &gen_ca.cert_der,
            ca_key: &gen_ca.keypair,
            node_name: &node(name),
            leaf_ed25519_pub: &ed.public_bytes(),
            ext: &ext,
            serial: serial(ser_byte),
            not_before_unix: now - 3_600,
            not_after_unix: now + 86_400,
        })
        .unwrap();
        DaemonIdentity {
            cluster_id: cluster_id(),
            local_node: node(name),
            ca_cert_der: gen_ca.cert_der.clone(),
            ca_pub: gen_ca.keypair.public_bytes(),
            ca_key: has_ca.then(|| Ed25519Keypair::from_seed(*gen_ca.keypair.seed_bytes())),
            leaf_cert_der: leaf,
            ed25519_key: ed,
            active_x25519: x,
            previous_x25519: None,
            node_description: name.to_owned(),
            tags: Vec::new(),
            fixed_mailboxes: vec![mb("codex")],
        }
    };

    let pd = tempfile::tempdir().unwrap();
    let mut ps = V2Store::open(
        pd.path().join("p.sqlite3"),
        pd.path().join("p-floor.json"),
        cluster_id(),
        node("sync-peer"),
        gen_ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    ps.mark_initialized().unwrap();
    for r in revs {
        let _ = ps.insert_revocation(r.clone(), now);
    }
    for e in iss {
        let _ = ps.insert_issuance(e.clone());
    }
    let ie = IssuerEpochV2::sign(&gen_ca.keypair, cluster_id(), 1, node("sync-peer"), now).unwrap();
    let ce = CertEpochV2::sign(&gen_ca.keypair, cluster_id(), 1, now).unwrap();
    ps.insert_issuer_epoch(ie).unwrap();
    ps.insert_cert_epoch(ce).unwrap();
    let prt = V2DaemonRuntime::new(
        ps,
        make_id("sync-peer", 240, true),
        ArtifactJournalConfig::new(pd.path().join("art-p")),
    );

    let td = tempfile::tempdir().unwrap();
    let dummy_s = V2Store::open(
        td.path().join("d.sqlite3"),
        td.path().join("d-floor.json"),
        cluster_id(),
        node(local_name),
        gen_ca.keypair.public_bytes(),
        DaemonTrustState::BootstrapSyncRequired,
    )
    .unwrap();
    let trt = V2DaemonRuntime::new(
        dummy_s,
        make_id(local_name, 241, false),
        ArtifactJournalConfig::new(td.path().join("art-t")),
    );
    let placeholder = V2Store::open(
        td.path().join("ph.sqlite3"),
        td.path().join("ph-floor.json"),
        cluster_id(),
        node(local_name),
        gen_ca.keypair.public_bytes(),
        DaemonTrustState::BootstrapSyncRequired,
    )
    .unwrap();
    let orig = std::mem::replace(target_store, placeholder);
    *trt.store.lock().unwrap() = orig;
    let req_env = trt
        .build_state_sync_request(&node("sync-peer"), None, None, now)
        .unwrap();
    let (rev_h, iss_h) = {
        let g = trt.store.lock().unwrap();
        (g.revocations().set_hash(), g.issuances().set_hash())
    };
    let req_payload = StateSyncReqV2 {
        rev_after_digest: None,
        rev_max_entries: 64,
        requester_rev_set_hash: rev_h,
        iss_after_digest: None,
        iss_max_entries: 32,
        requester_iss_set_hash: iss_h,
    };
    let reply = match prt.handle_inbound_query(Purpose::StateSync, &req_env.encoded, now) {
        InboundAction::ReplyBytes(b) => b,
        InboundAction::SilentDrop => panic!("expected StateSync reply"),
    };
    let step = trt
        .apply_state_sync_reply(
            &reply,
            &node("sync-peer"),
            &req_payload,
            req_env.envelope.nonce,
            now,
        )
        .unwrap();
    let restored = std::mem::replace(
        &mut *trt.store.lock().unwrap(),
        V2Store::open(
            td.path().join("ph2.sqlite3"),
            td.path().join("ph2-floor.json"),
            cluster_id(),
            node(local_name),
            gen_ca.keypair.public_bytes(),
            DaemonTrustState::BootstrapSyncRequired,
        )
        .unwrap(),
    );
    *target_store = restored;
    step.verified_sync.expect("expected verified sync evidence")
}

fn make_issuance(
    ca: &Ed25519Keypair,
    target: &str,
    ser: u8,
    seq: u64,
    not_after: u64,
) -> IssuanceEventV2 {
    let init_pk = [0x11; 32];
    let curr_pk = if seq == 0 { init_pk } else { [ser; 32] };
    let kind = if seq == 0 {
        IssuanceKind::Enroll
    } else {
        IssuanceKind::Renew
    };
    IssuanceEventV2::sign(
        ca,
        cluster_id(),
        node(target),
        init_pk,
        curr_pk,
        serial(ser),
        seq,
        kind,
        not_after,
        node("alpha-admin"),
        1,
        NOW,
    )
    .unwrap()
}

fn make_cert_rev(ca: &Ed25519Keypair, target: &str, ser: u8, not_after: u64) -> RevocationEntryV2 {
    RevocationEntryV2::sign(
        ca,
        cluster_id(),
        RevocationScope::Certificate,
        node(target),
        None,
        Some(serial(ser)),
        node("alpha-admin"),
        NOW,
        "rotated".to_owned(),
        not_after,
    )
    .unwrap()
}

fn make_node_rev(ca: &Ed25519Keypair, target: &str) -> RevocationEntryV2 {
    RevocationEntryV2::sign(
        ca,
        cluster_id(),
        RevocationScope::Node,
        node(target),
        None,
        None,
        node("alpha-admin"),
        NOW,
        "decommissioned".to_owned(),
        0,
    )
    .unwrap()
}

fn open_fresh(
    dir: &tempfile::TempDir,
    ca: &Ed25519Keypair,
    local: &str,
    initial: DaemonTrustState,
) -> V2Store {
    let db = dir.path().join("ual-v2.sqlite3");
    let floor = dir.path().join("trust-floor.json");
    V2Store::open(
        &db,
        &floor,
        cluster_id(),
        node(local),
        ca.public_bytes(),
        initial,
    )
    .unwrap()
}

#[test]
fn v1_and_v2_databases_are_mutually_incompatible() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();

    // Create a v1 database first; V2Store must reject it.
    let v1_path = dir.path().join("v1.sqlite3");
    {
        let _v1 = V1Store::open(&v1_path, ["codex"], || NOW as i64).unwrap();
    }
    let err = match V2Store::open(
        &v1_path,
        dir.path().join("floor1.json"),
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    ) {
        Ok(_) => panic!("V2Store must reject v1 DB"),
        Err(e) => e,
    };
    assert!(matches!(err, V2StoreError::Incompatible(_)));

    // Create a v2 database; v1 Store must reject it.
    let v2_path = dir.path().join("v2.sqlite3");
    {
        let mut v2 = V2Store::open(
            &v2_path,
            dir.path().join("floor2.json"),
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        v2.mark_initialized().unwrap();
    }
    let v1_err = match V1Store::open(&v2_path, ["codex"], || NOW as i64) {
        Ok(_) => panic!("v1 Store must reject v2 DB"),
        Err(e) => e,
    };
    assert!(matches!(v1_err, V1StoreError::Incompatible));
}

#[test]
fn external_floor_detects_db_deletion_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ual-v2.sqlite3");
    let floor = dir.path().join("trust-floor.json");
    let backup_db = dir.path().join("backup-eq-count.sqlite3");

    // 1. Initialize with one node revocation (A).
    let gen_ca =
        un_agent_link_protocol::cert::generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400)
            .unwrap();
    let ca = Ed25519Keypair::from_seed(*gen_ca.keypair.seed_bytes());
    let rev_a = make_node_rev(&ca, "node-a");
    let rev_b = make_node_rev(&ca, "node-b");
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        assert_eq!(
            s.insert_revocation(rev_a.clone(), NOW).unwrap(),
            RevocationInsertResult::Inserted
        );
        // Checkpoint after rev_a: snapshot_generation == 1.
        let cp =
            RevocationCheckpointV2::sign(&ca, cluster_id(), 1, s.revocations().set_hash(), NOW)
                .unwrap();
        s.insert_revocation_checkpoint(cp).unwrap();
        assert_eq!(s.snapshot_generation(), 1);
    }

    // 2. Normal reopen increments snapshot_generation and stays Healthy.
    {
        let s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::Healthy);
        assert_eq!(s.snapshot_generation(), 2);
        assert_eq!(s.revocations().len(), 1);
        assert!(s.latest_checkpoint().is_some());
    }

    // Save a copy with count == 1 before adding rev_b.
    let db_bak_1 = dir.path().join("bak-1.sqlite3");
    fs::copy(&db, &db_bak_1).unwrap();

    // 3. Add rev_b so floor advances to count == 2.
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(
            s.insert_revocation(rev_b.clone(), NOW).unwrap(),
            RevocationInsertResult::Inserted
        );
        assert_eq!(s.revocation_floor(), 2);
    }

    // 4. Delete DB (keeping external floor) -> must enter RecoverySyncOnly.
    fs::remove_file(&db).unwrap();
    let _ = fs::remove_file(dir.path().join("ual-v2.sqlite3-wal"));
    let _ = fs::remove_file(dir.path().join("ual-v2.sqlite3-shm"));
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RecoverySyncOnly);
        assert_eq!(s.revocation_floor(), 2);
        // Recovery cannot complete while below floor or without verified sync evidence.
        s.insert_revocation(rev_a.clone(), NOW).unwrap();
        s.insert_revocation(rev_b.clone(), NOW).unwrap();
        let ev = sync_evidence_from_ca_peer(
            &gen_ca,
            "alpha",
            &mut s,
            &[rev_a.clone(), rev_b.clone()],
            &[],
            NOW,
        );
        assert_eq!(
            s.complete_recovery_sync_verified(&ev, NOW).unwrap(),
            RecoveryCompletion::Recovered
        );
        assert_eq!(s.trust_state(), DaemonTrustState::Healthy);
    }

    // 5. Restoring older backup (lower count) -> must enter RecoverySyncOnly.
    let _ = fs::remove_file(dir.path().join("ual-v2.sqlite3-wal"));
    let _ = fs::remove_file(dir.path().join("ual-v2.sqlite3-shm"));
    fs::copy(&db_bak_1, &db).unwrap();
    {
        let s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RecoverySyncOnly);
        assert_eq!(s.revocation_floor(), 2);
    }

    // 6. Equal-count substitution (same count == 1, different set_hash) -> must enter RecoverySyncOnly.
    let floor_eq = dir.path().join("floor-eq.json");
    {
        let mut s = V2Store::open(
            &backup_db,
            &floor_eq,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        s.insert_revocation(rev_a.clone(), NOW).unwrap();
    }
    let other_db = dir.path().join("other-eq.sqlite3");
    {
        let mut s = V2Store::open(
            &other_db,
            dir.path().join("other-floor.json"),
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        s.insert_revocation(rev_b.clone(), NOW).unwrap();
    }
    let _ = fs::remove_file(dir.path().join("backup-eq-count.sqlite3-wal"));
    let _ = fs::remove_file(dir.path().join("backup-eq-count.sqlite3-shm"));
    fs::copy(&other_db, &backup_db).unwrap();
    {
        let s = V2Store::open(
            &backup_db,
            &floor_eq,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RecoverySyncOnly);
    }
}

#[test]
fn tampered_revocation_row_rejected_on_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let db = dir.path().join("ual-v2.sqlite3");
    let floor = dir.path().join("trust-floor.json");
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        s.insert_revocation(make_node_rev(&ca, "node-a"), NOW)
            .unwrap();
    }
    // Flip a byte inside stored CBOR directly via sqlite.
    {
        let raw = Connection::open(&db).unwrap();
        let mut cbor: Vec<u8> = raw
            .query_row("SELECT cbor FROM revocations LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let last = cbor.len() - 1;
        cbor[last] ^= 0xFF;
        raw.execute("UPDATE revocations SET cbor = ?1", [&cbor])
            .unwrap();
    }
    let err = match V2Store::open(
        &db,
        &floor,
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    ) {
        Ok(_) => panic!("tampered CA-signed row must fail verification"),
        Err(e) => e,
    };
    assert!(matches!(err, V2StoreError::Corrupt(_)));
}

#[test]
fn legitimate_scope3_pruning_updates_floor_and_reopens_healthy() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let db = dir.path().join("ual-v2.sqlite3");
    let floor = dir.path().join("trust-floor.json");
    let not_after = NOW + 3_600;
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        let iss = make_issuance(&ca, "node-a", 1, 0, not_after);
        s.insert_issuance(iss).unwrap();
        let rev = make_cert_rev(&ca, "node-a", 1, not_after);
        s.insert_revocation(rev, NOW).unwrap();
        assert_eq!(s.revocation_floor(), 1);
        // Before expiry + 86_400: retained.
        assert_eq!(s.prune_expired_revocations(not_after + 86_400).unwrap(), 0);
        // Past expiry + 86_400: pruned and floor updated in DB + external file.
        assert_eq!(
            s.prune_expired_revocations(not_after + 86_400 + 1).unwrap(),
            1
        );
        assert_eq!(s.revocation_floor(), 0);
        assert_eq!(s.revocations().len(), 0);
    }
    let reopened = V2Store::open(
        &db,
        &floor,
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    assert_eq!(reopened.trust_state(), DaemonTrustState::Healthy);
    assert_eq!(reopened.revocation_floor(), 0);
}

#[test]
fn restored_hold_and_bootstrap_sync_transitions() {
    let dir = tempfile::tempdir().unwrap();
    let gen_ca =
        un_agent_link_protocol::cert::generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400)
            .unwrap();
    let ca = Ed25519Keypair::from_seed(*gen_ca.keypair.seed_bytes());
    let db = dir.path().join("restored.sqlite3");
    let floor = dir.path().join("restored-floor.json");
    let epoch1 = IssuerEpochV2::sign(&ca, cluster_id(), 1, node("alpha"), NOW).unwrap();
    let ce1 = CertEpochV2::sign(&ca, cluster_id(), 1, NOW).unwrap();

    // Open in RestoredHold -> blocks issuance even after inserting matching IssuerEpochV2.
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::RestoredHold,
        )
        .unwrap();
        s.insert_issuer_epoch(epoch1.clone()).unwrap();
        s.insert_cert_epoch(ce1).unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RestoredHold);
        assert!(s.is_standby());
        assert!(!s.can_issue());
        assert!(matches!(
            s.promote_active_issuer(epoch1.clone()),
            Err(V2StoreError::TrustStateViolation(_))
        ));
    }

    // Reopen preserves RestoredHold; complete_restored_sync_to_standby stays standby until promote.
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RestoredHold);
        assert!(s.is_standby());
        let ev = sync_evidence_from_ca_peer(&gen_ca, "alpha", &mut s, &[], &[], NOW);
        s.complete_restored_sync_verified(&ev).unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::Healthy);
        assert!(s.is_standby());
        assert!(!s.can_issue());
        // Epoch 1 is already present, so promote MUST use local_max + 1 (epoch 2).
        assert!(matches!(
            s.promote_active_issuer(epoch1),
            Err(V2StoreError::InvalidInput(_))
        ));
        let epoch2 = IssuerEpochV2::sign(&ca, cluster_id(), 2, node("alpha"), NOW + 1).unwrap();
        s.promote_active_issuer(epoch2).unwrap();
        assert!(!s.is_standby());
        assert!(s.can_issue());
    }

    // BootstrapSyncRequired transitions to Healthy only when verified hashes match.
    let bdir = tempfile::tempdir().unwrap();
    let mut bs = open_fresh(
        &bdir,
        &ca,
        "node-b",
        DaemonTrustState::BootstrapSyncRequired,
    );
    assert_eq!(bs.trust_state(), DaemonTrustState::BootstrapSyncRequired);
    let b_ev = sync_evidence_from_ca_peer(&gen_ca, "node-b", &mut bs, &[], &[], NOW);
    bs.complete_bootstrap_sync_verified(&b_ev).unwrap();
    assert_eq!(bs.trust_state(), DaemonTrustState::Healthy);
}

#[test]
fn retry_key_idempotency_early_reply_and_progress_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "node-a", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();

    let r1 = rid("00000000000000000000000000000001");
    let created = s
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: Some("rk-1"),
            request_id: &r1,
            transfer_id: [1; 16],
            target_node: &node("node-b"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "hello peer",
            from_banner: Some("worker"),
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    assert!(matches!(created, RetryOutcome::Created { .. }));

    // Same retry_key + same args -> Replayed with original request_id/transfer_id.
    let replayed = s
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: Some("rk-1"),
            request_id: &rid("00000000000000000000000000000002"),
            transfer_id: [2; 16],
            target_node: &node("node-b"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "hello peer",
            from_banner: Some("different-banner-ignored-in-fp"),
            ttl_secs: 600,
            now_unix: NOW + 1,
        })
        .unwrap();
    assert!(matches!(
        replayed,
        RetryOutcome::Replayed {
            ref request_id,
            transfer_id,
            ..
        } if request_id == &r1 && transfer_id == [1; 16]
    ));

    // Same retry_key + different body -> RetryKeyConflict.
    let conflict = s.create_local_ask_with_retry(AskRetryRequest {
        profile: "default",
        agent: "codex",
        retry_key: Some("rk-1"),
        request_id: &rid("00000000000000000000000000000003"),
        transfer_id: [3; 16],
        target_node: &node("node-b"),
        from_mailbox_id: &mb("codex"),
        to_mailbox_id: &mb("claude"),
        body_utf8: "different body",
        from_banner: None,
        ttl_secs: 600,
        now_unix: NOW + 2,
    });
    assert!(matches!(conflict, Err(V2StoreError::RetryKeyConflict)));

    // Progress updates: gaps allowed, rollback rejected, duplicate suppressed.
    let p2 = ProgressV2 {
        request_id: r1.clone(),
        seq: 2,
        percent: Some(25),
        message: "working".to_owned(),
    };
    assert_eq!(
        s.apply_inbound_progress(&node("node-b"), &node("node-a"), &p2, NOW + 5)
            .unwrap(),
        ProgressApplyOutcome::Accepted
    );
    assert_eq!(
        s.apply_inbound_progress(&node("node-b"), &node("node-a"), &p2, NOW + 6)
            .unwrap(),
        ProgressApplyOutcome::Duplicate
    );
    let p1 = ProgressV2 {
        request_id: r1.clone(),
        seq: 1,
        percent: Some(10),
        message: "rollback".to_owned(),
    };
    assert_eq!(
        s.apply_inbound_progress(&node("node-b"), &node("node-a"), &p1, NOW + 7)
            .unwrap(),
        ProgressApplyOutcome::StaleSeq
    );

    // Early valid reply arrives while ask is still Queued.
    let reply = DeliverV2 {
        kind: DeliverKind::Reply,
        transfer_id: [0x22; 16],
        request_id: r1.clone(),
        from_mailbox_id: mb("claude"),
        to_mailbox_id: mb("codex"),
        body_utf8: "done".to_owned(),
        consultation_expires_at: NOW + 600,
        from_banner: None,
    };
    let allowed_mbs = mailboxes(&["codex"]);
    assert_eq!(
        s.apply_inbound_deliver(
            &node("node-b"),
            &node("node-a"),
            &reply,
            &allowed_mbs,
            NOW + 8,
            NOW + 10
        )
        .unwrap(),
        DeliverApplyOutcome::Applied
    );
    // Duplicate replay of exact same transfer_id -> Duplicate.
    assert_eq!(
        s.apply_inbound_deliver(
            &node("node-b"),
            &node("node-a"),
            &reply,
            &allowed_mbs,
            NOW + 8,
            NOW + 11
        )
        .unwrap(),
        DeliverApplyOutcome::Duplicate
    );
    // Same transfer_id with mutated body -> IdConflict.
    let mut mutated_reply = reply.clone();
    mutated_reply.body_utf8 = "tampered".to_owned();
    assert_eq!(
        s.apply_inbound_deliver(
            &node("node-b"),
            &node("node-a"),
            &mutated_reply,
            &allowed_mbs,
            NOW + 8,
            NOW + 12
        )
        .unwrap(),
        DeliverApplyOutcome::IdConflict
    );

    // Late ask ACK failure/awaiting_ack must NOT revert Delivered or Answered.
    s.update_ask_delivery_state(&node("node-a"), &r1, DeliveryState::Failed)
        .unwrap();
    let rec = s.get_consultation(&node("node-a"), &r1).unwrap().unwrap();
    assert_eq!(rec.state, ConsultationState::Answered);
    assert_eq!(rec.delivery_state, DeliveryState::Delivered);
    assert_eq!(rec.answer_utf8.as_deref(), Some("done"));

    // Progress display cleared & late duplicate suppressed via tombstone.
    let prog = s.get_progress(&node("node-a"), &r1).unwrap().unwrap();
    assert_eq!(prog.message, "");
    assert_eq!(prog.percent, None);
    assert_eq!(
        s.apply_inbound_progress(&node("node-b"), &node("node-a"), &p2, NOW + 15)
            .unwrap(),
        ProgressApplyOutcome::SuppressedDuplicate
    );

    // Persistent replay cache check & structured outcome storage (PK includes purpose).
    let nonce = [0x77; 16];
    let rh = [0x88; 32];
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), 2, nonce, rh, NOW + 300)
            .unwrap(),
        ReplayCheckResult::New
    );
    // Same (sender, nonce) under purpose = 3 is distinct!
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), 3, nonce, [0x44; 32], NOW + 300)
            .unwrap(),
        ReplayCheckResult::New
    );
    // Incomplete (ack_status IS NULL) returns Incomplete so caller reprocesses idempotently.
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), 2, nonce, rh, NOW + 300)
            .unwrap(),
        ReplayCheckResult::Incomplete
    );
    let outcome = PersistedReplayOutcome {
        status: AckStatus::Ok,
        subcode: AckSubcode::None,
        detail_cbor: b"detail".to_vec(),
    };
    s.store_replay_outcome(&node("node-b"), 2, nonce, &outcome)
        .unwrap();
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), 2, nonce, rh, NOW + 300)
            .unwrap(),
        ReplayCheckResult::Duplicate(outcome)
    );
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), 2, nonce, [0x99; 32], NOW + 300)
            .unwrap(),
        ReplayCheckResult::HashMismatch
    );
    // Overloaded outcomes are NEVER persisted.
    let n2 = [0x78; 16];
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), 2, n2, rh, NOW + 300)
            .unwrap(),
        ReplayCheckResult::New
    );
    s.store_replay_outcome(
        &node("node-b"),
        2,
        n2,
        &PersistedReplayOutcome {
            status: AckStatus::Overloaded,
            subcode: AckSubcode::None,
            detail_cbor: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), 2, n2, rh, NOW + 300)
            .unwrap(),
        ReplayCheckResult::New
    );
    // Prune waits until expires_at + EXPIRY_GRACE_SECS.
    assert_eq!(
        s.prune_replay_cache(NOW + 300 + EXPIRY_GRACE_SECS).unwrap(),
        0
    );
    assert_eq!(
        s.prune_replay_cache(NOW + 300 + EXPIRY_GRACE_SECS + 1)
            .unwrap(),
        3
    );
}

#[test]
fn two_phase_renewal_issuer_and_node_state() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "alpha-admin", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();
    let ep = IssuerEpochV2::sign(&ca, cluster_id(), 1, node("alpha-admin"), NOW).unwrap();
    s.promote_active_issuer(ep).unwrap();

    let old_ser = serial(10);
    let new_iss = make_issuance(&ca, "node-b", 11, 1, NOW + 86_400);
    let rid_a = [0xA1; 16];
    let rid_b = [0xB2; 16];
    let new_cert_hash = [0xCC; 32];

    assert_eq!(
        s.record_issuer_renewal(
            &node("node-b"),
            old_ser,
            NOW + 3_600,
            rid_a,
            new_iss.clone(),
            new_cert_hash,
            [0x11; 32],
            [0x22; 32],
            b"resp-cbor",
            NOW,
        )
        .unwrap(),
        IssuerRenewalOutcome::Issued
    );
    assert_eq!(s.issuances().len(), 1);

    // Identical retry returns cached response CBOR.
    assert_eq!(
        s.record_issuer_renewal(
            &node("node-b"),
            old_ser,
            NOW + 3_600,
            rid_a,
            new_iss.clone(),
            new_cert_hash,
            [0x11; 32],
            [0x22; 32],
            b"ignored",
            NOW + 5,
        )
        .unwrap(),
        IssuerRenewalOutcome::IdempotentRetry(b"resp-cbor".to_vec())
    );

    // Different renewal_id for same predecessor serial -> RenewalConflict.
    assert!(matches!(
        s.record_issuer_renewal(
            &node("node-b"),
            old_ser,
            NOW + 3_600,
            rid_b,
            new_iss,
            [0xDD; 32],
            [0x11; 32],
            [0x22; 32],
            b"resp2",
            NOW + 10,
        ),
        Err(V2StoreError::RenewalConflict)
    ));

    // Uncommitted renewal becomes due after 3600s and targets the UNCOMMITTED new_cert_serial (11).
    assert!(s.due_renewal_revocations(NOW + 3_599).unwrap().is_empty());
    let uncommitted_due = s.due_renewal_revocations(NOW + 3_600).unwrap();
    assert_eq!(uncommitted_due.len(), 1);
    assert!(uncommitted_due[0].target_is_new_serial);
    assert_eq!(uncommitted_due[0].target_cert_serial, serial(11));

    // Commit derives old_cert_serial solely from persisted DB row and schedules revoke at +60s.
    let derived = s
        .record_issuer_renewal_commit(&node("node-b"), rid_a, new_cert_hash, NOW + 20)
        .unwrap();
    assert_eq!(derived, old_ser);
    assert!(s.due_renewal_revocations(NOW + 79).unwrap().is_empty());
    let due = s.due_renewal_revocations(NOW + 80).unwrap();
    assert_eq!(due.len(), 1);
    assert!(!due[0].target_is_new_serial);
    assert_eq!(due[0].target_cert_serial, old_ser);
    assert_eq!(due[0].old_cert_serial, old_ser);

    let rev = make_cert_rev(&ca, "node-b", 10, NOW + 3_600);
    s.mark_renewal_revoked(&node("node-b"), old_ser, false, rev)
        .unwrap();
    assert!(s.due_renewal_revocations(NOW + 10_000).unwrap().is_empty());
    assert_eq!(s.revocations().len(), 1);

    // Node-side renewal state round-trip.
    s.save_node_renewal_state(
        rid_a,
        2,
        NodeRenewalStage::TransportReloaded,
        Some(new_cert_hash),
        NOW + 30,
    )
    .unwrap();
    let rec = s.load_node_renewal_state().unwrap().unwrap();
    assert_eq!(rec.state, NodeRenewalStage::TransportReloaded);
    assert_eq!(rec.requested_epoch, 2);
    s.set_applied_cert_epoch(2).unwrap();
    assert_eq!(s.applied_cert_epoch(), 2);
    s.clear_node_renewal_state().unwrap();
    assert!(s.load_node_renewal_state().unwrap().is_none());
}

#[test]
fn artifact_journal_quotas_dedup_window_and_crash_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "node-a", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();

    let r1 = rid("10000000000000000000000000000001");
    s.create_local_ask_with_retry(AskRetryRequest {
        profile: "default",
        agent: "codex",
        retry_key: None,
        request_id: &r1,
        transfer_id: [0x10; 16],
        target_node: &node("node-b"),
        from_mailbox_id: &mb("codex"),
        to_mailbox_id: &mb("claude"),
        body_utf8: "send artifact",
        from_banner: None,
        ttl_secs: 600,
        now_unix: NOW,
    })
    .unwrap();

    let art_dir = dir.path().join("artifacts");
    let cfg = ArtifactJournalConfig {
        root_dir: art_dir.clone(),
        global_quota_bytes: 20,
        per_sender_quota_bytes: 12,
    };

    let bytes_a = b"hello123".to_vec(); // 8 bytes
    let art_a = ArtifactV2 {
        request_id: r1.clone(),
        safe_filename: SafeFilename::parse("report.txt").unwrap(),
        sha256: sha256(&bytes_a),
        content: bytes_a.clone(),
    };

    // 1. Commit succeeds and returns opaque relative filename.
    let ack = match stage_and_commit_artifact(
        &mut s,
        &cfg,
        &node("node-b"),
        &node("node-a"),
        &art_a,
        NOW + 1,
    )
    .unwrap()
    {
        ArtifactStoreOutcome::Committed(d) => d,
        other => panic!("expected Committed, got {other:?}"),
    };
    assert_ne!(ack.relative_name.as_str(), "report.txt");
    assert_eq!(
        fs::read(art_dir.join(ack.relative_name.as_str())).unwrap(),
        bytes_a
    );

    // 2. Duplicate retry returns exact same opaque name; differing digest -> IdConflict.
    assert_eq!(
        stage_and_commit_artifact(
            &mut s,
            &cfg,
            &node("node-b"),
            &node("node-a"),
            &art_a,
            NOW + 2
        )
        .unwrap(),
        ArtifactStoreOutcome::Duplicate(ack)
    );
    let art_conflict = ArtifactV2 {
        request_id: r1.clone(),
        safe_filename: SafeFilename::parse("report.txt").unwrap(),
        sha256: sha256(b"other"),
        content: b"other".to_vec(),
    };
    assert_eq!(
        stage_and_commit_artifact(
            &mut s,
            &cfg,
            &node("node-b"),
            &node("node-a"),
            &art_conflict,
            NOW + 3
        )
        .unwrap(),
        ArtifactStoreOutcome::IdConflict
    );

    // 3. Per-sender quota blocks 5 bytes (8 + 5 = 13 > 12).
    let art_big = ArtifactV2 {
        request_id: r1.clone(),
        safe_filename: SafeFilename::parse("big.txt").unwrap(),
        sha256: sha256(b"12345"),
        content: b"12345".to_vec(),
    };
    assert!(matches!(
        stage_and_commit_artifact(
            &mut s,
            &cfg,
            &node("node-b"),
            &node("node-a"),
            &art_big,
            NOW + 4
        ),
        Err(V2StoreError::QuotaExceeded)
    ));

    // 4. Simulate crash right after rename (before DB commit) -> reconcile promotes to committed.
    let bytes_crash = b"ok!".to_vec(); // 3 bytes (8 + 3 = 11 <= 12)
    let art_crash = ArtifactV2 {
        request_id: r1.clone(),
        safe_filename: SafeFilename::parse("staged.txt").unwrap(),
        sha256: sha256(&bytes_crash),
        content: bytes_crash.clone(),
    };
    let staged = stage_artifact_up_to_rename(
        &mut s,
        &cfg,
        &node("node-b"),
        &node("node-a"),
        &art_crash,
        NOW + 5,
    )
    .unwrap()
    .unwrap();
    // Create an orphan temp file to confirm sweep.
    fs::write(art_dir.join(".tmp-orphan"), b"junk").unwrap();
    let report = reconcile_artifacts_on_startup(&mut s, &cfg).unwrap();
    assert_eq!(
        report,
        ArtifactReconcileReport {
            promoted_committed: 1,
            cleaned_incomplete: 0,
            removed_orphan_temps: 1,
            removed_orphan_files: 0,
        }
    );
    assert!(matches!(
        stage_and_commit_artifact(&mut s, &cfg, &node("node-b"), &node("node-a"), &art_crash, NOW + 6).unwrap(),
        ArtifactStoreOutcome::Duplicate(d) if d.relative_name.as_str() == staged.opaque_name
    ));

    // 5. Post-answer 300s window check.
    let reply = DeliverV2 {
        kind: DeliverKind::Reply,
        transfer_id: [0x55; 16],
        request_id: r1.clone(),
        from_mailbox_id: mb("claude"),
        to_mailbox_id: mb("codex"),
        body_utf8: "answered".to_owned(),
        consultation_expires_at: NOW + 600,
        from_banner: None,
    };
    let allowed_mbs = mailboxes(&["codex"]);
    assert_eq!(
        s.apply_inbound_deliver(
            &node("node-b"),
            &node("node-a"),
            &reply,
            &allowed_mbs,
            NOW + 10,
            NOW + 10
        )
        .unwrap(),
        DeliverApplyOutcome::Applied
    );
    let art_late = ArtifactV2 {
        request_id: r1,
        safe_filename: SafeFilename::parse("late.txt").unwrap(),
        sha256: sha256(b"x"),
        content: b"x".to_vec(),
    };
    // Exactly at answered_at + 300: allowed.
    assert!(matches!(
        stage_and_commit_artifact(
            &mut s,
            &cfg,
            &node("node-b"),
            &node("node-a"),
            &art_late,
            NOW + 10 + ARTIFACT_POST_ANSWER_WINDOW_SECS
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    // Past answered_at + 300: rejected.
    let art_too_late = ArtifactV2 {
        request_id: rid("10000000000000000000000000000001"),
        safe_filename: SafeFilename::parse("toolate.txt").unwrap(),
        sha256: sha256(b"y"),
        content: b"y".to_vec(),
    };
    assert!(matches!(
        stage_and_commit_artifact(
            &mut s,
            &cfg,
            &node("node-b"),
            &node("node-a"),
            &art_too_late,
            NOW + 10 + ARTIFACT_POST_ANSWER_WINDOW_SECS + 1
        ),
        Err(V2StoreError::UnauthorizedOrClosed)
    ));
}

#[test]
fn artifact_journal_cleans_mid_write_crash_and_restores_quota() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "node-a", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();

    let r1 = rid("20000000000000000000000000000001");
    s.create_local_ask_with_retry(AskRetryRequest {
        profile: "default",
        agent: "codex",
        retry_key: None,
        request_id: &r1,
        transfer_id: [0x33; 16],
        target_node: &node("node-b"),
        from_mailbox_id: &mb("codex"),
        to_mailbox_id: &mb("claude"),
        body_utf8: "send artifact",
        from_banner: None,
        ttl_secs: 600,
        now_unix: NOW,
    })
    .unwrap();

    let art_dir = dir.path().join("artifacts-mid");
    fs::create_dir_all(&art_dir).unwrap();
    let cfg = ArtifactJournalConfig {
        root_dir: art_dir.clone(),
        global_quota_bytes: 10,
        per_sender_quota_bytes: 10,
    };

    // Simulate a crashed mid-write row consuming all 10 bytes of quota with a partial temp file.
    let db = Connection::open(dir.path().join("ual-v2.sqlite3")).unwrap();
    let full_bytes = b"0123456789";
    db.execute(
        "INSERT INTO artifacts (
            sender_node, asker_node, request_id, safe_filename, sha256,
            size_bytes, opaque_name, temp_name, state, created_at
        ) VALUES ('node-b', 'node-a', '20000000000000000000000000000001', 'crash.bin', ?1,
                  10, 'deadbeef.bin', '.tmp-deadbeef', 'writing', ?2)",
        rusqlite::params![sha256(full_bytes).as_slice(), NOW as i64],
    )
    .unwrap();
    drop(db);
    let partial_tmp = art_dir.join(".tmp-deadbeef");
    fs::write(&partial_tmp, b"0123").unwrap();

    // Before reconciliation, quota is exhausted even for a 1-byte artifact.
    let tiny = ArtifactV2 {
        request_id: r1.clone(),
        safe_filename: SafeFilename::parse("tiny.bin").unwrap(),
        sha256: sha256(b"z"),
        content: b"z".to_vec(),
    };
    assert!(matches!(
        stage_and_commit_artifact(
            &mut s,
            &cfg,
            &node("node-b"),
            &node("node-a"),
            &tiny,
            NOW + 1
        ),
        Err(V2StoreError::QuotaExceeded)
    ));

    // Reconcile cleans incomplete row and partial temp file, restoring quota.
    let report = reconcile_artifacts_on_startup(&mut s, &cfg).unwrap();
    assert_eq!(
        report,
        ArtifactReconcileReport {
            promoted_committed: 0,
            cleaned_incomplete: 1,
            removed_orphan_temps: 0,
            removed_orphan_files: 0,
        }
    );
    assert!(!partial_tmp.exists());

    // Now the full 10-byte artifact succeeds cleanly.
    let retry_full = ArtifactV2 {
        request_id: r1,
        safe_filename: SafeFilename::parse("crash.bin").unwrap(),
        sha256: sha256(full_bytes),
        content: full_bytes.to_vec(),
    };
    assert!(matches!(
        stage_and_commit_artifact(
            &mut s,
            &cfg,
            &node("node-b"),
            &node("node-a"),
            &retry_full,
            NOW + 2
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
}

#[test]
fn pre_prune_backup_rollback_and_missing_floor_enter_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let db = dir.path().join("ual-v2.sqlite3");
    let floor = dir.path().join("trust-floor.json");
    let pre_prune_bak = dir.path().join("pre-prune.sqlite3");
    let not_after = NOW + 1_000;

    let rev_a = make_node_rev(&ca, "node-a");
    let rev_c1 = make_cert_rev(&ca, "node-c1", 1, not_after);
    let rev_c2 = make_cert_rev(&ca, "node-c2", 2, not_after);
    let rev_c3 = make_cert_rev(&ca, "node-c3", 3, not_after);
    let rev_d = make_node_rev(&ca, "node-d");

    // Seed {A, C1, C2, C3} (4 rows), then copy DB before pruning.
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        s.insert_issuance(make_issuance(&ca, "node-c1", 1, 0, not_after))
            .unwrap();
        s.insert_issuance(make_issuance(&ca, "node-c2", 2, 0, not_after))
            .unwrap();
        s.insert_issuance(make_issuance(&ca, "node-c3", 3, 0, not_after))
            .unwrap();
        s.insert_revocation(rev_a, NOW).unwrap();
        s.insert_revocation(rev_c1, NOW).unwrap();
        s.insert_revocation(rev_c2, NOW).unwrap();
        s.insert_revocation(rev_c3, NOW).unwrap();
        assert_eq!(s.revocations().len(), 4);
    }
    fs::copy(&db, &pre_prune_bak).unwrap();

    // Prune C1..C3, then add D so post-prune count is 2 (strictly less than backup's 4).
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(
            s.prune_expired_revocations(not_after + 86_400 + 1).unwrap(),
            3
        );
        s.insert_revocation(rev_d, not_after + 86_400 + 2).unwrap();
        assert_eq!(s.revocations().len(), 2);
        assert_eq!(s.revocation_floor(), 2);
    }

    // Restore pre-prune 4-row backup (count 4 > floor 2, missing D!) -> MUST enter RecoverySyncOnly.
    let _ = fs::remove_file(dir.path().join("ual-v2.sqlite3-wal"));
    let _ = fs::remove_file(dir.path().join("ual-v2.sqlite3-shm"));
    fs::copy(&pre_prune_bak, &db).unwrap();
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RecoverySyncOnly);
        assert!(s.recovery_reason().is_some());
        // Prune and RestoredHold MUST be refused while in RecoverySyncOnly.
        assert!(matches!(
            s.prune_expired_revocations(not_after + 86_400 + 100),
            Err(V2StoreError::TrustStateViolation(_))
        ));
        assert!(matches!(
            s.enter_restored_hold(),
            Err(V2StoreError::TrustStateViolation(_))
        ));
    }

    // Deleting external floor marker on an initialized DB -> MUST enter RecoverySyncOnly.
    let dir2 = tempfile::tempdir().unwrap();
    let db2 = dir2.path().join("init.sqlite3");
    let floor2 = dir2.path().join("init-floor.json");
    {
        let mut s = V2Store::open(
            &db2,
            &floor2,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
    }
    fs::remove_file(&floor2).unwrap();
    {
        let s = V2Store::open(
            &db2,
            &floor2,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RecoverySyncOnly);
        assert_eq!(
            s.recovery_reason(),
            Some("external trust-floor marker missing")
        );
    }
}

#[test]
fn two_phase_floor_crash_after_db_commit_finalizes_pending() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let db = dir.path().join("tp.sqlite3");
    let floor = dir.path().join("tp-floor.json");

    let (post_gen, post_rev_hash, post_iss_hash) = {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        s.insert_revocation(make_node_rev(&ca, "node-x"), NOW)
            .unwrap();
        (
            s.floor_generation(),
            s.revocations().set_hash(),
            s.issuances().set_hash(),
        )
    };

    // Simulate a crash right after DB commit (before finalizing the external marker):
    // marker still holds generation - 1 as current and generation as pending.
    let stale_marker = ExternalFloorMarker::new(
        cluster_id(),
        true,
        post_gen - 1,
        0,
        0,
        un_agent_link_protocol::state::RevocationSet::new().set_hash(),
        un_agent_link_protocol::state::IssuanceSet::new().set_hash(),
        None,
        Vec::new(),
        Some(PendingFloorMarker::new(
            post_gen,
            1,
            0,
            post_rev_hash,
            post_iss_hash,
            None,
            Vec::new(),
        )),
    );
    write_floor_atomic(&floor, &stale_marker).unwrap();

    // Reopen must recognize MatchesPending, stay Healthy, and finalize/clear pending.
    let reopened = V2Store::open(
        &db,
        &floor,
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    assert_eq!(reopened.trust_state(), DaemonTrustState::Healthy);
    assert_eq!(reopened.floor_generation(), post_gen);
    let finalized = read_floor(&floor).unwrap().unwrap();
    assert!(finalized.pending.is_none());
    assert_eq!(finalized.generation, post_gen);
    assert_eq!(finalized.revocation_floor, 1);
}

#[test]
fn uncommitted_renewal_timeout_revokes_new_cert_serial_not_old() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "alpha-admin", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();
    let ep = IssuerEpochV2::sign(&ca, cluster_id(), 1, node("alpha-admin"), NOW).unwrap();
    s.promote_active_issuer(ep).unwrap();

    let old_ser = serial(20);
    let new_iss = make_issuance(&ca, "node-r", 21, 1, NOW + 86_400);
    s.record_issuer_renewal(
        &node("node-r"),
        old_ser,
        NOW + 10_000,
        [0x55; 16],
        new_iss,
        [0x66; 32],
        [0x11; 32],
        [0x22; 32],
        b"resp",
        NOW,
    )
    .unwrap();

    let due = s.due_renewal_revocations(NOW + 3_600).unwrap();
    assert_eq!(due.len(), 1);
    assert!(due[0].target_is_new_serial);
    assert_eq!(due[0].target_cert_serial, serial(21));
    assert_eq!(due[0].target_cert_not_after, NOW + 86_400);

    // Revoking old_ser instead of new_ser must be rejected for uncommitted timeout.
    let wrong_rev = make_cert_rev(&ca, "node-r", 20, NOW + 10_000);
    assert!(matches!(
        s.mark_renewal_revoked(&node("node-r"), old_ser, true, wrong_rev),
        Err(V2StoreError::InvalidInput(_))
    ));

    let right_rev = make_cert_rev(&ca, "node-r", 21, NOW + 86_400);
    s.mark_renewal_revoked(&node("node-r"), old_ser, true, right_rev)
        .unwrap();
    assert!(!s.revocations().contains_serial(old_ser));
    assert!(s.revocations().contains_serial(serial(21)));
    assert!(s.due_renewal_revocations(NOW + 10_000).unwrap().is_empty());
    // Late commit against an already-revoked uncommitted renewal must fail.
    assert!(matches!(
        s.record_issuer_renewal_commit(&node("node-r"), [0x55; 16], [0x66; 32], NOW + 4_000),
        Err(V2StoreError::RenewalExpired)
    ));
}

#[test]
fn checkpoint_issued_at_must_be_monotonic() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "alpha", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();
    let h = s.revocations().set_hash();
    let cp2 = RevocationCheckpointV2::sign(&ca, cluster_id(), 0, h, NOW + 100).unwrap();
    let cp1 = RevocationCheckpointV2::sign(&ca, cluster_id(), 0, h, NOW + 50).unwrap();
    s.insert_revocation_checkpoint(cp2).unwrap();
    assert!(matches!(
        s.insert_revocation_checkpoint(cp1),
        Err(V2StoreError::InvalidInput(_))
    ));
}

#[test]
fn deliver_mailbox_not_found_per_sender_open_cap_and_inbox_limit() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "node-a", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();
    let allowed = mailboxes(&["codex"]);

    // Unknown target mailbox -> MailboxNotFound.
    let bad_mb = DeliverV2 {
        kind: DeliverKind::Ask,
        transfer_id: [0xF0; 16],
        request_id: rid("f0000000000000000000000000000001"),
        from_mailbox_id: mb("claude"),
        to_mailbox_id: mb("nonexistent"),
        body_utf8: "hi".to_owned(),
        consultation_expires_at: NOW + 600,
        from_banner: None,
    };
    assert_eq!(
        s.apply_inbound_deliver(
            &node("node-b"),
            &node("node-a"),
            &bad_mb,
            &allowed,
            NOW,
            NOW
        )
        .unwrap(),
        DeliverApplyOutcome::MailboxNotFound
    );

    // Fill MAX_OPEN_CONSULTATIONS_PER_SENDER (256) open asks from node-b.
    for i in 0..MAX_OPEN_CONSULTATIONS_PER_SENDER {
        let mut tid = [0u8; 16];
        tid[8..16].copy_from_slice(&i.to_be_bytes());
        let ask = DeliverV2 {
            kind: DeliverKind::Ask,
            transfer_id: tid,
            request_id: rid(&format!("{i:032x}")),
            from_mailbox_id: mb("claude"),
            to_mailbox_id: mb("codex"),
            body_utf8: "q".to_owned(),
            consultation_expires_at: NOW + 600,
            from_banner: None,
        };
        assert_eq!(
            s.apply_inbound_deliver(&node("node-b"), &node("node-a"), &ask, &allowed, NOW, NOW)
                .unwrap(),
            DeliverApplyOutcome::Applied
        );
    }

    // 257th open ask from node-b -> QuotaExceeded.
    let extra = DeliverV2 {
        kind: DeliverKind::Ask,
        transfer_id: [0xEE; 16],
        request_id: rid("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeee1"),
        from_mailbox_id: mb("claude"),
        to_mailbox_id: mb("codex"),
        body_utf8: "overflow".to_owned(),
        consultation_expires_at: NOW + 600,
        from_banner: None,
    };
    assert_eq!(
        s.apply_inbound_deliver(&node("node-b"), &node("node-a"), &extra, &allowed, NOW, NOW)
            .unwrap(),
        DeliverApplyOutcome::QuotaExceeded
    );

    // list_inbox_for_mailbox is bounded to MAX_INBOX_LIST_LIMIT (100).
    let inbox = s.list_inbox_for_mailbox(&mb("codex"), NOW).unwrap();
    assert_eq!(inbox.len() as i64, MAX_INBOX_LIST_LIMIT);
}

#[test]
fn replacement_renewal_after_new_serial_revoked_and_deterministic_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "alpha-admin", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();
    let ep = IssuerEpochV2::sign(&ca, cluster_id(), 1, node("alpha-admin"), NOW).unwrap();
    s.promote_active_issuer(ep).unwrap();

    let old_ser = serial(40);
    let iss1 = make_issuance(&ca, "node-r", 41, 1, NOW + 86_400);
    let rid1 = [0x11; 16];
    let sha1 = [0x21; 32];
    assert_eq!(
        s.record_issuer_renewal(
            &node("node-r"),
            old_ser,
            NOW + 10_000,
            rid1,
            iss1,
            sha1,
            [0x31; 32],
            [0x41; 32],
            b"resp1",
            NOW,
        )
        .unwrap(),
        un_agent_link::v2::IssuerRenewalOutcome::Issued
    );

    // Commit at or past issued_at + 3_600 s MUST be rejected deterministically before sweep.
    assert!(matches!(
        s.record_issuer_renewal_commit(&node("node-r"), rid1, sha1, NOW + 3_600),
        Err(V2StoreError::RenewalExpired)
    ));

    // Expire and revoke the uncommitted new_cert_serial.
    let due = s.due_renewal_revocations(NOW + 3_600).unwrap();
    assert_eq!(due.len(), 1);
    assert!(due[0].target_is_new_serial);
    let rev = RevocationEntryV2::sign(
        &ca,
        cluster_id(),
        RevocationScope::Certificate,
        node("node-r"),
        None,
        Some(due[0].target_cert_serial),
        node("alpha-admin"),
        NOW + 3_601,
        "expired uncommitted".to_owned(),
        due[0].target_cert_not_after,
    )
    .unwrap();
    s.mark_renewal_revoked(&node("node-r"), old_ser, true, rev)
        .unwrap();

    // Replaying the expired renewal_id MUST fail.
    let iss_replay = make_issuance(&ca, "node-r", 42, 1, NOW + 90_000);
    assert!(matches!(
        s.record_issuer_renewal(
            &node("node-r"),
            old_ser,
            NOW + 10_000,
            rid1,
            iss_replay.clone(),
            [0x22; 32],
            [0x32; 32],
            [0x42; 32],
            b"resp-replay",
            NOW + 3_602,
        ),
        Err(V2StoreError::RenewalExpired)
    ));

    // Replacement renewal with a fresh renewal_id succeeds and archives the expired record.
    let rid2 = [0x99; 16];
    assert_eq!(
        s.record_issuer_renewal(
            &node("node-r"),
            old_ser,
            NOW + 10_000,
            rid2,
            iss_replay,
            [0x22; 32],
            [0x32; 32],
            [0x42; 32],
            b"resp2",
            NOW + 3_602,
        )
        .unwrap(),
        un_agent_link::v2::IssuerRenewalOutcome::Issued
    );
    let raw_db = Connection::open(dir.path().join("ual-v2.sqlite3")).unwrap();
    let hist_count: i64 = raw_db
        .query_row("SELECT COUNT(*) FROM issuer_renewal_history", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(hist_count, 1);
}

#[test]
fn fair_inbox_durable_outbox_shared_artifact_uniqueness_and_prune() {
    let dir = tempfile::tempdir().unwrap();
    let art_cfg = ArtifactJournalConfig::new(dir.path().join("artifacts"));
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "node-a", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();

    let mut allowed = BTreeSet::new();
    allowed.insert(mb("codex").as_str().to_owned());

    // Flood from node-b (3 asks) + 1 ask from node-c (later timestamp).
    for i in 0..3u64 {
        let mut tid = [0u8; 16];
        tid[15] = i as u8 + 1;
        let ask = DeliverV2 {
            kind: DeliverKind::Ask,
            transfer_id: tid,
            request_id: rid(&format!("{:032x}", 100 + i)),
            from_mailbox_id: mb("claude"),
            to_mailbox_id: mb("codex"),
            body_utf8: format!("b{i}"),
            consultation_expires_at: NOW + 600,
            from_banner: None,
        };
        assert_eq!(
            s.apply_inbound_deliver(
                &node("node-b"),
                &node("node-a"),
                &ask,
                &allowed,
                NOW + i,
                NOW + i,
            )
            .unwrap(),
            DeliverApplyOutcome::Applied
        );
    }
    let ask_c = DeliverV2 {
        kind: DeliverKind::Ask,
        transfer_id: [0xC1; 16],
        request_id: rid("ccccccccccccccccccccccccccccccc1"),
        from_mailbox_id: mb("claude"),
        to_mailbox_id: mb("codex"),
        body_utf8: "c0".to_owned(),
        consultation_expires_at: NOW + 600,
        from_banner: None,
    };
    s.apply_inbound_deliver(
        &node("node-c"),
        &node("node-a"),
        &ask_c,
        &allowed,
        NOW + 10,
        NOW + 10,
    )
    .unwrap();

    // Round-robin fairness: first 2 items include BOTH node-b and node-c.
    let top2 = s
        .list_inbox_for_mailbox_paged(&mb("codex"), NOW + 10, 2, None)
        .unwrap();
    let senders: BTreeSet<&str> = top2.items.iter().map(|c| c.asker_node.as_str()).collect();
    assert!(senders.contains("node-b"));
    assert!(senders.contains("node-c"));

    // Outbox lifecycle: local ask inserts pending outbox row -> claim -> reset -> claim -> deliver.
    let local_rid = rid("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1");
    s.create_local_ask_with_retry(un_agent_link::v2::AskRetryRequest {
        profile: "default",
        agent: "codex",
        retry_key: None,
        request_id: &local_rid,
        transfer_id: [0xA1; 16],
        target_node: &node("node-b"),
        from_mailbox_id: &mb("codex"),
        to_mailbox_id: &mb("claude"),
        body_utf8: "hi",
        from_banner: None,
        ttl_secs: 60,
        now_unix: NOW,
    })
    .unwrap();
    let claimed = s.claim_due_outbox(10, NOW).unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].state, un_agent_link::v2::OutboxState::InFlight);
    assert_eq!(s.reset_in_flight_outbox_on_startup(NOW + 1).unwrap(), 1);
    let reclaimed = s.claim_due_outbox(10, NOW + 1).unwrap();
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].attempts, 2);
    // Stale attempt 1 MUST NOT update state.
    assert!(
        !s.mark_outbox_retry(reclaimed[0].id, 1, NOW + 5, NOW + 2)
            .unwrap()
    );
    assert!(
        s.mark_outbox_delivered(reclaimed[0].id, reclaimed[0].attempts, NOW + 2)
            .unwrap()
    );
    // Late retry after terminal delivered MUST NOT revert to pending.
    assert!(
        !s.mark_outbox_retry(reclaimed[0].id, reclaimed[0].attempts, NOW + 10, NOW + 3)
            .unwrap()
    );
    // Delivering ask outbox also updates consultation delivery_state atomically.
    assert_eq!(
        s.get_consultation(&node("node-a"), &local_rid)
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Delivered
    );

    // Consultation-wide artifact uniqueness across participants (asker vs target).
    let art_data = b"artifact-one".to_vec();
    let art1 = ArtifactV2 {
        request_id: local_rid.clone(),
        safe_filename: SafeFilename::parse("shared.txt").unwrap(),
        sha256: sha256(&art_data),
        content: art_data,
    };
    let art_other_data = b"artifact-two".to_vec();
    let art2 = ArtifactV2 {
        request_id: local_rid.clone(),
        safe_filename: SafeFilename::parse("shared.txt").unwrap(),
        sha256: sha256(&art_other_data),
        content: art_other_data,
    };
    let shared_store = std::sync::Mutex::new(s);
    assert!(matches!(
        un_agent_link::v2::stage_and_commit_artifact_shared(
            &shared_store,
            &art_cfg,
            &node("node-a"),
            &node("node-a"),
            &art1,
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    assert_eq!(
        un_agent_link::v2::stage_and_commit_artifact_shared(
            &shared_store,
            &art_cfg,
            &node("node-b"),
            &node("node-a"),
            &art2,
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::IdConflict
    );

    // Prune expired records removes closed consultations, artifacts, backing files, and delivered outbox.
    let mut s = shared_store.into_inner().unwrap();
    assert_eq!(s.expire_consultations(NOW + 1_000).unwrap(), 5);
    let report = s.prune_expired_records(&art_cfg, NOW + 2_000, 100).unwrap();
    assert_eq!(report.pruned_consultations, 5);
    assert_eq!(report.pruned_artifacts, 1);
    assert_eq!(report.pruned_artifact_files, 1);
    assert_eq!(report.pruned_outbox, 1);
}

#[test]
fn archived_renewal_id_rejected_multipage_inbox_atomic_artifact_outbox_and_retention_guard() {
    let dir = tempfile::tempdir().unwrap();
    let art_cfg = ArtifactJournalConfig::new(dir.path().join("artifacts"));
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "node-a", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();
    let ep = IssuerEpochV2::sign(&ca, cluster_id(), 1, node("node-a"), NOW).unwrap();
    s.promote_active_issuer(ep).unwrap();

    // 1. Archived renewal_id A stays rejected even after replacement renewal B expires & is revoked.
    let old_ser = serial(60);
    let rid_a = [0xA1; 16];
    let rid_b = [0xB2; 16];
    let rid_c = [0xC3; 16];
    let iss_a = make_issuance(&ca, "node-r", 61, 1, NOW + 86_400);
    s.record_issuer_renewal(
        &node("node-r"),
        old_ser,
        NOW + 10_000,
        rid_a,
        iss_a,
        [0x11; 32],
        [0x21; 32],
        [0x31; 32],
        b"ra",
        NOW,
    )
    .unwrap();
    let due_a = s.due_renewal_revocations(NOW + 3_600).unwrap();
    let rev_a = RevocationEntryV2::sign(
        &ca,
        cluster_id(),
        RevocationScope::Certificate,
        node("node-r"),
        None,
        Some(due_a[0].target_cert_serial),
        node("node-a"),
        NOW + 3_601,
        "expired a".to_owned(),
        due_a[0].target_cert_not_after,
    )
    .unwrap();
    s.mark_renewal_revoked(&node("node-r"), old_ser, true, rev_a)
        .unwrap();

    let iss_b = make_issuance(&ca, "node-r", 62, 1, NOW + 90_000);
    s.record_issuer_renewal(
        &node("node-r"),
        old_ser,
        NOW + 10_000,
        rid_b,
        iss_b,
        [0x12; 32],
        [0x22; 32],
        [0x32; 32],
        b"rb",
        NOW + 3_602,
    )
    .unwrap();
    let due_b = s.due_renewal_revocations(NOW + 7_202).unwrap();
    let rev_b = RevocationEntryV2::sign(
        &ca,
        cluster_id(),
        RevocationScope::Certificate,
        node("node-r"),
        None,
        Some(due_b[0].target_cert_serial),
        node("node-a"),
        NOW + 7_203,
        "expired b".to_owned(),
        due_b[0].target_cert_not_after,
    )
    .unwrap();
    s.mark_renewal_revoked(&node("node-r"), old_ser, true, rev_b)
        .unwrap();

    let iss_reuse = make_issuance(&ca, "node-r", 63, 1, NOW + 95_000);
    assert!(matches!(
        s.record_issuer_renewal(
            &node("node-r"),
            old_ser,
            NOW + 10_000,
            rid_a,
            iss_reuse.clone(),
            [0x13; 32],
            [0x23; 32],
            [0x33; 32],
            b"ra2",
            NOW + 7_204,
        ),
        Err(V2StoreError::RenewalExpired)
    ));
    assert!(
        s.is_renewal_id_archived(&node("node-r"), old_ser, rid_a)
            .unwrap()
    );
    // Fresh rid_c still succeeds.
    assert_eq!(
        s.record_issuer_renewal(
            &node("node-r"),
            old_ser,
            NOW + 10_000,
            rid_c,
            iss_reuse,
            [0x13; 32],
            [0x23; 32],
            [0x33; 32],
            b"rc",
            NOW + 7_204,
        )
        .unwrap(),
        IssuerRenewalOutcome::Issued
    );

    // 2. Consistent multi-page round-robin inbox cursor returns 180/180 items with 0 skips.
    let mut allowed = BTreeSet::new();
    allowed.insert(mb("codex").as_str().to_owned());
    for (sender, count, base_ts) in [("node-b", 120u64, NOW), ("node-c", 60u64, NOW + 1_000)] {
        for i in 0..count {
            let mut tid = [0u8; 16];
            tid[0] = sender.as_bytes()[5];
            tid[8..16].copy_from_slice(&i.to_be_bytes());
            let ask = DeliverV2 {
                kind: DeliverKind::Ask,
                transfer_id: tid,
                request_id: rid(&format!(
                    "{}{i:031x}",
                    if sender == "node-b" { "b" } else { "c" }
                )),
                from_mailbox_id: mb("claude"),
                to_mailbox_id: mb("codex"),
                body_utf8: "msg".to_owned(),
                consultation_expires_at: NOW + 10_000,
                from_banner: None,
            };
            s.apply_inbound_deliver(
                &node(sender),
                &node("node-a"),
                &ask,
                &allowed,
                base_ts + i,
                base_ts + i,
            )
            .unwrap();
        }
    }
    let mut seen = BTreeSet::new();
    let mut cursor = None;
    loop {
        let page = s
            .list_inbox_for_mailbox_paged(&mb("codex"), NOW + 2_000, 40, cursor.as_ref())
            .unwrap();
        for item in page.items {
            assert!(
                seen.insert((
                    item.asker_node.as_str().to_owned(),
                    item.request_id.as_str().to_owned()
                )),
                "duplicate item in inbox pagination"
            );
        }
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
        assert!(cursor.is_some());
    }
    assert_eq!(seen.len(), 180);

    // 3. Atomic artifact commit + outbox enqueue, idempotent Duplicate enqueue, and retention guard.
    let local_rid = rid("d0000000000000000000000000000001");
    s.create_local_ask_with_retry(AskRetryRequest {
        profile: "default",
        agent: "codex",
        retry_key: None,
        request_id: &local_rid,
        transfer_id: [0xD1; 16],
        target_node: &node("node-b"),
        from_mailbox_id: &mb("codex"),
        to_mailbox_id: &mb("claude"),
        body_utf8: "send art",
        from_banner: None,
        ttl_secs: 60,
        now_unix: NOW,
    })
    .unwrap();
    let art_bytes = b"atomic-outbox-bytes".to_vec();
    let art = ArtifactV2 {
        request_id: local_rid.clone(),
        safe_filename: SafeFilename::parse("atomic.bin").unwrap(),
        sha256: sha256(&art_bytes),
        content: art_bytes,
    };
    let shared = std::sync::Mutex::new(s);
    assert!(matches!(
        un_agent_link::v2::stage_and_commit_artifact_with_outbox_shared(
            &shared,
            &art_cfg,
            &node("node-a"),
            &node("node-a"),
            &art,
            Some(&node("node-b")),
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    // Simulate outbox loss and retry -> Duplicate branch restores missing artifact outbox row once.
    {
        let s = shared.lock().unwrap();
        let raw_db = Connection::open(dir.path().join("ual-v2.sqlite3")).unwrap();
        raw_db
            .execute("DELETE FROM outbox WHERE kind = 'artifact'", [])
            .unwrap();
        assert_eq!(
            s.list_outbox_for_request(&node("node-a"), &local_rid)
                .unwrap()
                .iter()
                .filter(|o| o.kind == un_agent_link::v2::OutboxKind::Artifact)
                .count(),
            0
        );
    }
    assert!(matches!(
        un_agent_link::v2::stage_and_commit_artifact_with_outbox_shared(
            &shared,
            &art_cfg,
            &node("node-a"),
            &node("node-a"),
            &art,
            Some(&node("node-b")),
            NOW + 1,
        )
        .unwrap(),
        ArtifactStoreOutcome::Duplicate(_)
    ));
    let mut s = shared.into_inner().unwrap();
    assert_eq!(
        s.list_outbox_for_request(&node("node-a"), &local_rid)
            .unwrap()
            .iter()
            .filter(|o| o.kind == un_agent_link::v2::OutboxKind::Artifact)
            .count(),
        1
    );
    // Answering consultation with in-flight artifact outbox prevents pruning until terminal.
    let mut allowed2 = BTreeSet::new();
    allowed2.insert(mb("codex").as_str().to_owned());
    // Ask-before-artifact ordering requires the ask outbox row to reach a terminal state
    // before the artifact outbox row for the same `(asker_node, request_id)` is claimed.
    let ask_claimed = s.claim_due_outbox(10, NOW + 1).unwrap();
    assert_eq!(ask_claimed.len(), 1);
    assert_eq!(ask_claimed[0].kind, un_agent_link::v2::OutboxKind::Ask);
    assert!(
        s.mark_outbox_delivered(ask_claimed[0].id, ask_claimed[0].attempts, NOW + 1)
            .unwrap()
    );
    let claimed = s.claim_due_outbox(10, NOW + 1).unwrap();
    assert!(
        claimed
            .iter()
            .any(|o| o.kind == un_agent_link::v2::OutboxKind::Artifact)
    );
    let reply = DeliverV2 {
        kind: DeliverKind::Reply,
        transfer_id: [0xD2; 16],
        request_id: local_rid.clone(),
        from_mailbox_id: mb("claude"),
        to_mailbox_id: mb("codex"),
        body_utf8: "done".to_owned(),
        consultation_expires_at: NOW + 60,
        from_banner: None,
    };
    assert_eq!(
        s.apply_inbound_deliver(
            &node("node-b"),
            &node("node-a"),
            &reply,
            &allowed2,
            NOW + 2,
            NOW + 2
        )
        .unwrap(),
        DeliverApplyOutcome::Applied
    );
    // Prune MUST preserve consultation + artifact while artifact outbox row is in_flight.
    let report1 = s.prune_expired_records(&art_cfg, NOW + 5_000, 100).unwrap();
    assert_eq!(report1.pruned_artifacts, 0);
    assert!(
        s.get_consultation(&node("node-a"), &local_rid)
            .unwrap()
            .is_some()
    );
    // Once all outbox rows for the consultation reach terminal state, retention reclaims it.
    for ob in &claimed {
        if ob.request_id == local_rid {
            assert!(
                s.mark_outbox_delivered(ob.id, ob.attempts, NOW + 5_001)
                    .unwrap()
            );
        }
    }
    let report2 = s.prune_expired_records(&art_cfg, NOW + 6_000, 100).unwrap();
    assert_eq!(report2.pruned_artifacts, 1);
}

#[test]
fn artifact_sender_and_direction_mismatch_returns_id_conflict_without_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "node-a", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();
    let art_cfg = ArtifactJournalConfig::new(dir.path().join("artifacts"));
    let req_id = rid("0123456789abcdef0123456789abcdef");

    s.create_local_ask_with_retry(AskRetryRequest {
        profile: "default",
        agent: "codex",
        retry_key: None,
        request_id: &req_id,
        transfer_id: [0xE1; 16],
        target_node: &node("node-b"),
        from_mailbox_id: &mb("codex"),
        to_mailbox_id: &mb("claude"),
        body_utf8: "request for artifact",
        from_banner: None,
        ttl_secs: 60,
        now_unix: NOW,
    })
    .unwrap();

    let bytes = b"shared-artifact-payload".to_vec();
    let art = ArtifactV2 {
        request_id: req_id.clone(),
        safe_filename: SafeFilename::parse("same.bin").unwrap(),
        sha256: sha256(&bytes),
        content: bytes,
    };
    let shared = std::sync::Mutex::new(s);

    // Store inbound artifact sent by peer node-b (no outbound target).
    assert!(matches!(
        un_agent_link::v2::stage_and_commit_artifact_with_outbox_shared(
            &shared,
            &art_cfg,
            &node("node-b"),
            &node("node-a"),
            &art,
            None,
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));

    // Inbound duplicate retry from node-b returns Duplicate and creates no outbound outbox row.
    assert!(matches!(
        un_agent_link::v2::stage_and_commit_artifact_with_outbox_shared(
            &shared,
            &art_cfg,
            &node("node-b"),
            &node("node-a"),
            &art,
            None,
            NOW + 1,
        )
        .unwrap(),
        ArtifactStoreOutcome::Duplicate(_)
    ));

    // Outbound attempt by node-a with identical asker/request/file/sha MUST return IdConflict
    // and MUST NOT enqueue an outbound artifact outbox row.
    assert!(matches!(
        un_agent_link::v2::stage_and_commit_artifact_with_outbox_shared(
            &shared,
            &art_cfg,
            &node("node-a"),
            &node("node-a"),
            &art,
            Some(&node("node-b")),
            NOW + 2,
        )
        .unwrap(),
        ArtifactStoreOutcome::IdConflict
    ));

    let s = shared.into_inner().unwrap();
    assert_eq!(
        s.list_outbox_for_request(&node("node-a"), &req_id)
            .unwrap()
            .iter()
            .filter(|o| o.kind == un_agent_link::v2::OutboxKind::Artifact)
            .count(),
        0
    );
}
