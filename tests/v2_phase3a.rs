//! Phase 3A tests: isolated v2 SQLite schema, external trust-floor rollback/deletion detection,
//! signature re-verification, RestoredHold/promote lifecycle, durable `retry_key` idempotency,
//! consultation/delivery/progress invariants, two-phase renewal issuer rules, and crash-safe
//! artifact journal reconciliation.

use rusqlite::Connection;
use std::fs;
use un_agent_link::sqlite::{Store as V1Store, StoreError as V1StoreError};
use un_agent_link::v2::{
    ARTIFACT_POST_ANSWER_WINDOW_SECS, ArtifactJournalConfig, ArtifactReconcileReport,
    ArtifactStoreOutcome, AskRetryRequest, ConsultationState, DeliverApplyOutcome, DeliveryState,
    IssuerRenewalOutcome, NodeRenewalStage, ProgressApplyOutcome, ReplayCheckResult, RetryOutcome,
    V2Store, V2StoreError, reconcile_artifacts_on_startup, stage_and_commit_artifact,
    stage_artifact_up_to_rename,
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
    let ca = Ed25519Keypair::generate().unwrap();
    let db = dir.path().join("ual-v2.sqlite3");
    let floor = dir.path().join("trust-floor.json");
    let backup_db = dir.path().join("backup-eq-count.sqlite3");

    // 1. Initialize with one node revocation (A).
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
        // Recovery cannot complete while below floor without override.
        assert!(matches!(
            s.complete_recovery_sync(false),
            Err(V2StoreError::TrustStateViolation(_))
        ));
        // Inserting both entries satisfies floor and restores Healthy.
        s.insert_revocation(rev_a.clone(), NOW).unwrap();
        s.insert_revocation(rev_b.clone(), NOW).unwrap();
        s.complete_recovery_sync(false).unwrap();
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
    let ca = Ed25519Keypair::generate().unwrap();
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
        s.complete_restored_sync_to_standby().unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::Healthy);
        assert!(s.is_standby());
        assert!(!s.can_issue());
        s.promote_active_issuer(epoch1).unwrap();
        assert!(!s.is_standby());
        assert!(s.can_issue());
    }

    // BootstrapSyncRequired transitions to Healthy only when hashes match.
    let bdir = tempfile::tempdir().unwrap();
    let mut bs = open_fresh(
        &bdir,
        &ca,
        "node-b",
        DaemonTrustState::BootstrapSyncRequired,
    );
    assert_eq!(bs.trust_state(), DaemonTrustState::BootstrapSyncRequired);
    assert!(matches!(
        bs.complete_bootstrap_sync([0xAA; 32], bs.issuances().set_hash()),
        Err(V2StoreError::TrustStateViolation(_))
    ));
    bs.complete_bootstrap_sync(bs.revocations().set_hash(), bs.issuances().set_hash())
        .unwrap();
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
    assert_eq!(
        s.apply_inbound_deliver(&node("node-b"), &node("node-a"), &reply, NOW + 8, NOW + 10)
            .unwrap(),
        DeliverApplyOutcome::Applied
    );
    // Duplicate replay of exact same transfer_id -> Duplicate.
    assert_eq!(
        s.apply_inbound_deliver(&node("node-b"), &node("node-a"), &reply, NOW + 8, NOW + 11)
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

    // Persistent replay cache check & ack storage.
    let nonce = [0x77; 16];
    let rh = [0x88; 32];
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), nonce, 2, rh, NOW + 300)
            .unwrap(),
        ReplayCheckResult::New
    );
    s.store_replay_ack(&node("node-b"), nonce, b"ack-bytes")
        .unwrap();
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), nonce, 2, rh, NOW + 300)
            .unwrap(),
        ReplayCheckResult::Duplicate {
            ack_cbor: Some(b"ack-bytes".to_vec())
        }
    );
    assert_eq!(
        s.check_or_insert_replay(&node("node-b"), nonce, 2, [0x99; 32], NOW + 300)
            .unwrap(),
        ReplayCheckResult::HashMismatch
    );
    assert_eq!(s.prune_replay_cache(NOW + 300).unwrap(), 1);
}

#[test]
fn two_phase_renewal_issuer_and_node_state() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut s = open_fresh(&dir, &ca, "alpha-admin", DaemonTrustState::Healthy);
    s.mark_initialized().unwrap();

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
            b"resp2",
            NOW + 10,
        ),
        Err(V2StoreError::RenewalConflict)
    ));

    // Uncommitted renewal becomes due after 3600s.
    assert!(s.due_renewal_revocations(NOW + 3_599).unwrap().is_empty());
    assert_eq!(s.due_renewal_revocations(NOW + 3_600).unwrap().len(), 1);

    // Commit derives old_cert_serial solely from persisted DB row and schedules revoke at +60s.
    let derived = s
        .record_issuer_renewal_commit(&node("node-b"), rid_a, new_cert_hash, NOW + 20)
        .unwrap();
    assert_eq!(derived, old_ser);
    assert!(s.due_renewal_revocations(NOW + 79).unwrap().is_empty());
    let due = s.due_renewal_revocations(NOW + 80).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].old_cert_serial, old_ser);

    let rev = make_cert_rev(&ca, "node-b", 10, NOW + 3_600);
    s.mark_renewal_revoked(&node("node-b"), old_ser, rev)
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
    assert_eq!(
        s.apply_inbound_deliver(&node("node-b"), &node("node-a"), &reply, NOW + 10, NOW + 10)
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
