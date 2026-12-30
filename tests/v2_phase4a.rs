//! Phase 4A integration tests:
//! - Durable outbox worker end-to-end delivery (`ask`, `reply`, zstd-compressed `artifact`)
//! - Stale `in_flight` lease reclamation & stale worker result discarding
//! - ACK loss (`DropReply`) idempotent retry with `DeliveryState::Uncertain` -> `Delivered`
//! - Auto-refresh on `StaleRecipientKey` after peer X25519 key rotation past grace window
//! - Offline peer isolation while healthy peer delivers immediately
//! - Outbox row-count & byte capacity limits (`QuotaExceeded`)
//! - Failed artifact outbox re-enqueue on explicit retry
//! - Periodic stale artifact reconciliation + orphan `.bin` sweep
//! - Issuance floor digest inclusion check during `RecoverySyncOnly` recovery
//!
//! The four single-pass delivery tests use paused Tokio time. Their lease and retry
//! clock is explicit, and host scheduling or blocking SQLite work must not consume
//! the simulated RPC budget. Tests of real worker latency keep wall-clock time.

use rusqlite::Connection;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use un_agent_link::v2::cli_contract::DeliveryIssue;
use un_agent_link::v2::{
    ArtifactJournalConfig, ArtifactStoreOutcome, AskRetryRequest, ConsultationState,
    DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS, DaemonIdentity, DeliveryState, ExternalFloorMarker,
    InboundAction, MAX_PENDING_OUTBOX_ROWS, OutboxKind, OutboxState, OutboxWorkerConfig,
    V2DaemonRuntime, V2Store, V2StoreError, process_due_outbox_once, read_floor,
    reconcile_stale_artifacts_periodic, spawn_in_memory_workers, spawn_outbox_worker,
    stage_and_commit_artifact_with_outbox_shared, write_floor_atomic,
};
use un_agent_link_protocol::cert::{LeafExtV2, LeafIssueParams, generate_ca, issue_leaf_cert};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, sha256};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, SafeFilename, pubkey_sha256,
};
use un_agent_link_protocol::payloads::ArtifactV2;
use un_agent_link_protocol::state::{
    DaemonTrustState, IssuanceEventV2, IssuanceKind, IssuerEpochV2,
};
use un_agent_link_protocol::{HPKE_KEY_GRACE_SECS, Purpose};
use un_agent_link_zenoh::{
    FaultAction, FaultPlan, InMemoryBus, InboundQueuesConfig, OutboundSchedulerConfig,
    PreAuthRateLimitConfig,
};

const NOW: u64 = 1_800_000_000;

fn cluster_id() -> ClusterId {
    ClusterId([0x4A; 16])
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
    DaemonIdentity {
        cluster_id: cluster_id(),
        local_node: node(name),
        ca_cert_der: ca.cert_der.clone(),
        ca_pub: ca.keypair.public_bytes(),
        leaf_cert_der: leaf_der,
        ed25519_key: ed,
        active_x25519: x,
        previous_x25519: None,
        ca_key: None,
        node_description: format!("{name} test node"),
        tags: vec!["lab".to_owned()],
        fixed_mailboxes: vec![mb("codex"), mb("claude")],
    }
}

fn make_runtime(dir: &tempfile::TempDir, sub: &str, id: DaemonIdentity) -> Arc<V2DaemonRuntime> {
    let base = dir.path().join(sub);
    let mut store = V2Store::open(
        base.join("ual-v2.sqlite3"),
        base.join("trust-floor.json"),
        id.cluster_id,
        id.local_node.clone(),
        id.ca_pub,
        DaemonTrustState::Healthy,
    )
    .unwrap();
    store.mark_initialized().unwrap();
    Arc::new(V2DaemonRuntime::new(
        store,
        id,
        ArtifactJournalConfig::new(base.join("artifacts")),
    ))
}

#[test]
fn durable_ask_survives_delayed_inbox_and_is_purged_only_after_answer_retention() {
    use std::cell::Cell;
    use un_agent_link::sqlite::Store;
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3600, NOW + 365 * 86400).unwrap();
    let rt = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let now = Cell::new(NOW as i64);
    let mut ipc = Store::open(
        dir.path().join("ipc"),
        ["alpha-codex", "alpha-claude"],
        || now.get(),
    )
    .unwrap();
    ipc.bind_profile(
        "alpha",
        &std::collections::BTreeMap::from([
            ("alpha-codex".into(), "alpha".into()),
            ("alpha-claude".into(), "alpha".into()),
        ]),
        &Default::default(),
    )
    .unwrap();
    ipc.enable_attention(dir.path()).unwrap();
    ipc.attach_v2(rt.clone()).unwrap();
    let id = ipc
        .ask("alpha-codex", "alpha-claude", "question", Some("single"))
        .unwrap();
    let n = ipc.claim_for("alpha-claude").unwrap().unwrap();
    ipc.mark_queued(&n).unwrap();
    now.set(NOW as i64 + 3600);
    assert_eq!(ipc.inbox("alpha-claude").unwrap()[0].id, id);
    let diag = ipc.diagnose("alpha-claude", Some(&id)).unwrap();
    assert_eq!(diag["request"]["ask_queued_at"], NOW);
    assert_eq!(diag["request"]["first_listed_at"], NOW + 3600);
    assert_eq!(diag["request"]["notices"]["ask"], "queued");
    ipc.ack("alpha-claude", &id).unwrap();
    ipc.reply("alpha-claude", &id, "done").unwrap();
    assert_eq!(
        ipc.result("alpha-codex", &id).unwrap().answer.as_deref(),
        Some("done")
    );
    assert_eq!(ipc.purge_older_than(now.get() + 1).unwrap(), 0);
    rt.store
        .lock()
        .unwrap()
        .prune_expired_records(
            &ArtifactJournalConfig::new(dir.path().join("artifacts")),
            NOW + 100000,
            86400,
        )
        .unwrap();
    assert_eq!(ipc.purge_older_than(now.get()).unwrap(), 0);
    assert_eq!(ipc.purge_older_than(now.get() + 1).unwrap(), 1);
}

#[tokio::test]
async fn expiry_during_certificate_lookup_prevents_payload_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let beta = make_runtime(&dir, "beta", make_identity(&ca, "beta", 2));
    let bus = InMemoryBus::new(cluster_id());
    let register = |name| {
        Arc::new(
            bus.register_node(
                node(name),
                false,
                &InboundQueuesConfig::default(),
                PreAuthRateLimitConfig::default(),
                OutboundSchedulerConfig::default(),
            )
            .unwrap(),
        )
    };
    let a = register("alpha");
    let b = register("beta");
    let now = Arc::new(AtomicU64::new(NOW));
    let clock = Arc::new({
        let now = now.clone();
        move || now.load(Ordering::Relaxed)
    });
    // Advance the sender clock exactly as the peer handles the info query.
    let _wb = spawn_in_memory_workers(
        b,
        beta,
        Arc::new(move || {
            now.store(NOW + 10, Ordering::Relaxed);
            NOW
        }),
    );
    let id = rid("a1000000000000000000000000000002");
    alpha
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &id,
            transfer_id: [1; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "question",
            from_banner: None,
            ttl_secs: 10,
            now_unix: NOW,
        })
        .unwrap();
    let cfg = OutboxWorkerConfig::default();
    let result = process_due_outbox_once(alpha.clone(), a.clone(), &cfg, clock).await;
    assert!(alpha.verified_recipient(&node("beta"), NOW + 10).is_ok());
    assert_eq!(result.failed, 1);
    assert_eq!(a.outbound_metrics().succeeded, 1, "only the info RPC");
}

#[tokio::test]
async fn reply_waits_for_discovery_replay_capacity_then_arrives_once() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let beta = make_runtime(&dir, "beta", make_identity(&ca, "beta", 2));
    // One authenticated advertisement fills the scaled-down sender quota.
    *alpha.replay_cache.lock().unwrap() = un_agent_link_protocol::envelope::ReplayCache::new(1);
    assert!(alpha.handle_inbound_info_put(&beta.build_info_snapshot_put(NOW).unwrap(), NOW));
    let bus = InMemoryBus::new(cluster_id());
    let register = |name| {
        Arc::new(
            bus.register_node(
                node(name),
                false,
                &InboundQueuesConfig::default(),
                PreAuthRateLimitConfig::default(),
                OutboundSchedulerConfig::default(),
            )
            .unwrap(),
        )
    };
    let a = register("alpha");
    let b = register("beta");
    let now = Arc::new(AtomicU64::new(NOW));
    let clock = Arc::new({
        let now = now.clone();
        move || now.load(Ordering::Relaxed)
    });
    let _wa = spawn_in_memory_workers(a.clone(), alpha.clone(), clock.clone());
    let _wb = spawn_in_memory_workers(b.clone(), beta.clone(), clock.clone());
    let id = rid("a1000000000000000000000000000002");
    alpha
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &id,
            transfer_id: [1; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "question",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    let cfg = OutboxWorkerConfig::default();
    let ask = process_due_outbox_once(alpha.clone(), a, &cfg, clock.clone()).await;
    assert_eq!(ask.delivered, 1);
    let expiry = NOW + Purpose::Info.default_ttl_secs() + un_agent_link_protocol::EXPIRY_GRACE_SECS;
    let reply_at = expiry - 15;
    assert!(
        beta.handle_inbound_info_put(&alpha.build_info_snapshot_put(reply_at).unwrap(), reply_at)
    );
    beta.store
        .lock()
        .unwrap()
        .reply_local_consultation(
            &mb("claude"),
            &node("alpha"),
            &id,
            "answer",
            [2; 16],
            reply_at,
        )
        .unwrap();
    for offset in [0, 1, 3, 7, 15, 31] {
        now.store(reply_at + offset, Ordering::Relaxed);
        let stats = process_due_outbox_once(beta.clone(), b.clone(), &cfg, clock.clone()).await;
        if offset == 31 {
            assert_eq!(stats.delivered, 1);
        } else {
            assert_eq!(stats.retried, 1);
        }
    }
    let issues = beta.recent_delivery_issues();
    assert_eq!(issues.len(), 5);
    assert!(
        issues
            .iter()
            .all(|e| e.issue == DeliveryIssue::Overloaded && e.kind == "reply")
    );
    assert_eq!(alpha.replay_capacity_rejections(), 5);
    let row = alpha
        .store
        .lock()
        .unwrap()
        .get_consultation(&node("alpha"), &id)
        .unwrap()
        .unwrap();
    assert_eq!(row.answer_utf8.as_deref(), Some("answer"));
}

#[tokio::test]
async fn outbox_worker_delivers_ask_reply_and_compressed_artifact_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha_rt = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let beta_rt = make_runtime(&dir, "beta", make_identity(&ca, "beta", 2));

    let sse_events: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let sse_ref = sse_events.clone();
    beta_rt.set_sse_notifier(Arc::new(move |agent, msg| {
        sse_ref
            .lock()
            .unwrap()
            .push((agent.to_owned(), msg.to_owned()));
    }));

    let bus = InMemoryBus::new(cluster_id());
    let alpha_net = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let beta_net = Arc::new(
        bus.register_node(
            node("beta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );

    let clock = Arc::new(AtomicU64::new(NOW));
    let clk_a = clock.clone();
    let clk_b = clock.clone();
    let _wa = spawn_in_memory_workers(
        alpha_net.clone(),
        alpha_rt.clone(),
        Arc::new(move || clk_a.load(Ordering::Relaxed)),
    );
    let _wb = spawn_in_memory_workers(
        beta_net.clone(),
        beta_rt.clone(),
        Arc::new(move || clk_b.load(Ordering::Relaxed)),
    );

    let req_id = rid("a1000000000000000000000000000001");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: Some("rk-4a-1"),
            request_id: &req_id,
            transfer_id: [0x11; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "hello from outbox worker",
            from_banner: Some("alpha-banner"),
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();

    let cfg = OutboxWorkerConfig {
        poll_interval: Duration::from_millis(30),
        rpc_timeout: Duration::from_secs(2),
        ..OutboxWorkerConfig::default()
    };
    let clk_oa = clock.clone();
    let oa = spawn_outbox_worker(
        alpha_rt.clone(),
        alpha_net.clone(),
        cfg.clone(),
        Arc::new(move || clk_oa.load(Ordering::Relaxed)),
        None,
    );
    let clk_ob = clock.clone();
    let ob = spawn_outbox_worker(
        beta_rt.clone(),
        beta_net.clone(),
        cfg.clone(),
        Arc::new(move || clk_ob.load(Ordering::Relaxed)),
        None,
    );
    oa.notify.notify_one();

    // Wait for beta to receive the ask (alpha auto-discovers beta's cert via Info query!).
    let mut got_ask = false;
    for _ in 0..50 {
        if beta_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req_id)
            .unwrap()
            .is_some()
        {
            got_ask = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(got_ask, "beta should receive ask via outbox worker");

    // Confirm alpha's ask outbox reached Delivered.
    for _ in 0..30 {
        let state = alpha_rt
            .store
            .lock()
            .unwrap()
            .list_outbox_for_request(&node("alpha"), &req_id)
            .unwrap()[0]
            .state;
        if state == OutboxState::Delivered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        alpha_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req_id)
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Delivered
    );

    // The inbound store lock is released before the SSE callback. Only the
    // delivery ACK guarantees that the callback has run.
    {
        let events = sse_events.lock().unwrap();
        assert_eq!(events.len(), 1);
        let (agent, msg) = &events[0];
        assert_eq!(agent, "claude");
        let event: serde_json::Value = serde_json::from_str(msg).unwrap();
        assert_eq!(event["event"], "ask");
        assert_eq!(event["request_id"], req_id.as_str());
    }

    // Enqueue a compressible outbound artifact on alpha and verify delivery to beta.
    let art_bytes = vec![b'Z'; 4096];
    let art_sha = sha256(&art_bytes);
    let art = ArtifactV2 {
        request_id: req_id.clone(),
        safe_filename: SafeFilename::parse("payload.txt").unwrap(),
        sha256: art_sha,
        content: art_bytes,
    };
    assert!(matches!(
        stage_and_commit_artifact_with_outbox_shared(
            &alpha_rt.store,
            &alpha_rt.artifact_cfg,
            &node("alpha"),
            &node("alpha"),
            &art,
            Some(&node("beta")),
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    oa.notify.notify_one();

    let mut got_art = false;
    for _ in 0..50 {
        if let Some(meta) = beta_rt
            .store
            .lock()
            .unwrap()
            .get_committed_artifact(&node("alpha"), &req_id, "payload.txt")
            .unwrap()
        {
            assert_eq!(meta.sha256, art_sha);
            assert_eq!(meta.size_bytes, 4096);
            got_art = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(got_art, "beta should receive compressed artifact");

    // Beta replies -> outbox worker delivers reply back to alpha.
    beta_rt
        .store
        .lock()
        .unwrap()
        .reply_local_consultation(
            &mb("claude"),
            &node("alpha"),
            &req_id,
            "reply delivered via outbox worker",
            [0x22; 16],
            NOW + 1,
        )
        .unwrap();
    clock.store(NOW + 1, Ordering::Relaxed);
    ob.notify.notify_one();

    let mut got_reply = false;
    for _ in 0..50 {
        if let Some(c) = alpha_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req_id)
            .unwrap()
            && c.state == ConsultationState::Answered
        {
            assert_eq!(
                c.answer_utf8.as_deref(),
                Some("reply delivered via outbox worker")
            );
            got_reply = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(got_reply, "alpha should receive reply via outbox worker");

    oa.abort_all();
    ob.abort_all();
}

#[tokio::test(start_paused = true)]
async fn outbox_worker_handles_stale_in_flight_reclaim_ack_loss_and_stale_recipient_key() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha_rt = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let beta_rt = make_runtime(&dir, "beta", make_identity(&ca, "beta", 2));

    let bus = InMemoryBus::new(cluster_id());
    let alpha_net = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let beta_net = Arc::new(
        bus.register_node(
            node("beta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );

    let clock = Arc::new(AtomicU64::new(NOW));
    let clk_b = clock.clone();
    let _wb = spawn_in_memory_workers(
        beta_net.clone(),
        beta_rt.clone(),
        Arc::new(move || clk_b.load(Ordering::Relaxed)),
    );

    // 1. Stale in_flight lease reclamation & stale worker discarding.
    let req1 = rid("b1000000000000000000000000000001");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req1,
            transfer_id: [0x31; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "reclaim test",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    let crashed_claim = alpha_rt
        .store
        .lock()
        .unwrap()
        .claim_due_outbox(10, NOW)
        .unwrap();
    assert_eq!(crashed_claim.len(), 1);
    assert_eq!(crashed_claim[0].attempts, 1);

    // Before lease expiry, nothing is reclaimed.
    assert_eq!(
        alpha_rt
            .store
            .lock()
            .unwrap()
            .reclaim_stale_in_flight_outbox(DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS, NOW + 10)
            .unwrap(),
        0
    );
    // Past lease expiry, row returns to pending.
    let reclaim_at = NOW + DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS + 1;
    clock.store(reclaim_at, Ordering::Relaxed);
    assert_eq!(
        alpha_rt
            .store
            .lock()
            .unwrap()
            .reclaim_stale_in_flight_outbox(DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS, reclaim_at)
            .unwrap(),
        1
    );

    let cfg = OutboxWorkerConfig {
        rpc_timeout: Duration::from_secs(2),
        base_backoff_secs: 1,
        ..OutboxWorkerConfig::default()
    };
    let clk_o = clock.clone();
    let s1 = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(s1.claimed, 1);
    assert_eq!(s1.delivered, 1);

    // Late completion from the crashed attempt (attempts = 1) MUST be ignored.
    assert!(
        !alpha_rt
            .store
            .lock()
            .unwrap()
            .mark_outbox_delivered(crashed_claim[0].id, 1, reclaim_at + 5)
            .unwrap()
    );

    // 2. ACK loss (DropReply) -> retries cleanly as Uncertain, then Duplicate -> Delivered.
    let req2 = rid("b2000000000000000000000000000002");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req2,
            transfer_id: [0x32; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "drop ack once",
            from_banner: None,
            ttl_secs: 600,
            now_unix: reclaim_at,
        })
        .unwrap();
    bus.set_faults(FaultPlan::new(vec![FaultAction::DropReply {
        purpose: Some(Purpose::Deliver),
    }]));
    let clk_o = clock.clone();
    let s_drop = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(s_drop.retried, 1);
    let recent = alpha_rt.recent_delivery_issues();
    let issue = recent.last().unwrap();
    assert_eq!(issue.issue, DeliveryIssue::NoResponder);
    assert_eq!(issue.attempt, 1);
    assert_eq!(issue.kind, "ask");
    let diag = serde_json::to_string(&recent).unwrap();
    assert!(!diag.contains("drop ack once") && !diag.contains(req2.as_str()));
    assert_eq!(
        alpha_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req2)
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Uncertain
    );
    bus.set_faults(FaultPlan::default());
    clock.store(reclaim_at + 5, Ordering::Relaxed);
    let clk_o = clock.clone();
    let s_ok = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(s_ok.delivered, 1);
    assert_eq!(
        alpha_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req2)
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Delivered
    );

    // 3. StaleRecipientKey after peer rotates X25519 key past grace -> auto-refreshes & delivers.
    let rotate_at = reclaim_at + 10;
    let (new_ed, new_x, new_cert) = {
        let old_b = beta_rt.identity.read().unwrap();
        let new_ed = Ed25519Keypair::generate().unwrap();
        let new_x = X25519Secret::generate().unwrap();
        let init_pk = pubkey_sha256(&old_b.ed25519_key.public_bytes());
        let ext = LeafExtV2 {
            cert_seq: 1,
            enc_x25519_pub: new_x.public_bytes(),
            initial_pubkey_sha256: init_pk,
        };
        let cert = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca.cert_der,
            ca_key: &ca.keypair,
            node_name: &node("beta"),
            leaf_ed25519_pub: &new_ed.public_bytes(),
            ext: &ext,
            serial: serial(22),
            not_before_unix: NOW - 60,
            not_after_unix: NOW + 90 * 86_400,
        })
        .unwrap();
        (new_ed, new_x, cert)
    };
    beta_rt
        .identity
        .write()
        .unwrap()
        .rotate_identity(new_cert, new_ed, new_x, rotate_at);
    let after_grace = rotate_at + HPKE_KEY_GRACE_SECS + 5;
    beta_rt
        .identity
        .write()
        .unwrap()
        .expire_previous_x25519(after_grace);
    clock.store(after_grace, Ordering::Relaxed);

    let req3 = rid("b3000000000000000000000000000003");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req3,
            transfer_id: [0x33; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "after key rotation",
            from_banner: None,
            ttl_secs: 600,
            now_unix: after_grace,
        })
        .unwrap();
    // First attempt hits StaleRecipientKey, refreshes beta's InfoSnapshotV2, and schedules retry.
    let clk_o = clock.clone();
    let s_stale = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(s_stale.retried, 1);
    assert_eq!(
        alpha_rt.recent_delivery_issues().last().unwrap().issue,
        DeliveryIssue::StaleRecipientKey
    );

    clock.store(after_grace + 2, Ordering::Relaxed);
    let clk_o = clock.clone();
    let s_after = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(s_after.delivered, 1);
    assert!(
        beta_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req3)
            .unwrap()
            .is_some()
    );
    // 4. ACK loss followed by expiry must not turn an accepted ask into a known failure.
    // Run both orderings of the deadline worker and the retention maintenance pass.
    for i in 0..3 {
        let at = after_grace + 10 + i * 700;
        let request = rid(&format!("{:032x}", 0xb010 + i));
        clock.store(at, Ordering::Relaxed);
        alpha_rt
            .store
            .lock()
            .unwrap()
            .create_local_ask_with_retry(AskRetryRequest {
                profile: "default",
                agent: "codex",
                retry_key: None,
                request_id: &request,
                transfer_id: [0x40 + i as u8; 16],
                target_node: &node("beta"),
                from_mailbox_id: &mb("codex"),
                to_mailbox_id: &mb("claude"),
                body_utf8: "expire after lost ack",
                from_banner: None,
                ttl_secs: 600,
                now_unix: at,
            })
            .unwrap();
        bus.set_faults(FaultPlan::new(vec![FaultAction::DropReply {
            purpose: Some(Purpose::Deliver),
        }]));
        let tick = || {
            let c = clock.clone();
            process_due_outbox_once(
                alpha_rt.clone(),
                alpha_net.clone(),
                &cfg,
                Arc::new(move || c.load(Ordering::Relaxed)),
            )
        };
        if i == 2 {
            // Advance the sender's clock at receiver commit, before RPC returns.
            let remote = beta_rt.clone();
            let key = request.clone();
            let result = process_due_outbox_once(
                alpha_rt.clone(),
                alpha_net.clone(),
                &cfg,
                Arc::new(move || {
                    if remote
                        .store
                        .lock()
                        .unwrap()
                        .get_consultation(&node("alpha"), &key)
                        .unwrap()
                        .is_some()
                    {
                        at + 601
                    } else {
                        at
                    }
                }),
            )
            .await;
            assert_eq!(result.failed, 1);
        } else {
            assert_eq!(tick().await.retried, 1);
        }
        assert!(
            beta_rt
                .store
                .lock()
                .unwrap()
                .get_consultation(&node("alpha"), &request)
                .unwrap()
                .is_some()
        );
        bus.set_faults(FaultPlan::default());
        clock.store(at + 601, Ordering::Relaxed);
        if i == 0 {
            assert_eq!(tick().await.failed, 1);
        }
        {
            let mut store = alpha_rt.store.lock().unwrap();
            store.expire_consultations(at + 601).unwrap();
            store
                .prune_expired_records(&alpha_rt.artifact_cfg, at + 601, 86400)
                .unwrap();
            assert_eq!(
                store
                    .get_consultation(&node("alpha"), &request)
                    .unwrap()
                    .unwrap()
                    .delivery_state,
                DeliveryState::Uncertain
            );
        }
        assert_eq!(tick().await.claimed, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn outbox_worker_isolates_offline_peer_and_enforces_capacity_limits() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha_rt = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let beta_rt = make_runtime(&dir, "beta", make_identity(&ca, "beta", 2));
    let gamma_rt = make_runtime(&dir, "gamma", make_identity(&ca, "gamma", 3));

    let bus = InMemoryBus::new(cluster_id());
    let alpha_net = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let beta_net = Arc::new(
        bus.register_node(
            node("beta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let gamma_net = Arc::new(
        bus.register_node(
            node("gamma"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let clock = Arc::new(AtomicU64::new(NOW));
    let cb = clock.clone();
    let cg = clock.clone();
    let _wb = spawn_in_memory_workers(
        beta_net,
        beta_rt.clone(),
        Arc::new(move || cb.load(Ordering::Relaxed)),
    );
    let _wg = spawn_in_memory_workers(
        gamma_net,
        gamma_rt.clone(),
        Arc::new(move || cg.load(Ordering::Relaxed)),
    );

    bus.partition(&node("alpha"), &node("beta"));
    let req_beta = rid("c1000000000000000000000000000001");
    let req_gamma = rid("c2000000000000000000000000000002");
    {
        let mut s = alpha_rt.store.lock().unwrap();
        s.create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req_beta,
            transfer_id: [0x41; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "to offline beta",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
        s.create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req_gamma,
            transfer_id: [0x42; 16],
            target_node: &node("gamma"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "to healthy gamma",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    }

    let cfg = OutboxWorkerConfig {
        rpc_timeout: Duration::from_secs(2),
        max_attempts: 2,
        ..OutboxWorkerConfig::default()
    };
    let clk_o = clock.clone();
    let stats = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(stats.delivered, 1);
    assert_eq!(stats.retried, 1);
    assert!(
        gamma_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req_gamma)
            .unwrap()
            .is_some()
    );

    // Failed artifact outbox row MUST be re-enqueued to pending on explicit outbound retry.
    let art_bytes = b"retry-failed-artifact".to_vec();
    let art = ArtifactV2 {
        request_id: req_beta.clone(),
        safe_filename: SafeFilename::parse("retry.bin").unwrap(),
        sha256: sha256(&art_bytes),
        content: art_bytes,
    };
    assert!(matches!(
        stage_and_commit_artifact_with_outbox_shared(
            &alpha_rt.store,
            &alpha_rt.artifact_cfg,
            &node("alpha"),
            &node("alpha"),
            &art,
            Some(&node("beta")),
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    let raw_db = Connection::open(dir.path().join("alpha/ual-v2.sqlite3")).unwrap();
    raw_db
        .execute(
            "UPDATE outbox SET state = 'failed', attempts = 9, created_at = ?1 WHERE kind = 'artifact'",
            rusqlite::params![(NOW - 500) as i64],
        )
        .unwrap();
    assert!(matches!(
        stage_and_commit_artifact_with_outbox_shared(
            &alpha_rt.store,
            &alpha_rt.artifact_cfg,
            &node("alpha"),
            &node("alpha"),
            &art,
            Some(&node("beta")),
            NOW + 5,
        )
        .unwrap(),
        ArtifactStoreOutcome::Duplicate(_)
    ));
    let art_rows: Vec<_> = alpha_rt
        .store
        .lock()
        .unwrap()
        .list_outbox_for_request(&node("alpha"), &req_beta)
        .unwrap()
        .into_iter()
        .filter(|o| o.kind == OutboxKind::Artifact)
        .collect();
    assert_eq!(art_rows.len(), 1);
    assert_eq!(art_rows[0].state, OutboxState::Pending);
    assert_eq!(art_rows[0].attempts, 0);
    assert_eq!(art_rows[0].created_at, NOW + 5);

    // Heal partition: deliver beta's ask first, then the re-enqueued artifact.
    bus.heal(&node("alpha"), &node("beta"));
    raw_db
        .execute(
            "UPDATE outbox SET next_attempt_at = ?1 WHERE kind = 'artifact'",
            rusqlite::params![(NOW + 12) as i64],
        )
        .unwrap();
    clock.store(NOW + 10, Ordering::Relaxed);
    let clk_o = clock.clone();
    let healed_ask = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(healed_ask.delivered, 1);

    clock.store(NOW + 12, Ordering::Relaxed);
    let clk_o = clock.clone();
    let healed_art = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(healed_art.delivered, 1);
    assert!(
        beta_rt
            .store
            .lock()
            .unwrap()
            .get_committed_artifact(&node("alpha"), &req_beta, "retry.bin")
            .unwrap()
            .is_some()
    );

    // Enforce MAX_PENDING_OUTBOX_ROWS capacity limit cleanly.
    let cap_dir = tempfile::tempdir().unwrap();
    let cap_rt = make_runtime(&cap_dir, "cap", make_identity(&ca, "cap", 9));
    {
        let cap_db = Connection::open(cap_dir.path().join("cap/ual-v2.sqlite3")).unwrap();
        for i in 0..MAX_PENDING_OUTBOX_ROWS {
            cap_db
                .execute(
                    "INSERT INTO outbox (
                        kind, target_node, asker_node, request_id, transfer_id, safe_filename,
                        payload_json, state, attempts, next_attempt_at, created_at, updated_at
                    ) VALUES ('ask', 'peer', 'cap', ?1, NULL, NULL, '{}', 'pending', 0, ?2, ?2, ?2)",
                    rusqlite::params![format!("{i:032x}"), NOW as i64],
                )
                .unwrap();
        }
    }
    let overflow_res = cap_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &rid("f0000000000000000000000000000001"),
            transfer_id: [0x99; 16],
            target_node: &node("peer"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "should hit quota",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        });
    assert!(matches!(overflow_res, Err(V2StoreError::QuotaExceeded)));
}

#[test]
fn periodic_stale_artifact_reconciliation_and_issuance_floor_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let db = dir.path().join("ual-v2.sqlite3");
    let floor = dir.path().join("trust-floor.json");
    let art_cfg = ArtifactJournalConfig::new(dir.path().join("artifacts"));
    std::fs::create_dir_all(&art_cfg.root_dir).unwrap();

    // 1. Stale `writing` row and orphan `.bin` file swept by `reconcile_stale_artifacts_periodic`.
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
        let raw_db = Connection::open(&db).unwrap();
        raw_db
            .execute(
                "INSERT INTO artifacts (
                    sender_node, asker_node, request_id, safe_filename, sha256, size_bytes,
                    opaque_name, temp_name, outbound_target_node, state, created_at
                ) VALUES ('alpha', 'alpha', '0123456789abcdef0123456789abcdef', 'stuck.bin',
                          ?1, 10, 'stuck-0001.bin', '.tmp-stuck', NULL, 'writing', ?2)",
                rusqlite::params![[0xAAu8; 32].as_slice(), (NOW - 600) as i64],
            )
            .unwrap();
        std::fs::write(art_cfg.root_dir.join("orphan-deadbeef.bin"), b"garbage").unwrap();
        let rep = reconcile_stale_artifacts_periodic(&mut s, &art_cfg, NOW, 0).unwrap();
        assert_eq!(rep.cleaned_incomplete, 1);
        assert_eq!(rep.removed_orphan_files, 1);
        assert!(!art_cfg.root_dir.join("orphan-deadbeef.bin").exists());
    }

    // 2. Issuance floor digest inclusion during RecoverySyncOnly:
    //    having count >= floor WITHOUT a required previous issuance digest MUST be rejected.
    let iss1 = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("n1"),
        [0x10; 32],
        [0x10; 32],
        serial(10),
        0,
        IssuanceKind::Enroll,
        NOW + 86_400,
        node("alpha"),
        1,
        NOW,
    )
    .unwrap();
    let iss2 = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("n2"),
        [0x20; 32],
        [0x20; 32],
        serial(11),
        0,
        IssuanceKind::Enroll,
        NOW + 86_400,
        node("alpha"),
        1,
        NOW,
    )
    .unwrap();
    let iss3 = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("n3"),
        [0x30; 32],
        [0x30; 32],
        serial(12),
        0,
        IssuanceKind::Enroll,
        NOW + 86_400,
        node("alpha"),
        1,
        NOW,
    )
    .unwrap();

    let rec_dir = tempfile::tempdir().unwrap();
    let rdb = rec_dir.path().join("r.sqlite3");
    let rfloor = rec_dir.path().join("r-floor.json");
    let saved_marker: ExternalFloorMarker;
    {
        let mut s = V2Store::open(
            &rdb,
            &rfloor,
            cluster_id(),
            node("alpha"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        s.insert_issuance(iss1.clone()).unwrap();
        saved_marker = read_floor(&rfloor).unwrap().unwrap();
        assert_eq!(saved_marker.required_issuance_digests_hex.len(), 1);
    }

    // Create a DB containing {iss2, iss3} (count 2 > floor 1, but MISSING iss1!) and pair it with saved_marker.
    let mut forged_store_dir = tempfile::tempdir().unwrap();
    let fdb = forged_store_dir.path().join("f.sqlite3");
    let ffloor = forged_store_dir.path().join("f-floor.json");
    {
        let mut s = V2Store::open(
            &fdb,
            &ffloor,
            cluster_id(),
            node("alpha"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        s.mark_initialized().unwrap();
        s.insert_issuance(iss2.clone()).unwrap();
        s.insert_issuance(iss3.clone()).unwrap();
    }
    write_floor_atomic(&ffloor, &saved_marker).unwrap();

    let recovered = V2Store::open(
        &fdb,
        &ffloor,
        cluster_id(),
        node("alpha"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    assert_eq!(recovered.trust_state(), DaemonTrustState::RecoverySyncOnly);
    // Sync against a peer holding {iss2, iss3} (missing iss1) MUST fail recovery floor inclusion.
    let ev_missing = {
        let pd = tempfile::tempdir().unwrap();
        let mut ps = V2Store::open(
            pd.path().join("p.sqlite3"),
            pd.path().join("p-floor.json"),
            cluster_id(),
            node("peer"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        ps.mark_initialized().unwrap();
        ps.insert_issuance(iss2.clone()).unwrap();
        ps.insert_issuance(iss3.clone()).unwrap();
        ps.insert_issuer_epoch(
            IssuerEpochV2::sign(&ca.keypair, cluster_id(), 1, node("peer"), NOW).unwrap(),
        )
        .unwrap();
        ps.insert_cert_epoch(
            un_agent_link_protocol::state::CertEpochV2::sign(&ca.keypair, cluster_id(), 1, NOW)
                .unwrap(),
        )
        .unwrap();
        let prt = make_runtime(&pd, "peer", make_identity(&ca, "peer", 90));
        *prt.store.lock().unwrap() = ps;
        let rec_rt = make_runtime(&forged_store_dir, "alpha", make_identity(&ca, "alpha", 91));
        *rec_rt.store.lock().unwrap() = recovered;
        let req_env = rec_rt
            .build_state_sync_request(&node("peer"), None, None, NOW)
            .unwrap();
        let (r_h1, i_h1) = {
            let g = rec_rt.store.lock().unwrap();
            (g.revocations().set_hash(), g.issuances().set_hash())
        };
        let req_payload = un_agent_link_protocol::payloads::StateSyncReqV2 {
            rev_after_digest: None,
            rev_max_entries: 64,
            requester_rev_set_hash: r_h1,
            iss_after_digest: None,
            iss_max_entries: 32,
            requester_iss_set_hash: i_h1,
        };
        let reply = match prt.handle_inbound_query(Purpose::StateSync, &req_env.encoded, NOW) {
            InboundAction::ReplyBytes(b) => b,
            InboundAction::SilentDrop => panic!("expected peer reply"),
        };
        let step = rec_rt
            .apply_state_sync_reply(
                &reply,
                &node("peer"),
                &req_payload,
                req_env.envelope.nonce,
                NOW,
            )
            .unwrap();
        let ev = step.verified_sync.expect("expected sync evidence");
        assert!(matches!(
            rec_rt
                .store
                .lock()
                .unwrap()
                .complete_recovery_sync_verified(&ev, NOW),
            Err(V2StoreError::TrustStateViolation(_))
        ));
        // Once iss1 is synced, a fresh verified sync succeeds cleanly.
        rec_rt
            .store
            .lock()
            .unwrap()
            .insert_issuance(iss1.clone())
            .unwrap();
        prt.store.lock().unwrap().insert_issuance(iss1).unwrap();
        let req_env2 = rec_rt
            .build_state_sync_request(&node("peer"), None, None, NOW)
            .unwrap();
        let (r_h2, i_h2) = {
            let g = rec_rt.store.lock().unwrap();
            (g.revocations().set_hash(), g.issuances().set_hash())
        };
        let req_payload2 = un_agent_link_protocol::payloads::StateSyncReqV2 {
            rev_after_digest: None,
            rev_max_entries: 64,
            requester_rev_set_hash: r_h2,
            iss_after_digest: None,
            iss_max_entries: 32,
            requester_iss_set_hash: i_h2,
        };
        let reply2 = match prt.handle_inbound_query(Purpose::StateSync, &req_env2.encoded, NOW) {
            InboundAction::ReplyBytes(b) => b,
            InboundAction::SilentDrop => panic!("expected peer reply 2"),
        };
        let step2 = rec_rt
            .apply_state_sync_reply(
                &reply2,
                &node("peer"),
                &req_payload2,
                req_env2.envelope.nonce,
                NOW,
            )
            .unwrap();
        let ev2 = step2.verified_sync.expect("expected sync evidence 2");
        assert_eq!(
            rec_rt
                .store
                .lock()
                .unwrap()
                .complete_recovery_sync_verified(&ev2, NOW)
                .unwrap(),
            un_agent_link::v2::RecoveryCompletion::Recovered
        );
        assert_eq!(
            rec_rt.store.lock().unwrap().trust_state(),
            DaemonTrustState::Healthy
        );
        ev2
    };
    let _ = ev_missing;
    let _ = &mut forged_store_dir;
}

#[tokio::test(start_paused = true)]
async fn ask_artifact_ordering_retry_until_deadline_and_immutable_reply_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha_rt = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let beta_rt = make_runtime(&dir, "beta", make_identity(&ca, "beta", 2));

    let bus = InMemoryBus::new(cluster_id());
    let alpha_net = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let beta_net = Arc::new(
        bus.register_node(
            node("beta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let clock = Arc::new(AtomicU64::new(NOW));
    let cb = clock.clone();
    let _wb = spawn_in_memory_workers(
        beta_net,
        beta_rt.clone(),
        Arc::new(move || cb.load(Ordering::Relaxed)),
    );

    // 1. Both `ask` and `artifact` due at NOW for the same `(asker_node, request_id)`:
    //    `claim_due_outbox` MUST claim ONLY `ask` until `ask` reaches `delivered`.
    let req_ord = rid("d1000000000000000000000000000001");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req_ord,
            transfer_id: [0x61; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "ordered ask",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    let art_bytes = b"must-wait-for-ask".to_vec();
    let art = ArtifactV2 {
        request_id: req_ord.clone(),
        safe_filename: SafeFilename::parse("ordered.txt").unwrap(),
        sha256: sha256(&art_bytes),
        content: art_bytes,
    };
    assert!(matches!(
        stage_and_commit_artifact_with_outbox_shared(
            &alpha_rt.store,
            &alpha_rt.artifact_cfg,
            &node("alpha"),
            &node("alpha"),
            &art,
            Some(&node("beta")),
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    let claimed = alpha_rt
        .store
        .lock()
        .unwrap()
        .claim_due_outbox(10, NOW)
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].kind, OutboxKind::Ask);
    alpha_rt
        .store
        .lock()
        .unwrap()
        .mark_outbox_delivered(claimed[0].id, claimed[0].attempts, NOW)
        .unwrap();
    let claimed_next = alpha_rt
        .store
        .lock()
        .unwrap()
        .claim_due_outbox(10, NOW)
        .unwrap();
    assert_eq!(claimed_next.len(), 1);
    assert_eq!(claimed_next[0].kind, OutboxKind::Artifact);
    alpha_rt
        .store
        .lock()
        .unwrap()
        .mark_outbox_delivered(claimed_next[0].id, claimed_next[0].attempts, NOW)
        .unwrap();

    // 2. Retry until deadline: 12 consecutive offline attempts within TTL keep `ask` pending
    //    (ignoring low `max_attempts = 2`), and deliver once peer heals before TTL.
    bus.partition(&node("alpha"), &node("beta"));
    let req_ttl = rid("d2000000000000000000000000000002");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req_ttl,
            transfer_id: [0x62; 16],
            target_node: &node("beta"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "survive offline retries",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    let cfg = OutboxWorkerConfig {
        rpc_timeout: Duration::from_secs(2),
        max_attempts: 2,
        base_backoff_secs: 1,
        max_backoff_secs: 1,
        ..OutboxWorkerConfig::default()
    };
    let mut t = NOW;
    for _ in 0..12 {
        clock.store(t, Ordering::Relaxed);
        let clk_o = clock.clone();
        let st = process_due_outbox_once(
            alpha_rt.clone(),
            alpha_net.clone(),
            &cfg,
            Arc::new(move || clk_o.load(Ordering::Relaxed)),
        )
        .await;
        assert_eq!(st.failed, 0);
        assert_eq!(st.retried, 1);
        t += 2;
    }
    let pending_rows = alpha_rt
        .store
        .lock()
        .unwrap()
        .list_outbox_for_request(&node("alpha"), &req_ttl)
        .unwrap();
    assert_eq!(pending_rows.len(), 1);
    assert_eq!(pending_rows[0].state, OutboxState::Pending);
    assert_eq!(pending_rows[0].attempts, 12);

    bus.heal(&node("alpha"), &node("beta"));
    clock.store(t, Ordering::Relaxed);
    let clk_o = clock.clone();
    let healed = process_due_outbox_once(
        alpha_rt.clone(),
        alpha_net.clone(),
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(healed.delivered, 1);
    assert!(
        beta_rt
            .store
            .lock()
            .unwrap()
            .get_consultation(&node("alpha"), &req_ttl)
            .unwrap()
            .is_some()
    );

    // 3. Reply outbox row persists immutable `consultation_expires_at` and is NOT expired
    //    by `prune_expired_records` at `answered_at + 350s` while consultation TTL is still future.
    let reply_now = t + 1;
    let orig_exp = {
        let mut s = beta_rt.store.lock().unwrap();
        let rec = s
            .get_consultation(&node("alpha"), &req_ttl)
            .unwrap()
            .unwrap();
        s.reply_local_consultation(
            &mb("claude"),
            &node("alpha"),
            &req_ttl,
            "durable reply past 300s",
            [0x63; 16],
            reply_now,
        )
        .unwrap();
        let rows = s.list_outbox_for_request(&node("alpha"), &req_ttl).unwrap();
        let r_row = rows.iter().find(|o| o.kind == OutboxKind::Reply).unwrap();
        let pj: serde_json::Value = serde_json::from_str(&r_row.payload_json).unwrap();
        let exp = pj["consultation_expires_at"].as_u64().unwrap();
        assert_eq!(exp, rec.expires_at.max(reply_now + 60));
        exp
    };
    let prune_at = reply_now + 350;
    assert!(prune_at < orig_exp);
    {
        let mut s = beta_rt.store.lock().unwrap();
        let _ = s
            .prune_expired_records(&beta_rt.artifact_cfg, prune_at, 86_400)
            .unwrap();
        let rows = s.list_outbox_for_request(&node("alpha"), &req_ttl).unwrap();
        let r_row = rows.iter().find(|o| o.kind == OutboxKind::Reply).unwrap();
        assert_eq!(r_row.state, OutboxState::Pending);
        let pj: serde_json::Value = serde_json::from_str(&r_row.payload_json).unwrap();
        assert_eq!(pj["consultation_expires_at"].as_u64().unwrap(), orig_exp);
    }
}

#[test]
fn schema_v1_to_v2_migration_and_unknown_version_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("legacy-v1.sqlite3");
    let floor = dir.path().join("legacy-floor.json");
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();

    // Build a genuine Phase 3 v1 schema (no `recovery_required_iss_digests_json`, no `recovery_audit_json`, no `peer_sync_state`).
    let v3_sql = include_str!("../src/v2/v2_schema.sql");
    let v1_no_iss = v3_sql
        .replace("    recovery_required_iss_digests_json TEXT,\n", "")
        .replace(
            "    reload_backoff_json TEXT,\n    recovery_audit_json TEXT\n",
            "    reload_backoff_json TEXT\n",
        );
    let v1_sql = v1_no_iss
        .split("CREATE TABLE peer_sync_state")
        .next()
        .unwrap();

    let empty_revs = un_agent_link_protocol::state::RevocationSet::new();
    let mut iss_set = un_agent_link_protocol::state::IssuanceSet::new();
    let iss1 = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("node-a"),
        [0x11; 32],
        [0x11; 32],
        serial(1),
        0,
        IssuanceKind::Enroll,
        NOW + 86_400,
        node("node-a"),
        1,
        NOW,
    )
    .unwrap();
    let dig1 = iss1.entry_digest().unwrap();
    let cbor1 = iss1.encode().unwrap();
    iss_set
        .insert_verified(iss1.clone(), &ca.keypair.public_bytes(), cluster_id())
        .unwrap();

    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(v1_sql).unwrap();
        conn.pragma_update(None, "application_id", un_agent_link::v2::V2_APPLICATION_ID)
            .unwrap();
        conn.pragma_update(None, "user_version", 1i64).unwrap();
        conn.execute(
            "INSERT INTO daemon_meta (
                singleton, cluster_id, local_node, initialized, trust_state,
                standby_until_promoted, snapshot_generation, floor_generation,
                revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                applied_cert_epoch, recovery_sync_verified, restored_sync_verified
            ) VALUES (1, ?1, 'node-a', 1, 'healthy', 0, 1, 1, 0, 1, ?2, ?3, 0, 0, 0)",
            rusqlite::params![
                cluster_id().0.as_slice(),
                empty_revs.set_hash().as_slice(),
                iss_set.set_hash().as_slice(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO issuances (
                entry_digest, node_name, cert_serial, cert_seq,
                initial_pubkey_sha256, current_pubkey_sha256, not_after, cbor
            ) VALUES (?1, 'node-a', ?2, 0, ?3, ?3, ?4, ?5)",
            rusqlite::params![
                dig1.as_slice(),
                iss1.cert_serial.as_bytes().as_slice(),
                iss1.initial_pubkey_sha256.as_slice(),
                iss1.not_after as i64,
                cbor1,
            ],
        )
        .unwrap();
    }

    // Write matching external floor marker so migrated DB opens Healthy.
    let marker = ExternalFloorMarker::new(
        cluster_id(),
        true,
        1,
        0,
        1,
        empty_revs.set_hash(),
        iss_set.set_hash(),
        None,
        Vec::new(),
        None,
    )
    .with_required_issuance_digests(vec![un_agent_link_protocol::identity::to_lower_hex(&dig1)]);
    write_floor_atomic(&floor, &marker).unwrap();

    // Open triggers transactional v1 -> v2 migration.
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("node-a"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::Healthy);
        assert_eq!(s.issuances().len(), 1);
        s.save_peer_sync_state(&un_agent_link::v2::PeerSyncRecord {
            peer_node: node("peer-b"),
            cycle_id: 7,
            rev_cursor: None,
            iss_cursor: Some(dig1),
            consecutive_failures: 0,
            next_retry_at: 0,
            updated_at: NOW,
        })
        .unwrap();
        assert_eq!(
            s.load_peer_sync_state(&node("peer-b"))
                .unwrap()
                .unwrap()
                .cycle_id,
            7
        );
    }
    let uv: i64 = Connection::open(&db)
        .unwrap()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(uv, un_agent_link::v2::V2_SCHEMA_VERSION);

    // Unknown user_version = 99 MUST be rejected.
    let bad_db = dir.path().join("bad-ver.sqlite3");
    std::fs::copy(&db, &bad_db).unwrap();
    Connection::open(&bad_db)
        .unwrap()
        .pragma_update(None, "user_version", 99i64)
        .unwrap();
    assert!(matches!(
        V2Store::open(
            &bad_db,
            dir.path().join("bad-floor.json"),
            cluster_id(),
            node("node-a"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        ),
        Err(V2StoreError::Incompatible(_))
    ));

    // Tampered v1 schema MUST be rejected.
    let tampered = dir.path().join("tampered-v1.sqlite3");
    {
        let conn = Connection::open(&tampered).unwrap();
        conn.execute_batch(v1_sql).unwrap();
        conn.execute_batch("CREATE TABLE unexpected_junk (id INTEGER PRIMARY KEY) STRICT;")
            .unwrap();
        conn.pragma_update(None, "application_id", un_agent_link::v2::V2_APPLICATION_ID)
            .unwrap();
        conn.pragma_update(None, "user_version", 1i64).unwrap();
    }
    assert!(matches!(
        V2Store::open(
            &tampered,
            dir.path().join("tampered-floor.json"),
            cluster_id(),
            node("node-a"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        ),
        Err(V2StoreError::Incompatible(_))
    ));
}

#[test]
fn pending_issuance_floor_records_post_insert_digests() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("pf.sqlite3");
    let floor = dir.path().join("pf-floor.json");
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();

    let iss1 = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("n1"),
        [0x10; 32],
        [0x10; 32],
        serial(1),
        0,
        IssuanceKind::Enroll,
        NOW + 86_400,
        node("alpha"),
        1,
        NOW,
    )
    .unwrap();
    let iss2 = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("n2"),
        [0x20; 32],
        [0x20; 32],
        serial(2),
        0,
        IssuanceKind::Enroll,
        NOW + 86_400,
        node("alpha"),
        1,
        NOW,
    )
    .unwrap();
    let dig1_hex = un_agent_link_protocol::identity::to_lower_hex(&iss1.entry_digest().unwrap());
    let dig2_hex = un_agent_link_protocol::identity::to_lower_hex(&iss2.entry_digest().unwrap());

    let pre_marker: ExternalFloorMarker;
    let post_hash: [u8; 32];
    let post_gen: u64;
    let rev_hash: [u8; 32];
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
        s.insert_issuance(iss1).unwrap();
        pre_marker = read_floor(&floor).unwrap().unwrap();
        assert_eq!(
            pre_marker.required_issuance_digests_hex,
            vec![dig1_hex.clone()]
        );

        s.insert_issuance(iss2).unwrap();
        let post_marker = read_floor(&floor).unwrap().unwrap();
        assert!(
            post_marker
                .required_issuance_digests_hex
                .contains(&dig1_hex)
        );
        assert!(
            post_marker
                .required_issuance_digests_hex
                .contains(&dig2_hex)
        );
        post_hash = post_marker.issuance_set_hash().unwrap();
        post_gen = post_marker.generation;
        rev_hash = post_marker.revocation_set_hash().unwrap();
    }

    // Simulate crash after DB commit with pending marker carrying post-insert digests.
    let pending = un_agent_link::v2::PendingFloorMarker::new(
        post_gen,
        0,
        2,
        rev_hash,
        post_hash,
        None,
        Vec::new(),
    )
    .with_required_issuance_digests(vec![dig1_hex.clone(), dig2_hex.clone()]);
    let crashed_marker = ExternalFloorMarker::new(
        cluster_id(),
        true,
        pre_marker.generation,
        0,
        1,
        rev_hash,
        pre_marker.issuance_set_hash().unwrap(),
        None,
        Vec::new(),
        Some(pending),
    )
    .with_required_issuance_digests(vec![dig1_hex.clone()]);
    write_floor_atomic(&floor, &crashed_marker).unwrap();

    let reopened = V2Store::open(
        &db,
        &floor,
        cluster_id(),
        node("alpha"),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    assert_eq!(reopened.trust_state(), DaemonTrustState::Healthy);
    let finalized = read_floor(&floor).unwrap().unwrap();
    assert!(finalized.pending.is_none());
    assert!(finalized.required_issuance_digests_hex.contains(&dig1_hex));
    assert!(finalized.required_issuance_digests_hex.contains(&dig2_hex));
}

#[tokio::test]
async fn state_sync_over_16_pages_continuation_backoff_and_healthy_only_bootstrap() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");

    let make_prof = |p: &std::path::Path, name: &str, ser: u8, trust: DaemonTrustState| {
        let id = make_identity(&ca, name, ser);
        let pdir = un_agent_link::v2::V2ProfileDir::new(p);
        std::fs::create_dir_all(pdir.root()).unwrap();
        std::fs::create_dir_all(pdir.artifacts_dir()).unwrap();
        std::fs::write(
            pdir.ca_cert_path(),
            un_agent_link::v2::encode_pem("CERTIFICATE", &ca.cert_der),
        )
        .unwrap();
        std::fs::write(
            pdir.node_cert_path(),
            un_agent_link::v2::encode_pem("CERTIFICATE", &id.leaf_cert_der),
        )
        .unwrap();
        std::fs::write(
            pdir.node_key_path(),
            un_agent_link::v2::encode_pem("PRIVATE KEY", &id.ed25519_key.to_pkcs8_der()),
        )
        .unwrap();
        un_agent_link::v2::save_x25519_keys(&pdir.x25519_path(), &id.active_x25519, None).unwrap();
        let mut s = V2Store::open(
            pdir.db_path(),
            pdir.floor_path(),
            cluster_id(),
            node(name),
            ca.keypair.public_bytes(),
            trust,
        )
        .unwrap();
        let ie = un_agent_link_protocol::state::IssuerEpochV2::sign(
            &ca.keypair,
            cluster_id(),
            1,
            node("alpha"),
            NOW,
        )
        .unwrap();
        let ce =
            un_agent_link_protocol::state::CertEpochV2::sign(&ca.keypair, cluster_id(), 1, NOW)
                .unwrap();
        s.insert_issuer_epoch(ie).unwrap();
        s.insert_cert_epoch(ce).unwrap();
        if trust == DaemonTrustState::Healthy {
            s.mark_initialized().unwrap();
        }
        let cfg = un_agent_link::v2::V2NodeConfig {
            version: un_agent_link::v2::V2_CONFIG_VERSION,
            profile: "default".to_owned(),
            cluster_id_hex: cluster_id().to_hex(),
            node_name: name.to_owned(),
            description: name.to_owned(),
            tags: vec![],
            fixed_mailboxes: vec!["codex".to_owned()],
            listen: vec![],
            connect: vec![],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
            mcp_http_enabled: false,
            mcp_http_bind: "127.0.0.1".to_owned(),
            mcp_http_port: 0,
            mcp_http_sse_enabled: false,
            allowed_export_dir: None,
            is_admin: name == "alpha",
            bootstrap_peers: vec![],
        };
        cfg.save(&pdir.config_path()).unwrap();
        s
    };

    // 1. Seed 520 issuances (17 pages at STATE_SYNC_ISS_PAGE = 32) on alpha (Healthy).
    let mut a_store = make_prof(&alpha_dir, "alpha", 1, DaemonTrustState::Healthy);
    for i in 0..520u32 {
        let mut sb = [0u8; 16];
        sb[12..16].copy_from_slice(&(i + 100).to_be_bytes());
        let ser = CertSerial::from_bytes(sb).unwrap();
        let mut pk = [0u8; 32];
        pk[0..4].copy_from_slice(&i.to_be_bytes());
        let ev = IssuanceEventV2::sign(
            &ca.keypair,
            cluster_id(),
            node(&format!("m{i}")),
            pk,
            pk,
            ser,
            0,
            IssuanceKind::Enroll,
            NOW + 86_400,
            node("alpha"),
            1,
            NOW,
        )
        .unwrap();
        a_store.insert_issuance(ev).unwrap();
    }
    drop(a_store);

    // beta & gamma start in BootstrapSyncRequired; beta knows gamma ONLY first.
    drop(make_prof(
        &beta_dir,
        "beta",
        2,
        DaemonTrustState::BootstrapSyncRequired,
    ));
    drop(make_prof(
        &gamma_dir,
        "gamma",
        3,
        DaemonTrustState::BootstrapSyncRequired,
    ));
    un_agent_link::v2::save_known_peers(
        &un_agent_link::v2::V2ProfileDir::new(&beta_dir).known_peers_path(),
        &[node("gamma")],
    )
    .unwrap();

    let bus = InMemoryBus::new(cluster_id());
    let a_net = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let b_net = Arc::new(
        bus.register_node(
            node("beta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let g_net = Arc::new(
        bus.register_node(
            node("gamma"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let clk = Arc::new(AtomicU64::new(NOW));
    // This test advances individual passes by hand. A periodic pass can otherwise
    // race the measured cursor on slow builders, even with a frozen protocol clock.
    let manual_only = Duration::from_secs(24 * 60 * 60);
    let mk_opts = |c: Arc<AtomicU64>| un_agent_link::v2::V2DaemonOptions {
        info_publish_interval: manual_only,
        sync_interval: manual_only,
        maintenance_interval: manual_only,
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(move || c.load(Ordering::Relaxed)),
        ..un_agent_link::v2::V2DaemonOptions::default()
    };
    let a_d =
        un_agent_link::v2::start_v2_daemon_with_in_memory(&alpha_dir, a_net, mk_opts(clk.clone()))
            .await
            .unwrap();
    let b_d =
        un_agent_link::v2::start_v2_daemon_with_in_memory(&beta_dir, b_net, mk_opts(clk.clone()))
            .await
            .unwrap();
    let g_d =
        un_agent_link::v2::start_v2_daemon_with_in_memory(&gamma_dir, g_net, mk_opts(clk.clone()))
            .await
            .unwrap();

    // 2. Two BootstrapSyncRequired nodes syncing ONLY with each other MUST remain BootstrapSyncRequired.
    b_d.sync_peers_once().await;
    assert_eq!(
        b_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );

    // 3. Partition beta <-> gamma to verify per-peer exponential backoff persistence.
    bus.partition(&node("beta"), &node("gamma"));
    b_d.sync_peers_once().await;
    let bo = b_d
        .runtime()
        .store
        .lock()
        .unwrap()
        .load_peer_sync_state(&node("gamma"))
        .unwrap()
        .unwrap();
    assert!(bo.consecutive_failures >= 1);
    assert!(bo.next_retry_at > NOW);

    // 4. Point beta at alpha (Healthy, 520 issuances = 17 pages):
    //    First sync hits 16-page cap and persists continuation cursor; second sync completes!
    un_agent_link::v2::save_known_peers(
        &un_agent_link::v2::V2ProfileDir::new(&beta_dir).known_peers_path(),
        &[node("alpha")],
    )
    .unwrap();
    b_d.sync_peers_once().await;
    assert_eq!(
        b_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );
    let mid = b_d
        .runtime()
        .store
        .lock()
        .unwrap()
        .load_peer_sync_state(&node("alpha"))
        .unwrap()
        .unwrap();
    assert!(mid.iss_cursor.is_some());
    assert!(b_d.runtime().store.lock().unwrap().issuances().len() >= 512);

    b_d.sync_peers_once().await;
    assert_eq!(
        b_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy
    );
    assert_eq!(b_d.runtime().store.lock().unwrap().issuances().len(), 520);

    a_d.shutdown().await;
    b_d.shutdown().await;
    g_d.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn artifact_direction_symmetry_saved_sessions_key_and_streaming_outbox_refill() {
    let dir = tempfile::tempdir().unwrap();
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let alpha_rt = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 1));
    let fast_rt = make_runtime(&dir, "fast", make_identity(&ca, "fast", 2));
    let slow_rt = make_runtime(&dir, "slow", make_identity(&ca, "slow", 3));

    // 1. Symmetric artifact direction check: outbound row vs inbound request MUST return IdConflict.
    let req_sym = rid("e1000000000000000000000000000001");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &req_sym,
            transfer_id: [0x71; 16],
            target_node: &node("fast"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "sym ask",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    let bytes = b"sym-artifact-bytes".to_vec();
    let art = ArtifactV2 {
        request_id: req_sym.clone(),
        safe_filename: SafeFilename::parse("sym.bin").unwrap(),
        sha256: sha256(&bytes),
        content: bytes,
    };
    assert!(matches!(
        stage_and_commit_artifact_with_outbox_shared(
            &alpha_rt.store,
            &alpha_rt.artifact_cfg,
            &node("alpha"),
            &node("alpha"),
            &art,
            Some(&node("fast")),
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    // Re-calling with inbound direction (`None`) MUST return IdConflict (symmetric check).
    assert!(matches!(
        stage_and_commit_artifact_with_outbox_shared(
            &alpha_rt.store,
            &alpha_rt.artifact_cfg,
            &node("alpha"),
            &node("alpha"),
            &art,
            None,
            NOW + 1,
        )
        .unwrap(),
        ArtifactStoreOutcome::IdConflict
    ));

    // 2. Saved sessions key symmetry: updating `slot_hint` for the same `thread_id` updates in place.
    let mut ss =
        un_agent_link::v2::SavedSessionsStore::open(dir.path().join("saved.json")).unwrap();
    ss.record_banner("default", "codex", Some("h1"), Some("t1"), "first", NOW)
        .unwrap();
    ss.record_banner(
        "default",
        "codex",
        Some("h2"),
        Some("t1"),
        "second",
        NOW + 1,
    )
    .unwrap();
    assert_eq!(ss.entries().len(), 1);
    assert_eq!(ss.entries()[0].banner, "second");
    assert_eq!(ss.entries()[0].slot_hint.as_deref(), Some("h2"));

    // 3. Streaming outbox slot refill: slow/stalled peer occupies 1 of 2 concurrency slots while
    //    3 fast messages drain cleanly through the other slot via streaming refill.
    let bus = InMemoryBus::new(cluster_id());
    let alpha_net = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let fast_net = Arc::new(
        bus.register_node(
            node("fast"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let _slow_net = Arc::new(
        bus.register_node(
            node("slow"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let clock = Arc::new(AtomicU64::new(NOW));
    let cf = clock.clone();
    let _wf = spawn_in_memory_workers(
        fast_net,
        fast_rt.clone(),
        Arc::new(move || cf.load(Ordering::Relaxed)),
    );
    let _ = slow_rt;
    bus.partition(&node("alpha"), &node("slow"));

    let out_dir = tempfile::tempdir().unwrap();
    let out_rt = make_runtime(&out_dir, "alpha2", make_identity(&ca, "alpha", 4));
    let out_bus_node = alpha_net;
    {
        let mut s = out_rt.store.lock().unwrap();
        s.create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &rid("e2000000000000000000000000000001"),
            transfer_id: [0x81; 16],
            target_node: &node("slow"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "to slow",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
        for i in 0..3u8 {
            let r = rid(&format!("e200000000000000000000000000001{i}"));
            s.create_local_ask_with_retry(AskRetryRequest {
                profile: "default",
                agent: "codex",
                retry_key: None,
                request_id: &r,
                transfer_id: [0x82 + i; 16],
                target_node: &node("fast"),
                from_mailbox_id: &mb("codex"),
                to_mailbox_id: &mb("claude"),
                body_utf8: "to fast",
                from_banner: None,
                ttl_secs: 600,
                now_unix: NOW,
            })
            .unwrap();
        }
    }
    let cfg = OutboxWorkerConfig {
        batch_size: 4,
        max_concurrent_deliveries: 2,
        rpc_timeout: Duration::from_secs(2),
        ..OutboxWorkerConfig::default()
    };
    let clk_o = clock.clone();
    let stats = process_due_outbox_once(
        out_rt,
        out_bus_node,
        &cfg,
        Arc::new(move || clk_o.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(stats.claimed, 4);
    assert_eq!(stats.delivered, 3);
    assert_eq!(stats.retried, 1);
    assert_eq!(stats.db_errors, 0);
}

#[tokio::test]
async fn rejected_quota_and_clock_skew_are_terminal_and_failed_ask_cascades_artifact() {
    use std::future::Future;
    use std::pin::Pin;
    use un_agent_link::v2::outbox_worker::V2OutboundTransport;
    use un_agent_link_protocol::envelope::sign_ack;
    use un_agent_link_protocol::{AckStatus, AckSubcode, Purpose};
    use un_agent_link_zenoh::{KeyExprV2, TransportError, WildcardReply};

    struct RejectingTransport {
        ca_der: Vec<u8>,
        responder_cert: Vec<u8>,
        responder_key: Ed25519Keypair,
        responder_node: NodeName,
        subcode: AckSubcode,
        now: u64,
    }

    impl V2OutboundTransport for RejectingTransport {
        fn put_info<'a>(
            &'a self,
            _payload: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn get_unicast<'a>(
            &'a self,
            _key: KeyExprV2,
            payload: Vec<u8>,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a>> {
            let empty_rev = un_agent_link_protocol::state::RevocationSet::new();
            let empty_iss = un_agent_link_protocol::state::IssuanceSet::new();
            let vctx = un_agent_link_protocol::envelope::VerifyEnvelopeContext {
                expected_purpose: Purpose::Deliver,
                expected_cluster: cluster_id(),
                ca_cert_der: &self.ca_der,
                revocations: &empty_rev,
                issuances: &empty_iss,
                local_node: &self.responder_node,
                trust_state: DaemonTrustState::Healthy,
                now_unix: self.now,
            };
            let verified =
                un_agent_link_protocol::envelope::verify_envelope(&payload, &vctx).unwrap();
            let (_, bytes) = sign_ack(
                &verified.meta(),
                &self.responder_node,
                &self.responder_cert,
                &self.responder_key,
                AckStatus::Rejected,
                self.subcode,
                self.now,
                Vec::new(),
            )
            .unwrap();
            Box::pin(async move { Ok(bytes) })
        }

        fn get_wildcard_info<'a>(
            &'a self,
            _payload: Vec<u8>,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<WildcardReply>, TransportError>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let alpha_id = make_identity(&ca, "alpha", 10);
    let beta_id = make_identity(&ca, "beta", 11);
    let alpha_rt = make_runtime(&dir, "alpha", alpha_id);
    let beta_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
        &beta_id.ca_cert_der,
        &beta_id.leaf_cert_der,
        &node("beta"),
        NOW,
    )
    .unwrap();
    alpha_rt
        .store
        .lock()
        .unwrap()
        .issuances_mut()
        .observe_leaf(&beta_leaf);
    alpha_rt.peers.write().unwrap().observe_cert(
        node("beta"),
        beta_id.leaf_cert_der.clone(),
        beta_leaf,
        NOW,
    );

    for (idx, subcode) in [AckSubcode::QuotaExceeded, AckSubcode::ClockSkew]
        .into_iter()
        .enumerate()
    {
        let req_id = rid(&format!("f100000000000000000000000000000{idx}"));
        let art = un_agent_link_protocol::payloads::ArtifactV2 {
            request_id: req_id.clone(),
            safe_filename: un_agent_link_protocol::identity::SafeFilename::parse("doc.txt")
                .unwrap(),
            sha256: un_agent_link_protocol::crypto::sha256(b"payload"),
            content: b"payload".to_vec(),
        };
        {
            let mut s = alpha_rt.store.lock().unwrap();
            s.create_local_ask_with_retry(AskRetryRequest {
                profile: "default",
                agent: "codex",
                retry_key: None,
                request_id: &req_id,
                transfer_id: [0x90 + idx as u8; 16],
                target_node: &node("beta"),
                from_mailbox_id: &mb("codex"),
                to_mailbox_id: &mb("claude"),
                body_utf8: "reject me",
                from_banner: None,
                ttl_secs: 600,
                now_unix: NOW,
            })
            .unwrap();
        }
        assert!(matches!(
            stage_and_commit_artifact_with_outbox_shared(
                &alpha_rt.store,
                &alpha_rt.artifact_cfg,
                &node("alpha"),
                &node("alpha"),
                &art,
                Some(&node("beta")),
                NOW,
            )
            .unwrap(),
            ArtifactStoreOutcome::Committed(_)
        ));
        let rej_t = Arc::new(RejectingTransport {
            ca_der: beta_id.ca_cert_der.clone(),
            responder_cert: beta_id.leaf_cert_der.clone(),
            responder_key: Ed25519Keypair::from_seed(*beta_id.ed25519_key.seed_bytes()),
            responder_node: node("beta"),
            subcode,
            now: NOW,
        });
        let cfg = OutboxWorkerConfig {
            batch_size: 4,
            max_concurrent_deliveries: 2,
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        };
        let stats = process_due_outbox_once(alpha_rt.clone(), rej_t, &cfg, Arc::new(|| NOW)).await;
        assert_eq!(stats.failed, 1, "subcode={subcode:?} must be terminal");
        assert_eq!(stats.retried, 0, "subcode={subcode:?} must NOT retry");
        let rows = alpha_rt
            .store
            .lock()
            .unwrap()
            .list_outbox_for_request(&node("alpha"), &req_id)
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|r| r.state == un_agent_link::v2::OutboxState::Failed),
            "dependent artifact must cascade to Failed when ask fails: {rows:?}"
        );
    }

    // Reverse artifact for an inbound consultation (no local ask outbox row) MUST still be claimable.
    let inbound_rid = rid("f2000000000000000000000000000001");
    {
        let mut allowed = std::collections::BTreeSet::new();
        allowed.insert("codex".to_owned());
        let inbound_ask = un_agent_link_protocol::payloads::DeliverV2 {
            kind: un_agent_link_protocol::payloads::DeliverKind::Ask,
            transfer_id: [0x99; 16],
            request_id: inbound_rid.clone(),
            from_mailbox_id: mb("claude"),
            to_mailbox_id: mb("codex"),
            body_utf8: "inbound ask".to_owned(),
            consultation_expires_at: NOW + 600,
            from_banner: None,
        };
        alpha_rt
            .store
            .lock()
            .unwrap()
            .apply_inbound_deliver(
                &node("beta"),
                &node("alpha"),
                &inbound_ask,
                &allowed,
                NOW,
                NOW,
            )
            .unwrap();
    }
    let rev_art = un_agent_link_protocol::payloads::ArtifactV2 {
        request_id: inbound_rid.clone(),
        safe_filename: un_agent_link_protocol::identity::SafeFilename::parse("reply.txt").unwrap(),
        sha256: un_agent_link_protocol::crypto::sha256(b"reply"),
        content: b"reply".to_vec(),
    };
    assert!(matches!(
        stage_and_commit_artifact_with_outbox_shared(
            &alpha_rt.store,
            &alpha_rt.artifact_cfg,
            &node("beta"),
            &node("beta"),
            &rev_art,
            Some(&node("beta")),
            NOW,
        )
        .unwrap(),
        ArtifactStoreOutcome::Committed(_)
    ));
    let claimed = alpha_rt
        .store
        .lock()
        .unwrap()
        .claim_due_outbox(4, NOW)
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].request_id, inbound_rid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbox_persistent_joinset_does_not_stall_healthy_peer_behind_slow_peer() {
    use std::future::Future;
    use std::pin::Pin;
    use un_agent_link::v2::outbox_worker::{V2OutboundTransport, spawn_outbox_worker};
    use un_agent_link_protocol::envelope::sign_ack;
    use un_agent_link_protocol::{AckStatus, AckSubcode, Purpose};
    use un_agent_link_zenoh::{KeyExprV2, TransportError, WildcardReply};

    struct SlowFastTransport {
        ca_der: Vec<u8>,
        fast_cert: Vec<u8>,
        fast_key: Ed25519Keypair,
        now: u64,
    }

    impl V2OutboundTransport for SlowFastTransport {
        fn put_info<'a>(
            &'a self,
            _payload: Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn get_unicast<'a>(
            &'a self,
            key: KeyExprV2,
            payload: Vec<u8>,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a>> {
            let dest = key.destination_node().map(|n| n.as_str().to_owned());
            if dest.as_deref() == Some("slow") {
                return Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    Err(TransportError::NoResponder)
                });
            }
            let empty_rev = un_agent_link_protocol::state::RevocationSet::new();
            let empty_iss = un_agent_link_protocol::state::IssuanceSet::new();
            let vctx = un_agent_link_protocol::envelope::VerifyEnvelopeContext {
                expected_purpose: Purpose::Deliver,
                expected_cluster: cluster_id(),
                ca_cert_der: &self.ca_der,
                revocations: &empty_rev,
                issuances: &empty_iss,
                local_node: &node("fast"),
                trust_state: DaemonTrustState::Healthy,
                now_unix: self.now,
            };
            let verified =
                un_agent_link_protocol::envelope::verify_envelope(&payload, &vctx).unwrap();
            let (_, bytes) = sign_ack(
                &verified.meta(),
                &node("fast"),
                &self.fast_cert,
                &self.fast_key,
                AckStatus::Ok,
                AckSubcode::None,
                self.now,
                Vec::new(),
            )
            .unwrap();
            Box::pin(async move { Ok(bytes) })
        }

        fn get_wildcard_info<'a>(
            &'a self,
            _payload: Vec<u8>,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<WildcardReply>, TransportError>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let alpha_id = make_identity(&ca, "alpha", 20);
    let slow_id = make_identity(&ca, "slow", 21);
    let fast_id = make_identity(&ca, "fast", 22);
    let alpha_rt = make_runtime(&dir, "alpha", alpha_id);
    for (name, pid) in [("slow", &slow_id), ("fast", &fast_id)] {
        let leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &pid.ca_cert_der,
            &pid.leaf_cert_der,
            &node(name),
            NOW,
        )
        .unwrap();
        alpha_rt
            .store
            .lock()
            .unwrap()
            .issuances_mut()
            .observe_leaf(&leaf);
        alpha_rt.peers.write().unwrap().observe_cert(
            node(name),
            pid.leaf_cert_der.clone(),
            leaf,
            NOW,
        );
    }
    let slow_rid = rid("f3000000000000000000000000000001");
    let fast_rid = rid("f3000000000000000000000000000002");
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &slow_rid,
            transfer_id: [0xA1; 16],
            target_node: &node("slow"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "slow",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();

    let t = Arc::new(SlowFastTransport {
        ca_der: fast_id.ca_cert_der.clone(),
        fast_cert: fast_id.leaf_cert_der.clone(),
        fast_key: Ed25519Keypair::from_seed(*fast_id.ed25519_key.seed_bytes()),
        now: NOW,
    });
    let worker = spawn_outbox_worker(
        alpha_rt.clone(),
        t,
        OutboxWorkerConfig {
            poll_interval: Duration::from_millis(50),
            max_concurrent_deliveries: 2,
            rpc_timeout: Duration::from_secs(4),
            ..OutboxWorkerConfig::default()
        },
        Arc::new(|| NOW),
        None,
    );
    // Let slow occupy 1 slot first.
    worker.notify.notify_one();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Enqueue fast while slow is still blocked for ~3s; fast MUST complete immediately via refill!
    alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: None,
            request_id: &fast_rid,
            transfer_id: [0xA2; 16],
            target_node: &node("fast"),
            from_mailbox_id: &mb("codex"),
            to_mailbox_id: &mb("claude"),
            body_utf8: "fast",
            from_banner: None,
            ttl_secs: 600,
            now_unix: NOW,
        })
        .unwrap();
    let start = tokio::time::Instant::now();
    worker.notify.notify_one();
    let mut delivered = false;
    while start.elapsed() < Duration::from_millis(800) {
        let rows = alpha_rt
            .store
            .lock()
            .unwrap()
            .list_outbox_for_request(&node("alpha"), &fast_rid)
            .unwrap();
        if rows
            .iter()
            .any(|r| r.state == un_agent_link::v2::OutboxState::Delivered)
        {
            delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        delivered,
        "fast peer delivery must NOT wait behind stalled slow peer"
    );
    worker.shutdown(Duration::from_millis(200)).await;
}

#[test]
fn delayed_artifact_after_failed_local_ask_is_rejected_while_reverse_artifact_allowed() {
    use un_agent_link::v2::{AskRetryRequest, stage_and_commit_artifact_with_outbox_shared};
    use un_agent_link_protocol::identity::SafeFilename;
    use un_agent_link_protocol::payloads::ArtifactV2;

    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let alpha_rt = make_runtime(&dir, "alpha", make_identity(&ca, "alpha", 41));
    let beta_rt = make_runtime(&dir, "beta", make_identity(&ca, "beta", 42));

    let local_rid = rid("00000000000000000000000000000f01");
    let target_beta = node("beta");
    let from_mb = mb("codex");
    let to_mb = mb("codex");
    let created = alpha_rt
        .store
        .lock()
        .unwrap()
        .create_local_ask_with_retry(AskRetryRequest {
            profile: "default",
            agent: "codex",
            retry_key: Some("delay-art-key"),
            request_id: &local_rid,
            transfer_id: [0x11; 16],
            target_node: &target_beta,
            from_mailbox_id: &from_mb,
            to_mailbox_id: &to_mb,
            body_utf8: "body",
            from_banner: None,
            ttl_secs: 3_600,
            now_unix: NOW,
        })
        .unwrap();
    assert!(matches!(
        created,
        un_agent_link::v2::RetryOutcome::Created { .. }
    ));
    let claimed = alpha_rt
        .store
        .lock()
        .unwrap()
        .claim_due_outbox(1, NOW)
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let ask_row_id = claimed[0].id;
    let ask_attempts = claimed[0].attempts;
    assert!(
        alpha_rt
            .store
            .lock()
            .unwrap()
            .mark_outbox_failed(ask_row_id, ask_attempts, NOW + 1)
            .unwrap()
    );

    // Delayed local artifact referencing the already-failed ask MUST be rejected.
    let art = ArtifactV2 {
        request_id: local_rid.clone(),
        safe_filename: SafeFilename::parse("late.txt").unwrap(),
        sha256: sha256(b"late"),
        content: b"late".to_vec(),
    };
    let delayed_res = stage_and_commit_artifact_with_outbox_shared(
        &alpha_rt.store,
        &alpha_rt.artifact_cfg,
        &node("alpha"),
        &node("alpha"),
        &art,
        Some(&target_beta),
        NOW + 2,
    );
    assert!(
        matches!(delayed_res, Err(V2StoreError::UnauthorizedOrClosed)),
        "expected UnauthorizedOrClosed, got {delayed_res:?}"
    );
    let after_rows = alpha_rt
        .store
        .lock()
        .unwrap()
        .list_outbox_for_request(&node("alpha"), &local_rid)
        .unwrap();
    assert_eq!(after_rows.len(), 1, "no pending artifact row may linger");

    // Reverse artifact (responder has no local `kind='ask'` row) MUST remain allowed.
    let rev_rid = rid("00000000000000000000000000000f02");
    let deliver_env = un_agent_link_protocol::payloads::DeliverV2 {
        kind: un_agent_link_protocol::payloads::DeliverKind::Ask,
        transfer_id: [0x22; 16],
        request_id: rev_rid.clone(),
        from_mailbox_id: from_mb.clone(),
        to_mailbox_id: to_mb.clone(),
        body_utf8: "body".to_owned(),
        consultation_expires_at: NOW + 3_600,
        from_banner: None,
    };
    let allowed_mbs: std::collections::BTreeSet<String> =
        ["codex".to_owned()].into_iter().collect();
    let _ = beta_rt.store.lock().unwrap().apply_inbound_deliver(
        &node("alpha"),
        &node("beta"),
        &deliver_env,
        &allowed_mbs,
        NOW,
        NOW,
    );
    let rev_art = ArtifactV2 {
        request_id: rev_rid,
        safe_filename: SafeFilename::parse("reply.txt").unwrap(),
        sha256: sha256(b"reply"),
        content: b"reply".to_vec(),
    };
    let rev_res = stage_and_commit_artifact_with_outbox_shared(
        &beta_rt.store,
        &beta_rt.artifact_cfg,
        &node("beta"),
        &node("alpha"),
        &rev_art,
        Some(&node("alpha")),
        NOW + 3,
    );
    assert!(
        rev_res.is_ok(),
        "reverse artifact must remain allowed: {rev_res:?}"
    );
}

#[test]
fn schema_v2_to_v3_migration_and_persistent_recovery_audit() {
    use rusqlite::Connection;
    use un_agent_link_protocol::state::{
        IssuanceEventV2, IssuanceKind, IssuanceSet, RevocationSet,
    };

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("v2.sqlite3");
    let floor = dir.path().join("v2-floor.json");
    let ca = generate_ca(cluster_id(), NOW - 3_600, NOW + 365 * 86_400).unwrap();

    // Build exact v2 schema by stripping recovery_audit_json from v3 schema SQL.
    let v3_sql = include_str!("../src/v2/v2_schema.sql");
    let v2_sql = v3_sql.replace(
        "    reload_backoff_json TEXT,\n    recovery_audit_json TEXT\n",
        "    reload_backoff_json TEXT\n",
    );
    assert_ne!(v2_sql, v3_sql);

    let empty_revs = RevocationSet::new();
    let mut iss_set = IssuanceSet::new();
    let iss1 = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id(),
        node("node-a"),
        [0x21; 32],
        [0x21; 32],
        serial(1),
        0,
        IssuanceKind::Enroll,
        NOW + 86_400,
        node("node-a"),
        1,
        NOW,
    )
    .unwrap();
    let dig1 = iss1.entry_digest().unwrap();
    iss_set
        .insert_verified(iss1.clone(), &ca.keypair.public_bytes(), cluster_id())
        .unwrap();
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(&v2_sql).unwrap();
        conn.pragma_update(None, "application_id", un_agent_link::v2::V2_APPLICATION_ID)
            .unwrap();
        conn.pragma_update(None, "user_version", 2i64).unwrap();
        conn.execute(
            "INSERT INTO daemon_meta (
                singleton, cluster_id, local_node, initialized, trust_state,
                standby_until_promoted, snapshot_generation, floor_generation,
                revocation_floor, issuance_floor, revocation_set_hash, issuance_set_hash,
                applied_cert_epoch, recovery_sync_verified, restored_sync_verified
            ) VALUES (1, ?1, 'node-a', 1, 'recovery_sync_only', 0, 1, 1, 0, 1, ?2, ?3, 0, 0, 0)",
            rusqlite::params![
                cluster_id().0.as_slice(),
                empty_revs.set_hash().as_slice(),
                iss_set.set_hash().as_slice(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO issuances (
                entry_digest, node_name, cert_serial, cert_seq,
                initial_pubkey_sha256, current_pubkey_sha256, not_after, cbor
            ) VALUES (?1, 'node-a', ?2, 0, ?3, ?3, ?4, ?5)",
            rusqlite::params![
                dig1.as_slice(),
                iss1.cert_serial.as_bytes().as_slice(),
                iss1.initial_pubkey_sha256.as_slice(),
                iss1.not_after as i64,
                iss1.encode().unwrap(),
            ],
        )
        .unwrap();
    }
    let marker = ExternalFloorMarker::new(
        cluster_id(),
        true,
        1,
        0,
        1,
        empty_revs.set_hash(),
        iss_set.set_hash(),
        None,
        Vec::new(),
        None,
    )
    .with_required_issuance_digests(vec![un_agent_link_protocol::identity::to_lower_hex(&dig1)]);
    write_floor_atomic(&floor, &marker).unwrap();

    // Opening migrates v2 -> v3 and preserves recovery_sync_only.
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("node-a"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::RecoverySyncOnly);
        s.override_recovery_single_peer(NOW + 10).unwrap();
        assert_eq!(s.trust_state(), DaemonTrustState::Healthy);
        assert!(s.floorless_recovery_warning().is_some());
        let audit = s.recovery_audit().unwrap();
        assert_eq!(audit.mode, "single_peer_override");
        assert!(!audit.acknowledged);
    }
    let uv: i64 = Connection::open(&db)
        .unwrap()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(uv, un_agent_link::v2::V2_SCHEMA_VERSION);

    // Reopen across restart: warning MUST persist until acknowledged!
    {
        let mut s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("node-a"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert!(
            s.floorless_recovery_warning().is_some(),
            "recovery audit warning must persist across restart"
        );
        s.acknowledge_recovery_audit().unwrap();
        assert!(s.floorless_recovery_warning().is_none());
        assert!(s.recovery_audit().unwrap().acknowledged);
    }
    // After acknowledge + restart, warning stays cleared.
    {
        let s = V2Store::open(
            &db,
            &floor,
            cluster_id(),
            node("node-a"),
            ca.keypair.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        assert!(s.floorless_recovery_warning().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn paused_delivery_clock_still_times_out_an_unanswered_rpc() {
    use un_agent_link_zenoh::{KeyExprV2, TransportError};

    let bus = InMemoryBus::new(cluster_id());
    let register = |name| {
        bus.register_node(
            node(name),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap()
    };
    let sender = register("alpha");
    // Keep the queue open without a worker to distinguish timeout from NoResponder.
    let _receiver = register("beta");
    let key = KeyExprV2::deliver(cluster_id(), node("beta"));
    let budget = Duration::from_secs(2);
    let start = tokio::time::Instant::now();
    let result = sender.get_unicast(&key, vec![1], budget).await;
    assert!(matches!(result, Err(TransportError::RpcTimeout)));
    assert!(start.elapsed() >= budget);
    assert_eq!(sender.outbound_metrics().rpc_timeouts, 1);
}
