//! Socket-free unit and integration tests for `un-agent-link-zenoh` using `InMemoryBackend`.

use base64::Engine;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedRecipient, generate_ca, issue_leaf_cert,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes, sha256};
use un_agent_link_protocol::envelope::{
    CachedOutcome, EnvelopeTarget, PayloadV2, RecipientHpkeKeys, ReplayCache, SealEnvelopeParams,
    SentRequestContext, VerifyEnvelopeContext, receive_envelope, seal_envelope, sign_ack,
    verify_ack,
};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, RequestId, pubkey_sha256, to_lower_hex,
};
use un_agent_link_protocol::payloads::{DeliverKind, DeliverV2, InfoMessageV2, InfoSnapshotV2};
use un_agent_link_protocol::state::{DaemonTrustState, IssuanceSet, RevocationSet};
use un_agent_link_protocol::{
    AckStatus, AckSubcode, Purpose, ReceiveDecision, VerifiedEnvelopeMeta,
};
use un_agent_link_zenoh::{
    AdminSyncQueueLimits, ArtifactSendRoute, ConnectionMode, FaultAction, FaultPlan,
    InFlightByteBudget, InMemoryBus, InboundItem, InboundQueue, InboundQueuesConfig,
    IpcProbeResult, KeyExprV2, ManualClock, OutboundScheduler, OutboundSchedulerConfig,
    PostAuthSenderConfig, PostAuthSenderLimiter, PreAuthPeerLimiter, PreAuthRateLimitConfig,
    QueueKind, QueueLimits, RediscoveryReason, ReloadBackoffState, ReloadStrategy, TlsCredentials,
    TransportConfig, TransportError, TransportPeerId, classify_active_issuer_reply,
    decide_artifact_transport, validate_tls_endpoint,
};

const NOW: u64 = 1_800_000_000;

fn der_to_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

fn ed25519_pkcs8_pem(seed: [u8; 32]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed);
    der_to_pem("PRIVATE KEY", &der)
}

struct TestNode {
    name: NodeName,
    ed: Ed25519Keypair,
    enc: X25519Secret,
    cert_der: Vec<u8>,
    tls: TlsCredentials,
}

struct TestCluster {
    id: ClusterId,
    ca_der: Vec<u8>,
    ca_pem: Vec<u8>,
    ca_key: Ed25519Keypair,
}

impl TestCluster {
    fn new() -> Self {
        let id = ClusterId(random_bytes::<16>().unwrap());
        let ca = generate_ca(id, NOW - 60, NOW + 86_400 * 365).unwrap();
        Self {
            id,
            ca_der: ca.cert_der,
            ca_pem: ca.cert_pem.into_bytes(),
            ca_key: ca.keypair,
        }
    }

    fn issue_node(&self, name: &str) -> TestNode {
        let seed = random_bytes::<32>().unwrap();
        let ed = Ed25519Keypair::from_seed(seed);
        let enc = X25519Secret::generate().unwrap();
        let mut sb = random_bytes::<16>().unwrap();
        sb[0] &= 0x7F;
        if sb.iter().all(|b| *b == 0) {
            sb[15] = 1;
        }
        let serial = CertSerial::from_bytes(sb).unwrap();
        let node_name = NodeName::parse(name).unwrap();
        let ext = LeafExtV2 {
            enc_x25519_pub: enc.public_bytes(),
            cert_seq: 1,
            initial_pubkey_sha256: pubkey_sha256(&ed.public_bytes()),
        };
        let cert_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &self.ca_der,
            ca_key: &self.ca_key,
            node_name: &node_name,
            leaf_ed25519_pub: &ed.public_bytes(),
            ext: &ext,
            serial,
            not_before_unix: NOW - 60,
            not_after_unix: NOW + 86_400 * 30,
        })
        .unwrap();
        let tls = TlsCredentials::new(
            self.ca_pem.clone(),
            der_to_pem("CERTIFICATE", &cert_der),
            ed25519_pkcs8_pem(seed),
        );
        TestNode {
            name: node_name,
            ed,
            enc,
            cert_der,
            tls,
        }
    }
}

fn make_request_id() -> RequestId {
    RequestId::parse(&to_lower_hex(&random_bytes::<16>().unwrap())).unwrap()
}

fn build_deliver_envelope(
    cluster: &TestCluster,
    sender: &TestNode,
    recipient: &TestNode,
    text: &str,
) -> (RequestId, Vec<u8>, SentRequestContext) {
    let rev = RevocationSet::new();
    let iss = IssuanceSet::new();
    let verified_rcpt = VerifiedRecipient::select(
        &cluster.ca_der,
        &recipient.cert_der,
        &recipient.name,
        &rev,
        &iss,
        NOW,
    )
    .unwrap();
    let req_id = make_request_id();
    let payload = PayloadV2::Deliver(DeliverV2 {
        kind: DeliverKind::Ask,
        transfer_id: random_bytes::<16>().unwrap(),
        request_id: req_id.clone(),
        from_mailbox_id: MailboxId::parse("agent").unwrap(),
        to_mailbox_id: MailboxId::parse("peer").unwrap(),
        body_utf8: text.into(),
        consultation_expires_at: NOW + 1_800,
        from_banner: Some("Alpha".into()),
    });
    let sealed = seal_envelope(SealEnvelopeParams {
        cluster_id: cluster.id,
        sender_node: &sender.name,
        sender_cert_der: &sender.cert_der,
        sender_key: &sender.ed,
        target: EnvelopeTarget::Encrypted(&verified_rcpt),
        allow_artifact_compression: false,
        issued_at: NOW,
        ttl_secs: 600,
        nonce: None,
        payload: &payload,
    })
    .unwrap();
    (req_id, sealed.encoded, sealed.request_context.unwrap())
}

fn build_info_envelope(cluster: &TestCluster, sender: &TestNode) -> Vec<u8> {
    let rev = RevocationSet::new();
    let iss = IssuanceSet::new();
    let snap = InfoSnapshotV2 {
        durable_requests: false,
        standby: vec![],
        snapshot_generation: 1,
        snapshot_seq: 1,
        snapshot_expires_at: NOW + 120,
        node_description: "synthetic".into(),
        tags: vec!["test".into()],
        fixed_mailboxes: vec![],
        active_sessions: vec![],
        revocation_entry_count: 0,
        revocation_set_hash: rev.set_hash(),
        issuance_event_count: 0,
        issuance_set_hash: iss.set_hash(),
        issuer_epoch: None,
        cert_epoch: None,
        in_reply_to: None,
    };
    let payload = PayloadV2::Info(Box::new(InfoMessageV2::Snapshot(Box::new(snap))));
    seal_envelope(SealEnvelopeParams {
        cluster_id: cluster.id,
        sender_node: &sender.name,
        sender_cert_der: &sender.cert_der,
        sender_key: &sender.ed,
        target: EnvelopeTarget::Broadcast,
        allow_artifact_compression: false,
        issued_at: NOW,
        ttl_secs: 120,
        nonce: None,
        payload: &payload,
    })
    .unwrap()
    .encoded
}

#[test]
fn key_expression_validation_and_v1_isolation() {
    let cid = ClusterId([0x0f; 16]);
    let cid_hex = cid.to_hex();
    let alpha = NodeName::parse("alpha-1").unwrap();
    let admin = NodeName::parse("ops").unwrap();

    let keys = [
        KeyExprV2::info(cid, alpha.clone()),
        KeyExprV2::info_wildcard(cid),
        KeyExprV2::deliver(cid, alpha.clone()),
        KeyExprV2::progress(cid, alpha.clone()),
        KeyExprV2::artifact(cid, alpha.clone()),
        KeyExprV2::ca_renew(cid, admin.clone()),
        KeyExprV2::state_sync(cid, alpha.clone()),
        KeyExprV2::ca_renew_commit(cid, admin),
    ];
    for key in keys {
        let raw = key.to_key_string();
        assert!(raw.starts_with(&format!("ual/v2/c/{cid_hex}/")));
        let parsed = KeyExprV2::parse(&raw).unwrap();
        assert_eq!(parsed, key);
    }

    assert_eq!(
        KeyExprV2::cluster_acl_prefix(&cid),
        format!("ual/v2/c/{cid_hex}/**")
    );

    let invalid = [
        format!("ual/c/{cid_hex}/node/alpha-1/info"),
        format!("ual/v2/c/{}/node/alpha-1/info", cid_hex.to_uppercase()),
        format!("ual/v2/c/{cid_hex}/node/Alpha/info"),
        format!("ual/v2/c/{cid_hex}/node/alpha_1/info"),
        format!("ual/v2/c/{cid_hex}/node/alpha.1/info"),
        format!("ual/v2/c/{cid_hex}/node/../info"),
        format!("ual/v2/c/{cid_hex}/node/**/info"),
        format!("ual/v2/c/{cid_hex}/node/*/deliver"),
        format!("ual/v2/c/{cid_hex}/ca/*/renew"),
        format!("ual/v2/c/{cid_hex}/node/alpha-1/info/extra"),
        "ual/v2/c/short/node/alpha-1/info".to_owned(),
    ];
    for bad in invalid {
        assert!(
            matches!(KeyExprV2::parse(&bad), Err(TransportError::InvalidKey(_))),
            "expected InvalidKey for {bad}"
        );
    }
}

#[test]
fn strict_endpoint_and_credential_validation() {
    // Valid endpoints.
    assert_eq!(validate_tls_endpoint("tls/127.0.0.1:0", true).unwrap(), 0);
    assert_eq!(
        validate_tls_endpoint("tls/127.0.0.1:7447", false).unwrap(),
        7447
    );
    assert_eq!(
        validate_tls_endpoint("tls/peer-1.example:7447", false).unwrap(),
        7447
    );

    // Parameter overrides, IPv6 bracketed literals, numeric-tail hosts, and invalid forms MUST be rejected.
    let bad = [
        ("tls/0.0.0.0:7447#enable_mtls=false", true),
        ("tls/127.0.0.1:7447?foo=bar", false),
        ("tls/127.0.0.1:0", false),
        ("tls/[::1]:7447", false),
        ("tls/256.1.1.1:7447", false),
        ("tls/1:7447", false),
        ("tcp/127.0.0.1:7447", true),
        ("tls/user@127.0.0.1:7447", false),
        ("tls/127.0.0.1:007447", false),
        ("tls/127.0.0.1:7447/extra", false),
        ("tls/-bad:7447", false),
    ];
    for (ep, allow_zero) in bad {
        assert!(
            validate_tls_endpoint(ep, allow_zero).is_err(),
            "expected error for {ep}"
        );
    }

    // Credential validation & CRLF-stable DER fingerprint.
    let cluster = TestCluster::new();
    let other_cluster = TestCluster::new();
    let alpha = cluster.issue_node("alpha");
    let beta = cluster.issue_node("beta");

    assert!(alpha.tls.validate_for_node(&alpha.name, NOW).is_ok());
    // Wrong expected node CN.
    assert!(alpha.tls.validate_for_node(&beta.name, NOW).is_err());
    // Expired certificate.
    assert!(
        alpha
            .tls
            .validate_for_node(&alpha.name, NOW + 86_400 * 60)
            .is_err()
    );
    // Mismatched private key.
    let bad_key = TlsCredentials::new(
        alpha.tls.ca_pem.to_vec(),
        alpha.tls.cert_pem.to_vec(),
        beta.tls.key_pem.to_vec(),
    );
    assert!(bad_key.validate_for_node(&alpha.name, NOW).is_err());
    // Wrong CA.
    let bad_ca = TlsCredentials::new(
        other_cluster.ca_pem.clone(),
        alpha.tls.cert_pem.to_vec(),
        alpha.tls.key_pem.to_vec(),
    );
    assert!(bad_ca.validate_for_node(&alpha.name, NOW).is_err());

    // CRLF vs LF produces the exact same DER fingerprint.
    let crlf_cert = String::from_utf8(alpha.tls.cert_pem.to_vec())
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    let crlf_creds = TlsCredentials::new(
        alpha.tls.ca_pem.to_vec(),
        crlf_cert,
        alpha.tls.key_pem.to_vec(),
    );
    assert_eq!(
        alpha.tls.cert_fingerprint_sha256(),
        crlf_creds.cert_fingerprint_sha256()
    );

    // effective_allowed_peers excludes local node and revoked peers.
    let gamma = NodeName::parse("gamma").unwrap();
    let cfg = TransportConfig {
        cluster_id: cluster.id,
        local_node: alpha.name.clone(),
        mode: ConnectionMode::default(),
        tls: alpha.tls.clone(),
        allowed_peers: BTreeSet::from([alpha.name.clone(), beta.name.clone(), gamma.clone()]),
        revoked_peers: BTreeSet::from([beta.name.clone()]),
        queues: InboundQueuesConfig::default(),
        pre_auth_limiter: PreAuthRateLimitConfig::default(),
        outbound: OutboundSchedulerConfig::default(),
    };
    assert_eq!(cfg.effective_allowed_peers(), BTreeSet::from([gamma]));
}

#[test]
fn pre_enqueue_size_limit_and_queue_metrics() {
    let clock = Arc::new(ManualClock::new(1_000));
    let cfg = InboundQueuesConfig {
        deliver: QueueLimits {
            max_items: 4,
            max_bytes: 200,
        },
        ..InboundQueuesConfig::default()
    };
    let bus = InMemoryBus::with_clock(ClusterId([0x11; 16]), clock.clone());
    let node = bus
        .register_node(
            NodeName::parse("alpha").unwrap(),
            false,
            &cfg,
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap();

    let oversize = vec![0u8; Purpose::Info.max_encoded_envelope_bytes() + 1];
    let raw_key =
        KeyExprV2::info(bus.cluster_id(), NodeName::parse("beta").unwrap()).to_key_string();
    let err = bus
        .inject_raw_publication(
            node.name(),
            &raw_key,
            TransportPeerId("peer-1".into()),
            oversize,
        )
        .unwrap_err();
    assert!(matches!(err, TransportError::SizeLimit { .. }));
    assert_eq!(node.queue_metrics().control.dropped_oversize, 1);
    assert_eq!(node.queue_metrics().control.current_depth, 0);

    let deliver_key =
        KeyExprV2::deliver(bus.cluster_id(), NodeName::parse("alpha").unwrap()).to_key_string();
    bus.inject_raw_publication(
        node.name(),
        &deliver_key,
        TransportPeerId("peer-1".into()),
        vec![1u8; 150],
    )
    .unwrap();
    let err = bus
        .inject_raw_publication(
            node.name(),
            &deliver_key,
            TransportPeerId("peer-1".into()),
            vec![2u8; 60],
        )
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QueueFull {
            queue: QueueKind::Deliver
        }
    ));
    assert_eq!(node.queue_metrics().deliver.dropped_full, 1);

    bus.inject_raw_publication(
        node.name(),
        &raw_key,
        TransportPeerId("peer-1".into()),
        vec![3u8; 10],
    )
    .unwrap();
    assert_eq!(node.queue_metrics().control.current_depth, 1);

    clock.advance_ms(45);
    let item = node.try_recv_deliver().unwrap();
    assert_eq!(item.queue_wait_ms, 45);
    assert_eq!(node.queue_metrics().deliver.last_queue_wait_ms, 45);
    assert_eq!(node.queue_metrics().deliver.max_queue_wait_ms, 45);

    node.close();
    let err = bus
        .inject_raw_publication(
            node.name(),
            &deliver_key,
            TransportPeerId("peer-1".into()),
            vec![4u8; 10],
        )
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QueueClosed {
            queue: QueueKind::Deliver
        }
    ));
    assert_eq!(node.queue_metrics().deliver.dropped_closed, 1);
}

#[test]
fn admin_and_sync_byte_and_item_reservation_and_commit_priority() {
    let clock = Arc::new(ManualClock::new(0));
    let cid = ClusterId([0x22; 16]);
    let alpha = NodeName::parse("alpha").unwrap();
    let renew_key = KeyExprV2::ca_renew(cid, alpha.clone()).to_key_string();
    let commit_key = KeyExprV2::ca_renew_commit(cid, alpha.clone()).to_key_string();
    let sync_key = KeyExprV2::state_sync(cid, alpha.clone()).to_key_string();

    // Zero reservations must fail validation.
    let zero_cfg = AdminSyncQueueLimits {
        max_items: 4,
        max_bytes: 400,
        reserved_sync_items: 0,
        reserved_sync_bytes: 100,
        reserved_renew_items: 1,
        reserved_renew_bytes: 100,
    };
    assert!(zero_cfg.validate().is_err());

    // Byte-bound reservation test: ample item slots (10), tight byte budget (300 B).
    let byte_cfg = InboundQueuesConfig {
        admin_and_sync: AdminSyncQueueLimits {
            max_items: 10,
            max_bytes: 300,
            reserved_sync_items: 1,
            reserved_sync_bytes: 100,
            reserved_renew_items: 1,
            reserved_renew_bytes: 100,
        },
        ..InboundQueuesConfig::default()
    };
    let bus = InMemoryBus::with_clock(cid, clock);
    let node = bus
        .register_node(
            alpha,
            false,
            &byte_cfg,
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap();

    // Renew consumes 200 B across 2 items (leaving exactly 100 B reserved for sync).
    bus.inject_raw_publication(
        node.name(),
        &renew_key,
        TransportPeerId("p1".into()),
        vec![1; 100],
    )
    .unwrap();
    bus.inject_raw_publication(
        node.name(),
        &renew_key,
        TransportPeerId("p1".into()),
        vec![2; 100],
    )
    .unwrap();
    // 1 byte over renew's non-reserved byte share fails even with 8 item slots free.
    assert!(matches!(
        bus.inject_raw_publication(
            node.name(),
            &renew_key,
            TransportPeerId("p1".into()),
            vec![3; 1],
        ),
        Err(TransportError::QueueFull {
            queue: QueueKind::AdminAndSync
        })
    ));
    // Reserved 100 B for StateSync still succeeds.
    bus.inject_raw_publication(
        node.name(),
        &sync_key,
        TransportPeerId("p1".into()),
        vec![7; 100],
    )
    .unwrap();

    // Drain, then verify CaRenewCommit dequeues ahead of CaRenew inside the renew lane.
    while node.try_recv_admin_and_sync().is_some() {}
    bus.inject_raw_publication(
        node.name(),
        &renew_key,
        TransportPeerId("p1".into()),
        vec![1; 50],
    )
    .unwrap();
    bus.inject_raw_publication(
        node.name(),
        &commit_key,
        TransportPeerId("p1".into()),
        vec![2; 50],
    )
    .unwrap();
    bus.inject_raw_publication(
        node.name(),
        &sync_key,
        TransportPeerId("p1".into()),
        vec![3; 50],
    )
    .unwrap();
    bus.inject_raw_publication(
        node.name(),
        &sync_key,
        TransportPeerId("p1".into()),
        vec![4; 50],
    )
    .unwrap();
    // After the earlier StateSync dequeue, alternation starts with the renew turn:
    // Commit (prioritized over Renew) -> Sync -> Renew -> Sync.
    assert_eq!(
        node.try_recv_admin_and_sync().unwrap().purpose,
        Purpose::CaRenewCommit
    );
    assert_eq!(
        node.try_recv_admin_and_sync().unwrap().purpose,
        Purpose::StateSync
    );
    assert_eq!(
        node.try_recv_admin_and_sync().unwrap().purpose,
        Purpose::CaRenew
    );
    assert_eq!(
        node.try_recv_admin_and_sync().unwrap().purpose,
        Purpose::StateSync
    );
}

#[tokio::test]
async fn multi_consumer_queue_no_lost_wakeup() {
    let clock = Arc::new(ManualClock::new(0));
    let q = Arc::new(InboundQueue::new(
        QueueKind::Deliver,
        QueueLimits {
            max_items: 64,
            max_bytes: 64 * 1024,
        },
        clock,
    ));
    let mut handles = Vec::new();
    let ready = Arc::new(tokio::sync::Barrier::new(5));
    let received_tx = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    for worker_id in 0..4usize {
        let qc = Arc::clone(&q);
        let r = Arc::clone(&ready);
        let seen = Arc::clone(&received_tx);
        handles.push(tokio::spawn(async move {
            r.wait().await;
            let mut count = 0usize;
            while let Some(item) = qc.recv().await {
                seen.lock().await.push((worker_id, item.item));
                count += 1;
            }
            count
        }));
    }
    ready.wait().await;
    tokio::task::yield_now().await;
    for i in 0..40u8 {
        q.try_enqueue(Purpose::Deliver, 1, i).unwrap();
    }
    // Wait until ALL 40 items are drained BEFORE closing the queue, proving
    // wakeups happen without relying on `close()`'s notify_waiters().
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if received_tx.lock().await.len() == 40 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < drain_deadline,
            "multi-consumer queue lost wakeup before close"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    q.close();
    let mut total = 0usize;
    for h in handles {
        total += tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(total, 40);
}

#[test]
fn two_stage_fairness_and_raii_permits() {
    let clock = Arc::new(ManualClock::new(100));
    let pre = PreAuthPeerLimiter::new(
        PreAuthRateLimitConfig {
            tokens_per_sec: 1,
            burst: 2,
            max_tracked_peers: 2,
        },
        clock.clone(),
    )
    .unwrap();
    let p1 = TransportPeerId("peer-1".into());
    let p2 = TransportPeerId("peer-2".into());
    assert!(pre.allow(&p1));
    assert!(pre.allow(&p1));
    assert!(!pre.allow(&p1));
    assert!(pre.allow(&p2));
    clock.advance_ms(1_000);
    assert!(pre.allow(&p1));

    let post = PostAuthSenderLimiter::new(
        PostAuthSenderConfig {
            max_concurrent_per_sender: 1,
            overloaded_ack_per_sec: 1,
            overloaded_ack_burst: 1,
            max_tracked_senders: 4,
        },
        clock.clone(),
    )
    .unwrap();
    let sender = NodeName::parse("sender").unwrap();
    let permit = post.try_acquire_sender(&sender).unwrap();
    assert_eq!(post.in_flight_for(&sender), 1);
    assert!(post.try_acquire_sender(&sender).is_none());
    drop(permit);
    assert_eq!(post.in_flight_for(&sender), 0);
    assert!(post.try_acquire_sender(&sender).is_some());

    assert!(post.allow_overloaded_ack(&sender));
    assert!(!post.allow_overloaded_ack(&sender));
    clock.advance_ms(1_000);
    assert!(post.allow_overloaded_ack(&sender));

    let budget = InFlightByteBudget::new(100).unwrap();
    let bp = budget.try_acquire(70).unwrap();
    assert_eq!(budget.used_bytes(), 70);
    assert!(budget.try_acquire(40).is_none());
    drop(bp);
    assert_eq!(budget.used_bytes(), 0);
    assert!(budget.try_acquire(100).is_some());
}

#[tokio::test(start_paused = true)]
async fn outbound_per_dest_concurrency_and_capacity_paused_time() {
    let sched = Arc::new(
        OutboundScheduler::new(OutboundSchedulerConfig {
            max_in_flight_per_dest: 2,
            max_global_in_flight: 4,
            queue_wait_timeout: Duration::from_millis(80),
            default_rpc_timeout: Duration::from_millis(120),
            max_tracked_destinations: 2,
        })
        .unwrap(),
    );
    let peer_a = NodeName::parse("alpha").unwrap();
    let peer_b = NodeName::parse("beta").unwrap();
    let peer_c = NodeName::parse("gamma").unwrap();

    let started = Arc::new(tokio::sync::Barrier::new(3));
    let s1 = Arc::clone(&sched);
    let b1 = peer_b.clone();
    let st1 = Arc::clone(&started);
    let h1 = tokio::spawn(async move {
        s1.execute(&b1, None, Some(Duration::from_millis(300)), || async move {
            st1.wait().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok::<_, TransportError>("b1")
        })
        .await
    });
    let s2 = Arc::clone(&sched);
    let b2 = peer_b.clone();
    let st2 = Arc::clone(&started);
    let h2 = tokio::spawn(async move {
        s2.execute(&b2, None, Some(Duration::from_millis(300)), || async move {
            st2.wait().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok::<_, TransportError>("b2")
        })
        .await
    });
    started.wait().await;

    // Healthy peer A fills the 2nd tracked destination and completes immediately.
    let res_a = sched
        .execute(&peer_a, None, Some(Duration::from_millis(100)), || async {
            Ok::<_, TransportError>("a-ok")
        })
        .await
        .unwrap();
    assert_eq!(res_a, "a-ok");

    // 3rd call to peer B hits QueueWaitTimeout deterministically.
    let err_wait = sched
        .execute(
            &peer_b,
            Some(Duration::from_millis(40)),
            Some(Duration::from_millis(500)),
            || async { Ok::<_, TransportError>("never") },
        )
        .await
        .unwrap_err();
    assert!(matches!(err_wait, TransportError::QueueWaitTimeout));

    // Peer A is idle (strong_count == 1), so peer C can evict A safely.
    let res_c = sched
        .execute(&peer_c, None, Some(Duration::from_millis(100)), || async {
            Ok::<_, TransportError>("c-ok")
        })
        .await
        .unwrap();
    assert_eq!(res_c, "c-ok");

    let _ = h1.await.unwrap();
    let _ = h2.await.unwrap();

    // Dispatched slow call hits RpcTimeout and increments failed (not succeeded).
    let err_rpc = sched
        .execute(
            &peer_a,
            Some(Duration::from_millis(100)),
            Some(Duration::from_millis(30)),
            || async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok::<_, TransportError>("late")
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err_rpc, TransportError::RpcTimeout));
    let m = sched.metrics();
    assert_eq!(m.succeeded, 4);
    assert_eq!(m.rpc_timeouts, 1);
    assert_eq!(m.queue_wait_timeouts, 1);
}

#[tokio::test]
async fn in_memory_protocol_v2_roundtrip_duplicate_query_and_faults() {
    let cluster = TestCluster::new();
    let alpha_keys = cluster.issue_node("alpha");
    let beta_keys = cluster.issue_node("beta");

    let bus = InMemoryBus::new(cluster.id);
    let alpha = bus
        .register_node(
            alpha_keys.name.clone(),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap();
    let beta = bus
        .register_node(
            beta_keys.name.clone(),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap();

    let info_bytes = build_info_envelope(&cluster, &alpha_keys);
    alpha.put_info(info_bytes).await.unwrap();
    let item = beta.recv_control().await.unwrap();
    assert!(matches!(item.item, InboundItem::Publication(_)));

    let fault_info_drop = build_info_envelope(&cluster, &alpha_keys);
    let fault_info_spoof = build_info_envelope(&cluster, &alpha_keys);
    let env1 = build_info_envelope(&cluster, &alpha_keys);
    let env2 = build_info_envelope(&cluster, &alpha_keys);

    // Duplicate + Reorder compose together AND replying to the first copy succeeds.
    bus.set_faults(FaultPlan::new(vec![
        FaultAction::Duplicate {
            purpose: Some(Purpose::Deliver),
            copies: 2,
        },
        FaultAction::Reorder {
            purpose: Purpose::Deliver,
            batch_size: 2,
        },
    ]));
    let (req_id, env_bytes, sent_ctx) =
        build_deliver_envelope(&cluster, &beta_keys, &alpha_keys, "hello v2");
    let deliver_key = KeyExprV2::deliver(cluster.id, alpha_keys.name.clone());
    let ca_der = cluster.ca_der.clone();
    let alpha_ed = alpha_keys.ed;
    let alpha_enc = alpha_keys.enc;
    let alpha_name = alpha_keys.name.clone();
    let alpha_cert = alpha_keys.cert_der.clone();
    let cluster_id = cluster.id;

    let server = tokio::spawn(async move {
        let rev = RevocationSet::new();
        let iss = IssuanceSet::new();
        let mut replay = ReplayCache::new(64);
        let ctx = VerifyEnvelopeContext {
            expected_purpose: Purpose::Deliver,
            expected_cluster: cluster_id,
            local_node: &alpha_name,
            ca_cert_der: &ca_der,
            revocations: &rev,
            issuances: &iss,
            trust_state: DaemonTrustState::Healthy,
            now_unix: NOW,
        };
        let hpke_keys = RecipientHpkeKeys {
            active: &alpha_enc,
            previous: None,
        };
        // First query (duplicate copy with dummy reply receiver).
        let q1 = alpha.recv_deliver().await.unwrap();
        let InboundItem::Query(first_q) = q1.item else {
            panic!("duplicate query MUST remain InboundItem::Query");
        };
        let ReceiveDecision::Accepted { opened, permit } =
            receive_envelope(&first_q.payload, &ctx, &mut replay, Some(&hpke_keys))
        else {
            panic!("expected accepted");
        };
        let PayloadV2::Deliver(d) = opened.payload else {
            panic!();
        };
        assert_eq!(d.body_utf8, "hello v2");
        assert_eq!(d.request_id, req_id);
        let meta = VerifiedEnvelopeMeta {
            purpose: opened.envelope.purpose,
            cluster_id: opened.envelope.cluster_id,
            sender_node: opened.envelope.sender_node.clone(),
            nonce: opened.envelope.nonce,
            request_hash: opened.request_hash,
            issued_at: opened.envelope.issued_at,
        };
        // First copy succeeds in replying via the shared first-winner ReplyHandle.
        let (ack, ack_bytes) = sign_ack(
            &meta,
            &alpha_name,
            &alpha_cert,
            &alpha_ed,
            AckStatus::Ok,
            AckSubcode::None,
            NOW,
            Vec::new(),
        )
        .unwrap();
        replay.finish(
            permit,
            CachedOutcome {
                status: ack.status,
                subcode: ack.subcode,
                detail_cbor: ack.detail_cbor,
            },
        );
        first_q.reply.send(ack_bytes).unwrap();

        // Second copy hits ReplayCache::Cached; second reply returns Err("reply already sent").
        let q2 = alpha.recv_deliver().await.unwrap();
        let InboundItem::Query(second_q) = q2.item else {
            panic!("expected second query");
        };
        let ReceiveDecision::Cached(cached_meta, outcome) =
            receive_envelope(&second_q.payload, &ctx, &mut replay, Some(&hpke_keys))
        else {
            panic!("expected cached replay");
        };
        let (_ack2, ack2_bytes) = sign_ack(
            &cached_meta,
            &alpha_name,
            &alpha_cert,
            &alpha_ed,
            outcome.status,
            outcome.subcode,
            NOW,
            outcome.detail_cbor,
        )
        .unwrap();
        assert!(second_q.reply.send(ack2_bytes).is_err());
        alpha
    });

    let ack_raw = beta
        .get_unicast(&deliver_key, env_bytes, Duration::from_secs(2))
        .await
        .unwrap();
    let ack = verify_ack(
        &ack_raw,
        &sent_ctx,
        &cluster.ca_der,
        &RevocationSet::new(),
        NOW,
    )
    .unwrap();
    assert_eq!(ack.status, AckStatus::Ok);
    let alpha = server.await.unwrap();

    // Drop + SpoofKey + Reorder + flush_reorder_buffers.
    bus.set_faults(FaultPlan::new(vec![FaultAction::Drop {
        purpose: Some(Purpose::Info),
    }]));
    alpha.put_info(fault_info_drop).await.unwrap();
    assert!(beta.try_recv_control().is_none());

    bus.set_faults(FaultPlan::new(vec![FaultAction::SpoofKey {
        purpose: Some(Purpose::Info),
        raw_key: format!("ual/c/{}/node/spoof/info", cluster.id.to_hex()),
    }]));
    alpha.put_info(fault_info_spoof).await.unwrap();
    assert!(beta.try_recv_control().is_none());

    bus.set_faults(FaultPlan::new(vec![FaultAction::Reorder {
        purpose: Purpose::Info,
        batch_size: 3,
    }]));
    alpha.put_info(env1.clone()).await.unwrap();
    alpha.put_info(env2.clone()).await.unwrap();
    assert!(beta.try_recv_control().is_none());
    bus.flush_reorder_buffers();
    let InboundItem::Publication(p1) = beta.try_recv_control().unwrap().item else {
        panic!();
    };
    let InboundItem::Publication(p2) = beta.try_recv_control().unwrap().item else {
        panic!();
    };
    assert_eq!(p1.payload, env2);
    assert_eq!(p2.payload, env1);
}

#[tokio::test]
async fn active_issuer_ack_preservation_and_reload_backoff_snapshot() {
    let cid = ClusterId([0x33; 16]);
    let bus = InMemoryBus::new(cid);
    let admin = NodeName::parse("issuer-1").unwrap();
    let client = NodeName::parse("client-1").unwrap();
    let admin_node = bus
        .register_node(
            admin.clone(),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap();
    let client_node = bus
        .register_node(
            client,
            true,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap();

    assert!(matches!(
        client_node.set_active_issuer(true),
        Err(TransportError::InvalidConfig(_))
    ));

    let renew_key = KeyExprV2::ca_renew(cid, admin.clone());
    let err = client_node
        .get_unicast(&renew_key, vec![1u8; 8], Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::NoResponder));
    // Raw NoResponder / RpcTimeout do NOT return true from should_rediscover_active_issuer();
    // callers must classify renewal errors with classify_active_issuer_reply(purpose, ...).
    assert!(!err.should_rediscover_active_issuer());
    assert!(
        classify_active_issuer_reply(Purpose::CaRenew, Err(err))
            .unwrap_err()
            .should_rediscover_active_issuer()
    );

    // Preserve detail_cbor in NotActiveIssuer classification.
    let cluster = TestCluster::new();
    let admin_keys = cluster.issue_node("issuer-1");
    let client_keys = cluster.issue_node("client-1");
    let detail = vec![0xA1, 0x01, 0x09];
    let fake_meta = VerifiedEnvelopeMeta {
        purpose: Purpose::CaRenew,
        cluster_id: cluster.id,
        sender_node: client_keys.name.clone(),
        nonce: [0xaa; 16],
        request_hash: [0xbb; 32],
        issued_at: NOW,
    };
    let (not_active, _) = sign_ack(
        &fake_meta,
        &admin_keys.name,
        &admin_keys.cert_der,
        &admin_keys.ed,
        AckStatus::Rejected,
        AckSubcode::NotActiveIssuer,
        NOW,
        detail.clone(),
    )
    .unwrap();
    let classified = classify_active_issuer_reply(Purpose::CaRenew, Ok(not_active)).unwrap_err();
    assert_eq!(
        classified.not_active_issuer_ack().unwrap().detail_cbor,
        detail
    );
    // Non-renewal purpose timeout does NOT get reclassified as RediscoveryRequired.
    let deliver_timeout =
        classify_active_issuer_reply(Purpose::Deliver, Err(TransportError::RpcTimeout))
            .unwrap_err();
    assert!(matches!(deliver_timeout, TransportError::RpcTimeout));
    // Renewal timeout DOES trigger RediscoveryRequired.
    let renew_timeout =
        classify_active_issuer_reply(Purpose::CaRenew, Err(TransportError::RpcTimeout))
            .unwrap_err();
    assert!(matches!(
        renew_timeout,
        TransportError::RediscoveryRequired {
            reason: RediscoveryReason::Timeout
        }
    ));

    // Unregistering closes queues cleanly.
    bus.unregister_node(&admin);
    assert!(admin_node.recv_admin_and_sync().await.is_none());

    // Standalone artifact policy rejects port 0 and IPC errors.
    assert_eq!(
        decide_artifact_transport(&IpcProbeResult::DaemonAvailable, false, None).unwrap(),
        ArtifactSendRoute::DelegateIpc
    );
    assert!(
        decide_artifact_transport(
            &IpcProbeResult::IpcError("boom".into()),
            true,
            Some("tls/127.0.0.1:9999")
        )
        .is_err()
    );
    assert!(
        decide_artifact_transport(&IpcProbeResult::DaemonAbsent, true, Some("tls/127.0.0.1:0"))
            .is_err()
    );
    assert_eq!(
        decide_artifact_transport(
            &IpcProbeResult::DaemonAbsent,
            true,
            Some("tls/127.0.0.1:9999")
        )
        .unwrap(),
        ArtifactSendRoute::StandaloneOutboundOnly
    );

    // ReloadStrategy & TLS redaction.
    assert_eq!(
        ConnectionMode::ExplicitListen {
            listen: vec!["tls/127.0.0.1:0".into()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        }
        .reload_strategy(),
        ReloadStrategy::DualSessionSwap
    );
    assert_eq!(
        ConnectionMode::ExplicitListen {
            listen: vec!["tls/127.0.0.1:7447".into()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        }
        .reload_strategy(),
        ReloadStrategy::StopThenRebind
    );
    let creds = TlsCredentials::new(
        b"ca".to_vec(),
        b"cert".to_vec(),
        b"super-secret-key".to_vec(),
    );
    assert!(!format!("{creds:?}").contains("super-secret-key"));

    // ReloadBackoffState snapshot + record_success does NOT overwrite persisted_cert_sha256.
    let fp_v1 = sha256(b"cert-v1");
    let fp_v2 = sha256(b"cert-v2");
    let fp_v3 = sha256(b"cert-v3");
    let mut backoff = ReloadBackoffState::new(fp_v1, 1_000, 10_000);
    backoff.set_persisted_cert_sha256(fp_v2);
    backoff.record_failure(100);
    let snap = backoff.snapshot();
    let mut restored = ReloadBackoffState::from_snapshot(snap);
    assert_eq!(restored.next_retry_at_ms(), Some(1_100));
    // Simulate concurrent persistence of v3 while v2 reload finishes.
    restored.set_persisted_cert_sha256(fp_v3);
    restored.record_success(fp_v2);
    assert!(restored.has_credential_mismatch());
    assert_eq!(restored.active_cert_sha256(), Some(fp_v2));
    assert_eq!(restored.persisted_cert_sha256(), fp_v3);
    // Once v3 activates, mismatch clears and failure count resets.
    restored.record_success(fp_v3);
    assert!(!restored.has_credential_mismatch());
    assert_eq!(restored.consecutive_failures(), 0);
    // ACL-only change triggers config mismatch even when cert matches.
    let new_acl = sha256(b"acl-v2");
    restored.set_persisted_acl_sha256(new_acl);
    assert!(!restored.has_credential_mismatch());
    assert!(restored.has_acl_mismatch());
    assert!(restored.has_config_mismatch());
    restored.record_success_with_acl(fp_v3, new_acl);
    assert!(!restored.has_config_mismatch());
    // Restart snapshot clears active fingerprints and clamps retry deadline.
    restored.record_failure(10_000);
    let restarted = ReloadBackoffState::from_snapshot_for_restart(restored.snapshot(), 500);
    assert_eq!(restarted.active_cert_sha256(), None);
    assert_eq!(restarted.active_acl_sha256(), None);
    assert_eq!(restarted.next_retry_at_ms(), Some(10_500));
    // mark_inactive triggers mismatch again.
    restored.mark_inactive();
    assert!(restored.has_credential_mismatch());
    assert_eq!(restored.active_cert_sha256(), None);
}
