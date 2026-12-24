//! Socket-free unit and integration tests for `un-agent-link-zenoh` using `InMemoryBackend`.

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
    InFlightByteBudget, InMemoryBus, InboundItem, InboundQueuesConfig, IpcProbeResult, KeyExprV2,
    ManualClock, OutboundScheduler, OutboundSchedulerConfig, PostAuthSenderConfig,
    PostAuthSenderLimiter, PreAuthPeerLimiter, PreAuthRateLimitConfig, QueueKind, QueueLimits,
    RediscoveryReason, ReloadBackoffState, ReloadStrategy, TlsCredentials, TransportError,
    TransportPeerId, classify_active_issuer_reply, decide_artifact_transport,
};

const NOW: u64 = 1_800_000_000;

struct TestNode {
    name: NodeName,
    ed: Ed25519Keypair,
    enc: X25519Secret,
    cert_der: Vec<u8>,
}

struct TestCluster {
    id: ClusterId,
    ca_der: Vec<u8>,
    ca_key: Ed25519Keypair,
}

impl TestCluster {
    fn new() -> Self {
        let id = ClusterId(random_bytes::<16>().unwrap());
        let ca = generate_ca(id, NOW - 60, NOW + 86_400 * 365).unwrap();
        Self {
            id,
            ca_der: ca.cert_der,
            ca_key: ca.keypair,
        }
    }

    fn issue_node(&self, name: &str) -> TestNode {
        let ed = Ed25519Keypair::generate().unwrap();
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
        TestNode {
            name: node_name,
            ed,
            enc,
            cert_der,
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

    // Oversize payload rejected before enqueueing.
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

    // Byte budget triggers QueueFull even below item cap.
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

    // Saturating deliver does not affect control.
    bus.inject_raw_publication(
        node.name(),
        &raw_key,
        TransportPeerId("peer-1".into()),
        vec![3u8; 10],
    )
    .unwrap();
    assert_eq!(node.queue_metrics().control.current_depth, 1);

    // Advance clock and check queue wait metrics.
    clock.advance_ms(45);
    let item = node.try_recv_deliver().unwrap();
    assert_eq!(item.queue_wait_ms, 45);
    assert_eq!(node.queue_metrics().deliver.last_queue_wait_ms, 45);
    assert_eq!(node.queue_metrics().deliver.max_queue_wait_ms, 45);

    // Closing queue produces QueueClosed distinct from QueueFull.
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
fn admin_and_sync_mutual_reservation_prevents_starvation() {
    let clock = Arc::new(ManualClock::new(0));
    let cfg = InboundQueuesConfig {
        admin_and_sync: AdminSyncQueueLimits {
            max_items: 4,
            max_bytes: 400,
            reserved_sync_items: 1,
            reserved_sync_bytes: 100,
            reserved_renew_items: 1,
            reserved_renew_bytes: 100,
        },
        ..InboundQueuesConfig::default()
    };
    let cid = ClusterId([0x22; 16]);
    let bus = InMemoryBus::with_clock(cid, clock);
    let alpha = NodeName::parse("alpha").unwrap();
    let node = bus
        .register_node(
            alpha.clone(),
            false,
            &cfg,
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap();

    let renew_key = KeyExprV2::ca_renew(cid, alpha.clone()).to_key_string();
    let sync_key = KeyExprV2::state_sync(cid, alpha).to_key_string();

    // Flood CaRenew until its non-reserved budget (3 items) is full.
    for i in 0..3 {
        bus.inject_raw_publication(
            node.name(),
            &renew_key,
            TransportPeerId("p1".into()),
            vec![i; 50],
        )
        .unwrap();
    }
    let err = bus
        .inject_raw_publication(
            node.name(),
            &renew_key,
            TransportPeerId("p1".into()),
            vec![9; 50],
        )
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::QueueFull {
            queue: QueueKind::AdminAndSync
        }
    ));

    // Reserved StateSync slot must still accept.
    bus.inject_raw_publication(
        node.name(),
        &sync_key,
        TransportPeerId("p1".into()),
        vec![7; 50],
    )
    .unwrap();

    // Round-robin fairness yields StateSync first, then CaRenew items.
    let first = node.try_recv_admin_and_sync().unwrap();
    assert_eq!(first.purpose, Purpose::StateSync);
    let second = node.try_recv_admin_and_sync().unwrap();
    assert_eq!(second.purpose, Purpose::CaRenew);
    while node.try_recv_admin_and_sync().is_some() {}

    // Reverse direction: flood StateSync, verify CaRenew reservation still works.
    for i in 0..3 {
        bus.inject_raw_publication(
            node.name(),
            &sync_key,
            TransportPeerId("p1".into()),
            vec![i; 50],
        )
        .unwrap();
    }
    let err = bus
        .inject_raw_publication(
            node.name(),
            &sync_key,
            TransportPeerId("p1".into()),
            vec![9; 50],
        )
        .unwrap_err();
    assert!(matches!(err, TransportError::QueueFull { .. }));
    bus.inject_raw_publication(
        node.name(),
        &renew_key,
        TransportPeerId("p1".into()),
        vec![8; 50],
    )
    .unwrap();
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
    // Independent peer is unaffected.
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

    // Overloaded ACK rate limit.
    assert!(post.allow_overloaded_ack(&sender));
    assert!(!post.allow_overloaded_ack(&sender));
    clock.advance_ms(1_000);
    assert!(post.allow_overloaded_ack(&sender));

    // In-flight byte budget RAII.
    let budget = InFlightByteBudget::new(100).unwrap();
    let bp = budget.try_acquire(70).unwrap();
    assert_eq!(budget.used_bytes(), 70);
    assert!(budget.try_acquire(40).is_none());
    drop(bp);
    assert_eq!(budget.used_bytes(), 0);
    assert!(budget.try_acquire(100).is_some());
}

#[tokio::test]
async fn outbound_per_dest_concurrency_and_timeout_separation() {
    let sched = Arc::new(
        OutboundScheduler::new(OutboundSchedulerConfig {
            max_in_flight_per_dest: 2,
            max_global_in_flight: 4,
            queue_wait_timeout: Duration::from_millis(80),
            default_rpc_timeout: Duration::from_millis(120),
            max_tracked_destinations: 16,
        })
        .unwrap(),
    );
    let peer_a = NodeName::parse("alpha").unwrap();
    let peer_b = NodeName::parse("beta").unwrap();

    // Saturate peer B's 2 slots with stalled calls.
    let s1 = Arc::clone(&sched);
    let b1 = peer_b.clone();
    let h1 = tokio::spawn(async move {
        s1.execute(&b1, None, Some(Duration::from_millis(200)), || async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok::<_, TransportError>("b1")
        })
        .await
    });
    let s2 = Arc::clone(&sched);
    let b2 = peer_b.clone();
    let h2 = tokio::spawn(async move {
        s2.execute(&b2, None, Some(Duration::from_millis(200)), || async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok::<_, TransportError>("b2")
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Healthy peer A still completes quickly.
    let res_a = sched
        .execute(&peer_a, None, Some(Duration::from_millis(100)), || async {
            Ok::<_, TransportError>("a-ok")
        })
        .await
        .unwrap();
    assert_eq!(res_a, "a-ok");

    // 3rd call to peer B hits QueueWaitTimeout (not RpcTimeout).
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

    let _ = h1.await.unwrap();
    let _ = h2.await.unwrap();

    // Dispatched slow call hits RpcTimeout.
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
}

#[tokio::test]
async fn in_memory_protocol_v2_roundtrip_and_faults() {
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

    // Broadcast info put.
    let info_bytes = build_info_envelope(&cluster, &alpha_keys);
    alpha.put_info(info_bytes).await.unwrap();
    let item = beta.recv_control().await.unwrap();
    assert!(matches!(item.item, InboundItem::Publication(_)));

    // Pre-build fault-injection info envelopes before moving alpha_keys into server task.
    let fault_info_drop = build_info_envelope(&cluster, &alpha_keys);
    let fault_info_spoof = build_info_envelope(&cluster, &alpha_keys);
    let env1 = build_info_envelope(&cluster, &alpha_keys);
    let env2 = build_info_envelope(&cluster, &alpha_keys);

    // HPKE-encrypted deliver with SignedAckV2.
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
        let queued = alpha.recv_deliver().await.unwrap();
        let InboundItem::Query(q) = queued.item else {
            panic!("expected query");
        };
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
        let decision = receive_envelope(&q.payload, &ctx, &mut replay, Some(&hpke_keys));
        let ReceiveDecision::Accepted { opened, permit } = decision else {
            panic!("expected accepted envelope");
        };
        let meta = VerifiedEnvelopeMeta {
            purpose: opened.envelope.purpose,
            cluster_id: opened.envelope.cluster_id,
            sender_node: opened.envelope.sender_node.clone(),
            nonce: opened.envelope.nonce,
            request_hash: opened.request_hash,
            issued_at: opened.envelope.issued_at,
        };
        let PayloadV2::Deliver(d) = opened.payload else {
            panic!("expected deliver payload");
        };
        assert_eq!(d.body_utf8, "hello v2");
        assert_eq!(d.request_id, req_id);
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
        q.reply.send(ack_bytes).unwrap();
        // Verify duplicate check works via ReplayCache.
        let dup_dec = receive_envelope(&q.payload, &ctx, &mut replay, Some(&hpke_keys));
        assert!(matches!(dup_dec, ReceiveDecision::Cached(_, _)));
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

    // Fault injection: Drop + SpoofKey (v1 key rejected).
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

    // Fault injection: Reorder releases batch in reverse order.
    bus.set_faults(FaultPlan::new(vec![FaultAction::Reorder {
        purpose: Purpose::Info,
        batch_size: 2,
    }]));
    alpha.put_info(env1.clone()).await.unwrap();
    assert!(beta.try_recv_control().is_none());
    alpha.put_info(env2.clone()).await.unwrap();
    let r1 = beta.try_recv_control().unwrap();
    let r2 = beta.try_recv_control().unwrap();
    let InboundItem::Publication(p1) = r1.item else {
        panic!();
    };
    let InboundItem::Publication(p2) = r2.item else {
        panic!();
    };
    assert_eq!(p1.payload, env2);
    assert_eq!(p2.payload, env1);
}

#[tokio::test]
async fn active_issuer_failover_and_standalone_and_reload_policies() {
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

    // Outbound-only node cannot become active issuer.
    assert!(matches!(
        client_node.set_active_issuer(true),
        Err(TransportError::InvalidConfig(_))
    ));

    // When admin is not active issuer, renew returns NoResponder -> rediscovery.
    let renew_key = KeyExprV2::ca_renew(cid, admin.clone());
    let err = client_node
        .get_unicast(&renew_key, vec![1u8; 8], Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::NoResponder));
    assert!(err.should_rediscover_active_issuer());

    // Classify NotActiveIssuer and Timeout -> RediscoveryRequired.
    let cluster = TestCluster::new();
    let admin_keys = cluster.issue_node("issuer-1");
    let client_keys = cluster.issue_node("client-1");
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
        Vec::new(),
    )
    .unwrap();
    let classified = classify_active_issuer_reply(Ok(not_active)).unwrap_err();
    assert!(matches!(
        classified,
        TransportError::RediscoveryRequired {
            reason: RediscoveryReason::NotActiveIssuer
        }
    ));
    let timeout_cls = classify_active_issuer_reply(Err(TransportError::RpcTimeout)).unwrap_err();
    assert!(matches!(
        timeout_cls,
        TransportError::RediscoveryRequired {
            reason: RediscoveryReason::Timeout
        }
    ));

    // Active issuer accepts renew query.
    admin_node.set_active_issuer(true).unwrap();
    let server = tokio::spawn(async move {
        let q = admin_node.recv_admin_and_sync().await.unwrap();
        assert_eq!(q.purpose, Purpose::CaRenew);
        let InboundItem::Query(req) = q.item else {
            panic!();
        };
        req.reply.send(vec![42u8; 8]).unwrap();
    });
    let reply = client_node
        .get_unicast(&renew_key, vec![1u8; 8], Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(reply, vec![42u8; 8]);
    server.await.unwrap();

    // Standalone artifact send policy (§3.3).
    assert_eq!(
        decide_artifact_transport(&IpcProbeResult::DaemonAvailable, false, None).unwrap(),
        ArtifactSendRoute::DelegateIpc
    );
    assert!(matches!(
        decide_artifact_transport(
            &IpcProbeResult::IpcError("boom".into()),
            true,
            Some("tls/127.0.0.1:9999")
        ),
        Err(TransportError::StandaloneNotPermitted(_))
    ));
    assert!(matches!(
        decide_artifact_transport(&IpcProbeResult::DaemonAbsent, true, None),
        Err(TransportError::StandaloneNotPermitted(_))
    ));
    assert_eq!(
        decide_artifact_transport(
            &IpcProbeResult::DaemonAbsent,
            true,
            Some("tls/127.0.0.1:9999")
        )
        .unwrap(),
        ArtifactSendRoute::StandaloneOutboundOnly
    );

    // ConnectionMode reload strategies & TLS redaction.
    assert_eq!(
        ConnectionMode::Auto {
            multicast_address: None,
            multicast_interface: None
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
    let dbg = format!("{creds:?}");
    assert!(!dbg.contains("super-secret-key"));
    assert!(dbg.contains("[REDACTED]"));

    // Reload backoff state.
    let old_fp = sha256(b"old-cert");
    let new_fp = sha256(b"new-cert");
    let mut backoff = ReloadBackoffState::new(old_fp, 1_000, 10_000);
    assert!(!backoff.has_credential_mismatch());
    backoff.set_persisted_cert_sha256(new_fp);
    assert!(backoff.has_credential_mismatch());
    assert!(backoff.should_attempt_reload(0));
    backoff.record_failure(100);
    assert!(!backoff.should_attempt_reload(500));
    assert!(backoff.should_attempt_reload(1_100));
    backoff.record_failure(1_100);
    assert!(!backoff.should_attempt_reload(2_500));
    assert!(backoff.should_attempt_reload(3_100));
    backoff.record_success(new_fp);
    assert!(!backoff.has_credential_mismatch());
    assert_eq!(backoff.consecutive_failures(), 0);
}
