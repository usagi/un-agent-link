//! Real loopback mTLS integration and negative security tests for `TransportController`
//! (`feature = "zenoh-transport"`).

#![cfg(feature = "zenoh-transport")]

use base64::Engine;
use std::collections::BTreeSet;
use std::net::TcpListener;
use std::time::Duration;
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedRecipient, generate_ca, issue_leaf_cert,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes};
use un_agent_link_protocol::envelope::{
    CachedOutcome, EnvelopeTarget, PayloadV2, RecipientHpkeKeys, ReplayCache, SealEnvelopeParams,
    VerifyEnvelopeContext, receive_envelope, seal_envelope, sign_ack, verify_ack,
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
    ConnectionMode, DrainOutcome, DualReloadSession, InboundItem, InboundQueuesConfig, KeyExprV2,
    OutboundSchedulerConfig, PreAuthRateLimitConfig, ReloadBackoffState, TlsCredentials,
    TransportConfig, TransportController, TransportError, reload_stop_then_rebind,
};

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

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

struct LoopbackNode {
    name: NodeName,
    ed: Ed25519Keypair,
    enc: X25519Secret,
    cert_der: Vec<u8>,
    tls: TlsCredentials,
}

struct LoopbackCluster {
    id: ClusterId,
    ca_der: Vec<u8>,
    ca_pem: Vec<u8>,
    ca_key: Ed25519Keypair,
    now: u64,
}

impl LoopbackCluster {
    fn new_with_id(id: ClusterId) -> Self {
        let now = now_unix();
        let ca = generate_ca(id, now - 60, now + 86_400 * 365).unwrap();
        Self {
            id,
            ca_der: ca.cert_der,
            ca_pem: ca.cert_pem.into_bytes(),
            ca_key: ca.keypair,
            now,
        }
    }

    fn new() -> Self {
        Self::new_with_id(ClusterId(random_bytes::<16>().unwrap()))
    }

    fn issue_node(&self, name: &str, cert_seq: u64) -> LoopbackNode {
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
            cert_seq,
            initial_pubkey_sha256: pubkey_sha256(&ed.public_bytes()),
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
        let tls = TlsCredentials::new(
            self.ca_pem.clone(),
            der_to_pem("CERTIFICATE", &cert_der),
            ed25519_pkcs8_pem(seed),
        );
        LoopbackNode {
            name: node_name,
            ed,
            enc,
            cert_der,
            tls,
        }
    }

    fn transport_cfg(
        &self,
        node: &LoopbackNode,
        mode: ConnectionMode,
        allowed_peers: BTreeSet<NodeName>,
        revoked_peers: BTreeSet<NodeName>,
    ) -> TransportConfig {
        TransportConfig {
            cluster_id: self.id,
            local_node: node.name.clone(),
            mode,
            tls: node.tls.clone(),
            allowed_peers,
            revoked_peers,
            queues: InboundQueuesConfig::default(),
            pre_auth_limiter: PreAuthRateLimitConfig::default(),
            outbound: OutboundSchedulerConfig::default(),
        }
    }
}

fn info_query_envelope(cluster: &LoopbackCluster, node: &LoopbackNode) -> ([u8; 16], Vec<u8>) {
    let payload = PayloadV2::Info(Box::new(InfoMessageV2::Query));
    let sealed = seal_envelope(SealEnvelopeParams {
        cluster_id: cluster.id,
        sender_node: &node.name,
        sender_cert_der: &node.cert_der,
        sender_key: &node.ed,
        target: EnvelopeTarget::Broadcast,
        allow_artifact_compression: false,
        issued_at: cluster.now,
        ttl_secs: 120,
        nonce: None,
        payload: &payload,
    })
    .unwrap();
    (sealed.envelope.nonce, sealed.encoded)
}

fn info_snapshot_envelope(
    cluster: &LoopbackCluster,
    node: &LoopbackNode,
    in_reply_to: Option<[u8; 16]>,
) -> Vec<u8> {
    let rev = RevocationSet::new();
    let iss = IssuanceSet::new();
    let snap = InfoSnapshotV2 {
        snapshot_generation: 1,
        snapshot_seq: 1,
        snapshot_expires_at: cluster.now + 120,
        node_description: "loopback".into(),
        tags: vec!["loopback".into()],
        fixed_mailboxes: vec![],
        active_sessions: vec![],
        revocation_entry_count: 0,
        revocation_set_hash: rev.set_hash(),
        issuance_event_count: 0,
        issuance_set_hash: iss.set_hash(),
        issuer_epoch: None,
        cert_epoch: None,
        in_reply_to,
    };
    let payload = PayloadV2::Info(Box::new(InfoMessageV2::Snapshot(Box::new(snap))));
    seal_envelope(SealEnvelopeParams {
        cluster_id: cluster.id,
        sender_node: &node.name,
        sender_cert_der: &node.cert_der,
        sender_key: &node.ed,
        target: EnvelopeTarget::Broadcast,
        allow_artifact_compression: false,
        issued_at: cluster.now,
        ttl_secs: 120,
        nonce: None,
        payload: &payload,
    })
    .unwrap()
    .encoded
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_messaging_conformant_wildcard_and_outbound_only() {
    let cluster = LoopbackCluster::new();
    let alpha_keys = cluster.issue_node("alpha", 1);
    let beta_keys = cluster.issue_node("beta", 1);
    let gamma_keys = cluster.issue_node("gamma", 1);
    let all_peers = BTreeSet::from([
        alpha_keys.name.clone(),
        beta_keys.name.clone(),
        gamma_keys.name.clone(),
    ]);

    let alpha_ep = format!("tls/127.0.0.1:{}", free_loopback_port());
    let alpha_cfg = cluster.transport_cfg(
        &alpha_keys,
        ConnectionMode::ExplicitListen {
            listen: vec![alpha_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        all_peers.clone(),
        BTreeSet::new(),
    );
    let (alpha, alpha_rx) = TransportController::open(&alpha_cfg, cluster.now)
        .await
        .unwrap();

    let beta_ep = format!("tls/127.0.0.1:{}", free_loopback_port());
    let beta_cfg = cluster.transport_cfg(
        &beta_keys,
        ConnectionMode::ExplicitBoth {
            listen: vec![beta_ep.clone()],
            connect: vec![alpha_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        all_peers.clone(),
        BTreeSet::new(),
    );
    let (beta, beta_rx) = TransportController::open(&beta_cfg, cluster.now)
        .await
        .unwrap();

    let gamma_cfg = cluster.transport_cfg(
        &gamma_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![alpha_ep.clone(), beta_ep],
        },
        all_peers,
        BTreeSet::new(),
    );
    let (gamma, _gamma_rx) = TransportController::open(&gamma_cfg, cluster.now)
        .await
        .unwrap();
    assert!(gamma.is_outbound_only());
    assert!(gamma.configured_listen_endpoints().is_empty());

    // Bounded wait for peering using info `put` publication alpha -> beta.
    let info_bytes = info_snapshot_envelope(&cluster, &alpha_keys, None);
    let alpha_out = alpha.outbound();
    let beta_out = beta.outbound();
    let gamma_out = gamma.outbound();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        alpha_out.put_info(info_bytes.clone()).await.unwrap();
        if let Ok(Some(msg)) =
            tokio::time::timeout(Duration::from_millis(150), beta_rx.recv_control()).await
        {
            let InboundItem::Publication(pub_item) = msg.item else {
                panic!("expected info publication");
            };
            assert_eq!(pub_item.payload, info_bytes);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "info publication did not arrive before timeout"
        );
    }

    // Bounded wait for gamma's declarations to propagate to alpha and beta.
    let (query_nonce, query_bytes) = info_query_envelope(&cluster, &gamma_keys);
    let a_reply = info_snapshot_envelope(&cluster, &alpha_keys, Some(query_nonce));
    let b_reply = info_snapshot_envelope(&cluster, &beta_keys, Some(query_nonce));
    let ca_der = cluster.ca_der.clone();
    let cid = cluster.id;
    let now = cluster.now;
    let g_name = gamma_keys.name.clone();
    let wild_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let wild = loop {
        let (_, _, wild_res) = tokio::join!(
            async {
                if let Ok(Some(q)) =
                    tokio::time::timeout(Duration::from_millis(200), alpha_rx.recv_control()).await
                    && let InboundItem::Query(req) = q.item
                {
                    req.reply.send(a_reply.clone()).unwrap();
                }
            },
            async {
                if let Ok(Some(q)) =
                    tokio::time::timeout(Duration::from_millis(200), beta_rx.recv_control()).await
                    && let InboundItem::Query(req) = q.item
                {
                    req.reply.send(b_reply.clone()).unwrap();
                }
            },
            gamma_out.get_wildcard_info(query_bytes.clone(), Duration::from_millis(250)),
        );
        if let Ok(got) = wild_res
            && got.len() >= 2
        {
            break got;
        }
        assert!(
            tokio::time::Instant::now() < wild_deadline,
            "wildcard discovery did not receive replies from both alpha and beta"
        );
    };
    let rev = RevocationSet::new();
    let iss = IssuanceSet::new();
    let mut verified_senders = BTreeSet::new();
    let mut replay = ReplayCache::new(16);
    for reply in wild {
        let ctx = VerifyEnvelopeContext {
            expected_purpose: Purpose::Info,
            expected_cluster: cid,
            local_node: &g_name,
            ca_cert_der: &ca_der,
            revocations: &rev,
            issuances: &iss,
            trust_state: DaemonTrustState::Healthy,
            now_unix: now,
        };
        let ReceiveDecision::Accepted { opened, permit } =
            receive_envelope(&reply.payload, &ctx, &mut replay, None)
        else {
            panic!("wildcard reply failed verification");
        };
        replay.finish(
            permit,
            CachedOutcome {
                status: AckStatus::Ok,
                subcode: AckSubcode::None,
                detail_cbor: Vec::new(),
            },
        );
        let PayloadV2::Info(info) = opened.payload else {
            panic!();
        };
        let InfoMessageV2::Snapshot(snap) = *info else {
            panic!("expected InfoSnapshotV2");
        };
        assert_eq!(snap.in_reply_to, Some(query_nonce));
        verified_senders.insert(opened.envelope.sender_node);
    }
    assert!(verified_senders.contains(&alpha_keys.name));
    assert!(verified_senders.contains(&beta_keys.name));

    // HPKE deliver beta -> alpha with SignedAckV2.
    let verified_alpha = VerifiedRecipient::select(
        &cluster.ca_der,
        &alpha_keys.cert_der,
        &alpha_keys.name,
        &rev,
        &iss,
        cluster.now,
    )
    .unwrap();
    let req_id = RequestId::parse(&to_lower_hex(&random_bytes::<16>().unwrap())).unwrap();
    let deliver_payload = PayloadV2::Deliver(DeliverV2 {
        kind: DeliverKind::Ask,
        transfer_id: random_bytes::<16>().unwrap(),
        request_id: req_id.clone(),
        from_mailbox_id: MailboxId::parse("agent").unwrap(),
        to_mailbox_id: MailboxId::parse("peer").unwrap(),
        body_utf8: "loopback hello".into(),
        consultation_expires_at: cluster.now + 1_800,
        from_banner: Some("Beta".into()),
    });
    let env = seal_envelope(SealEnvelopeParams {
        cluster_id: cluster.id,
        sender_node: &beta_keys.name,
        sender_cert_der: &beta_keys.cert_der,
        sender_key: &beta_keys.ed,
        target: EnvelopeTarget::Encrypted(&verified_alpha),
        allow_artifact_compression: false,
        issued_at: cluster.now,
        ttl_secs: 600,
        nonce: None,
        payload: &deliver_payload,
    })
    .unwrap();
    let sent_ctx = env.request_context.unwrap();
    let deliver_key = KeyExprV2::deliver(cluster.id, alpha_keys.name.clone());
    let a_name = alpha_keys.name.clone();
    let a_cert = alpha_keys.cert_der.clone();
    let a_ed = alpha_keys.ed;
    let a_enc = alpha_keys.enc;
    let ca_der2 = cluster.ca_der.clone();
    let (_, ack_res) = tokio::join!(
        async {
            let queued = tokio::time::timeout(Duration::from_secs(3), alpha_rx.recv_deliver())
                .await
                .unwrap()
                .unwrap();
            let InboundItem::Query(q) = queued.item else {
                panic!();
            };
            let mut rc = ReplayCache::new(16);
            let ctx = VerifyEnvelopeContext {
                expected_purpose: Purpose::Deliver,
                expected_cluster: cid,
                local_node: &a_name,
                ca_cert_der: &ca_der2,
                revocations: &rev,
                issuances: &iss,
                trust_state: DaemonTrustState::Healthy,
                now_unix: now,
            };
            let ReceiveDecision::Accepted { opened, permit } = receive_envelope(
                &q.payload,
                &ctx,
                &mut rc,
                Some(&RecipientHpkeKeys {
                    active: &a_enc,
                    previous: None,
                }),
            ) else {
                panic!();
            };
            let meta = VerifiedEnvelopeMeta {
                purpose: opened.envelope.purpose,
                cluster_id: opened.envelope.cluster_id,
                sender_node: opened.envelope.sender_node.clone(),
                nonce: opened.envelope.nonce,
                request_hash: opened.request_hash,
                issued_at: opened.envelope.issued_at,
            };
            let (_ack, ack_bytes) = sign_ack(
                &meta,
                &a_name,
                &a_cert,
                &a_ed,
                AckStatus::Ok,
                AckSubcode::None,
                now,
                Vec::new(),
            )
            .unwrap();
            rc.finish(
                permit,
                CachedOutcome {
                    status: AckStatus::Ok,
                    subcode: AckSubcode::None,
                    detail_cbor: Vec::new(),
                },
            );
            q.reply.send(ack_bytes).unwrap();
        },
        beta_out.get_unicast(&deliver_key, env.encoded, Duration::from_secs(3)),
    );
    let ack = verify_ack(&ack_res.unwrap(), &sent_ctx, &cluster.ca_der, &rev, now).unwrap();
    assert_eq!(ack.status, AckStatus::Ok);

    // Active-issuer toggle with bounded wait for declaration propagation.
    alpha.set_active_issuer(true).await.unwrap();
    let renew_key = KeyExprV2::ca_renew(cluster.id, alpha_keys.name.clone());
    let renew_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let renew_rep = loop {
        let ((), rep) = tokio::join!(
            async {
                if let Ok(Some(queued)) =
                    tokio::time::timeout(Duration::from_millis(250), alpha_rx.recv_admin_and_sync())
                        .await
                    && let InboundItem::Query(q) = queued.item
                {
                    let _ = q.reply.send(vec![7u8; 4]);
                }
            },
            beta_out.get_unicast(&renew_key, vec![1u8; 4], Duration::from_millis(250)),
        );
        if let Ok(bytes) = rep {
            break bytes;
        }
        assert!(
            tokio::time::Instant::now() < renew_deadline,
            "active-issuer renew endpoint did not propagate"
        );
    };
    assert_eq!(renew_rep, vec![7u8; 4]);
    alpha.set_active_issuer(false).await.unwrap();
    let undeclare_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let err = loop {
        match beta_out
            .get_unicast(&renew_key, vec![1u8; 4], Duration::from_millis(250))
            .await
        {
            Err(e) => break e,
            Ok(_) => {
                assert!(
                    tokio::time::Instant::now() < undeclare_deadline,
                    "undeclared renew endpoint still replied"
                );
            }
        }
    };
    assert!(err.should_rediscover_active_issuer());

    let _ = gamma.drain_and_close(Duration::from_millis(500)).await;
    let _ = beta.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha.drain_and_close(Duration::from_millis(500)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rogue_ca_same_cluster_id_rejected_both_directions() {
    // True negative mTLS test: rogue uses the EXACT SAME cluster_id AND node name in ACL.
    let cluster = LoopbackCluster::new();
    let rogue_cluster = LoopbackCluster::new_with_id(cluster.id);
    let alpha_keys = cluster.issue_node("alpha", 1);
    let rogue_keys = rogue_cluster.issue_node("rogue", 1);

    let alpha_ep = format!("tls/127.0.0.1:{}", free_loopback_port());
    let alpha_cfg = cluster.transport_cfg(
        &alpha_keys,
        ConnectionMode::ExplicitListen {
            listen: vec![alpha_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        BTreeSet::from([rogue_keys.name.clone()]),
        BTreeSet::new(),
    );
    let (alpha, _alpha_rx) = TransportController::open(&alpha_cfg, cluster.now)
        .await
        .unwrap();

    // Inbound: rogue -> alpha (even with matching cluster_id and ACL entry!).
    let rogue_ep = format!("tls/127.0.0.1:{}", free_loopback_port());
    let rogue_cfg = rogue_cluster.transport_cfg(
        &rogue_keys,
        ConnectionMode::ExplicitBoth {
            listen: vec![rogue_ep.clone()],
            connect: vec![alpha_ep],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        BTreeSet::from([alpha_keys.name.clone()]),
        BTreeSet::new(),
    );
    let (rogue, _rogue_rx) = TransportController::open(&rogue_cfg, rogue_cluster.now)
        .await
        .unwrap();

    let err_in = rogue
        .outbound()
        .get_unicast(
            &KeyExprV2::artifact(cluster.id, alpha_keys.name.clone()),
            vec![1u8; 4],
            Duration::from_millis(600),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_in,
        TransportError::NoResponder | TransportError::RpcTimeout
    ));

    // Outbound: alpha -> rogue (proves patched zenoh-link-tls rejects foreign CA!).
    let alpha_dial_cfg = cluster.transport_cfg(
        &alpha_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![rogue_ep],
        },
        BTreeSet::from([rogue_keys.name.clone()]),
        BTreeSet::new(),
    );
    let (alpha_dial, _ad_rx) = TransportController::open(&alpha_dial_cfg, cluster.now)
        .await
        .unwrap();
    let err_out = alpha_dial
        .outbound()
        .get_unicast(
            &KeyExprV2::artifact(cluster.id, rogue_keys.name.clone()),
            vec![1u8; 4],
            Duration::from_millis(600),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_out,
        TransportError::NoResponder | TransportError::RpcTimeout
    ));

    let _ = alpha_dial.drain_and_close(Duration::from_millis(500)).await;
    let _ = rogue.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha.drain_and_close(Duration::from_millis(500)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_cn_acl_revocation_and_v1_isolation() {
    let cluster = LoopbackCluster::new();
    let alpha_keys = cluster.issue_node("alpha", 1);
    let beta_keys = cluster.issue_node("beta", 1);
    let peers = BTreeSet::from([alpha_keys.name.clone(), beta_keys.name.clone()]);

    let alpha_port = free_loopback_port();
    let alpha_ep = format!("tls/127.0.0.1:{alpha_port}");
    let alpha_cfg = cluster.transport_cfg(
        &alpha_keys,
        ConnectionMode::ExplicitListen {
            listen: vec![alpha_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        peers.clone(),
        BTreeSet::new(),
    );
    let (alpha, alpha_rx) = TransportController::open(&alpha_cfg, cluster.now)
        .await
        .unwrap();

    // Raw Zenoh session with valid cluster cert (NO v2 ACL) publishes v1 key.
    let raw_cfg = zenoh::Config::from_json5(
        &serde_json::json!({
            "mode": "peer",
            "transport": {
                "link": {
                    "protocols": ["tls"],
                    "tls": {
                        "connect_certificate_base64": base64::engine::general_purpose::STANDARD.encode(beta_keys.tls.cert_pem.as_slice()),
                        "connect_private_key_base64": base64::engine::general_purpose::STANDARD.encode(beta_keys.tls.key_pem.as_slice()),
                        "root_ca_certificate_base64": base64::engine::general_purpose::STANDARD.encode(cluster.ca_pem.as_slice()),
                        "enable_mtls": true,
                        "verify_name_on_connect": false,
                    }
                }
            },
            "listen": {"endpoints": []},
            "connect": {"endpoints": [alpha_ep.clone()]},
            "scouting": {"multicast": {"enabled": false}, "gossip": {"enabled": false}},
        })
        .to_string(),
    )
    .unwrap();
    let raw_session = zenoh::open(raw_cfg).await.unwrap();
    let v1_key = format!("ual/c/{}/node/alpha/info", cluster.id.to_hex());
    raw_session.put(&v1_key, vec![0x99; 8]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(alpha_rx.try_recv_control().is_none());
    let _ = raw_session.close().await;

    // Revoking beta cuts off beta from alpha after reload.
    let beta_cfg = cluster.transport_cfg(
        &beta_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![alpha_ep.clone()],
        },
        peers.clone(),
        BTreeSet::new(),
    );
    let (beta, _beta_rx) = TransportController::open(&beta_cfg, cluster.now)
        .await
        .unwrap();
    let alpha_rev_cfg = cluster.transport_cfg(
        &alpha_keys,
        alpha_cfg.mode.clone(),
        peers,
        BTreeSet::from([beta_keys.name.clone()]),
    );
    let mut backoff = ReloadBackoffState::new(alpha.active_cert_sha256(), 100, 1_000);
    let (alpha_after, _alpha_rx2, _drain) = reload_stop_then_rebind(
        alpha,
        &alpha_rev_cfg,
        cluster.now,
        Duration::from_secs(1),
        &mut backoff,
        100,
    )
    .await
    .unwrap();
    let err = beta
        .outbound()
        .get_unicast(
            &KeyExprV2::artifact(cluster.id, alpha_keys.name.clone()),
            vec![1u8; 4],
            Duration::from_millis(500),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::NoResponder | TransportError::RpcTimeout
    ));

    let _ = beta.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha_after
        .drain_and_close(Duration::from_millis(500))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phased_dual_reload_fixed_rebind_and_bad_creds_fail_closed() {
    let cluster = LoopbackCluster::new();
    let alpha_v1 = cluster.issue_node("alpha", 1);
    let alpha_v2 = cluster.issue_node("alpha", 2);
    let beta_keys = cluster.issue_node("beta", 1);
    let peers = BTreeSet::from([alpha_v1.name.clone(), beta_keys.name.clone()]);

    // Corrupt credentials MUST fail closed even for OutboundOnly.
    let bad_creds = TlsCredentials::new(
        cluster.ca_pem.clone(),
        alpha_v1.tls.cert_pem.to_vec(),
        beta_keys.tls.key_pem.to_vec(),
    );
    let bad_cfg = TransportConfig {
        cluster_id: cluster.id,
        local_node: alpha_v1.name.clone(),
        mode: ConnectionMode::OutboundOnly {
            connect: vec!["tls/127.0.0.1:7447".into()],
        },
        tls: bad_creds,
        allowed_peers: peers.clone(),
        revoked_peers: BTreeSet::new(),
        queues: InboundQueuesConfig::default(),
        pre_auth_limiter: PreAuthRateLimitConfig::default(),
        outbound: OutboundSchedulerConfig::default(),
    };
    assert!(
        TransportController::open(&bad_cfg, cluster.now)
            .await
            .is_err()
    );

    // Phased DualReloadSession on an ephemeral listener:
    // prepare -> swap_and_drain -> commit -> finish -> verify post-reload traffic & issuer role!
    let alpha_cfg_v1 = cluster.transport_cfg(
        &alpha_v1,
        ConnectionMode::ExplicitListen {
            listen: vec!["tls/127.0.0.1:0".into()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        peers.clone(),
        BTreeSet::new(),
    );
    let (alpha, alpha_rx) = TransportController::open(&alpha_cfg_v1, cluster.now)
        .await
        .unwrap();
    alpha.set_active_issuer(true).await.unwrap();

    let new_ep = format!("tls/127.0.0.1:{}", free_loopback_port());
    let alpha_cfg_v2 = cluster.transport_cfg(
        &alpha_v2,
        ConnectionMode::ExplicitListen {
            listen: vec![new_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        peers.clone(),
        BTreeSet::new(),
    );
    let mut backoff = ReloadBackoffState::new(alpha.active_cert_sha256(), 100, 1_000);
    backoff.set_persisted_cert_sha256(alpha_v2.tls.cert_fingerprint_sha256());

    let (mut reload, alpha_rx_v2) =
        DualReloadSession::prepare(alpha, &alpha_cfg_v2, cluster.now, &mut backoff, 100)
            .await
            .map_err(|b| b.1)
            .unwrap();
    assert!(reload.replacement().is_active_issuer());
    // Drain old session BEFORE finishing/committing.
    let outcome = reload.swap_and_drain(Duration::from_secs(1)).await.unwrap();
    assert_eq!(outcome, DrainOutcome::Complete);
    drop(alpha_rx);
    let (alpha_v2_ctrl, _done) = reload.finish(&mut backoff).await.unwrap();
    assert!(!backoff.has_credential_mismatch());
    assert!(alpha_v2_ctrl.is_active_issuer());

    // Beta connects to the replacement session and completes an active-issuer renew query.
    let beta_cfg = cluster.transport_cfg(
        &beta_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![new_ep],
        },
        peers.clone(),
        BTreeSet::new(),
    );
    let (beta, _beta_rx) = TransportController::open(&beta_cfg, cluster.now)
        .await
        .unwrap();
    let renew_key = KeyExprV2::ca_renew(cluster.id, alpha_v2.name.clone());
    let beta_out = beta.outbound();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let got_reply = loop {
        let ((), rep) = tokio::join!(
            async {
                if let Ok(Some(queued)) = tokio::time::timeout(
                    Duration::from_millis(250),
                    alpha_rx_v2.recv_admin_and_sync(),
                )
                .await
                    && let InboundItem::Query(q) = queued.item
                {
                    let _ = q.reply.send(vec![9u8; 4]);
                }
            },
            beta_out.get_unicast(&renew_key, vec![1u8; 4], Duration::from_millis(250)),
        );
        if let Ok(bytes) = rep {
            break bytes;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "beta did not reach reloaded alpha active-issuer renew endpoint"
        );
    };
    assert_eq!(got_reply, vec![9u8; 4]);

    let _ = beta.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha_v2_ctrl
        .drain_and_close(Duration::from_millis(500))
        .await;
}
