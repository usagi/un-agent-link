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
use un_agent_link_protocol::payloads::{
    DeliverKind, DeliverV2, InfoMessageV2, InfoSnapshotV2, RenewCommitV2,
};
use un_agent_link_protocol::state::{DaemonTrustState, IssuanceSet, RevocationSet};
use un_agent_link_protocol::{
    AckStatus, AckSubcode, Purpose, ReceiveDecision, VerifiedEnvelopeMeta,
};
use un_agent_link_zenoh::{
    ConnectionMode, DrainOutcome, InboundItem, InboundQueuesConfig, KeyExprV2,
    OutboundSchedulerConfig, PreAuthRateLimitConfig, PreparedReload, ReloadBackoffState,
    TlsCredentials, TransportConfig, TransportController, TransportError, reload_stop_then_rebind,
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
    initial_hash: [u8; 32],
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

    fn issue_node_with_lineage(
        &self,
        name: &str,
        cert_seq: u64,
        initial_hash: Option<[u8; 32]>,
    ) -> LoopbackNode {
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
        let init = initial_hash.unwrap_or_else(|| pubkey_sha256(&ed.public_bytes()));
        let ext = LeafExtV2 {
            enc_x25519_pub: enc.public_bytes(),
            cert_seq,
            initial_pubkey_sha256: init,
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
            initial_hash: init,
            cert_der,
            tls,
        }
    }

    fn issue_node(&self, name: &str, cert_seq: u64) -> LoopbackNode {
        self.issue_node_with_lineage(name, cert_seq, None)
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
        durable_requests: false,
        standby: vec![],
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

async fn wait_artifact_echo(
    client: &un_agent_link_zenoh::OutboundClient,
    key: &KeyExprV2,
    timeout: Duration,
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(bytes) = client
            .get_unicast(key, vec![1u8; 4], Duration::from_millis(250))
            .await
        {
            return bytes;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "artifact echo did not succeed before timeout"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_messaging_verified_wildcard_and_outbound_only() {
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

    // Verified wildcard discovery: deduplicates & excludes self strictly AFTER verification.
    let (query_nonce, query_bytes) = info_query_envelope(&cluster, &gamma_keys);
    let a_reply = info_snapshot_envelope(&cluster, &alpha_keys, Some(query_nonce));
    let b_reply = info_snapshot_envelope(&cluster, &beta_keys, Some(query_nonce));
    let ca_der = cluster.ca_der.clone();
    let cid = cluster.id;
    let now = cluster.now;
    let g_name = gamma_keys.name.clone();
    let rev = RevocationSet::new();
    let iss = IssuanceSet::new();
    let wild_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let verified = loop {
        let mut rc = ReplayCache::new(16);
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
            gamma_out.get_wildcard_info_verified(
                query_bytes.clone(),
                Duration::from_millis(250),
                |bytes| {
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
                        receive_envelope(bytes, &ctx, &mut rc, None)
                    else {
                        return None;
                    };
                    rc.finish(
                        permit,
                        CachedOutcome {
                            status: AckStatus::Ok,
                            subcode: AckSubcode::None,
                            detail_cbor: Vec::new(),
                        },
                    );
                    let PayloadV2::Info(info) = opened.payload else {
                        return None;
                    };
                    let InfoMessageV2::Snapshot(snap) = *info else {
                        return None;
                    };
                    (snap.in_reply_to == Some(query_nonce))
                        .then_some((opened.envelope.sender_node, snap))
                },
            ),
        );
        if let Ok(got) = wild_res
            && got.len() == 2
        {
            break got;
        }
        assert!(
            tokio::time::Instant::now() < wild_deadline,
            "verified wildcard discovery did not receive both alpha and beta"
        );
    };
    let names: BTreeSet<NodeName> = verified.into_iter().map(|(n, _)| n).collect();
    assert!(names.contains(&alpha_keys.name));
    assert!(names.contains(&beta_keys.name));

    // Exercise both directions on one established TLS connection. The reader
    // can be pending while the writer sends frames spanning several TLS records.
    let mut echoes = Vec::new();
    for rx in [alpha_rx.clone(), beta_rx.clone()] {
        echoes.push(tokio::spawn(async move {
            for _ in 0..64 {
                let item = rx.recv_artifact().await.unwrap();
                let InboundItem::Query(req) = item.item else {
                    panic!("expected query")
                };
                req.reply
                    .send(un_agent_link_protocol::crypto::sha256(&req.payload).to_vec())
                    .unwrap();
            }
        }));
    }
    let mut sends = Vec::new();
    for (out, target, marker) in [
        (alpha.outbound(), beta_keys.name.clone(), 0x42),
        (beta.outbound(), alpha_keys.name.clone(), 0x61),
    ] {
        let key = KeyExprV2::artifact(cluster.id, target);
        sends.push(tokio::spawn(async move {
            for seq in 0..64 {
                let mut payload = vec![marker; 32769];
                payload[0] = seq;
                let reply = out
                    .get_unicast(&key, payload.clone(), Duration::from_secs(5))
                    .await
                    .unwrap();
                assert_eq!(reply, un_agent_link_protocol::crypto::sha256(&payload));
            }
        }));
    }
    for job in sends.into_iter().chain(echoes) {
        tokio::time::timeout(Duration::from_secs(20), job)
            .await
            .unwrap()
            .unwrap();
    }

    // get_unicast_verified returns ReplyVerificationFailed when responder replies junk.
    let art_key = KeyExprV2::artifact(cluster.id, alpha_keys.name.clone());
    let ((), verify_err) = tokio::join!(
        async {
            if let Ok(Some(q)) =
                tokio::time::timeout(Duration::from_secs(2), alpha_rx.recv_artifact()).await
                && let InboundItem::Query(req) = q.item
            {
                req.reply.send(vec![0xde, 0xad]).unwrap();
            }
        },
        beta_out.get_unicast_verified(&art_key, vec![1u8; 4], Duration::from_secs(2), |_| {
            Option::<Vec<u8>>::None
        }),
    );
    assert!(matches!(
        verify_err,
        Err(TransportError::ReplyVerificationFailed { candidates: 1 })
    ));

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
        request_id: req_id,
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

    let _ = gamma.drain_and_close(Duration::from_millis(500)).await;
    let _ = beta.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha.drain_and_close(Duration::from_millis(500)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rogue_ca_rejected_with_active_responders_and_positive_control() {
    let cluster = LoopbackCluster::new();
    let rogue_cluster = LoopbackCluster::new_with_id(cluster.id);
    let alpha_keys = cluster.issue_node("alpha", 1);
    let good_keys = cluster.issue_node("good", 1);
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
        BTreeSet::from([good_keys.name.clone(), rogue_keys.name.clone()]),
        BTreeSet::new(),
    );
    let (alpha, alpha_rx) = TransportController::open(&alpha_cfg, cluster.now)
        .await
        .unwrap();

    // Active responder on alpha that answers every admitted artifact query.
    let alpha_rx_worker = alpha_rx.clone();
    let alpha_worker = tokio::spawn(async move {
        let mut count = 0usize;
        while let Some(q) = alpha_rx_worker.recv_artifact().await {
            count += 1;
            if let InboundItem::Query(req) = q.item {
                let _ = req.reply.send(vec![0xaa; 4]);
            }
        }
        count
    });

    // Positive control: valid same-CA peer succeeds.
    let good_cfg = cluster.transport_cfg(
        &good_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![alpha_ep.clone()],
        },
        BTreeSet::from([alpha_keys.name.clone()]),
        BTreeSet::new(),
    );
    let (good, _good_rx) = TransportController::open(&good_cfg, cluster.now)
        .await
        .unwrap();
    let art_alpha = KeyExprV2::artifact(cluster.id, alpha_keys.name.clone());
    assert_eq!(
        wait_artifact_echo(&good.outbound(), &art_alpha, Duration::from_secs(3)).await,
        vec![0xaa; 4]
    );

    // Negative control: rogue CA with active responder on both ends.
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
    let (rogue, rogue_rx) = TransportController::open(&rogue_cfg, rogue_cluster.now)
        .await
        .unwrap();
    let rogue_rx_worker = rogue_rx.clone();
    let rogue_worker = tokio::spawn(async move {
        let mut count = 0usize;
        while let Some(q) = rogue_rx_worker.recv_artifact().await {
            count += 1;
            if let InboundItem::Query(req) = q.item {
                let _ = req.reply.send(vec![0xbb; 4]);
            }
        }
        count
    });

    let err_in = rogue
        .outbound()
        .get_unicast(&art_alpha, vec![1u8; 4], Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(matches!(
        err_in,
        TransportError::NoResponder | TransportError::RpcTimeout
    ));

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
            Duration::from_millis(500),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_out,
        TransportError::NoResponder | TransportError::RpcTimeout
    ));

    let _ = alpha_dial.drain_and_close(Duration::from_millis(500)).await;
    let _ = rogue.drain_and_close(Duration::from_millis(500)).await;
    let _ = good.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha.drain_and_close(Duration::from_millis(500)).await;

    // Alpha admitted ONLY the positive control request; rogue admitted ZERO.
    assert_eq!(alpha_worker.await.unwrap(), 1);
    assert_eq!(rogue_worker.await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_and_raw_session_acl_with_positive_controls() {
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
    let worker_rx = alpha_rx.clone();
    let w1 = tokio::spawn(async move {
        while let Some(q) = worker_rx.recv_artifact().await {
            if let InboundItem::Query(req) = q.item {
                let _ = req.reply.send(vec![0x42; 4]);
            }
        }
    });

    // Positive control: beta reaches alpha BEFORE revocation.
    let beta_cfg = cluster.transport_cfg(
        &beta_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![alpha_ep.clone()],
        },
        all_peers.clone(),
        BTreeSet::new(),
    );
    let (beta, _b_rx) = TransportController::open(&beta_cfg, cluster.now)
        .await
        .unwrap();
    let gamma_cfg = cluster.transport_cfg(
        &gamma_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![alpha_ep.clone()],
        },
        all_peers.clone(),
        BTreeSet::new(),
    );
    let (gamma, _g_rx) = TransportController::open(&gamma_cfg, cluster.now)
        .await
        .unwrap();
    let art_alpha = KeyExprV2::artifact(cluster.id, alpha_keys.name.clone());
    assert_eq!(
        wait_artifact_echo(&beta.outbound(), &art_alpha, Duration::from_secs(3)).await,
        vec![0x42; 4]
    );

    // Raw Zenoh session with beta's cert: v2 positive control works, spoofed v2 put & v1 are ignored.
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
    let raw = zenoh::open(raw_cfg).await.unwrap();
    let beta_info_key = KeyExprV2::info(cluster.id, beta_keys.name.clone()).to_key_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        raw.put(&beta_info_key, vec![0x11; 8]).await.unwrap();
        if let Ok(Some(msg)) =
            tokio::time::timeout(Duration::from_millis(150), alpha_rx.recv_control()).await
        {
            assert!(matches!(msg.item, InboundItem::Publication(_)));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "raw v2 positive control failed"
        );
    }
    // Now publish spoofed cross-node info (alpha's key using beta's cert) and v1 key.
    let spoof_key = KeyExprV2::info(cluster.id, alpha_keys.name.clone()).to_key_string();
    let v1_key = format!("ual/c/{}/node/alpha/info", cluster.id.to_hex());
    raw.put(&spoof_key, vec![0x22; 8]).await.unwrap();
    raw.put(&v1_key, vec![0x33; 8]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(alpha_rx.try_recv_control().is_none());
    let _ = raw.close().await;

    // Revoke beta and wait until allowed third peer gamma succeeds BEFORE checking beta is blocked.
    let alpha_rev_cfg = cluster.transport_cfg(
        &alpha_keys,
        alpha_cfg.mode.clone(),
        all_peers,
        BTreeSet::from([beta_keys.name.clone()]),
    );
    let mut backoff = ReloadBackoffState::new(alpha.active_cert_sha256(), 100, 1_000);
    let (alpha_after, alpha_rx2, _drain) = reload_stop_then_rebind(
        alpha,
        &alpha_rev_cfg,
        cluster.now,
        Duration::from_secs(1),
        &mut backoff,
        100,
    )
    .await
    .unwrap();
    let _ = w1.await;
    let w2_rx = alpha_rx2.clone();
    let w2 = tokio::spawn(async move {
        let mut admitted = 0usize;
        while let Some(q) = w2_rx.recv_artifact().await {
            admitted += 1;
            if let InboundItem::Query(req) = q.item {
                let _ = req.reply.send(vec![0x77; 4]);
            }
        }
        admitted
    });
    // Wait for gamma (still allowed) to confirm rebind is live.
    assert_eq!(
        wait_artifact_echo(&gamma.outbound(), &art_alpha, Duration::from_secs(3)).await,
        vec![0x77; 4]
    );
    // Now revoked beta must fail.
    let beta_err = beta
        .outbound()
        .get_unicast(&art_alpha, vec![1u8; 4], Duration::from_millis(600))
        .await
        .unwrap_err();
    assert!(matches!(
        beta_err,
        TransportError::NoResponder | TransportError::RpcTimeout
    ));

    let _ = beta.drain_and_close(Duration::from_millis(500)).await;
    let _ = gamma.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha_after
        .drain_and_close(Duration::from_millis(500))
        .await;
    let _ = w2.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typestate_dual_reload_with_inflight_drain_commit_and_abort() {
    let cluster = LoopbackCluster::new();
    let alpha_v1 = cluster.issue_node("alpha", 1);
    let alpha_v2 = cluster.issue_node_with_lineage("alpha", 2, Some(alpha_v1.initial_hash));
    let issuer_keys = cluster.issue_node("issuer", 1);
    let peers = BTreeSet::from([alpha_v1.name.clone(), issuer_keys.name.clone()]);

    // Corrupt credentials MUST fail closed even for OutboundOnly.
    let bad_creds = TlsCredentials::new(
        cluster.ca_pem.clone(),
        alpha_v1.tls.cert_pem.to_vec(),
        issuer_keys.tls.key_pem.to_vec(),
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

    // Start issuer node accepting CaRenewCommit.
    let issuer_ep = format!("tls/127.0.0.1:{}", free_loopback_port());
    let issuer_cfg = cluster.transport_cfg(
        &issuer_keys,
        ConnectionMode::ExplicitListen {
            listen: vec![issuer_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        peers.clone(),
        BTreeSet::new(),
    );
    let (issuer, issuer_rx) = TransportController::open(&issuer_cfg, cluster.now)
        .await
        .unwrap();
    issuer.set_active_issuer(true).await.unwrap();

    // Start alpha v1 on ephemeral port.
    let alpha_ep_v1 = format!("tls/127.0.0.1:{}", free_loopback_port());
    let alpha_cfg_v1 = cluster.transport_cfg(
        &alpha_v1,
        ConnectionMode::ExplicitListen {
            listen: vec![alpha_ep_v1.clone()],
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
    let alpha_ep_v2 = format!("tls/127.0.0.1:{}", free_loopback_port());
    let alpha_cfg_v2 = cluster.transport_cfg(
        &alpha_v2,
        ConnectionMode::ExplicitBoth {
            listen: vec![alpha_ep_v2],
            connect: vec![issuer_ep],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        peers.clone(),
        BTreeSet::new(),
    );
    let mut backoff = ReloadBackoffState::new(alpha.active_cert_sha256(), 100, 1_000);
    backoff.set_persisted_cert_sha256(alpha_v2.tls.cert_fingerprint_sha256());
    backoff.set_persisted_acl_sha256(alpha_cfg_v2.acl_fingerprint_sha256());

    // First verify PreparedReload::abort() keeps old session alive.
    let (prep_abort, _unused_rx) =
        PreparedReload::prepare(alpha, &alpha_cfg_v2, cluster.now, &mut backoff, 100)
            .await
            .map_err(|b| b.1)
            .unwrap();
    let alpha = prep_abort
        .abort(Duration::from_millis(500), &mut backoff, 100)
        .await;
    assert_eq!(backoff.consecutive_failures(), 1);
    alpha.set_active_issuer(true).await.unwrap();

    // Now execute full §3.4 flow: prepare -> swap_and_drain (with in-flight query!) ->
    // RenewCommitV2 on replacement -> finish.
    let (prepared, _alpha_rx_v2) =
        PreparedReload::prepare(alpha, &alpha_cfg_v2, cluster.now, &mut backoff, 200)
            .await
            .map_err(|b| b.1)
            .unwrap();
    assert!(prepared.replacement().is_active_issuer());
    let (swapped, drain_outcome, drain_err) = prepared.swap_and_drain(Duration::from_secs(1)).await;
    assert!(drain_err.is_none());
    assert_eq!(drain_outcome, DrainOutcome::Complete);
    drop(alpha_rx);

    // Send a real signed RenewCommitV2 on swapped.replacement().outbound() BEFORE finish().
    let commit_payload = PayloadV2::CaRenewCommit(RenewCommitV2 {
        renewal_id: random_bytes::<16>().unwrap(),
        new_cert_sha256: alpha_v2.tls.cert_fingerprint_sha256(),
    });
    let sealed_commit = seal_envelope(SealEnvelopeParams {
        cluster_id: cluster.id,
        sender_node: &alpha_v2.name,
        sender_cert_der: &alpha_v2.cert_der,
        sender_key: &alpha_v2.ed,
        target: EnvelopeTarget::UnencryptedNode(&issuer_keys.name),
        allow_artifact_compression: false,
        issued_at: cluster.now,
        ttl_secs: 60,
        nonce: None,
        payload: &commit_payload,
    })
    .unwrap();
    let commit_key = KeyExprV2::ca_renew_commit(cluster.id, issuer_keys.name.clone());
    let new_out = swapped.replacement().outbound();
    let commit_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let commit_reply = loop {
        let ((), rep) = tokio::join!(
            async {
                if let Ok(Some(queued)) = tokio::time::timeout(
                    Duration::from_millis(250),
                    issuer_rx.recv_admin_and_sync(),
                )
                .await
                    && let InboundItem::Query(q) = queued.item
                {
                    assert_eq!(queued.purpose, Purpose::CaRenewCommit);
                    let _ = q.reply.send(vec![1u8; 4]);
                }
            },
            new_out.get_unicast(
                &commit_key,
                sealed_commit.encoded.clone(),
                Duration::from_millis(250),
            ),
        );
        if let Ok(bytes) = rep {
            break bytes;
        }
        assert!(
            tokio::time::Instant::now() < commit_deadline,
            "RenewCommitV2 did not reach issuer before finish()"
        );
    };
    assert_eq!(commit_reply, vec![1u8; 4]);

    let finished = swapped.finish(&mut backoff).await;
    assert!(finished.old_close_error.is_none());
    assert!(!backoff.has_config_mismatch());
    assert!(finished.controller.is_active_issuer());

    let _ = issuer.drain_and_close(Duration::from_millis(500)).await;
    let _ = finished
        .controller
        .drain_and_close(Duration::from_millis(500))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directed_info_waits_for_late_peer_within_one_rpc_budget() {
    let cluster = LoopbackCluster::new();
    let a = cluster.issue_node("alpha", 1);
    let b = cluster.issue_node("beta", 1);
    let peers = BTreeSet::from([a.name.clone(), b.name.clone()]);
    let ep = format!("tls/127.0.0.1:{}", free_loopback_port());
    let listen = |addr| ConnectionMode::ExplicitListen {
        listen: vec![addr],
        multicast: false,
        multicast_address: None,
        multicast_interface: None,
    };
    let cfg = cluster.transport_cfg(&a, listen(ep.clone()), peers.clone(), BTreeSet::new());
    let (alpha, _rx) = TransportController::open(&cfg, cluster.now).await.unwrap();
    let out = alpha.outbound();
    let key = KeyExprV2::info(cluster.id, b.name.clone());
    let (nonce, query) = info_query_envelope(&cluster, &a);
    let reply = info_snapshot_envelope(&cluster, &b, Some(nonce));
    let budget = Duration::from_secs(5);
    // An absent peer must still release the scheduler slot at the RPC deadline.
    let missing = out.get_unicast(&key, query.clone(), Duration::from_millis(300));
    assert!(matches!(
        tokio::time::timeout(budget, missing).await.unwrap(),
        Err(TransportError::RpcTimeout)
    ));
    let rpc = out.get_unicast(&key, query.clone(), budget);
    tokio::pin!(rpc);
    tokio::select! {
        biased;
        _ = &mut rpc => panic!("lookup finished before the peer joined"),
        _ = tokio::time::sleep(Duration::from_millis(150)) => {}
    }
    let cfg = cluster.transport_cfg(
        &b,
        ConnectionMode::ExplicitBoth {
            listen: vec![format!("tls/127.0.0.1:{}", free_loopback_port())],
            connect: vec![ep],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
        peers,
        BTreeSet::new(),
    );
    let (_beta, rx) = TransportController::open(&cfg, cluster.now).await.unwrap();
    let (result, ()) = tokio::join!(rpc, async {
        let received = tokio::time::timeout(budget, rx.recv_control())
            .await
            .unwrap()
            .unwrap();
        let InboundItem::Query(req) = received.item else {
            panic!("expected query")
        };
        assert_eq!(req.payload, query);
        req.reply.send(reply.clone()).unwrap();
    });
    assert_eq!(result.unwrap(), reply);
}
