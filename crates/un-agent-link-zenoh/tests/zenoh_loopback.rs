//! Real loopback mTLS integration tests for `ZenohTransport` (`feature = "zenoh-transport"`).

#![cfg(feature = "zenoh-transport")]

use rcgen::KeyPair;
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
    ConnectionMode, InboundItem, InboundQueuesConfig, KeyExprV2, OutboundSchedulerConfig,
    PreAuthRateLimitConfig, ReloadBackoffState, TlsCredentials, TransportConfig, TransportError,
    ZenohTransport, reload_dual_session, reload_stop_then_rebind,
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
    use base64::Engine;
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
    // Minimal RFC 8410 OneAsymmetricKey PKCS#8 DER wrapper for Ed25519 private seed.
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&seed);
    let pem = der_to_pem("PRIVATE KEY", &der);
    let _ = KeyPair::from_pem(std::str::from_utf8(&pem).unwrap()).unwrap();
    pem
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
    fn new() -> Self {
        let now = now_unix();
        let id = ClusterId(random_bytes::<16>().unwrap());
        let ca = generate_ca(id, now - 60, now + 86_400 * 365).unwrap();
        Self {
            id,
            ca_der: ca.cert_der,
            ca_pem: ca.cert_pem.into_bytes(),
            ca_key: ca.keypair,
            now,
        }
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
        let cert_pem = der_to_pem("CERTIFICATE", &cert_der);
        let key_pem = ed25519_pkcs8_pem(seed);
        let tls = TlsCredentials::new(self.ca_pem.clone(), cert_pem, key_pem);
        LoopbackNode {
            name: node_name,
            ed,
            enc,
            cert_der,
            tls,
        }
    }

    fn transport_cfg(&self, node: &LoopbackNode, mode: ConnectionMode) -> TransportConfig {
        TransportConfig {
            cluster_id: self.id,
            local_node: node.name.clone(),
            mode,
            tls: node.tls.clone(),
            queues: InboundQueuesConfig::default(),
            pre_auth_limiter: PreAuthRateLimitConfig::default(),
            outbound: OutboundSchedulerConfig::default(),
        }
    }
}

fn info_envelope(cluster: &LoopbackCluster, node: &LoopbackNode) -> Vec<u8> {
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
        in_reply_to: None,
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
async fn zenoh_mtls_loopback_end_to_end() {
    let cluster = LoopbackCluster::new();
    let alpha_keys = cluster.issue_node("alpha", 1);
    let beta_keys = cluster.issue_node("beta", 1);
    let gamma_keys = cluster.issue_node("gamma", 1);

    let alpha_port = free_loopback_port();
    let beta_port = free_loopback_port();
    let alpha_ep = format!("tls/127.0.0.1:{alpha_port}");
    let beta_ep = format!("tls/127.0.0.1:{beta_port}");

    let alpha_cfg = cluster.transport_cfg(
        &alpha_keys,
        ConnectionMode::ExplicitListen {
            listen: vec![alpha_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
    );
    let beta_cfg = cluster.transport_cfg(
        &beta_keys,
        ConnectionMode::ExplicitBoth {
            listen: vec![beta_ep.clone()],
            connect: vec![alpha_ep.clone()],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
        },
    );
    let gamma_cfg = cluster.transport_cfg(
        &gamma_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![alpha_ep.clone(), beta_ep],
        },
    );

    let mut alpha = ZenohTransport::open(&alpha_cfg).await.unwrap();
    let beta = ZenohTransport::open(&beta_cfg).await.unwrap();
    let gamma = ZenohTransport::open(&gamma_cfg).await.unwrap();
    assert!(gamma.is_outbound_only());

    // Wait briefly for mTLS peering and declaration propagation.
    tokio::time::sleep(Duration::from_millis(600)).await;

    // 1. info `put` publication alpha -> beta.
    let info_bytes = info_envelope(&cluster, &alpha_keys);
    alpha.put_info(info_bytes.clone()).await.unwrap();
    let recv_info = tokio::time::timeout(Duration::from_secs(3), beta.recv_control())
        .await
        .unwrap()
        .unwrap();
    let InboundItem::Publication(pub_item) = recv_info.item else {
        panic!("expected info publication");
    };
    assert_eq!(pub_item.payload, info_bytes);

    // 1b. wildcard `node/*/info` `get` collects replies from both alpha and beta.
    let query_payload = info_envelope(&cluster, &gamma_keys);
    let alpha_reply_payload = info_envelope(&cluster, &alpha_keys);
    let beta_reply_payload = info_envelope(&cluster, &beta_keys);
    let (_, _, wild_res) = tokio::join!(
        async {
            if let Ok(Some(q)) =
                tokio::time::timeout(Duration::from_secs(2), alpha.recv_control()).await
                && let InboundItem::Query(req) = q.item
            {
                let _ = req.reply.send(alpha_reply_payload.clone());
            }
        },
        async {
            if let Ok(Some(q)) =
                tokio::time::timeout(Duration::from_secs(2), beta.recv_control()).await
                && let InboundItem::Query(req) = q.item
            {
                let _ = req.reply.send(beta_reply_payload.clone());
            }
        },
        gamma.get_wildcard_info(query_payload, Duration::from_secs(2)),
    );
    let wild_replies = wild_res.unwrap();
    assert!(
        wild_replies
            .iter()
            .any(|r| r.key.destination_node() == Some(&alpha_keys.name)),
        "wildcard reply missing alpha"
    );
    assert!(
        wild_replies
            .iter()
            .any(|r| r.key.destination_node() == Some(&beta_keys.name)),
        "wildcard reply missing beta"
    );

    // 2. deliver HPKE-encrypted SignedEnvelopeV2 beta -> alpha with SignedAckV2.
    let verified_alpha = VerifiedRecipient::select(
        &cluster.ca_der,
        &alpha_keys.cert_der,
        &alpha_keys.name,
        &RevocationSet::new(),
        &IssuanceSet::new(),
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

    let ca_der = cluster.ca_der.clone();
    let cid = cluster.id;
    let now = cluster.now;
    let a_name = alpha_keys.name.clone();
    let a_cert = alpha_keys.cert_der.clone();
    let a_ed = alpha_keys.ed;
    let a_enc = alpha_keys.enc;
    let deliver_key = KeyExprV2::deliver(cluster.id, alpha_keys.name.clone());
    let ack_raw = {
        let deliver_rx = tokio::time::timeout(Duration::from_secs(3), alpha.recv_deliver());
        let beta_get = beta.get_unicast(&deliver_key, env.encoded, Duration::from_secs(3));
        let (_, ack_res) = tokio::join!(
            async move {
                let queued = deliver_rx.await.unwrap().unwrap();
                let InboundItem::Query(q) = queued.item else {
                    panic!("expected query");
                };
                let rev = RevocationSet::new();
                let iss = IssuanceSet::new();
                let mut replay = ReplayCache::new(64);
                let ctx = VerifyEnvelopeContext {
                    expected_purpose: Purpose::Deliver,
                    expected_cluster: cid,
                    local_node: &a_name,
                    ca_cert_der: &ca_der,
                    revocations: &rev,
                    issuances: &iss,
                    trust_state: DaemonTrustState::Healthy,
                    now_unix: now,
                };
                let hpke_keys = RecipientHpkeKeys {
                    active: &a_enc,
                    previous: None,
                };
                let ReceiveDecision::Accepted { opened, permit } =
                    receive_envelope(&q.payload, &ctx, &mut replay, Some(&hpke_keys))
                else {
                    panic!("envelope rejected");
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
                    panic!("wrong payload");
                };
                assert_eq!(d.body_utf8, "loopback hello");
                assert_eq!(d.request_id, req_id);
                let (ack, ack_bytes) = sign_ack(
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
                replay.finish(
                    permit,
                    CachedOutcome {
                        status: ack.status,
                        subcode: ack.subcode,
                        detail_cbor: ack.detail_cbor,
                    },
                );
                q.reply.send(ack_bytes).unwrap();
            },
            beta_get,
        );
        ack_res.unwrap()
    };

    let ack = verify_ack(
        &ack_raw,
        &sent_ctx,
        &cluster.ca_der,
        &RevocationSet::new(),
        cluster.now,
    )
    .unwrap();
    assert_eq!(ack.status, AckStatus::Ok);

    // 3. OutboundOnly gamma sends artifact query to alpha.
    let artifact_key = KeyExprV2::artifact(cluster.id, alpha_keys.name.clone());
    let ((), art_rep) = tokio::join!(
        async {
            let queued = tokio::time::timeout(Duration::from_secs(3), alpha.recv_artifact())
                .await
                .unwrap()
                .unwrap();
            let InboundItem::Query(q) = queued.item else {
                panic!("expected artifact query");
            };
            assert_eq!(q.payload, vec![0x55; 16]);
            q.reply.send(vec![0xaa; 8]).unwrap();
        },
        gamma.get_unicast(&artifact_key, vec![0x55; 16], Duration::from_secs(3)),
    );
    assert_eq!(art_rep.unwrap(), vec![0xaa; 8]);

    // 4. Active-issuer register -> succeed -> undeclare -> NoResponder/Timeout.
    alpha.set_active_issuer(true).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let renew_key = KeyExprV2::ca_renew(cluster.id, alpha_keys.name.clone());
    let ((), renew_rep) = tokio::join!(
        async {
            let queued = tokio::time::timeout(Duration::from_secs(3), alpha.recv_admin_and_sync())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(queued.purpose, Purpose::CaRenew);
            let InboundItem::Query(q) = queued.item else {
                panic!();
            };
            q.reply.send(vec![7u8; 4]).unwrap();
        },
        beta.get_unicast(&renew_key, vec![1u8; 4], Duration::from_secs(3)),
    );
    assert_eq!(renew_rep.unwrap(), vec![7u8; 4]);

    alpha.set_active_issuer(false).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let err = beta
        .get_unicast(&renew_key, vec![1u8; 4], Duration::from_millis(600))
        .await
        .unwrap_err();
    assert!(err.should_rediscover_active_issuer());

    // 5. v1 key isolation: publishing on ual/c/... never reaches v2 queryables/subscribers.
    let v1_key = format!("ual/c/{}/node/alpha/info", cluster.id.to_hex());
    let _ = beta.session().put(&v1_key, vec![0x99; 8]).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(alpha.try_recv_control().is_none());

    // 6. Live cert reload (StopThenRebind on alpha, DualSessionSwap on gamma).
    let alpha_keys_v2 = cluster.issue_node("alpha", 2);
    let alpha_cfg_v2 = cluster.transport_cfg(&alpha_keys_v2, alpha_cfg.mode.clone());
    let mut alpha_backoff = ReloadBackoffState::new(alpha.active_cert_sha256(), 100, 1_000);
    alpha_backoff.set_persisted_cert_sha256(alpha_keys_v2.tls.cert_fingerprint_sha256());
    let alpha_reloaded = reload_stop_then_rebind(
        alpha,
        &alpha_cfg_v2,
        Duration::from_secs(1),
        &mut alpha_backoff,
        100,
    )
    .await
    .unwrap();
    assert!(!alpha_backoff.has_credential_mismatch());

    let gamma_keys_v2 = cluster.issue_node("gamma", 2);
    let gamma_cfg_v2 = cluster.transport_cfg(&gamma_keys_v2, gamma_cfg.mode.clone());
    let mut gamma_backoff = ReloadBackoffState::new(gamma.active_cert_sha256(), 100, 1_000);
    let gamma_reloaded = reload_dual_session(
        gamma,
        &gamma_cfg_v2,
        Duration::from_secs(1),
        &mut gamma_backoff,
        200,
        |_| async { Ok(()) },
    )
    .await
    .map_err(|b| b.1)
    .unwrap();

    // 7. mTLS fail-closed: rogue CA cannot deliver to alpha.
    let rogue_cluster = LoopbackCluster::new();
    let rogue_keys = rogue_cluster.issue_node("rogue", 1);
    let rogue_cfg = rogue_cluster.transport_cfg(
        &rogue_keys,
        ConnectionMode::OutboundOnly {
            connect: vec![alpha_ep],
        },
    );
    let rogue = ZenohTransport::open(&rogue_cfg).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let rogue_err = rogue
        .get_unicast(
            &KeyExprV2::artifact(rogue_cluster.id, alpha_keys.name.clone()),
            vec![1u8; 4],
            Duration::from_millis(500),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        rogue_err,
        TransportError::NoResponder | TransportError::RpcTimeout
    ));

    let _ = rogue.drain_and_close(Duration::from_millis(500)).await;
    let _ = gamma_reloaded
        .drain_and_close(Duration::from_millis(500))
        .await;
    let _ = beta.drain_and_close(Duration::from_millis(500)).await;
    let _ = alpha_reloaded
        .drain_and_close(Duration::from_millis(500))
        .await;
}
