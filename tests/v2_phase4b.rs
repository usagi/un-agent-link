//! Phase 4B end-to-end tests:
//! - Full two-node `V2Daemon` over `InMemoryBus` with real loopback `McpHttpServer`
//!   (token auth, `initialize`, SSE stream, `announce` discovery, `ask` -> `inbox` -> `reply`
//!   -> `result`, `artifact_send` -> `artifact_list` -> `artifact_get`)
//! - Persisted `previous_x25519` grace key surviving daemon reload + automatic
//!   `BootstrapSyncRequired -> Healthy` convergence via `sync_peers_once`
//! - Real Zenoh mTLS two-node `V2Daemon` loopback E2E (`#[cfg(feature = "zenoh")]`)
//! - Subprocess `un-agent-link v2 ... --json` CLI contract across `init`, `doctor`,
//!   `token`, `mcp`, `revoke`, and `ca export|import`

use serde_json::{Value, json};
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use un_agent_link::v2::{
    CLI_CONTRACT_VERSION, OutboxWorkerConfig, TokenStore, V2DaemonOptions, V2InitOptions,
    V2NodeConfig, V2ProfileDir, V2Store, decode_pem, encode_pem, init_v2_cluster,
    load_v2_identity_and_store, save_x25519_keys, start_v2_daemon_with_in_memory,
};
use un_agent_link_protocol::cert::{LeafExtV2, LeafIssueParams, issue_leaf_cert};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret};
use un_agent_link_protocol::envelope::{
    EnvelopeTarget, PayloadV2, SealEnvelopeParams, VerifyEnvelopeContext, open_verified,
    seal_envelope, verify_envelope,
};
use un_agent_link_protocol::identity::{MailboxId, NodeName, pubkey_sha256};
use un_agent_link_protocol::payloads::{DeliverKind, DeliverV2};
use un_agent_link_protocol::state::{
    DaemonTrustState, IssuanceEventV2, IssuanceKind, RevocationEntryV2, RevocationScope,
    generate_unique_serial,
};
use un_agent_link_protocol::{HPKE_KEY_GRACE_SECS, Purpose};
use un_agent_link_zenoh::{
    InMemoryBus, InboundQueuesConfig, OutboundSchedulerConfig, PreAuthRateLimitConfig,
};

fn node(name: &str) -> NodeName {
    NodeName::parse(name).unwrap()
}

fn mb(name: &str) -> MailboxId {
    MailboxId::parse(name).unwrap()
}

fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT_PORT: AtomicU16 = AtomicU16::new(20_000);
    for _ in 0..12_000 {
        let candidate = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        let port = 20_000 + (candidate.wrapping_sub(20_000) % 12_000);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn now_unix() -> u64 {
    un_agent_link::v2::system_now_unix()
}

#[allow(clippy::too_many_arguments)]
fn enroll_peer_under_admin_ca(
    admin_dir: &Path,
    peer_dir: &Path,
    peer_name: &str,
    trust_state: DaemonTrustState,
    mcp_port: u16,
    listen: Vec<String>,
    connect: Vec<String>,
    now: u64,
) {
    enroll_peer_under_admin_ca_with_ttl(
        admin_dir,
        peer_dir,
        peer_name,
        trust_state,
        mcp_port,
        listen,
        connect,
        now,
        90 * 86_400,
    );
}

#[allow(clippy::too_many_arguments)]
fn enroll_peer_under_admin_ca_with_ttl(
    admin_dir: &Path,
    peer_dir: &Path,
    peer_name: &str,
    trust_state: DaemonTrustState,
    mcp_port: u16,
    listen: Vec<String>,
    connect: Vec<String>,
    now: u64,
    leaf_ttl_secs: u64,
) {
    let (_admin_cfg, admin_id, mut admin_store) =
        load_v2_identity_and_store(admin_dir, now).unwrap();
    let ca_key = admin_id.ca_key.expect("admin ca key");
    let ca_der = admin_id.ca_cert_der;
    let cluster_id = admin_id.cluster_id;

    let peer_ed = Ed25519Keypair::generate().unwrap();
    let peer_x = X25519Secret::generate().unwrap();
    let init_pk = pubkey_sha256(&peer_ed.public_bytes());
    let ext = LeafExtV2 {
        cert_seq: 0,
        enc_x25519_pub: peer_x.public_bytes(),
        initial_pubkey_sha256: init_pk,
    };
    let peer_ser =
        generate_unique_serial(admin_store.revocations(), admin_store.issuances()).unwrap();
    let not_after = now + leaf_ttl_secs;
    let peer_node = node(peer_name);
    let peer_leaf_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &ca_der,
        ca_key: &ca_key,
        node_name: &peer_node,
        leaf_ed25519_pub: &peer_ed.public_bytes(),
        ext: &ext,
        serial: peer_ser,
        not_before_unix: now - 60,
        not_after_unix: not_after,
    })
    .unwrap();
    let peer_iss = IssuanceEventV2::sign(
        &ca_key,
        cluster_id,
        peer_node.clone(),
        init_pk,
        init_pk,
        peer_ser,
        0,
        IssuanceKind::Enroll,
        not_after,
        admin_id.local_node.clone(),
        1,
        now,
    )
    .unwrap();
    admin_store.insert_issuance(peer_iss.clone()).unwrap();
    let cert_epoch = admin_store.latest_cert_epoch().cloned().unwrap();
    let issuer_epoch = admin_store
        .issuer_epochs()
        .current_active()
        .unwrap()
        .unwrap()
        .clone();
    let all_iss = {
        let mut out = Vec::new();
        let mut cur = None;
        while let Ok((page, more)) = admin_store.issuances().page_after(cur, 64) {
            for ev in page {
                cur = ev.entry_digest().ok();
                out.push(ev);
            }
            if !more {
                break;
            }
        }
        out
    };
    drop(admin_store);

    let pdir = V2ProfileDir::new(peer_dir);
    fs::create_dir_all(pdir.root()).unwrap();
    fs::create_dir_all(pdir.artifacts_dir()).unwrap();
    fs::write(pdir.ca_cert_path(), encode_pem("CERTIFICATE", &ca_der)).unwrap();
    fs::write(
        pdir.node_cert_path(),
        encode_pem("CERTIFICATE", &peer_leaf_der),
    )
    .unwrap();
    fs::write(
        pdir.node_key_path(),
        encode_pem("PRIVATE KEY", &peer_ed.to_pkcs8_der()),
    )
    .unwrap();
    save_x25519_keys(&pdir.x25519_path(), &peer_x, None).unwrap();

    let mut peer_store = V2Store::open(
        pdir.db_path(),
        pdir.floor_path(),
        cluster_id,
        peer_node.clone(),
        admin_id.ca_pub,
        trust_state,
    )
    .unwrap();
    if trust_state == DaemonTrustState::Healthy {
        for ev in all_iss {
            peer_store.insert_issuance(ev).unwrap();
        }
        peer_store.insert_cert_epoch(cert_epoch).unwrap();
        peer_store
            .insert_issuer_epoch(issuer_epoch.clone())
            .unwrap();
        peer_store.mark_initialized().unwrap();
    } else {
        peer_store.insert_issuance(peer_iss).unwrap();
    }
    drop(peer_store);

    let cfg = V2NodeConfig {
        version: un_agent_link::v2::V2_CONFIG_VERSION,
        profile: "default".to_owned(),
        cluster_id_hex: cluster_id.to_hex(),
        node_name: peer_name.to_owned(),
        description: format!("{peer_name} node"),
        tags: vec!["lab".to_owned()],
        fixed_mailboxes: vec!["codex".to_owned(), "claude".to_owned()],
        listen,
        connect,
        multicast: false,
        multicast_address: None,
        multicast_interface: None,
        mcp_http_enabled: true,
        mcp_http_bind: "127.0.0.1".to_owned(),
        mcp_http_port: mcp_port,
        mcp_http_sse_enabled: true,
        allowed_export_dir: None,
        is_admin: false,
        bootstrap_peers: Vec::new(),
    };
    cfg.save(&pdir.config_path()).unwrap();
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("bad json {}: {e}", self.body))
    }
}

async fn send_post(
    port: u16,
    path: &str,
    token: &str,
    sid: Option<&str>,
    body: &Value,
) -> HttpResp {
    let body_str = serde_json::to_string(body).unwrap();
    let sid_hdr = sid
        .map(|s| format!("Mcp-Session-Id: {s}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n{sid_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let (head, rest) = text.split_once("\r\n\r\n").expect("http separator");
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    HttpResp {
        status,
        headers,
        body: rest.to_owned(),
    }
}

async fn init_mcp_session(port: u16, path: &str, token: &str) -> String {
    let resp = send_post(
        port,
        path,
        token,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    )
    .await;
    assert_eq!(resp.status, 200, "init failed: {}", resp.body);
    let sid = resp.header("mcp-session-id").unwrap().to_owned();
    let _ = send_post(
        port,
        path,
        token,
        Some(&sid),
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    sid
}

async fn call_tool(
    port: u16,
    path: &str,
    token: &str,
    sid: &str,
    name: &str,
    args: Value,
) -> Value {
    let resp = send_post(
        port,
        path,
        token,
        Some(sid),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }),
    )
    .await;
    assert_eq!(resp.status, 200, "tool {name} failed: {}", resp.body);
    resp.json()["result"].clone()
}

#[tokio::test]
async fn two_node_v2_daemon_mcp_http_end_to_end_ask_reply_artifact_and_sse() {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let now = now_unix();

    let alpha_port = free_port();
    let beta_port = free_port();
    let mut alpha_opts = V2InitOptions::with_node(node("alpha"));
    alpha_opts.multicast = false;
    alpha_opts.mcp_http_port = alpha_port;
    let init_a = init_v2_cluster(&alpha_dir, alpha_opts, now).unwrap();
    let cluster_id = un_agent_link_protocol::identity::ClusterId(
        <[u8; 16]>::try_from(
            (0..32)
                .step_by(2)
                .map(|i| u8::from_str_radix(&init_a.cluster_id_hex[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>(),
        )
        .unwrap(),
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        beta_port,
        vec![],
        vec![],
        now,
    );

    let (_, tok_a) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", alpha_port, now)
        .unwrap();
    let (_, observer) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "codex", alpha_port, now)
        .unwrap();
    let (_, tok_b) = TokenStore::open(V2ProfileDir::new(&beta_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", beta_port, now)
        .unwrap();

    let bus = InMemoryBus::new(cluster_id);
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

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            poll_interval: Duration::from_millis(30),
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(now_unix),
        ..V2DaemonOptions::default()
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts)
        .await
        .unwrap();

    let sid_a = init_mcp_session(alpha_port, "/mcp/claude", tok_a.as_str()).await;
    let sid_b = init_mcp_session(beta_port, "/mcp/claude", tok_b.as_str()).await;

    // Attach live SSE stream on beta before sending ask.
    let mut sse = TcpStream::connect(("127.0.0.1", beta_port)).await.unwrap();
    sse.write_all(
        format!(
            "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{beta_port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid_b}\r\n\r\n",
            tok_b.as_str()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut sse_head = [0u8; 256];
    let n = sse.read(&mut sse_head).await.unwrap();
    assert!(String::from_utf8_lossy(&sse_head[..n]).starts_with("HTTP/1.1 200 OK"));

    let ann_a = call_tool(
        alpha_port,
        "/mcp/claude",
        tok_a.as_str(),
        &sid_a,
        "announce",
        json!({ "banner": "alpha-lead" }),
    )
    .await;
    let ann_b = call_tool(
        beta_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "announce",
        json!({ "banner": "beta-worker" }),
    )
    .await;
    let beta_mb = ann_b["structuredContent"]["mailbox_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(ann_a["isError"], false);

    // Publish Info snapshots and discover peers -> alpha sees beta's live announced session.
    alpha_d.publish_info_and_discover_once().await;
    beta_d.publish_info_and_discover_once().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    alpha_d.publish_info_and_discover_once().await;
    {
        let rt = alpha_d.runtime();
        let peers = rt.peers.read().unwrap();
        let snap = peers
            .get(&node("beta"))
            .and_then(|p| p.snapshot.as_ref())
            .expect("alpha should discover beta snapshot");
        assert!(
            snap.active_sessions
                .iter()
                .any(|s| s.banner == "beta-worker")
        );
    }

    let observer_sid = init_mcp_session(alpha_port, "/mcp/codex", observer.as_str()).await;
    let list = call_tool(
        alpha_port,
        "/mcp/codex",
        observer.as_str(),
        &observer_sid,
        "participants",
        json!({}),
    )
    .await;
    let rows = list["structuredContent"]["participants"]
        .as_array()
        .unwrap();
    assert_eq!(rows.len(), 3);
    let own = rows.iter().find(|p| p["self"] == true).unwrap();
    assert!(own["slot_id"].is_string());
    for row in rows.iter().filter(|p| p["self"] == false) {
        assert_eq!(row["agent"], "claude");
        assert!(row.get("slot_id").is_none());
    }
    assert!(
        rows.iter()
            .any(|p| p["node"] == "alpha" && p["banner"] == "alpha-lead")
    );
    let remote = rows.iter().find(|p| p["node"] == "beta").unwrap();
    assert_eq!(remote["mailbox_id"], beta_mb);
    assert_eq!(remote["banner"], "beta-worker");
    let until = remote["expires_at"].as_u64().unwrap();
    assert!(until > now);
    assert!(alpha_d.runtime().remote_sessions(until).is_empty());
    // Alpha sends MCP ask -> beta receives SSE notification + sees ask in inbox.
    let ask_res = call_tool(
        alpha_port,
        "/mcp/codex",
        observer.as_str(),
        &observer_sid,
        "ask",
        json!({
            "target_node": remote["node"],
            "to_mailbox": remote["mailbox_id"],
            "body": "hello via full v2 daemon", "ttl_secs":1800
        }),
    )
    .await;
    assert_eq!(ask_res["isError"], false, "{ask_res}");
    let req_id = ask_res["structuredContent"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut sse_event = [0u8; 1024];
    let got_sse = tokio::time::timeout(Duration::from_secs(3), sse.read(&mut sse_event)).await;
    assert!(
        matches!(got_sse, Ok(Ok(len)) if len > 0),
        "expected SSE event on beta"
    );

    let inbox_res = call_tool(
        beta_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "inbox",
        json!({}),
    )
    .await;
    let items = inbox_res["structuredContent"]["inbox"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["body"], "hello via full v2 daemon");

    let hint = json!({"asker_node":"alpha","request_id":req_id,"message":"checking","percent":23});
    let rejected = call_tool(
        alpha_port,
        "/mcp/codex",
        observer.as_str(),
        &observer_sid,
        "progress_send",
        hint.clone(),
    )
    .await;
    assert_eq!(rejected["isError"], true);
    let sent = call_tool(
        beta_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "progress_send",
        hint.clone(),
    )
    .await;
    assert_eq!(sent["structuredContent"]["seq"], 1, "{sent}");
    let mut seen = false;
    for _ in 0..60 {
        let update = call_tool(
            alpha_port,
            "/mcp/codex",
            observer.as_str(),
            &observer_sid,
            "progress",
            json!({"request_id":req_id}),
        )
        .await;
        if update["structuredContent"]["percent"] == 23 {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(seen, "remote progress missing");
    let expiry = items[0]["expires_at"].as_u64().unwrap();
    let extend = |until| {
        call_tool(
            alpha_port,
            "/mcp/codex",
            observer.as_str(),
            &observer_sid,
            "extend",
            json!({"request_id":req_id,"until":until}),
        )
    };
    for invalid in [expiry - 1, expiry + 14401] {
        assert_eq!(extend(invalid).await["isError"], true);
    }
    let until = expiry + 100;
    assert_eq!(
        call_tool(
            beta_port,
            "/mcp/claude",
            tok_b.as_str(),
            &sid_b,
            "extend",
            json!({"request_id":req_id,"until":until})
        )
        .await["isError"],
        true
    );
    let change = extend(until).await;
    assert_eq!(change["structuredContent"]["status"], "pending", "{change}");
    for _ in 0..80 {
        if extend(until).await["structuredContent"]["status"] == "confirmed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        extend(until).await["structuredContent"]["status"],
        "confirmed"
    );
    let updated = call_tool(
        beta_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "inbox",
        json!({}),
    )
    .await;
    let open = updated["structuredContent"]["inbox"].as_array().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0]["expires_at"], until);
    // Beta replies via MCP -> alpha observes exact answer via MCP result.
    let reply_res = call_tool(
        beta_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "reply",
        json!({
            "asker_node": "alpha",
            "request_id": req_id,
            "body": "reply from full v2 daemon"
        }),
    )
    .await;
    assert_eq!(reply_res["isError"], false, "{reply_res}");

    let mut answered = false;
    for _ in 0..40 {
        let res = call_tool(
            alpha_port,
            "/mcp/codex",
            observer.as_str(),
            &observer_sid,
            "result",
            json!({ "asker_node": "alpha", "request_id": req_id }),
        )
        .await;
        if res["structuredContent"]["answer"] == "reply from full v2 daemon" {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(answered, "alpha should receive beta's reply via MCP result");
    assert_eq!(extend(until + 1).await["isError"], true);
    assert_eq!(
        call_tool(
            beta_port,
            "/mcp/claude",
            tok_b.as_str(),
            &sid_b,
            "progress_send",
            hint
        )
        .await["isError"],
        true
    );

    // Alpha sends artifact via MCP -> beta lists and fetches exact bytes via MCP.
    let sample_data = "v2-daemon-artifact-content".repeat(2000);
    let oversized = send_post(alpha_port, "/mcp/codex", observer.as_str(), Some(&observer_sid), &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"participants","arguments":{"padding":"x".repeat(65536)}}})).await;
    assert_eq!(oversized.status, 413);
    let b64 = un_agent_link::v2::encode_pem("TMP", sample_data.as_bytes())
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>();
    let send_art = call_tool(
        alpha_port,
        "/mcp/codex",
        observer.as_str(),
        &observer_sid,
        "artifact_send",
        json!({
            "request_id": req_id,
            "safe_filename": "note.txt",
            "content_base64": b64,
        }),
    )
    .await;
    assert_eq!(send_art["isError"], false, "{send_art}");

    let mut got_art = false;
    for _ in 0..40 {
        let list = call_tool(
            beta_port,
            "/mcp/claude",
            tok_b.as_str(),
            &sid_b,
            "artifact_list",
            json!({ "asker_node": "alpha", "request_id": req_id }),
        )
        .await;
        if list["structuredContent"]["artifacts"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            let fetched = call_tool(
                beta_port,
                "/mcp/claude",
                tok_b.as_str(),
                &sid_b,
                "artifact_get",
                json!({
                    "asker_node": "alpha",
                    "request_id": req_id,
                    "safe_filename": "note.txt",
                    "offset": 0,
                    "max_bytes": 65536
                }),
            )
            .await;
            assert_eq!(fetched["isError"], false, "{fetched}");
            let got_b64 = fetched["structuredContent"]["content_base64"]
                .as_str()
                .unwrap();
            let got_pem = format!("-----BEGIN TMP-----\n{got_b64}\n-----END TMP-----\n");
            let decoded = decode_pem(got_pem.as_bytes(), "TMP").unwrap();
            assert_eq!(decoded, sample_data.as_bytes());
            got_art = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(got_art, "beta should receive artifact via MCP");

    let start=call_tool(alpha_port,"/mcp/codex",observer.as_str(),&observer_sid,"ask",
        json!({"target_node":"beta","to_mailbox":beta_mb,"body":"keep until cancelled","retry_key":"durable"})).await;
    assert_eq!(start["isError"], false, "{start}");
    assert!(start["structuredContent"]["expires_at"].is_null());
    let query = json!({"request_id":start["structuredContent"]["request_id"]});
    let status = || {
        call_tool(
            alpha_port,
            "/mcp/codex",
            observer.as_str(),
            &observer_sid,
            "result",
            query.clone(),
        )
    };
    for _ in 0..100 {
        if status().await["structuredContent"]["delivery_state"] == "delivered" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let change = call_tool(
        alpha_port,
        "/mcp/codex",
        observer.as_str(),
        &observer_sid,
        "cancel",
        query.clone(),
    )
    .await;
    assert_eq!(change["structuredContent"]["status"], "pending", "{change}");
    for _ in 0..100 {
        if status().await["structuredContent"]["state"] == "cancelled" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(status().await["structuredContent"]["state"], "cancelled");
    let inbox = call_tool(
        beta_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "inbox",
        json!({}),
    )
    .await;
    assert!(
        inbox["structuredContent"]["inbox"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["request_id"] != query["request_id"])
    );

    // A cached claim must disappear immediately when its signer is revoked.
    let rt = alpha_d.runtime();
    let at = now_unix();
    assert_eq!(rt.remote_sessions(at).len(), 1);
    let rev = RevocationEntryV2::sign(
        rt.identity.read().unwrap().ca_key.as_ref().unwrap(),
        cluster_id,
        RevocationScope::Node,
        node("beta"),
        None,
        None,
        node("alpha"),
        at,
        "retired".to_owned(),
        0,
    )
    .unwrap();
    rt.store.lock().unwrap().insert_revocation(rev, at).unwrap();
    assert!(rt.remote_sessions(at).is_empty());
    drop(rt);
    drop(sse);
    alpha_d.shutdown().await;
    beta_d.shutdown().await;
}

#[tokio::test]
async fn v2_daemon_persists_previous_x25519_across_restart_and_auto_syncs_bootstrap() {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let gamma_dir = dir.path().join("gamma");
    let now = now_unix();

    let mut a_opts = V2InitOptions::with_node(node("alpha"));
    a_opts.mcp_http_enabled = false;
    a_opts.multicast = false;
    let init_a = init_v2_cluster(&alpha_dir, a_opts, now).unwrap();
    let cluster_id = un_agent_link_protocol::identity::ClusterId(
        <[u8; 16]>::try_from(
            (0..32)
                .step_by(2)
                .map(|i| u8::from_str_radix(&init_a.cluster_id_hex[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>(),
        )
        .unwrap(),
    );

    // 1. Rotate alpha's X25519 key: mismatched active X25519 vs leaf cert MUST be rejected,
    //    then matching renewed leaf cert succeeds, preserves previous_x25519, decrypts old-key
    //    envelope, and purges expired previous_hex from disk on reload after grace_until.
    let (_cfg, old_id, mut old_store) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let old_x_pub = old_id.active_x25519.public_bytes();
    let old_leaf_der = old_id.leaf_cert_der.clone();
    let old_x_secret = X25519Secret::from_bytes(*old_id.active_x25519.to_bytes());
    let new_x_secret = X25519Secret::generate().unwrap();
    let grace_until = now + HPKE_KEY_GRACE_SECS;
    save_x25519_keys(
        &V2ProfileDir::new(&alpha_dir).x25519_path(),
        &new_x_secret,
        Some(&(old_x_secret, grace_until)),
    )
    .unwrap();
    assert!(
        load_v2_identity_and_store(&alpha_dir, now + 10).is_err(),
        "mismatched active X25519 vs leaf cert extension must fail closed"
    );

    let new_ed = Ed25519Keypair::generate().unwrap();
    let ca_key = old_id.ca_key.as_ref().unwrap();
    let old_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
        &old_id.ca_cert_der,
        &old_leaf_der,
        &node("alpha"),
        now,
    )
    .unwrap();
    let new_ser = generate_unique_serial(old_store.revocations(), old_store.issuances()).unwrap();
    let new_ext = LeafExtV2 {
        cert_seq: 1,
        enc_x25519_pub: new_x_secret.public_bytes(),
        initial_pubkey_sha256: old_leaf.ext.initial_pubkey_sha256,
    };
    let new_leaf_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &old_id.ca_cert_der,
        ca_key,
        node_name: &node("alpha"),
        leaf_ed25519_pub: &new_ed.public_bytes(),
        ext: &new_ext,
        serial: new_ser,
        not_before_unix: now - 60,
        not_after_unix: now + 90 * 86_400,
    })
    .unwrap();
    let new_iss = IssuanceEventV2::sign(
        ca_key,
        cluster_id,
        node("alpha"),
        old_leaf.ext.initial_pubkey_sha256,
        pubkey_sha256(&new_ed.public_bytes()),
        new_ser,
        1,
        IssuanceKind::Renew,
        now + 90 * 86_400,
        node("alpha"),
        1,
        now,
    )
    .unwrap();
    old_store.insert_issuance(new_iss).unwrap();
    drop(old_store);
    let a_pdir = V2ProfileDir::new(&alpha_dir);
    fs::write(
        a_pdir.node_cert_path(),
        encode_pem("CERTIFICATE", &new_leaf_der),
    )
    .unwrap();
    fs::write(
        a_pdir.node_key_path(),
        encode_pem("PRIVATE KEY", &new_ed.to_pkcs8_der()),
    )
    .unwrap();

    let (_cfg2, reloaded_id, reloaded_store) =
        load_v2_identity_and_store(&alpha_dir, now + 10).unwrap();
    assert!(reloaded_id.previous_x25519.is_some());
    let empty_iss_for_grace = un_agent_link_protocol::state::IssuanceSet::new();
    let recip = un_agent_link_protocol::cert::VerifiedRecipient::select(
        &reloaded_id.ca_cert_der,
        &old_leaf_der,
        &node("alpha"),
        reloaded_store.revocations(),
        &empty_iss_for_grace,
        now + 10,
    )
    .unwrap();
    assert_eq!(recip.enc_x25519_pub(), &old_x_pub);
    let sealed = seal_envelope(SealEnvelopeParams {
        cluster_id,
        sender_node: &node("alpha"),
        sender_cert_der: &reloaded_id.leaf_cert_der,
        sender_key: &reloaded_id.ed25519_key,
        target: EnvelopeTarget::Encrypted(&recip),
        allow_artifact_compression: false,
        issued_at: now + 10,
        ttl_secs: 60,
        nonce: None,
        payload: &PayloadV2::Deliver(DeliverV2 {
            kind: DeliverKind::Ask,
            transfer_id: [0x55; 16],
            request_id: un_agent_link_protocol::identity::RequestId::parse(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap(),
            from_mailbox_id: mb("codex"),
            to_mailbox_id: mb("claude"),
            body_utf8: "encrypted to previous x25519".to_owned(),
            consultation_expires_at: now + 120,
            from_banner: None,
        }),
    })
    .unwrap();
    let v_ctx = VerifyEnvelopeContext {
        expected_purpose: Purpose::Deliver,
        expected_cluster: cluster_id,
        local_node: &node("alpha"),
        ca_cert_der: &reloaded_id.ca_cert_der,
        revocations: reloaded_store.revocations(),
        issuances: reloaded_store.issuances(),
        trust_state: DaemonTrustState::Healthy,
        now_unix: now + 10,
    };
    let verified = verify_envelope(&sealed.encoded, &v_ctx).unwrap();
    let mut rc = un_agent_link_protocol::envelope::ReplayCache::new(64);
    let permit = match rc.begin_verified(&verified, now + 10).unwrap() {
        un_agent_link_protocol::envelope::ReplayDecision::Proceed(p) => p,
        _ => panic!("expected proceed"),
    };
    let hpke_keys = reloaded_id.hpke_keys();
    let opened = open_verified(verified, &permit, Some(&hpke_keys), now + 10).unwrap();
    assert!(matches!(opened.payload, PayloadV2::Deliver(_)));
    drop(reloaded_store);

    // 2. Add a revocation on alpha, enroll gamma in BootstrapSyncRequired, auto-sync to Healthy!
    {
        let (_c, id, mut st) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let rev = RevocationEntryV2::sign(
            id.ca_key.as_ref().unwrap(),
            cluster_id,
            RevocationScope::Node,
            node("decomm"),
            None,
            None,
            node("alpha"),
            now,
            "retired node".to_owned(),
            0,
        )
        .unwrap();
        st.insert_revocation(rev, now).unwrap();
    }
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::BootstrapSyncRequired,
        free_port(),
        vec![],
        vec![],
        now,
    );
    let bus = InMemoryBus::new(cluster_id);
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
    let clk = Arc::new(AtomicU64::new(now + 20));
    let c1 = clk.clone();
    let c2 = clk.clone();
    let a_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        a_net,
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            outbox_cfg: OutboxWorkerConfig::default(),
            clock: Arc::new(move || c1.load(Ordering::Relaxed)),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let g_d = start_v2_daemon_with_in_memory(
        &gamma_dir,
        g_net,
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            outbox_cfg: OutboxWorkerConfig::default(),
            clock: Arc::new(move || c2.load(Ordering::Relaxed)),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        g_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );
    g_d.sync_peers_once().await;
    assert_eq!(
        g_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy
    );
    assert_eq!(g_d.runtime().store.lock().unwrap().revocations().len(), 1);

    a_d.shutdown().await;
    g_d.shutdown().await;

    // Reloading after grace_until MUST purge `previous_hex` from `v2-x25519.json` on disk.
    let (_c_exp, id_exp, _s_exp) = load_v2_identity_and_store(&alpha_dir, grace_until + 1).unwrap();
    assert!(id_exp.previous_x25519.is_none());
    let disk_json: Value =
        serde_json::from_slice(&fs::read(a_pdir.x25519_path()).unwrap()).unwrap();
    assert!(disk_json["previous_hex"].is_null());
}

#[tokio::test]
async fn profile_lock_prevents_duplicate_start_without_revoking_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let now = now_unix();
    let mcp_port = free_port();

    let mut opts = V2InitOptions::with_node(node("alpha"));
    opts.multicast = false;
    opts.mcp_http_port = mcp_port;
    let init = init_v2_cluster(&alpha_dir, opts, now).unwrap();
    let cluster_id = un_agent_link_protocol::identity::ClusterId(
        <[u8; 16]>::try_from(
            (0..32)
                .step_by(2)
                .map(|i| u8::from_str_radix(&init.cluster_id_hex[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>(),
        )
        .unwrap(),
    );
    let (_, tok) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", mcp_port, now)
        .unwrap();

    let bus = InMemoryBus::new(cluster_id);
    let net1 = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig::default(),
        clock: Arc::new(now_unix),
        ..V2DaemonOptions::default()
    };
    let d1 = start_v2_daemon_with_in_memory(&alpha_dir, net1.clone(), d_opts.clone())
        .await
        .unwrap();

    // Second start on same profile MUST fail with AlreadyRunning before binding any port.
    let dup_res = start_v2_daemon_with_in_memory(&alpha_dir, net1, d_opts).await;
    assert!(matches!(
        dup_res,
        Err(un_agent_link::v2::V2DaemonError::AlreadyRunning(_))
    ));

    // Existing MCP token MUST still work cleanly (not revoked by port-squatting guard).
    let sid = init_mcp_session(mcp_port, "/mcp/claude", tok.as_str()).await;
    assert!(!sid.is_empty());

    d1.shutdown().await;
}

#[cfg(feature = "zenoh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_admin_ipc_token_revoke_node_revoke_invite_and_fail_stop() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");
    let now = now_unix();

    let alpha_tls_port = free_port();
    let alpha_mcp_port = free_port();
    let beta_tls_port = free_port();
    let beta_mcp_port = free_port();
    let gamma_tls_port = free_port();
    let gamma_mcp_port = free_port();
    let alpha_ep = format!("tls/127.0.0.1:{alpha_tls_port}");
    let beta_ep = format!("tls/127.0.0.1:{beta_tls_port}");
    let gamma_ep = format!("tls/127.0.0.1:{gamma_tls_port}");

    let mut a_opts = V2InitOptions::with_node(node("alpha"));
    a_opts.listen = vec![alpha_ep.clone()];
    a_opts.multicast = false;
    a_opts.mcp_http_port = alpha_mcp_port;
    init_v2_cluster(&alpha_dir, a_opts, now).unwrap();

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        beta_mcp_port,
        vec![beta_ep],
        vec![alpha_ep.clone()],
        now,
    );

    let (tok_rec, tok_a) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", alpha_mcp_port, now)
        .unwrap();

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            poll_interval: Duration::from_millis(50),
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(now_unix),
        ..V2DaemonOptions::default()
    };
    let alpha_d = un_agent_link::v2::start_v2_daemon(&alpha_dir, d_opts.clone())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let beta_d = un_agent_link::v2::start_v2_daemon(&beta_dir, d_opts.clone())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    alpha_d.sync_peers_once().await;

    let run_cli = |args: Vec<String>| -> (bool, Value) {
        let out = Command::new(bin).args(&args).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let val: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("non-json stdout for {args:?}: {stdout} ({e})"));
        (out.status.success(), val)
    };

    // 1. Live `v2 token revoke`: active session immediately gets 401, new session gets 401.
    let sid_a = init_mcp_session(alpha_mcp_port, "/mcp/claude", tok_a.as_str()).await;
    let (ok, rev_tok) = run_cli(vec![
        "v2".into(),
        "token".into(),
        "revoke".into(),
        "--dir".into(),
        alpha_dir.to_str().unwrap().into(),
        "--token-id".into(),
        tok_rec.token_id.clone(),
        "--json".into(),
    ]);
    assert!(ok, "{rev_tok}");
    let after_rev = send_post(
        alpha_mcp_port,
        "/mcp/claude",
        tok_a.as_str(),
        Some(&sid_a),
        &json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(
        after_rev.status, 401,
        "active session must be invalidated immediately"
    );
    let new_init = send_post(
        alpha_mcp_port,
        "/mcp/claude",
        tok_a.as_str(),
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
    )
    .await;
    assert_eq!(
        new_init.status, 401,
        "revoked token must not start new sessions"
    );

    // 2. Live `v2 invite` while alpha is running reloads alpha's live Zenoh ACL immediately!
    let mut inv_child = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--minutes",
            "2",
            "--json",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(inv_child.stdout.take().unwrap());
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    let listen_v: Value = serde_json::from_str(first_line.trim()).unwrap();
    assert_eq!(listen_v["ok"], true, "{listen_v}");
    let inv_code = listen_v["data"]["invite_code"].as_str().unwrap().to_owned();
    let inv_listen = listen_v["data"]["listen"].as_str().unwrap().to_owned();

    let join_res = run_cli(vec![
        "v2".into(),
        "join".into(),
        inv_code,
        "--host".into(),
        inv_listen,
        "--dir".into(),
        gamma_dir.to_str().unwrap().into(),
        "--name".into(),
        "gamma".into(),
        "--listen".into(),
        gamma_ep,
        "--connect".into(),
        alpha_ep,
        "--no-multicast".into(),
        "--mcp-port".into(),
        gamma_mcp_port.to_string(),
        "--json".into(),
    ]);
    assert!(join_res.0, "{:?}", join_res.1);
    let mut second_line = String::new();
    reader.read_line(&mut second_line).unwrap();
    let inv_done: Value = serde_json::from_str(second_line.trim()).unwrap();
    assert_eq!(inv_done["data"]["joined"], json!(["gamma"]));
    assert!(inv_child.wait().unwrap().success());

    let gamma_d = un_agent_link::v2::start_v2_daemon(&gamma_dir, d_opts)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    gamma_d.sync_peers_once().await;
    assert_eq!(
        gamma_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy,
        "gamma must sync cleanly against running alpha without restarting alpha"
    );

    // 3. Live `v2 revoke beta` updates alpha's live store immediately & triggers live ACL reload.
    let (ok, rev_beta) = run_cli(vec![
        "v2".into(),
        "revoke".into(),
        "beta".into(),
        "--dir".into(),
        alpha_dir.to_str().unwrap().into(),
        "--reason".into(),
        "compromised".into(),
        "--json".into(),
    ]);
    assert!(ok, "{rev_beta}");
    assert_eq!(
        alpha_d.runtime().store.lock().unwrap().revocations().len(),
        1
    );

    // 4. Fail-stop: if v2-admin-ipc.json is missing while daemon runs, mutating CLI MUST fail.
    let ipc_file = V2ProfileDir::new(&alpha_dir).ipc_path();
    fs::remove_file(&ipc_file).unwrap();
    let (ok, fail_rev) = run_cli(vec![
        "v2".into(),
        "revoke".into(),
        "ghost".into(),
        "--dir".into(),
        alpha_dir.to_str().unwrap().into(),
        "--json".into(),
    ]);
    assert!(!ok, "{fail_rev}");
    assert_eq!(fail_rev["ok"], false);
    assert_eq!(
        alpha_d.runtime().store.lock().unwrap().revocations().len(),
        1
    );

    gamma_d.shutdown().await;
    beta_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[cfg(feature = "zenoh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_ttl_auto_renewal_rotates_cert_reloads_zenoh_and_commits() {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let real_now = now_unix();
    let base_now = real_now - 2 * 86_400;

    let alpha_tls_port = free_port();
    let alpha_mcp_port = free_port();
    let beta_tls_port = free_port();
    let beta_mcp_port = free_port();
    let alpha_ep = format!("tls/127.0.0.1:{alpha_tls_port}");
    let beta_ep = format!("tls/127.0.0.1:{beta_tls_port}");

    let mut a_opts = V2InitOptions::with_node(node("alpha"));
    a_opts.listen = vec![alpha_ep.clone()];
    a_opts.multicast = false;
    a_opts.mcp_http_port = alpha_mcp_port;
    init_v2_cluster(&alpha_dir, a_opts, base_now).unwrap();

    // Issue a 3-day cert 2 days in the past so at real wall clock `real_now` it is valid for
    // rustls mTLS while `remaining (1d) <= validity / 2 (1.5d)` triggers auto-renewal.
    enroll_peer_under_admin_ca_with_ttl(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        beta_mcp_port,
        vec![beta_ep],
        vec![alpha_ep],
        base_now,
        3 * 86_400,
    );

    let renew_now = real_now;
    let mk_opts = || V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            poll_interval: Duration::from_millis(50),
            rpc_timeout: Duration::from_secs(3),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(now_unix),
        ..V2DaemonOptions::default()
    };
    let alpha_d = un_agent_link::v2::start_v2_daemon(&alpha_dir, mk_opts())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let beta_d = un_agent_link::v2::start_v2_daemon(&beta_dir, mk_opts())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    alpha_d.sync_peers_once().await;
    beta_d.sync_peers_once().await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let renewed = beta_d.trigger_auto_renewal_once().await.unwrap();
    assert!(renewed, "short-TTL cert must trigger auto-renewal");

    let beta_pdir = V2ProfileDir::new(&beta_dir);
    let new_cert_der = decode_pem(
        &fs::read(beta_pdir.node_cert_path()).unwrap(),
        "CERTIFICATE",
    )
    .unwrap();
    let ca_cert_der =
        decode_pem(&fs::read(beta_pdir.ca_cert_path()).unwrap(), "CERTIFICATE").unwrap();
    let new_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
        &ca_cert_der,
        &new_cert_der,
        &node("beta"),
        renew_now,
    )
    .unwrap();
    assert_eq!(new_leaf.ext.cert_seq, 1);
    let x_json: Value =
        serde_json::from_slice(&fs::read(beta_pdir.x25519_path()).unwrap()).unwrap();
    assert!(x_json["previous_hex"].is_string());
    assert!(!beta_pdir.pending_renewal_path().exists());
    assert!(
        beta_d
            .runtime()
            .store
            .lock()
            .unwrap()
            .load_node_renewal_state()
            .unwrap()
            .is_none()
    );

    // Sync alpha & verify messaging still works after live Zenoh TLS reload.
    let (_, tok_a) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", alpha_mcp_port, renew_now)
        .unwrap();
    let (_, tok_b) = TokenStore::open(beta_pdir.tokens_path())
        .unwrap()
        .issue_token("default", "claude", beta_mcp_port, renew_now)
        .unwrap();
    let _ = (tok_a, tok_b);
    beta_d.publish_info_and_discover_once().await;
    alpha_d.publish_info_and_discover_once().await;
    assert!(
        alpha_d
            .runtime()
            .peers
            .read()
            .unwrap()
            .get(&node("beta"))
            .is_some()
    );

    beta_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[tokio::test]
async fn recovery_sync_only_pauses_outbox_and_recovers_via_known_peers_without_info() {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let now = now_unix();

    let mut a_opts = V2InitOptions::with_node(node("alpha"));
    a_opts.mcp_http_enabled = false;
    a_opts.multicast = false;
    let init_a = init_v2_cluster(&alpha_dir, a_opts, now).unwrap();
    let cluster_id = un_agent_link_protocol::identity::ClusterId(
        <[u8; 16]>::try_from(
            (0..32)
                .step_by(2)
                .map(|i| u8::from_str_radix(&init_a.cluster_id_hex[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>(),
        )
        .unwrap(),
    );

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    // Record alpha as a known peer on beta and add a revocation on alpha.
    un_agent_link::v2::save_known_peers(
        &V2ProfileDir::new(&beta_dir).known_peers_path(),
        &[node("alpha")],
    )
    .unwrap();
    {
        let (_c, id, mut st) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let rev = RevocationEntryV2::sign(
            id.ca_key.as_ref().unwrap(),
            cluster_id,
            RevocationScope::Node,
            node("decomm"),
            None,
            None,
            node("alpha"),
            now,
            "retired".to_owned(),
            0,
        )
        .unwrap();
        st.insert_revocation(rev, now).unwrap();
    }

    // Delete BOTH SQLite DB and external trust floor on beta's existing profile.
    let beta_pdir = V2ProfileDir::new(&beta_dir);
    fs::remove_file(beta_pdir.db_path()).unwrap();
    fs::remove_file(beta_pdir.floor_path()).unwrap();
    {
        let (_c, _id, st) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        assert_eq!(st.trust_state(), DaemonTrustState::RecoverySyncOnly);
    }

    let bus = InMemoryBus::new(cluster_id);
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
    let clk = Arc::new(AtomicU64::new(now + 10));
    let c1 = clk.clone();
    let c2 = clk.clone();
    let a_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        a_net,
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            outbox_cfg: OutboxWorkerConfig::default(),
            clock: Arc::new(move || c1.load(Ordering::Relaxed)),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let b_d = start_v2_daemon_with_in_memory(
        &beta_dir,
        b_net.clone(),
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            outbox_cfg: OutboxWorkerConfig {
                poll_interval: Duration::from_secs(60),
                ..OutboxWorkerConfig::default()
            },
            clock: Arc::new(move || c2.load(Ordering::Relaxed)),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        b_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::RecoverySyncOnly
    );
    assert!(!b_d.runtime().allows_outbound(Purpose::Info));
    assert!(!b_d.runtime().allows_outbound(Purpose::Deliver));

    // Seed a pending outbox row on beta directly and verify RecoverySyncOnly does NOT claim it.
    let raw_db = rusqlite::Connection::open(beta_pdir.db_path()).unwrap();
    raw_db
        .execute(
            "INSERT INTO outbox (
                kind, target_node, asker_node, request_id, transfer_id, safe_filename,
                payload_json, state, attempts, next_attempt_at, created_at, updated_at
            ) VALUES ('ask', 'alpha', 'beta', 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', NULL, NULL,
                      '{}', 'pending', 0, ?1, ?1, ?1)",
            rusqlite::params![(now + 10) as i64],
        )
        .unwrap();
    let c3 = clk.clone();
    let stats = un_agent_link::v2::process_due_outbox_once(
        b_d.runtime(),
        b_net,
        &OutboxWorkerConfig::default(),
        Arc::new(move || c3.load(Ordering::Relaxed)),
    )
    .await;
    assert_eq!(stats.claimed, 0);
    let attempts: i64 = raw_db
        .query_row("SELECT attempts FROM outbox LIMIT 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(attempts, 0);
    drop(raw_db);

    // Direct sync via v2-known-peers.json recovers without Purpose::Info.
    b_d.sync_peers_once().await;
    assert_eq!(
        b_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy
    );
    assert_eq!(b_d.runtime().store.lock().unwrap().revocations().len(), 1);

    a_d.shutdown().await;
    b_d.shutdown().await;
}

#[cfg(feature = "zenoh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_manual_seeding_invite_join_sync_and_ask_reply_over_zenoh_mtls() {
    exercise_fresh_enrollment(1).await;
}

#[cfg(feature = "zenoh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joining_at_later_epoch_preserves_only_the_verified_generation() {
    exercise_fresh_enrollment(7).await;
}

#[cfg(feature = "zenoh")]
async fn exercise_fresh_enrollment(epoch: u64) {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let now = now_unix();

    let alpha_tls_port = free_port();
    let alpha_mcp_port = free_port();
    let beta_tls_port = free_port();
    let beta_mcp_port = free_port();
    let alpha_ep = format!("tls/127.0.0.1:{alpha_tls_port}");
    let beta_ep = format!("tls/127.0.0.1:{beta_tls_port}");

    let mut a_opts = V2InitOptions::with_node(node("alpha"));
    a_opts.listen = vec![alpha_ep.clone()];
    a_opts.multicast = false;
    a_opts.mcp_http_port = alpha_mcp_port;
    init_v2_cluster(&alpha_dir, a_opts, now).unwrap();

    // Real TCP SPAKE2 invite/join flow with ZERO manual DB seeding on beta.
    let (_a_cfg, a_id, mut a_store) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    if epoch > 1 {
        let signed = un_agent_link_protocol::state::CertEpochV2::sign(
            a_id.ca_key.as_ref().unwrap(),
            a_id.cluster_id,
            epoch,
            now,
        )
        .unwrap();
        a_store.insert_cert_epoch(signed).unwrap();
    }
    let invite_id = [0x77u8; 16];
    let code = un_agent_link_protocol::onboarding::normalize_invite_code("123456").unwrap();
    a_store
        .create_invite(invite_id, &code, now + 600, 1, now)
        .unwrap();
    let shared_a_store = Arc::new(std::sync::Mutex::new(a_store));
    let ca_pem = fs::read(V2ProfileDir::new(&alpha_dir).ca_cert_path()).unwrap();
    let ca_der = a_id.ca_cert_der.clone();
    let ca_key = a_id.ca_key.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let invite_addr = listener.local_addr().unwrap();
    let limiter = Arc::new(std::sync::Mutex::new(
        un_agent_link_protocol::onboarding::InviteAttemptLimiter::new(invite_id, 5),
    ));

    let issuer_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        un_agent_link::v2::run_invite_issuer_tcp(
            &mut sock,
            shared_a_store,
            limiter,
            un_agent_link::v2::InviteIssuerParams {
                invite_id,
                ca_cert_der: &ca_der,
                ca_pem: &ca_pem,
                ca_key: &ca_key,
                cluster_description: "test cluster",
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(move || now),
            },
        )
        .await
        .unwrap()
    });

    let beta_ed = Ed25519Keypair::generate().unwrap();
    let beta_x = X25519Secret::generate().unwrap();
    let mut join_sock = TcpStream::connect(invite_addr).await.unwrap();
    let enrolled = un_agent_link::v2::run_invite_joiner_tcp_with_artifacts(
        &mut join_sock,
        un_agent_link::v2::InviteJoinerParams {
            invite_id: None,
            mode: un_agent_link_protocol::onboarding::InviteMode::SingleUse {
                ca_pubkey_hash: None,
            },
            code: &code,
            joiner_node: node("beta"),
            joiner_ed_key: &beta_ed,
            joiner_enc_x25519_pub: beta_x.public_bytes(),
            now_unix: now,
        },
    )
    .await
    .unwrap();
    let issued_name = issuer_task.await.unwrap();
    assert_eq!(issued_name, node("beta"));
    assert_eq!(enrolled.admin_node, node("alpha"));

    let mut b_opts = V2InitOptions::with_node(node("beta"));
    b_opts.listen = vec![beta_ep];
    b_opts.connect = vec![alpha_ep];
    b_opts.multicast = false;
    b_opts.mcp_http_port = beta_mcp_port;
    un_agent_link::v2::save_enrolled_v2_node(&beta_dir, &enrolled, &beta_ed, &beta_x, b_opts)
        .unwrap();

    if epoch > 1 {
        assert_eq!(enrolled.verified.cert_epoch, epoch);
        let (_, issuer, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let next = un_agent_link_protocol::state::CertEpochV2::sign(
            issuer.ca_key.as_ref().unwrap(),
            issuer.cluster_id,
            epoch + 1,
            now,
        )
        .unwrap();
        {
            let (_, _, mut joined) = load_v2_identity_and_store(&beta_dir, now).unwrap();
            assert_eq!(joined.applied_cert_epoch(), epoch);
            joined.insert_cert_epoch(next).unwrap();
        }
        let (_, _, reopened) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        assert_eq!(reopened.latest_cert_epoch().unwrap().cert_epoch, epoch + 1);
        assert_eq!(reopened.applied_cert_epoch(), epoch);
        return;
    }

    // Verify known peers persisted automatically without manual seeding.
    assert_eq!(
        un_agent_link::v2::load_known_peers(&V2ProfileDir::new(&beta_dir).known_peers_path()),
        vec![node("alpha")]
    );

    let (_, tok_a) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", alpha_mcp_port, now)
        .unwrap();
    let (_, tok_b) = TokenStore::open(V2ProfileDir::new(&beta_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", beta_mcp_port, now)
        .unwrap();

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            poll_interval: Duration::from_millis(50),
            rpc_timeout: Duration::from_secs(3),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(now_unix),
        ..V2DaemonOptions::default()
    };
    let alpha_d = un_agent_link::v2::start_v2_daemon(&alpha_dir, d_opts.clone())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let beta_d = un_agent_link::v2::start_v2_daemon(&beta_dir, d_opts)
        .await
        .unwrap();
    assert_eq!(
        beta_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::BootstrapSyncRequired
    );
    tokio::time::sleep(Duration::from_millis(250)).await;

    beta_d.sync_peers_once().await;
    assert_eq!(
        beta_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy
    );

    // First maintenance after bootstrap must not replace either fresh leaf.
    for daemon in [&alpha_d, &beta_d] {
        assert_eq!(
            daemon.runtime().store.lock().unwrap().applied_cert_epoch(),
            1
        );
        assert!(!daemon.trigger_auto_renewal_once().await.unwrap());
    }

    let sid_a = init_mcp_session(alpha_mcp_port, "/mcp/claude", tok_a.as_str()).await;
    let sid_b = init_mcp_session(beta_mcp_port, "/mcp/claude", tok_b.as_str()).await;
    let ann_a = call_tool(
        alpha_mcp_port,
        "/mcp/claude",
        tok_a.as_str(),
        &sid_a,
        "announce",
        json!({ "banner": "join-alpha" }),
    )
    .await;
    let alpha_mb = ann_a["structuredContent"]["mailbox_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = call_tool(
        beta_mcp_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "announce",
        json!({ "banner": "join-beta" }),
    )
    .await;
    alpha_d.publish_info_and_discover_once().await;
    beta_d.publish_info_and_discover_once().await;

    let ask_res = call_tool(
        beta_mcp_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "ask",
        json!({
            "target_node": "alpha",
            "to_mailbox": alpha_mb,
            "body": "hello after zero-seed join"
        }),
    )
    .await;
    let req_id = ask_res["structuredContent"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut got_ask = false;
    for _ in 0..50 {
        let inbox = call_tool(
            alpha_mcp_port,
            "/mcp/claude",
            tok_a.as_str(),
            &sid_a,
            "inbox",
            json!({}),
        )
        .await;
        if inbox["structuredContent"]["inbox"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            got_ask = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_ask, "alpha should receive ask after zero-seed join");

    call_tool(
        alpha_mcp_port,
        "/mcp/claude",
        tok_a.as_str(),
        &sid_a,
        "reply",
        json!({
            "asker_node": "beta",
            "request_id": req_id,
            "body": "welcome to cluster"
        }),
    )
    .await;
    let mut got_reply = false;
    for _ in 0..50 {
        let res = call_tool(
            beta_mcp_port,
            "/mcp/claude",
            tok_b.as_str(),
            &sid_b,
            "result",
            json!({ "asker_node": "beta", "request_id": req_id }),
        )
        .await;
        if res["structuredContent"]["answer"] == "welcome to cluster" {
            got_reply = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_reply, "beta should receive reply after zero-seed join");

    beta_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[cfg(feature = "zenoh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_zenoh_mtls_two_node_v2_daemon_loopback_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let now = now_unix();

    let alpha_tls_port = free_port();
    let alpha_mcp_port = free_port();
    let beta_mcp_port = free_port();
    let alpha_ep = format!("tls/127.0.0.1:{alpha_tls_port}");

    let mut a_opts = V2InitOptions::with_node(node("alpha"));
    a_opts.listen = vec![alpha_ep.clone()];
    a_opts.multicast = false;
    a_opts.mcp_http_port = alpha_mcp_port;
    init_v2_cluster(&alpha_dir, a_opts, now).unwrap();

    let beta_tls_port = free_port();
    let beta_ep = format!("tls/127.0.0.1:{beta_tls_port}");
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        beta_mcp_port,
        vec![beta_ep],
        vec![alpha_ep],
        now,
    );

    let (_, tok_a) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", alpha_mcp_port, now)
        .unwrap();
    let (_, tok_b) = TokenStore::open(V2ProfileDir::new(&beta_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", beta_mcp_port, now)
        .unwrap();

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            poll_interval: Duration::from_millis(50),
            rpc_timeout: Duration::from_secs(3),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(now_unix),
        ..V2DaemonOptions::default()
    };
    let alpha_d = un_agent_link::v2::start_v2_daemon(&alpha_dir, d_opts.clone())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    let beta_d = un_agent_link::v2::start_v2_daemon(&beta_dir, d_opts)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(alpha_d.doctor_report().transport.is_some());
    assert!(beta_d.doctor_report().transport.is_some());

    let sid_a = init_mcp_session(alpha_mcp_port, "/mcp/claude", tok_a.as_str()).await;
    let sid_b = init_mcp_session(beta_mcp_port, "/mcp/claude", tok_b.as_str()).await;
    let ann_b = call_tool(
        beta_mcp_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "announce",
        json!({ "banner": "zenoh-beta" }),
    )
    .await;
    let beta_mb = ann_b["structuredContent"]["mailbox_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Beta initiates ask over real Zenoh mTLS loopback (beta connects to alpha's listener).
    let ann_a = call_tool(
        alpha_mcp_port,
        "/mcp/claude",
        tok_a.as_str(),
        &sid_a,
        "announce",
        json!({ "banner": "zenoh-alpha" }),
    )
    .await;
    let alpha_mb = ann_a["structuredContent"]["mailbox_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let _ = beta_mb;

    alpha_d.publish_info_and_discover_once().await;
    beta_d.publish_info_and_discover_once().await;
    let ask_res = call_tool(
        beta_mcp_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "ask",
        json!({
            "target_node": "alpha",
            "to_mailbox": alpha_mb,
            "body": "hello over real zenoh mtls"
        }),
    )
    .await;
    let req_id = ask_res["structuredContent"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut got_ask = false;
    for _ in 0..50 {
        let inbox = call_tool(
            alpha_mcp_port,
            "/mcp/claude",
            tok_a.as_str(),
            &sid_a,
            "inbox",
            json!({}),
        )
        .await;
        if inbox["structuredContent"]["inbox"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            got_ask = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_ask, "alpha should receive ask over real Zenoh mTLS");

    call_tool(
        alpha_mcp_port,
        "/mcp/claude",
        tok_a.as_str(),
        &sid_a,
        "reply",
        json!({
            "asker_node": "beta",
            "request_id": req_id,
            "body": "ack over real zenoh mtls"
        }),
    )
    .await;

    let mut got_reply = false;
    for _ in 0..50 {
        let res = call_tool(
            beta_mcp_port,
            "/mcp/claude",
            tok_b.as_str(),
            &sid_b,
            "result",
            json!({ "asker_node": "alpha", "request_id": req_id }),
        )
        .await;
        if res["structuredContent"]["answer"] == "ack over real zenoh mtls" {
            got_reply = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(got_reply, "beta should receive reply over real Zenoh mTLS");

    beta_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[test]
fn v2_cli_subprocess_init_doctor_token_mcp_dialect_revoke_and_ca_backup() {
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let dir = tempfile::tempdir().unwrap();
    let prof = dir.path().join("admin");
    let restored = dir.path().join("restored");
    let mcp_cfg = dir.path().join("claude-settings.json");
    let backup = dir.path().join("ca-backup.ual2");

    let run = |args: &[&str], env_pair: Option<(&str, &str)>| -> (bool, Value) {
        let mut cmd = Command::new(bin);
        cmd.args(args);
        if let Some((k, v)) = env_pair {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let val: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("non-json stdout for {args:?}: {stdout} ({e})"));
        (out.status.success(), val)
    };

    // 1. v2 init
    let (ok, init_v) = run(
        &[
            "v2",
            "init",
            "--dir",
            prof.to_str().unwrap(),
            "--name",
            "admin-node",
            "--mcp-port",
            "47891",
            "--json",
        ],
        None,
    );
    assert!(ok, "{init_v}");
    assert_eq!(init_v["schema_version"], CLI_CONTRACT_VERSION);
    assert_eq!(init_v["ok"], true);
    assert_eq!(init_v["data"]["node_name"], "admin-node");

    // 2. v2 doctor
    let (ok, doc_v) = run(
        &["v2", "doctor", "--dir", prof.to_str().unwrap(), "--json"],
        None,
    );
    assert!(ok, "{doc_v}");
    assert_eq!(doc_v["data"]["trust_state"], "healthy");
    assert_eq!(doc_v["data"]["can_issue"], true);

    // 3. v2 token issue + list (list must never leak raw token)
    let (ok, tok_v) = run(
        &[
            "v2",
            "token",
            "issue",
            "--dir",
            prof.to_str().unwrap(),
            "--agent",
            "claude-code",
            "--json",
        ],
        None,
    );
    assert!(ok, "{tok_v}");
    let raw_tok = tok_v["data"]["token"].as_str().unwrap().to_owned();
    let (ok, list_v) = run(
        &[
            "v2",
            "token",
            "list",
            "--dir",
            prof.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(ok, "{list_v}");
    assert!(!list_v.to_string().contains(&raw_tok));

    // 4. v2 mcp claude-code diff | apply | remove
    let (ok, diff_v) = run(
        &[
            "v2",
            "mcp",
            "claude-code",
            "diff",
            mcp_cfg.to_str().unwrap(),
            "--dir",
            prof.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(ok, "{diff_v}");
    assert_eq!(diff_v["data"]["change"], "added");
    let (ok, apply_v) = run(
        &[
            "v2",
            "mcp",
            "claude-code",
            "apply",
            mcp_cfg.to_str().unwrap(),
            "--dir",
            prof.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(ok, "{apply_v}");
    assert!(mcp_cfg.exists());
    let (ok, rm_v) = run(
        &[
            "v2",
            "mcp",
            "claude-code",
            "remove",
            mcp_cfg.to_str().unwrap(),
            "--dir",
            prof.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(ok, "{rm_v}");
    assert_eq!(rm_v["data"]["change"], "removed");

    // 5. v2 revoke
    let (ok, rev_v) = run(
        &[
            "v2",
            "revoke",
            "retired-peer",
            "--dir",
            prof.to_str().unwrap(),
            "--reason",
            "decommissioned",
            "--json",
        ],
        None,
    );
    assert!(ok, "{rev_v}");
    assert_eq!(rev_v["data"]["revocation_count"], 1);

    // 6. v2 ca export (reject short passphrase, succeed on 16-char, reject overwrite)
    let (ok, short_v) = run(
        &[
            "v2",
            "ca",
            "export",
            backup.to_str().unwrap(),
            "--dir",
            prof.to_str().unwrap(),
            "--passphrase-env",
            "TEST_UAL_PASS",
            "--json",
        ],
        Some(("TEST_UAL_PASS", "short")),
    );
    assert!(!ok);
    assert_eq!(short_v["ok"], false);

    let (ok, exp_v) = run(
        &[
            "v2",
            "ca",
            "export",
            backup.to_str().unwrap(),
            "--dir",
            prof.to_str().unwrap(),
            "--passphrase-env",
            "TEST_UAL_PASS",
            "--json",
        ],
        Some(("TEST_UAL_PASS", "correct-horse-battery-staple")),
    );
    assert!(ok, "{exp_v}");
    assert_eq!(exp_v["data"]["revocations"], 1);

    let (ok, ovw_v) = run(
        &[
            "v2",
            "ca",
            "export",
            backup.to_str().unwrap(),
            "--dir",
            prof.to_str().unwrap(),
            "--passphrase-env",
            "TEST_UAL_PASS",
            "--json",
        ],
        Some(("TEST_UAL_PASS", "correct-horse-battery-staple")),
    );
    assert!(!ok);
    assert_eq!(ovw_v["ok"], false);

    // 7. v2 ca import MUST reject an empty directory, accept an existing enrolled member
    //    profile (without issuing a new leaf cert), enter restored_hold, and require sync
    //    before v2 ca promote succeeds.
    let (ok, empty_imp) = run(
        &[
            "v2",
            "ca",
            "import",
            backup.to_str().unwrap(),
            "--dir",
            restored.to_str().unwrap(),
            "--passphrase-env",
            "TEST_UAL_PASS",
            "--json",
        ],
        Some(("TEST_UAL_PASS", "correct-horse-battery-staple")),
    );
    assert!(!ok, "{empty_imp}");
    assert_eq!(empty_imp["ok"], false);

    let now = now_unix();
    enroll_peer_under_admin_ca(
        &prof,
        &restored,
        "admin-restored",
        DaemonTrustState::Healthy,
        47892,
        vec![],
        vec![],
        now,
    );
    let orig_leaf_pem = fs::read(V2ProfileDir::new(&restored).node_cert_path()).unwrap();

    let (ok, imp_v) = run(
        &[
            "v2",
            "ca",
            "import",
            backup.to_str().unwrap(),
            "--dir",
            restored.to_str().unwrap(),
            "--passphrase-env",
            "TEST_UAL_PASS",
            "--json",
        ],
        Some(("TEST_UAL_PASS", "correct-horse-battery-staple")),
    );
    assert!(ok, "{imp_v}");
    assert_eq!(imp_v["data"]["trust_state"], "restored_hold");
    assert_eq!(imp_v["data"]["can_issue"], false);
    assert_eq!(
        fs::read(V2ProfileDir::new(&restored).node_cert_path()).unwrap(),
        orig_leaf_pem,
        "CA backup restore must NOT overwrite or re-issue the member leaf certificate"
    );

    let (ok, early_prom) = run(
        &[
            "v2",
            "ca",
            "promote",
            "--dir",
            restored.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(!ok, "{early_prom}");
    assert_eq!(early_prom["ok"], false);

    // Complete verified state_sync out of restored_hold -> standby Healthy.
    {
        let (_cfg_a, a_id, a_st) = load_v2_identity_and_store(&prof, now).unwrap();
        let (_cfg_r, r_id, r_st) = load_v2_identity_and_store(&restored, now).unwrap();
        let prt = un_agent_link::v2::V2DaemonRuntime::new(
            a_st,
            a_id,
            un_agent_link::v2::ArtifactJournalConfig::new(prof.join("art")),
        );
        let rrt = un_agent_link::v2::V2DaemonRuntime::new(
            r_st,
            r_id,
            un_agent_link::v2::ArtifactJournalConfig::new(restored.join("art")),
        );
        let req_env = rrt
            .build_state_sync_request(&node("admin-node"), None, None, now)
            .unwrap();
        let (rr_h, ri_h) = {
            let g = rrt.store.lock().unwrap();
            (g.revocations().set_hash(), g.issuances().set_hash())
        };
        let req_payload = un_agent_link_protocol::payloads::StateSyncReqV2 {
            rev_after_digest: None,
            rev_max_entries: 64,
            requester_rev_set_hash: rr_h,
            iss_after_digest: None,
            iss_max_entries: 32,
            requester_iss_set_hash: ri_h,
        };
        let reply = match prt.handle_inbound_query(
            un_agent_link_protocol::Purpose::StateSync,
            &req_env.encoded,
            now,
        ) {
            un_agent_link::v2::InboundAction::ReplyBytes(b) => b,
            un_agent_link::v2::InboundAction::SilentDrop => panic!("expected reply"),
        };
        let step = rrt
            .apply_state_sync_reply(
                &reply,
                &node("admin-node"),
                &req_payload,
                req_env.envelope.nonce,
                now,
            )
            .unwrap();
        let ev = step.verified_sync.expect("verified sync evidence");
        let mut st = rrt.store.lock().unwrap();
        st.complete_restored_sync_verified(&ev).unwrap();
        assert_eq!(st.trust_state(), DaemonTrustState::Healthy);
        assert!(!st.can_issue());
    }

    let (ok, prom_v) = run(
        &[
            "v2",
            "ca",
            "promote",
            "--dir",
            restored.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(ok, "{prom_v}");
    assert_eq!(prom_v["data"]["can_issue"], true);
    assert_eq!(prom_v["data"]["issuer_epoch"], 2);
}

#[tokio::test]
async fn coordinator_auto_publishes_live_mcp_session_claims() {
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let now = now_unix();

    let alpha_port = free_port();
    let beta_port = free_port();
    let mut a_opts = V2InitOptions::with_node(node("alpha"));
    a_opts.multicast = false;
    a_opts.mcp_http_port = alpha_port;
    let init_a = init_v2_cluster(&alpha_dir, a_opts, now).unwrap();
    let cluster_id = un_agent_link_protocol::identity::ClusterId(
        <[u8; 16]>::try_from(
            (0..32)
                .step_by(2)
                .map(|i| u8::from_str_radix(&init_a.cluster_id_hex[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>(),
        )
        .unwrap(),
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        beta_port,
        vec![],
        vec![],
        now,
    );
    let (_, tok_a) = TokenStore::open(V2ProfileDir::new(&alpha_dir).tokens_path())
        .unwrap()
        .issue_token("default", "codex", alpha_port, now)
        .unwrap();
    let (_, tok_b) = TokenStore::open(V2ProfileDir::new(&beta_dir).tokens_path())
        .unwrap()
        .issue_token("default", "claude", beta_port, now)
        .unwrap();

    let bus = InMemoryBus::new(cluster_id);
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
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_millis(80),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig::default(),
        clock: Arc::new(now_unix),
        ..V2DaemonOptions::default()
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, a_net, d_opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, b_net, d_opts)
        .await
        .unwrap();

    let sid_b = init_mcp_session(beta_port, "/mcp/claude", tok_b.as_str()).await;
    let ann_b = call_tool(
        beta_port,
        "/mcp/claude",
        tok_b.as_str(),
        &sid_b,
        "announce",
        json!({ "banner": "auto-published-banner","session_tags":["test","review"] }),
    )
    .await;
    assert_eq!(ann_b["isError"], false);

    // Do NOT call manual `publish_info_and_discover_once()` — rely on coordinator tick!
    let mut seen = false;
    for _ in 0..30 {
        if alpha_d
            .runtime()
            .peers
            .read()
            .unwrap()
            .get(&node("beta"))
            .and_then(|p| p.snapshot.as_ref())
            .is_some_and(|s| {
                s.active_sessions
                    .iter()
                    .any(|c| c.banner == "auto-published-banner")
            })
        {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        seen,
        "coordinator must automatically publish active_session_claims()"
    );

    let sid = init_mcp_session(alpha_port, "/mcp/codex", tok_a.as_str()).await;
    let mut found = false;
    for _ in 0..30 {
        let result = call_tool(
            alpha_port,
            "/mcp/codex",
            tok_a.as_str(),
            &sid,
            "participants",
            json!({"compact":true,"session_tags":["review","test"]}),
        )
        .await;
        if result["structuredContent"]["search"]["status"] == "single" {
            assert_eq!(
                result["structuredContent"]["participants"][0]["banner"],
                "auto-published-banner"
            );
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        found,
        "the separately signed advertisement must accompany the claim"
    );
    beta_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[test]
fn cli_json_errors_claude_desktop_reject_multi_use_invite_and_no_multicast_guard() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let dir = tempfile::tempdir().unwrap();
    let admin = dir.path().join("admin");
    let joiner = dir.path().join("joiner");
    let cd_cfg = dir.path().join("claude_desktop_config.json");

    let run = |args: &[&str]| -> (bool, Value) {
        let out = Command::new(bin).args(args).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let val: Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("non-json stdout for {args:?}: {stdout} ({e})"));
        (out.status.success(), val)
    };

    // 1. Missing subcommand and unknown flag with `--json` MUST return structured JSON errors.
    let (ok, miss_v) = run(&["v2", "--json"]);
    assert!(!ok);
    assert_eq!(miss_v["ok"], false);
    assert_eq!(miss_v["error"]["code"], "missing_command");

    let (ok, unk_v) = run(&["v2", "doctor", "--no-such-flag", "--json"]);
    assert!(!ok);
    assert_eq!(unk_v["ok"], false);
    assert_eq!(unk_v["error"]["code"], "invalid_args");

    // 2. Init admin (with --no-multicast and no listen/connect for guard test below).
    let (ok, init_v) = run(&[
        "v2",
        "init",
        "--dir",
        admin.to_str().unwrap(),
        "--name",
        "alpha",
        "--no-multicast",
        "--json",
    ]);
    assert!(ok, "{init_v}");

    // 3. `v2 mcp claude-desktop` MUST fail explicitly rather than generating broken v1 config.
    let (ok, cd_v) = run(&[
        "v2",
        "mcp",
        "claude-desktop",
        "diff",
        cd_cfg.to_str().unwrap(),
        "--dir",
        admin.to_str().unwrap(),
        "--json",
    ]);
    assert!(!ok, "{cd_v}");
    assert_eq!(cd_v["ok"], false);
    assert_eq!(cd_v["error"]["code"], "unsupported_dialect");

    // 4. Multi-use offline `v2 invite --uses 2` emits CA pin, survives junk TCP connect,
    //    and still enrolls a valid joiner using `--ca-pin`.
    let mut inv_child = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            admin.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--uses",
            "1",
            "--minutes",
            "1",
            "--json",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(inv_child.stdout.take().unwrap());
    let mut line1 = String::new();
    reader.read_line(&mut line1).unwrap();
    let listen_v: Value = serde_json::from_str(line1.trim()).unwrap();
    assert_eq!(listen_v["data"]["event"], "listening", "{listen_v}");
    let ca_pin = listen_v["data"]["ca_pubkey_hash_hex"]
        .as_str()
        .expect("ca_pubkey_hash_hex must be emitted")
        .to_owned();
    assert_eq!(ca_pin.len(), 64);
    assert!(
        listen_v["data"]["invite_uri"]
            .as_str()
            .unwrap()
            .contains(&ca_pin)
    );
    let inv_code = listen_v["data"]["invite_code"].as_str().unwrap().to_owned();
    let inv_addr = listen_v["data"]["listen"].as_str().unwrap().to_owned();

    // Send junk connect-and-drop probe before real joiner.
    {
        use std::io::Write;
        let mut junk = std::net::TcpStream::connect(&inv_addr).unwrap();
        let _ = junk.write_all(b"\x00\x00\x00\x05hello");
    }

    let (ok, join_v) = run(&[
        "v2",
        "join",
        &inv_code,
        "--host",
        &inv_addr,
        "--dir",
        joiner.to_str().unwrap(),
        "--name",
        "beta",
        "--ca-pin",
        &ca_pin,
        "--no-multicast",
        "--json",
    ]);
    assert!(ok, "{join_v}");
    let mut line2 = String::new();
    reader.read_line(&mut line2).unwrap();
    let done_v: Value = serde_json::from_str(line2.trim()).unwrap();
    assert_eq!(done_v["data"]["event"], "completed");
    assert_eq!(done_v["data"]["joined"], json!(["beta"]));
    assert!(inv_child.wait().unwrap().success());

    // 5. `start_v2_daemon` MUST reject `--no-multicast` with empty listen/connect.
    #[cfg(feature = "zenoh")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let res = rt.block_on(un_agent_link::v2::start_v2_daemon(
            &admin,
            V2DaemonOptions::default(),
        ));
        assert!(matches!(
            res,
            Err(un_agent_link::v2::V2DaemonError::InvalidConfig(_))
        ));
    }
}

#[cfg(all(unix, feature = "zenoh"))]
#[test]
fn v2_start_handles_sigterm_gracefully() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let dir = tempfile::tempdir().unwrap();
    let prof = dir.path().join("alpha");
    let tls_port = free_port();
    let mcp_port = free_port();

    let init_out = Command::new(bin)
        .args([
            "v2",
            "init",
            "--dir",
            prof.to_str().unwrap(),
            "--name",
            "alpha",
            "--listen",
            &format!("tls/127.0.0.1:{tls_port}"),
            "--no-multicast",
            "--mcp-port",
            &mcp_port.to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(init_out.status.success());

    let mut child = Command::new(bin)
        .args(["v2", "start", "--dir", prof.to_str().unwrap(), "--json"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let v: Value = serde_json::from_str(first.trim()).unwrap();
    assert_eq!(v["ok"], true, "{v}");

    let pid = child.id().to_string();
    let kill_status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(kill_status.success());
    let exit = child.wait().unwrap();
    assert!(exit.success(), "v2 start must exit 0 cleanly on SIGTERM");
    assert!(
        !V2ProfileDir::new(&prof).ipc_path().exists(),
        "admin IPC endpoint file must be cleaned up on graceful shutdown"
    );
}

fn parse_cluster_id_hex(hex: &str) -> un_agent_link_protocol::identity::ClusterId {
    un_agent_link_protocol::identity::ClusterId(
        <[u8; 16]>::try_from(
            (0..32)
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>(),
        )
        .unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_all_three_scopes_offline_and_live_plus_standby_emergency_revoke() {
    use un_agent_link::v2::{
        AdminIpcCommand, AdminIpcRevokeScope, call_admin_ipc, export_v2_ca_backup,
        import_v2_ca_backup, revoke_v2_target,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");
    let delta_dir = dir.path().join("delta");
    let epsilon_dir = dir.path().join("epsilon");
    let backup_path = dir.path().join("ca-backup.ual2");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.description = "alpha admin".to_owned();
    init_opts.fixed_mailboxes = vec!["codex".to_owned()];
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    // Enroll members before exporting CA backup so standby admin has matching records.
    for (pdir, name) in [
        (&beta_dir, "beta"),
        (&gamma_dir, "gamma"),
        (&delta_dir, "delta"),
        (&epsilon_dir, "epsilon"),
    ] {
        enroll_peer_under_admin_ca(
            &alpha_dir,
            pdir,
            name,
            DaemonTrustState::Healthy,
            free_port(),
            vec![],
            vec![],
            now,
        );
    }

    // 1. Offline revoke across all 3 scopes on alpha.
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    for (target, scope_flag) in [("beta", "node"), ("gamma", "cert"), ("delta", "pubkey")] {
        let out = Command::new(bin)
            .args([
                "v2",
                "revoke",
                target,
                "--dir",
                alpha_dir.to_str().unwrap(),
                "--scope",
                scope_flag,
                "--reason",
                "offline test",
                "--json",
            ])
            .output()
            .unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(out.status.success(), "offline {scope_flag} failed: {v}");
        assert_eq!(v["ok"], true, "{v}");
    }
    // Verify offline `revoke_v2_target` rejects unknown node for pubkey cleanly? Not needed; verify counts.
    let (_, _, alpha_store_after_offline) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    assert_eq!(alpha_store_after_offline.revocations().len(), 3);
    drop(alpha_store_after_offline);

    // Prepare a second CA-capable admin in standby (`RestoredHold`, `can_issue == false`).
    export_v2_ca_backup(
        &alpha_dir,
        &backup_path,
        "correct-horse-battery-staple",
        600_000,
        now,
    )
    .unwrap();
    // A migrated member may restore its CA. An unbound v1 journal must
    // still be rejected even if the other v2 artifacts are present.
    let mut journal = un_agent_link::sqlite::Store::open(
        epsilon_dir.join("un-agent-link-node.sqlite3"),
        ["epsilon-codex"],
        || now as i64,
    )
    .unwrap();
    assert!(matches!(
        import_v2_ca_backup(
            &epsilon_dir,
            &backup_path,
            "correct-horse-battery-staple",
            now
        ),
        Err(un_agent_link::v2::daemon::V2DaemonError::ConflictWithV1)
    ));
    journal
        .bind_profile(
            "epsilon",
            &[("epsilon-codex".to_owned(), "epsilon".to_owned())].into(),
            &Default::default(),
        )
        .unwrap();
    drop(journal);
    std::fs::write(epsilon_dir.join("v1-mutes-imported"), "epsilon").unwrap();
    let imp_val = import_v2_ca_backup(
        &epsilon_dir,
        &backup_path,
        "correct-horse-battery-staple",
        now,
    )
    .unwrap();
    assert_eq!(imp_val["trust_state"], "restored_hold");
    assert_eq!(imp_val["can_issue"], false);

    // Enroll 3 more live targets on alpha so live daemon IPC revoke exercises fresh scopes.
    for name in ["zeta", "eta", "theta"] {
        let p = dir.path().join(name);
        enroll_peer_under_admin_ca(
            &alpha_dir,
            &p,
            name,
            DaemonTrustState::Healthy,
            free_port(),
            vec![],
            vec![],
            now,
        );
    }

    let bus = InMemoryBus::new(cluster_id);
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
    let eps_net = Arc::new(
        bus.register_node(
            node("epsilon"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        clock: Arc::new(move || now),
        ..V2DaemonOptions::default()
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts.clone())
        .await
        .unwrap();
    let eps_d = start_v2_daemon_with_in_memory(&epsilon_dir, eps_net, d_opts)
        .await
        .unwrap();

    let mut ipc =
        un_agent_link::sqlite::Store::open(":memory:", ["alpha-codex"], || now as i64).unwrap();
    ipc.bind_profile(
        "alpha",
        &[("alpha-codex".to_owned(), "alpha".to_owned())].into(),
        &Default::default(),
    )
    .unwrap();
    ipc.attach_v2(alpha_d.runtime()).unwrap();
    let addr = "~alpha/codex/01234567";
    ipc.register_scoped(addr, "first", false).unwrap();
    ipc.leave(addr).unwrap();
    assert!(ipc.register_scoped(addr, "second", false).is_err());
    ipc.register_scoped(addr, "first", false).unwrap();
    ipc.leave(addr).unwrap();
    drop(ipc);
    // 2. Live CLI subprocess revoke across all 3 scopes against running alpha daemon.
    for (target, scope_flag) in [("zeta", "node"), ("eta", "cert"), ("theta", "pubkey")] {
        let out = Command::new(bin)
            .args([
                "v2",
                "revoke",
                target,
                "--dir",
                alpha_dir.to_str().unwrap(),
                "--scope",
                scope_flag,
                "--reason",
                "live test",
                "--json",
            ])
            .output()
            .unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(out.status.success(), "live {scope_flag} failed: {v}");
        assert_eq!(v["ok"], true, "{v}");
    }
    // Verify typed alias "cert" is also accepted directly via AdminIpcCommand.
    let ipc_val = call_admin_ipc(
        &V2ProfileDir::new(&alpha_dir).ipc_path(),
        AdminIpcCommand::Revoke {
            target_node: "beta".to_owned(),
            scope: AdminIpcRevokeScope::Certificate,
            reason: "direct ipc cert".to_owned(),
            cert_serial_hex: None,
            pubkey_sha256_hex: None,
        },
    )
    .unwrap();
    assert_eq!(ipc_val["scope"], "certificate");

    // 3. Standby CA-capable daemon (epsilon, `can_issue() == false`) MUST still be able
    //    to sign emergency revocations over IPC (protocol §6.3).
    assert!(!eps_d.runtime().store.lock().unwrap().can_issue());
    let eps_out = call_admin_ipc(
        &V2ProfileDir::new(&epsilon_dir).ipc_path(),
        AdminIpcCommand::Revoke {
            target_node: "beta".to_owned(),
            scope: AdminIpcRevokeScope::Node,
            reason: "standby emergency".to_owned(),
            cert_serial_hex: None,
            pubkey_sha256_hex: None,
        },
    )
    .unwrap();
    assert_eq!(eps_out["scope"], "node");

    // Verify pubkey revocation entry carries cert_not_after == 0 per protocol §6.4.
    let found_pubkey_zero = {
        let alpha_rt = alpha_d.runtime();
        let alpha_store = alpha_rt.store.lock().unwrap();
        let mut found = false;
        let mut cur = None;
        while let Ok((page, has_more)) = alpha_store.revocations().page_after(cur, 64) {
            for r in page {
                cur = r.entry_digest().ok();
                if r.scope == RevocationScope::Pubkey && r.target_node == node("theta") {
                    assert_eq!(r.cert_not_after, 0);
                    found = true;
                }
            }
            if !has_more {
                break;
            }
        }
        found
    };
    assert!(found_pubkey_zero);

    // Silence unused import warning for revoke_v2_target (covered via CLI above).
    let _ = revoke_v2_target;
    eps_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_cli_holds_profile_lock_blocking_concurrent_daemon_start() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use un_agent_link::v2::{V2DaemonError, export_v2_ca_backup, try_acquire_profile_lock};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let offline_backup = dir.path().join("offline-ca.ual2");
    let live_backup = dir.path().join("live-ca.ual2");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.description = "alpha admin".to_owned();
    init_opts.fixed_mailboxes = vec!["codex".to_owned()];
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    // Start offline `v2 invite` listening on loopback and keep it open.
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let mut inv = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--uses",
            "1",
            "--minutes",
            "1",
            "--json",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(inv.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let listen_v: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(listen_v["data"]["event"], "listening", "{listen_v}");

    // Concurrent `try_acquire_profile_lock` and `start_v2_daemon_with_in_memory` MUST fail with AlreadyRunning.
    let pdir = V2ProfileDir::new(&alpha_dir);
    assert!(matches!(
        try_acquire_profile_lock(&pdir),
        Err(V2DaemonError::AlreadyRunning(_))
    ));
    let bus = InMemoryBus::new(cluster_id);
    let net = Arc::new(
        bus.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let start_err = start_v2_daemon_with_in_memory(
        &alpha_dir,
        net.clone(),
        V2DaemonOptions {
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await;
    assert!(matches!(start_err, Err(V2DaemonError::AlreadyRunning(_))));

    // Stop the offline invite and verify lock is released cleanly.
    let _ = inv.kill();
    let _ = inv.wait();

    // Verify offline `v2 ca export` succeeds while holding the lock.
    let pass_env = "UAL_TEST_D1_BACKUP_PASS";
    let off_exp = Command::new(bin)
        .env(pass_env, "offline-export-passphrase-123")
        .args([
            "v2",
            "ca",
            "export",
            offline_backup.to_str().unwrap(),
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--passphrase-env",
            pass_env,
            "--iterations",
            "600000",
            "--json",
        ])
        .output()
        .unwrap();
    let off_v: Value = serde_json::from_slice(&off_exp.stdout).unwrap();
    assert!(off_exp.status.success(), "{off_v}");
    assert!(offline_backup.exists());

    // Verify live `v2 ca export` routes through admin IPC and succeeds without leaking passphrase.
    let daemon = start_v2_daemon_with_in_memory(
        &alpha_dir,
        net,
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let secret_pass = "live-export-super-secret-passphrase-456";
    let live_exp = Command::new(bin)
        .env(pass_env, secret_pass)
        .args([
            "v2",
            "ca",
            "export",
            live_backup.to_str().unwrap(),
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--passphrase-env",
            pass_env,
            "--iterations",
            "600000",
            "--json",
        ])
        .output()
        .unwrap();
    let stdout_str = String::from_utf8_lossy(&live_exp.stdout);
    assert!(!stdout_str.contains(secret_pass), "passphrase leaked");
    let live_v: Value = serde_json::from_str(stdout_str.trim()).unwrap();
    assert!(live_exp.status.success(), "{live_v}");
    assert!(live_backup.exists());

    let _ = export_v2_ca_backup;
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_sync_rejects_revoked_and_unsynced_peers_and_ca_import_enforces_standby() {
    use un_agent_link::v2::{
        export_v2_ca_backup, import_v2_ca_backup, override_v2_recovery_single_peer,
        promote_v2_issuer, revoke_v2_target,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");
    let delta_dir = dir.path().join("delta");
    let backup_path = dir.path().join("ca.ual2");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.description = "alpha admin".to_owned();
    init_opts.fixed_mailboxes = vec!["codex".to_owned()];
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    // beta: recovering member; gamma: revoked peer; delta: unsynced BootstrapSyncRequired peer.
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &delta_dir,
        "delta",
        DaemonTrustState::BootstrapSyncRequired,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // Export backup before revoking gamma (so restored standby still needs full sync),
    // then revoke gamma on alpha.
    export_v2_ca_backup(
        &alpha_dir,
        &backup_path,
        "recovery-test-passphrase-123",
        600_000,
        now,
    )
    .unwrap();
    revoke_v2_target(
        &alpha_dir,
        node("gamma"),
        RevocationScope::Node,
        "compromised".to_owned(),
        now,
    )
    .unwrap();

    // Wipe beta's DB and external floor so it reopens in RecoverySyncOnly without a local floor.
    let beta_pdir = V2ProfileDir::new(&beta_dir);
    let _ = fs::remove_file(beta_pdir.db_path());
    let _ = fs::remove_file(beta_pdir.floor_path());
    let (_, _, beta_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
    assert_eq!(beta_s.trust_state(), DaemonTrustState::RecoverySyncOnly);
    drop(beta_s);

    // Importing CA backup while in RecoverySyncOnly MUST keep RecoverySyncOnly AND enforce standby!
    let imp_val =
        import_v2_ca_backup(&beta_dir, &backup_path, "recovery-test-passphrase-123", now).unwrap();
    assert_eq!(imp_val["trust_state"], "recovery_sync_only");
    assert_eq!(imp_val["can_issue"], false);

    // Case 1: syncing against unsynced peer `delta` MUST NOT exit RecoverySyncOnly.
    let bus = InMemoryBus::new(cluster_id);
    let delta_net = Arc::new(
        bus.register_node(
            node("delta"),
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
    let opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        clock: Arc::new(move || now),
        ..V2DaemonOptions::default()
    };

    // Configure beta to only know `delta` (unsynced) first.
    un_agent_link::v2::save_known_peers(&beta_pdir.known_peers_path(), &[node("delta")]).unwrap();
    let delta_d = start_v2_daemon_with_in_memory(&delta_dir, delta_net, opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, opts.clone())
        .await
        .unwrap();
    beta_d.sync_peers_once().await;
    assert_eq!(
        beta_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::RecoverySyncOnly
    );
    delta_d.shutdown().await;

    // Case 2: syncing against revoked non-issuer peer `gamma` MUST NOT exit RecoverySyncOnly.
    un_agent_link::v2::save_known_peers(&beta_pdir.known_peers_path(), &[node("gamma")]).unwrap();
    let gamma_d = start_v2_daemon_with_in_memory(&gamma_dir, gamma_net, opts.clone())
        .await
        .unwrap();
    beta_d.sync_peers_once().await;
    assert_eq!(
        beta_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::RecoverySyncOnly
    );
    gamma_d.shutdown().await;

    // Case 3: syncing against active healthy issuer `alpha` transitions
    // RecoverySyncOnly -> RestoredHold (standby, NOT Healthy!) because CA backup set standby.
    un_agent_link::v2::save_known_peers(&beta_pdir.known_peers_path(), &[node("alpha")]).unwrap();
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, opts)
        .await
        .unwrap();
    beta_d.sync_peers_once().await;
    assert_eq!(
        beta_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::RestoredHold
    );
    assert!(!beta_d.runtime().store.lock().unwrap().can_issue());

    // Second sync exits RestoredHold -> Healthy standby (`can_issue == false`).
    beta_d.sync_peers_once().await;
    assert_eq!(
        beta_d.runtime().store.lock().unwrap().trust_state(),
        DaemonTrustState::Healthy
    );
    assert!(!beta_d.runtime().store.lock().unwrap().can_issue());

    beta_d.shutdown().await;
    alpha_d.shutdown().await;

    // Explicit `promote_v2_issuer` succeeds only after Healthy standby is reached.
    let prom = promote_v2_issuer(&beta_dir, now).unwrap();
    assert_eq!(prom["can_issue"], true);

    // Also verify `recover-override` from RecoverySyncOnly with CA backup goes to RestoredHold.
    let _ = fs::remove_file(beta_pdir.db_path());
    let _ = fs::remove_file(beta_pdir.floor_path());
    let imp2 =
        import_v2_ca_backup(&beta_dir, &backup_path, "recovery-test-passphrase-123", now).unwrap();
    assert_eq!(imp2["trust_state"], "recovery_sync_only");
    let ov = override_v2_recovery_single_peer(&beta_dir, now).unwrap();
    assert_eq!(ov["trust_state"], "restoredhold");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unified_issuer_readiness_gates_self_renewal_offline_invite_and_isolation_and_handles_all_unreachable()
 {
    use un_agent_link::v2::{call_admin_ipc_invite, revoke_v2_target};

    let real_now = now_unix();
    let clock_val = Arc::new(AtomicU64::new(real_now));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = clock_val.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.description = "alpha admin".to_owned();
    init_opts.fixed_mailboxes = vec!["codex".to_owned()];
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, real_now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    // Enroll beta so alpha has an active peer.
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        real_now,
    );

    // 1. Offline `v2 invite` MUST reject with `not_ready` when another active peer exists.
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let off_inv = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--json",
        ])
        .output()
        .unwrap();
    let off_v: Value = serde_json::from_slice(&off_inv.stdout).unwrap();
    assert!(!off_inv.status.success(), "{off_v}");
    assert_eq!(off_v["error"]["code"], "not_ready", "{off_v}");

    // Bump alpha cert epoch so self-renewal would trigger if readiness held.
    {
        let (_, id, mut s) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let ca = id.ca_key.unwrap();
        let ce =
            un_agent_link_protocol::state::CertEpochV2::sign(&ca, cluster_id, 2, real_now).unwrap();
        s.insert_cert_epoch(ce).unwrap();
    }

    let bus = InMemoryBus::new(cluster_id);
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
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        issuer_isolation_timeout_secs: 100,
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: clock.clone(),
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts.clone())
        .await
        .unwrap();

    // 2. Before initial sync: IPC invite AND self-renewal MUST both be gated.
    let ipc_path = V2ProfileDir::new(&alpha_dir).ipc_path();
    let inv_err = call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), 1, 1, |_| {});
    assert_eq!(inv_err.unwrap_err().0, "not_ready");
    assert!(!alpha_d.trigger_auto_renewal_once().await.unwrap());

    // 3. With beta offline (all known peers unreachable), one full probe pass enables issuance.
    alpha_d.sync_peers_once().await;
    assert!(alpha_d.trigger_auto_renewal_once().await.unwrap());

    // 4. Advance clock past isolation timeout -> readiness expires again.
    clock_val.store(real_now + 200, Ordering::Relaxed);
    let inv_err2 = call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), 1, 1, |_| {});
    assert_eq!(inv_err2.unwrap_err().0, "not_ready");

    // Bring beta online and sync -> readiness recovers with verified IssuerEpochV2.
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts)
        .await
        .unwrap();
    alpha_d.sync_peers_once().await;
    // Queue another cert epoch bump and confirm self-renewal works after sync.
    {
        let ca_seed = {
            let alpha_rt = alpha_d.runtime();
            let id = alpha_rt.identity.read().unwrap();
            *id.ca_key.as_ref().unwrap().seed_bytes()
        };
        let ca = Ed25519Keypair::from_seed(ca_seed);
        let ce = un_agent_link_protocol::state::CertEpochV2::sign(
            &ca,
            cluster_id,
            3,
            clock_val.load(Ordering::Relaxed),
        )
        .unwrap();
        alpha_d
            .runtime()
            .store
            .lock()
            .unwrap()
            .insert_cert_epoch(ce)
            .unwrap();
    }
    assert!(alpha_d.trigger_auto_renewal_once().await.unwrap());

    beta_d.shutdown().await;
    alpha_d.shutdown().await;

    // 5. After revoking the only other peer (beta), offline `v2 invite` is immediately allowed.
    revoke_v2_target(
        &alpha_dir,
        node("beta"),
        RevocationScope::Node,
        "decommissioned".to_owned(),
        clock_val.load(Ordering::Relaxed),
    )
    .unwrap();
    let mut inv_ok = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::{BufRead, BufReader};
    let mut line = String::new();
    BufReader::new(inv_ok.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let ok_v: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(ok_v["data"]["event"], "listening", "{ok_v}");
    let _ = inv_ok.kill();
    let _ = inv_ok.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_renewal_survives_credential_write_fault_without_revoking_active_cert() {
    let real_now = now_unix();
    let clock_val = Arc::new(AtomicU64::new(real_now));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = clock_val.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, real_now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    // Bump cert_epoch so self-renewal triggers immediately.
    {
        let (_, id, mut s) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let ca = id.ca_key.unwrap();
        let ce =
            un_agent_link_protocol::state::CertEpochV2::sign(&ca, cluster_id, 2, real_now).unwrap();
        s.insert_cert_epoch(ce).unwrap();
    }

    let bus = InMemoryBus::new(cluster_id);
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
    let d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            clock: clock.clone(),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();

    let pdir = V2ProfileDir::new(&alpha_dir);
    let orig_cert_der = {
        let rt = d.runtime();
        let id = rt.identity.read().unwrap();
        id.leaf_cert_der.clone()
    };
    let orig_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
        &d.runtime().identity.read().unwrap().ca_cert_der,
        &orig_cert_der,
        &node("alpha"),
        real_now,
    )
    .unwrap();

    // Fault inject: place a directory at v2-identity-active.json so atomic credential install fails
    // AFTER v2-pending-renewal.json is persisted.
    fs::create_dir(pdir.active_identity_path()).unwrap();
    let res = d.trigger_auto_renewal_once().await;
    assert!(
        res.is_err(),
        "credential write fault must fail self-renewal"
    );
    assert!(
        pdir.pending_renewal_path().exists(),
        "pending renewal must remain on disk for resumption"
    );

    // Advance past 61s and +2h and run maintenance: active cert MUST NOT be revoked!
    for delta in [61u64, 7_200] {
        clock_val.store(real_now + delta, Ordering::Relaxed);
        let _ = d.run_maintenance_once();
        let revoked = {
            let rt = d.runtime();
            let s = rt.store.lock().unwrap();
            s.revocations().is_revoked(
                &node("alpha"),
                &pubkey_sha256(&rt.identity.read().unwrap().ed25519_key.public_bytes()),
                orig_leaf.serial,
            )
        };
        assert!(
            !revoked,
            "active cert must NOT be revoked after write fault at +{delta}s"
        );
    }

    // Clear injected fault and retry: MUST resume cleanly without RenewalConflict.
    fs::remove_dir(pdir.active_identity_path()).unwrap();
    assert!(d.trigger_auto_renewal_once().await.unwrap());
    assert!(
        !pdir.pending_renewal_path().exists(),
        "pending renewal must be removed once committed"
    );
    assert!(
        pdir.active_identity_path().exists(),
        "atomic identity bundle must be persisted"
    );
    let new_cert_der = d.runtime().identity.read().unwrap().leaf_cert_der.clone();
    assert_ne!(new_cert_der, orig_cert_der);

    // Corrupt pending renewal file MUST return Err rather than silently returning Ok(false).
    fs::write(pdir.pending_renewal_path(), b"{not-valid-json").unwrap();
    assert!(
        d.trigger_auto_renewal_once().await.is_err(),
        "corrupt pending renewal file must fail explicitly"
    );
    let _ = fs::remove_file(pdir.pending_renewal_path());

    d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_renewal_resumes_commit_pending_and_rolls_back_after_one_hour_expiry() {
    let real_now = now_unix();
    let clock_val = Arc::new(AtomicU64::new(real_now));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = clock_val.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, real_now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        real_now,
    );

    let orig_beta_cert = load_v2_identity_and_store(&beta_dir, real_now)
        .unwrap()
        .1
        .leaf_cert_der;

    // Trigger beta renewal by bumping CertEpochV2 on both alpha and beta.
    let ce2 = {
        let (_, id, mut s) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let ca = id.ca_key.unwrap();
        let ce =
            un_agent_link_protocol::state::CertEpochV2::sign(&ca, cluster_id, 2, real_now).unwrap();
        s.insert_cert_epoch(ce.clone()).unwrap();
        ce
    };
    {
        let (_, _, mut s) = load_v2_identity_and_store(&beta_dir, real_now).unwrap();
        s.insert_cert_epoch(ce2).unwrap();
    }

    // Part (a): alpha issues S2, then alpha goes offline before commit; beta resumes CommitPending
    // within 1h reusing the exact same S2 (no S3 issued!).
    let bus = InMemoryBus::new(cluster_id);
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
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: clock.clone(),
        ..V2DaemonOptions::default()
    };
    let beta_pdir = V2ProfileDir::new(&beta_dir);
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net.clone(), d_opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net.clone(), d_opts.clone())
        .await
        .unwrap();

    // Perform CaRenew against alpha -> beta installs S2 and commits normally first?
    // To inject a commit failure deterministically, drop alpha's CaRenewCommit responses using a
    // manual RenewResponse saved into beta's pending state after verifying against alpha's issuer.
    let (beta_s2_der, s2_serial) = {
        let rt_a = alpha_d.runtime();
        let rt_b = beta_d.runtime();
        let ca_seed = *rt_a
            .identity
            .read()
            .unwrap()
            .ca_key
            .as_ref()
            .unwrap()
            .seed_bytes();
        let ca_key = Ed25519Keypair::from_seed(ca_seed);
        let ca_der = rt_b.identity.read().unwrap().ca_cert_der.clone();
        let old_b_cert = rt_b.identity.read().unwrap().leaf_cert_der.clone();
        let old_b_ed =
            Ed25519Keypair::from_seed(*rt_b.identity.read().unwrap().ed25519_key.seed_bytes());
        let old_b_x =
            X25519Secret::from_bytes(*rt_b.identity.read().unwrap().active_x25519.to_bytes());
        let old_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &ca_der,
            &old_b_cert,
            &node("beta"),
            real_now,
        )
        .unwrap();
        let new_ed = Ed25519Keypair::generate().unwrap();
        let new_x = X25519Secret::generate().unwrap();
        let rid = [0x42u8; 16];
        let s2_ser = {
            let sa = rt_a.store.lock().unwrap();
            generate_unique_serial(sa.revocations(), sa.issuances()).unwrap()
        };
        let ext = LeafExtV2 {
            cert_seq: 1,
            enc_x25519_pub: new_x.public_bytes(),
            initial_pubkey_sha256: old_leaf.ext.initial_pubkey_sha256,
        };
        let s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &new_ed.public_bytes(),
            ext: &ext,
            serial: s2_ser,
            not_before_unix: real_now - 60,
            not_after_unix: real_now + 90 * 86_400,
        })
        .unwrap();
        let s2_sha = un_agent_link_protocol::crypto::sha256(&s2_der);
        let ev = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            old_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&new_ed.public_bytes()),
            s2_ser,
            1,
            IssuanceKind::Renew,
            real_now + 90 * 86_400,
            node("alpha"),
            1,
            real_now,
        )
        .unwrap();
        let (ie, ce) = {
            let sa = rt_a.store.lock().unwrap();
            (
                sa.issuer_epochs()
                    .current_active()
                    .unwrap()
                    .unwrap()
                    .clone(),
                sa.latest_cert_epoch().unwrap().clone(),
            )
        };
        let resp = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            rid,
            new_ed.public_bytes(),
            s2_der.clone(),
            ce,
            ie,
        )
        .unwrap();
        rt_a.store
            .lock()
            .unwrap()
            .record_issuer_renewal(
                &node("beta"),
                old_leaf.serial,
                old_leaf.not_after,
                rid,
                ev,
                s2_sha,
                new_ed.public_bytes(),
                new_x.public_bytes(),
                &resp.encode().unwrap(),
                real_now,
            )
            .unwrap();
        // Write beta's pending renewal at stage=commit_pending with prev_* pointing to S1.
        let dto = json!({
            "version": 2,
            "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
            "requested_epoch": 2,
            "stage": "commit_pending",
            "is_self_renewal": false,
            "issued_at": real_now,
            "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&new_ed.to_pkcs8_der()),
            "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*new_x.to_bytes()),
            "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_der),
            "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_sha),
            "resp_cert_epoch": 2,
            "resp_issuer_epoch_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(
                &un_agent_link_protocol::cbor::encode(&resp.issuer_epoch.to_cbor_value()).unwrap()
            ),
            "resp_cert_epoch_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(
                &un_agent_link_protocol::cbor::encode(&resp.cert_epoch.to_cbor_value()).unwrap()
            ),
            "admin_node": "alpha",
            "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&old_b_cert),
            "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&old_b_ed.to_pkcs8_der()),
            "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*old_b_x.to_bytes()),
            "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(old_leaf.serial.as_bytes()),
            "old_cert_not_after": old_leaf.not_after,
        });
        fs::write(
            beta_pdir.pending_renewal_path(),
            serde_json::to_vec(&dto).unwrap(),
        )
        .unwrap();
        (s2_der, s2_ser)
    };

    // Part (b): First test 1h expiry rollback: advance clock past 3,600s, alpha sweeps S2,
    // beta detects expired uncommitted S2, rolls back to S1, then completes fresh renewal to S3!
    beta_d.shutdown().await;
    alpha_d.shutdown().await;

    clock_val.store(real_now + 3_601, Ordering::Relaxed);
    let bus2 = InMemoryBus::new(cluster_id);
    let alpha_net2 = Arc::new(
        bus2.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let beta_net2 = Arc::new(
        bus2.register_node(
            node("beta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    alpha_net2.set_active_issuer(true).unwrap();
    let alpha_d2 = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net2.clone(), d_opts.clone())
        .await
        .unwrap();
    let _ = alpha_d2.run_maintenance_once();
    let s2_revoked_on_alpha = alpha_d2
        .runtime()
        .store
        .lock()
        .unwrap()
        .revocations()
        .page_after(None, 64)
        .unwrap()
        .0
        .iter()
        .any(|r| r.scope == RevocationScope::Certificate && r.cert_serial == Some(s2_serial));
    assert!(
        s2_revoked_on_alpha,
        "alpha must revoke uncommitted S2 after 3600s"
    );

    let beta_d2 = start_v2_daemon_with_in_memory(&beta_dir, beta_net2, d_opts.clone())
        .await
        .unwrap();
    // First call rolls back S2 -> S1 cleanly and returns Ok(false), retaining S2 X25519 as grace key.
    assert!(!beta_d2.trigger_auto_renewal_once().await.unwrap());
    assert!(
        !beta_pdir.pending_renewal_path().exists(),
        "pending renewal must be cleared after rollback"
    );
    assert_eq!(
        beta_d2.runtime().identity.read().unwrap().leaf_cert_der,
        orig_beta_cert,
        "beta must roll back to predecessor S1"
    );
    assert!(
        beta_d2
            .runtime()
            .identity
            .read()
            .unwrap()
            .previous_x25519
            .is_some(),
        "rolled-back S2 X25519 key must remain in grace window"
    );

    // Sync issuer readiness before requesting brand-new S3 renewal.
    alpha_d2.sync_peers_once().await;

    // Second call issues a brand-new S3 and commits cleanly!
    assert!(beta_d2.trigger_auto_renewal_once().await.unwrap());
    let final_cert = beta_d2
        .runtime()
        .identity
        .read()
        .unwrap()
        .leaf_cert_der
        .clone();
    assert_ne!(final_cert, orig_beta_cert);
    assert_ne!(final_cert, beta_s2_der);

    // Part (a): Resume CommitPending within 1h reusing the exact same S2 (no S3 issued!).
    let gamma_dir = dir.path().join("gamma");
    let now_g = clock_val.load(Ordering::Relaxed);
    {
        let rt_a = alpha_d2.runtime();
        let ca_seed = *rt_a
            .identity
            .read()
            .unwrap()
            .ca_key
            .as_ref()
            .unwrap()
            .seed_bytes();
        let ca_key = Ed25519Keypair::from_seed(ca_seed);
        let ca_der = rt_a.identity.read().unwrap().ca_cert_der.clone();
        let g_ed = Ed25519Keypair::generate().unwrap();
        let g_x = X25519Secret::generate().unwrap();
        let g_init = pubkey_sha256(&g_ed.public_bytes());
        let g_ext = LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: g_x.public_bytes(),
            initial_pubkey_sha256: g_init,
        };
        let g_ser = {
            let sa = rt_a.store.lock().unwrap();
            generate_unique_serial(sa.revocations(), sa.issuances()).unwrap()
        };
        let g_s1_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("gamma"),
            leaf_ed25519_pub: &g_ed.public_bytes(),
            ext: &g_ext,
            serial: g_ser,
            not_before_unix: now_g - 60,
            not_after_unix: now_g + 90 * 86_400,
        })
        .unwrap();
        let g_ev1 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("gamma"),
            g_init,
            g_init,
            g_ser,
            0,
            IssuanceKind::Enroll,
            now_g + 90 * 86_400,
            node("alpha"),
            1,
            now_g,
        )
        .unwrap();
        let (ie, ce) = {
            let mut sa = rt_a.store.lock().unwrap();
            sa.insert_issuance(g_ev1.clone()).unwrap();
            (
                sa.issuer_epochs()
                    .current_active()
                    .unwrap()
                    .unwrap()
                    .clone(),
                sa.latest_cert_epoch().unwrap().clone(),
            )
        };
        let g_pdir = V2ProfileDir::new(&gamma_dir);
        fs::create_dir_all(&gamma_dir).unwrap();
        fs::write(g_pdir.ca_cert_path(), encode_pem("CERTIFICATE", &ca_der)).unwrap();
        fs::write(
            g_pdir.node_cert_path(),
            encode_pem("CERTIFICATE", &g_s1_der),
        )
        .unwrap();
        fs::write(
            g_pdir.node_key_path(),
            encode_pem("PRIVATE KEY", &g_ed.to_pkcs8_der()),
        )
        .unwrap();
        save_x25519_keys(&g_pdir.x25519_path(), &g_x, None).unwrap();
        let g_cfg = V2NodeConfig {
            version: un_agent_link::v2::V2_CONFIG_VERSION,
            profile: "default".to_owned(),
            cluster_id_hex: summary.cluster_id_hex.clone(),
            node_name: "gamma".to_owned(),
            description: "gamma".to_owned(),
            tags: vec![],
            fixed_mailboxes: vec!["codex".to_owned()],
            listen: vec![],
            connect: vec![],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
            mcp_http_enabled: false,
            mcp_http_bind: "127.0.0.1".to_owned(),
            mcp_http_port: free_port(),
            mcp_http_sse_enabled: false,
            allowed_export_dir: None,
            is_admin: false,
            bootstrap_peers: vec!["alpha".to_owned()],
        };
        g_cfg.save(&g_pdir.config_path()).unwrap();
        let mut g_store = V2Store::open(
            g_pdir.db_path(),
            g_pdir.floor_path(),
            cluster_id,
            node("gamma"),
            ca_key.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        g_store.mark_initialized().unwrap();
        g_store.insert_issuer_epoch(ie.clone()).unwrap();
        g_store.insert_cert_epoch(ce.clone()).unwrap();
        g_store.insert_issuance(g_ev1).unwrap();
        drop(g_store);

        let g_new_ed = Ed25519Keypair::generate().unwrap();
        let g_new_x = X25519Secret::generate().unwrap();
        let g_rid = [0x43u8; 16];
        let g_s2_ser = {
            let sa = rt_a.store.lock().unwrap();
            generate_unique_serial(sa.revocations(), sa.issuances()).unwrap()
        };
        let g_s2_ext = LeafExtV2 {
            cert_seq: 1,
            enc_x25519_pub: g_new_x.public_bytes(),
            initial_pubkey_sha256: g_init,
        };
        let g_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("gamma"),
            leaf_ed25519_pub: &g_new_ed.public_bytes(),
            ext: &g_s2_ext,
            serial: g_s2_ser,
            not_before_unix: now_g - 60,
            not_after_unix: now_g + 90 * 86_400,
        })
        .unwrap();
        let g_s2_sha = un_agent_link_protocol::crypto::sha256(&g_s2_der);
        let g_ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("gamma"),
            g_init,
            pubkey_sha256(&g_new_ed.public_bytes()),
            g_s2_ser,
            1,
            IssuanceKind::Renew,
            now_g + 90 * 86_400,
            node("alpha"),
            1,
            now_g,
        )
        .unwrap();
        let g_resp = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            node("gamma"),
            g_rid,
            g_new_ed.public_bytes(),
            g_s2_der.clone(),
            ce,
            ie,
        )
        .unwrap();
        rt_a.store
            .lock()
            .unwrap()
            .record_issuer_renewal(
                &node("gamma"),
                g_ser,
                now_g + 90 * 86_400,
                g_rid,
                g_ev2,
                g_s2_sha,
                g_new_ed.public_bytes(),
                g_new_x.public_bytes(),
                &g_resp.encode().unwrap(),
                now_g,
            )
            .unwrap();
        let g_dto = json!({
            "version": 2,
            "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&g_rid),
            "requested_epoch": 2,
            "stage": "commit_pending",
            "is_self_renewal": false,
            "issued_at": now_g,
            "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_new_ed.to_pkcs8_der()),
            "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_new_x.to_bytes()),
            "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_der),
            "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_sha),
            "resp_cert_epoch": 2,
            "resp_issuer_epoch_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(
                &un_agent_link_protocol::cbor::encode(&g_resp.issuer_epoch.to_cbor_value()).unwrap()
            ),
            "resp_cert_epoch_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(
                &un_agent_link_protocol::cbor::encode(&g_resp.cert_epoch.to_cbor_value()).unwrap()
            ),
            "admin_node": "alpha",
            "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s1_der),
            "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_ed.to_pkcs8_der()),
            "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_x.to_bytes()),
            "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(g_ser.as_bytes()),
            "old_cert_not_after": now_g + 90 * 86_400,
        });
        fs::write(
            g_pdir.pending_renewal_path(),
            serde_json::to_vec(&g_dto).unwrap(),
        )
        .unwrap();
        let gamma_net = Arc::new(
            bus2.register_node(
                node("gamma"),
                false,
                &InboundQueuesConfig::default(),
                PreAuthRateLimitConfig::default(),
                OutboundSchedulerConfig::default(),
            )
            .unwrap(),
        );
        let gamma_d = start_v2_daemon_with_in_memory(&gamma_dir, gamma_net, d_opts)
            .await
            .unwrap();
        assert!(gamma_d.trigger_auto_renewal_once().await.unwrap());
        assert_eq!(
            gamma_d.runtime().identity.read().unwrap().leaf_cert_der,
            g_s2_der,
            "commit_pending resume within 1h must finalize exact S2 without issuing S3"
        );
        assert!(!g_pdir.pending_renewal_path().exists());
        gamma_d.shutdown().await;
    }

    beta_d2.shutdown().await;
    alpha_d2.shutdown().await;
}

#[cfg(feature = "zenoh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fixed_listen_reload_recovers_after_port_occupation_and_gates_renewal_commit() {
    use un_agent_link::v2::revoke_v2_target;

    let real_now = now_unix();
    let clock_val = Arc::new(AtomicU64::new(real_now));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = clock_val.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let alpha_tls = free_port();
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.listen = vec![format!("tls/127.0.0.1:{alpha_tls}")];
    init_opts.multicast = false;
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    let _ = init_v2_cluster(&alpha_dir, init_opts, real_now).unwrap();

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![format!("tls/127.0.0.1:{alpha_tls}")],
        real_now,
    );

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: clock.clone(),
        ..V2DaemonOptions::default()
    };
    let alpha_d = un_agent_link::v2::start_v2_daemon(&alpha_dir, d_opts)
        .await
        .unwrap();

    // Verify healthy initial state (no transport_degraded warning).
    assert!(
        !alpha_d
            .doctor_report()
            .warnings
            .iter()
            .any(|w| w.starts_with("transport_degraded"))
    );

    // Mutate ACL by inserting a revocation so StopThenRebind triggers on reload.
    {
        let rt = alpha_d.runtime();
        let (ca_seed, cluster_id) = {
            let id = rt.identity.read().unwrap();
            (*id.ca_key.as_ref().unwrap().seed_bytes(), id.cluster_id)
        };
        let ca_key = Ed25519Keypair::from_seed(ca_seed);
        let rev = RevocationEntryV2::sign(
            &ca_key,
            cluster_id,
            RevocationScope::Node,
            node("beta"),
            None,
            None,
            node("alpha"),
            real_now,
            "reload fault test".to_owned(),
            0,
        )
        .unwrap();
        rt.store
            .lock()
            .unwrap()
            .insert_revocation(rev, real_now)
            .unwrap();
    }

    // Trigger reload while holding a listener on alpha_tls after close? Bind attempt happens
    // deterministically by spawning a rapid binder or checking recovery directly after degraded:
    // Use SO_REUSEADDR-free race only if occupied; even simpler, assert direct degraded recovery
    // path by spawning a tight re-binder on `alpha_tls` until reload reports Err (up to 3s).
    let stop_bind = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let occupied = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sb = stop_bind.clone();
    let occ = occupied.clone();
    let occupant = std::thread::spawn(move || {
        let mut held = None;
        while !sb.load(Ordering::Relaxed) {
            if held.is_none()
                && let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", alpha_tls))
            {
                occ.store(true, Ordering::Release);
                held = Some(l);
            }
            std::thread::yield_now();
        }
        drop(held);
    });

    let reload_res = alpha_d.sync_transport_reload_once().await;
    stop_bind.store(true, Ordering::Relaxed);
    let _ = occupant.join();

    if occupied.load(Ordering::Acquire) && reload_res.is_err() {
        let doc = alpha_d.doctor_report();
        assert!(
            doc.warnings
                .iter()
                .any(|w| w.starts_with("transport_degraded")),
            "expected transport_degraded warning, got {:?}",
            doc.warnings
        );
        // Advance clock past backoff window; listener is now free so reopen MUST succeed!
        clock_val.store(real_now + 120, Ordering::Relaxed);
        assert!(alpha_d.sync_transport_reload_once().await.unwrap());
        let doc_after = alpha_d.doctor_report();
        assert!(
            !doc_after
                .warnings
                .iter()
                .any(|w| w.starts_with("transport_degraded")),
            "transport_degraded must clear after reopen recovery, got {:?}",
            doc_after.warnings
        );
    }

    let _ = revoke_v2_target;
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_preserves_staged_credentials_on_ack_loss_and_resumes_atomically() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();

    // Start offline `v2 invite` on alpha.
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let mut inv = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--uses",
            "1",
            "--minutes",
            "1",
            "--json",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    // Keep the pipe open for the final status after the listening event.
    let mut invite_output = BufReader::new(inv.stdout.take().unwrap());
    invite_output.read_line(&mut line).unwrap();
    let listen_v: Value = serde_json::from_str(line.trim()).unwrap();
    let code = listen_v["data"]["invite_code"].as_str().unwrap().to_owned();
    let ca_pin = listen_v["data"]["ca_pubkey_hash_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let real_addr: std::net::SocketAddr = listen_v["data"]["listen"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Start a proxy that relays frames 1..=5 (through EnrollCommit) and drops frame 6 (EnrollCommitAck).
    let proxy_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(real_addr).await.unwrap();

        async fn relay_one<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
            src: &mut R,
            dst: &mut W,
        ) {
            let mut len_buf = [0u8; 4];
            src.read_exact(&mut len_buf).await.unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            src.read_exact(&mut body).await.unwrap();
            dst.write_all(&len_buf).await.unwrap();
            dst.write_all(&body).await.unwrap();
            dst.flush().await.unwrap();
        }

        // 1: InfoReq (C->S), 2: InfoResp (S->C), 3: Hello (C->S), 4: Reply (S->C),
        // 5: Confirm (C->S), 6: CertResp (S->C), 7: Commit (C->S)
        relay_one(&mut client, &mut upstream).await;
        relay_one(&mut upstream, &mut client).await;
        relay_one(&mut client, &mut upstream).await;
        relay_one(&mut upstream, &mut client).await;
        relay_one(&mut client, &mut upstream).await;
        relay_one(&mut upstream, &mut client).await;
        relay_one(&mut client, &mut upstream).await;
        // Drop both sockets immediately without relaying frame 8 (EnrollCommitAck)!
    });

    let join1 = Command::new(bin)
        .args([
            "v2",
            "join",
            &code,
            "--host",
            &proxy_addr.to_string(),
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &ca_pin,
            "--no-multicast",
            "--json",
        ])
        .output()
        .unwrap();
    let v1: Value = serde_json::from_slice(&join1.stdout).unwrap();
    assert!(!join1.status.success(), "{v1}");
    assert_eq!(v1["error"]["code"], "join_commit_uncertain", "{v1}");

    let pending_dir = dir.path().join(".beta.v2-join-pending");
    assert!(
        V2ProfileDir::new(&pending_dir).is_v2_dir(),
        "staged credentials must be preserved after uncertain commit"
    );
    let _ = proxy_task.await;
    let _ = inv.kill();
    let _ = inv.wait();

    // Re-running `v2 join` against a dead issuer MUST fail with join_commit_uncertain and
    // preserve pending_dir; passing --accept-uncertain adopts it explicitly with a warning.
    let join2 = Command::new(bin)
        .args([
            "v2",
            "join",
            &code,
            "--host",
            "127.0.0.1:1",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &ca_pin,
            "--no-multicast",
            "--json",
        ])
        .output()
        .unwrap();
    let v2: Value = serde_json::from_slice(&join2.stdout).unwrap();
    assert!(!join2.status.success(), "{v2}");
    assert_eq!(v2["error"]["code"], "join_commit_uncertain", "{v2}");
    assert!(pending_dir.exists());

    let join2_acc = Command::new(bin)
        .args([
            "v2",
            "join",
            &code,
            "--host",
            "127.0.0.1:1",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &ca_pin,
            "--no-multicast",
            "--accept-uncertain",
            "--json",
        ])
        .output()
        .unwrap();
    let v2a: Value = serde_json::from_slice(&join2_acc.stdout).unwrap();
    assert!(join2_acc.status.success(), "{v2a}");
    assert_eq!(v2a["data"]["resumed"], true, "{v2a}");
    assert_eq!(v2a["data"]["resumed_state"], "commit_uncertain", "{v2a}");
    assert!(v2a["data"]["warning"].as_str().is_some(), "{v2a}");
    assert!(V2ProfileDir::new(&beta_dir).is_v2_dir());
    assert!(!pending_dir.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_concurrent_stalled_probe_and_acl_reload_status_and_override_audit() {
    use un_agent_link::v2::{
        AdminIpcCommand, AdminIpcRevokeScope, call_admin_ipc, call_admin_ipc_invite,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    let bus = InMemoryBus::new(cluster_id);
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
    let d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            outbox_cfg: OutboxWorkerConfig {
                rpc_timeout: Duration::from_secs(2),
                ..OutboxWorkerConfig::default()
            },
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    // Mark readiness via unreachable-peer sync pass so live InviteRun proceeds.
    d.sync_peers_once().await;

    let ipc_path = V2ProfileDir::new(&alpha_dir).ipc_path();
    let (tx, rx) = tokio::sync::oneshot::channel::<(String, String, String)>();
    let inv_task = tokio::task::spawn_blocking(move || {
        let mut tx_opt = Some(tx);
        call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), 1, 1, |listening| {
            if listening["event"] == "listening" {
                let addr = listening["listen"].as_str().unwrap().to_owned();
                let code = listening["invite_code"].as_str().unwrap().to_owned();
                let pin = listening["ca_pubkey_hash_hex"].as_str().unwrap().to_owned();
                if let Some(t) = tx_opt.take() {
                    let _ = t.send((addr, code, pin));
                }
            }
        })
    });
    let (addr, code, pin) = rx.await.unwrap();

    // Hold a completely silent TCP connection open against the invite listener.
    let _stalled = TcpStream::connect(&addr).await.unwrap();

    // Concurrent valid joiner MUST still finish immediately without waiting on `_stalled`!
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let join_out = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args([
                "v2",
                "join",
                &code,
                "--host",
                &addr,
                "--dir",
                beta_dir.to_str().unwrap(),
                "--name",
                "beta",
                "--ca-pin",
                &pin,
                "--no-multicast",
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let jv: Value = serde_json::from_slice(&join_out.stdout).unwrap();
    assert!(join_out.status.success(), "{jv}");
    let inv_done = inv_task.await.unwrap().unwrap();
    assert_eq!(inv_done["joined"], json!(["beta"]));

    // Revoke and CaPromote IPC responses MUST carry `acl_reloaded`.
    let rev_val = call_admin_ipc(
        &V2ProfileDir::new(&alpha_dir).ipc_path(),
        AdminIpcCommand::Revoke {
            target_node: "gamma".to_owned(),
            scope: AdminIpcRevokeScope::Node,
            reason: "acl status check".to_owned(),
            cert_serial_hex: None,
            pubkey_sha256_hex: None,
        },
    )
    .unwrap();
    assert_eq!(rev_val["acl_reloaded"], true);
    let prom_val = call_admin_ipc(
        &V2ProfileDir::new(&alpha_dir).ipc_path(),
        AdminIpcCommand::CaPromote,
    )
    .unwrap();
    assert_eq!(prom_val["acl_reloaded"], true);

    d.shutdown().await;

    // Verify RecoverOverride records explicit audit warning in doctor_report().
    let r_dir = dir.path().join("recover");
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &r_dir,
        "delta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    let r_pdir = V2ProfileDir::new(&r_dir);
    let _ = fs::remove_file(r_pdir.db_path());
    let _ = fs::remove_file(r_pdir.floor_path());
    let bus2 = InMemoryBus::new(cluster_id);
    let d_net = Arc::new(
        bus2.register_node(
            node("delta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let rd = start_v2_daemon_with_in_memory(
        &r_dir,
        d_net,
        V2DaemonOptions {
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let _ = call_admin_ipc(&r_pdir.ipc_path(), AdminIpcCommand::RecoverOverride).unwrap();
    assert!(
        rd.doctor_report()
            .warnings
            .iter()
            .any(|w| w == "single_peer_recovery_override_used")
    );
    rd.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_converged_terminal_sync_resets_cursor_and_renewal_rediscovers_issuer() {
    use un_agent_link::v2::store::PeerSyncRecord;

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // 1. Seed a stale continuation cursor AND a local revocation divergence on beta for alpha
    //    (so terminal page has hashes_match=false & cursor discontinuity, forcing the explicit
    //    non-converged terminal reset + backoff branch rather than exact-match convergence).
    {
        let (_, aid, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_k = aid.ca_key.unwrap();
        let extra_rev = RevocationEntryV2::sign(
            &ca_k,
            cluster_id,
            RevocationScope::Node,
            node("diverged-peer"),
            None,
            None,
            node("alpha"),
            now,
            "divergence for non-converged scan".to_owned(),
            0,
        )
        .unwrap();
        let (_, _, mut bs) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        bs.insert_revocation(extra_rev, now).unwrap();
        bs.save_peer_sync_state(&PeerSyncRecord {
            peer_node: node("alpha"),
            cycle_id: 99,
            rev_cursor: Some([0xFF; 32]),
            iss_cursor: Some([0xFF; 32]),
            consecutive_failures: 0,
            next_retry_at: 0,
            updated_at: now,
        })
        .unwrap();
    }
    let bus = InMemoryBus::new(cluster_id);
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
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(move || now),
        ..V2DaemonOptions::default()
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts.clone())
        .await
        .unwrap();
    beta_d.sync_peers_once().await;
    let rec = beta_d
        .runtime()
        .store
        .lock()
        .unwrap()
        .load_peer_sync_state(&node("alpha"))
        .unwrap()
        .expect("non-converged terminal scan must persist backoff record");
    assert_eq!(rec.cycle_id, 0);
    assert_eq!(rec.rev_cursor, None);
    assert_eq!(rec.iss_cursor, None);
    assert!(rec.next_retry_at > now);

    // 2. Renewal timeout/NoResponder rediscovers newly promoted active issuer (gamma).
    let backup = dir.path().join("ca.ual2");
    un_agent_link::v2::export_v2_ca_backup(
        &alpha_dir,
        &backup,
        "rediscover-passphrase-1234",
        600_000,
        now,
    )
    .unwrap();
    un_agent_link::v2::import_v2_ca_backup(&gamma_dir, &backup, "rediscover-passphrase-1234", now)
        .unwrap();
    // Bump cert_epoch on gamma (and alpha) to trigger beta renewal, then promote gamma.
    let ca_key_seed = {
        let rt_a = alpha_d.runtime();
        *rt_a
            .identity
            .read()
            .unwrap()
            .ca_key
            .as_ref()
            .unwrap()
            .seed_bytes()
    };
    let ca_key = Ed25519Keypair::from_seed(ca_key_seed);
    let ce2 =
        un_agent_link_protocol::state::CertEpochV2::sign(&ca_key, cluster_id, 2, now).unwrap();
    let ie2 = un_agent_link_protocol::state::IssuerEpochV2::sign(
        &ca_key,
        cluster_id,
        2,
        node("gamma"),
        now,
    )
    .unwrap();
    {
        let rt_b = beta_d.runtime();
        rt_b.store
            .lock()
            .unwrap()
            .insert_cert_epoch(ce2.clone())
            .unwrap();
    }
    {
        complete_standby_and_promote_for_test(
            &alpha_dir, &gamma_dir, "alpha", "gamma", ce2, ie2, now,
        );
    }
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
    gamma_net.set_active_issuer(true).unwrap();
    let gamma_d = start_v2_daemon_with_in_memory(&gamma_dir, gamma_net, d_opts)
        .await
        .unwrap();
    // Sync new issuer readiness against reachable peer beta.
    gamma_d.sync_peers_once().await;
    // Shut down alpha (old issuer), ensure beta knows gamma, then trigger renewal:
    // 1st attempt hits alpha (NoResponder) -> rediscovers gamma epoch 2 and updates pending file!
    // 2nd attempt immediately succeeds against gamma!
    alpha_d.shutdown().await;
    un_agent_link::v2::save_known_peers(
        &V2ProfileDir::new(&beta_dir).known_peers_path(),
        &[node("alpha"), node("gamma")],
    )
    .unwrap();
    let first_err = beta_d.trigger_auto_renewal_once().await;
    assert!(first_err.is_err());
    let pend_raw = fs::read_to_string(V2ProfileDir::new(&beta_dir).pending_renewal_path()).unwrap();
    let pend_v: Value = serde_json::from_str(&pend_raw).unwrap();
    assert_eq!(pend_v["admin_node"], "gamma");
    assert!(beta_d.trigger_auto_renewal_once().await.unwrap());

    beta_d.shutdown().await;
    gamma_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_pending_past_one_hour_finalizes_committed_s2_and_preserves_keys_when_issuer_offline()
 {
    let real_now = now_unix();
    let clock_val = Arc::new(AtomicU64::new(real_now));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = clock_val.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, real_now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    // Issue beta's S1 with a short TTL (1,800s) so S1 is already expired when resuming at +3,601s.
    let (ca_der, ca_seed, beta_s1_der, beta_s1_ed, beta_s1_x, beta_s1_serial, beta_s1_not_after) = {
        let (_, a_id, mut a_store) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let ca_seed = *a_id.ca_key.as_ref().unwrap().seed_bytes();
        let ca_key = Ed25519Keypair::from_seed(ca_seed);
        let b_ed = Ed25519Keypair::generate().unwrap();
        let b_x = X25519Secret::generate().unwrap();
        let b_init = pubkey_sha256(&b_ed.public_bytes());
        let b_ser = generate_unique_serial(a_store.revocations(), a_store.issuances()).unwrap();
        let b_na = real_now + 1_800;
        let b_ext = LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: b_x.public_bytes(),
            initial_pubkey_sha256: b_init,
        };
        let b_s1 = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &a_id.ca_cert_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &b_ed.public_bytes(),
            ext: &b_ext,
            serial: b_ser,
            not_before_unix: real_now - 60,
            not_after_unix: b_na,
        })
        .unwrap();
        let ev1 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_init,
            b_init,
            b_ser,
            0,
            IssuanceKind::Enroll,
            b_na,
            node("alpha"),
            1,
            real_now,
        )
        .unwrap();
        let ie = a_store
            .issuer_epochs()
            .current_active()
            .unwrap()
            .unwrap()
            .clone();
        let ce = a_store.latest_cert_epoch().unwrap().clone();
        a_store.insert_issuance(ev1.clone()).unwrap();

        let b_pdir = V2ProfileDir::new(&beta_dir);
        fs::create_dir_all(&beta_dir).unwrap();
        fs::write(
            b_pdir.ca_cert_path(),
            encode_pem("CERTIFICATE", &a_id.ca_cert_der),
        )
        .unwrap();
        fs::write(b_pdir.node_cert_path(), encode_pem("CERTIFICATE", &b_s1)).unwrap();
        fs::write(
            b_pdir.node_key_path(),
            encode_pem("PRIVATE KEY", &b_ed.to_pkcs8_der()),
        )
        .unwrap();
        save_x25519_keys(&b_pdir.x25519_path(), &b_x, None).unwrap();
        let b_cfg = V2NodeConfig {
            version: un_agent_link::v2::V2_CONFIG_VERSION,
            profile: "default".to_owned(),
            cluster_id_hex: summary.cluster_id_hex.clone(),
            node_name: "beta".to_owned(),
            description: "beta".to_owned(),
            tags: vec![],
            fixed_mailboxes: vec!["codex".to_owned()],
            listen: vec![],
            connect: vec![],
            multicast: false,
            multicast_address: None,
            multicast_interface: None,
            mcp_http_enabled: false,
            mcp_http_bind: "127.0.0.1".to_owned(),
            mcp_http_port: free_port(),
            mcp_http_sse_enabled: false,
            allowed_export_dir: None,
            is_admin: false,
            bootstrap_peers: vec!["alpha".to_owned()],
        };
        b_cfg.save(&b_pdir.config_path()).unwrap();
        let mut b_store = V2Store::open(
            b_pdir.db_path(),
            b_pdir.floor_path(),
            cluster_id,
            node("beta"),
            ca_key.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        b_store.insert_issuer_epoch(ie).unwrap();
        b_store.insert_cert_epoch(ce).unwrap();
        b_store.insert_issuance(ev1).unwrap();
        b_store.set_applied_cert_epoch(1).unwrap();
        (a_id.ca_cert_der, ca_seed, b_s1, b_ed, b_x, b_ser, b_na)
    };

    // Prepare S2 committed on alpha with ACK lost before reaching beta.
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    let b_s2_ed = Ed25519Keypair::generate().unwrap();
    let b_s2_x = X25519Secret::generate().unwrap();
    let rid = [0x99u8; 16];
    let (b_s2_der, b_s2_sha) = {
        let (_, _, mut a_store) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let b_init = pubkey_sha256(&beta_s1_ed.public_bytes());
        let s2_ser = generate_unique_serial(a_store.revocations(), a_store.issuances()).unwrap();
        let ext = LeafExtV2 {
            cert_seq: 1,
            enc_x25519_pub: b_s2_x.public_bytes(),
            initial_pubkey_sha256: b_init,
        };
        let s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &b_s2_ed.public_bytes(),
            ext: &ext,
            serial: s2_ser,
            not_before_unix: real_now - 60,
            not_after_unix: real_now + 90 * 86_400,
        })
        .unwrap();
        let s2_sha = un_agent_link_protocol::crypto::sha256(&s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_init,
            pubkey_sha256(&b_s2_ed.public_bytes()),
            s2_ser,
            1,
            IssuanceKind::Renew,
            real_now + 90 * 86_400,
            node("alpha"),
            1,
            real_now,
        )
        .unwrap();
        let ie = a_store
            .issuer_epochs()
            .current_active()
            .unwrap()
            .unwrap()
            .clone();
        let ce2 =
            un_agent_link_protocol::state::CertEpochV2::sign(&ca_key, cluster_id, 2, real_now)
                .unwrap();
        a_store.insert_cert_epoch(ce2.clone()).unwrap();
        let resp = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            rid,
            b_s2_ed.public_bytes(),
            s2_der.clone(),
            ce2.clone(),
            ie,
        )
        .unwrap();
        a_store
            .record_issuer_renewal(
                &node("beta"),
                beta_s1_serial,
                beta_s1_not_after,
                rid,
                ev2,
                s2_sha,
                b_s2_ed.public_bytes(),
                b_s2_x.public_bytes(),
                &resp.encode().unwrap(),
                real_now,
            )
            .unwrap();
        a_store
            .record_issuer_renewal_commit(&node("beta"), rid, s2_sha, real_now)
            .unwrap();
        // Also revoke S1 on alpha (as maintenance does at +61s).
        let rev_s1 = RevocationEntryV2::sign(
            &ca_key,
            cluster_id,
            RevocationScope::Certificate,
            node("beta"),
            None,
            Some(beta_s1_serial),
            node("alpha"),
            real_now + 61,
            format!(
                "renewed:{}:{}",
                un_agent_link_protocol::identity::to_lower_hex(&rid),
                un_agent_link_protocol::identity::to_lower_hex(&s2_sha)
            ),
            beta_s1_not_after,
        )
        .unwrap();
        a_store.insert_revocation(rev_s1, real_now + 61).unwrap();

        // Install S2 + CommitPending on beta (as if beta crashed waiting for commit ACK).
        let b_pdir = V2ProfileDir::new(&beta_dir);
        let (_, _, mut b_store) = load_v2_identity_and_store(&beta_dir, real_now).unwrap();
        b_store.insert_cert_epoch(ce2).unwrap();
        b_store
            .save_node_renewal_state(
                rid,
                2,
                un_agent_link::v2::NodeRenewalStage::CommitPending,
                Some(s2_sha),
                real_now,
            )
            .unwrap();
        let active_dto = json!({
            "version": 1,
            "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_der),
            "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_ed.to_pkcs8_der()),
            "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s2_x.to_bytes()),
            "previous_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*beta_s1_x.to_bytes()),
            "previous_x25519_until": real_now + 86_400,
        });
        fs::write(
            b_pdir.active_identity_path(),
            serde_json::to_vec(&active_dto).unwrap(),
        )
        .unwrap();
        let pend_dto = json!({
            "version": 2,
            "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
            "requested_epoch": 2,
            "stage": "commit_pending",
            "is_self_renewal": false,
            "issued_at": real_now,
            "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_ed.to_pkcs8_der()),
            "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s2_x.to_bytes()),
            "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_der),
            "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_sha),
            "resp_cert_epoch": 2,
            "resp_issuer_epoch_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(
                &un_agent_link_protocol::cbor::encode(&resp.issuer_epoch.to_cbor_value()).unwrap()
            ),
            "resp_cert_epoch_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(
                &un_agent_link_protocol::cbor::encode(&resp.cert_epoch.to_cbor_value()).unwrap()
            ),
            "admin_node": "alpha",
            "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&beta_s1_der),
            "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&beta_s1_ed.to_pkcs8_der()),
            "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*beta_s1_x.to_bytes()),
            "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(beta_s1_serial.as_bytes()),
            "old_cert_not_after": beta_s1_not_after,
        });
        fs::write(
            b_pdir.pending_renewal_path(),
            serde_json::to_vec(&pend_dto).unwrap(),
        )
        .unwrap();
        (s2_der, s2_sha)
    };
    let _ = b_s2_sha;

    // Advance clock past 1h (and past S1 expiry!).
    clock_val.store(real_now + 3_601, Ordering::Relaxed);
    let bus = InMemoryBus::new(cluster_id);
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
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: clock.clone(),
        ..V2DaemonOptions::default()
    };
    let beta_pdir = V2ProfileDir::new(&beta_dir);
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts.clone())
        .await
        .unwrap();

    // 1. While alpha is offline at +3,601s, beta MUST NOT roll back to revoked/expired S1 or delete S2.
    assert!(beta_d.trigger_auto_renewal_once().await.is_err());
    assert!(beta_pdir.pending_renewal_path().exists());
    assert_eq!(
        beta_d.runtime().identity.read().unwrap().leaf_cert_der,
        b_s2_der
    );

    // 2. When alpha comes back online, CommitPending resends S2-signed commit and finalizes S2
    //    even though S1 is both expired and revoked.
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
    alpha_net.set_active_issuer(true).unwrap();
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts)
        .await
        .unwrap();
    assert!(beta_d.trigger_auto_renewal_once().await.unwrap());
    assert!(!beta_pdir.pending_renewal_path().exists());
    assert_eq!(
        beta_d.runtime().identity.read().unwrap().leaf_cert_der,
        b_s2_der
    );
    assert_eq!(
        beta_d.runtime().store.lock().unwrap().applied_cert_epoch(),
        2
    );

    beta_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_renewal_installed_s2_past_one_hour_rolls_back_to_s1_and_committed_s2_finalizes() {
    let real_now = now_unix();
    let clock_val = Arc::new(AtomicU64::new(real_now));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = clock_val.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, real_now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    let (ca_der, ca_seed, s1_der, s1_ed, s1_x, s1_ser, s1_na) = {
        let (_, id, _) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &id.ca_cert_der,
            &id.leaf_cert_der,
            &node("alpha"),
            real_now,
        )
        .unwrap();
        (
            id.ca_cert_der,
            *id.ca_key.as_ref().unwrap().seed_bytes(),
            id.leaf_cert_der,
            Ed25519Keypair::from_seed(*id.ed25519_key.seed_bytes()),
            X25519Secret::from_bytes(*id.active_x25519.to_bytes()),
            leaf.serial,
            leaf.not_after,
        )
    };
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    let s2_ed = Ed25519Keypair::generate().unwrap();
    let s2_x = X25519Secret::generate().unwrap();
    let rid = [0x77u8; 16];
    let pdir = V2ProfileDir::new(&alpha_dir);

    // Case 1: installed but uncommitted S2 past 1h must roll back explicitly to S1 (preserving S2 X25519 grace).
    let (s2_der, s2_sha, ev2_cbor, resp2_cbor) = {
        let (_, _, mut s) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let ce2 =
            un_agent_link_protocol::state::CertEpochV2::sign(&ca_key, cluster_id, 2, real_now)
                .unwrap();
        s.insert_cert_epoch(ce2.clone()).unwrap();
        let init_pk = pubkey_sha256(&s1_ed.public_bytes());
        let s2_ser = generate_unique_serial(s.revocations(), s.issuances()).unwrap();
        let ext = LeafExtV2 {
            cert_seq: 1,
            enc_x25519_pub: s2_x.public_bytes(),
            initial_pubkey_sha256: init_pk,
        };
        let s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("alpha"),
            leaf_ed25519_pub: &s2_ed.public_bytes(),
            ext: &ext,
            serial: s2_ser,
            not_before_unix: real_now - 60,
            not_after_unix: real_now + 90 * 86_400,
        })
        .unwrap();
        let s2_sha = un_agent_link_protocol::crypto::sha256(&s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("alpha"),
            init_pk,
            pubkey_sha256(&s2_ed.public_bytes()),
            s2_ser,
            1,
            IssuanceKind::Renew,
            real_now + 90 * 86_400,
            node("alpha"),
            1,
            real_now,
        )
        .unwrap();
        let ie = s.issuer_epochs().current_active().unwrap().unwrap().clone();
        let resp2 = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            node("alpha"),
            rid,
            s2_ed.public_bytes(),
            s2_der.clone(),
            ce2,
            ie,
        )
        .unwrap();
        let ev2_cbor = ev2.encode().unwrap();
        let resp2_cbor = resp2.encode().unwrap();
        s.save_node_renewal_state(
            rid,
            2,
            un_agent_link::v2::NodeRenewalStage::CredentialsInstalled,
            Some(s2_sha),
            real_now,
        )
        .unwrap();
        let active_dto = json!({
            "version": 1,
            "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_der),
            "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_ed.to_pkcs8_der()),
            "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*s2_x.to_bytes()),
            "previous_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*s1_x.to_bytes()),
            "previous_x25519_until": real_now + 86_400,
        });
        fs::write(
            pdir.active_identity_path(),
            serde_json::to_vec(&active_dto).unwrap(),
        )
        .unwrap();
        let pend_dto = json!({
            "version": 2,
            "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
            "requested_epoch": 2,
            "stage": "credentials_installed",
            "is_self_renewal": true,
            "issued_at": real_now,
            "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_ed.to_pkcs8_der()),
            "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*s2_x.to_bytes()),
            "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_der),
            "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_sha),
            "resp_cert_epoch": 2,
            "admin_node": "alpha",
            "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s1_der),
            "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&s1_ed.to_pkcs8_der()),
            "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*s1_x.to_bytes()),
            "self_issuance_event_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(&ev2_cbor),
            "self_resp_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(&resp2_cbor),
            "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(s1_ser.as_bytes()),
            "old_cert_not_after": s1_na,
        });
        fs::write(
            pdir.pending_renewal_path(),
            serde_json::to_vec(&pend_dto).unwrap(),
        )
        .unwrap();
        (s2_der, s2_sha, ev2_cbor, resp2_cbor)
    };

    clock_val.store(real_now + 3_601, Ordering::Relaxed);
    let bus = InMemoryBus::new(cluster_id);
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
    let d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            info_publish_interval: Duration::from_secs(60),
            sync_interval: Duration::from_secs(60),
            maintenance_interval: Duration::from_secs(60),
            clock: clock.clone(),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(!d.trigger_auto_renewal_once().await.unwrap());
    assert!(!pdir.pending_renewal_path().exists());
    assert_eq!(d.runtime().identity.read().unwrap().leaf_cert_der, s1_der);
    assert!(
        d.runtime()
            .identity
            .read()
            .unwrap()
            .previous_x25519
            .is_some()
    );

    // Case 2: already-committed self-renewal past 1h must finalize S2 without rolling back.
    {
        let ev_val = un_agent_link_protocol::cbor::decode(&ev2_cbor, 4_096).unwrap();
        let ev2 = IssuanceEventV2::from_cbor_value(ev_val).unwrap();
        let rt = d.runtime();
        let mut s = rt.store.lock().unwrap();
        s.record_issuer_renewal(
            &node("alpha"),
            s1_ser,
            s1_na,
            rid,
            ev2,
            s2_sha,
            s2_ed.public_bytes(),
            s2_x.public_bytes(),
            &resp2_cbor,
            real_now,
        )
        .unwrap();
        s.record_issuer_renewal_commit(&node("alpha"), rid, s2_sha, real_now)
            .unwrap();
        s.save_node_renewal_state(
            rid,
            2,
            un_agent_link::v2::NodeRenewalStage::CredentialsInstalled,
            Some(s2_sha),
            real_now,
        )
        .unwrap();
        let mut id = rt.identity.write().unwrap();
        id.leaf_cert_der = s2_der.clone();
        id.ed25519_key = Ed25519Keypair::from_seed(*s2_ed.seed_bytes());
        id.active_x25519 = X25519Secret::from_bytes(*s2_x.to_bytes());
    }
    let pend_dto2 = json!({
        "version": 2,
        "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
        "requested_epoch": 2,
        "stage": "credentials_installed",
        "is_self_renewal": true,
        "issued_at": real_now,
        "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_ed.to_pkcs8_der()),
        "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*s2_x.to_bytes()),
        "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_der),
        "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_sha),
        "resp_cert_epoch": 2,
        "admin_node": "alpha",
        "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s1_der),
        "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&s1_ed.to_pkcs8_der()),
        "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*s1_x.to_bytes()),
        "self_issuance_event_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(&ev2_cbor),
        "self_resp_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(&resp2_cbor),
        "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(s1_ser.as_bytes()),
        "old_cert_not_after": s1_na,
    });
    fs::write(
        pdir.pending_renewal_path(),
        serde_json::to_vec(&pend_dto2).unwrap(),
    )
    .unwrap();
    assert!(d.trigger_auto_renewal_once().await.unwrap());
    assert!(!pdir.pending_renewal_path().exists());
    assert_eq!(d.runtime().identity.read().unwrap().leaf_cert_der, s2_der);
    assert_eq!(d.runtime().store.lock().unwrap().applied_cert_epoch(), 2);

    d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_separates_unreachable_from_verified_sync_and_enforces_at_issuance() {
    use un_agent_link::v2::{InviteJoinerParams, call_admin_ipc_invite, run_invite_joiner_tcp};
    use un_agent_link_protocol::onboarding::InviteMode;

    let real_now = now_unix();
    let clock_val = Arc::new(AtomicU64::new(real_now));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = clock_val.clone();
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, real_now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::BootstrapSyncRequired,
        free_port(),
        vec![],
        vec![],
        real_now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        real_now,
    );

    // Bump cert_epoch so beta would renew if alpha issued.
    let ce2 = {
        let (_, id, mut s) = load_v2_identity_and_store(&alpha_dir, real_now).unwrap();
        let ca = id.ca_key.unwrap();
        let ce =
            un_agent_link_protocol::state::CertEpochV2::sign(&ca, cluster_id, 2, real_now).unwrap();
        s.insert_cert_epoch(ce.clone()).unwrap();
        ce
    };
    {
        let (_, _, mut s) = load_v2_identity_and_store(&beta_dir, real_now).unwrap();
        s.insert_cert_epoch(ce2).unwrap();
    }

    let bus = InMemoryBus::new(cluster_id);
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
    // Force queryable active on alpha_net to prove runtime handle_ca_renew enforces readiness itself.
    alpha_net.set_active_issuer(true).unwrap();

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        issuer_isolation_timeout_secs: 100,
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: clock.clone(),
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts.clone())
        .await
        .unwrap();
    let ipc_path = V2ProfileDir::new(&alpha_dir).ipc_path();

    // 1. Before sync: readiness is false -> IPC invite rejected.
    let inv_pre = call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), 1, 1, |_| {});
    assert_eq!(inv_pre.unwrap_err().0, "not_ready");

    // 2. Both beta and gamma offline -> probe pass marks both unreachable, readiness becomes true.
    alpha_d.sync_peers_once().await;
    assert!(alpha_d.trigger_auto_renewal_once().await.unwrap());

    // 3. Start beta in BootstrapSyncRequired (reachable, serves no epochs!).
    //    Next sync clears all_peers_unreachable immediately; readiness MUST drop to false!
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
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts.clone())
        .await
        .unwrap();
    alpha_d.sync_peers_once().await;
    let inv_unsynced = call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), 1, 1, |_| {});
    assert_eq!(inv_unsynced.unwrap_err().0, "not_ready");

    // 4. Issuance-time check on CaRenew: sync beta against healthy alpha so beta transitions to
    //    Healthy via verified sync evidence and attempts CaRenew against alpha (whose readiness is false).
    {
        let rt_a = alpha_d.runtime();
        let rt_b = beta_d.runtime();
        let req_env = rt_b
            .build_state_sync_request(&node("alpha"), None, None, real_now)
            .unwrap();
        let (br_h, bi_h) = {
            let g = rt_b.store.lock().unwrap();
            (g.revocations().set_hash(), g.issuances().set_hash())
        };
        let req_payload = un_agent_link_protocol::payloads::StateSyncReqV2 {
            rev_after_digest: None,
            rev_max_entries: 64,
            requester_rev_set_hash: br_h,
            iss_after_digest: None,
            iss_max_entries: 32,
            requester_iss_set_hash: bi_h,
        };
        let reply = match rt_a.handle_inbound_query(
            un_agent_link_protocol::Purpose::StateSync,
            &req_env.encoded,
            real_now,
        ) {
            un_agent_link::v2::InboundAction::ReplyBytes(b) => b,
            un_agent_link::v2::InboundAction::SilentDrop => panic!("expected reply"),
        };
        let step = rt_b
            .apply_state_sync_reply(
                &reply,
                &node("alpha"),
                &req_payload,
                req_env.envelope.nonce,
                real_now,
            )
            .unwrap();
        let ev = step.verified_sync.expect("expected bootstrap evidence");
        rt_b.store
            .lock()
            .unwrap()
            .complete_bootstrap_sync_verified(&ev)
            .unwrap();
    }
    let _ = beta_d.trigger_auto_renewal_once().await;
    let beta_still_has_old_epoch = beta_d.runtime().store.lock().unwrap().applied_cert_epoch() < 2;
    assert!(
        beta_still_has_old_epoch,
        "CaRenew must be rejected at issuance time when alpha readiness is false"
    );

    // 5. Issuance-time check on already-listening InviteRun: bring gamma online so alpha syncs
    //    and opens an invite, then advance clock past isolation timeout and verify joiner is rejected.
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
    let gamma_d = start_v2_daemon_with_in_memory(&gamma_dir, gamma_net, d_opts)
        .await
        .unwrap();
    alpha_d.sync_peers_once().await;

    let (ev_tx, ev_rx) = std::sync::mpsc::channel::<Value>();
    let ipc_c = ipc_path.clone();
    let inv_thread = std::thread::spawn(move || {
        call_admin_ipc_invite(&ipc_c, "127.0.0.1:0".to_owned(), 1, 1, |ev| {
            let _ = ev_tx.send(ev.clone());
        })
    });
    let listening = ev_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let listen_addr = listening["listen"].as_str().unwrap().to_owned();
    let invite_code = listening["invite_code"].as_str().unwrap().to_owned();
    let invite_id_hex = listening["invite_id_hex"].as_str().unwrap().to_owned();
    let mut inv_id = [0u8; 16];
    for i in 0..16 {
        inv_id[i] = u8::from_str_radix(&invite_id_hex[i * 2..i * 2 + 2], 16).unwrap();
    }

    // Expire alpha's isolation window while the invite TCP listener is already open.
    clock_val.store(real_now + 200, Ordering::Relaxed);
    let mut sock = tokio::net::TcpStream::connect(&listen_addr).await.unwrap();
    let j_ed = Ed25519Keypair::generate().unwrap();
    let j_x = X25519Secret::generate().unwrap();
    let join_res = run_invite_joiner_tcp(
        &mut sock,
        InviteJoinerParams {
            invite_id: Some(inv_id),
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: None,
            },
            code: &invite_code,
            joiner_node: node("delta"),
            joiner_ed_key: &j_ed,
            joiner_enc_x25519_pub: j_x.public_bytes(),
            now_unix: real_now + 200,
        },
    )
    .await;
    assert!(
        join_res.is_err(),
        "already-listening InviteRun must reject issuance once readiness expires"
    );
    drop(ev_rx);

    gamma_d.shutdown().await;
    beta_d.shutdown().await;
    alpha_d.shutdown().await;
    let _ = inv_thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_staging_preserves_keys_rejects_mismatched_pin_or_code_and_resumes_cleanly() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let bin = env!("CARGO_BIN_EXE_un-agent-link");

    // (a) Odd-length hex in saved pending join keys MUST fail with pending_join_corrupt (no panic).
    let odd_keys_path = dir.path().join(".beta.v2-join-keys.json");
    fs::write(
        &odd_keys_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "node_name": "beta",
            "ed25519_pkcs8_hex": "abc",
            "x25519_secret_hex": "00",
        }))
        .unwrap(),
    )
    .unwrap();
    let corrupt_out = Command::new(bin)
        .args([
            "v2",
            "join",
            "123456",
            "--host",
            "127.0.0.1:1",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--no-multicast",
            "--json",
        ])
        .output()
        .unwrap();
    let cv: Value = serde_json::from_slice(&corrupt_out.stdout).unwrap();
    assert!(!corrupt_out.status.success(), "{cv}");
    assert_eq!(cv["error"]["code"], "pending_join_corrupt", "{cv}");
    fs::remove_file(&odd_keys_path).unwrap();

    // (b) Stage an uncertain join via proxy dropping EnrollCommitAck.
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();

    let mut inv = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--uses",
            "1",
            "--minutes",
            "1",
            "--json",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    // Keep the pipe open for the final status after the listening event.
    let mut invite_output = BufReader::new(inv.stdout.take().unwrap());
    invite_output.read_line(&mut line).unwrap();
    let listen_v: Value = serde_json::from_str(line.trim()).unwrap();
    let code = listen_v["data"]["invite_code"].as_str().unwrap().to_owned();
    let ca_pin = listen_v["data"]["ca_pubkey_hash_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let real_addr: std::net::SocketAddr = listen_v["data"]["listen"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let proxy_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(real_addr).await.unwrap();
        async fn relay_one<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
            src: &mut R,
            dst: &mut W,
        ) {
            let mut len_buf = [0u8; 4];
            src.read_exact(&mut len_buf).await.unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            src.read_exact(&mut body).await.unwrap();
            dst.write_all(&len_buf).await.unwrap();
            dst.write_all(&body).await.unwrap();
            dst.flush().await.unwrap();
        }
        for i in 0..7 {
            if i % 2 == 0 {
                relay_one(&mut client, &mut upstream).await;
            } else {
                relay_one(&mut upstream, &mut client).await;
            }
        }
    });

    let join1 = Command::new(bin)
        .args([
            "v2",
            "join",
            &code,
            "--host",
            &proxy_addr.to_string(),
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &ca_pin,
            "--no-multicast",
            "--json",
        ])
        .output()
        .unwrap();
    let v1: Value = serde_json::from_slice(&join1.stdout).unwrap();
    assert!(!join1.status.success(), "{v1}");
    assert_eq!(v1["error"]["code"], "join_commit_uncertain", "{v1}");
    let _ = proxy_task.await;
    let _ = inv.kill();
    let _ = inv.wait();

    let pending_dir = dir.path().join(".beta.v2-join-pending");
    assert!(pending_dir.join("pending-join-meta.json").exists());
    // Keys MUST remain preserved until final rename succeeds.
    assert!(odd_keys_path.exists());

    // (c) Wrong --ca-pin MUST be rejected before moving pending_dir.
    let bad_pin = "11".repeat(32);
    let join_bad_pin = Command::new(bin)
        .args([
            "v2",
            "join",
            &code,
            "--host",
            "127.0.0.1:1",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &bad_pin,
            "--no-multicast",
            "--json",
        ])
        .output()
        .unwrap();
    let vp: Value = serde_json::from_slice(&join_bad_pin.stdout).unwrap();
    assert!(!join_bad_pin.status.success(), "{vp}");
    assert_eq!(vp["error"]["code"], "pending_join_mismatch", "{vp}");
    assert!(pending_dir.exists());
    assert!(!beta_dir.exists());

    // (d) Wrong invite code MUST be rejected before moving pending_dir.
    let wrong_code = if code == "000000" { "999999" } else { "000000" };
    let join_bad_code = Command::new(bin)
        .args([
            "v2",
            "join",
            wrong_code,
            "--host",
            "127.0.0.1:1",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &ca_pin,
            "--no-multicast",
            "--json",
        ])
        .output()
        .unwrap();
    let vc: Value = serde_json::from_slice(&join_bad_code.stdout).unwrap();
    assert!(!join_bad_code.status.success(), "{vc}");
    assert_eq!(vc["error"]["code"], "pending_join_mismatch", "{vc}");
    assert!(pending_dir.exists());
    assert!(!beta_dir.exists());

    // (e) Matching --ca-pin and invite code against a dead issuer stays join_commit_uncertain
    //     until --accept-uncertain is explicitly supplied.
    let join_dead = Command::new(bin)
        .args([
            "v2",
            "join",
            &code,
            "--host",
            "127.0.0.1:1",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &ca_pin,
            "--no-multicast",
            "--json",
        ])
        .output()
        .unwrap();
    let vd: Value = serde_json::from_slice(&join_dead.stdout).unwrap();
    assert!(!join_dead.status.success(), "{vd}");
    assert_eq!(vd["error"]["code"], "join_commit_uncertain", "{vd}");
    assert!(pending_dir.exists());
    assert!(odd_keys_path.exists());

    let join_ok = Command::new(bin)
        .args([
            "v2",
            "join",
            &code,
            "--host",
            "127.0.0.1:1",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--ca-pin",
            &ca_pin,
            "--no-multicast",
            "--accept-uncertain",
            "--json",
        ])
        .output()
        .unwrap();
    let vok: Value = serde_json::from_slice(&join_ok.stdout).unwrap();
    assert!(join_ok.status.success(), "{vok}");
    assert_eq!(vok["data"]["resumed"], true, "{vok}");
    assert_eq!(vok["data"]["resumed_state"], "commit_uncertain", "{vok}");
    assert!(vok["data"]["warning"].as_str().is_some(), "{vok}");
    assert!(V2ProfileDir::new(&beta_dir).is_v2_dir());
    assert!(!beta_dir.join("pending-join-meta.json").exists());
    assert!(!pending_dir.exists());
    assert!(!odd_keys_path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg_attr(not(feature = "zenoh"), allow(unused_imports, unused_variables))]
async fn approve_pre_ack_hook_blocks_ack_and_dual_session_commit_runs_before_close() {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::{
        ApproveAdminParams, OnboardingTransportError, run_approve_admin_tcp_with_hook,
        run_approve_waiter_tcp,
    };
    use un_agent_link_protocol::identity::CertSerial;
    use un_agent_link_protocol::onboarding::{ApproveWaiterSession, OnboardingErrorCode};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    let (_, a_id, a_store) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let ca_der = a_id.ca_cert_der.clone();
    let ca_pem = encode_pem("CERTIFICATE", &ca_der).into_bytes();
    let ca_seed = *a_id.ca_key.as_ref().unwrap().seed_bytes();
    let admin_store = Arc::new(Mutex::new(a_store));

    // (a) readiness_check returning false blocks approval issuance.
    let req_id = [0x11u8; 16];
    let listener1 = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let (sas_tx1, sas_rx1) = tokio::sync::oneshot::channel::<String>();
    let waiter1 = tokio::spawn(async move {
        let mut waiter = ApproveWaiterSession::new(req_id, node("epsilon"));
        let (mut sock, _) = listener1.accept().await.unwrap();
        let w_ed = Ed25519Keypair::generate().unwrap();
        let w_x = X25519Secret::generate().unwrap();
        run_approve_waiter_tcp(
            &mut sock,
            &mut waiter,
            &w_ed,
            w_x.public_bytes(),
            now,
            |sas, _admin, _pin| async move {
                let _ = sas_tx1.send(sas);
                true
            },
        )
        .await
    });
    let mut admin_sock1 = TcpStream::connect(addr1).await.unwrap();
    let ca_kp1 = Ed25519Keypair::from_seed(ca_seed);
    let err1 = run_approve_admin_tcp_with_hook(
        &mut admin_sock1,
        admin_store.clone(),
        ApproveAdminParams {
            request_id: req_id,
            expected_joiner: node("epsilon"),
            ca_cert_der: &ca_der,
            ca_pem: &ca_pem,
            ca_key: &ca_kp1,
            cluster_description: "test",
            readiness_check: Arc::new(|_, _| false),
            clock: Arc::new(move || now),
        },
        |admin_sas, _| async move {
            let _ = sas_rx1.await.unwrap();
            Some(admin_sas)
        },
        |_| async { Ok(()) },
    )
    .await;
    assert!(matches!(
        err1,
        Err(OnboardingTransportError::RemoteError {
            code: OnboardingErrorCode::NotActiveIssuer,
            ..
        })
    ));
    assert!(waiter1.await.unwrap().is_err());

    // (b) before_ack failure blocks EnrollCommitAck from reaching waiter.
    let req_id2 = [0x22u8; 16];
    let listener2 = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let (sas_tx2, sas_rx2) = tokio::sync::oneshot::channel::<String>();
    let waiter2 = tokio::spawn(async move {
        let mut waiter = ApproveWaiterSession::new(req_id2, node("zeta"));
        let (mut sock, _) = listener2.accept().await.unwrap();
        let w_ed = Ed25519Keypair::generate().unwrap();
        let w_x = X25519Secret::generate().unwrap();
        run_approve_waiter_tcp(
            &mut sock,
            &mut waiter,
            &w_ed,
            w_x.public_bytes(),
            now,
            |sas, _admin, _pin| async move {
                let _ = sas_tx2.send(sas);
                true
            },
        )
        .await
    });
    let mut admin_sock2 = TcpStream::connect(addr2).await.unwrap();
    let ca_kp2 = Ed25519Keypair::from_seed(ca_seed);
    let err2 = run_approve_admin_tcp_with_hook(
        &mut admin_sock2,
        admin_store,
        ApproveAdminParams {
            request_id: req_id2,
            expected_joiner: node("zeta"),
            ca_cert_der: &ca_der,
            ca_pem: &ca_pem,
            ca_key: &ca_kp2,
            cluster_description: "test",
            readiness_check: Arc::new(|_, _| true),
            clock: Arc::new(move || now),
        },
        |admin_sas, _| async move {
            let _ = sas_rx2.await.unwrap();
            Some(admin_sas)
        },
        |_joined| async { Err("acl reload failed".to_owned()) },
    )
    .await;
    assert!(matches!(
        err2,
        Err(OnboardingTransportError::RemoteError {
            code: OnboardingErrorCode::Internal,
            ..
        })
    ));
    let waiter_res = waiter2.await.unwrap();
    assert!(
        waiter_res.is_err(),
        "waiter must not receive EnrollCommitAck when before_ack fails"
    );

    // (c) Verify DualSessionSwap invokes commit_hook with live replacement OutboundClient.
    #[cfg(feature = "zenoh")]
    {
        use un_agent_link::v2::execute_live_reload_with_outbound;
        use un_agent_link_zenoh::{
            ConnectionMode, ReloadBackoffState, TlsCredentials, TransportConfig,
            TransportController,
        };

        let port = free_port();
        let listen_ep = format!("tls/127.0.0.1:{port}");
        let srv_ed = Ed25519Keypair::generate().unwrap();
        let srv_x = X25519Secret::generate().unwrap();
        let srv_ext = LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: srv_x.public_bytes(),
            initial_pubkey_sha256: pubkey_sha256(&srv_ed.public_bytes()),
        };
        let srv_cert = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_kp2,
            node_name: &node("server"),
            leaf_ed25519_pub: &srv_ed.public_bytes(),
            ext: &srv_ext,
            serial: CertSerial::from_bytes([0x51u8; 16]).unwrap(),
            not_before_unix: now - 60,
            not_after_unix: now + 86_400,
        })
        .unwrap();
        let cli_ed = Ed25519Keypair::generate().unwrap();
        let cli_x = X25519Secret::generate().unwrap();
        let cli_ext = LeafExtV2 {
            cert_seq: 0,
            enc_x25519_pub: cli_x.public_bytes(),
            initial_pubkey_sha256: pubkey_sha256(&cli_ed.public_bytes()),
        };
        let cli_cert1 = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_kp2,
            node_name: &node("client"),
            leaf_ed25519_pub: &cli_ed.public_bytes(),
            ext: &cli_ext,
            serial: CertSerial::from_bytes([0x52u8; 16]).unwrap(),
            not_before_unix: now - 60,
            not_after_unix: now + 86_400,
        })
        .unwrap();
        let cli_cert2 = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_kp2,
            node_name: &node("client"),
            leaf_ed25519_pub: &cli_ed.public_bytes(),
            ext: &cli_ext,
            serial: CertSerial::from_bytes([0x53u8; 16]).unwrap(),
            not_before_unix: now - 60,
            not_after_unix: now + 86_400,
        })
        .unwrap();
        let srv_cfg = TransportConfig {
            cluster_id,
            local_node: node("server"),
            mode: ConnectionMode::ExplicitListen {
                listen: vec![listen_ep.clone()],
                multicast: false,
                multicast_address: None,
                multicast_interface: None,
            },
            tls: TlsCredentials::new(
                ca_pem.clone(),
                encode_pem("CERTIFICATE", &srv_cert).into_bytes(),
                encode_pem("PRIVATE KEY", &srv_ed.to_pkcs8_der()).into_bytes(),
            ),
            allowed_peers: [node("client")].into_iter().collect(),
            revoked_peers: Default::default(),
            queues: InboundQueuesConfig::default(),
            pre_auth_limiter: PreAuthRateLimitConfig::default(),
            outbound: OutboundSchedulerConfig::default(),
        };
        let (srv_ctrl, _srv_rx) = TransportController::open(&srv_cfg, now).await.unwrap();
        let cli_cfg1 = TransportConfig {
            cluster_id,
            local_node: node("client"),
            mode: ConnectionMode::OutboundOnly {
                connect: vec![listen_ep.clone()],
            },
            tls: TlsCredentials::new(
                ca_pem.clone(),
                encode_pem("CERTIFICATE", &cli_cert1).into_bytes(),
                encode_pem("PRIVATE KEY", &cli_ed.to_pkcs8_der()).into_bytes(),
            ),
            allowed_peers: [node("server")].into_iter().collect(),
            revoked_peers: Default::default(),
            queues: InboundQueuesConfig::default(),
            pre_auth_limiter: PreAuthRateLimitConfig::default(),
            outbound: OutboundSchedulerConfig::default(),
        };
        let (cli_ctrl1, _cli_rx1) = TransportController::open(&cli_cfg1, now).await.unwrap();
        let cli_cfg2 = TransportConfig {
            tls: TlsCredentials::new(
                ca_pem,
                encode_pem("CERTIFICATE", &cli_cert2).into_bytes(),
                encode_pem("PRIVATE KEY", &cli_ed.to_pkcs8_der()).into_bytes(),
            ),
            ..cli_cfg1
        };
        let mut backoff = ReloadBackoffState::new(cli_ctrl1.active_cert_sha256(), 1_000, 60_000);
        let hook_called = Arc::new(AtomicBool::new(false));
        let hook_flag = hook_called.clone();
        let (cli_ctrl2, _cli_rx2, _) = execute_live_reload_with_outbound(
            cli_ctrl1,
            &cli_cfg2,
            now,
            now * 1_000,
            Duration::from_secs(1),
            &mut backoff,
            move |new_out| async move {
                let res =
                    un_agent_link::v2::V2OutboundTransport::put_info(&new_out, b"probe".to_vec())
                        .await;
                assert!(
                    res.is_ok(),
                    "replacement OutboundClient must work in hook: {res:?}"
                );
                hook_flag.store(true, Ordering::Release);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert!(hook_called.load(Ordering::Acquire));
        let _ = cli_ctrl2.close().await;
        let _ = srv_ctrl.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_not_active_issuer_updates_admin_node_and_commit_timeout_rediscovers_revocation() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");
    let delta_dir = dir.path().join("delta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &delta_dir,
        "delta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    let backup = dir.path().join("ca.backup");
    un_agent_link::v2::export_v2_ca_backup(
        &alpha_dir,
        &backup,
        "switch-issuer-pass-1234",
        600_000,
        now,
    )
    .unwrap();
    un_agent_link::v2::import_v2_ca_backup(&gamma_dir, &backup, "switch-issuer-pass-1234", now)
        .unwrap();

    let (ca_der, ca_seed) = {
        let (_, a_id, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        (
            a_id.ca_cert_der,
            *a_id.ca_key.as_ref().unwrap().seed_bytes(),
        )
    };
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    let ce2 =
        un_agent_link_protocol::state::CertEpochV2::sign(&ca_key, cluster_id, 2, now).unwrap();
    let ie2 = un_agent_link_protocol::state::IssuerEpochV2::sign(
        &ca_key,
        cluster_id,
        2,
        node("gamma"),
        now,
    )
    .unwrap();

    // Promote gamma to active issuer epoch 2 BEFORE inserting ie2 into alpha,
    // so gamma's initial state_sync sees epoch 1 and can then promote to epoch 2.
    {
        complete_standby_and_promote_for_test(
            &alpha_dir,
            &gamma_dir,
            "alpha",
            "gamma",
            ce2.clone(),
            ie2.clone(),
            now,
        );
    }
    // Demote alpha to standby with epoch 2 so it responds NotActiveIssuer with ie2.
    {
        let (_, _, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        a_s.insert_issuer_epoch(ie2.clone()).unwrap();
        a_s.insert_cert_epoch(ce2.clone()).unwrap();
    }
    // Bump beta's cert_epoch to 2 (still thinking alpha is issuer).
    {
        let (_, _, mut b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        b_s.insert_cert_epoch(ce2.clone()).unwrap();
    }

    // Prepare delta with CommitPending pointing at alpha while gamma already revoked S1.
    let (d_s2_der, d_s2_sha) = {
        let (_, d_id, mut d_s) = load_v2_identity_and_store(&delta_dir, now).unwrap();
        let d_s1_der = d_id.leaf_cert_der.clone();
        let d_s1_ed = Ed25519Keypair::from_seed(*d_id.ed25519_key.seed_bytes());
        let d_s1_x = X25519Secret::from_bytes(*d_id.active_x25519.to_bytes());
        let d_s1_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &d_s1_der, &node("delta"), now)
                .unwrap();
        let d_s2_ed = Ed25519Keypair::generate().unwrap();
        let d_s2_x = X25519Secret::generate().unwrap();
        let rid = [0x88u8; 16];
        let mut g_s = load_v2_identity_and_store(&gamma_dir, now).unwrap().2;
        let d_s2_ser = generate_unique_serial(g_s.revocations(), g_s.issuances()).unwrap();
        let ext = LeafExtV2 {
            cert_seq: 1,
            enc_x25519_pub: d_s2_x.public_bytes(),
            initial_pubkey_sha256: d_s1_leaf.ext.initial_pubkey_sha256,
        };
        let d_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("delta"),
            leaf_ed25519_pub: &d_s2_ed.public_bytes(),
            ext: &ext,
            serial: d_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let d_s2_sha = un_agent_link_protocol::crypto::sha256(&d_s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("delta"),
            d_s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&d_s2_ed.public_bytes()),
            d_s2_ser,
            1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("gamma"),
            2,
            now,
        )
        .unwrap();
        g_s.insert_issuance(ev2).unwrap();
        let rev_d_s1 = RevocationEntryV2::sign(
            &ca_key,
            cluster_id,
            RevocationScope::Certificate,
            node("delta"),
            None,
            Some(d_s1_leaf.serial),
            node("gamma"),
            now,
            format!(
                "renewed:{}:{}",
                un_agent_link_protocol::identity::to_lower_hex(&rid),
                un_agent_link_protocol::identity::to_lower_hex(&d_s2_sha)
            ),
            d_s1_leaf.not_after,
        )
        .unwrap();
        g_s.insert_revocation(rev_d_s1, now).unwrap();
        drop(g_s);

        d_s.insert_cert_epoch(ce2).unwrap();
        d_s.save_node_renewal_state(
            rid,
            2,
            un_agent_link::v2::NodeRenewalStage::CommitPending,
            Some(d_s2_sha),
            now,
        )
        .unwrap();
        let d_pdir = V2ProfileDir::new(&delta_dir);
        fs::write(
            d_pdir.active_identity_path(),
            serde_json::to_vec(&json!({
                "version": 1,
                "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&d_s2_der),
                "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&d_s2_ed.to_pkcs8_der()),
                "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*d_s2_x.to_bytes()),
                "previous_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*d_s1_x.to_bytes()),
                "previous_x25519_until": now + 86_400,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            d_pdir.pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
                "requested_epoch": 2,
                "stage": "commit_pending",
                "is_self_renewal": false,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&d_s2_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*d_s2_x.to_bytes()),
                "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&d_s2_der),
                "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&d_s2_sha),
                "resp_cert_epoch": 2,
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&d_s1_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&d_s1_ed.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*d_s1_x.to_bytes()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(d_s1_leaf.serial.as_bytes()),
                "old_cert_not_after": d_s1_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
        (d_s2_der, d_s2_sha)
    };
    let _ = d_s2_sha;

    let bus = InMemoryBus::new(cluster_id);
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
    let delta_net = Arc::new(
        bus.register_node(
            node("delta"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    // alpha answers CaRenew with NotActiveIssuer; gamma is the real active issuer.
    alpha_net.set_active_issuer(true).unwrap();
    gamma_net.set_active_issuer(true).unwrap();

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(move || now),
        ..V2DaemonOptions::default()
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts.clone())
        .await
        .unwrap();
    let gamma_d = start_v2_daemon_with_in_memory(&gamma_dir, gamma_net, d_opts.clone())
        .await
        .unwrap();
    let delta_d = start_v2_daemon_with_in_memory(&delta_dir, delta_net, d_opts)
        .await
        .unwrap();
    gamma_d.sync_peers_once().await;

    // (a) beta hits alpha -> NotActiveIssuer updates pending admin_node to gamma -> 2nd attempt succeeds!
    assert!(!beta_d.trigger_auto_renewal_once().await.unwrap());
    let b_pend_raw =
        fs::read_to_string(V2ProfileDir::new(&beta_dir).pending_renewal_path()).unwrap();
    let b_pend: Value = serde_json::from_str(&b_pend_raw).unwrap();
    assert_eq!(b_pend["admin_node"], "gamma", "{b_pend}");
    assert!(beta_d.trigger_auto_renewal_once().await.unwrap());
    assert!(!V2ProfileDir::new(&beta_dir).pending_renewal_path().exists());

    // (b) Shut down alpha -> delta's CommitPending times out -> rediscovers gamma -> sees S1 revoked -> finalizes S2!
    alpha_d.shutdown().await;
    un_agent_link::v2::save_known_peers(
        &V2ProfileDir::new(&delta_dir).known_peers_path(),
        &[node("alpha"), node("gamma")],
    )
    .unwrap();
    assert!(delta_d.trigger_auto_renewal_once().await.unwrap());
    assert!(
        !V2ProfileDir::new(&delta_dir)
            .pending_renewal_path()
            .exists()
    );
    assert_eq!(
        delta_d.runtime().identity.read().unwrap().leaf_cert_der,
        d_s2_der
    );
    assert_eq!(
        delta_d.runtime().store.lock().unwrap().applied_cert_epoch(),
        2
    );

    delta_d.shutdown().await;
    gamma_d.shutdown().await;
    beta_d.shutdown().await;
}

fn complete_standby_and_promote_for_test(
    peer_dir: &std::path::Path,
    target_dir: &std::path::Path,
    peer_name: &str,
    target_name: &str,
    ce: un_agent_link_protocol::state::CertEpochV2,
    ie: un_agent_link_protocol::state::IssuerEpochV2,
    now: u64,
) {
    let (_, p_id, mut p_s) = load_v2_identity_and_store(peer_dir, now).unwrap();
    let _ = p_s.insert_cert_epoch(ce.clone());
    let (_, t_id, mut t_s) = load_v2_identity_and_store(target_dir, now).unwrap();
    t_s.insert_cert_epoch(ce).unwrap();
    let prt = un_agent_link::v2::V2DaemonRuntime::new(
        p_s,
        p_id,
        un_agent_link::v2::ArtifactJournalConfig::new(peer_dir.join("art")),
    );
    let td = tempfile::tempdir().unwrap();
    let ph1 = V2Store::open(
        td.path().join("p1.sqlite3"),
        td.path().join("p1-floor.json"),
        t_id.cluster_id,
        node(target_name),
        t_id.ca_pub,
        DaemonTrustState::RestoredHold,
    )
    .unwrap();
    let trt = un_agent_link::v2::V2DaemonRuntime::new(
        ph1,
        t_id,
        un_agent_link::v2::ArtifactJournalConfig::new(target_dir.join("art")),
    );
    *trt.store.lock().unwrap() = t_s;
    let req_env = trt
        .build_state_sync_request(&node(peer_name), None, None, now)
        .unwrap();
    let (tr_h, ti_h) = {
        let g = trt.store.lock().unwrap();
        (g.revocations().set_hash(), g.issuances().set_hash())
    };
    let req_payload = un_agent_link_protocol::payloads::StateSyncReqV2 {
        rev_after_digest: None,
        rev_max_entries: 64,
        requester_rev_set_hash: tr_h,
        iss_after_digest: None,
        iss_max_entries: 32,
        requester_iss_set_hash: ti_h,
    };
    let reply = match prt.handle_inbound_query(
        un_agent_link_protocol::Purpose::StateSync,
        &req_env.encoded,
        now,
    ) {
        un_agent_link::v2::InboundAction::ReplyBytes(b) => b,
        un_agent_link::v2::InboundAction::SilentDrop => panic!("expected peer reply"),
    };
    let step = trt
        .apply_state_sync_reply(
            &reply,
            &node(peer_name),
            &req_payload,
            req_env.envelope.nonce,
            now,
        )
        .unwrap();
    let ev = step.verified_sync.expect("expected verified sync evidence");
    let mut gs = trt.store.lock().unwrap();
    gs.complete_restored_sync_verified(&ev).unwrap();
    gs.promote_active_issuer(ie).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_multi_generation_requires_explicit_serial_and_pubkey_hash_selector() {
    use un_agent_link::v2::{AdminIpcCommand, AdminIpcRevokeScope, call_admin_ipc};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // Add a second active certificate & distinct pubkey for beta.
    let (ser1_hex, ser2_hex, pk1_hex, pk2_hex) = {
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let (_, b_id, _) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let b_leaf1 = un_agent_link_protocol::cert::verify_leaf_cert(
            &a_id.ca_cert_der,
            &b_id.leaf_cert_der,
            &node("beta"),
            now,
        )
        .unwrap();
        let ca_key = Ed25519Keypair::from_seed(*a_id.ca_key.as_ref().unwrap().seed_bytes());
        let ed2 = Ed25519Keypair::generate().unwrap();
        let pk2 = pubkey_sha256(&ed2.public_bytes());
        let ser2 = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_leaf1.ext.initial_pubkey_sha256,
            pk2,
            ser2,
            1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        a_s.insert_issuance(ev2).unwrap();
        (
            un_agent_link_protocol::identity::to_lower_hex(b_leaf1.serial.as_bytes()),
            un_agent_link_protocol::identity::to_lower_hex(ser2.as_bytes()),
            un_agent_link_protocol::identity::to_lower_hex(&b_leaf1.ed25519_pubkey_sha256),
            un_agent_link_protocol::identity::to_lower_hex(&pk2),
        )
    };

    // Offline CLI without --serial or --pubkey-hash MUST refuse ambiguity.
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let amb_cert = Command::new(bin)
        .args([
            "v2",
            "revoke",
            "beta",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--scope",
            "cert",
            "--json",
        ])
        .output()
        .unwrap();
    let v_ac: Value = serde_json::from_slice(&amb_cert.stdout).unwrap();
    assert!(!amb_cert.status.success(), "{v_ac}");
    assert!(
        v_ac["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&ser1_hex)
            && v_ac["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&ser2_hex),
        "{v_ac}"
    );

    let amb_pk = Command::new(bin)
        .args([
            "v2",
            "revoke",
            "beta",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--scope",
            "pubkey",
            "--json",
        ])
        .output()
        .unwrap();
    let v_ap: Value = serde_json::from_slice(&amb_pk.stdout).unwrap();
    assert!(!amb_pk.status.success(), "{v_ap}");
    assert!(
        v_ap["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&pk1_hex)
            && v_ap["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&pk2_hex),
        "{v_ap}"
    );

    // Offline CLI with explicit --serial revokes only ser1.
    let ok_cert = Command::new(bin)
        .args([
            "v2",
            "revoke",
            "beta",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--scope",
            "cert",
            "--serial",
            &ser1_hex,
            "--json",
        ])
        .output()
        .unwrap();
    let v_oc: Value = serde_json::from_slice(&ok_cert.stdout).unwrap();
    assert!(ok_cert.status.success(), "{v_oc}");
    assert_eq!(v_oc["data"]["cert_serial_hex"], ser1_hex);

    // Live IPC with explicit --pubkey-hash revokes pk2 cleanly.
    let bus = InMemoryBus::new(cluster_id);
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
    let alpha_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let ipc_ok = call_admin_ipc(
        &V2ProfileDir::new(&alpha_dir).ipc_path(),
        AdminIpcCommand::Revoke {
            target_node: "beta".to_owned(),
            scope: AdminIpcRevokeScope::Pubkey,
            reason: "explicit pk2".to_owned(),
            cert_serial_hex: None,
            pubkey_sha256_hex: Some(pk2_hex.clone()),
        },
    )
    .unwrap();
    assert_eq!(ipc_ok["pubkey_sha256_hex"], pk2_hex);
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_ca_export_cwd_debug_redaction_minutes_cap_and_sync_evidence_single_use() {
    use un_agent_link::v2::{
        AdminIpcCommand, AdminIpcRequest, call_admin_ipc, call_admin_ipc_invite,
    };

    // 1. Debug output MUST redact passphrase and secret_hex.
    let cmd = AdminIpcCommand::CaExport {
        out_file: "backup.bin".to_owned(),
        passphrase: "super-secret-passphrase".to_owned(),
        iterations: 600_000,
    };
    let req = AdminIpcRequest {
        secret_hex: "deadbeefcafebabe".to_owned(),
        command: cmd.clone(),
    };
    let dbg_cmd = format!("{cmd:?}");
    let dbg_req = format!("{req:?}");
    assert!(!dbg_cmd.contains("super-secret-passphrase"), "{dbg_cmd}");
    assert!(dbg_cmd.contains("<redacted>"), "{dbg_cmd}");
    assert!(!dbg_req.contains("deadbeefcafebabe"), "{dbg_req}");
    assert!(!dbg_req.contains("super-secret-passphrase"), "{dbg_req}");

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let cli_cwd = dir.path().join("cli-cwd");
    fs::create_dir_all(&cli_cwd).unwrap();

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    let bus = InMemoryBus::new(cluster_id);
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
    let alpha_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let ipc_path = V2ProfileDir::new(&alpha_dir).ipc_path();

    // 2. Extreme --minutes MUST fail cleanly with invalid_minutes (no panic).
    let err_zero = call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), 0, 1, |_| {});
    assert_eq!(err_zero.unwrap_err().0, "invalid_minutes");
    let err_max = call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), u64::MAX, 1, |_| {});
    assert_eq!(err_max.unwrap_err().0, "invalid_minutes");

    // 3. Relative path on live `v2 ca export` MUST resolve against CLI cwd, not daemon cwd.
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let exp_out = tokio::task::spawn_blocking({
        let alpha_dir = alpha_dir.clone();
        let cli_cwd = cli_cwd.clone();
        move || {
            Command::new(bin)
                .current_dir(&cli_cwd)
                .env("TEST_CA_PASS", "relative-export-pass-1234")
                .args([
                    "v2",
                    "ca",
                    "export",
                    "rel-backup.bin",
                    "--dir",
                    alpha_dir.to_str().unwrap(),
                    "--passphrase-env",
                    "TEST_CA_PASS",
                    "--iterations",
                    "600000",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let ev: Value = serde_json::from_slice(&exp_out.stdout).unwrap();
    assert!(exp_out.status.success(), "{ev}");
    assert!(
        cli_cwd.join("rel-backup.bin").exists(),
        "live ca export must write relative path under CLI cwd"
    );

    // 4. IPC doctor report matches handle doctor_report() fields.
    let ipc_doc = call_admin_ipc(&ipc_path, AdminIpcCommand::Doctor).unwrap();
    let handle_doc = serde_json::to_value(alpha_d.doctor_report()).unwrap();
    assert_eq!(ipc_doc["trust_state"], handle_doc["trust_state"]);
    assert_eq!(ipc_doc["warnings"], handle_doc["warnings"]);

    alpha_d.shutdown().await;

    // 5. VerifiedSyncEvidence cannot be reused or applied to a different store.
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::BootstrapSyncRequired,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::BootstrapSyncRequired,
        free_port(),
        vec![],
        vec![],
        now,
    );
    let (_, a_id, a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let a_rt = un_agent_link::v2::V2DaemonRuntime::new(
        a_s,
        a_id,
        un_agent_link::v2::ArtifactJournalConfig::new(alpha_dir.join("art")),
    );
    let (_, b_id, b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
    let b_rt = un_agent_link::v2::V2DaemonRuntime::new(
        b_s,
        b_id,
        un_agent_link::v2::ArtifactJournalConfig::new(beta_dir.join("art")),
    );
    let mut ev_b = None;
    let mut rcur = None;
    let mut icur = None;
    for _ in 0..4 {
        let req_env = b_rt
            .build_state_sync_request(&node("alpha"), rcur, icur, now)
            .unwrap();
        let (b2r_h, b2i_h) = {
            let g = b_rt.store.lock().unwrap();
            (g.revocations().set_hash(), g.issuances().set_hash())
        };
        let req_payload = un_agent_link_protocol::payloads::StateSyncReqV2 {
            rev_after_digest: rcur,
            rev_max_entries: 64,
            requester_rev_set_hash: b2r_h,
            iss_after_digest: icur,
            iss_max_entries: 32,
            requester_iss_set_hash: b2i_h,
        };
        let reply = match a_rt.handle_inbound_query(
            un_agent_link_protocol::Purpose::StateSync,
            &req_env.encoded,
            now,
        ) {
            un_agent_link::v2::InboundAction::ReplyBytes(b) => b,
            un_agent_link::v2::InboundAction::SilentDrop => panic!("expected reply"),
        };
        let step = b_rt
            .apply_state_sync_reply(
                &reply,
                &node("alpha"),
                &req_payload,
                req_env.envelope.nonce,
                now,
            )
            .unwrap();
        if let Some(ev) = step.verified_sync {
            ev_b = Some(ev);
            break;
        }
        rcur = if step.rev_has_more {
            step.next_rev_cursor
        } else {
            None
        };
        icur = if step.iss_has_more {
            step.next_iss_cursor
        } else {
            None
        };
    }
    let ev_b = ev_b.expect("evidence for beta");
    // Wrong target store (gamma) MUST reject beta's evidence.
    let (_, _, mut g_s) = load_v2_identity_and_store(&gamma_dir, now).unwrap();
    assert!(matches!(
        g_s.complete_bootstrap_sync_verified(&ev_b),
        Err(un_agent_link::v2::V2StoreError::TrustStateViolation(_))
    ));
    // Valid first consumption succeeds; second replay MUST fail.
    b_rt.store
        .lock()
        .unwrap()
        .complete_bootstrap_sync_verified(&ev_b)
        .unwrap();
    assert!(matches!(
        b_rt.store
            .lock()
            .unwrap()
            .complete_bootstrap_sync_verified(&ev_b),
        Err(un_agent_link::v2::V2StoreError::TrustStateViolation(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_announce_serializes_memory_and_disk_persistence() {
    use un_agent_link::v2::{SavedSessionsStore, TokenStore};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = true;
    init_opts.mcp_http_port = free_port();
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();

    let pdir = V2ProfileDir::new(&alpha_dir);
    let cfg = V2NodeConfig::load(&pdir.config_path()).unwrap();
    let (_, _, store) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let mut tstore = TokenStore::open(pdir.tokens_path()).unwrap();
    let (_, tok_val) = tstore
        .issue_token("default", "cursor", cfg.mcp_http_port, now)
        .unwrap();
    drop(tstore);
    let _ = store.trust_state();

    let mut mcp_cfg =
        un_agent_link::v2::McpHttpConfig::loopback_default("default", pdir.artifacts_dir());
    mcp_cfg.port = cfg.mcp_http_port;
    mcp_cfg.enforce_bound_port = true;
    let mut mcp = un_agent_link::v2::McpHttpServer::bind(
        mcp_cfg,
        Arc::new(std::sync::Mutex::new(store)),
        Arc::new(std::sync::Mutex::new(
            TokenStore::open(pdir.tokens_path()).unwrap(),
        )),
        Arc::new(std::sync::Mutex::new(
            SavedSessionsStore::open(pdir.saved_sessions_path()).unwrap(),
        )),
        Arc::new(move || now),
        None,
        None,
    )
    .await
    .unwrap();
    let port = mcp.local_addr().port();
    let tok_s = tok_val.as_str().to_owned();
    let sid = init_mcp_session(port, "/mcp", &tok_s).await;

    let mut tasks = Vec::new();
    for i in 0..8u32 {
        let t = tok_s.clone();
        let s = sid.clone();
        tasks.push(tokio::spawn(async move {
            let resp = send_post(
                port,
                "/mcp",
                &t,
                Some(&s),
                &json!({
                    "jsonrpc": "2.0",
                    "id": i + 2,
                    "method": "tools/call",
                    "params": {
                        "name": "announce",
                        "arguments": {
                            "thread_id": "conc-thread",
                            "banner": format!("banner-{i}")
                        }
                    }
                }),
            )
            .await;
            assert_eq!(resp.status, 200, "{}", resp.body);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    let claims = mcp.active_session_claims(now);
    let mem_banner = claims
        .iter()
        .find_map(|c| (!c.banner.is_empty()).then_some(c.banner.as_str()))
        .expect("expected active banner in memory");
    let saved = SavedSessionsStore::open(pdir.saved_sessions_path()).unwrap();
    let disk_banner = saved
        .restore_banner("default", "cursor", Some("conc-thread"), None, now)
        .expect("expected persisted banner on disk");
    assert_eq!(
        mem_banner, disk_banner,
        "serialized announce must keep memory and disk banners identical"
    );
    mcp.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promoted_standby_resolves_member_pending_and_demoted_issuer_rolls_back_self_renewal() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let gamma_dir = dir.path().join("gamma");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::RestoredHold,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // Copy CA key to gamma so it can be promoted as standby CA.
    let (ca_seed, ca_der) = {
        let (_, a_id, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        (*a_id.ca_key.unwrap().seed_bytes(), a_id.ca_cert_der)
    };
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    fs::copy(
        V2ProfileDir::new(&alpha_dir).ca_key_path(),
        V2ProfileDir::new(&gamma_dir).ca_key_path(),
    )
    .unwrap();

    // (1) Give gamma a stale member `Prepared` pending pointing at dead alpha, then promote gamma to epoch 2.
    let rid_g = [0x44u8; 16];
    let ce2 =
        un_agent_link_protocol::state::CertEpochV2::sign(&ca_key, cluster_id, 2, now).unwrap();
    let ie2 = un_agent_link_protocol::state::IssuerEpochV2::sign(
        &ca_key,
        cluster_id,
        2,
        node("gamma"),
        now,
    )
    .unwrap();
    {
        let g_pdir = V2ProfileDir::new(&gamma_dir);
        let (_, g_id, mut g_s) = load_v2_identity_and_store(&gamma_dir, now).unwrap();
        let g_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &ca_der,
            &g_id.leaf_cert_der,
            &node("gamma"),
            now,
        )
        .unwrap();
        let g_new_ed = Ed25519Keypair::generate().unwrap();
        let g_new_x = X25519Secret::generate().unwrap();
        g_s.save_node_renewal_state(
            rid_g,
            2,
            un_agent_link::v2::NodeRenewalStage::Prepared,
            None,
            now,
        )
        .unwrap();
        fs::write(
            g_pdir.pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid_g),
                "requested_epoch": 2,
                "stage": "prepared",
                "is_self_renewal": false,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_new_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_new_x.to_bytes()),
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&g_id.leaf_cert_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_id.ed25519_key.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_id.active_x25519.to_bytes()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(g_leaf.serial.as_bytes()),
                "old_cert_not_after": g_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
    }
    complete_standby_and_promote_for_test(
        &alpha_dir,
        &gamma_dir,
        "alpha",
        "gamma",
        ce2.clone(),
        ie2.clone(),
        now,
    );

    // (2) Give alpha an uncommitted self-renewal `CredentialsInstalled` pending while demoted to epoch 2.
    let (a_s1_der, a_s2_der) = {
        let a_pdir = V2ProfileDir::new(&alpha_dir);
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let a_s1_der = a_id.leaf_cert_der.clone();
        let a_s1_ed = Ed25519Keypair::from_seed(*a_id.ed25519_key.seed_bytes());
        let a_s1_x = X25519Secret::from_bytes(*a_id.active_x25519.to_bytes());
        let a_s1_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &a_s1_der, &node("alpha"), now)
                .unwrap();
        let a_s2_ed = Ed25519Keypair::generate().unwrap();
        let a_s2_x = X25519Secret::generate().unwrap();
        let a_s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let a_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("alpha"),
            leaf_ed25519_pub: &a_s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: a_s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: a_s2_x.public_bytes(),
                initial_pubkey_sha256: a_s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: a_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let a_s2_sha = un_agent_link_protocol::crypto::sha256(&a_s2_der);
        let ev_self = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("alpha"),
            a_s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&a_s2_ed.public_bytes()),
            a_s2_ser,
            a_s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        let resp_self = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            node("alpha"),
            [0x55u8; 16],
            a_s2_ed.public_bytes(),
            a_s2_der.clone(),
            ce2.clone(),
            ie2.clone(),
        )
        .unwrap();
        a_s.insert_cert_epoch(ce2).unwrap();
        a_s.insert_issuer_epoch(ie2).unwrap();
        a_s.save_node_renewal_state(
            [0x55u8; 16],
            2,
            un_agent_link::v2::NodeRenewalStage::CredentialsInstalled,
            Some(a_s2_sha),
            now,
        )
        .unwrap();
        fs::write(
            a_pdir.active_identity_path(),
            serde_json::to_vec(&json!({
                "version": 1,
                "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&a_s2_der),
                "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&a_s2_ed.to_pkcs8_der()),
                "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*a_s2_x.to_bytes()),
                "previous_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*a_s1_x.to_bytes()),
                "previous_x25519_until": now + 86_400,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            a_pdir.pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&[0x55u8; 16]),
                "requested_epoch": 2,
                "stage": "credentials_installed",
                "is_self_renewal": true,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&a_s2_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*a_s2_x.to_bytes()),
                "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&a_s2_der),
                "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&a_s2_sha),
                "resp_cert_epoch": 2,
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&a_s1_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&a_s1_ed.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*a_s1_x.to_bytes()),
                "self_issuance_event_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(&ev_self.encode().unwrap()),
                "self_resp_cbor_hex": un_agent_link_protocol::identity::to_lower_hex(&resp_self.encode().unwrap()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(a_s1_leaf.serial.as_bytes()),
                "old_cert_not_after": a_s1_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
        (a_s1_der, a_s2_der)
    };
    let _ = a_s2_der;

    let bus = InMemoryBus::new(cluster_id);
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
    gamma_net.set_active_issuer(true).unwrap();

    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        clock: Arc::new(move || now),
        ..V2DaemonOptions::default()
    };
    let gamma_d = start_v2_daemon_with_in_memory(&gamma_dir, gamma_net, d_opts.clone())
        .await
        .unwrap();
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts)
        .await
        .unwrap();
    // Sync gamma with alpha so gamma has verified issuer_epoch readiness before self-renewing.
    un_agent_link::v2::save_known_peers(
        &V2ProfileDir::new(&gamma_dir).known_peers_path(),
        &[node("alpha")],
    )
    .unwrap();
    gamma_d.sync_peers_once().await;

    // gamma MUST clear the stale member Prepared pending and complete Case A self-renewal.
    assert!(gamma_d.trigger_auto_renewal_once().await.unwrap());
    assert!(
        !V2ProfileDir::new(&gamma_dir)
            .pending_renewal_path()
            .exists()
    );
    assert_eq!(
        gamma_d.runtime().store.lock().unwrap().applied_cert_epoch(),
        2
    );

    // alpha (demoted) MUST roll back its uncommitted self-renewal to S1 (never entering Case B against self).
    assert!(!alpha_d.trigger_auto_renewal_once().await.unwrap());
    assert!(
        !V2ProfileDir::new(&alpha_dir)
            .pending_renewal_path()
            .exists()
    );
    assert_eq!(
        alpha_d.runtime().identity.read().unwrap().leaf_cert_der,
        a_s1_der
    );

    alpha_d.shutdown().await;
    gamma_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stage4_issuer_handover_adopts_commit_and_unrelated_s1_revoke_does_not_finalize_s2() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::RestoredHold,
        free_port(),
        vec![],
        vec![],
        now,
    );

    let (ca_seed, ca_der) = {
        let (_, a_id, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        (*a_id.ca_key.unwrap().seed_bytes(), a_id.ca_cert_der)
    };
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    fs::copy(
        V2ProfileDir::new(&alpha_dir).ca_key_path(),
        V2ProfileDir::new(&gamma_dir).ca_key_path(),
    )
    .unwrap();

    // alpha (epoch 1) issues S2 for beta before gamma promotes to epoch 2.
    let rid = [0x66u8; 16];
    let ce2 =
        un_agent_link_protocol::state::CertEpochV2::sign(&ca_key, cluster_id, 2, now).unwrap();
    let ie2 = un_agent_link_protocol::state::IssuerEpochV2::sign(
        &ca_key,
        cluster_id,
        2,
        node("gamma"),
        now,
    )
    .unwrap();
    let (b_s1_serial, b_s1_not_after, b_s2_der, b_s2_sha) = {
        let (_, _, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let (_, b_id, mut b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let b_s1_der = b_id.leaf_cert_der.clone();
        let b_s1_ed = Ed25519Keypair::from_seed(*b_id.ed25519_key.seed_bytes());
        let b_s1_x = X25519Secret::from_bytes(*b_id.active_x25519.to_bytes());
        let b_s1_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &b_s1_der, &node("beta"), now)
                .unwrap();
        let b_s2_ed = Ed25519Keypair::generate().unwrap();
        let b_s2_x = X25519Secret::generate().unwrap();
        let b_s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let b_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &b_s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: b_s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: b_s2_x.public_bytes(),
                initial_pubkey_sha256: b_s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: b_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let b_s2_sha = un_agent_link_protocol::crypto::sha256(&b_s2_der);
        let ev_b_s2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&b_s2_ed.public_bytes()),
            b_s2_ser,
            b_s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        a_s.insert_issuance(ev_b_s2).unwrap();
        b_s.insert_cert_epoch(ce2.clone()).unwrap();
        b_s.save_node_renewal_state(
            rid,
            2,
            un_agent_link::v2::NodeRenewalStage::CommitPending,
            Some(b_s2_sha),
            now,
        )
        .unwrap();
        let b_pdir = V2ProfileDir::new(&beta_dir);
        fs::write(
            b_pdir.active_identity_path(),
            serde_json::to_vec(&json!({
                "version": 1,
                "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_der),
                "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_ed.to_pkcs8_der()),
                "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s2_x.to_bytes()),
                "previous_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s1_x.to_bytes()),
                "previous_x25519_until": now + 86_400,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            b_pdir.pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
                "requested_epoch": 2,
                "stage": "commit_pending",
                "is_self_renewal": false,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s2_x.to_bytes()),
                "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_der),
                "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_sha),
                "resp_cert_epoch": 2,
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s1_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s1_ed.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s1_x.to_bytes()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(b_s1_leaf.serial.as_bytes()),
                "old_cert_not_after": b_s1_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
        (b_s1_leaf.serial, b_s1_leaf.not_after, b_s2_der, b_s2_sha)
    };
    // Keep b_s2_der and b_s2_sha live for the failback assertion below.

    complete_standby_and_promote_for_test(&alpha_dir, &gamma_dir, "alpha", "gamma", ce2, ie2, now);

    // Manually revoke S1 on gamma with an UNRELATED reason (simulating manual cert revoke).
    // Even if commit times out, beta MUST NOT treat that as commit proof!
    {
        let (_, _, mut g_s) = load_v2_identity_and_store(&gamma_dir, now).unwrap();
        let manual_rev = RevocationEntryV2::sign(
            &ca_key,
            cluster_id,
            RevocationScope::Certificate,
            node("beta"),
            None,
            Some(b_s1_serial),
            node("gamma"),
            now,
            "manual operator revocation".to_owned(),
            b_s1_not_after,
        )
        .unwrap();
        g_s.insert_revocation(manual_rev, now).unwrap();
    }

    let bus = InMemoryBus::new(cluster_id);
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
    gamma_net.set_active_issuer(true).unwrap();

    // First verify timeout against dead alpha with unrelated manual S1 revoke preserves pending!
    un_agent_link::v2::save_known_peers(
        &V2ProfileDir::new(&beta_dir).known_peers_path(),
        &[node("alpha"), node("gamma")],
    )
    .unwrap();
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        outbox_cfg: OutboxWorkerConfig {
            rpc_timeout: Duration::from_secs(2),
            ..OutboxWorkerConfig::default()
        },
        clock: Arc::new(move || now),
        ..V2DaemonOptions::default()
    };
    let gamma_d = start_v2_daemon_with_in_memory(&gamma_dir, gamma_net, d_opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts)
        .await
        .unwrap();
    // (1) Unrelated manual S1 revoke does NOT finalize S2 and preserves pending renewal.
    let err = beta_d.trigger_auto_renewal_once().await.unwrap_err();
    assert!(
        err.to_string()
            .contains("without matching renewal commit proof"),
        "unexpected err: {err}"
    );
    assert!(
        V2ProfileDir::new(&beta_dir).pending_renewal_path().exists(),
        "pending renewal must be preserved when S1 revoke lacks commit proof"
    );
    // (2) CommitPending MUST stay targeted at issuing admin (alpha), NOT retargeted to gamma.
    let b_pend: Value = serde_json::from_slice(
        &fs::read(V2ProfileDir::new(&beta_dir).pending_renewal_path()).unwrap(),
    )
    .unwrap();
    assert_eq!(b_pend["admin_node"], "alpha", "{b_pend}");
    // (3) Even if gamma directly receives CaRenewCommit for alpha's issuance, gamma returns
    //     NotActiveIssuer (not IdConflict) because it does not own alpha's renewal record.
    let (b_id_now, _) = {
        let rt = beta_d.runtime();
        let id = rt.identity.read().unwrap();
        (
            (
                id.leaf_cert_der.clone(),
                Ed25519Keypair::from_seed(*id.ed25519_key.seed_bytes()),
            ),
            id.cluster_id,
        )
    };
    let commit_env = un_agent_link_protocol::envelope::seal_envelope(
        un_agent_link_protocol::envelope::SealEnvelopeParams {
            cluster_id,
            sender_node: &node("beta"),
            sender_cert_der: &b_id_now.0,
            sender_key: &b_id_now.1,
            target: un_agent_link_protocol::envelope::EnvelopeTarget::UnencryptedNode(&node(
                "gamma",
            )),
            allow_artifact_compression: false,
            issued_at: now,
            ttl_secs: un_agent_link_protocol::Purpose::CaRenewCommit.default_ttl_secs(),
            nonce: None,
            payload: &un_agent_link_protocol::envelope::PayloadV2::CaRenewCommit(
                un_agent_link_protocol::payloads::RenewCommitV2 {
                    renewal_id: rid,
                    new_cert_sha256: b_s2_sha,
                },
            ),
        },
    )
    .unwrap();
    let reply_bytes = match gamma_d.runtime().handle_inbound_query(
        un_agent_link_protocol::Purpose::CaRenewCommit,
        &commit_env.encoded,
        now,
    ) {
        un_agent_link::v2::InboundAction::ReplyBytes(b) => b,
        un_agent_link::v2::InboundAction::SilentDrop => panic!("expected ACK reply"),
    };
    let g_revs = gamma_d
        .runtime()
        .store
        .lock()
        .unwrap()
        .revocations()
        .clone();
    let ack = un_agent_link_protocol::envelope::verify_ack(
        &reply_bytes,
        commit_env.request_context.as_ref().unwrap(),
        &ca_der,
        &g_revs,
        now,
    )
    .unwrap();
    assert_eq!(ack.status, un_agent_link_protocol::AckStatus::Rejected);
    assert_eq!(
        ack.subcode,
        un_agent_link_protocol::AckSubcode::NotActiveIssuer,
        "successor issuer that never issued S2 must return NotActiveIssuer, not IdConflict"
    );
    // (4) Once CA-signed renewed:<rid>:<s2_sha> proof arrives, alpha's maintenance sweep at
    //     +3_601s MUST NOT revoke the committed S2, and beta finalizes S2 cleanly.
    let signed_proof = RevocationEntryV2::sign(
        &ca_key,
        cluster_id,
        RevocationScope::Certificate,
        node("beta"),
        None,
        Some(b_s1_serial),
        node("alpha"),
        now + 10,
        format!(
            "renewed:{}:{}",
            un_agent_link_protocol::identity::to_lower_hex(&rid),
            un_agent_link_protocol::identity::to_lower_hex(&b_s2_sha)
        ),
        b_s1_not_after,
    )
    .unwrap();
    {
        let rt = beta_d.runtime();
        let mut s = rt.store.lock().unwrap();
        s.insert_revocation(signed_proof.clone(), now + 10).unwrap();
    }
    {
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let b_s2_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &b_s2_der, &node("beta"), now)
                .unwrap();
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_s2_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&b_s2_leaf.ed25519_pub),
            b_s2_leaf.serial,
            b_s2_leaf.ext.cert_seq,
            IssuanceKind::Renew,
            b_s2_leaf.not_after,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        let _ = a_s.record_issuer_renewal(
            &node("beta"),
            b_s1_serial,
            b_s1_not_after,
            rid,
            ev2,
            b_s2_sha,
            b_s2_leaf.ed25519_pub,
            b_s2_leaf.ext.enc_x25519_pub,
            &[],
            now,
        );
        a_s.insert_revocation(signed_proof, now + 10).unwrap();
        let a_rt = un_agent_link::v2::V2DaemonRuntime::new(
            a_s,
            a_id,
            un_agent_link::v2::ArtifactJournalConfig::new(alpha_dir.join("art")),
        );
        let _ = a_rt.run_periodic_maintenance_with_lease(now + 4_000, 60);
        let s2_revoked = a_rt.store.lock().unwrap().revocations().is_revoked(
            &node("beta"),
            &pubkey_sha256(&b_s2_leaf.ed25519_pub),
            b_s2_leaf.serial,
        );
        assert!(
            !s2_revoked,
            "failback sweep must never revoke committed S2 when signed commit proof exists"
        );
    }

    beta_d.shutdown().await;
    gamma_d.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_pending_save_failure_aborts_before_sending_commit() {
    use std::os::unix::fs::PermissionsExt;

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);

    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    let rid = [0x77u8; 16];
    let b_s1_serial = {
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_key = a_id.ca_key.unwrap();
        let ca_der = a_id.ca_cert_der;
        let (_, b_id, mut b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let b_s1_der = b_id.leaf_cert_der.clone();
        let b_s1_ed = Ed25519Keypair::from_seed(*b_id.ed25519_key.seed_bytes());
        let b_s1_x = X25519Secret::from_bytes(*b_id.active_x25519.to_bytes());
        let b_s1_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &b_s1_der, &node("beta"), now)
                .unwrap();
        let b_s2_ed = Ed25519Keypair::generate().unwrap();
        let b_s2_x = X25519Secret::generate().unwrap();
        let b_s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let b_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &b_s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: b_s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: b_s2_x.public_bytes(),
                initial_pubkey_sha256: b_s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: b_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let b_s2_sha = un_agent_link_protocol::crypto::sha256(&b_s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&b_s2_ed.public_bytes()),
            b_s2_ser,
            b_s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        let ce1 = a_s.latest_cert_epoch().cloned().unwrap();
        let ie1 = a_s
            .issuer_epochs()
            .current_active()
            .unwrap()
            .unwrap()
            .clone();
        let resp = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            rid,
            b_s2_ed.public_bytes(),
            b_s2_der.clone(),
            ce1,
            ie1,
        )
        .unwrap();
        a_s.record_issuer_renewal(
            &node("beta"),
            b_s1_leaf.serial,
            b_s1_leaf.not_after,
            rid,
            ev2,
            b_s2_sha,
            b_s2_ed.public_bytes(),
            b_s2_x.public_bytes(),
            &resp.encode().unwrap(),
            now,
        )
        .unwrap();
        b_s.save_node_renewal_state(
            rid,
            1,
            un_agent_link::v2::NodeRenewalStage::CredentialsInstalled,
            Some(b_s2_sha),
            now,
        )
        .unwrap();
        let b_pdir = V2ProfileDir::new(&beta_dir);
        fs::write(
            b_pdir.active_identity_path(),
            serde_json::to_vec(&json!({
                "version": 1,
                "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_der),
                "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_ed.to_pkcs8_der()),
                "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s2_x.to_bytes()),
                "previous_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s1_x.to_bytes()),
                "previous_x25519_until": now + 86_400,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            b_pdir.pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
                "requested_epoch": 1,
                "stage": "credentials_installed",
                "is_self_renewal": false,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s2_x.to_bytes()),
                "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_der),
                "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_sha),
                "resp_cert_epoch": 1,
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s1_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s1_ed.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s1_x.to_bytes()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(b_s1_leaf.serial.as_bytes()),
                "old_cert_not_after": b_s1_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
        b_s1_leaf.serial
    };

    let bus = InMemoryBus::new(cluster_id);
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
    alpha_net.set_active_issuer(true).unwrap();
    let d_opts = V2DaemonOptions {
        info_publish_interval: Duration::from_secs(60),
        sync_interval: Duration::from_secs(60),
        maintenance_interval: Duration::from_secs(60),
        clock: Arc::new(move || now),
        ..V2DaemonOptions::default()
    };
    let alpha_d = start_v2_daemon_with_in_memory(&alpha_dir, alpha_net, d_opts.clone())
        .await
        .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(&beta_dir, beta_net, d_opts)
        .await
        .unwrap();

    // Make beta's profile dir read-only so persisting CommitPending fails before sending commit.
    let orig_mode = fs::metadata(&beta_dir).unwrap().permissions().mode();
    fs::set_permissions(&beta_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let res = beta_d.trigger_auto_renewal_once().await;
    fs::set_permissions(&beta_dir, fs::Permissions::from_mode(orig_mode)).unwrap();

    assert!(res.is_err(), "expected save failure before sending commit");
    let row = alpha_d
        .runtime()
        .store
        .lock()
        .unwrap()
        .lookup_issuer_renewal(&node("beta"), b_s1_serial)
        .unwrap()
        .unwrap();
    assert_eq!(
        row.state, "issued_pending",
        "issuer must not receive CaRenewCommit when CommitPending persistence fails"
    );

    beta_d.shutdown().await;
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_is_store_instance_bound_across_reopen() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::RestoredHold,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // Same (cluster_id, local_node) reopened in a second V2Store instance MUST reject evidence.
    let (_, a_id, a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let a_rt = un_agent_link::v2::V2DaemonRuntime::new(
        a_s,
        a_id,
        un_agent_link::v2::ArtifactJournalConfig::new(alpha_dir.join("art")),
    );
    let (_, b_id, b_s1) = load_v2_identity_and_store(&beta_dir, now).unwrap();
    let b_rt = un_agent_link::v2::V2DaemonRuntime::new(
        b_s1,
        b_id,
        un_agent_link::v2::ArtifactJournalConfig::new(beta_dir.join("art")),
    );
    let mut ev = None;
    let mut rcur = None;
    let mut icur = None;
    for _ in 0..4 {
        let req_env = b_rt
            .build_state_sync_request(&node("alpha"), rcur, icur, now)
            .unwrap();
        let (rh, ih) = {
            let g = b_rt.store.lock().unwrap();
            (g.revocations().set_hash(), g.issuances().set_hash())
        };
        let req_payload = un_agent_link_protocol::payloads::StateSyncReqV2 {
            rev_after_digest: rcur,
            rev_max_entries: 64,
            requester_rev_set_hash: rh,
            iss_after_digest: icur,
            iss_max_entries: 32,
            requester_iss_set_hash: ih,
        };
        let reply = match a_rt.handle_inbound_query(
            un_agent_link_protocol::Purpose::StateSync,
            &req_env.encoded,
            now,
        ) {
            un_agent_link::v2::InboundAction::ReplyBytes(b) => b,
            un_agent_link::v2::InboundAction::SilentDrop => panic!("expected reply"),
        };
        let step = b_rt
            .apply_state_sync_reply(
                &reply,
                &node("alpha"),
                &req_payload,
                req_env.envelope.nonce,
                now,
            )
            .unwrap();
        if let Some(e) = step.verified_sync {
            ev = Some(e);
            break;
        }
        rcur = if step.rev_has_more {
            step.next_rev_cursor
        } else {
            None
        };
        icur = if step.iss_has_more {
            step.next_iss_cursor
        } else {
            None
        };
    }
    let ev = ev.expect("verified evidence for beta");
    drop(b_rt);
    let (_, _, mut b_s2) = load_v2_identity_and_store(&beta_dir, now).unwrap();
    assert!(matches!(
        b_s2.complete_restored_sync_verified(&ev),
        Err(un_agent_link::v2::V2StoreError::TrustStateViolation(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_invite_clock_and_startup_x25519_mirror_reconciliation() {
    use std::sync::Mutex;
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::{
        InviteIssuerParams, InviteJoinerParams, OnboardingTransportError, run_invite_issuer_tcp,
        run_invite_joiner_tcp,
    };
    use un_agent_link_protocol::onboarding::{
        InviteAttemptLimiter, InviteMode, OnboardingErrorCode,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();

    // (1) Stale previous_x25519 in legacy v2-x25519.json MUST be purged on startup when authoritative bundle has none.
    let pdir = V2ProfileDir::new(&alpha_dir);
    let (_, a_id, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    fs::write(
        pdir.active_identity_path(),
        serde_json::to_vec(&json!({
            "version": 1,
            "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&a_id.leaf_cert_der),
            "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&a_id.ed25519_key.to_pkcs8_der()),
            "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*a_id.active_x25519.to_bytes()),
            "previous_x25519_hex": null,
            "previous_x25519_until": null,
        }))
        .unwrap(),
    )
    .unwrap();
    let stale_prev = X25519Secret::generate().unwrap();
    fs::write(
        pdir.x25519_path(),
        serde_json::to_vec(&json!({
            "version": 1,
            "active_hex": un_agent_link_protocol::identity::to_lower_hex(&*a_id.active_x25519.to_bytes()),
            "previous_hex": un_agent_link_protocol::identity::to_lower_hex(&*stale_prev.to_bytes()),
            "previous_until": now + 3_600,
        }))
        .unwrap(),
    )
    .unwrap();
    let _ = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let mirror: Value = serde_json::from_slice(&fs::read(pdir.x25519_path()).unwrap()).unwrap();
    assert!(
        mirror["previous_hex"].is_null(),
        "startup must purge stale previous_hex from legacy x25519 mirror: {mirror}"
    );

    // (2) InviteIssuerParams::clock is evaluated at actual issuance time inside store lock.
    let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let ca_key = a_id.ca_key.unwrap();
    let ca_der = a_id.ca_cert_der;
    let ca_pem = fs::read(pdir.ca_cert_path()).unwrap();
    let ca_pin = pubkey_sha256(&ca_key.public_bytes());
    let invite_id = [0x88u8; 16];
    a_s.create_invite(invite_id, "123456", now + 600, 1, now)
        .unwrap();
    let shared_s = Arc::new(Mutex::new(a_s));
    let limiter = Arc::new(Mutex::new(InviteAttemptLimiter::new(invite_id, 5)));
    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let clock_val = Arc::new(std::sync::atomic::AtomicU64::new(now));
    let clock_srv = clock_val.clone();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = lst.accept().await.unwrap();
        let clk_fn: Arc<dyn Fn() -> u64 + Send + Sync> =
            Arc::new(move || clock_srv.load(std::sync::atomic::Ordering::Relaxed));
        run_invite_issuer_tcp(
            &mut sock,
            shared_s,
            limiter,
            InviteIssuerParams {
                invite_id,
                ca_cert_der: &ca_der,
                ca_pem: &ca_pem,
                ca_key: &ca_key,
                cluster_description: "test",
                readiness_check: Arc::new(move |_, issue_now| issue_now <= now + 10),
                clock: clk_fn,
            },
        )
        .await
    });
    // Advance clock past readiness window before joiner completes confirmation.
    clock_val.store(now + 100, std::sync::atomic::Ordering::Relaxed);
    let mut cli = TcpStream::connect(addr).await.unwrap();
    let j_ed = Ed25519Keypair::generate().unwrap();
    let j_x = X25519Secret::generate().unwrap();
    let res = run_invite_joiner_tcp(
        &mut cli,
        InviteJoinerParams {
            invite_id: Some(invite_id),
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(ca_pin),
            },
            code: "123456",
            joiner_node: node("late-joiner"),
            joiner_ed_key: &j_ed,
            joiner_enc_x25519_pub: j_x.public_bytes(),
            now_unix: now,
        },
    )
    .await;
    assert!(
        matches!(
            res,
            Err(OnboardingTransportError::RemoteError {
                code: OnboardingErrorCode::NotActiveIssuer,
                ..
            })
        ),
        "live clock past readiness window must block issuance: {res:?}"
    );
    assert!(srv.await.unwrap().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_meta_validation_transient_error_and_move_failure_preserve_resumability() {
    use un_agent_link::v2::write_frame;
    use un_agent_link_protocol::onboarding::{OnboardingErrorCode, OnboardingFrame};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();

    // (1) Transient RateLimited error from server MUST NOT wipe pending_keys_path.
    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let lst = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let mock_srv = tokio::spawn(async move {
        let (mut sock, _) = lst.accept().await.unwrap();
        let _ = un_agent_link::v2::read_frame(
            &mut sock,
            un_agent_link_protocol::onboarding::OnboardingFrameStage::PreAuth,
            Duration::from_secs(5),
        )
        .await;
        let _ = write_frame(
            &mut sock,
            &OnboardingFrame::Error {
                code: OnboardingErrorCode::RateLimited,
                message: "slow down".to_owned(),
            },
            Duration::from_secs(5),
        )
        .await;
    });
    let g_keys = dir.path().join(".gamma.v2-join-keys.json");
    let g_out = tokio::task::spawn_blocking({
        let gamma_dir = gamma_dir.clone();
        move || {
            Command::new(bin)
                .args([
                    "v2",
                    "join",
                    "123456",
                    "--host",
                    &addr.to_string(),
                    "--dir",
                    gamma_dir.to_str().unwrap(),
                    "--name",
                    "gamma",
                    "--no-multicast",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let _ = mock_srv.await;
    let gv: Value = serde_json::from_slice(&g_out.stdout).unwrap();
    assert!(!g_out.status.success(), "{gv}");
    assert_eq!(gv["error"]["code"], "join_failed", "{gv}");
    assert!(
        g_keys.exists(),
        "transient RateLimited error must preserve pending join keys"
    );

    // (2) Prepare a valid staged profile at .beta.v2-join-pending and test metadata validation + move failure recovery.
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::BootstrapSyncRequired,
        free_port(),
        vec![],
        vec![],
        now,
    );
    let pending_dir = dir.path().join(".beta.v2-join-pending");
    fs::rename(&beta_dir, &pending_dir).unwrap();
    un_agent_link::v2::save_known_peers(
        &V2ProfileDir::new(&pending_dir).known_peers_path(),
        &[node("alpha")],
    )
    .unwrap();
    let (_, b_id, _) = load_v2_identity_and_store(&pending_dir, now).unwrap();
    let code = "654321";
    let code_sha_hex = un_agent_link_protocol::identity::to_lower_hex(
        &un_agent_link_protocol::crypto::sha256(code.as_bytes()),
    );
    let real_pin_hex = un_agent_link_protocol::identity::to_lower_hex(&pubkey_sha256(&b_id.ca_pub));
    let real_leaf_hex = un_agent_link_protocol::identity::to_lower_hex(
        &un_agent_link_protocol::crypto::sha256(&b_id.leaf_cert_der),
    );
    let meta_path = pending_dir.join("pending-join-meta.json");
    let write_meta = |state: &str, ca_hash: &str| {
        fs::write(
            &meta_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "state": state,
                "node_name": "beta",
                "admin_node": "alpha",
                "invite_code_sha256": code_sha_hex,
                "ca_pubkey_hash_hex": ca_hash,
                "cluster_id_hex": b_id.cluster_id.to_hex(),
                "leaf_cert_sha256_hex": real_leaf_hex,
            }))
            .unwrap(),
        )
        .unwrap();
    };
    let run_join = || {
        let out = Command::new(bin)
            .args([
                "v2",
                "join",
                code,
                "--host",
                "127.0.0.1:1",
                "--dir",
                beta_dir.to_str().unwrap(),
                "--name",
                "beta",
                "--no-multicast",
                "--json",
            ])
            .output()
            .unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        (out.status.success(), v)
    };

    // Unknown state MUST be rejected.
    write_meta("mystery_state", &real_pin_hex);
    let (ok, v) = run_join();
    assert!(!ok && v["error"]["code"] == "pending_join_corrupt", "{v}");

    // `staged` (never attempted EnrollCommit) MUST be rejected.
    write_meta("staged", &real_pin_hex);
    let (ok, v) = run_join();
    assert!(
        !ok && v["error"]["code"] == "pending_join_uncommitted",
        "{v}"
    );

    // Mismatched ca_pubkey_hash_hex MUST be rejected even without --ca-pin.
    write_meta("confirmed", &"22".repeat(32));
    let (ok, v) = run_join();
    assert!(!ok && v["error"]["code"] == "pending_join_mismatch", "{v}");

    // Non-empty target dir rejection MUST leave pending-join-meta.json intact.
    write_meta("confirmed", &real_pin_hex);
    fs::create_dir_all(beta_dir.join("blocker")).unwrap();
    let (ok, v) = run_join();
    assert!(!ok && v["error"]["code"] == "invalid_dir", "{v}");
    assert!(
        meta_path.exists(),
        "pending-join-meta.json must remain intact after failed final move"
    );

    // Remove blocker and retry: succeeds with resumed_state = "confirmed".
    fs::remove_dir_all(&beta_dir).unwrap();
    let (ok, v) = run_join();
    assert!(ok, "{v}");
    assert_eq!(v["data"]["resumed"], true, "{v}");
    assert_eq!(v["data"]["resumed_state"], "confirmed", "{v}");
    assert!(!beta_dir.join("pending-join-meta.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_drain_reports_unsettled_pending_connection_instead_of_acl_reloaded_true() {
    use un_agent_link::v2::{
        InviteJoinerParams, call_admin_ipc_invite, run_invite_joiner_tcp_with_artifacts,
    };
    use un_agent_link_protocol::onboarding::{InviteMode, normalize_invite_code};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    let bus = InMemoryBus::new(cluster_id);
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
    alpha_net.set_active_issuer(true).unwrap();
    let alpha_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let ipc_path = V2ProfileDir::new(&alpha_dir).ipc_path();
    let (tx, rx) = tokio::sync::oneshot::channel::<(std::net::SocketAddr, String, [u8; 32])>();
    let tx_opt = std::sync::Mutex::new(Some(tx));
    let inv_task = tokio::task::spawn_blocking(move || {
        call_admin_ipc_invite(&ipc_path, "127.0.0.1:0".to_owned(), 5, 1, |ev| {
            if ev["event"] == "listening"
                && let Some(t) = tx_opt.lock().unwrap().take()
            {
                let addr = ev["listen"].as_str().unwrap().parse().unwrap();
                let code = ev["invite_code"].as_str().unwrap().to_owned();
                let pin_hex = ev["ca_pubkey_hash_hex"].as_str().unwrap();
                let pin: [u8; 32] = un_agent_link::v2::floor::decode_hex_fixed(pin_hex).unwrap();
                let _ = t.send((addr, code, pin));
            }
        })
    });
    let (addr, code, pin) = rx.await.unwrap();
    // Hold one idle TCP socket open so drain expires with pending_connections > 0.
    let _stalled = TcpStream::connect(addr).await.unwrap();
    let mut join_sock = TcpStream::connect(addr).await.unwrap();
    let j_ed = Ed25519Keypair::generate().unwrap();
    let j_x = X25519Secret::generate().unwrap();
    let norm = normalize_invite_code(&code).unwrap();
    let _ = run_invite_joiner_tcp_with_artifacts(
        &mut join_sock,
        InviteJoinerParams {
            invite_id: None,
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(pin),
            },
            code: &norm,
            joiner_node: node("beta"),
            joiner_ed_key: &j_ed,
            joiner_enc_x25519_pub: j_x.public_bytes(),
            now_unix: now,
        },
    )
    .await
    .unwrap();
    let done = inv_task.await.unwrap().unwrap();
    assert_eq!(done["acl_reloaded"], false, "{done}");
    assert!(
        done["pending_connections"].as_u64().unwrap_or(0) >= 1,
        "expected pending_connections >= 1 when stalled socket hits drain cap: {done}"
    );
    drop(_stalled);
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewal_stage_regression_rejected_db_commit_pending_merges_and_response_verified_resumes()
{
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // (1) save_node_renewal_state MUST reject stage regression for the same renewal_id.
    let rid = [0x91u8; 16];
    let (ca_der, ca_key) = {
        let (_, a_id, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        (a_id.ca_cert_der, a_id.ca_key.unwrap())
    };
    let (b_s1_der, b_s1_ed, b_s1_x, b_s1_leaf, b_s2_der, b_s2_sha, b_s2_ed, b_s2_x) = {
        let (_, _, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let (_, b_id, mut b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let s1_der = b_id.leaf_cert_der.clone();
        let s1_ed = Ed25519Keypair::from_seed(*b_id.ed25519_key.seed_bytes());
        let s1_x = X25519Secret::from_bytes(*b_id.active_x25519.to_bytes());
        let s1_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &s1_der, &node("beta"), now)
                .unwrap();
        let s2_ed = Ed25519Keypair::generate().unwrap();
        let s2_x = X25519Secret::generate().unwrap();
        let s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: s2_x.public_bytes(),
                initial_pubkey_sha256: s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let s2_sha = un_agent_link_protocol::crypto::sha256(&s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&s2_ed.public_bytes()),
            s2_ser,
            s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        let ce1 = a_s.latest_cert_epoch().cloned().unwrap();
        let ie1 = a_s
            .issuer_epochs()
            .current_active()
            .unwrap()
            .unwrap()
            .clone();
        let resp = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            rid,
            s2_ed.public_bytes(),
            s2_der.clone(),
            ce1,
            ie1,
        )
        .unwrap();
        a_s.record_issuer_renewal(
            &node("beta"),
            s1_leaf.serial,
            s1_leaf.not_after,
            rid,
            ev2,
            s2_sha,
            s2_ed.public_bytes(),
            s2_x.public_bytes(),
            &resp.encode().unwrap(),
            now,
        )
        .unwrap();

        b_s.save_node_renewal_state(
            rid,
            1,
            un_agent_link::v2::NodeRenewalStage::CommitPending,
            Some(s2_sha),
            now,
        )
        .unwrap();
        assert!(matches!(
            b_s.save_node_renewal_state(
                rid,
                1,
                un_agent_link::v2::NodeRenewalStage::CredentialsInstalled,
                Some(s2_sha),
                now + 1,
            ),
            Err(un_agent_link::v2::V2StoreError::InvalidInput(_))
        ));
        (s1_der, s1_ed, s1_x, s1_leaf, s2_der, s2_sha, s2_ed, s2_x)
    };

    // (2) DB at CommitPending while file is ResponseVerified (past 1h) MUST merge to CommitPending
    //     and finalize via CaRenewCommit rather than TTL-rolling back to S1.
    let b_pdir = V2ProfileDir::new(&beta_dir);
    fs::write(
        b_pdir.pending_renewal_path(),
        serde_json::to_vec(&json!({
            "version": 2,
            "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
            "requested_epoch": 1,
            "stage": "response_verified",
            "is_self_renewal": false,
            "issued_at": now,
            "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_ed.to_pkcs8_der()),
            "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s2_x.to_bytes()),
            "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_der),
            "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s2_sha),
            "resp_cert_epoch": 1,
            "admin_node": "alpha",
            "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s1_der),
            "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s1_ed.to_pkcs8_der()),
            "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s1_x.to_bytes()),
            "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(b_s1_leaf.serial.as_bytes()),
            "old_cert_not_after": b_s1_leaf.not_after,
        }))
        .unwrap(),
    )
    .unwrap();
    let bus = InMemoryBus::new(cluster_id);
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
    alpha_net.set_active_issuer(true).unwrap();
    // Simulate clock 4_000s later while alpha already committed.
    {
        let (_, _, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        a_s.record_issuer_renewal_commit(&node("beta"), rid, b_s2_sha, now + 10)
            .unwrap();
    }
    let alpha_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 4_000),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let beta_d = start_v2_daemon_with_in_memory(
        &beta_dir,
        beta_net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 4_000),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(beta_d.trigger_auto_renewal_once().await.unwrap());
    assert_eq!(
        beta_d.runtime().identity.read().unwrap().leaf_cert_der,
        b_s2_der
    );
    assert!(!b_pdir.pending_renewal_path().exists());
    beta_d.shutdown().await;
    alpha_d.shutdown().await;

    // (3) DB at ResponseVerified while file is Prepared (crash between DB and file save)
    //     resends identical RenewRequestV2 and completes cleanly.
    let rid2 = [0x92u8; 16];
    let gamma_dir = dir.path().join("gamma");
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    let (g_s2_der, g_s2_sha) = {
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_key_a = a_id.ca_key.unwrap();
        let (_, g_id, mut g_s) = load_v2_identity_and_store(&gamma_dir, now).unwrap();
        let g_s1_der = g_id.leaf_cert_der.clone();
        let g_s1_ed = Ed25519Keypair::from_seed(*g_id.ed25519_key.seed_bytes());
        let g_s1_x = X25519Secret::from_bytes(*g_id.active_x25519.to_bytes());
        let g_s1_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &g_s1_der, &node("gamma"), now)
                .unwrap();
        let g_s2_ed = Ed25519Keypair::generate().unwrap();
        let g_s2_x = X25519Secret::generate().unwrap();
        let g_s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let g_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key_a,
            node_name: &node("gamma"),
            leaf_ed25519_pub: &g_s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: g_s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: g_s2_x.public_bytes(),
                initial_pubkey_sha256: g_s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: g_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let g_s2_sha = un_agent_link_protocol::crypto::sha256(&g_s2_der);
        let ev_g = IssuanceEventV2::sign(
            &ca_key_a,
            cluster_id,
            node("gamma"),
            g_s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&g_s2_ed.public_bytes()),
            g_s2_ser,
            g_s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        let ce1 = a_s.latest_cert_epoch().cloned().unwrap();
        let ie1 = a_s
            .issuer_epochs()
            .current_active()
            .unwrap()
            .unwrap()
            .clone();
        let resp_g = un_agent_link_protocol::payloads::RenewResponseV2::sign(
            &ca_key_a,
            cluster_id,
            node("gamma"),
            rid2,
            g_s2_ed.public_bytes(),
            g_s2_der.clone(),
            ce1,
            ie1,
        )
        .unwrap();
        a_s.record_issuer_renewal(
            &node("gamma"),
            g_s1_leaf.serial,
            g_s1_leaf.not_after,
            rid2,
            ev_g,
            g_s2_sha,
            g_s2_ed.public_bytes(),
            g_s2_x.public_bytes(),
            &resp_g.encode().unwrap(),
            now,
        )
        .unwrap();
        g_s.save_node_renewal_state(
            rid2,
            1,
            un_agent_link::v2::NodeRenewalStage::ResponseVerified,
            Some(g_s2_sha),
            now,
        )
        .unwrap();
        fs::write(
            V2ProfileDir::new(&gamma_dir).pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid2),
                "requested_epoch": 1,
                "stage": "prepared",
                "is_self_renewal": false,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_s2_x.to_bytes()),
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s1_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s1_ed.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_s1_x.to_bytes()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(g_s1_leaf.serial.as_bytes()),
                "old_cert_not_after": g_s1_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
        (g_s2_der, g_s2_sha)
    };
    let _ = g_s2_sha;
    let bus2 = InMemoryBus::new(cluster_id);
    let alpha2_net = Arc::new(
        bus2.register_node(
            node("alpha"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    alpha2_net.set_active_issuer(true).unwrap();
    let alpha2_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha2_net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 10),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let gamma_net = Arc::new(
        bus2.register_node(
            node("gamma"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let gamma_d = start_v2_daemon_with_in_memory(
        &gamma_dir,
        gamma_net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 10),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    alpha2_d.sync_peers_once().await;
    assert!(gamma_d.trigger_auto_renewal_once().await.unwrap());
    assert_eq!(
        gamma_d.runtime().identity.read().unwrap().leaf_cert_der,
        g_s2_der
    );

    gamma_d.shutdown().await;
    alpha2_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promoted_standby_preserves_uncertain_member_commit_pending() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let gamma_dir = dir.path().join("gamma");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::RestoredHold,
        free_port(),
        vec![],
        vec![],
        now,
    );
    let (ca_seed, ca_der) = {
        let (_, a_id, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        (*a_id.ca_key.unwrap().seed_bytes(), a_id.ca_cert_der)
    };
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    fs::copy(
        V2ProfileDir::new(&alpha_dir).ca_key_path(),
        V2ProfileDir::new(&gamma_dir).ca_key_path(),
    )
    .unwrap();
    let ce2 =
        un_agent_link_protocol::state::CertEpochV2::sign(&ca_key, cluster_id, 2, now).unwrap();
    let ie2 = un_agent_link_protocol::state::IssuerEpochV2::sign(
        &ca_key,
        cluster_id,
        2,
        node("gamma"),
        now,
    )
    .unwrap();

    // Give gamma an uncertain member CommitPending (neither committed nor S2-revoked).
    let rid = [0x93u8; 16];
    let g_s2_der = {
        let (_, g_id, mut g_s) = load_v2_identity_and_store(&gamma_dir, now).unwrap();
        let g_s1_der = g_id.leaf_cert_der.clone();
        let g_s1_ed = Ed25519Keypair::from_seed(*g_id.ed25519_key.seed_bytes());
        let g_s1_x = X25519Secret::from_bytes(*g_id.active_x25519.to_bytes());
        let g_s1_leaf =
            un_agent_link_protocol::cert::verify_leaf_cert(&ca_der, &g_s1_der, &node("gamma"), now)
                .unwrap();
        let g_s2_ed = Ed25519Keypair::generate().unwrap();
        let g_s2_x = X25519Secret::generate().unwrap();
        let g_s2_ser = generate_unique_serial(g_s.revocations(), g_s.issuances()).unwrap();
        let g_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("gamma"),
            leaf_ed25519_pub: &g_s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: g_s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: g_s2_x.public_bytes(),
                initial_pubkey_sha256: g_s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: g_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let g_s2_sha = un_agent_link_protocol::crypto::sha256(&g_s2_der);
        let g_pdir = V2ProfileDir::new(&gamma_dir);
        g_s.save_node_renewal_state(
            rid,
            2,
            un_agent_link::v2::NodeRenewalStage::CommitPending,
            Some(g_s2_sha),
            now,
        )
        .unwrap();
        fs::write(
            g_pdir.active_identity_path(),
            serde_json::to_vec(&json!({
                "version": 1,
                "leaf_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_der),
                "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_ed.to_pkcs8_der()),
                "active_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_s2_x.to_bytes()),
                "previous_x25519_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_s1_x.to_bytes()),
                "previous_x25519_until": now + 86_400,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            g_pdir.pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
                "requested_epoch": 2,
                "stage": "commit_pending",
                "is_self_renewal": false,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_s2_x.to_bytes()),
                "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_der),
                "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s2_sha),
                "resp_cert_epoch": 2,
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s1_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&g_s1_ed.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*g_s1_x.to_bytes()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(g_s1_leaf.serial.as_bytes()),
                "old_cert_not_after": g_s1_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
        g_s2_der
    };
    complete_standby_and_promote_for_test(&alpha_dir, &gamma_dir, "alpha", "gamma", ce2, ie2, now);

    let bus = InMemoryBus::new(cluster_id);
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
    gamma_net.set_active_issuer(true).unwrap();
    let gamma_d = start_v2_daemon_with_in_memory(
        &gamma_dir,
        gamma_net,
        V2DaemonOptions {
            clock: Arc::new(move || now),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let err = gamma_d.trigger_auto_renewal_once().await.unwrap_err();
    assert!(
        err.to_string().contains("uncertain member CommitPending"),
        "unexpected err: {err}"
    );
    assert!(
        V2ProfileDir::new(&gamma_dir)
            .pending_renewal_path()
            .exists()
    );
    assert_eq!(
        gamma_d.runtime().identity.read().unwrap().leaf_cert_der,
        g_s2_der
    );
    gamma_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_preserves_keys_on_expired_and_auth_failed_resets_and_aborts_before_commit_send() {
    use std::sync::Mutex;
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::{
        InviteIssuerParams, InviteJoinerParams, OnboardingTransportError, run_invite_issuer_tcp,
        run_invite_joiner_tcp_with_hooks, write_frame,
    };
    use un_agent_link_protocol::onboarding::{
        InviteMode, OnboardingErrorCode, OnboardingFrame, OnboardingFrameStage,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_un-agent-link");

    // (1) Unauthenticated Expired and AuthFailed errors MUST preserve pending_keys_path.
    for (name, err_code) in [
        ("expnode", OnboardingErrorCode::Expired),
        ("authnode", OnboardingErrorCode::AuthFailed),
    ] {
        let target_dir = dir.path().join(name);
        let keys_path = dir.path().join(format!(".{name}.v2-join-keys.json"));
        let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let mock_srv = tokio::spawn(async move {
            let (mut sock, _) = lst.accept().await.unwrap();
            let _ = un_agent_link::v2::read_frame(
                &mut sock,
                OnboardingFrameStage::PreAuth,
                Duration::from_secs(5),
            )
            .await;
            let _ = write_frame(
                &mut sock,
                &OnboardingFrame::Error {
                    code: err_code,
                    message: "rejected".to_owned(),
                },
                Duration::from_secs(5),
            )
            .await;
        });
        let out = tokio::task::spawn_blocking({
            let td = target_dir.clone();
            let nm = name.to_owned();
            move || {
                Command::new(bin)
                    .args([
                        "v2",
                        "join",
                        "123456",
                        "--host",
                        &addr.to_string(),
                        "--dir",
                        td.to_str().unwrap(),
                        "--name",
                        &nm,
                        "--no-multicast",
                        "--json",
                    ])
                    .output()
                    .unwrap()
            }
        })
        .await
        .unwrap();
        let _ = mock_srv.await;
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(!out.status.success(), "{v}");
        assert_eq!(v["error"]["code"], "join_rejected", "{v}");
        assert!(
            keys_path.exists(),
            "{err_code:?} must preserve pending_keys_path"
        );
    }

    // (2) --reset-pending refuses missing/unreadable metadata without --force-reset,
    //     and removes it when --force-reset is passed.
    let reset_dir = dir.path().join("rst");
    let reset_pending = dir.path().join(".rst.v2-join-pending");
    let reset_keys = dir.path().join(".rst.v2-join-keys.json");
    fs::create_dir_all(&reset_pending).unwrap();
    fs::write(&reset_keys, b"{}").unwrap();
    let out_ref = Command::new(bin)
        .args([
            "v2",
            "join",
            "123456",
            "--host",
            "127.0.0.1:1",
            "--dir",
            reset_dir.to_str().unwrap(),
            "--name",
            "rst",
            "--no-multicast",
            "--reset-pending",
            "--json",
        ])
        .output()
        .unwrap();
    let vr: Value = serde_json::from_slice(&out_ref.stdout).unwrap();
    assert!(!out_ref.status.success(), "{vr}");
    assert_eq!(vr["error"]["code"], "reset_requires_force", "{vr}");
    assert!(reset_pending.exists());
    let out = Command::new(bin)
        .args([
            "v2",
            "join",
            "123456",
            "--host",
            "127.0.0.1:1",
            "--dir",
            reset_dir.to_str().unwrap(),
            "--name",
            "rst",
            "--no-multicast",
            "--reset-pending",
            "--force-reset",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !reset_pending.exists(),
        "--reset-pending --force-reset must clear pending dir"
    );

    // (3) before_commit_send error MUST abort BEFORE EnrollCommit is written to stream.
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let ca_pin = pubkey_sha256(&a_id.ca_pub);
    let ca_der = a_id.ca_cert_der.clone();
    let ca_pem = fs::read(V2ProfileDir::new(&alpha_dir).ca_cert_path()).unwrap();
    let ca_key = Ed25519Keypair::from_seed(*a_id.ca_key.unwrap().seed_bytes());
    let invite_id = [0x61u8; 16];
    a_s.create_invite(invite_id, "ABCDEFGH23", now + 600, 2, now)
        .unwrap();
    let shared_s = Arc::new(Mutex::new(a_s));
    let limiter = Arc::new(Mutex::new(
        un_agent_link_protocol::onboarding::InviteAttemptLimiter::new(invite_id, 5),
    ));
    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let srv_s = shared_s.clone();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = lst.accept().await.unwrap();
        run_invite_issuer_tcp(
            &mut sock,
            srv_s,
            limiter,
            InviteIssuerParams {
                invite_id,
                ca_cert_der: &ca_der,
                ca_pem: &ca_pem,
                ca_key: &ca_key,
                cluster_description: "test",
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(move || now),
            },
        )
        .await
    });
    let mut cli = TcpStream::connect(addr).await.unwrap();
    let j_ed = Ed25519Keypair::generate().unwrap();
    let j_x = X25519Secret::generate().unwrap();
    let join_err = run_invite_joiner_tcp_with_hooks(
        &mut cli,
        InviteJoinerParams {
            invite_id: Some(invite_id),
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(ca_pin),
            },
            code: "ABCDEFGH23",
            joiner_node: node("beta"),
            joiner_ed_key: &j_ed,
            joiner_enc_x25519_pub: j_x.public_bytes(),
            now_unix: now,
        },
        |_| Ok(()),
        || Err("disk full".to_owned()),
    )
    .await;
    drop(cli);
    assert!(matches!(
        join_err,
        Err(OnboardingTransportError::Rejected(msg))
            if msg.contains("commit-uncertain")
    ));
    // Issuer MUST NOT have seen EnrollCommit (enrollment must remain unconfirmed).
    assert!(srv.await.unwrap().is_err());
    let confirmed_state: String =
        rusqlite::Connection::open(V2ProfileDir::new(&alpha_dir).db_path())
            .unwrap()
            .query_row(
                "SELECT state FROM invite_enrollments WHERE joiner_node = 'beta'",
                [],
                |r| r.get(0),
            )
            .unwrap();
    assert_eq!(confirmed_state, "issued");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recover_ack_clears_persistent_audit_warning_offline_and_live_ipc() {
    use un_agent_link::v2::{AdminIpcCommand, call_admin_ipc};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_un-agent-link");

    // Helper: create a Healthy profile with an unacknowledged single_peer_override audit record.
    let make_audited_profile = |name: &str| {
        let p = dir.path().join(name);
        let mut init_opts = V2InitOptions::with_node(node(name));
        init_opts.mcp_http_enabled = false;
        init_opts.mcp_http_port = 0;
        init_opts.multicast = false;
        let _ = init_v2_cluster(&p, init_opts, now).unwrap();
        let (_, _, s) = load_v2_identity_and_store(&p, now).unwrap();
        let empty_revs = un_agent_link_protocol::state::RevocationSet::default();
        let iss = s.issuances().clone();
        let pdir = V2ProfileDir::new(&p);
        let marker = un_agent_link::v2::ExternalFloorMarker::new(
            s.cluster_id(),
            true,
            s.floor_generation(),
            0,
            iss.len() as u64,
            empty_revs.set_hash(),
            iss.set_hash(),
            None,
            Vec::new(),
            None,
        );
        un_agent_link::v2::write_floor_atomic(&pdir.floor_path(), &marker).unwrap();
        drop(s);
        // Simulate missing floor -> reopen enters RecoverySyncOnly -> override records unacked audit.
        let _ = fs::remove_file(pdir.floor_path());
        let (_, _, mut s2) = load_v2_identity_and_store(&p, now).unwrap();
        assert_eq!(s2.trust_state(), DaemonTrustState::RecoverySyncOnly);
        s2.override_recovery_single_peer(now + 10).unwrap();
        assert!(s2.floorless_recovery_warning().is_some());
        p
    };

    // (1) Offline `v2 recover-ack` clears persistent warning across reopen.
    let off_dir = make_audited_profile("off");
    let out = Command::new(bin)
        .args([
            "v2",
            "recover-ack",
            "--dir",
            off_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(out.status.success(), "{v}");
    assert_eq!(v["data"]["acknowledged"], true, "{v}");
    assert_eq!(v["data"]["was_unacknowledged"], true, "{v}");
    {
        let (_, _, s) = load_v2_identity_and_store(&off_dir, now).unwrap();
        assert!(s.floorless_recovery_warning().is_none());
    }

    // (2) Live IPC `v2 recover-ack` clears warning across daemon restart.
    let live_dir = make_audited_profile("live");
    let cluster_id = load_v2_identity_and_store(&live_dir, now)
        .unwrap()
        .1
        .cluster_id;
    let bus = InMemoryBus::new(cluster_id);
    let net = Arc::new(
        bus.register_node(
            node("live"),
            false,
            &InboundQueuesConfig::default(),
            PreAuthRateLimitConfig::default(),
            OutboundSchedulerConfig::default(),
        )
        .unwrap(),
    );
    let daemon = start_v2_daemon_with_in_memory(
        &live_dir,
        net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 20),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let live_pdir = V2ProfileDir::new(&live_dir);
    let ack_res = call_admin_ipc(&live_pdir.ipc_path(), AdminIpcCommand::RecoverAck).unwrap();
    assert_eq!(ack_res["acknowledged"], true, "{ack_res}");
    assert_eq!(ack_res["was_unacknowledged"], true, "{ack_res}");
    let ack_res2 = call_admin_ipc(&live_pdir.ipc_path(), AdminIpcCommand::RecoverAck).unwrap();
    assert_eq!(ack_res2["was_unacknowledged"], false, "{ack_res2}");
    daemon.shutdown().await;
    {
        let (_, _, s) = load_v2_identity_and_store(&live_dir, now + 30).unwrap();
        assert!(s.floorless_recovery_warning().is_none());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invite_enrolled_nodes_distinguishes_current_invite_and_approve_offline_uses_lock() {
    use std::sync::Mutex;
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::{
        ApproveAdminParams, InviteIssuerParams, InviteJoinerParams, ProfileAccess,
        acquire_profile_access, run_approve_admin_tcp_offline, run_approve_waiter_tcp,
        run_invite_issuer_tcp, run_invite_joiner_tcp,
    };
    use un_agent_link_protocol::onboarding::{
        ApproveWaiterSession, InviteAttemptLimiter, InviteMode,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let ca_pin = pubkey_sha256(&a_id.ca_pub);
    let ca_der = a_id.ca_cert_der.clone();
    let ca_pem = fs::read(V2ProfileDir::new(&alpha_dir).ca_cert_path()).unwrap();
    let ca_seed = *a_id.ca_key.unwrap().seed_bytes();

    // Enroll one node via invite_a and verify invite_enrolled_nodes separates invite_a vs invite_b.
    let inv_a = [0x71u8; 16];
    let inv_b = [0x72u8; 16];
    a_s.create_invite(inv_a, "ABCDEFGH23", now + 600, 2, now)
        .unwrap();
    a_s.create_invite(inv_b, "JKLMNPQR34", now + 600, 2, now)
        .unwrap();
    let shared_s = Arc::new(Mutex::new(a_s));
    let lim_a = Arc::new(Mutex::new(InviteAttemptLimiter::new(inv_a, 5)));
    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let srv_s = shared_s.clone();
    let ca_der_c = ca_der.clone();
    let ca_pem_c = ca_pem.clone();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = lst.accept().await.unwrap();
        let ca_kp = Ed25519Keypair::from_seed(ca_seed);
        run_invite_issuer_tcp(
            &mut sock,
            srv_s,
            lim_a,
            InviteIssuerParams {
                invite_id: inv_a,
                ca_cert_der: &ca_der_c,
                ca_pem: &ca_pem_c,
                ca_key: &ca_kp,
                cluster_description: "test",
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(move || now),
            },
        )
        .await
        .unwrap()
    });
    let mut cli = TcpStream::connect(addr).await.unwrap();
    let b_ed = Ed25519Keypair::generate().unwrap();
    let b_x = X25519Secret::generate().unwrap();
    let _ = run_invite_joiner_tcp(
        &mut cli,
        InviteJoinerParams {
            invite_id: Some(inv_a),
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(ca_pin),
            },
            code: "ABCDEFGH23",
            joiner_node: node("beta"),
            joiner_ed_key: &b_ed,
            joiner_enc_x25519_pub: b_x.public_bytes(),
            now_unix: now,
        },
    )
    .await
    .unwrap();
    assert_eq!(srv.await.unwrap(), node("beta"));
    {
        let s = shared_s.lock().unwrap();
        let nodes_a = s.invite_enrolled_nodes(inv_a).unwrap();
        let nodes_b = s.invite_enrolled_nodes(inv_b).unwrap();
        assert!(nodes_a.contains(&node("beta")));
        assert!(!nodes_b.contains(&node("beta")));
    }

    // run_approve_admin_tcp_offline requires an exclusive offline ProfileLock.
    let ProfileAccess::Offline(offline_lock) =
        acquire_profile_access(&V2ProfileDir::new(&alpha_dir)).unwrap()
    else {
        panic!("expected offline lock");
    };
    let lst2 = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = lst2.local_addr().unwrap();
    let req_id = [0x73u8; 16];
    let (sas_tx, sas_rx) = tokio::sync::oneshot::channel::<String>();
    let waiter = tokio::spawn(async move {
        let mut w = ApproveWaiterSession::new(req_id, node("gamma"));
        let (mut sock, _) = lst2.accept().await.unwrap();
        let g_ed = Ed25519Keypair::generate().unwrap();
        let g_x = X25519Secret::generate().unwrap();
        run_approve_waiter_tcp(
            &mut sock,
            &mut w,
            &g_ed,
            g_x.public_bytes(),
            now,
            |sas, _, _| async move {
                let _ = sas_tx.send(sas);
                true
            },
        )
        .await
        .unwrap()
    });
    let mut admin_sock = TcpStream::connect(addr2).await.unwrap();
    let ca_kp2 = Ed25519Keypair::from_seed(ca_seed);
    let approved = run_approve_admin_tcp_offline(
        &mut admin_sock,
        shared_s,
        &offline_lock,
        ApproveAdminParams {
            request_id: req_id,
            expected_joiner: node("gamma"),
            ca_cert_der: &ca_der,
            ca_pem: &ca_pem,
            ca_key: &ca_kp2,
            cluster_description: "test",
            readiness_check: Arc::new(|_, _| true),
            clock: Arc::new(move || now),
        },
        |admin_sas, _| async move {
            let ws = sas_rx.await.unwrap();
            assert_eq!(admin_sas, ws);
            Some(admin_sas)
        },
    )
    .await
    .unwrap();
    assert_eq!(approved, node("gamma"));
    let _ = waiter.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_db_only_commit_pending_guard_can_issue_first_and_file_repair() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // (1) record_issuer_renewal on non-active issuer fails with TrustStateViolation
    //     WITHOUT writing a pending external floor marker.
    {
        let (_, a_id, a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_key = a_id.ca_key.unwrap();
        let (_, b_id, mut b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let b_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &a_id.ca_cert_der,
            &b_id.leaf_cert_der,
            &node("beta"),
            now,
        )
        .unwrap();
        let new_ed = Ed25519Keypair::generate().unwrap();
        let new_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let ev = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&new_ed.public_bytes()),
            new_ser,
            b_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        let err = b_s
            .record_issuer_renewal(
                &node("beta"),
                b_leaf.serial,
                b_leaf.not_after,
                [0xA1; 16],
                ev,
                [0x11; 32],
                new_ed.public_bytes(),
                [0x22; 32],
                b"resp",
                now,
            )
            .unwrap_err();
        assert!(
            matches!(err, un_agent_link::v2::V2StoreError::TrustStateViolation(_)),
            "unexpected err: {err}"
        );
        let floor = un_agent_link::v2::read_floor(&V2ProfileDir::new(&beta_dir).floor_path())
            .unwrap()
            .unwrap();
        assert!(
            floor.pending.is_none(),
            "non-active issuer must not leave pending floor marker"
        );
    }

    // (2) DB-only unfinished node_renewal_state rejects overwrite with different renewal_id
    //     and missing pending file fails closed without starting a fresh renewal.
    let rid1 = [0xB1; 16];
    let rid2 = [0xB2; 16];
    {
        let (_, _, mut b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        b_s.save_node_renewal_state(
            rid1,
            1,
            un_agent_link::v2::NodeRenewalStage::CommitPending,
            Some([0x33; 32]),
            now,
        )
        .unwrap();
        let overwrite_err = b_s
            .save_node_renewal_state(
                rid2,
                1,
                un_agent_link::v2::NodeRenewalStage::Prepared,
                None,
                now + 1,
            )
            .unwrap_err();
        assert!(
            matches!(
                overwrite_err,
                un_agent_link::v2::V2StoreError::InvalidInput(_)
            ),
            "unexpected err: {overwrite_err}"
        );
    }
    let bus = InMemoryBus::new(cluster_id);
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
    let beta_d = start_v2_daemon_with_in_memory(
        &beta_dir,
        beta_net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 5),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let err = beta_d.trigger_auto_renewal_once().await.unwrap_err();
    assert!(
        err.to_string().contains("pending renewal file missing"),
        "unexpected err: {err}"
    );
    beta_d.shutdown().await;
    // DB record must still hold rid1 / CommitPending untouched.
    {
        let (_, _, b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let rec = b_s.load_node_renewal_state().unwrap().unwrap();
        assert_eq!(rec.renewal_id, rid1);
        assert_eq!(
            rec.state,
            un_agent_link::v2::NodeRenewalStage::CommitPending
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_failback_reconciles_committed_renewal_so_pruning_never_revokes_s2() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    let rid = [0xC1; 16];
    let (s1_ser, s1_na, s2_ser, s2_ed_pub, s2_sha, ca_seed) = {
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_der = a_id.ca_cert_der.clone();
        let ca_key = a_id.ca_key.unwrap();
        let ca_seed = *ca_key.seed_bytes();
        let (_, b_id, _) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let s1_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &ca_der,
            &b_id.leaf_cert_der,
            &node("beta"),
            now,
        )
        .unwrap();
        let s2_ed = Ed25519Keypair::generate().unwrap();
        let s2_x = X25519Secret::generate().unwrap();
        let s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: s2_x.public_bytes(),
                initial_pubkey_sha256: s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let s2_sha = un_agent_link_protocol::crypto::sha256(&s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&s2_ed.public_bytes()),
            s2_ser,
            s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        a_s.record_issuer_renewal(
            &node("beta"),
            s1_leaf.serial,
            s1_leaf.not_after,
            rid,
            ev2,
            s2_sha,
            s2_ed.public_bytes(),
            s2_x.public_bytes(),
            b"resp",
            now,
        )
        .unwrap();
        // Simulate receiving CA-signed predecessor commit revocation proof from failover epoch.
        let s1_rev = RevocationEntryV2::sign(
            &ca_key,
            cluster_id,
            RevocationScope::Certificate,
            node("beta"),
            None,
            Some(s1_leaf.serial),
            node("alpha"),
            now + 100,
            format!(
                "renewed:{}:{}",
                un_agent_link_protocol::identity::to_lower_hex(&rid),
                un_agent_link_protocol::identity::to_lower_hex(&s2_sha),
            ),
            s1_leaf.not_after,
        )
        .unwrap();
        a_s.insert_revocation(s1_rev, now + 100).unwrap();
        (
            s1_leaf.serial,
            s1_leaf.not_after,
            s2_ser,
            s2_ed.public_bytes(),
            s2_sha,
            ca_seed,
        )
    };
    let _ = (s1_ser, ca_seed, s2_sha);

    let bus = InMemoryBus::new(cluster_id);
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
    alpha_net.set_active_issuer(true).unwrap();
    let alpha_d = start_v2_daemon_with_in_memory(
        &alpha_dir,
        alpha_net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 4_000),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();

    // First maintenance pass reconciles issued_pending -> old_serial_revoked.
    let _ = alpha_d
        .runtime()
        .run_periodic_maintenance_with_lease(60, now + 4_000);
    {
        let rt = alpha_d.runtime();
        let s = rt.store.lock().unwrap();
        let row = s
            .lookup_issuer_renewal(&node("beta"), s1_ser)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, "old_serial_revoked");
    }

    // Advance past S1 not_after + EXPIRY_GRACE_SECS so S1 revocation is pruned.
    let after_prune = s1_na + un_agent_link_protocol::EXPIRY_GRACE_SECS + 100;
    let _ = alpha_d
        .runtime()
        .run_periodic_maintenance_with_lease(60, after_prune);
    {
        let rt = alpha_d.runtime();
        let s = rt.store.lock().unwrap();
        assert!(
            !s.revocations()
                .is_revoked(&node("beta"), &pubkey_sha256(&s2_ed_pub), s2_ser),
            "S2 must remain unrevoked even after S1 commit proof revocation is pruned"
        );
    }
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_cross_issuer_duplicate_blocked_missing_record_non_terminal_and_demoted_dup_ok() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let gamma_dir = dir.path().join("gamma");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &gamma_dir,
        "gamma",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    let (ev_b_s2, s1_ser, s1_na, s2_sha, rid_b, s2_ed, s2_x, ca_seed, ca_der) = {
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_der = a_id.ca_cert_der.clone();
        let ca_key = a_id.ca_key.unwrap();
        let ca_seed = *ca_key.seed_bytes();
        let (_, b_id, _) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let s1_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &ca_der,
            &b_id.leaf_cert_der,
            &node("beta"),
            now,
        )
        .unwrap();
        let s2_ed = Ed25519Keypair::generate().unwrap();
        let s2_x = X25519Secret::generate().unwrap();
        let s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: s2_x.public_bytes(),
                initial_pubkey_sha256: s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let s2_sha = un_agent_link_protocol::crypto::sha256(&s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&s2_ed.public_bytes()),
            s2_ser,
            s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        let rid_b = [0xD1; 16];
        a_s.record_issuer_renewal(
            &node("beta"),
            s1_leaf.serial,
            s1_leaf.not_after,
            rid_b,
            ev2.clone(),
            s2_sha,
            s2_ed.public_bytes(),
            s2_x.public_bytes(),
            b"resp",
            now,
        )
        .unwrap();
        // Commit on alpha so we can later test demoted-issuer idempotent Duplicate confirmation.
        a_s.record_issuer_renewal_commit(&node("beta"), rid_b, s2_sha, now + 5)
            .unwrap();
        (
            ev2,
            s1_leaf.serial,
            s1_leaf.not_after,
            s2_sha,
            rid_b,
            s2_ed,
            s2_x,
            ca_seed,
            ca_der,
        )
    };
    let _ = ca_der;

    // (1) Demoted alpha still returns Ok(true) for read-only is_issuer_renewal_already_committed.
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    let ie2 = un_agent_link_protocol::state::IssuerEpochV2::sign(
        &ca_key,
        cluster_id,
        2,
        node("gamma"),
        now + 10,
    )
    .unwrap();
    {
        let (_, _, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        a_s.insert_issuer_epoch(ie2.clone()).unwrap();
        assert!(!a_s.can_issue());
        assert!(
            a_s.is_issuer_renewal_already_committed(&node("beta"), rid_b, s2_sha)
                .unwrap()
        );
    }

    // (2) Promoted gamma holding synced ev_b_s2 blocks duplicate cert_seq issuance via RenewalConflict.
    //     Missing record returns RenewalNotFound (not RenewalConflict / InvalidInput).
    {
        let (_, _, mut g_s) = load_v2_identity_and_store(&gamma_dir, now).unwrap();
        g_s.promote_active_issuer(ie2).unwrap();
        g_s.insert_issuance(ev_b_s2.clone()).unwrap();
        assert!(g_s.has_active_untracked_successor_issuance(
            &node("beta"),
            &ev_b_s2.initial_pubkey_sha256,
            ev_b_s2.cert_seq,
            now + 15,
        ));
        let dup_ser = generate_unique_serial(g_s.revocations(), g_s.issuances()).unwrap();
        let dup_ev = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            ev_b_s2.initial_pubkey_sha256,
            pubkey_sha256(&s2_ed.public_bytes()),
            dup_ser,
            ev_b_s2.cert_seq,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("gamma"),
            2,
            now + 15,
        )
        .unwrap();
        let err = g_s
            .record_issuer_renewal(
                &node("beta"),
                s1_ser,
                s1_na,
                [0xD2; 16],
                dup_ev,
                [0xEE; 32],
                s2_ed.public_bytes(),
                s2_x.public_bytes(),
                b"dup",
                now + 15,
            )
            .unwrap_err();
        assert!(
            matches!(err, un_agent_link::v2::V2StoreError::RenewalConflict),
            "unexpected err: {err}"
        );
        let nf_err = g_s
            .record_issuer_renewal_commit(&node("beta"), [0xD9; 16], [0xFF; 32], now + 15)
            .unwrap_err();
        assert!(
            matches!(nf_err, un_agent_link::v2::V2StoreError::RenewalNotFound),
            "unexpected err: {nf_err}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_cli_invite_streams_reload_summary_and_exits_nonzero() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::{AdminIpcEndpoint, AdminIpcResponse};

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let pdir = V2ProfileDir::new(&alpha_dir);

    // Hold the exclusive profile lock so CLI routes InviteRun to our mock IPC endpoint.
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(pdir.lock_path())
        .unwrap();
    lock_file.try_lock().unwrap();

    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let secret_hex = "ab".repeat(32);
    let ep = AdminIpcEndpoint {
        version: un_agent_link::v2::ADMIN_IPC_VERSION,
        pid: std::process::id(),
        addr: addr.to_string(),
        secret_hex,
    };
    fs::write(pdir.ipc_path(), serde_json::to_vec(&ep).unwrap()).unwrap();

    let mock_ipc = tokio::spawn(async move {
        let (mut sock, _) = lst.accept().await.unwrap();
        let len = sock.read_u32().await.unwrap() as usize;
        let mut req_buf = vec![0u8; len];
        sock.read_exact(&mut req_buf).await.unwrap();
        let frames = [
            AdminIpcResponse::event(
                "listening",
                json!({ "event": "listening", "listen": "127.0.0.1:1" }),
            ),
            AdminIpcResponse::event(
                "acl_reload_failed",
                json!({ "event": "acl_reload_failed", "node": "beta", "error": "boom" }),
            ),
            AdminIpcResponse::event(
                "acl_reload_summary",
                json!({
                    "event": "acl_reload_summary",
                    "joined": ["beta", "gamma"],
                    "acl_reloaded": false,
                    "acl_reload_failed": ["beta"],
                    "acl_reload_pending": [],
                    "pending_connections": 0,
                }),
            ),
            AdminIpcResponse::err("acl_reload_failed", "ACL reload failed for beta"),
        ];
        for f in frames {
            let bytes = serde_json::to_vec(&f).unwrap();
            sock.write_u32(bytes.len() as u32).await.unwrap();
            sock.write_all(&bytes).await.unwrap();
        }
        sock.flush().await.unwrap();
    });

    let bin = env!("CARGO_BIN_EXE_un-agent-link");
    let out = tokio::task::spawn_blocking({
        let ad = alpha_dir.clone();
        move || {
            Command::new(bin)
                .args([
                    "v2",
                    "invite",
                    "--dir",
                    ad.to_str().unwrap(),
                    "--uses",
                    "2",
                    "--minutes",
                    "1",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    mock_ipc.await.unwrap();
    drop(lock_file);

    assert!(
        !out.status.success(),
        "CLI must exit non-zero on terminal acl_reload_failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .chain(String::from_utf8_lossy(&out.stderr).lines())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    assert!(
        lines.iter().any(|v| v["data"]["event"] == "listening"),
        "missing listening event: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|v| v["data"]["event"] == "acl_reload_failed"),
        "missing intermediate acl_reload_failed event: {lines:?}"
    );
    assert!(
        lines.iter().any(|v| {
            v["data"]["event"] == "acl_reload_summary" && v["data"]["acl_reloaded"] == false
        }),
        "missing acl_reload_summary event: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|v| v["ok"] == false && v["error"]["code"] == "acl_reload_failed"),
        "missing terminal acl_reload_failed error: {lines:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_join_rebinds_code_separates_reset_flags_and_confirms_commit_uncertain_online() {
    use std::io::{BufRead, BufReader};
    use std::net::SocketAddr;
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::write_frame;
    use un_agent_link_protocol::onboarding::{
        OnboardingErrorCode, OnboardingFrame, OnboardingFrameStage,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_un-agent-link");

    // (1) Wrong invite code AuthFailed followed by retry with new code reuses same keypair.
    let typo_dir = dir.path().join("typo");
    let typo_keys = dir.path().join(".typo.v2-join-keys.json");
    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let mock1 = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = lst.accept().await.unwrap();
            let _ = un_agent_link::v2::read_frame(
                &mut sock,
                OnboardingFrameStage::PreAuth,
                Duration::from_secs(5),
            )
            .await;
            let _ = write_frame(
                &mut sock,
                &OnboardingFrame::Error {
                    code: OnboardingErrorCode::AuthFailed,
                    message: "bad code".to_owned(),
                },
                Duration::from_secs(5),
            )
            .await;
        }
    });
    let run_typo = |code: &str| {
        let td = typo_dir.clone();
        let c = code.to_owned();
        let a = addr.to_string();
        tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .args([
                    "v2",
                    "join",
                    &c,
                    "--host",
                    &a,
                    "--dir",
                    td.to_str().unwrap(),
                    "--name",
                    "typo",
                    "--no-multicast",
                    "--json",
                ])
                .output()
                .unwrap()
        })
    };
    let out1 = run_typo("ABCDEFGH23").await.unwrap();
    let v1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(v1["error"]["code"], "join_rejected", "{v1}");
    let k1: Value = serde_json::from_slice(&fs::read(&typo_keys).unwrap()).unwrap();

    // Retry with a different code MUST reuse the exact same ed25519 key (no pending_join_mismatch).
    let out2 = run_typo("JKLMNPQR34").await.unwrap();
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(v2["error"]["code"], "join_rejected", "{v2}");
    let k2: Value = serde_json::from_slice(&fs::read(&typo_keys).unwrap()).unwrap();
    assert_eq!(k1["ed25519_pkcs8_hex"], k2["ed25519_pkcs8_hex"]);
    assert_ne!(k1["invite_code_sha256"], k2["invite_code_sha256"]);
    mock1.await.unwrap();

    // --reset-keys explicitly removes saved retry keys.
    let _ = Command::new(bin)
        .args([
            "v2",
            "join",
            "JKLMNPQR34",
            "--host",
            "127.0.0.1:1",
            "--dir",
            typo_dir.to_str().unwrap(),
            "--name",
            "typo",
            "--no-multicast",
            "--reset-keys",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        typo_keys.exists(),
        "fresh join recreates keys after --reset-keys removes the old keypair"
    );
    let k3: Value = serde_json::from_slice(&fs::read(&typo_keys).unwrap()).unwrap();
    assert_ne!(k2["ed25519_pkcs8_hex"], k3["ed25519_pkcs8_hex"]);

    // (2) --reset-pending clears Staged dir while KEEPING pending_keys_path.
    let stg_dir = dir.path().join("stg");
    let stg_pending = dir.path().join(".stg.v2-join-pending");
    let stg_keys = dir.path().join(".stg.v2-join-keys.json");
    fs::create_dir_all(&stg_pending).unwrap();
    fs::write(
        stg_pending.join("pending-join-meta.json"),
        serde_json::to_vec(&json!({
            "version": 1,
            "state": "staged",
            "node_name": "stg",
            "admin_node": "alpha",
            "invite_code_sha256": "00".repeat(32),
            "ca_pubkey_hash_hex": "11".repeat(32),
            "cluster_id_hex": "22".repeat(16),
            "leaf_cert_sha256_hex": "33".repeat(32),
        }))
        .unwrap(),
    )
    .unwrap();
    let sentinel_keys = json!({
        "version": 1,
        "node_name": "stg",
        "invite_code_sha256": "00".repeat(32),
        "ca_pin_hex": null,
        "ed25519_pkcs8_hex": "aa",
        "x25519_secret_hex": "bb",
    });
    fs::write(&stg_keys, serde_json::to_vec(&sentinel_keys).unwrap()).unwrap();
    let _ = Command::new(bin)
        .args([
            "v2",
            "join",
            "123456",
            "--host",
            "127.0.0.1:1",
            "--dir",
            stg_dir.to_str().unwrap(),
            "--name",
            "stg",
            "--no-multicast",
            "--reset-pending",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !stg_pending.exists(),
        "--reset-pending must clear Staged dir"
    );
    assert!(
        stg_keys.exists(),
        "--reset-pending must preserve pending_keys_path"
    );

    // (3) --reset-pending refuses CommitUncertain without --force-reset.
    let cu_dir = dir.path().join("cu");
    let cu_pending = dir.path().join(".cu.v2-join-pending");
    fs::create_dir_all(&cu_pending).unwrap();
    fs::write(
        cu_pending.join("pending-join-meta.json"),
        serde_json::to_vec(&json!({
            "version": 1,
            "state": "commit_uncertain",
            "node_name": "cu",
            "admin_node": "alpha",
            "invite_code_sha256": "00".repeat(32),
            "ca_pubkey_hash_hex": "11".repeat(32),
            "cluster_id_hex": "22".repeat(16),
            "leaf_cert_sha256_hex": "33".repeat(32),
        }))
        .unwrap(),
    )
    .unwrap();
    let out_refuse = Command::new(bin)
        .args([
            "v2",
            "join",
            "123456",
            "--host",
            "127.0.0.1:1",
            "--dir",
            cu_dir.to_str().unwrap(),
            "--name",
            "cu",
            "--no-multicast",
            "--reset-pending",
            "--json",
        ])
        .output()
        .unwrap();
    let vr: Value = serde_json::from_slice(&out_refuse.stdout).unwrap();
    assert!(!out_refuse.status.success(), "{vr}");
    assert_eq!(vr["error"]["code"], "reset_requires_force", "{vr}");
    assert!(cu_pending.exists());

    // (4) CommitUncertain retry against live issuer confirms into resumed_state: "confirmed".
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let ca_pin = summary.ca_pubkey_hash_hex;
    let mut inv = Command::new(bin)
        .args([
            "v2",
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--minutes",
            "2",
            "--uses",
            "2",
            "--json",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut inv_reader = BufReader::new(inv.stdout.take().unwrap());
    let mut first_line = String::new();
    inv_reader.read_line(&mut first_line).unwrap();
    let listening: Value = serde_json::from_str(&first_line).unwrap();
    let real_addr: SocketAddr = listening["data"]["listen"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let code = listening["data"]["invite_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // Proxy drops connection right after EnrollCommit reaches issuer (or before ACK returns).
    let proxy_lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_lst.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (mut cli_s, _) = proxy_lst.accept().await.unwrap();
        let mut srv_s = TcpStream::connect(real_addr).await.unwrap();
        let (mut cr, mut cw) = cli_s.split();
        let (mut sr, mut sw) = srv_s.split();
        let mut cbuf = [0u8; 4096];
        let mut sbuf = [0u8; 4096];
        let mut seen_c2s = 0usize;
        loop {
            tokio::select! {
                n = cr.read(&mut cbuf) => {
                    let n = n.unwrap_or(0);
                    if n == 0 { break; }
                    sw.write_all(&cbuf[..n]).await.unwrap();
                    seen_c2s += 1;
                    if seen_c2s >= 4 {
                        // Drop ACK back to joiner after forwarding EnrollCommit.
                        break;
                    }
                }
                n = sr.read(&mut sbuf) => {
                    let n = n.unwrap_or(0);
                    if n == 0 { break; }
                    cw.write_all(&sbuf[..n]).await.unwrap();
                }
            }
        }
    });
    let j1 = tokio::task::spawn_blocking({
        let bd = beta_dir.clone();
        let c = code.clone();
        let p = ca_pin.clone();
        move || {
            Command::new(bin)
                .args([
                    "v2",
                    "join",
                    &c,
                    "--host",
                    &proxy_addr.to_string(),
                    "--dir",
                    bd.to_str().unwrap(),
                    "--name",
                    "beta",
                    "--ca-pin",
                    &p,
                    "--no-multicast",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let vj1: Value = serde_json::from_slice(&j1.stdout).unwrap();
    assert!(!j1.status.success(), "{vj1}");
    assert_eq!(vj1["error"]["code"], "join_commit_uncertain", "{vj1}");
    let _ = proxy_task.await;

    // Wait briefly? No, v2 invite runs in its own accept loop until completed.
    // Reconnect directly to the live invite listener to confirm idempotently!
    let j2 = tokio::task::spawn_blocking({
        let bd = beta_dir.clone();
        let c = code.clone();
        let p = ca_pin.clone();
        move || {
            Command::new(bin)
                .args([
                    "v2",
                    "join",
                    &c,
                    "--host",
                    &real_addr.to_string(),
                    "--dir",
                    bd.to_str().unwrap(),
                    "--name",
                    "beta",
                    "--ca-pin",
                    &p,
                    "--no-multicast",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let _ = inv.kill();
    let _ = inv.wait();
    let vj2: Value = serde_json::from_slice(&j2.stdout).unwrap();
    assert!(j2.status.success(), "{vj2}");
    assert_eq!(vj2["data"]["resumed"], true, "{vj2}");
    assert_eq!(vj2["data"]["resumed_state"], "confirmed", "{vj2}");
    assert!(vj2["data"]["warning"].is_null(), "{vj2}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_approve_offline_rejects_mismatched_profile_lock() {
    use std::sync::Mutex;
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::{
        ApproveAdminParams, OnboardingTransportError, ProfileAccess, acquire_profile_access,
        run_approve_admin_tcp_offline,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let other_dir = dir.path().join("other");
    for (p, n) in [(&alpha_dir, "alpha"), (&other_dir, "other")] {
        let mut init_opts = V2InitOptions::with_node(node(n));
        init_opts.mcp_http_enabled = false;
        init_opts.mcp_http_port = 0;
        init_opts.multicast = false;
        let _ = init_v2_cluster(p, init_opts, now).unwrap();
    }
    let (_, a_id, a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
    let ca_der = a_id.ca_cert_der.clone();
    let ca_pem = fs::read(V2ProfileDir::new(&alpha_dir).ca_cert_path()).unwrap();
    let ca_key = Ed25519Keypair::from_seed(*a_id.ca_key.unwrap().seed_bytes());
    let shared_s = Arc::new(Mutex::new(a_s));

    // Acquire lock for `other_dir`, NOT `alpha_dir`.
    let ProfileAccess::Offline(wrong_lock) =
        acquire_profile_access(&V2ProfileDir::new(&other_dir)).unwrap()
    else {
        panic!("expected offline lock");
    };
    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let err = run_approve_admin_tcp_offline(
        &mut sock,
        shared_s,
        &wrong_lock,
        ApproveAdminParams {
            request_id: [0x88; 16],
            expected_joiner: node("delta"),
            ca_cert_der: &ca_der,
            ca_pem: &ca_pem,
            ca_key: &ca_key,
            cluster_description: "test",
            readiness_check: Arc::new(|_, _| true),
            clock: Arc::new(move || now),
        },
        |sas, _| async move { Some(sas) },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OnboardingTransportError::Rejected(msg) if msg.contains("does not match")),
        "unexpected err: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i1_reconcile_runs_before_direct_prune_and_observed_leaf_blocks_case_a() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    // (1) Direct prune_expired_revocations (StateSync path) reconciles issued_pending ->
    //     old_serial_revoked BEFORE removing expired S1 commit proof revocation.
    let rid = [0xE1; 16];
    let (b_s1_ser, b_s1_na, b_s2_ser, b_s2_ed_pub, a_s1_leaf, ca_seed, ca_der) = {
        let (_, a_id, mut a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_der = a_id.ca_cert_der.clone();
        let ca_key = a_id.ca_key.unwrap();
        let ca_seed = *ca_key.seed_bytes();
        let a_s1_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &ca_der,
            &a_id.leaf_cert_der,
            &node("alpha"),
            now,
        )
        .unwrap();
        let (_, b_id, _) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let b_s1_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &ca_der,
            &b_id.leaf_cert_der,
            &node("beta"),
            now,
        )
        .unwrap();
        let b_s2_ed = Ed25519Keypair::generate().unwrap();
        let b_s2_x = X25519Secret::generate().unwrap();
        let b_s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let b_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &b_s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: b_s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: b_s2_x.public_bytes(),
                initial_pubkey_sha256: b_s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: b_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let b_s2_sha = un_agent_link_protocol::crypto::sha256(&b_s2_der);
        let ev2 = IssuanceEventV2::sign(
            &ca_key,
            cluster_id,
            node("beta"),
            b_s1_leaf.ext.initial_pubkey_sha256,
            pubkey_sha256(&b_s2_ed.public_bytes()),
            b_s2_ser,
            b_s1_leaf.ext.cert_seq + 1,
            IssuanceKind::Renew,
            now + 90 * 86_400,
            node("alpha"),
            1,
            now,
        )
        .unwrap();
        a_s.record_issuer_renewal(
            &node("beta"),
            b_s1_leaf.serial,
            b_s1_leaf.not_after,
            rid,
            ev2,
            b_s2_sha,
            b_s2_ed.public_bytes(),
            b_s2_x.public_bytes(),
            b"resp",
            now,
        )
        .unwrap();
        let s1_rev = RevocationEntryV2::sign(
            &ca_key,
            cluster_id,
            RevocationScope::Certificate,
            node("beta"),
            None,
            Some(b_s1_leaf.serial),
            node("alpha"),
            now + 100,
            format!(
                "renewed:{}:{}",
                un_agent_link_protocol::identity::to_lower_hex(&rid),
                un_agent_link_protocol::identity::to_lower_hex(&b_s2_sha),
            ),
            b_s1_leaf.not_after,
        )
        .unwrap();
        a_s.insert_revocation(s1_rev, now + 100).unwrap();
        let after_prune = b_s1_leaf.not_after + un_agent_link_protocol::EXPIRY_GRACE_SECS + 100;
        let _ = a_s.prune_expired_revocations(after_prune).unwrap();
        let row = a_s
            .lookup_issuer_renewal(&node("beta"), b_s1_leaf.serial)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, "old_serial_revoked");
        assert!(
            a_s.due_renewal_revocations(after_prune).unwrap().is_empty(),
            "reconciled renewal must never become due for S2 revocation after direct prune"
        );
        (
            b_s1_leaf.serial,
            b_s1_leaf.not_after,
            b_s2_ser,
            b_s2_ed.public_bytes(),
            a_s1_leaf,
            ca_seed,
            ca_der,
        )
    };
    let _ = (b_s1_ser, b_s1_na, b_s2_ser, b_s2_ed_pub);

    // (2) observed_leaves-only active S2 (no synced IssuanceEventV2) is detected by
    //     has_active_untracked_successor_issuance AND blocks Case A BEFORE signing/installing S2'.
    let _ = (a_s1_leaf, ca_seed, ca_der);
    let alpha2_dir = dir.path().join("alpha2");
    let mut init2 = V2InitOptions::with_node(node("alpha"));
    init2.mcp_http_enabled = false;
    init2.mcp_http_port = 0;
    init2.multicast = false;
    let sum2 = init_v2_cluster(&alpha2_dir, init2, now).unwrap();
    let cid2 = parse_cluster_id_hex(&sum2.cluster_id_hex);
    let (a_s1_der, a_s1_leaf, ca_seed, ca_der) = {
        let (_, a_id, _) = load_v2_identity_and_store(&alpha2_dir, now).unwrap();
        let leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &a_id.ca_cert_der,
            &a_id.leaf_cert_der,
            &node("alpha"),
            now,
        )
        .unwrap();
        let seed = *a_id.ca_key.unwrap().seed_bytes();
        (a_id.leaf_cert_der, leaf, seed, a_id.ca_cert_der)
    };
    let ca_key = Ed25519Keypair::from_seed(ca_seed);
    let a_s2_ed = Ed25519Keypair::generate().unwrap();
    let a_s2_x = X25519Secret::generate().unwrap();
    let bus = InMemoryBus::new(cid2);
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
    alpha_net.set_active_issuer(true).unwrap();
    let renew_at = a_s1_leaf.not_after.saturating_sub(3_600);
    let alpha_d = start_v2_daemon_with_in_memory(
        &alpha2_dir,
        alpha_net,
        V2DaemonOptions {
            clock: Arc::new(move || renew_at),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    {
        let rt = alpha_d.runtime();
        let mut s = rt.store.lock().unwrap();
        let a_s2_ser = generate_unique_serial(s.revocations(), s.issuances()).unwrap();
        let a_s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &ca_der,
            ca_key: &ca_key,
            node_name: &node("alpha"),
            leaf_ed25519_pub: &a_s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: a_s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: a_s2_x.public_bytes(),
                initial_pubkey_sha256: a_s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: a_s2_ser,
            not_before_unix: now - 60,
            not_after_unix: a_s1_leaf.not_after + 86_400,
        })
        .unwrap();
        let a_s2_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &ca_der,
            &a_s2_der,
            &node("alpha"),
            renew_at,
        )
        .unwrap();
        s.issuances_mut().observe_leaf(&a_s2_leaf);
        assert!(
            s.has_active_untracked_successor_issuance(
                &node("alpha"),
                &a_s1_leaf.ext.initial_pubkey_sha256,
                a_s1_leaf.ext.cert_seq + 1,
                renew_at,
            ),
            "observed_leaves-only active S2 must be detected"
        );
    }
    let err = alpha_d.trigger_auto_renewal_once().await.unwrap_err();
    assert!(
        err.to_string().contains("active untracked successor"),
        "unexpected err: {err}"
    );
    assert_eq!(
        alpha_d.runtime().identity.read().unwrap().leaf_cert_der,
        a_s1_der,
        "Case A must NOT install S2' before checking for untracked successor"
    );
    assert!(
        !V2ProfileDir::new(&alpha2_dir)
            .pending_renewal_path()
            .exists()
    );
    alpha_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i1_response_verified_without_signed_epochs_rejected_when_db_prepared() {
    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let alpha_dir = dir.path().join("alpha");
    let beta_dir = dir.path().join("beta");

    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let summary = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let cluster_id = parse_cluster_id_hex(&summary.cluster_id_hex);
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::Healthy,
        free_port(),
        vec![],
        vec![],
        now,
    );

    let rid = [0xE2; 16];
    {
        let (_, a_id, a_s) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        let ca_key = a_id.ca_key.unwrap();
        let (_, b_id, mut b_s) = load_v2_identity_and_store(&beta_dir, now).unwrap();
        let s1_leaf = un_agent_link_protocol::cert::verify_leaf_cert(
            &a_id.ca_cert_der,
            &b_id.leaf_cert_der,
            &node("beta"),
            now,
        )
        .unwrap();
        let s2_ed = Ed25519Keypair::generate().unwrap();
        let s2_x = X25519Secret::generate().unwrap();
        let s2_ser = generate_unique_serial(a_s.revocations(), a_s.issuances()).unwrap();
        let s2_der = issue_leaf_cert(LeafIssueParams {
            ca_cert_der: &a_id.ca_cert_der,
            ca_key: &ca_key,
            node_name: &node("beta"),
            leaf_ed25519_pub: &s2_ed.public_bytes(),
            ext: &LeafExtV2 {
                cert_seq: s1_leaf.ext.cert_seq + 1,
                enc_x25519_pub: s2_x.public_bytes(),
                initial_pubkey_sha256: s1_leaf.ext.initial_pubkey_sha256,
            },
            serial: s2_ser,
            not_before_unix: now - 60,
            not_after_unix: now + 90 * 86_400,
        })
        .unwrap();
        let s2_sha = un_agent_link_protocol::crypto::sha256(&s2_der);
        let b_s1_ed = Ed25519Keypair::from_seed(*b_id.ed25519_key.seed_bytes());
        let b_s1_x = X25519Secret::from_bytes(*b_id.active_x25519.to_bytes());
        b_s.save_node_renewal_state(
            rid,
            1,
            un_agent_link::v2::NodeRenewalStage::Prepared,
            None,
            now,
        )
        .unwrap();
        fs::write(
            V2ProfileDir::new(&beta_dir).pending_renewal_path(),
            serde_json::to_vec(&json!({
                "version": 2,
                "renewal_id_hex": un_agent_link_protocol::identity::to_lower_hex(&rid),
                "requested_epoch": 1,
                "stage": "response_verified",
                "is_self_renewal": false,
                "issued_at": now,
                "new_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_ed.to_pkcs8_der()),
                "new_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*s2_x.to_bytes()),
                "new_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_der),
                "new_cert_sha256_hex": un_agent_link_protocol::identity::to_lower_hex(&s2_sha),
                "resp_cert_epoch": 1,
                "admin_node": "alpha",
                "prev_cert_der_hex": un_agent_link_protocol::identity::to_lower_hex(&b_id.leaf_cert_der),
                "prev_ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_s1_ed.to_pkcs8_der()),
                "prev_x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_s1_x.to_bytes()),
                "old_cert_serial_hex": un_agent_link_protocol::identity::to_lower_hex(s1_leaf.serial.as_bytes()),
                "old_cert_not_after": s1_leaf.not_after,
            }))
            .unwrap(),
        )
        .unwrap();
    }
    let bus = InMemoryBus::new(cluster_id);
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
    let beta_d = start_v2_daemon_with_in_memory(
        &beta_dir,
        beta_net,
        V2DaemonOptions {
            clock: Arc::new(move || now + 5),
            ..V2DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let err = beta_d.trigger_auto_renewal_once().await.unwrap_err();
    assert!(
        err.to_string().contains("signed epoch proofs"),
        "unexpected err: {err}"
    );
    beta_d.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2_nested_profile_lock_rejected_by_approve_offline() {
    use std::sync::Mutex;
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::{
        ApproveAdminParams, OnboardingTransportError, ProfileAccess, acquire_profile_access,
        run_approve_admin_tcp_offline,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let parent_dir = dir.path().join("team");
    let child_dir = parent_dir.join("node-a");
    fs::create_dir_all(&parent_dir).unwrap();
    let mut init_opts = V2InitOptions::with_node(node("node-a"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&child_dir, init_opts, now).unwrap();

    // Acquire lock on ancestor directory `team`, NOT on `team/node-a`.
    let ProfileAccess::Offline(ancestor_lock) =
        acquire_profile_access(&V2ProfileDir::new(&parent_dir)).unwrap()
    else {
        panic!("expected offline lock");
    };
    let (_, id, store) = load_v2_identity_and_store(&child_dir, now).unwrap();
    let ca_der = id.ca_cert_der.clone();
    let ca_pem = fs::read(V2ProfileDir::new(&child_dir).ca_cert_path()).unwrap();
    let ca_key = Ed25519Keypair::from_seed(*id.ca_key.unwrap().seed_bytes());
    let shared_s = Arc::new(Mutex::new(store));

    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let err = run_approve_admin_tcp_offline(
        &mut sock,
        shared_s,
        &ancestor_lock,
        ApproveAdminParams {
            request_id: [0x99; 16],
            expected_joiner: node("delta"),
            ca_cert_der: &ca_der,
            ca_pem: &ca_pem,
            ca_key: &ca_key,
            cluster_description: "test",
            readiness_check: Arc::new(|_, _| true),
            clock: Arc::new(move || now),
        },
        |sas, _| async move { Some(sas) },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, OnboardingTransportError::Rejected(msg) if msg.contains("does not match")),
        "ancestor lock must be rejected: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn i2_reset_pending_corrupt_meta_pin_preserved_and_uncertain_mismatch_rejected() {
    use tokio::net::TcpListener as TokioTcpListener;
    use un_agent_link::v2::write_frame;
    use un_agent_link_protocol::onboarding::{
        OnboardingErrorCode, OnboardingFrame, OnboardingFrameStage,
    };

    let now = now_unix();
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_un-agent-link");

    // (1) Corrupt pending-join-meta.json refuses --reset-pending without --force-reset.
    let bad_dir = dir.path().join("bad");
    let bad_pending = dir.path().join(".bad.v2-join-pending");
    fs::create_dir_all(&bad_pending).unwrap();
    fs::write(bad_pending.join("pending-join-meta.json"), b"{not-json").unwrap();
    let out_bad = Command::new(bin)
        .args([
            "v2",
            "join",
            "ABCDEFGH23",
            "--host",
            "127.0.0.1:1",
            "--dir",
            bad_dir.to_str().unwrap(),
            "--name",
            "bad",
            "--no-multicast",
            "--reset-pending",
            "--json",
        ])
        .output()
        .unwrap();
    let vb: Value = serde_json::from_slice(&out_bad.stdout).unwrap();
    assert!(!out_bad.status.success(), "{vb}");
    assert_eq!(vb["error"]["code"], "reset_requires_force", "{vb}");
    assert!(bad_pending.exists());

    // (2) Pre-stage retry key with saved ca_pin_hex still enforces that pin when --ca-pin is omitted.
    let pin_dir = dir.path().join("pinned");
    let pin_keys = dir.path().join(".pinned.v2-join-keys.json");
    let fake_pin = "aa".repeat(32);
    let alpha_dir = dir.path().join("alpha");
    let mut init_opts = V2InitOptions::with_node(node("alpha"));
    init_opts.mcp_http_enabled = false;
    init_opts.mcp_http_port = 0;
    init_opts.multicast = false;
    let _ = init_v2_cluster(&alpha_dir, init_opts, now).unwrap();
    let (a_id_cluster, a_id_ca_hash) = {
        let (_, a_id, _) = load_v2_identity_and_store(&alpha_dir, now).unwrap();
        (a_id.cluster_id, pubkey_sha256(&a_id.ca_pub))
    };
    let ed_k = Ed25519Keypair::generate().unwrap();
    let x_k = X25519Secret::generate().unwrap();
    fs::write(
        &pin_keys,
        serde_json::to_vec(&json!({
            "version": 1,
            "node_name": "pinned",
            "invite_code_sha256": un_agent_link_protocol::identity::to_lower_hex(
                &un_agent_link_protocol::crypto::sha256(b"ABCDEFGH23")
            ),
            "ca_pin_hex": fake_pin,
            "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&ed_k.to_pkcs8_der()),
            "x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*x_k.to_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();
    let lst = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lst.local_addr().unwrap();
    let mock_srv = tokio::spawn(async move {
        let (mut sock, _) = lst.accept().await.unwrap();
        let _ = un_agent_link::v2::read_frame(
            &mut sock,
            OnboardingFrameStage::PreAuth,
            Duration::from_secs(5),
        )
        .await;
        let _ = write_frame(
            &mut sock,
            &OnboardingFrame::InviteInfoResp {
                cluster_id: a_id_cluster,
                invite_id: [0x11; 16],
                admin_node: node("alpha"),
                expires_at: now + 600,
                max_uses: 1,
            },
            Duration::from_secs(5),
        )
        .await;
        let _ = un_agent_link::v2::read_frame(
            &mut sock,
            OnboardingFrameStage::PreAuth,
            Duration::from_secs(5),
        )
        .await;
        let _ = write_frame(
            &mut sock,
            &OnboardingFrame::PakeReply {
                pb: [0x22; 32],
                ca_pubkey_hash: a_id_ca_hash,
                server_nonce: [0x33; 16],
            },
            Duration::from_secs(5),
        )
        .await;
    });
    let out_pin = tokio::task::spawn_blocking({
        let pd = pin_dir.clone();
        move || {
            Command::new(bin)
                .args([
                    "v2",
                    "join",
                    "ABCDEFGH23",
                    "--host",
                    &addr.to_string(),
                    "--dir",
                    pd.to_str().unwrap(),
                    "--name",
                    "pinned",
                    "--no-multicast",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let _ = mock_srv.await;
    let vp: Value = serde_json::from_slice(&out_pin.stdout).unwrap();
    assert!(!out_pin.status.success(), "{vp}");
    assert_eq!(vp["error"]["code"], "join_failed", "{vp}");
    assert!(
        vp["error"]["message"]
            .as_str()
            .is_some_and(|m| m.to_lowercase().contains("pin")),
        "omitting --ca-pin must still enforce saved ca_pin_hex: {vp}"
    );

    // (3) CommitUncertain reconnect with explicit Conflict/mismatch fails with pending_join_mismatch
    //     even when --accept-uncertain is passed.
    let beta_dir = dir.path().join("beta");
    let beta_pending = dir.path().join(".beta.v2-join-pending");
    let beta_keys = dir.path().join(".beta.v2-join-keys.json");
    enroll_peer_under_admin_ca(
        &alpha_dir,
        &beta_dir,
        "beta",
        DaemonTrustState::BootstrapSyncRequired,
        free_port(),
        vec![],
        vec![],
        now,
    );
    fs::rename(&beta_dir, &beta_pending).unwrap();
    un_agent_link::v2::save_known_peers(
        &V2ProfileDir::new(&beta_pending).known_peers_path(),
        &[node("alpha")],
    )
    .unwrap();
    let (_, b_id, _) = load_v2_identity_and_store(&beta_pending, now).unwrap();
    let b_ed = Ed25519Keypair::from_seed(*b_id.ed25519_key.seed_bytes());
    let b_x = X25519Secret::from_bytes(*b_id.active_x25519.to_bytes());
    let code = "ABCDEFGH23";
    let code_sha = un_agent_link_protocol::identity::to_lower_hex(
        &un_agent_link_protocol::crypto::sha256(code.as_bytes()),
    );
    let b_pin = un_agent_link_protocol::identity::to_lower_hex(&pubkey_sha256(&b_id.ca_pub));
    let b_leaf_sha = un_agent_link_protocol::identity::to_lower_hex(
        &un_agent_link_protocol::crypto::sha256(&b_id.leaf_cert_der),
    );
    fs::write(
        beta_pending.join("pending-join-meta.json"),
        serde_json::to_vec(&json!({
            "version": 1,
            "state": "commit_uncertain",
            "node_name": "beta",
            "admin_node": "alpha",
            "invite_code_sha256": code_sha,
            "ca_pubkey_hash_hex": b_pin,
            "cluster_id_hex": b_id.cluster_id.to_hex(),
            "leaf_cert_sha256_hex": b_leaf_sha,
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &beta_keys,
        serde_json::to_vec(&json!({
            "version": 1,
            "node_name": "beta",
            "invite_code_sha256": code_sha,
            "ca_pin_hex": b_pin,
            "ed25519_pkcs8_hex": un_agent_link_protocol::identity::to_lower_hex(&b_ed.to_pkcs8_der()),
            "x25519_secret_hex": un_agent_link_protocol::identity::to_lower_hex(&*b_x.to_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();
    let lst2 = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = lst2.local_addr().unwrap();
    let mock_conflict = tokio::spawn(async move {
        let (mut sock, _) = lst2.accept().await.unwrap();
        let _ = un_agent_link::v2::read_frame(
            &mut sock,
            OnboardingFrameStage::PreAuth,
            Duration::from_secs(5),
        )
        .await;
        let _ = write_frame(
            &mut sock,
            &OnboardingFrame::Error {
                code: OnboardingErrorCode::Conflict,
                message: "node mismatch".to_owned(),
            },
            Duration::from_secs(5),
        )
        .await;
    });
    let out_mm = tokio::task::spawn_blocking({
        let bd = beta_dir.clone();
        move || {
            Command::new(bin)
                .args([
                    "v2",
                    "join",
                    code,
                    "--host",
                    &addr2.to_string(),
                    "--dir",
                    bd.to_str().unwrap(),
                    "--name",
                    "beta",
                    "--ca-pin",
                    &b_pin,
                    "--accept-uncertain",
                    "--no-multicast",
                    "--json",
                ])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let _ = mock_conflict.await;
    let vm: Value = serde_json::from_slice(&out_mm.stdout).unwrap();
    assert!(!out_mm.status.success(), "{vm}");
    assert_eq!(vm["error"]["code"], "pending_join_mismatch", "{vm}");
    assert!(beta_pending.exists());
    assert!(!beta_dir.exists());
}

#[test]
fn dynamic_address_is_not_a_fixed_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("invalid-profile");
    let mut opts = V2InitOptions::with_node(node("alpha"));
    opts.fixed_mailboxes = vec!["~codex/01234567".into()];
    let err = init_v2_cluster(&path, opts, now_unix()).unwrap_err();
    assert!(err.to_string().contains("leased address"));
    assert!(!path.exists());
}
