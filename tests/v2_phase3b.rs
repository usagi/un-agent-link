//! Phase 3B integration tests: loopback Streamable HTTP MCP security pipeline,
//! port-squatting emergency token revocation, Normal/Emergency token rotation
//! with live SSE termination, session/slot multiplexing, durable `retry_key`,
//! `saved-sessions.json` v2 metadata hygiene, bounded artifact tools, and
//! client configuration dialects (`mcp diff|apply|remove`).

use serde_json::{Value, json};
use std::fs;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use un_agent_link::v2::{
    ChangeKind, ClientDialect, DialectError, EditOp, EditOptions, MAX_HTTP_BODY_BYTES,
    MAX_HTTP_HEADER_BYTES, McpHttpConfig, McpHttpError, McpHttpServer, SavedSessionsStore,
    TokenStatus, TokenStore, TransportSpec, V2Store, edit_client_config,
};
use un_agent_link_protocol::crypto::Ed25519Keypair;
use un_agent_link_protocol::identity::{ClusterId, NodeName};
use un_agent_link_protocol::state::DaemonTrustState;
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;

fn cluster_id() -> ClusterId {
    ClusterId([0x77; 16])
}

fn node(name: &str) -> NodeName {
    NodeName::parse(name).unwrap()
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("response body is JSON")
    }
}

async fn send_raw(port: u16, raw: &[u8]) -> HttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = stream.write_all(raw).await;
    let _ = stream.flush().await;
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                break;
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    HttpResp {
        status,
        headers,
        body: body.to_owned(),
    }
}

async fn send_post(
    port: u16,
    path: &str,
    token: &str,
    session_id: Option<&str>,
    body: &Value,
) -> HttpResp {
    let payload = serde_json::to_string(body).unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(sid) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    send_raw(port, req.as_bytes()).await
}

async fn init_session(port: u16, path: &str, token: &str) -> String {
    let resp = send_post(
        port,
        path,
        token,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
    )
    .await;
    assert_eq!(resp.status, 200, "init failed: {}", resp.body);
    let sid = resp.header("mcp-session-id").unwrap().to_owned();
    let notif = send_post(
        port,
        path,
        token,
        Some(&sid),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;
    assert_eq!(notif.status, 202);
    sid
}

async fn call_tool(
    port: u16,
    path: &str,
    token: &str,
    sid: &str,
    name: &str,
    args: Value,
) -> (u16, Value) {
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
    let body = resp.json();
    (resp.status, body["result"].clone())
}

fn setup_server(
    dir: &tempfile::TempDir,
    sse_enabled: bool,
) -> (
    un_agent_link::v2::McpHttpHandle,
    Arc<AtomicU64>,
    Zeroizing<String>,
    Zeroizing<String>,
) {
    let ca = Ed25519Keypair::generate().unwrap();
    let mut store = V2Store::open(
        dir.path().join("ual-v2.sqlite3"),
        dir.path().join("trust-floor.json"),
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    store.mark_initialized().unwrap();

    let mut tokens = TokenStore::open(dir.path().join("mcp-tokens.json")).unwrap();
    let (_, tok_claude) = tokens.issue_token("default", "claude", 47890, NOW).unwrap();
    let (_, tok_codex) = tokens.issue_token("default", "codex", 47890, NOW).unwrap();
    let saved = SavedSessionsStore::open(dir.path().join("saved-sessions.json")).unwrap();

    let clock_val = Arc::new(AtomicU64::new(NOW));
    let clock_ref = clock_val.clone();
    let mut cfg = McpHttpConfig::loopback_default("default", dir.path().join("artifacts"));
    cfg.sse_enabled = sse_enabled;
    let export_dir = dir.path().join("exports");
    fs::create_dir_all(&export_dir).unwrap();
    cfg.allowed_export_dir = Some(export_dir);

    let handle = McpHttpServer::bind_ephemeral_for_test(
        cfg,
        store,
        tokens,
        saved,
        Arc::new(move || clock_ref.load(Ordering::Relaxed)),
    )
    .unwrap();
    (handle, clock_val, tok_claude, tok_codex)
}

#[tokio::test]
async fn security_pipeline_and_http_status_contract() {
    let dir = tempfile::tempdir().unwrap();
    let (mut handle, _, tok_claude, tok_codex) = setup_server(&dir, true);
    let port = handle.local_addr().port();

    // 1. Oversized headers (> 16 KiB) -> 431.
    let big_hdr = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(MAX_HTTP_HEADER_BYTES + 32)
    );
    assert_eq!(send_raw(port, big_hdr.as_bytes()).await.status, 431);

    // 2. Oversized body Content-Length (> 64 KiB) -> 413.
    let big_cl = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n",
        MAX_HTTP_BODY_BYTES + 1
    );
    assert_eq!(send_raw(port, big_cl.as_bytes()).await.status, 413);

    // 3. Duplicate Host / wrong Host / portless Host -> 403.
    for bad_host in [
        format!("Host: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n"),
        "Host: evil.example:47890\r\n".to_owned(),
        "Host: 127.0.0.1\r\n".to_owned(),
    ] {
        let req = format!(
            "POST /mcp HTTP/1.1\r\n{bad_host}X-Forwarded-Host: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
            tok_claude.as_str()
        );
        let r = send_raw(port, req.as_bytes()).await;
        assert_eq!(r.status, 403);
        assert!(r.header("access-control-allow-origin").is_none());
    }

    // 4. ANY Origin header (including `null` and loopback self-origin) -> 403 with NO ACAO.
    for origin in ["null", &format!("http://127.0.0.1:{port}")] {
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
            tok_claude.as_str()
        );
        let r = send_raw(port, req.as_bytes()).await;
        assert_eq!(r.status, 403);
        assert!(r.header("access-control-allow-origin").is_none());
    }

    // 5. Missing/invalid Bearer token -> uniform 401.
    let no_auth =
        format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n");
    let bad_auth = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer wrong\r\nContent-Length: 0\r\n\r\n"
    );
    let r1 = send_raw(port, no_auth.as_bytes()).await;
    let r2 = send_raw(port, bad_auth.as_bytes()).await;
    assert_eq!(r1.status, 401);
    assert_eq!(r2.status, 401);
    assert_eq!(r1.body, r2.body);

    // 6. Cross-agent path mismatch (/mcp/codex with claude token) -> 403.
    let cross = send_post(
        port,
        "/mcp/codex",
        tok_claude.as_str(),
        None,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    )
    .await;
    assert_eq!(cross.status, 403);

    // 7. Missing Mcp-Session-Id on non-initialize POST/GET/DELETE -> 400.
    let no_sid_post = send_post(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        None,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(no_sid_post.status, 400);
    let no_sid_del = format!(
        "DELETE /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
        tok_claude.as_str()
    );
    assert_eq!(send_raw(port, no_sid_del.as_bytes()).await.status, 400);

    // 8. Unsupported method -> 405.
    let put_req = format!(
        "PUT /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n",
        tok_claude.as_str()
    );
    assert_eq!(send_raw(port, put_req.as_bytes()).await.status, 405);

    // 9. Cross-agent Mcp-Session-Id -> 404.
    let sid_claude = init_session(port, "/mcp/claude", tok_claude.as_str()).await;
    let stolen = send_post(
        port,
        "/mcp/codex",
        tok_codex.as_str(),
        Some(&sid_claude),
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(stolen.status, 404);

    // 10. Non-loopback bind rejected.
    let ca = Ed25519Keypair::generate().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let s2 = V2Store::open(
        d2.path().join("s.sqlite3"),
        d2.path().join("f.json"),
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    let t2 = TokenStore::open(d2.path().join("t.json")).unwrap();
    let ss2 = SavedSessionsStore::open(d2.path().join("ss.json")).unwrap();
    let mut bad_cfg = McpHttpConfig::loopback_default("default", d2.path().join("a"));
    bad_cfg.bind = "0.0.0.0".parse().unwrap();
    let err = match McpHttpServer::bind_owned(bad_cfg, s2, t2, ss2, Arc::new(|| NOW)) {
        Ok(_) => panic!("non-loopback bind must be rejected"),
        Err(e) => e,
    };
    assert!(matches!(err, McpHttpError::NonLoopbackBind));

    handle.shutdown();
}

#[tokio::test]
async fn sse_disabled_returns_405() {
    let dir = tempfile::tempdir().unwrap();
    let (mut handle, _, tok_claude, _) = setup_server(&dir, false);
    let port = handle.local_addr().port();
    let sid = init_session(port, "/mcp/claude", tok_claude.as_str()).await;
    let req = format!(
        "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid}\r\n\r\n",
        tok_claude.as_str()
    );
    assert_eq!(send_raw(port, req.as_bytes()).await.status, 405);
    handle.shutdown();
}

#[tokio::test]
async fn port_squatting_refuses_startup_and_revokes_bound_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    // Occupy a real loopback port.
    let squatter = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = squatter.local_addr().unwrap().port();

    let token_path = dir.path().join("mcp-tokens.json");
    let mut tokens = TokenStore::open(&token_path).unwrap();
    let (auth, _) = tokens
        .issue_token("default", "claude", occupied_port, NOW)
        .unwrap();
    assert_eq!(tokens.records()[0].status, TokenStatus::Active);

    let store = V2Store::open(
        dir.path().join("ual-v2.sqlite3"),
        dir.path().join("trust-floor.json"),
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    let saved = SavedSessionsStore::open(dir.path().join("saved-sessions.json")).unwrap();
    let mut cfg = McpHttpConfig::loopback_default("default", dir.path().join("artifacts"));
    cfg.port = occupied_port;

    let err = match McpHttpServer::bind_owned(cfg, store, tokens, saved, Arc::new(|| NOW)) {
        Ok(_) => panic!("must refuse startup when port occupied"),
        Err(e) => e,
    };
    assert!(matches!(
        err,
        McpHttpError::PortOccupiedTokensRevoked {
            port,
            revoked_count: 1
        } if port == occupied_port
    ));

    // Persisted store must now show token Revoked.
    let reloaded = TokenStore::open(&token_path).unwrap();
    let rec = reloaded
        .records()
        .iter()
        .find(|t| t.token_id == auth.token_id)
        .unwrap();
    assert_eq!(rec.status, TokenStatus::Revoked);
}

#[tokio::test]
async fn normal_and_emergency_token_rotation_terminate_live_sse() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let mut store = V2Store::open(
        dir.path().join("ual-v2.sqlite3"),
        dir.path().join("trust-floor.json"),
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    store.mark_initialized().unwrap();
    let token_path = dir.path().join("mcp-tokens.json");
    let mut tokens = TokenStore::open(&token_path).unwrap();
    let (old_auth, old_secret) = tokens.issue_token("default", "claude", 47890, NOW).unwrap();
    let (new_auth, new_secret) = tokens
        .prepare_rotation("default", "claude", 47890, 60, NOW)
        .unwrap();

    // Prepared token is NOT accepted yet.
    assert!(
        tokens
            .authenticate(new_secret.as_str(), NOW)
            .unwrap()
            .0
            .is_none()
    );
    tokens
        .activate_dual_accepted("default", "claude", NOW)
        .unwrap();
    // After DualAccepted, both tokens authenticate.
    assert!(
        tokens
            .authenticate(old_secret.as_str(), NOW)
            .unwrap()
            .0
            .is_some()
    );
    assert!(
        tokens
            .authenticate(new_secret.as_str(), NOW)
            .unwrap()
            .0
            .is_some()
    );

    let saved = SavedSessionsStore::open(dir.path().join("saved-sessions.json")).unwrap();
    let clock = Arc::new(AtomicU64::new(NOW));
    let clock_ref = clock.clone();
    let cfg = McpHttpConfig::loopback_default("default", dir.path().join("artifacts"));
    let mut handle = McpHttpServer::bind_ephemeral_for_test(
        cfg,
        store,
        tokens,
        saved,
        Arc::new(move || clock_ref.load(Ordering::Relaxed)),
    )
    .unwrap();
    let port = handle.local_addr().port();

    // Old token opens session and attaches SSE GET stream.
    let old_sid = init_session(port, "/mcp/claude", old_secret.as_str()).await;
    let mut sse = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sse_req = format!(
        "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {old_sid}\r\n\r\n",
        old_secret.as_str()
    );
    sse.write_all(sse_req.as_bytes()).await.unwrap();
    let mut initial = [0u8; 256];
    let n = sse.read(&mut initial).await.unwrap();
    assert!(String::from_utf8_lossy(&initial[..n]).contains("200 OK"));

    // Presenting new token with OLD Mcp-Session-Id MUST return 404 (no silent credential swap).
    let hijack = send_post(
        port,
        "/mcp/claude",
        new_secret.as_str(),
        Some(&old_sid),
        &json!({"jsonrpc":"2.0","id":9,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(hijack.status, 404);

    // New token opens its own session (triggers NewSessionConfirmed).
    let new_sid = init_session(port, "/mcp/claude", new_secret.as_str()).await;

    // Advance past grace deadline (NOW + 60): old token retires & SSE stream MUST close promptly!
    clock.store(NOW + 61, Ordering::Relaxed);
    let retired = handle.retire_completed_or_expired().unwrap();
    assert_eq!(retired, vec![old_auth.token_id]);

    let mut rest = Vec::new();
    let eof = tokio::time::timeout(Duration::from_secs(2), sse.read_to_end(&mut rest))
        .await
        .expect("old SSE stream must close on retirement")
        .unwrap();
    assert_eq!(eof, 0);

    // Old token now returns 401; new token session stays alive.
    let old_after = send_post(
        port,
        "/mcp/claude",
        old_secret.as_str(),
        Some(&old_sid),
        &json!({"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(old_after.status, 401);

    let (status, _) = call_tool(
        port,
        "/mcp/claude",
        new_secret.as_str(),
        &new_sid,
        "participants",
        json!({}),
    )
    .await;
    assert_eq!(status, 200);

    // Emergency revoke new token -> immediate 401.
    handle.emergency_revoke_token(&new_auth.token_id).unwrap();
    let revoked_after = send_post(
        port,
        "/mcp/claude",
        new_secret.as_str(),
        Some(&new_sid),
        &json!({"jsonrpc":"2.0","id":11,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(revoked_after.status, 401);

    handle.shutdown();
}

#[tokio::test]
async fn slot_multiplexing_retry_key_saved_sessions_and_bounded_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let (mut handle, _, tok_claude, _) = setup_server(&dir, true);
    let port = handle.local_addr().port();

    let sid = init_session(port, "/mcp/claude", tok_claude.as_str()).await;

    // Closing an SSE GET connection leaves logical session active.
    {
        let mut sse = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid}\r\n\r\n",
            tok_claude.as_str()
        );
        sse.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 256];
        let _ = sse.read(&mut buf).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Announce default slot + allocate a second slot in the same MCP session.
    let (_, ann1) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid,
        "announce",
        json!({ "banner": "slot-one", "thread_id": "t-1" }),
    )
    .await;
    assert_eq!(ann1["isError"], false);
    let slot1 = ann1["structuredContent"]["slot_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, ann2) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid,
        "announce",
        json!({ "banner": "slot-two", "thread_id": "t-2", "new_session": true }),
    )
    .await;
    assert_eq!(ann2["isError"], false);
    let slot2 = ann2["structuredContent"]["slot_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(slot1, slot2);

    // saved-sessions.json MUST NOT contain HTTP session ID or active mailbox leases.
    let saved_raw = fs::read_to_string(dir.path().join("saved-sessions.json")).unwrap();
    assert!(!saved_raw.contains(&sid));
    assert!(!saved_raw.contains("~claude/"));
    assert!(saved_raw.contains("slot-one"));
    assert!(saved_raw.contains("slot-two"));

    // Ask with retry_key, DELETE session, re-initialize, retry ask -> returns original request_id.
    let (_, ask1) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid,
        "ask",
        json!({
            "as_session": slot2,
            "target_node": "beta",
            "to_mailbox": "codex",
            "body": "hello world",
            "retry_key": "mcp-rk-1"
        }),
    )
    .await;
    assert_eq!(ask1["isError"], false);
    let req_id = ask1["structuredContent"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // DELETE session.
    let del = format!(
        "DELETE /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid}\r\nContent-Length: 0\r\n\r\n",
        tok_claude.as_str()
    );
    assert_eq!(send_raw(port, del.as_bytes()).await.status, 200);

    // Old session ID now returns 404.
    let after_del = send_post(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        Some(&sid),
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(after_del.status, 404);

    // Re-initialize and replay same retry_key.
    let sid2 = init_session(port, "/mcp/claude", tok_claude.as_str()).await;
    let (_, ask2) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "ask",
        json!({
            "target_node": "beta",
            "to_mailbox": "codex",
            "body": "hello world",
            "retry_key": "mcp-rk-1"
        }),
    )
    .await;
    assert_eq!(ask2["isError"], false);
    assert_eq!(ask2["structuredContent"]["replayed"], true);
    assert_eq!(ask2["structuredContent"]["request_id"], req_id);

    // Conflicting retry_key returns HTTP 200 with tool-level isError: true.
    let (http_status, ask_conflict) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "ask",
        json!({
            "target_node": "beta",
            "to_mailbox": "codex",
            "body": "mutated",
            "retry_key": "mcp-rk-1"
        }),
    )
    .await;
    assert_eq!(http_status, 200);
    assert_eq!(ask_conflict["isError"], true);

    // result compact=true omits body echo-back.
    let (_, compact) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "result",
        json!({ "request_id": req_id, "compact": true }),
    )
    .await;
    assert!(compact["structuredContent"].get("body").is_none());
    assert_eq!(compact["structuredContent"]["trust"], "untrusted_peer");

    // artifact_send, artifact_list (metadata only), artifact_get (bounded slice + export).
    let (_, send_res) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "artifact_send",
        json!({
            "request_id": req_id,
            "safe_filename": "note.txt",
            "content_utf8": "artifact payload bytes"
        }),
    )
    .await;
    assert_eq!(send_res["isError"], false);

    let (_, list_res) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "artifact_list",
        json!({ "request_id": req_id }),
    )
    .await;
    let listed = list_res["structuredContent"]["artifacts"]
        .as_array()
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].get("content").is_none());
    assert_eq!(listed[0]["safe_filename"], "note.txt");

    // Slice over 64 KiB cap rejected with tool error.
    let (_, over_cap) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "artifact_get",
        json!({ "request_id": req_id, "safe_filename": "note.txt", "max_bytes": 65537 }),
    )
    .await;
    assert_eq!(over_cap["isError"], true);

    // Bounded slice works.
    let (_, slice_res) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "artifact_get",
        json!({ "request_id": req_id, "safe_filename": "note.txt", "offset": 0, "max_bytes": 8 }),
    )
    .await;
    assert_eq!(slice_res["isError"], false);
    assert_eq!(slice_res["structuredContent"]["returned_bytes"], 8);
    assert_eq!(slice_res["structuredContent"]["eof"], false);

    // Path traversal export rejected; safe export succeeds into allowed_export_dir.
    let (_, bad_exp) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "artifact_get",
        json!({ "request_id": req_id, "safe_filename": "note.txt", "export_filename": "../evil.txt" }),
    )
    .await;
    assert_eq!(bad_exp["isError"], true);

    let (_, ok_exp) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "artifact_get",
        json!({ "request_id": req_id, "safe_filename": "note.txt", "export_filename": "exported.txt" }),
    )
    .await;
    assert_eq!(ok_exp["isError"], false);
    assert_eq!(
        fs::read_to_string(dir.path().join("exports/exported.txt")).unwrap(),
        "artifact payload bytes"
    );

    handle.shutdown();
}

#[test]
fn client_dialects_masking_idempotency_switching_and_git_guard() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = TokenStore::open(dir.path().join("mcp-tokens.json")).unwrap();
    let (_, claude_tok) = store.issue_token("default", "claude", 47890, NOW).unwrap();
    let (_, ag_tok) = store
        .issue_token("default", "antigravity", 47890, NOW)
        .unwrap();

    // 1. Claude Code HTTP dialect + masked diff + digest idempotency + big integer preserved.
    let claude_file = dir.path().join("claude.json");
    let big_int = "999999999999999999999999999999";
    fs::write(&claude_file, format!(r#"{{"keep":{big_int}}}"#)).unwrap();
    let claude_spec = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/claude".to_owned(),
        bearer_token: Some(claude_tok.clone()),
        bearer_token_env_var: None,
    };
    let opts = EditOptions {
        profile: "default",
        agent: "claude",
        allow_plaintext_in_git: false,
        token_store: Some(&store),
    };
    let diff = edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Diff,
        &claude_file,
        &claude_spec,
        &opts,
    )
    .unwrap();
    assert_eq!(diff.change, ChangeKind::Added);
    let snippet = diff.masked_snippet.unwrap();
    assert!(snippet.contains("Bearer <redacted>"));
    assert!(!snippet.contains(claude_tok.as_str()));

    let applied = edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Apply,
        &claude_file,
        &claude_spec,
        &opts,
    )
    .unwrap();
    assert_eq!(applied.change, ChangeKind::Added);
    let content = fs::read_to_string(&claude_file).unwrap();
    assert!(content.contains(big_int));
    let parsed: Value = serde_json::from_str(&content).unwrap();
    assert_eq!(parsed["mcpServers"]["un-agent-link"]["type"], "http");

    // Idempotent apply checking active digest only (no plaintext token supplied).
    let digest_only_spec = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/claude".to_owned(),
        bearer_token: None,
        bearer_token_env_var: None,
    };
    let idemp = edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Diff,
        &claude_file,
        &digest_only_spec,
        &opts,
    )
    .unwrap();
    assert_eq!(idemp.change, ChangeKind::None);

    // Switching HTTP -> stdio removes obsolete keys (`type`, `url`, `headers`).
    let stdio_spec = TransportSpec::Stdio {
        command: "un-agent-link".to_owned(),
        args: vec!["mcp".to_owned()],
    };
    let switched = edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Apply,
        &claude_file,
        &stdio_spec,
        &opts,
    )
    .unwrap();
    assert_eq!(switched.change, ChangeKind::Updated);
    let parsed_stdio: Value =
        serde_json::from_str(&fs::read_to_string(&claude_file).unwrap()).unwrap();
    let entry = parsed_stdio["mcpServers"]["un-agent-link"]
        .as_object()
        .unwrap();
    assert!(entry.contains_key("command") && entry.contains_key("args"));
    assert!(
        !entry.contains_key("url") && !entry.contains_key("headers") && !entry.contains_key("type")
    );

    // Duplicate JSON keys rejected.
    let dup_file = dir.path().join("dup.json");
    fs::write(&dup_file, r#"{"mcpServers":{},"mcpServers":{}}"#).unwrap();
    assert!(
        edit_client_config(
            ClientDialect::Cursor,
            EditOp::Diff,
            &dup_file,
            &stdio_spec,
            &opts
        )
        .is_err()
    );

    // 2. Antigravity uses `serverUrl`.
    let ag_file = dir.path().join("mcp_config.json");
    let ag_spec = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/antigravity".to_owned(),
        bearer_token: Some(ag_tok),
        bearer_token_env_var: None,
    };
    let ag_opts = EditOptions {
        profile: "default",
        agent: "antigravity",
        allow_plaintext_in_git: false,
        token_store: Some(&store),
    };
    edit_client_config(
        ClientDialect::Antigravity,
        EditOp::Apply,
        &ag_file,
        &ag_spec,
        &ag_opts,
    )
    .unwrap();
    let ag_json: Value = serde_json::from_str(&fs::read_to_string(&ag_file).unwrap()).unwrap();
    assert_eq!(
        ag_json["mcpServers"]["un-agent-link"]["serverUrl"],
        "http://127.0.0.1:47890/mcp/antigravity"
    );
    assert!(ag_json["mcpServers"]["un-agent-link"].get("url").is_none());

    // 3. Codex TOML preserves `enabled` & unrelated tables; Git repo guard blocks plaintext but allows env var.
    let repo = dir.path().join("git-repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    let codex_file = repo.join("config.toml");
    fs::write(
        &codex_file,
        "[mcp_servers.un-agent-link]\ncommand = \"old\"\nargs = [\"mcp\"]\nenabled = true\n\n[mcp_servers.other]\ncommand = \"keep\"\n",
    )
    .unwrap();
    let codex_plain = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/codex".to_owned(),
        bearer_token: Some(Zeroizing::new("secret".to_owned())),
        bearer_token_env_var: None,
    };
    let codex_opts = EditOptions {
        profile: "default",
        agent: "codex",
        allow_plaintext_in_git: false,
        token_store: Some(&store),
    };
    assert!(matches!(
        edit_client_config(
            ClientDialect::Codex,
            EditOp::Apply,
            &codex_file,
            &codex_plain,
            &codex_opts
        ),
        Err(DialectError::PlaintextTokenInGitRepo)
    ));

    let codex_env = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/codex".to_owned(),
        bearer_token: None,
        bearer_token_env_var: Some("UAL_CODEX_MCP_TOKEN".to_owned()),
    };
    let res = edit_client_config(
        ClientDialect::Codex,
        EditOp::Apply,
        &codex_file,
        &codex_env,
        &codex_opts,
    )
    .unwrap();
    assert_eq!(res.change, ChangeKind::Updated);
    let toml_text = fs::read_to_string(&codex_file).unwrap();
    assert!(toml_text.contains("bearer_token_env_var = \"UAL_CODEX_MCP_TOKEN\""));
    assert!(toml_text.contains("enabled = true"));
    assert!(!toml_text.contains("command = \"old\""));
    assert!(toml_text.contains("[mcp_servers.other]"));
}
