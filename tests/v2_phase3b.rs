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
            revoked_count: 1,
            persisted: true,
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

    let (_,unsupported)=call_tool(port,"/mcp/claude",tok_claude.as_str(),&sid,"ask",
        json!({"as_session":slot2,"target_node":"beta","to_mailbox":"codex","body":"hello world","retry_key":"mcp-rk-1"})).await;
    assert_eq!(unsupported["isError"], true);
    assert!(unsupported.to_string().contains("durable requests"));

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
            "ttl_secs": 1800,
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

    // Re-initialize and replay same retry_key (scoped to profile/agent).
    let sid2 = init_session(port, "/mcp/claude", tok_claude.as_str()).await;
    let (_, ask2) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "ask",
        json!({
            "target_node": "beta",
            "ttl_secs": 1800,
            "to_mailbox": "codex",
            "body": "hello world",
            "retry_key": "mcp-rk-1"
        }),
    )
    .await;
    assert_eq!(ask2["isError"], false);
    assert_eq!(ask2["structuredContent"]["replayed"], true);
    assert_eq!(ask2["structuredContent"]["request_id"], req_id);

    // Another session/slot cannot read the deleted session's consultation directly.
    let (_, denied_old) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "result",
        json!({ "request_id": req_id, "compact": true }),
    )
    .await;
    assert_eq!(denied_old["isError"], true);

    // Conflicting retry_key returns HTTP 200 with tool-level isError: true.
    let (http_status, ask_conflict) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "ask",
        json!({
            "target_node": "beta",
            "ttl_secs": 1800,
            "to_mailbox": "codex",
            "body": "mutated",
            "retry_key": "mcp-rk-1"
        }),
    )
    .await;
    assert_eq!(http_status, 200);
    assert_eq!(ask_conflict["isError"], true);

    // Create a consultation owned by sid2's slot for result/artifact checks.
    let (_, ask_own) = call_tool(
        port,
        "/mcp/claude",
        tok_claude.as_str(),
        &sid2,
        "ask",
        json!({
            "target_node": "beta",
            "ttl_secs": 1800,
            "to_mailbox": "codex",
            "body": "owned by sid2"
        }),
    )
    .await;
    assert_eq!(ask_own["isError"], false);
    let req_id = ask_own["structuredContent"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();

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

#[test]
fn dialect_remove_writes_file_digest_rejects_wrong_token_and_git_guard_blocks_bypasses() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = TokenStore::open(dir.path().join("mcp-tokens.json")).unwrap();
    let (_, tok1) = store.issue_token("default", "claude", 47890, NOW).unwrap();
    let (_, tok2) = store
        .prepare_rotation("default", "claude", 47890, 60, NOW)
        .unwrap();
    store
        .activate_dual_accepted("default", "claude", NOW)
        .unwrap();
    let opts = EditOptions {
        profile: "default",
        agent: "claude",
        allow_plaintext_in_git: false,
        token_store: Some(&store),
    };

    // 1. EditOp::Remove actually writes the JSON file.
    let jfile = dir.path().join("claude-rem.json");
    let spec1 = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/claude".to_owned(),
        bearer_token: Some(tok1.clone()),
        bearer_token_env_var: None,
    };
    edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Apply,
        &jfile,
        &spec1,
        &opts,
    )
    .unwrap();
    let rem = edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Remove,
        &jfile,
        &spec1,
        &opts,
    )
    .unwrap();
    assert_eq!(rem.change, ChangeKind::Removed);
    let after_rem: Value = serde_json::from_str(&fs::read_to_string(&jfile).unwrap()).unwrap();
    assert!(after_rem["mcpServers"]["un-agent-link"].is_null());

    // 2. Explicit new token MUST be reported as Updated (not None) while old token is RotatingOld.
    edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Apply,
        &jfile,
        &spec1,
        &opts,
    )
    .unwrap();
    let spec2 = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/claude".to_owned(),
        bearer_token: Some(tok2.clone()),
        bearer_token_env_var: None,
    };
    let rot_diff = edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Diff,
        &jfile,
        &spec2,
        &opts,
    )
    .unwrap();
    assert_eq!(rot_diff.change, ChangeKind::Updated);

    // 3. Digest-only diff rejects a file holding a wrong token (no self-comparison bug).
    fs::write(
        &jfile,
        r#"{"mcpServers":{"un-agent-link":{"type":"http","url":"http://127.0.0.1:47890/mcp/claude","headers":{"Authorization":"Bearer wrong-token"}}}}"#,
    )
    .unwrap();
    let digest_spec = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/claude".to_owned(),
        bearer_token: None,
        bearer_token_env_var: None,
    };
    let wrong_res = edit_client_config(
        ClientDialect::ClaudeCode,
        EditOp::Diff,
        &jfile,
        &digest_spec,
        &opts,
    );
    assert!(wrong_res.is_err());

    // 4. Reject specifying both bearer_token and bearer_token_env_var.
    let both_spec = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/claude".to_owned(),
        bearer_token: Some(tok1.clone()),
        bearer_token_env_var: Some("UAL_TOK".to_owned()),
    };
    assert!(matches!(
        edit_client_config(
            ClientDialect::ClaudeCode,
            EditOp::Apply,
            &jfile,
            &both_spec,
            &opts
        ),
        Err(DialectError::PlaintextTokenInGitRepo) | Err(DialectError::Invalid(_))
    ));

    // 5. EditOp::Remove actually writes TOML file.
    let tfile = dir.path().join("codex-rem.toml");
    let topts = EditOptions {
        profile: "default",
        agent: "codex",
        allow_plaintext_in_git: false,
        token_store: Some(&store),
    };
    let codex_env = TransportSpec::Http {
        url: "http://127.0.0.1:47890/mcp/codex".to_owned(),
        bearer_token: None,
        bearer_token_env_var: Some("UAL_CODEX".to_owned()),
    };
    edit_client_config(
        ClientDialect::Codex,
        EditOp::Apply,
        &tfile,
        &codex_env,
        &topts,
    )
    .unwrap();
    let trem = edit_client_config(
        ClientDialect::Codex,
        EditOp::Remove,
        &tfile,
        &codex_env,
        &topts,
    )
    .unwrap();
    assert_eq!(trem.change, ChangeKind::Removed);
    assert!(!fs::read_to_string(&tfile).unwrap().contains("UAL_CODEX"));

    // 6. Git guard detects symlinked subdirectory inside a Git working tree.
    #[cfg(unix)]
    {
        let repo = dir.path().join("real-repo");
        let sub = repo.join("nested");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&sub).unwrap();
        let link = dir.path().join("sym-sub");
        std::os::unix::fs::symlink(&sub, &link).unwrap();
        let sym_cfg = link.join("claude.json");
        assert!(matches!(
            edit_client_config(
                ClientDialect::ClaudeCode,
                EditOp::Apply,
                &sym_cfg,
                &spec1,
                &opts
            ),
            Err(DialectError::PlaintextTokenInGitRepo)
        ));
    }
}

#[test]
fn emergency_revoke_during_dual_accepted_promotes_surviving_token() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = TokenStore::open(dir.path().join("tokens.json")).unwrap();
    let (old_auth, old_tok) = store.issue_token("default", "claude", 47890, NOW).unwrap();
    let (new_auth, new_tok) = store
        .prepare_rotation("default", "claude", 47890, 60, NOW)
        .unwrap();
    store
        .activate_dual_accepted("default", "claude", NOW)
        .unwrap();

    // Revoking old during DualAccepted promotes new to Active (not stranded).
    store
        .emergency_revoke_token(&old_auth.token_id, NOW + 5)
        .unwrap();
    assert_eq!(
        store
            .records()
            .iter()
            .find(|r| r.token_id == old_auth.token_id)
            .unwrap()
            .status,
        TokenStatus::Revoked
    );
    assert_eq!(
        store
            .records()
            .iter()
            .find(|r| r.token_id == new_auth.token_id)
            .unwrap()
            .status,
        TokenStatus::Active
    );
    assert!(
        store
            .authenticate(old_tok.as_str(), NOW + 5)
            .unwrap()
            .0
            .is_none()
    );
    assert!(
        store
            .authenticate(new_tok.as_str(), NOW + 5)
            .unwrap()
            .0
            .is_some()
    );
}

#[tokio::test]
async fn server_enforces_profile_port_slot_isolation_input_schema_noclobber_and_shared_runtime() {
    use std::sync::Mutex;
    use un_agent_link::v2::{
        ArtifactJournalConfig, DaemonIdentity, OutboundMcpEvent, V2DaemonRuntime,
    };
    use un_agent_link_protocol::crypto::X25519Secret;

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
    let shared_store = Arc::new(Mutex::new(store));

    let ed = Ed25519Keypair::generate().unwrap();
    let x = X25519Secret::generate().unwrap();
    let rt = Arc::new(V2DaemonRuntime::with_shared_store(
        shared_store.clone(),
        DaemonIdentity {
            cluster_id: cluster_id(),
            local_node: node("alpha"),
            ca_cert_der: Vec::new(),
            ca_pub: ca.public_bytes(),
            leaf_cert_der: Vec::new(),
            ed25519_key: ed,
            active_x25519: x,
            previous_x25519: None,
            ca_key: None,
            node_description: "alpha".to_owned(),
            tags: vec![],
            fixed_mailboxes: vec![
                un_agent_link_protocol::identity::MailboxId::parse("codex").unwrap(),
            ],
        },
        ArtifactJournalConfig::new(dir.path().join("artifacts")),
    ));

    // Reserve a free port to test exact bound_port + profile enforcement.
    let bound_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut tokens = TokenStore::open(dir.path().join("mcp-tokens.json")).unwrap();
    let (_, tok_ok) = tokens
        .issue_token("default", "claude", bound_port, NOW)
        .unwrap();
    let (_, tok_wrong_port) = tokens
        .issue_token("default", "codex", bound_port.wrapping_add(1), NOW)
        .unwrap();
    let (_, tok_wrong_profile) = tokens
        .issue_token("other-profile", "cursor", bound_port, NOW)
        .unwrap();
    let saved = SavedSessionsStore::open(dir.path().join("saved-sessions.json")).unwrap();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel();

    let mut cfg = McpHttpConfig::loopback_default("default", dir.path().join("artifacts"));
    cfg.port = bound_port;
    let export_dir = dir.path().join("exports");
    fs::create_dir_all(&export_dir).unwrap();
    cfg.allowed_export_dir = Some(export_dir.clone());

    let clock = Arc::new(AtomicU64::new(NOW));
    let clock_ref = clock.clone();
    let mut handle = McpHttpServer::bind(
        cfg,
        shared_store.clone(),
        Arc::new(Mutex::new(tokens)),
        Arc::new(Mutex::new(saved)),
        Arc::new(move || clock_ref.load(Ordering::Relaxed)),
        Some(rt.clone()),
        Some(out_tx),
    )
    .await
    .unwrap();

    // 1. Wrong bound_port and wrong profile tokens -> 401.
    for bad_tok in [tok_wrong_port.as_str(), tok_wrong_profile.as_str()] {
        let resp = send_post(
            bound_port,
            "/mcp",
            bad_tok,
            None,
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        )
        .await;
        assert_eq!(resp.status, 401);
    }

    // 2. Single TCP segment with 15 KiB header + 4 KiB body must NOT trigger false 431.
    let body_4k = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","pad":"x".repeat(4000)}});
    let body_str = serde_json::to_string(&body_4k).unwrap();
    let req_15k_4k = format!(
        "POST /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nX-Pad: {}\r\nContent-Length: {}\r\n\r\n{body_str}",
        tok_ok.as_str(),
        "a".repeat(15_000),
        body_str.len()
    );
    let init_resp = send_raw(bound_port, req_15k_4k.as_bytes()).await;
    assert_eq!(init_resp.status, 200);
    assert_eq!(init_resp.header("mcp-protocol-version"), Some("2025-11-25"));
    let sid = init_resp.header("mcp-session-id").unwrap().to_owned();
    // Initializing sessions must not receive deliveries.
    assert_eq!(rt.allowed_local_mailboxes().len(), 1);
    let _ = send_post(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        Some(&sid),
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;

    // 3. tools/list includes inputSchema on every tool.
    let list_resp = send_post(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        Some(&sid),
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    for tool in list_resp.json()["result"]["tools"].as_array().unwrap() {
        assert!(
            tool.get("inputSchema").is_some(),
            "missing inputSchema on {tool}"
        );
    }

    // 4. Shared runtime receives leased mailbox registration; announce + restore_banner works.
    let (_, ann1) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "announce",
        json!({ "banner": "persisted-role", "thread_id": "thr-restore" }),
    )
    .await;
    let slot1_mb = ann1["structuredContent"]["mailbox_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(rt.allowed_local_mailboxes().contains(&slot1_mb));
    // No yield to the sweeper between the simulated deadline and admission.
    let deadline = handle.active_session_claims(NOW)[0].expires_at;
    clock.store(deadline - 1, Ordering::Relaxed);
    assert!(rt.allowed_local_mailboxes().contains(&slot1_mb));
    clock.store(deadline, Ordering::Relaxed);
    assert!(!rt.allowed_local_mailboxes().contains(&slot1_mb));
    assert!(handle.active_session_claims(deadline).is_empty());
    clock.store(NOW, Ordering::Relaxed);

    let (_, ann2) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "announce",
        json!({ "new_session": true, "thread_id": "thr-restore", "restore_banner": true }),
    )
    .await;
    assert_eq!(ann2["structuredContent"]["banner"], "persisted-role");
    let slot2 = ann2["structuredContent"]["slot_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Missing fixed targets must not consume the retry key.
    for (to, fails) in [("missing", true), ("codex", false)] {
        let (_, v) = call_tool(
            bound_port,
            "/mcp/claude",
            &tok_ok,
            &sid,
            "ask",
            json!({
                "target_node":"alpha","to_mailbox":to,"body":"local","retry_key":"fixed-local"
            }),
        )
        .await;
        assert_eq!(v["isError"], fails);
        if !fails {
            assert_eq!(v["structuredContent"]["delivery_state"], "delivered");
        }
    }

    // 5. Ask emits OutboundMcpEvent::AskCreated; cross-slot result/artifact_send/get denied!
    let (_, ask_res) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "ask",
        json!({
            "target_node": "beta",
            "ttl_secs": 1800,
            "to_mailbox": "codex",
            "body": "owned by slot 1"
        }),
    )
    .await;
    let req_id = ask_res["structuredContent"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ev = out_rx
        .try_recv()
        .expect("expected OutboundMcpEvent::AskCreated");
    assert!(matches!(ev, OutboundMcpEvent::AskCreated { .. }));

    let (_, cross_res) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "result",
        json!({ "request_id": req_id, "as_session": slot2 }),
    )
    .await;
    assert_eq!(cross_res["isError"], true);

    // 6. Export defaults to noclobber; overwrite: true replaces cleanly.
    let (_, _) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "artifact_send",
        json!({ "request_id": req_id, "safe_filename": "a.txt", "content_utf8": "hello" }),
    )
    .await;
    let (_, exp1) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "artifact_get",
        json!({ "request_id": req_id, "safe_filename": "a.txt", "export_filename": "out.txt" }),
    )
    .await;
    assert_eq!(exp1["isError"], false);
    let (_, exp2) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "artifact_get",
        json!({ "request_id": req_id, "safe_filename": "a.txt", "export_filename": "out.txt" }),
    )
    .await;
    assert_eq!(exp2["isError"], true);
    let (_, exp3) = call_tool(
        bound_port,
        "/mcp/claude",
        tok_ok.as_str(),
        &sid,
        "artifact_get",
        json!({ "request_id": req_id, "safe_filename": "a.txt", "export_filename": "out.txt", "overwrite": true }),
    )
    .await;
    assert_eq!(exp3["isError"], false);

    // 7. Background sweeper auto-closes SSE stream after rotation deadline expires (no manual call).
    let (_, _new_secret) = handle
        .prepare_rotation("default", "claude", bound_port, 10)
        .unwrap();
    handle.activate_dual_accepted("default", "claude").unwrap();
    let mut sse = TcpStream::connect(("127.0.0.1", bound_port)).await.unwrap();
    let sse_req = format!(
        "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{bound_port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid}\r\n\r\n",
        tok_ok.as_str()
    );
    sse.write_all(sse_req.as_bytes()).await.unwrap();
    let mut init_buf = [0u8; 128];
    let _ = sse.read(&mut init_buf).await.unwrap();
    clock.store(NOW + 15, Ordering::Relaxed);
    let mut rest = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(3), sse.read_to_end(&mut rest))
        .await
        .expect("background sweeper must close expired SSE stream")
        .unwrap();
    assert_eq!(n, 0);

    handle.shutdown();
}

#[tokio::test]
async fn strict_http_parser_thread_id_banner_clear_slot_cap_and_inline_toml() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let clock = Arc::new(AtomicU64::new(NOW));
    let store = V2Store::open(
        dir.path().join("s2.sqlite3"),
        dir.path().join("f2.json"),
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    let mut tokens = TokenStore::open(dir.path().join("tokens2.dat")).unwrap();
    let (_meta, tok) = tokens.issue_token("default", "claude", 0, NOW).unwrap();
    let saved = SavedSessionsStore::open(dir.path().join("saved2.json")).unwrap();
    let clock_ref = clock.clone();
    let mut cfg = McpHttpConfig::loopback_default("default", dir.path().join("artifacts2"));
    cfg.port = 0;
    cfg.enforce_bound_port = false;
    let mut handle = McpHttpServer::bind_ephemeral_for_test(
        cfg,
        store,
        tokens,
        saved,
        Arc::new(move || clock_ref.load(Ordering::Relaxed)),
    )
    .unwrap();
    let port = handle.local_addr().port();

    // 1. Strict HTTP parser rejects `Host :`, obs-fold, and `Content-Length: +5`.
    let r_ws = send_raw(
        port,
        format!("POST /mcp HTTP/1.1\r\nHost : 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n", tok.as_str()).as_bytes(),
    ).await;
    assert_eq!(r_ws.status, 400);

    let r_fold = send_raw(
        port,
        format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n folded\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\n\r\n", tok.as_str()).as_bytes(),
    ).await;
    assert_eq!(r_fold.status, 400);

    let r_plus = send_raw(
        port,
        format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: +2\r\n\r\n{{}}", tok.as_str()).as_bytes(),
    ).await;
    assert_eq!(r_plus.status, 400);

    // 2. Unknown explicit thread_id returns error instead of falling back to default slot.
    let sid = init_session(port, "/mcp/claude", tok.as_str()).await;
    let (_, bad_tid) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid,
        "inbox",
        json!({ "thread_id": "nonexistent-thread" }),
    )
    .await;
    assert_eq!(bad_tid["isError"], true);

    // 3. Explicit banner: "" clears banner instead of restoring saved banner.
    let (_, set_res) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid,
        "announce",
        json!({ "banner": "old-banner", "thread_id": "t-clear" }),
    )
    .await;
    assert_eq!(set_res["structuredContent"]["banner"], "old-banner");
    let (_, clr_res) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid,
        "announce",
        json!({ "banner": "", "thread_id": "t-clear" }),
    )
    .await;
    assert!(clr_res["structuredContent"]["banner"].is_null());

    // 4. ask reports delivery_state: queued_local when no outbound worker channel is attached.
    let (_, ask_res) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid,
        "ask",
        json!({
            "target_node": "beta",
            "ttl_secs": 1800,
            "to_mailbox": "~codex/00000001",
            "body": "hello"
        }),
    )
    .await;
    assert_eq!(ask_res["isError"], false);
    assert_eq!(
        ask_res["structuredContent"]["delivery_state"],
        "queued_local"
    );

    // 5. MAX_SLOTS_PER_SESSION = 32 enforced (default slot counts as 1).
    let mut hit_limit = false;
    for i in 0..33 {
        let (_, r) = call_tool(
            port,
            "/mcp/claude",
            tok.as_str(),
            &sid,
            "announce",
            json!({ "new_session": true, "banner": format!("s{i}") }),
        )
        .await;
        if r["isError"] == true {
            hit_limit = true;
            break;
        }
    }
    assert!(hit_limit, "expected MAX_SLOTS_PER_SESSION cap to trigger");

    handle.shutdown();

    // 6. TOML inline mcp_servers table removal.
    let toml_path = dir.path().join("codex-inline.toml");
    fs::write(
        &toml_path,
        "mcp_servers = { un-agent-link = { url = \"http://127.0.0.1:47890/mcp/codex\", bearer_token_env_var = \"UAL_TOK\" }, other = { command = \"x\", args = [] } }\n",
    )
    .unwrap();
    let res = edit_client_config(
        ClientDialect::Codex,
        EditOp::Remove,
        &toml_path,
        &TransportSpec::Stdio {
            command: "un-agent-link".to_owned(),
            args: Vec::new(),
        },
        &EditOptions {
            profile: "default",
            agent: "codex",
            allow_plaintext_in_git: false,
            token_store: None,
        },
    )
    .unwrap();
    assert_eq!(res.change, ChangeKind::Removed);
    let updated = fs::read_to_string(&toml_path).unwrap();
    assert!(!updated.contains("un-agent-link"));
    assert!(updated.contains("other"));
}

#[tokio::test]
async fn sse_limit_503_recovery_dirty_revoke_flush_banner_clear_and_inbox_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let clock = Arc::new(AtomicU64::new(NOW));

    // 1. TokenStore retries dirty revocation flush even when no remaining active target exists.
    let tok_dir = dir.path().join("tok_lock");
    fs::create_dir_all(&tok_dir).unwrap();
    let tok_path = tok_dir.join("tokens.dat");
    let mut ts = TokenStore::open(&tok_path).unwrap();
    let (auth_t, _secret_t) = ts.issue_token("default", "codex", 47890, NOW).unwrap();
    // Place a directory at the target file path so atomic persist fails cleanly.
    fs::remove_file(&tok_path).unwrap();
    fs::create_dir_all(&tok_path).unwrap();
    let (rev1, res1) = ts.emergency_revoke_token_immediate(&auth_t.token_id, NOW + 1);
    assert_eq!(rev1.len(), 1);
    assert!(res1.is_err());
    assert!(ts.has_dirty_revocations());
    // Retry while still unwritable -> still returns Err even though revoked list is now empty.
    let (rev2, res2) = ts.emergency_revoke_token_immediate(&auth_t.token_id, NOW + 2);
    assert!(rev2.is_empty());
    assert!(res2.is_err());
    assert!(ts.has_dirty_revocations());
    // Restore writable path -> retry flushes and clears dirty flag.
    fs::remove_dir(&tok_path).unwrap();
    let (_rev3, res3) = ts.emergency_revoke_token_immediate(&auth_t.token_id, NOW + 3);
    assert!(res3.is_ok());
    assert!(!ts.has_dirty_revocations());
    let reopened = TokenStore::open(&tok_path).unwrap();
    assert_eq!(reopened.records()[0].status, TokenStatus::Revoked);

    // 2. SSE conn limit 503 MUST NOT strand the session in 409 Conflict.
    let store = V2Store::open(
        dir.path().join("sse.sqlite3"),
        dir.path().join("sse-floor.json"),
        cluster_id(),
        node("alpha"),
        ca.public_bytes(),
        DaemonTrustState::Healthy,
    )
    .unwrap();
    let mut tokens = TokenStore::open(dir.path().join("sse-tokens.dat")).unwrap();
    let (_meta, tok) = tokens.issue_token("default", "claude", 0, NOW).unwrap();
    let saved = SavedSessionsStore::open(dir.path().join("sse-saved.json")).unwrap();
    let clock_ref = clock.clone();
    let mut cfg = McpHttpConfig::loopback_default("default", dir.path().join("sse-art"));
    cfg.port = 0;
    cfg.enforce_bound_port = false;
    cfg.max_sse_connections = 1;
    let mut handle = McpHttpServer::bind_ephemeral_for_test(
        cfg,
        store,
        tokens,
        saved,
        Arc::new(move || clock_ref.load(Ordering::Relaxed)),
    )
    .unwrap();
    let port = handle.local_addr().port();

    let sid1 = init_session(port, "/mcp/claude", tok.as_str()).await;
    let sid2 = init_session(port, "/mcp/claude", tok.as_str()).await;

    let mut sse1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sse1.write_all(
        format!(
            "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid1}\r\n\r\n",
            tok.as_str()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = [0u8; 128];
    let _ = sse1.read(&mut buf).await.unwrap();

    // sid2 hits max_sse_connections = 1 -> 503 Service Unavailable.
    let sse2_resp = send_raw(
        port,
        format!(
            "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid2}\r\n\r\n",
            tok.as_str()
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(sse2_resp.status, 503);

    // Drop sse1 to free permit -> sid2 must now succeed with 200 (not 409!).
    drop(sse1);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let mut sse2_ok = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sse2_ok
        .write_all(
            format!(
                "GET /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid2}\r\n\r\n",
                tok.as_str()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut ok_buf = [0u8; 128];
    let n = sse2_ok.read(&mut ok_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&ok_buf[..n]).starts_with("HTTP/1.1 200 OK"));
    drop(sse2_ok);

    // 3. Banner saved with thread_id + slot_hint is cleared by explicit banner: "" on that slot.
    let (_, a_set) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid1,
        "announce",
        json!({ "banner": "hinted-role", "thread_id": "t-hinted", "slot_hint": "h1" }),
    )
    .await;
    assert_eq!(a_set["structuredContent"]["banner"], "hinted-role");
    let (_, a_clr) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid1,
        "announce",
        json!({ "banner": "", "thread_id": "t-hinted" }),
    )
    .await;
    assert!(a_clr["structuredContent"]["banner"].is_null());
    let (_, a_restore) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid2,
        "announce",
        json!({ "thread_id": "t-hinted", "restore_banner": true }),
    )
    .await;
    assert!(a_restore["structuredContent"]["banner"].is_null());

    // 4. tool_progress returns null once consultation expires (even before background sweep).
    let (_, ask_res) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid1,
        "ask",
        json!({ "target_node": "beta", "to_mailbox": "~codex/00000001", "body": "q", "ttl_secs": 10 }),
    )
    .await;
    let req_id = ask_res["structuredContent"]["request_id"]
        .as_str()
        .unwrap()
        .to_owned();
    clock.store(NOW + 20, Ordering::Relaxed);
    let (_, prog_res) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid1,
        "progress",
        json!({ "request_id": req_id }),
    )
    .await;
    assert_eq!(prog_res["isError"], false);
    assert!(prog_res["structuredContent"]["progress"].is_null());

    // 5. tool_inbox returns pagination metadata.
    let (_, inbox_res) = call_tool(
        port,
        "/mcp/claude",
        tok.as_str(),
        &sid1,
        "inbox",
        json!({ "limit": 10 }),
    )
    .await;
    assert_eq!(inbox_res["isError"], false);
    assert_eq!(inbox_res["structuredContent"]["has_more"], false);
    assert!(inbox_res["structuredContent"]["next_cursor"].is_null());

    handle.shutdown();
}

#[test]
fn saved_sessions_slot_hint_clear_matches_restore_with_thread_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut saved = SavedSessionsStore::open(dir.path().join("saved-sessions.json")).unwrap();
    saved
        .record_banner(
            "default",
            "claude",
            Some("slot-1"),
            Some("thread-1"),
            "worker-role",
            NOW,
        )
        .unwrap();
    assert_eq!(
        saved.restore_banner("default", "claude", None, Some("slot-1"), NOW + 1),
        Some("worker-role".to_owned())
    );
    assert!(
        saved
            .clear_banner_matching("default", "claude", Some("slot-1"), None)
            .unwrap()
    );
    assert_eq!(
        saved.restore_banner("default", "claude", None, Some("slot-1"), NOW + 2),
        None
    );
}

#[tokio::test]
async fn explicit_resume_is_exclusive_and_restores_only_the_bound_default_slot() {
    let dir = tempfile::tempdir().unwrap();
    let (mut handle, _, token, other) = setup_server(&dir, true);
    let port = handle.local_addr().port();
    let path = "/mcp/claude";
    let init = |value: Value| json!({"jsonrpc":"2.0","method":"initialize","id":1,"params":{"_meta":{"un-agent-link/resume":value}}});
    let opened = send_post(port, path, &token, None, &init(json!(true))).await;
    let proof = opened.json()["result"]["_meta"]["un-agent-link/resume"].clone();
    assert_eq!(proof.as_str().unwrap().len(), 64);
    let sid = opened.header("mcp-session-id").unwrap();
    let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    assert_eq!(
        send_post(port, path, &token, Some(sid), &ready)
            .await
            .status,
        202
    );
    let (_, own) = call_tool(port, path, &token, sid, "announce", json!({})).await;
    let mailbox = &own["structuredContent"]["mailbox_id"];
    let (_, bad) = call_tool(
        port,
        path,
        &token,
        sid,
        "participants",
        json!({"as_session":"unknown"}),
    )
    .await;
    assert_eq!(bad["isError"], true);
    let (_, ask) = call_tool(
        port,
        path,
        &token,
        sid,
        "ask",
        json!({"target_node":"beta","ttl_secs":1800,"to_mailbox":"codex","body":"synthetic","retry_key":"resume"}),
    )
    .await;
    let request = json!({"request_id":ask["structuredContent"]["request_id"]});
    let resume = init(proof);
    assert_eq!(
        send_post(port, path, &token, None, &resume).await.status,
        409
    );
    let del = format!(
        "DELETE /mcp/claude HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid}\r\nContent-Length: 0\r\n\r\n",
        token.as_str()
    );
    assert_eq!(send_raw(port, del.as_bytes()).await.status, 200);
    assert_eq!(
        send_post(port, "/mcp/codex", &other, None, &resume)
            .await
            .status,
        409
    );
    assert_eq!(
        send_post(port, path, &token, None, &init(json!("0".repeat(64))))
            .await
            .status,
        409
    );
    let stranger = init_session(port, path, &token).await;
    let (_, denied) = call_tool(port, path, &token, &stranger, "result", request.clone()).await;
    assert_eq!(denied["isError"], true);
    let (_, stale) = call_tool(
        port,
        path,
        &token,
        &stranger,
        "ask",
        json!({"target_node":"alpha","to_mailbox":mailbox,"body":"closed"}),
    )
    .await;
    assert_eq!(stale["isError"], true);
    let reopened = send_post(port, path, &token, None, &resume).await;
    assert_eq!(reopened.status, 200);
    let next = reopened.header("mcp-session-id").unwrap();
    assert_ne!(sid, next);
    assert_eq!(
        send_post(port, path, &token, Some(next), &ready)
            .await
            .status,
        202
    );
    let (_, result) = call_tool(port, path, &token, next, "result", request).await;
    assert_eq!(result["structuredContent"]["body"], "synthetic");
    let (_, restored) = call_tool(port, path, &token, next, "announce", json!({})).await;
    assert_eq!(restored["structuredContent"]["mailbox_id"], *mailbox);
    handle.shutdown();
}

#[tokio::test]
async fn post_body_crossing_initialization_or_idle_deadline_cannot_reactivate() {
    for (active, timeout) in [(false, 30), (true, 1800)] {
        let dir = tempfile::tempdir().unwrap();
        let (mut handle, clock, token, _) = setup_server(&dir, true);
        let port = handle.local_addr().port();
        let path = "/mcp/claude";
        let sid = if active {
            init_session(port, path, &token).await
        } else {
            send_post(
                port,
                path,
                &token,
                None,
                &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            )
            .await
            .header("mcp-session-id")
            .unwrap()
            .to_owned()
        };
        clock.store(NOW + timeout - 1, Ordering::Relaxed);
        let body = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n",
            token.as_str(),
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body[..1]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        clock.store(NOW + timeout, Ordering::Relaxed);
        stream.write_all(&body[1..]).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        assert!(raw.starts_with(b"HTTP/1.1 404"));
        assert!(handle.active_session_claims(NOW + timeout).is_empty());
        handle.shutdown();
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn immediate_http_restart_preserves_tokens_and_resumable_answers() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ed25519Keypair::generate().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let tokens = dir.path().join("tokens.json");
    let (_, token) = TokenStore::open(&tokens)
        .unwrap()
        .issue_token("default", "claude", port, NOW)
        .unwrap();
    let bind = || {
        let mut cfg = McpHttpConfig::loopback_default("default", dir.path().join("artifacts"));
        cfg.port = port;
        let mut store = V2Store::open(
            dir.path().join("db"),
            dir.path().join("floor"),
            cluster_id(),
            node("alpha"),
            ca.public_bytes(),
            DaemonTrustState::Healthy,
        )
        .unwrap();
        store.mark_initialized().unwrap();
        McpHttpServer::bind_owned(
            cfg,
            store,
            TokenStore::open(&tokens).unwrap(),
            SavedSessionsStore::open(dir.path().join("sessions")).unwrap(),
            Arc::new(|| NOW),
        )
        .unwrap()
    };
    let path = "/mcp/claude";
    let mut handle = bind();
    let init = |value: Value| json!({"jsonrpc":"2.0","method":"initialize","id":1,"params":{"_meta":{"un-agent-link/resume":value}}});
    let opened = send_post(port, path, &token, None, &init(json!(true))).await;
    let proof = opened.json()["result"]["_meta"]["un-agent-link/resume"].clone();
    let sid = opened.header("mcp-session-id").unwrap();
    let ready = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    assert_eq!(
        send_post(port, path, &token, Some(sid), &ready)
            .await
            .status,
        202
    );
    let responder = init_session(port, path, &token).await;
    let (_, peer) = call_tool(port, path, &token, &responder, "announce", json!({})).await;
    let (_,ask)=call_tool(port,path,&token,sid,"ask",json!({"target_node":"alpha","to_mailbox":peer["structuredContent"]["mailbox_id"],"body":"question"})).await;
    let id = &ask["structuredContent"]["request_id"];
    let (_, reply) = call_tool(
        port,
        path,
        &token,
        &responder,
        "reply",
        json!({"asker_node":"alpha","request_id":id,"body":"retained"}),
    )
    .await;
    assert_eq!(reply["isError"], false);
    handle.shutdown();
    drop(handle);
    tokio::task::yield_now().await;
    let mut restarted = bind();
    let next = send_post(port, path, &token, None, &init(proof)).await;
    assert_eq!(next.status, 200);
    let sid2 = next.header("mcp-session-id").unwrap();
    assert_ne!(sid, sid2);
    assert_eq!(
        send_post(port, path, &token, Some(sid2), &ready)
            .await
            .status,
        202
    );
    let (_, result) = call_tool(port, path, &token, sid2, "result", json!({"request_id":id})).await;
    assert_eq!(result["structuredContent"]["answer"], "retained");
    restarted.shutdown();
}

#[tokio::test]
async fn session_tags_are_scoped_and_filtered_without_replacing_the_banner() {
    let dir = tempfile::tempdir().unwrap();
    let (mut handle, _, token, _) = setup_server(&dir, true);
    let port = handle.local_addr().port();
    let path = "/mcp/claude";
    let sid = init_session(port, path, &token).await;
    let call = |name, args| call_tool(port, path, &token, &sid, name, args);
    let (_, first) = call(
        "announce",
        json!({"banner":"first","session_tags":["project:a","role:lead","project:a"]}),
    )
    .await;
    assert_eq!(
        first["structuredContent"]["session_tags"],
        json!(["project:a", "role:lead"])
    );
    let (_, second) = call(
        "announce",
        json!({"new_session":true,"banner":"second","session_tags":["project:a","role:leader"]}),
    )
    .await;
    let second_id = &second["structuredContent"]["slot_id"];
    let (_, found) = call(
        "participants",
        json!({"compact":true,"session_tags":["role:lead","project:a"]}),
    )
    .await;
    let data = &found["structuredContent"];
    assert_eq!(data["search"]["status"], "single");
    assert_eq!(data["participants"][0]["banner"], "first");
    assert!(data["participants"][0].get("expires_at").is_none());
    let row = &data["participants"][0];
    let mut ask = json!({"as_session":second_id,"target_node":row["node"],"to_mailbox":row["mailbox_id"],"selection":row["selection"],"retry_key":"before-change","body":"single delivery"});
    let (_, sent) = call("ask", ask.clone()).await;
    assert_eq!(sent["isError"], false, "{sent}");
    let (_, changed) = call(
        "announce",
        json!({"as_session":first["structuredContent"]["slot_id"],"session_tags":["project:a"]}),
    )
    .await;
    assert_eq!(changed["isError"], false);
    let (_, again) = call("ask", ask.clone()).await;
    assert_eq!(again["structuredContent"]["replayed"], true, "{again}");
    assert_eq!(
        again["structuredContent"]["request_id"],
        sent["structuredContent"]["request_id"]
    );
    ask["retry_key"] = json!("after-change");
    let (_, rejected) = call("ask", ask).await;
    assert_eq!(rejected["isError"], true, "{rejected}");
    assert!(
        rejected["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("search again")
    );
    let (_, both) = call("participants", json!({"session_tags":["project:a"]})).await;
    assert_eq!(both["structuredContent"]["search"]["status"], "multiple");
    let other = init_session(port, path, &token).await;
    let (_, denied) = call_tool(
        port,
        path,
        &token,
        &other,
        "announce",
        json!({"as_session":second_id,"session_tags":[]}),
    )
    .await;
    assert_eq!(denied["isError"], true);
    for invalid in [
        json!(null),
        json!(["a\nb"]),
        json!(["長".repeat(17)]),
        json!(vec!["a"; 9]),
    ] {
        let (_, bad) = call("announce", json!({"session_tags":invalid})).await;
        assert_eq!(bad["isError"], true);
    }
    let (_, cleared) = call(
        "announce",
        json!({"as_session":second_id,"session_tags":[]}),
    )
    .await;
    assert_eq!(cleared["structuredContent"]["banner"], "second");
    let (_, none) = call("participants", json!({"session_tags":["role:leader"]})).await;
    assert_eq!(none["structuredContent"]["search"]["status"], "none");
    let (_, all) = call("participants", json!({})).await;
    assert!(all["structuredContent"].get("search").is_none());
    assert_eq!(
        all["structuredContent"]["participants"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    handle.shutdown();
}
