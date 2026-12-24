#![cfg(all(unix, feature = "zenoh"))]
#[path = "support/sessions.rs"]
mod sessions;
mod support;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Node {
    path: PathBuf,
    child: Option<Child>,
}
fn until(mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "timed out waiting for node"
        );
        thread::sleep(Duration::from_millis(100));
    }
}
impl Node {
    fn new(root: &Path, name: &str, endpoint: Value) -> Self {
        let path = root.join(name);
        fs::create_dir(&path).unwrap();
        support::issue(&path, name);
        fs::write(
            path.join("config"),
            json!({"actor":name,"sessions":["alpha","beta"],"ipc":true,"zenoh":endpoint})
                .to_string(),
        )
        .unwrap();
        sessions::enroll(&path, &["config"]);
        Self { path, child: None }
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_un-agent-link"));
        cmd.current_dir(&self.path)
            .args(["--config", "config"])
            .stdin(Stdio::null());
        cmd
    }
    fn start(&mut self) {
        let mut cmd = self.command();
        cmd.arg("daemon");
        if self.path.join("routes").is_file() {
            cmd.args(["--trial-notifications", "routes"]);
        }
        self.child = Some(cmd.spawn().unwrap());
        until(|| {
            assert_eq!(
                self.child.as_mut().unwrap().try_wait().unwrap(),
                None,
                "daemon exited"
            );
            self.command()
                .arg("list")
                .output()
                .unwrap()
                .status
                .success()
        });
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            c.wait().unwrap();
        }
    }
    fn cli(&self, args: &[&str]) -> Value {
        let out = self.command().args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    }
    fn db(&self) -> Connection {
        Connection::open(self.path.join("un-agent-link-node.sqlite3")).unwrap()
    }
    fn block_ack(&self) {
        self.db()
            .execute_batch(
                "CREATE TABLE seen(n INTEGER);
            CREATE TRIGGER skip BEFORE UPDATE OF delivered ON transfers
            BEGIN INSERT INTO seen VALUES(1); SELECT RAISE(IGNORE); END;",
            )
            .unwrap();
    }
    fn resume_ack(&self) {
        let db = self.db();
        until(|| {
            db.query_row("SELECT count(*) FROM seen", [], |r| r.get::<_, i64>(0))
                .unwrap()
                >= 2
        });
        db.execute_batch("DROP TRIGGER skip; DROP TABLE seen")
            .unwrap();
        until(|| {
            db.query_row(
                "SELECT count(*) FROM transfers WHERE delivered=1",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
                == 1
        });
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

fn pair(root: &Path) -> (Node, Node) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (
        Node::new(root, "alpha", json!({"listen":port})),
        Node::new(root, "beta", json!({"connect":port})),
    )
}

#[test]
fn disconnected_both_directions_and_sender_restart() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let (mut a, mut b) = pair(dir.path());
    a.start();
    b.start();
    let first = a.cli(&["ask", "beta", "before"]);
    until(|| b.cli(&["inbox"])[0]["id"] == first["id"]);
    a.stop();
    assert!(!a.command().arg("list").output().unwrap().status.success());
    b.cli(&["reply", first["id"].as_str().unwrap(), "offline reply"]);
    let second = b.cli(&["ask", "alpha", "offline question"]);
    thread::sleep(Duration::from_millis(600));
    assert_eq!(
        b.cli(&["get", second["id"].as_str().unwrap()])["notifications"]["ask"],
        "pending"
    );
    a.start();
    until(|| a.cli(&["get", first["id"].as_str().unwrap()])["answer"] == "offline reply");
    until(|| a.cli(&["inbox"])[0]["id"] == second["id"]);
    b.stop();
    let third = a.cli(&["ask", "beta", "survive restart"]);
    a.stop();
    a.start();
    b.start();
    until(|| b.cli(&["inbox"])[0]["id"] == third["id"]);
    assert_eq!(b.cli(&["inbox"]).as_array().unwrap().len(), 1);
}

#[test]
fn lost_ack_replays_both_kinds_without_duplicate_notifications() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let (mut a, mut b) = pair(dir.path());
    b.start();
    a.start();
    a.block_ack();
    b.block_ack();
    let q = a.cli(&["ask", "beta", "質問🐇"]);
    let id = q["id"].as_str().unwrap();
    until(|| b.cli(&["inbox"])[0]["body"] == "質問🐇");
    b.cli(&["reply", id, "回答"]);
    until(|| a.cli(&["get", id])["answer"] == "回答");
    a.resume_ack();
    b.resume_ack();
    for node in [&a, &b] {
        let db = node.db();
        assert_eq!(
            db.query_row("SELECT count(*) FROM consultations", [], |r| r
                .get::<_, usize>(0))
                .unwrap(),
            1
        );
        let states: Vec<String> = db
            .prepare("SELECT state FROM outbox")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(states, ["fetched"]);
        assert!(node.cli(&["inbox"]).as_array().unwrap().is_empty());
    }
    assert_eq!(a.cli(&["get", id])["answer"], "回答");
}

// The event log is independent of both Zenoh and the SQLite outbox. A second
// adapter invocation remains visible even when both invocations share an ID.
fn trial_alias(n: u128) -> (String, String) {
    let id = uuid::Uuid::from_u128(n).to_string();
    let hash = ring::digest::digest(&ring::digest::SHA256, id.as_bytes());
    let tag = hash.as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    (format!("trial-codex-{tag}"), id)
}

fn trial_node(root: &Path, slot: &str, endpoint: Value, mesh: bool) -> Node {
    use std::os::unix::fs::PermissionsExt;
    let path = root.join(slot);
    fs::create_dir(&path).unwrap();
    let (a, aid) = trial_alias(1);
    let (b, bid) = trial_alias(2);
    let (actor, target) = if slot == "east" { (&a, aid) } else { (&b, bid) };
    support::issue(&path, if mesh { slot } else { actor });
    let mut cfg = json!({"actor":actor,"ipc":true,"zenoh":endpoint});
    if mesh {
        cfg["zenoh"]["mesh"]["owners"] = json!({(a.as_str()):"east",(b.as_str()):"west"});
    } else {
        cfg["sessions"] = json!([a, b]);
    }
    fs::write(path.join("config"), cfg.to_string()).unwrap();
    sessions::enroll(&path, &["config"]);
    fs::create_dir(path.join("codex-home")).unwrap();
    let bin = path.join("receiver");
    fs::write(
        &bin,
        r#"#!/bin/sh
printf '%s\n' "$5" >> events
if test -f lose; then exit 1; fi
printf 'Queued message %s for thread %s.\n' "$3" "$3"
"#,
    )
    .unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        path.join("routes"),
        json!([{"recipient":actor,"target":target,"executable":bin}]).to_string(),
    )
    .unwrap();
    Node { path, child: None }
}

fn events(node: &Node) -> String {
    fs::read_to_string(node.path.join("codex-home/events")).unwrap_or_default()
}

#[test]
fn mesh_retries_preserve_uncertain_notifications_until_manual_fetch() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let sockets = ["east", "west"].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [x, y] = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let mesh = |name: &str| json!({"mesh":{"node":name,"ports":{"east":x,"west":y}}});
    let mut a = trial_node(dir.path(), "east", mesh("east"), true);
    let mut b = trial_node(dir.path(), "west", mesh("west"), true);
    drop(sockets);
    for node in [&a, &b] {
        fs::write(node.path.join("codex-home/lose"), "").unwrap();
    }
    a.start();
    b.start();
    a.block_ack();
    let (dest, _) = trial_alias(2);
    let args = ["ask", "--retry-key", "once", &dest, "private-question"];
    let q = a.cli(&args);
    let id = q["id"].as_str().unwrap();
    let verify = |node: &Node, kind: &str| {
        let d = node.cli(&["diagnose", id]);
        assert!(!d.to_string().contains("private-"));
        assert_eq!(d["request"]["notices"][kind], "uncertain");
        assert_eq!(node.cli(&["recover", id])["rescheduled"], 0);
        let log = events(node);
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains(&format!("{kind} {id}")));
        assert!(!log.contains("private-"));
    };
    until(|| !events(&b).is_empty());
    b.stop();
    b.start();
    a.resume_ack();
    assert_eq!(a.cli(&args)["id"], id);
    verify(&b, "ask");
    assert_eq!(b.cli(&["inbox"])[0]["id"], id);
    b.block_ack();
    b.cli(&["reply", id, "private-answer"]);
    until(|| !events(&a).is_empty());
    a.stop();
    a.start();
    b.resume_ack();
    verify(&a, "reply");
    assert_eq!(
        b.cli(&["diagnose", id])["request"]["notices"]["ask"],
        "fetched"
    );
    assert_eq!(a.cli(&["get", id])["answer"], "private-answer");
    assert_eq!(
        a.cli(&["diagnose", id])["request"]["notices"]["reply"],
        "fetched"
    );
    assert_eq!(events(&b).lines().count(), 1);
}

#[test]
fn zenoh_routes_reject_foreign_mailboxes_and_changed_targets() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let node = trial_node(dir.path(), "east", json!({"listen":12345}), false);
    let path = node.path.join("routes");
    let valid: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let (other, target) = trial_alias(2);
    for (key, value) in [
        ("recipient", other),
        ("target", target),
        ("target", String::new()),
    ] {
        let mut bad = valid.clone();
        bad[0][key] = json!(value);
        fs::write(&path, bad.to_string()).unwrap();
        let out = node
            .command()
            .args(["daemon", "--trial-notifications", "routes"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(events(&node).is_empty());
    }
}

// Interrupt only the TCP path. Neither daemon or SQLite connection is restarted.
#[test]
fn live_nodes_reconnect_without_restarting() {
    use tokio::net::{TcpListener as Listener, TcpStream};
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let proxy = runtime.block_on(Listener::bind("127.0.0.1:0")).unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut a = trial_node(
        dir.path(),
        "east",
        json!({"listen":format!("127.0.0.1:{port}")}),
        false,
    );
    let mut b = trial_node(
        dir.path(),
        "west",
        json!({"connect":proxy.local_addr().unwrap().to_string()}),
        false,
    );
    a.start();
    b.start();
    let bridge = || {
        let (mut client, mut server) = runtime.block_on(async {
            let (client, _) = tokio::time::timeout(Duration::from_secs(8), proxy.accept())
                .await
                .unwrap()
                .unwrap();
            let server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            (client, server)
        });
        runtime.spawn(async move { tokio::io::copy_bidirectional(&mut client, &mut server).await })
    };
    let link = bridge();
    let (dest, _) = trial_alias(2);
    a.block_ack();
    let q = a.cli(&["ask", &dest, "before cut"]);
    let id = q["id"].as_str().unwrap();
    until(|| b.cli(&["inbox"])[0]["id"] == id);
    until(|| b.cli(&["diagnose", id])["request"]["notices"]["ask"] == "queued");
    assert_eq!(b.cli(&["inbox"])[0]["id"], id);
    link.abort();
    let _ = runtime.block_on(link);
    b.cli(&["reply", id, "after cut"]);
    until(|| {
        b.db()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM transfers WHERE retry_at>0)",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    });
    assert_eq!(a.cli(&["get", id])["answer"], Value::Null);
    assert_eq!(
        b.db()
            .query_row(
                "SELECT count(*) FROM transfers WHERE retry_at>0 AND delivered=0",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    let link = bridge();
    a.resume_ack();
    until(|| a.cli(&["diagnose", id])["request"]["notices"]["reply"] == "queued");
    assert_eq!(a.cli(&["get", id])["answer"], "after cut");
    for (node, kind) in [(&a, "reply"), (&b, "ask")] {
        let log = events(node);
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains(&format!("{kind} {id}")));
    }
    link.abort();
}

// Independent client with no ACL of its own. Only the daemon enforces the policy.
async fn client(port: u16, ca: &Path, identity: Option<&Path>) -> zenoh::Result<zenoh::Session> {
    let mut tls = json!({"root_ca_certificate":ca,"verify_name_on_connect":true});
    if let Some(dir) = identity {
        tls["enable_mtls"] = json!(true);
        tls["connect_certificate"] = json!(dir.join("node.pem"));
        tls["connect_private_key"] = json!(dir.join("node.key"));
    }
    let settings = json!({
        "mode":"client",
        "connect":{"endpoints":[format!("tls/127.0.0.1:{port}")],"timeout_ms":0,"exit_on_failure":true},
        "transport":{"link":{"protocols":["tls"],"tls":tls}},
        "scouting":{"multicast":{"enabled":false},"gossip":{"enabled":false}}
    });
    let cfg = zenoh::Config::from_json5(&settings.to_string()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), zenoh::open(cfg).into_future())
        .await
        .expect("TLS connection timed out")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mutual_tls_and_certificate_acl() {
    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut a = Node::new(root.path(), "alpha", json!({"listen":port}));
    let ca = a.path.join("ca.pem");
    let beta = root.path().join("beta");
    let gamma = root.path().join("gamma");
    let foreign = root.path().join("foreign/beta");
    for (dir, name) in [(&beta, "beta"), (&gamma, "gamma"), (&foreign, "beta")] {
        fs::create_dir_all(dir).unwrap();
        support::issue(dir, name);
    }
    a.start();
    let allowed = client(port, &ca, Some(&beta)).await.unwrap();
    assert!(
        client(port, &ca, None).await.is_err(),
        "client certificate required"
    );
    assert!(
        client(port, &ca, Some(&foreign)).await.is_err(),
        "untrusted client CA"
    );
    assert!(
        client(port, &foreign.join("ca.pem"), Some(&beta))
            .await
            .is_err(),
        "untrusted server CA"
    );
    let other = client(port, &ca, Some(&gamma)).await.unwrap();

    let key = "ual/v1/alpha/deliver";
    let id = "0123456789abcdef0123456789abcdef";
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let message = |from: &str| {
        json!({"id":id,"from":from,"to":"alpha","kind":"ask","expires":expires,"text":"test"})
            .to_string()
    };
    async fn send(session: &zenoh::Session, key: &str, data: String) -> Option<String> {
        let replies = session
            .get(key)
            .payload(data)
            .timeout(Duration::from_secs(1))
            .await
            .unwrap();
        let reply = replies.recv_async().await.ok()?;
        reply
            .result()
            .ok()
            .map(|s| s.payload().try_to_string().unwrap().into_owned())
    }
    assert_eq!(send(&other, key, message("beta")).await, None);
    assert_eq!(
        send(&allowed, "ual/v1/other/deliver", message("beta")).await,
        None
    );
    assert_eq!(send(&allowed, key, message("gamma")).await, None);
    assert_eq!(a.cli(&["inbox"]), json!([]));
    assert_eq!(
        send(&allowed, key, message("beta")).await,
        Some(format!("ask:{id}"))
    );
    assert_eq!(a.cli(&["inbox"])[0]["id"], id);
    // The foreign CN cannot collect a transfer even by declaring the correct key.
    let dest = "ual/v1/beta/deliver";
    let denied = other.declare_queryable(dest).await.unwrap();
    let q = a.cli(&["ask", "beta", "for beta"]);
    let outgoing = q["id"].as_str().unwrap();
    until(|| {
        a.db()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM transfers WHERE retry_at>0)",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    });
    assert_eq!(a.cli(&["get", outgoing])["notifications"]["ask"], "pending");
    let accepted = allowed.declare_queryable(dest).await.unwrap();
    let delivery = tokio::time::timeout(Duration::from_secs(6), accepted.recv_async())
        .await
        .unwrap()
        .unwrap();
    let payload: Value = serde_json::from_slice(&delivery.payload().unwrap().to_bytes()).unwrap();
    assert_eq!(payload["id"], outgoing);
    delivery
        .reply(dest, format!("ask:{outgoing}"))
        .await
        .unwrap();
    // Complete the query so Zenoh can release the consolidated response.
    drop(delivery);
    until(|| a.cli(&["get", outgoing])["notifications"]["ask"] == "delivered");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), denied.recv_async())
            .await
            .is_err()
    );
    other.close().await.unwrap();
    allowed.close().await.unwrap();
}

#[test]
fn credentials_fail_closed() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let (a, b) = pair(root.path());
    let rejected = |reason: &str| {
        let out = a.command().arg("daemon").output().unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
        assert!(!a.path.join("ual.sock").exists());
    };
    let key = a.path.join("node.key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    rejected("private regular file");
    fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::copy(b.path.join("node.key"), a.path.join("node.key")).unwrap();
    rejected("cannot initialize Zenoh TLS");
    fs::copy(b.path.join("node.pem"), a.path.join("node.pem")).unwrap();
    rejected("CN must match");
    fs::remove_file(a.path.join("ca.pem")).unwrap();
    rejected("missing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_checks_certified_source_node_and_mailbox_owner() {
    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let sockets = ["alpha", "beta", "gamma"].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let [port, b, c] = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let mut a = Node::new(root.path(), "alpha", json!({"listen":port}));
    let config = json!({"actor":"alpha","ipc":true,"zenoh":{"mesh":{
        "node":"alpha","ports":{"alpha":port,"beta":b,"gamma":c},
        "owners":{"alpha":"alpha","bob":"beta","carol":"gamma"}
    }}});
    fs::write(a.path.join("config"), config.to_string()).unwrap();
    let beta = root.path().join("beta");
    fs::create_dir(&beta).unwrap();
    support::issue(&beta, "beta");
    drop(sockets);
    a.start();
    let peer = client(port, &a.path.join("ca.pem"), Some(&beta))
        .await
        .unwrap();
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    for (source, from, to, ok) in [
        ("gamma", "carol", "alpha", false),
        ("beta", "carol", "alpha", false),
        ("beta", "bob", "carol", false),
        ("beta", "bob", "alpha", true),
    ] {
        let data = json!({"id":"10000000000000000000000000000000","from":from,"to":to,"text":"test","expires":expires,"kind":"ask"});
        let replies = peer
            .get(format!("ual/v2/{source}/alpha/deliver"))
            .timeout(Duration::from_secs(1))
            .payload(data.to_string())
            .await
            .unwrap();
        let ack = replies.recv_async().await.is_ok_and(|r| r.result().is_ok());
        assert_eq!(ack, ok, "{source} {from} {to}");
        assert_eq!(a.cli(&["inbox"]).as_array().unwrap().len(), usize::from(ok));
    }
    peer.close().await.unwrap();
}

#[test]
fn remote_receipt_survives_offline_peer_and_is_not_an_answer() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let (mut a, mut b) = pair(dir.path());
    a.start();
    b.start();
    let q = a.cli(&["ask", "beta", "one"]);
    let id = q["id"].as_str().unwrap();
    until(|| b.cli(&["inbox"])[0]["id"] == id);
    until(|| a.cli(&["get", id])["notifications"]["ask"] == "delivered");
    a.stop();
    b.cli(&["ack", id]);
    until(|| b.cli(&["diagnose", id])["request"]["transfers"][0]["last_error"].is_string());
    b.stop();
    b.start();
    a.start();
    b.cli(&["recover", id]);
    until(|| a.cli(&["get", id])["notifications"]["ask"] == "fetched");
    assert_eq!(a.cli(&["get", id])["answer"], Value::Null);
    assert_eq!(b.cli(&["inbox"])[0]["acknowledged"], true);
    b.cli(&["reply", id, "done"]);
    until(|| a.cli(&["get", id])["answer"] == "done");
}
