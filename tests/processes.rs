#[cfg(any(unix, windows))]
#[path = "support/sessions.rs"]
mod sessions;
#[cfg(all(unix, feature = "zenoh"))]
mod support;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

struct Lab(TempDir);
impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        for actor in ["a", "b", "c"] {
            fs::write(
                dir.path().join(actor),
                json!({"actor":actor,"sessions":["a","b","c"]}).to_string(),
            )
            .unwrap();
        }
        Self(dir)
    }
    fn command(&self, actor: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_un-agent-link"));
        cmd.current_dir(self.0.path())
            .args(["--config", actor])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        cmd
    }
    fn cli(&self, actor: &str, args: &[&str], input: &str, ok: bool) -> Value {
        let mut child = self.command(actor).args(args).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.success(), ok, "{output:?}");
        let data: Value = serde_json::from_slice(&output.stdout).unwrap();
        if !ok {
            assert!(data["error"].is_string());
        }
        data
    }
    fn mcp(&self, actor: &str) -> Client {
        Self::handshake(self.command(actor).arg("mcp").spawn().unwrap())
    }
    fn transport(mut child: Child) -> Client {
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Client {
            child,
            rx,
            info: Value::Null,
        }
    }
    fn handshake(child: Child) -> Client {
        let mut client = Self::transport(child);
        client.send(json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}));
        let info = client.recv(0);
        assert_eq!(info["serverInfo"]["name"], "UN-AgentLink");
        assert_eq!(info["serverInfo"]["title"], "U.N. AgentLink");
        assert!(info["capabilities"]["tools"].is_object());
        client.info = info;
        client.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        client
    }
}

struct Client {
    info: Value,
    child: Child,
    rx: Receiver<String>,
}
impl Client {
    fn send(&mut self, msg: Value) {
        writeln!(self.child.stdin.as_mut().unwrap(), "{msg}").unwrap();
    }
    fn recv(&self, id: u64) -> Value {
        let line = self.rx.recv_timeout(Duration::from_secs(8)).unwrap();
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["jsonrpc"], "2.0");
        assert_eq!(msg["id"], id, "{msg}");
        assert!(msg["result"].is_object(), "{msg}");
        msg["result"].clone()
    }
    fn request(&mut self, id: u64, name: &str, args: Value) {
        self.send(json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}));
    }
    fn rows(&self, id: u64) -> Vec<Value> {
        let result = self.recv(id);
        assert_ne!(result["isError"], true, "{result}");
        result["content"]
            .as_array()
            .unwrap()
            .iter()
            .map(|block| {
                assert_eq!(block["type"], "text");
                serde_json::from_str(block["text"].as_str().unwrap()).unwrap()
            })
            .collect()
    }
    fn close(mut self) {
        self.child.stdin.take();
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(4),
                "MCP failed to exit on EOF"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn cli_to_mcp_with_restart_and_errors() {
    let lab = Lab::new();
    assert_eq!(lab.cli("a", &["list"], "", true)["self"], "a");
    let mut b = lab.mcp("b");
    b.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}));
    let list = b.recv(1);
    let tools = list["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 11);
    for name in [
        "announce",
        "participants",
        "ask",
        "inbox",
        "reply",
        "progress",
        "result",
        "ack",
        "diagnose",
        "recover",
    ] {
        let tool = tools.iter().find(|t| t["name"] == name).unwrap();
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
    let text = "相談🐇\n引用「$()」";
    let q = lab.cli("a", &["ask", "b"], text, true);
    let id = q["id"].as_str().unwrap();
    lab.cli("c", &["get", id], "", false);
    lab.cli("c", &["reply", id, "no"], "", false);
    lab.cli("c", &["ask", "b", "second"], "", true);
    b.request(2, "inbox", json!({}));
    let items = b.rows(2);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["body"], text);
    assert_eq!(items[1]["body"], "second");
    b.request(3, "reply", json!({"request_id":id,"answer":"回答"}));
    assert_eq!(b.rows(3), [json!({"answered":id})]);
    b.close();
    let mut b = lab.mcp("b");
    b.request(4, "reply", json!({"request_id":id,"answer":"duplicate"}));
    assert_eq!(b.recv(4)["isError"], true);
    b.request(5, "participants", json!({"actor":"a"}));
    assert_eq!(b.recv(5)["isError"], true);
    b.request(6, "participants", json!({}));
    assert_eq!(b.rows(6)[0]["self"], "b");
    assert_eq!(
        lab.cli("a", &["get", id, "--wait", "2"], "", true)["answer"],
        "回答"
    );
    b.close();
}

#[test]
fn mcp_waits_without_blocking_other_calls_or_cli() {
    let lab = Lab::new();
    let mut a = lab.mcp("a");
    a.request(1, "ask", json!({"to":"b","question":"test"}));
    let q = a.rows(1);
    let id = q[0]["id"].as_str().unwrap();
    a.request(2, "result", json!({"request_id":id,"wait_seconds":5}));
    a.request(3, "participants", json!({}));
    assert_eq!(a.rows(3)[0]["self"], "a");
    assert_eq!(lab.cli("b", &["inbox"], "", true)[0]["id"], id);
    lab.cli("b", &["reply", id], "受信した\r\n", true);
    assert_eq!(a.rows(2)[0]["answer"], "受信した");
    a.close();
}

#[test]
fn two_servers_and_empty_inbox() {
    let lab = Lab::new();
    let mut a = lab.mcp("a");
    let mut b = lab.mcp("b");
    b.request(1, "inbox", json!({"wait_seconds":5}));
    a.request(1, "ask", json!({"to":"b","question":"hello"}));
    let q = a.rows(1);
    let id = &q[0]["id"];
    assert_eq!(b.rows(1)[0]["id"], *id);
    b.request(2, "reply", json!({"request_id":id,"answer":"ok"}));
    b.rows(2);
    b.request(3, "inbox", json!({}));
    assert!(b.rows(3).is_empty());
    a.request(2, "result", json!({"request_id":id}));
    assert_eq!(a.rows(2)[0]["answer"], "ok");
    a.close();
    b.close();
}

#[test]
fn competing_cli_processes_commit_one_answer() {
    let lab = Lab::new();
    let q = lab.cli("a", &["ask", "b", "question"], "", true);
    let id = q["id"].as_str().unwrap();
    let mut children =
        ["one", "two"].map(|_| lab.command("b").args(["reply", id]).spawn().unwrap());
    for (child, text) in children.iter_mut().zip(["one", "two"]) {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }
    let status = children.map(|child| child.wait_with_output().unwrap().status.code().unwrap());
    let winner = match status {
        [0, 1] => "one",
        [1, 0] => "two",
        other => panic!("exit codes {other:?}"),
    };
    assert_eq!(lab.cli("a", &["get", id], "", true)["answer"], winner);
}

#[test]
fn invalid_config_fails_before_opening_database() {
    let lab = Lab::new();
    fs::write(
        lab.0.path().join("bad"),
        r#"{"actor":"other","sessions":["a"]}"#,
    )
    .unwrap();
    lab.cli("bad", &["list"], "", false);
    let output = lab
        .command("bad")
        .arg("mcp")
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    assert!(!lab.0.path().join("un-agent-link-rs.sqlite3").exists());
}

#[test]
fn eof_during_long_poll_stops_server() {
    let lab = Lab::new();
    let mut client = lab.mcp("a");
    client.request(1, "inbox", json!({"wait_seconds":30}));
    client.request(2, "participants", json!({}));
    client.rows(2);
    client.close();
}

#[cfg(any(unix, windows))]
struct Daemon(Child);
#[cfg(any(unix, windows))]
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[cfg(any(unix, windows))]
impl Lab {
    fn daemon(&self, file: &str) -> Daemon {
        self.daemon_args(file, &[])
    }
    fn daemon_args(&self, file: &str, args: &[&str]) -> Daemon {
        let mut child = Daemon(self.command(file).arg("daemon").args(args).spawn().unwrap());
        let start = Instant::now();
        loop {
            assert!(child.0.try_wait().unwrap().is_none());
            if self
                .command(file)
                .arg("list")
                .output()
                .unwrap()
                .status
                .success()
            {
                return child;
            }
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(any(unix, windows))]
#[test]
fn local_ipc_and_exclusive_daemon() {
    let lab = Lab::new();
    for actor in ["a", "b"] {
        fs::write(
            lab.0.path().join(actor),
            json!({"actor":actor,"sessions":["a","b"],"ipc":true}).to_string(),
        )
        .unwrap();
    }
    lab.cli("a", &["list"], "", false);
    sessions::enroll(lab.0.path(), &["a", "b"]);
    let _daemon = lab.daemon("a");
    let second = lab
        .command("b")
        .arg("daemon")
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!second.status.success());
    let mut b = lab.mcp("b");
    let q = lab.cli("a", &["ask", "b", "local"], "", true);
    b.request(1, "inbox", json!({}));
    assert_eq!(b.rows(1)[0]["id"], q["id"]);
    b.close();
    assert!(!lab.0.path().join("un-agent-link-rs.sqlite3").exists());
}

#[cfg(all(unix, feature = "zenoh"))]
fn mcp_zenoh_lab() -> Lab {
    let lab = Lab::new();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    for (actor, mode) in [("a", "listen"), ("b", "connect")] {
        let dir = lab.0.path().join(format!("{actor}-dir"));
        fs::create_dir(&dir).unwrap();
        support::issue(&dir, actor);
        fs::write(
            dir.join("cfg"),
            json!({"actor":actor,"sessions":["a","b"],"ipc":true,"zenoh":{(mode):port}})
                .to_string(),
        )
        .unwrap();
    }
    for name in ["a-dir", "b-dir"] {
        sessions::enroll(&lab.0.path().join(name), &["cfg"]);
    }
    lab
}
#[cfg(all(unix, feature = "zenoh"))]
#[test]
fn mcp_over_ipc_and_zenoh() {
    let lab = mcp_zenoh_lab();
    let _a = lab.daemon("a-dir/cfg");
    let _b = lab.daemon("b-dir/cfg");
    let mut a = lab.mcp("a-dir/cfg");
    let mut b = lab.mcp("b-dir/cfg");
    a.request(1, "ask", json!({"to":"b","question":"IPC → Zenoh"}));
    let queued = a.rows(1);
    let id = &queued[0]["id"];
    assert_eq!(queued[0]["transport"], "zenoh");
    b.request(1, "inbox", json!({"wait_seconds":6}));
    assert_eq!(b.rows(1)[0]["id"], *id);
    b.request(2, "reply", json!({"request_id":id,"answer":"Zenoh → IPC"}));
    assert_eq!(b.rows(2)[0]["answered"], *id);
    a.request(2, "result", json!({"request_id":id,"wait_seconds":6}));
    assert_eq!(a.rows(2)[0]["answer"], "Zenoh → IPC");
    a.close();
    b.close();
}

#[cfg(unix)]
#[test]
fn session_signature_binds_actor_body_and_connection() {
    use std::{io::Read, net::Shutdown, os::unix::net::UnixStream};
    let lab = Lab::new();
    let root = lab.0.path();
    for name in ["a", "b", "c"] {
        fs::write(
            root.join(name),
            json!({"actor":name,"sessions":["a","b","c"],"ipc":true}).to_string(),
        )
        .unwrap();
    }
    sessions::enroll(root, &["a", "b"]);
    let _daemon = lab.daemon("a");
    lab.cli("a", &["session-keygen"], "", false);
    lab.cli("c", &["list"], "", false);
    fs::copy(root.join("a.session.key"), root.join("c.session.key")).unwrap();
    lab.cli("c", &["inbox"], "", false);
    let key =
        ring::signature::Ed25519KeyPair::from_pkcs8(&fs::read(root.join("a.session.key")).unwrap())
            .unwrap();
    let connect = || {
        let mut conn = UnixStream::connect(root.join("ual.sock")).unwrap();
        let mut nonce = [0; 32];
        conn.read_exact(&mut nonce).unwrap();
        (conn, nonce)
    };
    let request = |actor: &str, text: &str| {
        serde_json::to_vec(&(
            actor,
            json!({"ask":{"to":"b","question":text}}),
            Duration::ZERO,
        ))
        .unwrap()
    };
    let send = |mut conn: UnixStream, sig: &[u8], body: &[u8]| {
        conn.write_all(sig).unwrap();
        conn.write_all(body).unwrap();
        conn.shutdown(Shutdown::Write).unwrap();
        serde_json::from_reader::<_, Value>(conn).unwrap()
    };
    let body = request("a", "one");
    let sign =
        |nonce: &[u8; 32]| key.sign(&[b"UN-AgentLink/IPC/1\0".as_slice(), nonce, &body].concat());
    let (conn, nonce) = connect();
    let sig = sign(&nonce);
    assert!(send(conn, sig.as_ref(), &body)["Ok"].is_array());
    let (conn, fresh) = connect();
    assert_ne!(nonce, fresh);
    assert!(send(conn, sig.as_ref(), &body)["Err"].is_string());
    for changed in [request("a", "changed"), request("c", "one")] {
        let (conn, n) = connect();
        assert!(send(conn, sign(&n).as_ref(), &changed)["Err"].is_string());
    }
    let inbox = lab.cli("b", &["inbox"], "", true);
    assert_eq!(inbox.as_array().unwrap().len(), 1);
    assert_eq!(inbox[0]["body"], "one");
    // The actor is registered, but the private key belongs to a different session.
    fs::copy(root.join("a.session.key"), root.join("b.session.key")).unwrap();
    lab.cli("b", &["inbox"], "", false);
    let mut b = lab.mcp("b");
    b.request(1, "participants", json!({}));
    assert_eq!(b.recv(1)["isError"], true);
    b.close();
}

#[cfg(all(unix, feature = "zenoh"))]
#[test]
fn three_nodes_six_sessions() {
    use std::net::TcpListener;
    let lab = Lab::new();
    let nodes = ["east", "north", "west"];
    let listeners = nodes.map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let ports = nodes
        .iter()
        .zip(&listeners)
        .map(|(n, l)| (n.to_string(), json!(l.local_addr().unwrap().to_string())))
        .collect::<serde_json::Map<_, _>>();
    let owners = json!({"alice":"east","amy":"east","bob":"north","ben":"north","carol":"west","chen":"west"});
    for (node, names) in
        nodes
            .into_iter()
            .zip([["alice", "amy"], ["bob", "ben"], ["carol", "chen"]])
    {
        let dir = lab.0.path().join(node);
        fs::create_dir(&dir).unwrap();
        support::issue(&dir, node);
        for name in names {
            fs::write(dir.join(name),json!({"actor":name,"ipc":true,"zenoh":{"mesh":{"node":node,"ports":ports,"order":["north","east","west"],"owners":owners}}}).to_string()).unwrap();
        }
        sessions::enroll(&dir, &names);
    }
    drop(listeners);
    let west = lab.daemon("west/carol");
    let _east = lab.daemon("east/alice");
    let _north = lab.daemon("north/bob");
    lab.cli("east/alice", &["--role", "editor", "list"], "", true);
    let start = Instant::now();
    while lab.cli("north/bob", &["list"], "", true)["recent"]["alice"]["role"] != "editor" {
        assert!(start.elapsed() < Duration::from_secs(12));
        thread::sleep(Duration::from_millis(100));
    }
    let ask = |sender: &str, dest: &str| {
        let q = lab.cli(sender, &["ask", dest, "hello 🐇"], "", true);
        q["id"].as_str().unwrap().to_owned()
    };
    let check = |sender: &str, recipient: &str, id: &str| {
        let mut client = lab.mcp(recipient);
        client.request(1, "inbox", json!({"wait_seconds":6}));
        let rows = client.rows(1);
        assert_eq!(rows.len(), 1, "{recipient}");
        assert_eq!(rows[0]["id"], id);
        client.request(2, "reply", json!({"request_id":id,"answer":"OK"}));
        assert_eq!(client.rows(2)[0]["answered"], id);
        client.close();
        assert_eq!(
            lab.cli(sender, &["get", id, "--wait", "6"], "", true)["answer"],
            "OK"
        );
    };
    let id = ask("east/alice", "bob");
    let second = ask("west/chen", "ben");
    check("west/chen", "north/ben", &second);
    lab.cli("north/ben", &["reply", &id, "wrong"], "", false);
    check("east/alice", "north/bob", &id);
    lab.cli("east/amy", &["get", &id], "", false);
    let local = ask("east/amy", "alice");
    check("east/amy", "east/alice", &local);
    let third = ask("north/ben", "carol");
    check("north/ben", "west/carol", &third);
    for (src, dst) in [("east", "alice"), ("north", "bob"), ("west", "carol")] {
        for (peer, actor) in [("east", "alice"), ("north", "bob"), ("west", "carol")] {
            if src != peer {
                let sender = format!("{src}/{dst}");
                let q = ask(&sender, actor);
                check(&sender, &format!("{peer}/{actor}"), &q);
            }
        }
    }
    drop(west);
    let pending = ask("east/amy", "chen");
    let live = ask("north/bob", "amy");
    check("north/bob", "east/amy", &live);
    let _west = lab.daemon("west/carol");
    check("east/amy", "west/chen", &pending);
    let endpoints = ["east/alice", "north/bob", "west/carol"];
    let ids = [1, 2, 3].map(|n| uuid::Uuid::from_u128(n).to_string());
    for (i, app) in ["codex", "antigravity", "claude"].into_iter().enumerate() {
        let path = lab.0.path().join(endpoints[i]);
        let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        cfg["client"] = json!({"app":app,"machine":nodes[i],"session":ids[i]});
        cfg["reply_language"] = json!("es-MX");
        fs::write(path, cfg.to_string()).unwrap();
    }
    for (i, j, to) in [(0, 1, "bob"), (1, 2, "carol"), (2, 0, "alice")] {
        let mut src = lab.mcp(endpoints[i]);
        let mut dst = lab.mcp(endpoints[j]);
        assert!(src.info["instructions"].as_str().unwrap().contains("es-MX"));
        src.request(
            1,
            "ask",
            json!({"session":ids[i],"to":to,"question":"mesh"}),
        );
        let id = src.rows(1)[0]["id"].clone();
        dst.request(1, "inbox", json!({"session":ids[j],"wait_seconds":6}));
        assert_eq!(dst.rows(1)[0]["id"], id);
        dst.request(3, "ack", json!({"session":ids[j],"request_id":id}));
        assert_ne!(dst.recv(3)["isError"], true);
        dst.request(
            2,
            "reply",
            json!({"session":ids[j],"request_id":id,"answer":"done"}),
        );
        assert_eq!(dst.rows(2)[0]["answered"], id);
        src.request(
            2,
            "result",
            json!({"session":ids[i],"request_id":id,"wait_seconds":6}),
        );
        assert_eq!(src.rows(2)[0]["answer"], "done");
        src.close();
        dst.close();
    }
}

#[cfg(unix)]
#[test]
fn key_revocation_and_duplicate_enrollment() {
    let lab = Lab::new();
    let root = lab.0.path();
    for name in ["a", "b"] {
        fs::write(
            root.join(name),
            json!({"actor":name,"sessions":["a","b"],"ipc":true}).to_string(),
        )
        .unwrap();
    }
    sessions::enroll(root, &["a", "b"]);
    let auth = root.join("authorized.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o660)).unwrap();
        let out = lab.command("a").arg("daemon").output().unwrap();
        assert!(!out.status.success());
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut keys: Value = serde_json::from_slice(&fs::read(&auth).unwrap()).unwrap();
    let daemon = lab.daemon("a");
    lab.cli("b", &["list"], "", true);
    drop(daemon);
    keys["b"] = keys["a"].clone();
    fs::write(&auth, keys.to_string()).unwrap();
    let out = lab
        .command("a")
        .arg("daemon")
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    keys.as_object_mut().unwrap().remove("b");
    fs::write(&auth, keys.to_string()).unwrap();
    let _daemon = lab.daemon("a");
    lab.cli("b", &["list"], "", false);
    lab.cli("a", &["list"], "", true);
}

#[cfg(target_os = "linux")]
mod apps {
    use super::*;
    use ring::rand::{SecureRandom, SystemRandom};
    const BIN: &str = env!("CARGO_BIN_EXE_un-agent-link");

    fn password() -> String {
        let mut random = [0; 24];
        SystemRandom::new().fill(&mut random).unwrap();
        random
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
            + "\n"
    }

    fn issue(lab: &Lab, dir: &str, name: &str, pass: &str) -> Value {
        let file = format!("{dir}/{name}");
        fs::write(
            lab.0.path().join(&file),
            json!({"app":name,"ipc":true}).to_string(),
        )
        .unwrap();
        lab.cli(&file, &["app-keygen", "--passphrase-stdin"], pass, true)
    }

    fn launch(lab: &Lab, file: &str, pass: &str) -> Client {
        launch_cmd(lab, file, pass, "mcp")
    }
    fn launch_cmd(lab: &Lab, file: &str, pass: &str, cmd: &str) -> Client {
        let mut child = lab
            .command(file)
            .args(["app-run", "--passphrase-stdin", BIN, "--config", file, cmd])
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(pass.as_bytes())
            .unwrap();
        Lab::handshake(child)
    }

    fn address(client: &mut Client) -> String {
        client.request(1, "participants", json!({}));
        client.rows(1)[0]["self"].as_str().unwrap().to_owned()
    }

    #[test]
    fn dedicated_native_profile_rejects_concurrent_registration_and_old_notices() {
        use std::os::unix::fs::PermissionsExt;
        let lab = Lab::new();
        let root = lab.0.path();
        fs::write(
            root.join("a"),
            json!({"actor":"a","ipc":true,"sessions":["a"]}).to_string(),
        )
        .unwrap();
        sessions::enroll(root, &["a"]);
        let pass = password();
        let keys = issue(&lab, ".", "editor", &pass);
        sessions::registry(root.join("apps.json"), keys.to_string()).unwrap();
        fs::create_dir(root.join("codex-home")).unwrap();
        let bin = root.join("receiver");
        fs::write(
            &bin,
            r#"#!/bin/sh
echo "$5" >>events
echo "Queued message $3 for thread $3."
"#,
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("routes"),json!([{"app":"editor","adapter":"codex","executable":bin,"target":uuid::Uuid::from_u128(1).to_string()}]).to_string()).unwrap();
        let _daemon = lab.daemon_args("a", &["--notifications", "routes"]);
        let mut one = launch(&lab, "editor", &pass);
        let old = address(&mut one);
        let mut other = lab
            .command("editor")
            .args([
                "app-run",
                "--passphrase-stdin",
                BIN,
                "--config",
                "editor",
                "list",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        other
            .stdin
            .take()
            .unwrap()
            .write_all(pass.as_bytes())
            .unwrap();
        let out = other.wait_with_output().unwrap();
        assert!(
            !out.status.success()
                && String::from_utf8_lossy(&out.stderr).contains("already active")
        );
        lab.cli("a", &["ask", &old, "first"], "", true);
        let events = root.join("codex-home/events");
        let start = Instant::now();
        while !events.exists() {
            assert!(start.elapsed() < Duration::from_secs(6));
            thread::sleep(Duration::from_millis(50));
        }
        one.close();
        let mut two = launch(&lab, "editor", &pass);
        let fresh = address(&mut two);
        assert_ne!(old, fresh);
        lab.cli("a", &["ask", &old, "gone"], "", false);
        thread::sleep(Duration::from_millis(700));
        assert_eq!(fs::read_to_string(events).unwrap().lines().count(), 1);
        two.close();
    }
    #[test]
    fn channel_is_bound_to_one_live_registration() {
        let lab = Lab::new();
        let root = lab.0.path();
        fs::write(
            root.join("a"),
            json!({"actor":"a","ipc":true,"sessions":["a"]}).to_string(),
        )
        .unwrap();
        sessions::enroll(root, &["a"]);
        let pass = password();
        let keys = issue(&lab, ".", "editor", &pass);
        sessions::registry(root.join("apps.json"), keys.to_string()).unwrap();
        fs::write(
            root.join("routes"),
            json!([{"app":"editor","adapter":"channel"}]).to_string(),
        )
        .unwrap();
        let _daemon = lab.daemon_args("a", &["--notifications", "routes"]);
        let start = || launch_cmd(&lab, "editor", &pass, "claude-channel");
        let mut first = start();
        let mut second = start();
        let a = address(&mut first);
        let b = address(&mut second);
        first.request(2, "notifications", json!({"enabled":false}));
        assert_eq!(first.rows(2)[0]["enabled"], false);
        lab.cli("a", &["ask", &a, "secret"], "", true);
        let id = lab.cli("a", &["ask", &b, "secret"], "", true);
        let event = second.rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(event.contains(id["id"].as_str().unwrap()) && !event.contains("secret"));
        assert!(first.rx.recv_timeout(Duration::from_millis(500)).is_err());
        first.close();
        let mut third = start();
        assert_ne!(address(&mut third), a);
        assert!(third.rx.recv_timeout(Duration::from_millis(700)).is_err());
        lab.cli("a", &["ask", &a, "gone"], "", false);
        second.close();
        third.close();
    }

    #[test]
    fn application_isolation_and_registration() {
        use std::os::unix::fs::PermissionsExt;
        let lab = Lab::new();
        let root = lab.0.path();
        fs::write(
            root.join("a"),
            json!({"actor":"a","ipc":true,"sessions":["a"]}).to_string(),
        )
        .unwrap();
        sessions::enroll(root, &["a"]);
        let pass = password();
        let second = password();
        let mut keys = issue(&lab, ".", "editor", &pass);
        let terminal = issue(&lab, ".", "terminal", &second);
        keys["terminal"] = terminal["terminal"].clone();
        sessions::registry(root.join("apps.json"), keys.to_string()).unwrap();
        let _daemon = lab.daemon("a");
        let secret = root.join("editor.app.key");
        assert_eq!(
            fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!root.join("editor.session.key").exists());
        let args = [
            "app-run",
            "--passphrase-stdin",
            BIN,
            "--config",
            "editor",
            "list",
        ];
        let rejected = |app: &str, password: &str| {
            let mut child = lab
                .command(app)
                .args(args)
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(password.as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(!out.status.success());
            assert!(!out.stderr.is_empty());
            out.stdout
        };
        assert!(rejected("editor", &second).is_empty());
        lab.cli("editor", &["list"], "", false);
        let mut editor = launch(&lab, "editor", &pass);
        let id = address(&mut editor);
        assert!(id.starts_with("~local/editor/"));
        lab.cli("editor", &["list"], "", false);
        // Same uid, different launch tree. No access to the active editor key.
        let denied: Value = serde_json::from_slice(&rejected("terminal", &second)).unwrap();
        assert_eq!(denied["error"], "no session for this application");
        let mut terminal = launch(&lab, "terminal", &second);
        let other = address(&mut terminal);
        assert!(other.starts_with("~local/terminal/"));
        let mut another = launch(&lab, "editor", &pass);
        assert_ne!(address(&mut another), id);
        let q = lab.cli("a", &["ask", &id, "hello"], "", true);
        another.request(2, "reply", json!({"request_id":q["id"],"answer":"wrong"}));
        assert_eq!(another.recv(2)["isError"], true);
        editor.request(2, "inbox", json!({}));
        assert_eq!(editor.rows(2)[0]["id"], q["id"]);
        editor.close();
        lab.cli("a", &["ask", &id, "closed"], "", false);
        terminal.close();
        another.close();
        assert_eq!(
            lab.cli("a", &["list"], "", true)["registered"],
            json!(["a"])
        );
        let mut bytes = fs::read(&secret).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&secret, bytes).unwrap();
        assert!(rejected("editor", &pass).is_empty());
    }

    #[cfg(feature = "zenoh")]
    #[test]
    fn dynamic_sessions_over_mutual_tls() {
        exercise(false);
    }

    #[cfg(feature = "zenoh")]
    #[test]
    fn mesh_without_fixed_mailboxes() {
        exercise(true);
    }

    #[cfg(feature = "zenoh")]
    fn exercise(mesh: bool) {
        let lab = Lab::new();
        let listeners = [0, 1].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let [port, west_port] = listeners.each_ref().map(|l| l.local_addr().unwrap().port());
        let pass = password();
        for (node, mode) in [("east", "listen"), ("west", "connect")] {
            let root = lab.0.path().join(node);
            fs::create_dir(&root).unwrap();
            support::issue(&root, node);
            let config = if mesh {
                json!({"ipc":true,"zenoh":{"mesh":{"node":node,"ports":{"east":port,"west":west_port}}}})
            } else {
                json!({"actor":node,"sessions":["east","west"],"ipc":true,"zenoh":{(mode):port}})
            };
            fs::write(root.join("cfg"), config.to_string()).unwrap();
            if !mesh {
                sessions::enroll(&root, &["cfg"]);
            }
            let keys = issue(&lab, node, "writer", &pass);
            sessions::registry(root.join("apps.json"), keys.to_string()).unwrap();
        }
        drop(listeners);
        let start = |node: &str| {
            let mut child = Daemon(
                lab.command(&format!("{node}/cfg"))
                    .arg("daemon")
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(6);
            while !lab.0.path().join(node).join("ual.sock").exists() {
                assert!(child.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
                thread::sleep(Duration::from_millis(50));
            }
            child
        };
        let _east = start("east");
        let _west = start("west");
        let mut a = launch(&lab, "east/writer", &pass);
        let mut b = launch(&lab, "west/writer", &pass);
        let alice = address(&mut a);
        let bob = address(&mut b);
        let wait = |client: &mut Client, name: &str, expected: bool| {
            let start = Instant::now();
            loop {
                client.request(9, "participants", json!({}));
                let info = &client.rows(9)[0];
                if info["registered"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|s| s == name)
                    == expected
                {
                    assert_eq!(info["recent"][name]["expires"].is_number(), expected);
                    break;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "remote discovery"
                );
                thread::sleep(Duration::from_millis(100));
            }
        };
        wait(&mut a, &bob, true);
        wait(&mut b, &alice, true);
        a.request(2, "ask", json!({"to":bob,"question":"相談"}));
        let q = a.rows(2);
        b.request(2, "inbox", json!({"wait_seconds":6}));
        assert_eq!(b.rows(2)[0]["sender"], alice);
        b.request(3, "reply", json!({"request_id":q[0]["id"],"answer":"回答"}));
        b.rows(3);
        a.request(
            3,
            "result",
            json!({"request_id":q[0]["id"],"wait_seconds":6}),
        );
        assert_eq!(a.rows(3)[0]["answer"], "回答");
        b.close();
        wait(&mut a, &bob, false);
        a.close();
    }
}

#[cfg(windows)]
#[test]
fn windows_protected_keys_and_dynamic_mcp() {
    let lab = Lab::new();
    let root = lab.0.path();
    for actor in ["a", "b"] {
        fs::write(
            root.join(actor),
            json!({"actor":actor,"ipc":true,"sessions":["a","b"]}).to_string(),
        )
        .unwrap();
    }
    sessions::enroll(root, &["a", "b"]);
    let key = root.join("a.session.key");
    let original = fs::read(&key).unwrap();
    assert!(ring::signature::Ed25519KeyPair::from_pkcs8(&original).is_err());
    lab.cli("a", &["session-keygen"], "", false);
    assert_eq!(fs::read(&key).unwrap(), original);
    fs::write(root.join("app"), r#"{"app":"editor","ipc":true}"#).unwrap();
    let pass = "disposable test secret\r\n";
    let public = lab.cli("app", &["app-keygen", "--passphrase-stdin"], pass, true);
    sessions::registry(root.join("apps.json"), public.to_string()).unwrap();
    assert!(
        !fs::read(root.join("app.app.key"))
            .unwrap()
            .starts_with(b"UALAPP01")
    );
    fs::write(
        root.join("routes"),
        json!([{"app":"editor","adapter":"channel"}]).to_string(),
    )
    .unwrap();
    let _daemon = lab.daemon_args("a", &["--notifications", "routes"]);
    fs::copy(root.join("b.session.key"), &key).unwrap();
    assert!(
        lab.cli("a", &["list"], "", false)["error"]
            .as_str()
            .unwrap()
            .contains("DPAPI")
    );
    let mut damaged = original.clone();
    let n = damaged.len();
    damaged[n - 1] ^= 1;
    fs::write(&key, damaged).unwrap();
    lab.cli("a", &["list"], "", false);
    fs::write(&key, original).unwrap();
    let launch = |input: &str, command: &str| {
        let mut child = lab
            .command("app")
            .args(["app-run", "--passphrase-stdin", command])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child
    };
    let bad = launch("incorrect test input\n", "list")
        .wait_with_output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    let mut client = Lab::handshake(launch(pass, "claude-channel"));
    client.request(1, "participants", json!({}));
    let actor = client.rows(1)[0]["self"].as_str().unwrap().to_owned();
    assert!(actor.contains("/editor/"));
    let q = lab.cli("a", &["ask", &actor, "dynamic"], "", true);
    let event = client.rx.recv_timeout(Duration::from_secs(8)).unwrap();
    assert!(event.contains(q["id"].as_str().unwrap()) && !event.contains("dynamic"));
    client.request(2, "inbox", json!({}));
    assert_eq!(client.rows(2)[0]["id"], q["id"]);
    client.close();
    assert_eq!(
        lab.cli("a", &["list"], "", true)["registered"],
        json!(["a", "b"])
    );
}

#[test]
fn retry_receipt_and_private_diagnostics_across_cli_and_mcp() {
    let lab = Lab::new();
    lab.cli("a", &["db-check"], "", false);
    assert!(!lab.0.path().join("un-agent-link-rs.sqlite3").exists());
    let q = lab.cli(
        "a",
        &["ask", "--retry-key", "retry-secret", "b"],
        "secret-question",
        true,
    );
    let id = q["id"].as_str().unwrap();
    let mut a = lab.mcp("a");
    a.request(
        1,
        "ask",
        json!({"to":"b","question":"secret-question","retry_key":"retry-secret"}),
    );
    assert_eq!(a.rows(1)[0]["id"], id);
    lab.cli(
        "a",
        &["ask", "--retry-key", "retry-secret", "b", "wrong"],
        "",
        false,
    );
    lab.cli("c", &["ack", id], "", false);
    lab.cli("c", &["diagnose", id], "", false);
    lab.cli("c", &["recover", id], "", false);
    let mut b = lab.mcp("b");
    b.request(1, "ack", json!({"request_id":id}));
    assert_eq!(b.rows(1)[0]["acknowledged"], id);
    lab.cli("b", &["ack", id], "", true);
    a.request(2, "diagnose", json!({"request_id":id}));
    let info = &a.rows(2)[0];
    assert_eq!(info["request"]["notices"]["ask"], "fetched");
    assert!(!info.to_string().contains("secret"));
    b.request(2, "recover", json!({"request_id":id}));
    assert_eq!(b.rows(2)[0]["rescheduled"], 0);
    a.close();
    b.close();
    assert_eq!(lab.cli("a", &["db-check"], "", true)["db_version"], 3);
}

#[cfg(any(unix, windows))]
fn supervised_lab() -> Lab {
    let lab = Lab::new();
    let root = lab.0.path();
    for name in ["a", "b", "ops"] {
        fs::write(root.join(name),json!({"actor":name,"sessions":if name=="ops"{vec!["ops"]}else{vec!["a","b"]},"ipc":true}).to_string()).unwrap();
    }
    sessions::enroll(root, &["a", "b"]);
    let key = lab.cli("ops", &["session-keygen"], "", true);
    sessions::registry(root.join("operators.json"), key.to_string()).unwrap();
    lab
}

#[cfg(any(unix, windows))]
#[test]
fn interrupted_maintenance_preserves_intake_and_reconciliation() {
    let lab = supervised_lab();
    let op = |action| lab.cli("ops", &["operator", action], "", true);
    let ask = [
        "ask",
        "--retry-key",
        "before-update",
        "b",
        "private question",
    ];
    let blocked = || {
        let result = lab.cli("a", &["ask", "b", "later"], "", false);
        assert!(result["error"].as_str().unwrap().contains("INTAKE_PAUSED"));
    };
    let id = {
        let _daemon = lab.daemon("a");
        let id = lab.cli("a", &ask, "", true)["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(op("pause")["drain"]["unanswered"], 1);
        id
    };
    // Dropping the child forces an abrupt stop at each maintenance boundary.
    {
        let _daemon = lab.daemon("a");
        assert_eq!(op("status")["mode"], "draining");
        blocked();
        let pending = op("unresolved");
        assert_eq!(pending["entries"][0]["id"], id);
        assert!(!pending.to_string().contains("private question"));
        lab.cli("b", &["ack", &id], "", true);
        lab.cli("b", &["reply", &id, "saved"], "", true);
        assert_eq!(lab.cli("a", &["get", &id], "", true)["answer"], "saved");
        assert_eq!(op("unresolved")["entries"], json!([]));
        assert_eq!(op("freeze")["mode"], "frozen");
    }
    assert_eq!(lab.cli("a", &["db-check"], "", true)["db_version"], 3);
    {
        let _daemon = lab.daemon("a");
        assert_eq!(op("status")["mode"], "frozen");
        lab.cli("ops", &["operator", "resume"], "", false);
        assert_eq!(op("thaw")["mode"], "draining");
        blocked();
    }
    let _daemon = lab.daemon("a");
    assert_eq!(op("status")["mode"], "draining");
    blocked();
    assert_eq!(op("unresolved")["entries"], json!([]));
    assert_eq!(op("resume")["mode"], "open");
    assert_eq!(lab.cli("a", &ask, "", true)["id"], id);
    assert_eq!(lab.cli("a", &["get", &id], "", true)["answer"], "saved");
    assert_eq!(lab.cli("b", &["inbox"], "", true), json!([]));
}

#[test]
#[cfg(any(unix, windows))]
fn operator_key_cannot_read_mail_and_mcp_cannot_bypass_pause() {
    let lab = supervised_lab();
    let _daemon = lab.daemon("a");
    lab.cli("ops", &["inbox"], "", false);
    lab.cli("a", &["operator", "pause"], "", false);
    lab.cli("a", &["operator", "unresolved"], "", false);
    lab.cli("ops", &["operator", "unresolved", "-1"], "", false);
    let mut mcp = lab.mcp("a");
    mcp.request(1, "ask", json!({"to":"b","question":"first"}));
    let id = mcp.rows(1)[0]["id"].clone();
    lab.cli("ops", &["operator", "pause"], "", true);
    mcp.request(2, "ask", json!({"to":"b","question":"new"}));
    let err = mcp.recv(2);
    assert_eq!(err["isError"], true);
    assert!(err.to_string().contains("INTAKE_PAUSED"));
    lab.cli("b", &["reply", id.as_str().unwrap(), "done"], "", true);
    mcp.request(3, "result", json!({"request_id":id}));
    assert_eq!(mcp.rows(3)[0]["answer"], "done");
    lab.cli("ops", &["operator", "resume"], "", true);
    mcp.request(4, "ask", json!({"to":"b","question":"new"}));
    assert_ne!(mcp.rows(4)[0]["id"], id);
    mcp.close();
}

#[cfg(any(unix, windows))]
#[test]
fn dedicated_clients_require_exact_session_and_never_select_a_different_mailbox() {
    let lab = Lab::new();
    let root = lab.0.path();
    let id = uuid::Uuid::from_u128(1).to_string();
    let other = uuid::Uuid::from_u128(2).to_string();
    for (actor, session) in [("a", &id), ("b", &other)] {
        fs::write(
            root.join(actor),
            json!({"actor":actor,"ipc":true,"sessions":["a","b"],
            "client":{"app":"codex","machine":"east","session":session}})
            .to_string(),
        )
        .unwrap();
    }
    fs::write(
        root.join("service"),
        json!({"ipc":true,"sessions":["a","b"]}).to_string(),
    )
    .unwrap();
    sessions::enroll(root, &["a", "b"]);
    let mut daemon = Daemon(lab.command("service").arg("daemon").spawn().unwrap());
    let start = Instant::now();
    while !lab
        .command("a")
        .args(["--session", &id, "list"])
        .output()
        .unwrap()
        .status
        .success()
    {
        assert!(daemon.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(6));
        thread::sleep(Duration::from_millis(80));
    }
    for args in [
        vec!["ask", "b", "test"],
        vec!["--session", &other, "ask", "b", "test"],
        vec!["--app", "claude", "--session", &id, "list"],
        vec!["--machine", "west", "--session", &id, "list"],
        vec!["--session", &id, "--session", &id, "list"],
    ] {
        let err = lab.cli("a", &args, "", false);
        assert!(!err.to_string().contains(&id));
    }
    let mut mcp = lab.mcp("b");
    mcp.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}));
    let schema = mcp.recv(1);
    assert!(!schema.to_string().contains(&other));
    for tool in schema["tools"].as_array().unwrap() {
        assert!(
            tool["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .contains(&json!("session"))
        );
    }
    for invalid in [json!({}), json!({"session":id}), json!({"session":null})] {
        mcp.request(2, "inbox", invalid);
        assert_eq!(mcp.recv(2)["isError"], true);
    }
    mcp.request(3, "participants", json!({"session":other,"role":"開発"}));
    let info = &mcp.rows(3)[0];
    assert_eq!(info["self"], "b");
    assert!(!info.to_string().contains(&other));
    let ask = [
        "--machine",
        "east",
        "--app",
        "codex",
        "--session",
        &id,
        "ask",
        "--retry-key",
        "one",
        "b",
    ];
    let rid = lab.cli("a", &ask, "日本語の質問", true)["id"].clone();
    assert_eq!(lab.cli("a", &ask, "日本語の質問", true)["id"], rid);
    mcp.request(4, "inbox", json!({"session":other}));
    let rows = mcp.rows(4);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["body"], "日本語の質問");
    mcp.request(
        5,
        "reply",
        json!({"session":other,"request_id":rid,"answer":"done"}),
    );
    assert_eq!(mcp.rows(5)[0]["answered"], rid);
    let result = lab.cli(
        "a",
        &["--session", &id, "get", rid.as_str().unwrap()],
        "",
        true,
    );
    assert_eq!(result["answer"], "done");
    assert!(!result.to_string().contains(&id));
    mcp.close();
}

#[test]
fn update_gate_precedes_startup() {
    let lab = Lab::new();
    let dir = lab.0.path();
    let marker = dir.join(".unpm-transaction");
    fs::write(dir.join(".unpm.lock"), "").unwrap();
    fs::create_dir(dir.join(".unpm-backup-2.1.0")).unwrap();
    let exe = env!("CARGO_BIN_EXE_un-agent-link");
    let arg = "--version";
    let path = dir.join(format!("product{}", std::env::consts::EXE_SUFFIX));
    // A concurrent fork can inherit a writable copy briefly (ETXTBSY).
    // A hard link exercises the new executable directory without writing it.
    #[cfg(unix)]
    fs::hard_link(exe, &path).unwrap_or_else(|_| {
        fs::copy(exe, &path).unwrap();
    });
    #[cfg(windows)]
    fs::copy(exe, &path).unwrap();
    let launch = || {
        let result = Command::new(&path).arg(arg).output().unwrap();
        if !result.status.success() {
            assert!(String::from_utf8_lossy(&result.stderr).contains("standalone UNPM"));
        }
        result.status.success()
    };
    assert!(launch());
    fs::create_dir(&marker).unwrap();
    assert!(!launch());
    fs::remove_dir(&marker).unwrap();
    fs::write(&marker, "").unwrap();
    assert!(!launch());
    fs::remove_file(&marker).unwrap();
    assert!(launch());
}

#[cfg(target_os = "linux")]
#[test]
fn local_profiles_and_reminder_need_no_remote_commands() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new();
    let dir = lab.0.path();
    let actors = ["a", "b", "c", "d"];
    for name in actors {
        fs::write(
            dir.join(name),
            json!({"ipc":true,"actor":name,"sessions":actors}).to_string(),
        )
        .unwrap();
    }
    sessions::enroll(dir, &actors);
    let codex = dir.join("queue");
    let agent = dir.join("agent");
    let profiles = dir.join("profiles");
    let servers = profiles.join("daemon");
    fs::create_dir_all(&servers).unwrap();
    let first = uuid::Uuid::from_u128(1).to_string();
    let second = uuid::Uuid::from_u128(2).to_string();
    fs::write(
        &codex,
        r#"#!/bin/sh
test "$1" = queue && test "$6" = --resume || exit 1
echo "$5" >> calls
echo "Queued message $3 for thread $3."
"#,
    )
    .unwrap();
    fs::write(
        &agent,
        r#"#!/bin/sh
test "$ANTIGRAVITY_LS_ADDRESS" = 127.0.0.1:65530 && test "$ANTIGRAVITY_CSRF_TOKEN" = dummy || exit 1
echo "$3" >> agent_calls
echo "{\"response\":{\"sendMessage\":{\"recipientId\":\"$2\"}}}"
"#,
    )
    .unwrap();
    for p in [&agent, &codex] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap()
    }
    let state = json!({"pid":std::process::id(),"httpPort":65530,"csrfToken":"dummy"}).to_string();
    for file in ["one.json", "two.json"] {
        fs::write(servers.join(file), &state).unwrap();
    }
    let routes = json!([
        {"recipient":"b","adapter":"codex","target":first,"home":profiles,"executable":codex,"resume_at":"profile","reply_language":"ja"},
        {"recipient":"c","adapter":"antigravity","target":second,"home":profiles,"executable":agent,"server_executable":std::env::current_exe().unwrap()},
        {"recipient":"d","adapter":"channel"}
    ]);
    let mut forbidden = routes.clone();
    forbidden[0]["desktop_executable"] = json!(codex);
    fs::write(dir.join("routes"), forbidden.to_string()).unwrap();
    let launch = || {
        let mut c = lab.command("a");
        c.env_clear().env("PATH", dir).env("HOME", dir).args([
            "daemon",
            "--notifications",
            "routes",
        ]);
        c
    };
    assert!(!launch().output().unwrap().status.success());
    fs::write(dir.join("routes"), routes.to_string()).unwrap();
    let start = || {
        let mut d = Daemon(launch().spawn().unwrap());
        let begin = Instant::now();
        while !lab
            .command("a")
            .arg("list")
            .output()
            .unwrap()
            .status
            .success()
        {
            assert!(d.0.try_wait().unwrap().is_none() && begin.elapsed() < Duration::from_secs(6));
            thread::sleep(Duration::from_millis(50));
        }
        d
    };
    let daemon = start();
    // A waiting MCP client handles both directions without any native chat.
    let mut active = lab.mcp("b");
    active.request(21, "inbox", json!({"wait_seconds":5}));
    let mut sender = lab.mcp("c");
    sender.request(21, "ask", json!({"to":"b","question":"silent"}));
    let early = sender.rows(21)[0]["id"].clone();
    assert_eq!(active.rows(21)[0]["id"], early);
    active.request(22, "ack", json!({"request_id":early}));
    assert_eq!(active.rows(22)[0]["acknowledged"], early);
    sender.request(22, "result", json!({"request_id":early,"wait_seconds":5}));
    active.request(
        23,
        "reply",
        json!({"request_id":early,"answer":"silent reply"}),
    );
    assert_eq!(active.rows(23)[0]["answered"], early);
    assert_eq!(sender.rows(22)[0]["answer"], "silent reply");
    thread::sleep(Duration::from_millis(2100));
    assert!(!profiles.join("calls").exists() && !dir.join("agent_calls").exists());
    active.close();
    sender.close();
    let ids = ["b", "c", "d"].map(|n| {
        lab.cli("a", &["ask", n, "private body"], "", true)["id"]
            .as_str()
            .unwrap()
            .to_owned()
    });
    let reminder = || {
        let output = lab.command("d").arg("reminder").output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let text = reminder();
    assert!(text.contains(&ids[2]) && !text.contains("private body"));
    assert!(reminder().is_empty());
    let calls = profiles.join("calls");
    let ag = dir.join("agent_calls");
    let wait = |file: &std::path::Path| {
        let start = Instant::now();
        while !file.exists() {
            assert!(start.elapsed() < Duration::from_secs(7));
            thread::sleep(Duration::from_millis(80));
        }
    };
    wait(&calls);
    thread::sleep(Duration::from_millis(400));
    assert!(!ag.exists());
    fs::remove_file(servers.join("two.json")).unwrap();
    wait(&ag);
    assert!(
        fs::read_to_string(&calls)
            .unwrap()
            .contains("language: ja.")
    );
    thread::sleep(Duration::from_millis(300));
    drop(daemon);
    let _restart = start();
    thread::sleep(Duration::from_millis(800));
    for (path, id) in [calls, ag].into_iter().zip(ids) {
        let text = fs::read_to_string(path).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains(&id) && !text.contains("private body"));
        assert!(text.contains("Check MCP inbox."));
        for forbidden in ["ssh ", "PowerShell", "ual-ops", &first, &second] {
            assert!(!text.contains(forbidden));
        }
    }
    assert!(reminder().is_empty());
}

#[test]
fn interface_language_is_local_and_does_not_translate_json() {
    let run = |lang: &str, cmd: &str| {
        Command::new(env!("CARGO_BIN_EXE_un-agent-link"))
            .args(["--lang", lang, cmd])
            .env("LC_ALL", "ja_JP.UTF-8")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let help = |lang| String::from_utf8(run(lang, "--help").stdout).unwrap();
    #[cfg(feature = "gui")]
    {
        assert!(help("ja").contains("管理画面を開く"));
        assert!(help("en").contains("Open the desktop window"));
    }
    #[cfg(not(feature = "gui"))]
    {
        assert!(help("ja").contains("合成データでオフライン試験"));
        assert!(help("en").contains("Offline test with synthetic mailboxes"));
    }
    #[cfg(unix)]
    assert_eq!(help("system"), help("ja"));
    assert!(!run("invalid", "--help").status.success());
    let en = run("en", "--rehearse");
    let ja = run("ja", "--rehearse");
    assert!(en.status.success() && ja.status.success());
    assert!(serde_json::from_slice::<Value>(&en.stdout).is_ok());
    assert!(serde_json::from_slice::<Value>(&ja.stdout).is_ok());
}

#[cfg(any(unix, windows))]
mod watch {
    use super::*;
    const URI: &str = "un-agent-link://mailbox/unread";
    fn open(lab: &Lab, actor: &str) -> Client {
        let c = Lab::handshake(lab.command(actor).arg("mcp-watch").spawn().unwrap());
        assert_eq!(c.info["capabilities"]["resources"]["subscribe"], true);
        c
    }
    fn resource(c: &mut Client, method: &str) -> Value {
        c.send(json!({"jsonrpc":"2.0","id":101,"method":method,"params":{"uri":URI}}));
        c.recv(101)
    }
    fn unread(c: &mut Client) -> Value {
        let result = resource(c, "resources/read");
        serde_json::from_str(result["contents"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn event(c: &Client) {
        let raw = c.rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let frame: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(frame["method"], "notifications/resources/updated");
        assert_eq!(frame["params"], json!({"uri":URI}));
        assert!(!raw.contains("secret"));
    }
    fn isolated() -> (Lab, Daemon) {
        let lab = Lab::new();
        for actor in ["a", "b", "c"] {
            fs::write(
                lab.0.path().join(actor),
                json!({"actor":actor,"sessions":["a","b","c"],"ipc":true}).to_string(),
            )
            .unwrap();
        }
        sessions::enroll(lab.0.path(), &["a", "b", "c"]);
        fs::write(
            lab.0.path().join("routes"),
            json!([{"recipient":"a","adapter":"channel"},{"recipient":"b","adapter":"channel"}])
                .to_string(),
        )
        .unwrap();
        let daemon = lab.daemon_args("a", &["--notifications", "routes"]);
        (lab, daemon)
    }
    #[test]
    fn subscription_gate_restart_and_receipts() {
        let (lab, _daemon) = isolated();
        let denied = lab.command("c").arg("mcp-watch").output().unwrap();
        assert!(!denied.status.success() && denied.stdout.is_empty());
        let mut a = open(&lab, "a");
        let mut b = open(&lab, "b");
        b.send(json!({"jsonrpc":"2.0","id":98,"method":"resources/list","params":{}}));
        assert_eq!(b.recv(98)["resources"][0]["uri"], URI);
        b.send(json!({"jsonrpc":"2.0","id":99,"method":"resources/subscribe","params":{"uri":"un-agent-link://mailbox/a"}}));
        let err: Value =
            serde_json::from_str(&b.rx.recv_timeout(Duration::from_secs(2)).unwrap()).unwrap();
        assert!(err["error"].is_object());
        resource(&mut a, "resources/subscribe");
        a.request(
            1,
            "ask",
            json!({"to":"b","question":"secret","retry_key":"once"}),
        );
        let id = a.rows(1)[0]["id"].clone();
        assert!(b.rx.recv_timeout(Duration::from_millis(500)).is_err());
        assert_eq!(unread(&mut a)["items"], json!([]));
        resource(&mut b, "resources/subscribe");
        resource(&mut b, "resources/subscribe");
        event(&b);
        drop(b); // abrupt termination before receipt
        let mut b = open(&lab, "b");
        resource(&mut b, "resources/subscribe");
        assert!(b.rx.recv_timeout(Duration::from_millis(750)).is_err());
        assert_eq!(
            unread(&mut b),
            json!({"items":[{"kind":"ask","request_id":id}],"more":false})
        );
        b.request(1, "inbox", json!({}));
        assert_eq!(b.rows(1)[0]["id"], id);
        assert_eq!(unread(&mut b)["items"][0]["request_id"], id);
        b.request(2, "ack", json!({"request_id":id}));
        assert_eq!(b.rows(2)[0]["acknowledged"], id);
        assert_eq!(unread(&mut b)["items"], json!([]));
        a.request(2, "result", json!({"request_id":id}));
        assert_eq!(a.rows(2)[0]["notifications"]["ask"], "fetched");
        b.request(
            3,
            "reply",
            json!({"request_id":id,"answer":"secret answer"}),
        );
        assert_eq!(b.rows(3)[0]["answered"], id);
        event(&a);
        assert_eq!(
            unread(&mut a)["items"],
            json!([{"kind":"reply","request_id":id}])
        );
        a.request(3, "result", json!({"request_id":id}));
        assert_eq!(a.rows(3)[0]["answer"], "secret answer");
        assert_eq!(unread(&mut a)["items"], json!([]));
        resource(&mut b, "resources/unsubscribe");
        a.request(4, "ask", json!({"to":"b","question":"another"}));
        let next = a.rows(4)[0]["id"].clone();
        assert!(b.rx.recv_timeout(Duration::from_millis(600)).is_err());
        resource(&mut b, "resources/subscribe");
        event(&b);
        assert_eq!(unread(&mut b)["items"][0]["request_id"], next);
        a.close();
        b.close();
    }

    #[cfg(all(unix, feature = "zenoh"))]
    #[test]
    fn push_over_zenoh_without_native_input() {
        let lab = mcp_zenoh_lab();
        for actor in ["a", "b"] {
            fs::write(
                lab.0.path().join(format!("{actor}-dir/routes")),
                json!([{"recipient":actor,"adapter":"channel"}]).to_string(),
            )
            .unwrap();
        }
        let _a = lab.daemon_args("a-dir/cfg", &["--notifications", "a-dir/routes"]);
        let _b = lab.daemon_args("b-dir/cfg", &["--notifications", "b-dir/routes"]);
        let mut a = open(&lab, "a-dir/cfg");
        let mut b = open(&lab, "b-dir/cfg");
        resource(&mut a, "resources/subscribe");
        resource(&mut b, "resources/subscribe");
        a.request(
            1,
            "ask",
            json!({"to":"b","question":"secret over zenoh","retry_key":"zen"}),
        );
        let sent = a.rows(1);
        assert_eq!(sent[0]["transport"], "zenoh");
        let id = &sent[0]["id"];
        event(&b);
        let ticket = unread(&mut b)["items"][0]["request_id"].clone();
        assert_eq!(ticket, *id);
        b.request(1, "inbox", json!({}));
        assert_eq!(b.rows(1)[0]["body"], "secret over zenoh");
        b.request(2, "ack", json!({"request_id":ticket}));
        assert_eq!(b.rows(2)[0]["acknowledged"], ticket);
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            a.request(2, "result", json!({"request_id":id}));
            let r = a.rows(2);
            assert!(r[0]["answer"].is_null());
            if r[0]["notifications"]["ask"] == "fetched" {
                break;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(100));
        }
        b.request(
            3,
            "reply",
            json!({"request_id":ticket,"answer":"secret receipt"}),
        );
        assert_eq!(b.rows(3)[0]["answered"], ticket);
        event(&a);
        let reply = unread(&mut a);
        assert_eq!(reply["items"][0]["kind"], "reply");
        a.request(
            3,
            "result",
            json!({"request_id":reply["items"][0]["request_id"]}),
        );
        assert_eq!(a.rows(3)[0]["answer"], "secret receipt");
        a.request(
            4,
            "ask",
            json!({"to":"b","question":"secret over zenoh","retry_key":"zen"}),
        );
        assert_eq!(a.rows(4)[0]["id"], *id);
        assert!(b.rx.recv_timeout(Duration::from_millis(800)).is_err());
        a.close();
        b.close();
    }
    #[test]
    fn listen_only_for_selected_mailbox() {
        let (lab, _daemon) = isolated();
        let mut b = Lab::transport(lab.command("b").arg("mcp-watch").spawn().unwrap());
        let meta = json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}});
        b.send(json!({"jsonrpc":"2.0","id":8,"method":"subscriptions/listen","params":{"_meta":meta,"notifications":{"resourceSubscriptions":[URI,"un-agent-link://mailbox/other"]}}}));
        let receive = |b: &Client| -> Value {
            serde_json::from_str(&b.rx.recv_timeout(Duration::from_secs(4)).unwrap()).unwrap()
        };
        let accept = receive(&b);
        assert_eq!(
            accept["method"], "notifications/subscriptions/acknowledged",
            "{accept}"
        );
        assert!(!accept.to_string().contains("other"));
        let mut a = lab.mcp("a");
        a.request(1, "ask", json!({"to":"b","question":"secret"}));
        a.rows(1);
        let update = receive(&b);
        assert_eq!(
            update["method"], "notifications/resources/updated",
            "{update}"
        );
        assert_eq!(update["params"]["uri"], URI);
        assert!(!update.to_string().contains("secret"));
        b.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":8,"_meta":meta}}));
        a.close();
        b.close();
    }
}
