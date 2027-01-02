use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_un-agent-link");
static CLUSTER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
const LOOPBACK_IFACE: &str = "127.0.0.1";

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_json(args: &[&str]) -> Value {
    let out = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("spawn binary");
    assert!(
        out.status.success(),
        "command {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid json output")
}

fn run_with_stdin(args: &[&str], input: &str) -> Value {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "command {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid json output")
}

fn wait_for_participants(cfg: &Path, expected: &[&str], timeout: Duration) -> Value {
    let start = Instant::now();
    loop {
        let out = Command::new(BIN)
            .args(["--config", cfg.to_str().unwrap(), "list"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        if out.status.success()
            && let Ok(val) = serde_json::from_slice::<Value>(&out.stdout)
            && let Some(arr) = val.get("registered").and_then(Value::as_array)
        {
            let names: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            if expected.iter().all(|e| names.contains(e)) {
                return val;
            }
        }
        assert!(
            start.elapsed() < timeout,
            "timed out waiting for {:?} in {}",
            expected,
            cfg.display()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn cluster_invite_auto_discovery_mesh_and_revocation() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let alpha_dir = root.path().join("alpha");
    let beta_dir = root.path().join("beta");
    let gamma_dir = root.path().join("gamma");

    // 1. Initialize first node (alpha) with loopback Zenoh multicast scouting.
    let init = run_json(&[
        "init",
        "--dir",
        alpha_dir.to_str().unwrap(),
        "--name",
        "alpha",
        "--tag",
        "linux",
        "--tag",
        "gpu",
        "--description",
        "Primary lab node",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17455",
    ]);
    let cluster_id = init["cluster_id"].as_str().unwrap().to_owned();
    assert_eq!(init["node"], "alpha");
    assert_eq!(init["admin"], true);

    // 2. Start invite server on alpha (2 uses).
    let mut invite_child = Command::new(BIN)
        .args([
            "invite",
            "--dir",
            alpha_dir.to_str().unwrap(),
            "--uses",
            "2",
            "--minutes",
            "1",
            "--bind",
            "127.0.0.1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut invite_out = BufReader::new(invite_child.stdout.take().unwrap());
    let mut first_line = String::new();
    invite_out.read_line(&mut first_line).unwrap();
    let invite_info: Value = serde_json::from_str(&first_line).expect("invite json");
    let code = invite_info["invite_code"].as_str().unwrap().to_owned();
    let listen_addr = invite_info["listen"].as_str().unwrap().to_owned();

    // 2a. Wrong code must be rejected cleanly.
    let wrong = Command::new(BIN)
        .args([
            "join",
            "000-000",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--host",
            &listen_addr,
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!wrong.status.success(), "wrong invite code must fail");
    assert!(!beta_dir.join("ca.pem").exists());
    assert!(
        !alpha_dir.join("node.json").exists(),
        "cluster mode does not need node.json"
    );
    assert!(
        alpha_dir.join("config.toml").is_file(),
        "cluster settings use config.toml"
    );

    // 2b. Join beta via LAN beacon auto-discovery (no --host needed!).
    let beta_join = run_json(&[
        "join",
        &code,
        "--dir",
        beta_dir.to_str().unwrap(),
        "--name",
        "beta",
        "--tag",
        "windows",
        "--tag",
        "msvc",
        "--description",
        "Windows build node",
        "--bind",
        "127.0.0.1",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17455",
    ]);
    assert_eq!(beta_join["cluster_id"], cluster_id);
    assert_eq!(beta_join["joined_via"], "alpha");

    // 2c. Join gamma with the same invite code.
    let gamma_join = run_json(&[
        "join",
        &code,
        "--dir",
        gamma_dir.to_str().unwrap(),
        "--name",
        "gamma",
        "--host",
        &listen_addr,
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17455",
    ]);
    assert_eq!(gamma_join["cluster_id"], cluster_id);
    let status = invite_child.wait().unwrap();
    assert!(
        status.success(),
        "invite server should exit cleanly after 2 uses"
    );

    // 3. Start all three daemons; Zenoh scouting connects them automatically without editing node.json.
    let mut alpha_daemon = Some(Guard(
        Command::new(BIN)
            .args(["start", "--dir", alpha_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    ));
    let _beta_daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", beta_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _gamma_daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", gamma_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );

    let alpha_cfg = alpha_dir.join("codex.json");
    let beta_cfg = beta_dir.join("codex.json");
    let gamma_cfg = gamma_dir.join("codex.json");

    let alpha_list = wait_for_participants(
        &alpha_cfg,
        &["alpha-codex", "beta-codex", "gamma-codex"],
        Duration::from_secs(15),
    );
    assert_eq!(
        alpha_list["nodes"]["beta"]["tags"],
        serde_json::json!(["windows", "msvc"])
    );
    assert_eq!(
        alpha_list["nodes"]["beta"]["description"],
        "Windows build node"
    );

    // 3b. Verify `doctor` reports running daemon, capabilities, and discovered nodes.
    let doc = run_json(&["doctor", "--dir", alpha_dir.to_str().unwrap()]);
    assert_eq!(doc["daemon"]["running"], true);
    assert_eq!(
        doc["capabilities"]["tags"],
        serde_json::json!(["linux", "gpu"])
    );
    assert!(doc["discovery"]["nodes"]["beta"].is_object());
    wait_for_participants(
        &beta_cfg,
        &["alpha-codex", "beta-codex", "gamma-codex"],
        Duration::from_secs(15),
    );

    // 4. Ask/reply from alpha -> beta.
    let asked = run_with_stdin(
        &["--config", alpha_cfg.to_str().unwrap(), "ask", "beta-codex"],
        "hello from alpha",
    );
    let qid = asked["id"].as_str().unwrap().to_owned();

    let start = Instant::now();
    loop {
        let inbox = run_json(&["--config", beta_cfg.to_str().unwrap(), "inbox"]);
        if inbox
            .as_array()
            .is_some_and(|a| a.iter().any(|i| i["id"] == qid))
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "beta never received ask"
        );
        std::thread::sleep(Duration::from_millis(150));
    }
    run_json(&["--config", beta_cfg.to_str().unwrap(), "ack", &qid]);
    // 4b. Live progress update over Zenoh while working on the request.
    run_json(&[
        "--config",
        beta_cfg.to_str().unwrap(),
        "progress",
        &qid,
        "--percent",
        "60",
        "running verification suite",
    ]);
    let prog_start = Instant::now();
    loop {
        let mid = run_json(&["--config", alpha_cfg.to_str().unwrap(), "get", &qid]);
        if mid["progress"]["percent"] == 60
            && mid["progress"]["message"] == "running verification suite"
        {
            break;
        }
        assert!(
            prog_start.elapsed() < Duration::from_secs(6),
            "alpha did not receive live progress update: {mid}"
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    // 4c. Artifact transfer over Zenoh mTLS with SHA-256 verification.
    let sample_file = root.path().join("build-summary.txt");
    std::fs::write(&sample_file, "ok: 120 tests passed\n").unwrap();
    let sent_art = run_json(&[
        "artifact",
        "send",
        "alpha",
        &qid,
        sample_file.to_str().unwrap(),
        "--dir",
        beta_dir.to_str().unwrap(),
    ]);
    assert_eq!(sent_art["filename"], "build-summary.txt");
    let listed_art = run_json(&[
        "artifact",
        "list",
        &qid,
        "--dir",
        alpha_dir.to_str().unwrap(),
    ]);
    assert_eq!(listed_art["artifacts"][0]["filename"], "build-summary.txt");

    // 4d. Live monitor snapshot via `operator activity` and non-TTY `top`.
    let act = run_json(&[
        "--config",
        alpha_dir.join("ops").to_str().unwrap(),
        "operator",
        "activity",
    ]);
    assert_eq!(act["self_node"], "alpha");
    assert!(
        act["events"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["kind"] == "progress"))
    );
    let top_out = Command::new(BIN)
        .args(["top", "--dir", alpha_dir.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(top_out.status.success());
    assert!(String::from_utf8_lossy(&top_out.stdout).contains("ONLINE NODES"));

    run_with_stdin(
        &["--config", beta_cfg.to_str().unwrap(), "reply", &qid],
        "reply from beta",
    );
    let got = run_json(&[
        "--config",
        alpha_cfg.to_str().unwrap(),
        "get",
        &qid,
        "--wait",
        "5",
    ]);
    assert_eq!(got["answer"], "reply from beta");

    // 5. Stop admin node (alpha); beta and gamma must still talk directly!
    drop(alpha_daemon.take());
    let asked2 = run_with_stdin(
        &["--config", beta_cfg.to_str().unwrap(), "ask", "gamma-codex"],
        "admin is offline",
    );
    let qid2 = asked2["id"].as_str().unwrap().to_owned();
    let start = Instant::now();
    loop {
        let inbox = run_json(&["--config", gamma_cfg.to_str().unwrap(), "inbox"]);
        if inbox
            .as_array()
            .is_some_and(|a| a.iter().any(|i| i["id"] == qid2))
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "gamma never received ask while admin offline"
        );
        std::thread::sleep(Duration::from_millis(150));
    }
    run_json(&["--config", gamma_cfg.to_str().unwrap(), "ack", &qid2]);
    run_with_stdin(
        &["--config", gamma_cfg.to_str().unwrap(), "reply", &qid2],
        "mesh works without admin",
    );
    let got2 = run_json(&[
        "--config",
        beta_cfg.to_str().unwrap(),
        "get",
        &qid2,
        "--wait",
        "5",
    ]);
    assert_eq!(got2["answer"], "mesh works without admin");

    // 6. Restart alpha and revoke gamma; beta must drop gamma automatically.
    let _alpha_daemon2 = Guard(
        Command::new(BIN)
            .args(["start", "--dir", alpha_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let rev = run_json(&["revoke", "gamma", "--dir", alpha_dir.to_str().unwrap()]);
    assert_eq!(rev["revoked"], "gamma");
    let start = Instant::now();
    loop {
        let list = run_json(&["--config", beta_cfg.to_str().unwrap(), "list"]);
        let names: Vec<&str> = list["registered"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        if !names.contains(&"gamma-codex") {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "beta did not drop revoked node gamma"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn cluster_one_click_approve_without_typing_code() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let admin_dir = root.path().join("admin");
    let delta_dir = root.path().join("delta");

    let init = run_json(&[
        "init",
        "--dir",
        admin_dir.to_str().unwrap(),
        "--name",
        "admin",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
    ]);
    let cluster_id = init["cluster_id"].as_str().unwrap().to_owned();

    // Delta starts waiting for approval (no code typed).
    let mut wait_child = Command::new(BIN)
        .args([
            "join",
            "--dir",
            delta_dir.to_str().unwrap(),
            "--name",
            "delta",
            "--bind",
            "127.0.0.1",
            "--timeout",
            "20",
            "--listen",
            "tls/127.0.0.1:0",
            "--multicast-interface",
            LOOPBACK_IFACE,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut wait_out = BufReader::new(wait_child.stdout.take().unwrap());
    let mut line = String::new();
    wait_out.read_line(&mut line).unwrap();
    let waiting: Value = serde_json::from_str(&line).expect("waiting json");
    assert_eq!(waiting["waiting"], true);
    assert_eq!(waiting["node"], "delta");

    // Admin scans and approves delta with one command.
    let scanned = run_json(&["scan", "--bind", "127.0.0.1", "--timeout", "2"]);
    assert!(
        scanned["waiting"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["node"] == "delta")
    );
    let approved = run_json(&[
        "approve",
        "delta",
        "--dir",
        admin_dir.to_str().unwrap(),
        "--bind",
        "127.0.0.1",
        "--timeout",
        "3",
    ]);
    assert_eq!(approved["approved"], "delta");

    let mut second_line = String::new();
    wait_out.read_line(&mut second_line).unwrap();
    let joined: Value = serde_json::from_str(&second_line).expect("joined json");
    assert_eq!(joined["cluster_id"], cluster_id);
    assert_eq!(joined["approved_by"], "admin");
    assert!(wait_child.wait().unwrap().success());

    // MCP registration works directly on a cluster profile.
    let mcp_file = root.path().join("claude_mcp.json");
    let diff = run_json(&[
        "mcp",
        "claude",
        "diff",
        mcp_file.to_str().unwrap(),
        "--dir",
        delta_dir.to_str().unwrap(),
    ]);
    assert_eq!(diff["change"], "add");
    let applied = run_json(&[
        "mcp",
        "claude",
        "apply",
        mcp_file.to_str().unwrap(),
        "--dir",
        delta_dir.to_str().unwrap(),
    ]);
    assert_eq!(applied["change"], "added");
    assert!(mcp_file.is_file());
}

#[test]
fn cluster_one_click_renew_propagates_to_all_nodes() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let admin_dir = root.path().join("admin");
    let beta_dir = root.path().join("beta");

    let _init = run_json(&[
        "init",
        "--dir",
        admin_dir.to_str().unwrap(),
        "--name",
        "admin",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17457",
    ]);

    let mut wait_child = Command::new(BIN)
        .args([
            "join",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "beta",
            "--bind",
            "127.0.0.1",
            "--timeout",
            "20",
            "--listen",
            "tls/127.0.0.1:0",
            "--multicast-interface",
            LOOPBACK_IFACE,
            "--multicast-address",
            "224.0.0.224:17457",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut wait_out = BufReader::new(wait_child.stdout.take().unwrap());
    let mut line = String::new();
    wait_out.read_line(&mut line).unwrap();

    let approved = run_json(&[
        "approve",
        "beta",
        "--dir",
        admin_dir.to_str().unwrap(),
        "--bind",
        "127.0.0.1",
        "--timeout",
        "3",
    ]);
    assert_eq!(approved["approved"], "beta");
    assert!(wait_child.wait().unwrap().success());

    let _admin_daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", admin_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _beta_daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", beta_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );

    let admin_cfg = admin_dir.join("codex.json");
    let beta_cfg = beta_dir.join("codex.json");
    wait_for_participants(&admin_cfg, &["beta-codex"], Duration::from_secs(12));
    wait_for_participants(&beta_cfg, &["admin-codex"], Duration::from_secs(12));

    let admin_cert_before = std::fs::read(admin_dir.join("node.pem")).unwrap();
    let beta_cert_before = std::fs::read(beta_dir.join("node.pem")).unwrap();

    // Ensure issued_at/not_before differs by at least 1 second so PEM bytes strictly change.
    std::thread::sleep(Duration::from_millis(1100));

    // One-click renewal triggered on admin must reissue both admin and linked member certs.
    let renew_res = run_json(&["renew", "--dir", admin_dir.to_str().unwrap()]);
    assert_eq!(renew_res["scope"], "cluster");
    assert_eq!(renew_res["epoch"], 1);
    assert_ne!(
        std::fs::read(admin_dir.join("node.pem")).unwrap(),
        admin_cert_before,
        "admin certificate should be reissued"
    );

    let start = Instant::now();
    loop {
        let cur = std::fs::read(beta_dir.join("node.pem")).unwrap();
        let ep_exists = beta_dir.join("cert_epoch.json").is_file();
        if cur != beta_cert_before && ep_exists {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(12),
            "timed out waiting for beta to auto-renew certificate on epoch bump"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // Mesh must remain live and usable after seamless TLS reload.
    wait_for_participants(&admin_cfg, &["beta-codex"], Duration::from_secs(12));
    let asked = run_with_stdin(
        &["--config", admin_cfg.to_str().unwrap(), "ask", "beta-codex"],
        "post-renew ping",
    );
    let id = asked["id"].as_str().unwrap().to_owned();
    let start = Instant::now();
    loop {
        let inbox = run_json(&["--config", beta_cfg.to_str().unwrap(), "inbox"]);
        if inbox
            .as_array()
            .is_some_and(|a| a.iter().any(|i| i["id"] == id))
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "beta never received post-renew ask"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = run_with_stdin(
        &["--config", beta_cfg.to_str().unwrap(), "reply", &id],
        "post-renew pong",
    );
    let got = run_json(&[
        "--config",
        admin_cfg.to_str().unwrap(),
        "get",
        &id,
        "--wait",
        "8",
    ]);
    assert_eq!(got["answer"], "post-renew pong");

    // Member-side self-renew command also pulls a fresh certificate.
    let beta_cert_mid = std::fs::read(beta_dir.join("node.pem")).unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let self_res = run_json(&["renew", "--dir", beta_dir.to_str().unwrap()]);
    assert_eq!(self_res["scope"], "self");
    assert_eq!(self_res["renewed"], true);
    assert_ne!(
        std::fs::read(beta_dir.join("node.pem")).unwrap(),
        beta_cert_mid
    );
}

#[test]
fn unified_cli_custom_agents_mcp_print_and_ca_backup() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let admin_dir = root.path().join("admin");
    let backup = root.path().join("ca.enc");

    let init = run_json(&[
        "init",
        "--dir",
        admin_dir.to_str().unwrap(),
        "--name",
        "workstation",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17459",
    ]);
    assert_eq!(init["node"], "workstation");

    // Custom agent add/list/remove + mcp print.
    let added = run_json(&[
        "agent",
        "add",
        "cursor",
        "--dir",
        admin_dir.to_str().unwrap(),
    ]);
    assert_eq!(added["mailbox"], "workstation-cursor");
    let agents = run_json(&["agent", "list", "--dir", admin_dir.to_str().unwrap()]);
    assert!(
        agents["agents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "cursor")
    );
    let snippet = run_json(&[
        "mcp",
        "print",
        "--as",
        "cursor",
        "--dir",
        admin_dir.to_str().unwrap(),
    ]);
    assert!(snippet["mcpServers"]["un-agent-link"]["args"].is_array());

    // Encrypted CA export/import via --passphrase-env.
    let export_out = Command::new(BIN)
        .args([
            "ca",
            "export",
            backup.to_str().unwrap(),
            "--dir",
            admin_dir.to_str().unwrap(),
            "--passphrase-env",
            "TEST_UAL_PASS",
        ])
        .env("TEST_UAL_PASS", "test-passphrase-123")
        .output()
        .unwrap();
    assert!(export_out.status.success());
    let wrong_import = Command::new(BIN)
        .args([
            "ca",
            "import",
            backup.to_str().unwrap(),
            "--dir",
            admin_dir.to_str().unwrap(),
            "--passphrase-env",
            "TEST_UAL_PASS",
        ])
        .env("TEST_UAL_PASS", "wrong-pass")
        .output()
        .unwrap();
    assert!(!wrong_import.status.success());

    // Unified --dir + --as client commands without --config.
    let _daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", admin_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    loop {
        let out = Command::new(BIN)
            .args([
                "--dir",
                admin_dir.to_str().unwrap(),
                "--as",
                "cursor",
                "list",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        if out.status.success() {
            let v: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(v["self"], "workstation-cursor");
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(150));
    }
    let asked = run_with_stdin(
        &[
            "--dir",
            admin_dir.to_str().unwrap(),
            "--as",
            "cursor",
            "ask",
            "workstation-codex",
        ],
        "hello via --as",
    );
    let qid = asked["id"].as_str().unwrap().to_owned();
    let _ = run_with_stdin(
        &[
            "--dir",
            admin_dir.to_str().unwrap(),
            "--as",
            "codex",
            "reply",
            &qid,
        ],
        "world via --as",
    );
    let got = run_json(&[
        "--dir",
        admin_dir.to_str().unwrap(),
        "--as",
        "cursor",
        "get",
        &qid,
    ]);
    assert_eq!(got["answer"], "world via --as");
}

struct McpClient {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: std::sync::mpsc::Receiver<String>,
}

impl McpClient {
    fn spawn(cfg: &Path) -> Self {
        Self::spawn_mode(cfg, "mcp")
    }

    fn spawn_mode(cfg: &Path, mode: &str) -> Self {
        Self::spawn_session(cfg, mode, "")
    }
    fn spawn_session(cfg: &Path, mode: &str, session: &str) -> Self {
        let mut child = Command::new(BIN)
            .env("CLAUDE_CODE_SESSION_ID", session)
            .args(["--config", cfg.to_str().unwrap(), mode])
            .env_remove("UAL_THREAD_ID")
            .env_remove("CODEX_THREAD_ID")
            .env_remove("ANTIGRAVITY_CONVERSATION_ID")
            .env("UAL_MCP_HEARTBEAT_SECS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut client = Self {
            child,
            stdin,
            lines: rx,
        };
        client.send(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"}
            }
        }));
        let _ = client.recv_id(0);
        client.send(serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));
        client
    }

    fn send(&mut self, msg: Value) {
        writeln!(self.stdin, "{msg}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn recv_id(&self, id: u64) -> Value {
        let start = Instant::now();
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(10))
                .expect("mcp response timeout");
            let val: Value = serde_json::from_str(&line).expect("valid mcp json");
            if val.get("id").and_then(Value::as_u64) == Some(id) {
                return val;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "timed out waiting for mcp id {id}"
            );
        }
    }

    fn call_tool(&mut self, id: u64, name: &str, args: Value) -> Value {
        self.send(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args}
        }));
        let resp = self.recv_id(id);
        let result = &resp["result"];
        assert_ne!(
            result.get("isError"),
            Some(&Value::Bool(true)),
            "tool {name} failed: {resp}"
        );
        let text = result["content"][0]["text"]
            .as_str()
            .expect("tool text content");
        serde_json::from_str(text).expect("tool json payload")
    }

    fn call_tool_rows(&mut self, id: u64, name: &str, args: Value) -> Vec<Value> {
        self.send(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args}
        }));
        let resp = self.recv_id(id);
        let result = &resp["result"];
        assert_ne!(
            result.get("isError"),
            Some(&Value::Bool(true)),
            "tool {name} failed: {resp}"
        );
        result["content"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|c| {
                c.get("text")
                    .and_then(Value::as_str)
                    .and_then(|t| serde_json::from_str(t).ok())
            })
            .collect()
    }

    fn close(mut self) {
        drop(self.stdin);
        let start = Instant::now();
        loop {
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            if start.elapsed() > Duration::from_secs(5) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn cluster_mcp_sessions_are_isolated_auto_maintained_and_discoverable() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let alpha_dir = root.path().join("alpha");
    let beta_dir = root.path().join("beta");

    let _init = run_json(&[
        "init",
        "--dir",
        alpha_dir.to_str().unwrap(),
        "--name",
        "mcpalpha",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17461",
    ]);

    let mut wait_child = Command::new(BIN)
        .args([
            "join",
            "--dir",
            beta_dir.to_str().unwrap(),
            "--name",
            "mcpbeta",
            "--bind",
            "127.0.0.1",
            "--timeout",
            "20",
            "--listen",
            "tls/127.0.0.1:0",
            "--multicast-interface",
            LOOPBACK_IFACE,
            "--multicast-address",
            "224.0.0.224:17461",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut wait_out = BufReader::new(wait_child.stdout.take().unwrap());
    let mut line = String::new();
    wait_out.read_line(&mut line).unwrap();

    let approved = run_json(&[
        "approve",
        "mcpbeta",
        "--dir",
        alpha_dir.to_str().unwrap(),
        "--bind",
        "127.0.0.1",
        "--timeout",
        "3",
    ]);
    assert_eq!(approved["approved"], "mcpbeta");
    assert!(wait_child.wait().unwrap().success());

    let alpha_daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", alpha_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let _beta_daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", beta_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );

    let alpha_cfg = alpha_dir.join("codex.json");
    let beta_cfg = beta_dir.join("codex.json");
    wait_for_participants(&alpha_cfg, &["mcpbeta-codex"], Duration::from_secs(12));
    wait_for_participants(&beta_cfg, &["mcpalpha-codex"], Duration::from_secs(12));

    // 1. Two MCP connections on alpha's SAME codex.json get distinct ~mcpalpha/codex/<8hex> sessions.
    let mut a1 = McpClient::spawn(&alpha_cfg);
    let mut a2 = McpClient::spawn(&alpha_cfg);
    let mut b1 = McpClient::spawn(&beta_cfg);

    let p1 = a1.call_tool(1, "participants", serde_json::json!({}));
    let p2 = a2.call_tool(1, "participants", serde_json::json!({}));
    let pb = b1.call_tool(1, "participants", serde_json::json!({}));

    let addr1 = p1["self"].as_str().unwrap().to_owned();
    let addr2 = p2["self"].as_str().unwrap().to_owned();
    let addrb = pb["self"].as_str().unwrap().to_owned();

    assert!(addr1.starts_with("~mcpalpha/codex/"), "got {addr1}");
    assert!(addr2.starts_with("~mcpalpha/codex/"), "got {addr2}");
    assert!(addrb.starts_with("~mcpbeta/codex/"), "got {addrb}");
    assert_eq!(addr1.rsplit('/').next().unwrap().len(), 8);
    assert_ne!(addr1, addr2);
    assert!(
        p1.get("recent").is_none() && p1.get("expires").is_none(),
        "dynamic participants must hide 90s lease internals: {p1}"
    );

    // 2. Announce >60-char banners with Japanese punctuation on both alpha sessions.
    let banner1 = "【公式Webサイト】制作・開発・管理：メインセッション／UI調整と公開前確認および自動テスト検証フェーズ（第1期・優先度高）";
    let banner2 = "【管理基盤】設計・レビュー・運用：サブセッション／API仕様整理と障害復旧リハーサル手順および監視連携の検証作業（第2期・並行稼働）";
    assert!(banner1.chars().count() > 60);
    assert!(banner2.chars().count() > 60);

    a1.call_tool(
        201,
        "announce",
        serde_json::json!({"banner":banner1,"session_tags":["art","design","art"]}),
    );
    a2.call_tool(
        202,
        "announce",
        serde_json::json!({"banner":banner2,"session_tags":["design"]}),
    );
    let ann1 = a1.call_tool(2, "announce", serde_json::json!({"banner": banner1}));
    let query = serde_json::json!({"session_tags":["design","art"],"compact":true});
    let found = a2.call_tool(203, "participants", query.clone());
    assert_eq!(found["search"]["status"], "single", "{found}");
    assert_eq!(found["sessions"][0]["address"], addr1);
    assert_eq!(
        found["sessions"][0]["session_tags"],
        serde_json::json!(["art", "design"])
    );
    assert!(found.get("nodes").is_none());
    a1.call_tool(
        204,
        "announce",
        serde_json::json!({"banner":banner1,"session_tags":[]}),
    );
    assert_eq!(
        a2.call_tool(205, "participants", query)["search"]["matches"],
        0
    );
    let ann2 = a2.call_tool(2, "announce", serde_json::json!({"banner": banner2}));
    assert_eq!(ann1["banner"], banner1);
    assert_eq!(ann2["banner"], banner2);

    let start = Instant::now();
    loop {
        let seen = b1.call_tool(2, "participants", serde_json::json!({}));
        let arr = seen["sessions"].as_array().unwrap();
        let has1 = arr
            .iter()
            .any(|s| s["address"] == addr1 && s["banner"] == banner1);
        let has2 = arr
            .iter()
            .any(|s| s["address"] == addr2 && s["banner"] == banner2);
        if has1 && has2 {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "beta did not discover both alpha sessions with banners: {seen}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    // 3. Same-node, same-app session-to-session ask/reply (a1 -> a2).
    let q_local = a1.call_tool(
        3,
        "ask",
        serde_json::json!({"to": addr2, "question": "ping same app"}),
    );
    let local_id = q_local["id"].as_str().unwrap().to_owned();
    let inbox2 = a2.call_tool_rows(3, "inbox", serde_json::json!({"wait_seconds": 5}));
    assert_eq!(inbox2.len(), 1);
    assert_eq!(inbox2[0]["id"], local_id);
    a2.call_tool(
        4,
        "reply",
        serde_json::json!({"request_id": local_id, "answer": "pong same app"}),
    );
    let res_local = a1.call_tool(
        4,
        "result",
        serde_json::json!({"request_id": local_id, "wait_seconds": 5}),
    );
    assert_eq!(res_local["answer"], "pong same app");

    // 4. Cross-node session-to-session ask/reply (a1 -> b1).
    let start = Instant::now();
    loop {
        let seen = a1.call_tool(50, "participants", serde_json::json!({}));
        if seen["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["address"] == addrb)
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "alpha did not discover beta session {addrb}: {seen}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let q_remote = a1.call_tool(
        5,
        "ask",
        serde_json::json!({"to": addrb, "question": "ping remote session"}),
    );
    let remote_id = q_remote["id"].as_str().unwrap().to_owned();
    let inboxb = b1.call_tool_rows(5, "inbox", serde_json::json!({"wait_seconds": 8}));
    assert_eq!(inboxb.len(), 1);
    assert_eq!(inboxb[0]["id"], remote_id);
    b1.call_tool(
        6,
        "reply",
        serde_json::json!({"request_id": remote_id, "answer": "pong remote session"}),
    );
    let res_remote = a1.call_tool(
        6,
        "result",
        serde_json::json!({"request_id": remote_id, "wait_seconds": 8}),
    );
    assert_eq!(res_remote["answer"], "pong remote session");

    // 5. Closing a2 sends Leave immediately and removes it from participants & activity.
    a2.close();
    let start = Instant::now();
    loop {
        let p = a1.call_tool(7, "participants", serde_json::json!({}));
        let gone = !p["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["address"] == addr2);
        let ops_cfg = alpha_dir.join("ops");
        let act = run_json(&[
            "--config",
            ops_cfg.to_str().unwrap(),
            "operator",
            "activity",
        ]);
        let act_gone = act["sessions"]
            .as_array()
            .is_some_and(|arr| !arr.iter().any(|s| s["address"] == addr2));
        if gone && act_gone {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "departed session {addr2} stayed listed"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // 6. Restarting alpha daemon triggers automatic re-registration & banner restore for a1.
    drop(alpha_daemon);
    std::thread::sleep(Duration::from_millis(400));
    let _alpha_daemon2 = Guard(
        Command::new(BIN)
            .args(["start", "--dir", alpha_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    wait_for_participants(&alpha_cfg, &["mcpbeta-codex"], Duration::from_secs(12));

    let start = Instant::now();
    let restored_addr = loop {
        let seen = b1.call_tool(8, "participants", serde_json::json!({}));
        if let Some(found) = seen["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["node"] == "mcpalpha" && s["banner"] == banner1)
        {
            break found["address"].as_str().unwrap().to_owned();
        }
        assert!(
            start.elapsed() < Duration::from_secs(12),
            "alpha session did not auto re-register and restore banner after daemon restart: {seen}"
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    let after = a1.call_tool(8, "participants", serde_json::json!({}));
    assert_eq!(after["self"], restored_addr);
    assert_eq!(after["banner"], banner1);

    a1.close();
    b1.close();
}

#[cfg(unix)]
#[test]
fn cluster_dynamic_auto_wake_compact_result_local_hook_and_cli_errors() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let node_dir = root.path().join("node");
    let fake_codex_home = root.path().join("codex-home");
    let log_dir = root.path().join("logs");
    std::fs::create_dir_all(&fake_codex_home).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();

    let adapter_log = log_dir.join("codex-wake.log");
    let hook_log = log_dir.join("hook.log");
    let fake_codex = root.path().join("fake-codex.sh");
    let fake_hook = root.path().join("fake-hook.sh");

    let queued_msg = uuid::Uuid::from_u128(0x99).to_string();
    std::fs::write(
        &fake_codex,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nthread=''\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = '--thread' ]; then thread=\"$2\"; shift 2; else shift; fi\ndone\nprintf 'Queued message {} for thread %s.\\n' \"$thread\"\n",
            adapter_log.display(),
            queued_msg
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::write(
        &fake_hook,
        format!(
            "#!/bin/sh\nprintf '%s|%s|%s|%s|%s\\n' \"$UAL_EVENT\" \"$UAL_REQUEST_ID\" \"$UAL_FROM\" \"$UAL_TO\" \"$UAL_NODE\" >> '{}'\n",
            hook_log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_hook, std::fs::Permissions::from_mode(0o755)).unwrap();

    let _init = run_json(&[
        "init",
        "--dir",
        node_dir.to_str().unwrap(),
        "--name",
        "wakenode",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17463",
    ]);

    let cfg_path = node_dir.join("config.toml");
    let extra = format!(
        "\n[hooks]\non_incoming = [\"{}\"]\n\n[notifications.codex]\nenabled = true\nexecutable = \"{}\"\nhome = \"{}\"\nresume = \"profile\"\n",
        fake_hook.display(),
        fake_codex.display(),
        fake_codex_home.display()
    );
    let mut cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
    cfg_text.push_str(&extra);
    std::fs::write(&cfg_path, cfg_text).unwrap();

    let _daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", node_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );

    let codex_cfg = node_dir.join("codex.json");
    let ag_cfg = node_dir.join("antigravity.json");
    wait_for_participants(
        &codex_cfg,
        &["wakenode-antigravity"],
        Duration::from_secs(10),
    );

    // 1. Specific CLI error for --session on fixed config (not full USAGE dump).
    let sample_session = uuid::Uuid::from_u128(0x01).to_string();
    let bad = Command::new(BIN)
        .args([
            "--config",
            ag_cfg.to_str().unwrap(),
            "--session",
            &sample_session,
            "list",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let err_json: Value = serde_json::from_slice(&bad.stdout).unwrap();
    let err_msg = err_json["error"].as_str().unwrap();
    assert!(
        err_msg.contains("dedicated client config")
            && err_msg.contains("fixed-actor")
            && !err_msg.contains("session-keygen"),
        "expected concise specific error, got: {err_msg}"
    );
    let bad_after_role = Command::new(BIN)
        .args([
            "--config",
            ag_cfg.to_str().unwrap(),
            "--role",
            "x",
            "--session",
            &sample_session,
            "list",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!bad_after_role.status.success());
    let err_after_role: Value = serde_json::from_slice(&bad_after_role.stdout).unwrap();
    let err_after_role_msg = err_after_role["error"].as_str().unwrap();
    assert!(
        err_after_role_msg.contains("dedicated client config")
            && err_after_role_msg.contains("fixed-actor")
            && !err_after_role_msg.contains("session-keygen"),
        "expected concise specific error after --role, got: {err_after_role_msg}"
    );

    // 2. MCP session binds a local-only thread_id via announce and advertises delivery="auto".
    let thread_id = uuid::Uuid::from_u128(0x42).to_string();
    let mut mcp = McpClient::spawn(&codex_cfg);
    let ann = mcp.call_tool(
        1,
        "announce",
        serde_json::json!({
            "banner": "Main work session",
            "thread_id": thread_id,
        }),
    );
    let sess_addr = ann["self"].as_str().unwrap().to_owned();
    assert_eq!(ann["delivery"], "auto");
    assert!(!ann.to_string().contains(&thread_id));

    let part = mcp.call_tool(2, "participants", serde_json::json!({}));
    assert_eq!(part["delivery"], "auto");
    assert!(!part.to_string().contains(&thread_id));

    // 3. Send a long ask from fixed antigravity mailbox (local IPC).
    let secret_phrase = "BODY_MUST_NOT_LEAK_TO_WAKE_OR_HOOK";
    let body = format!("{secret_phrase} {}", "あ".repeat(100));
    let asked = run_with_stdin(
        &["--config", ag_cfg.to_str().unwrap(), "ask", &sess_addr],
        &body,
    );
    let req_id = asked["id"].as_str().unwrap().to_owned();

    // 4. Compact get omits body while unanswered and exposes body_bytes + recipient_delivery.
    let compact = run_json(&[
        "--config",
        ag_cfg.to_str().unwrap(),
        "get",
        &req_id,
        "--compact",
    ]);
    assert!(
        compact.get("body").is_none(),
        "compact must omit body: {compact}"
    );
    assert_eq!(compact["body_bytes"], body.len());
    assert_eq!(compact["recipient_delivery"], "auto");

    // 5. Wait for local hook and dynamic auto-wake adapter (with 1.5s grace).
    let start = Instant::now();
    loop {
        let diag = run_json(&["--config", ag_cfg.to_str().unwrap(), "diagnose", &req_id]);
        let wake_ok = std::fs::read_to_string(&adapter_log)
            .ok()
            .is_some_and(|s| s.contains(&thread_id) && s.contains(&req_id));
        let hook_ok = std::fs::read_to_string(&hook_log).ok().is_some_and(|s| {
            s.contains(&format!(
                "ask|{req_id}|wakenode-antigravity|{sess_addr}|wakenode"
            ))
        });
        if wake_ok && hook_ok && diag["request"]["notices"]["ask"] == "queued" {
            assert_eq!(diag["request"]["recipient_delivery"], "auto");
            let wake_text = std::fs::read_to_string(&adapter_log).unwrap();
            assert!(!wake_text.contains(secret_phrase));
            assert!(wake_text.contains("--resume"));
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for auto-wake and local hook (diag={diag})"
        );
        std::thread::sleep(Duration::from_millis(150));
    }

    // 6. doctor reports active notification_adapters.
    let doc = run_json(&["doctor", "--dir", node_dir.to_str().unwrap()]);
    assert_eq!(doc["notification_adapters"], serde_json::json!(["codex"]));

    // 7. Compact get omits body AFTER reply too, while non-compact get keeps body.
    mcp.call_tool(
        3,
        "reply",
        serde_json::json!({"request_id": req_id, "answer": "ack reply"}),
    );
    let compact_done = run_json(&[
        "--config",
        ag_cfg.to_str().unwrap(),
        "get",
        &req_id,
        "--compact",
    ]);
    assert!(
        compact_done.get("body").is_none(),
        "compact must omit body after answer too: {compact_done}"
    );
    assert_eq!(compact_done["body_bytes"], body.len());
    assert_eq!(compact_done["answer"], "ack reply");

    let full_done = run_json(&["--config", ag_cfg.to_str().unwrap(), "get", &req_id]);
    assert_eq!(full_done["body"], body);
    assert_eq!(full_done["answer"], "ack reply");

    // Replies arriving during a long turn stay in SQLite. Read just one,
    // then finish the turn and expect a single wake for the remaining two.
    let sessions = fake_codex_home.join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    let file = sessions.join(format!("{thread_id}.jsonl"));
    let event = |name: &str| {
        format!(
            "{}\n",
            serde_json::json!({"type":"event_msg","payload":{"type":name}})
        )
    };
    std::fs::write(&file, event("task_started")).unwrap();
    let state = rusqlite::Connection::open(fake_codex_home.join("state_5.sqlite")).unwrap();
    state
        .execute_batch("CREATE TABLE threads(id,rollout_path,archived)")
        .unwrap();
    state
        .execute(
            "INSERT INTO threads VALUES(?,?,0)",
            (&thread_id, file.to_str().unwrap()),
        )
        .unwrap();
    let mut responder = McpClient::spawn(&ag_cfg);
    let dest = responder.call_tool(1, "participants", serde_json::json!({}))["self"].clone();
    let ask = |m: &mut McpClient, r: &mut McpClient, i| {
        let q = m.call_tool(i, "ask", serde_json::json!({"to":dest,"question":"test"}));
        r.call_tool(
            i,
            "reply",
            serde_json::json!({"request_id":q["id"],"answer":secret_phrase}),
        );
        q["id"].as_str().unwrap().to_string()
    };
    let first = ask(&mut mcp, &mut responder, 101);
    let seen = ask(&mut mcp, &mut responder, 102);
    let last = ask(&mut mcp, &mut responder, 103);
    let log = || std::fs::read_to_string(&adapter_log).unwrap();
    let before = log();
    std::thread::sleep(Duration::from_secs(7));
    assert_eq!(log(), before);
    assert_eq!(
        mcp.call_tool(104, "result", serde_json::json!({"request_id":seen}))["answer"],
        secret_phrase
    );
    std::fs::write(&file, event("task_complete") + &event("token_count")).unwrap();
    let start = std::time::Instant::now();
    while log() == before {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "missing reply batch"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let sent = log();
    let batch = sent.strip_prefix(&before).unwrap();
    assert_eq!(batch.lines().count(), 1);
    assert!(
        batch.contains(&first)
            && batch.contains(&last)
            && !batch.contains(&seen)
            && !batch.contains(secret_phrase)
    );
    for (i, id) in [first, last].into_iter().enumerate() {
        assert_eq!(
            mcp.call_tool(
                105 + i as u64,
                "result",
                serde_json::json!({"request_id":id})
            )["answer"],
            secret_phrase
        );
    }
    std::fs::write(&file, event("task_started")).unwrap();
    let seen = ask(&mut mcp, &mut responder, 120);
    std::thread::sleep(Duration::from_secs(7));
    assert_eq!(
        mcp.call_tool(121, "result", serde_json::json!({"request_id":seen}))["answer"],
        secret_phrase
    );
    std::fs::write(&file, event("turn_aborted")).unwrap();
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(log(), sent);
    responder.close();

    // 8. Closing and reopening MCP automatically restores session address, banner, and thread_id.
    mcp.close();
    let mut mcp2 = McpClient::spawn(&codex_cfg);
    let restored = mcp2.call_tool(1, "participants", serde_json::json!({}));
    assert_eq!(restored["self"], sess_addr);
    assert_eq!(restored["banner"], "Main work session");
    assert_eq!(restored["delivery"], "auto");

    // 9. Clearing banner explicitly keeps it cleared on subsequent reconnects.
    let cleared = mcp2.call_tool(2, "announce", serde_json::json!({"banner": ""}));
    assert!(cleared["banner"].is_null());
    mcp2.close();
    let mut mcp3 = McpClient::spawn(&codex_cfg);
    let after_clear = mcp3.call_tool(1, "participants", serde_json::json!({}));
    assert!(
        after_clear["banner"].is_null(),
        "cleared banner must stay cleared: {after_clear}"
    );
    mcp3.close();

    // 10. Fixed mailbox CLI banner persists across daemon restart until cleared.
    let ag_tid = uuid::Uuid::from_u128(0x77).to_string();
    let cli_ann = run_json(&[
        "--config",
        ag_cfg.to_str().unwrap(),
        "announce",
        "CLI Promo",
        "--thread",
        &ag_tid,
    ]);
    assert_eq!(cli_ann["banner"], "CLI Promo");

    drop(_daemon);
    std::thread::sleep(Duration::from_millis(300));
    let daemon2 = Guard(
        Command::new(BIN)
            .args(["start", "--dir", node_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    wait_for_participants(
        &codex_cfg,
        &["wakenode-antigravity"],
        Duration::from_secs(10),
    );
    let listed = run_json(&["--config", ag_cfg.to_str().unwrap(), "list"]);
    assert_eq!(
        listed["recent"]["wakenode-antigravity"]["role"],
        "CLI Promo"
    );

    let cli_clr = run_json(&["--config", ag_cfg.to_str().unwrap(), "announce", "--clear"]);
    assert!(cli_clr["banner"].is_null());
    drop(daemon2);
    std::thread::sleep(Duration::from_millis(300));
    let _daemon3 = Guard(
        Command::new(BIN)
            .args(["start", "--dir", node_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    wait_for_participants(
        &codex_cfg,
        &["wakenode-antigravity"],
        Duration::from_secs(10),
    );
    let listed_after_clear = run_json(&["--config", ag_cfg.to_str().unwrap(), "list"]);
    assert!(
        listed_after_clear["recent"]["wakenode-antigravity"].is_null(),
        "cleared CLI banner must stay cleared across restart: {listed_after_clear}"
    );
}

#[cfg(unix)]
#[test]
fn cluster_shared_mcp_multiplexes_conversations_without_collision() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let node_dir = root.path().join("node");
    let fake_codex_home = root.path().join("codex-home");
    std::fs::create_dir_all(&fake_codex_home).unwrap();

    let fake_codex = root.path().join("fake-codex.sh");
    let queued_msg = uuid::Uuid::from_u128(0xaa).to_string();
    std::fs::write(
        &fake_codex,
        format!(
            "#!/bin/sh\nthread=''\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = '--thread' ]; then thread=\"$2\"; shift 2; else shift; fi\ndone\nprintf 'Queued message {} for thread %s.\\n' \"$thread\"\n",
            queued_msg
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_codex, std::fs::Permissions::from_mode(0o755)).unwrap();

    let _init = run_json(&[
        "init",
        "--dir",
        node_dir.to_str().unwrap(),
        "--name",
        "muxnode",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
        "--multicast-address",
        "224.0.0.224:17464",
    ]);

    let cfg_path = node_dir.join("config.toml");
    let mut cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
    cfg_text.push_str(&format!(
        "\n[notifications.codex]\nenabled = true\nexecutable = \"{}\"\nhome = \"{}\"\nresume = \"profile\"\n",
        fake_codex.display(),
        fake_codex_home.display()
    ));
    std::fs::write(&cfg_path, cfg_text).unwrap();

    let _daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", node_dir.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );

    let codex_cfg = node_dir.join("codex.json");
    let ag_cfg = node_dir.join("antigravity.json");
    wait_for_participants(
        &codex_cfg,
        &["muxnode-antigravity"],
        Duration::from_secs(10),
    );

    let tid_a = uuid::Uuid::from_u128(0xa001).to_string();
    let tid_b = uuid::Uuid::from_u128(0xb002).to_string();

    let mut mcp = McpClient::spawn(&codex_cfg);

    // Shared host startup and heartbeats alone must not advertise phantom inboxes.
    let mut idle = McpClient::spawn(&ag_cfg);
    for client in [&mut mcp, &mut idle] {
        client.send(serde_json::json!({"jsonrpc":"2.0","id":90,"method":"tools/list","params":{}}));
        assert!(
            client.recv_id(90)["result"]["tools"]
                .as_array()
                .is_some_and(|tools| !tools.is_empty())
        );
    }
    std::thread::sleep(Duration::from_millis(1300));
    let listed = run_json(&["--config", ag_cfg.to_str().unwrap(), "list"]);
    assert!(
        listed["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| !s["address"].as_str().unwrap().starts_with("~muxnode/"))
    );
    let first = idle.call_tool(1, "participants", serde_json::json!({"as_session": tid_b}));
    assert!(
        first["self"]
            .as_str()
            .unwrap()
            .starts_with("~muxnode/antigravity/")
    );
    assert_eq!(first["delivery"], "inbox_only"); // no adapter configured
    idle.close();

    // A first-call UUID must override a different saved UUID in the same directory.
    let mut prior = McpClient::spawn(&ag_cfg);
    let old = prior.call_tool(
        1,
        "announce",
        serde_json::json!({"banner":"prior","thread_id":tid_a}),
    );
    prior.close();
    let mut next = McpClient::spawn(&ag_cfg);
    let new = next.call_tool(
        1,
        "announce",
        serde_json::json!({"banner":"next","thread_id":tid_b}),
    );
    assert_ne!(old["self"], new["self"]);
    next.send(serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"announce","arguments":{"as_session":new["self"],"banner":"wrong","thread_id":tid_a}}}));
    let rejected = next.recv_id(2);
    assert!(rejected.get("error").is_some() || rejected["result"]["isError"] == true);
    assert_eq!(
        next.call_tool(3, "participants", serde_json::json!({"as_session":tid_b}))["self"],
        new["self"]
    );
    next.close();

    // 1. Conv A announces with tid_a.
    let ann_a = mcp.call_tool(
        1,
        "announce",
        serde_json::json!({
            "banner": "Conv A",
            "thread_id": tid_a,
        }),
    );
    let addr_a = ann_a["self"].as_str().unwrap().to_owned();
    assert_eq!(ann_a["delivery"], "auto");

    // 2. Conv B on the SAME MCP connection announces with tid_b -> separate session.
    let ann_b = mcp.call_tool(
        2,
        "announce",
        serde_json::json!({
            "banner": "Conv B",
            "thread_id": tid_b,
        }),
    );
    let addr_b = ann_b["self"].as_str().unwrap().to_owned();
    assert_ne!(addr_a, addr_b);
    assert_eq!(ann_b["delivery"], "auto");

    // 3. Verify neither overwrote the other.
    let part_a = mcp.call_tool(3, "participants", serde_json::json!({"as_session": tid_a}));
    assert_eq!(part_a["self"], addr_a);
    assert_eq!(part_a["banner"], "Conv A");
    assert_eq!(part_a["delivery"], "auto");
    assert!(part_a.get("shared_mcp_hint").is_some());

    let part_b = mcp.call_tool(4, "participants", serde_json::json!({"as_session": tid_b}));
    assert_eq!(part_b["self"], addr_b);
    assert_eq!(part_b["banner"], "Conv B");
    assert_eq!(part_b["delivery"], "auto");

    // 4. Conv B -> Conv A ask/inbox/reply/result round-trip inside the same MCP connection.
    let asked = mcp.call_tool(
        5,
        "ask",
        serde_json::json!({
            "as_session": tid_b,
            "to": addr_a,
            "question": "hi from B",
        }),
    );
    let req_id = asked["id"].as_str().unwrap().to_owned();

    let inbox_b = mcp.call_tool_rows(6, "inbox", serde_json::json!({"as_session": tid_b}));
    assert!(inbox_b.is_empty(), "Conv B must not see Conv A's inbox");

    let inbox_a = mcp.call_tool_rows(7, "inbox", serde_json::json!({"as_session": tid_a}));
    assert_eq!(inbox_a.len(), 1);
    assert_eq!(inbox_a[0]["id"], req_id);
    assert_eq!(inbox_a[0]["sender"], addr_b);

    mcp.call_tool(
        8,
        "reply",
        serde_json::json!({
            "as_session": tid_a,
            "request_id": req_id,
            "answer": "hi from A",
        }),
    );
    let res_b = mcp.call_tool(
        9,
        "result",
        serde_json::json!({
            "as_session": tid_b,
            "request_id": req_id,
            "compact": true,
        }),
    );
    assert!(res_b.get("body").is_none());
    assert_eq!(res_b["answer"], "hi from A");

    // 5. Claude-style new_session: true without UUID.
    let ann_c = mcp.call_tool(
        10,
        "announce",
        serde_json::json!({
            "banner": "Chat C",
            "new_session": true,
        }),
    );
    let addr_c = ann_c["self"].as_str().unwrap().to_owned();
    assert_ne!(addr_c, addr_a);
    assert_ne!(addr_c, addr_b);
    let part_c = mcp.call_tool(
        11,
        "participants",
        serde_json::json!({"as_session": addr_c}),
    );
    assert_eq!(part_c["self"], addr_c);
    assert_eq!(part_c["banner"], "Chat C");

    // 6. Label-style as_session.
    let ann_d = mcp.call_tool(
        12,
        "announce",
        serde_json::json!({
            "banner": "Chat D",
            "as_session": "chat-d",
        }),
    );
    let addr_d = ann_d["self"].as_str().unwrap().to_owned();
    assert_ne!(addr_d, addr_a);
    assert_ne!(addr_d, addr_b);
    assert_ne!(addr_d, addr_c);

    // 7. Closing MCP leaves all 4 sessions cleanly.
    mcp.close();
    let start = Instant::now();
    loop {
        let listed = run_json(&["--config", ag_cfg.to_str().unwrap(), "list"]);
        let addrs: Vec<&str> = listed["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["address"].as_str())
            .collect();
        if !addrs.contains(&addr_a.as_str())
            && !addrs.contains(&addr_b.as_str())
            && !addrs.contains(&addr_c.as_str())
            && !addrs.contains(&addr_d.as_str())
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "multiplexed sessions stayed registered after close: {addrs:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // 8. Reopening MCP restores tid_a, tid_b, and chat-d deterministically.
    let mut mcp2 = McpClient::spawn(&codex_cfg);
    let rest_a = mcp2.call_tool(1, "participants", serde_json::json!({"as_session": tid_a}));
    assert_eq!(rest_a["self"], addr_a);
    assert_eq!(rest_a["banner"], "Conv A");
    assert_eq!(rest_a["delivery"], "auto");

    let rest_b = mcp2.call_tool(2, "participants", serde_json::json!({"as_session": tid_b}));
    assert_eq!(rest_b["self"], addr_b);
    assert_eq!(rest_b["banner"], "Conv B");
    assert_eq!(rest_b["delivery"], "auto");

    let rest_d = mcp2.call_tool(
        3,
        "participants",
        serde_json::json!({"as_session": "chat-d"}),
    );
    assert_eq!(rest_d["self"], addr_d);
    assert_eq!(rest_d["banner"], "Chat D");
    mcp2.close();
}

#[test]
fn cluster_claude_channel_requires_opt_in_and_only_pushes_notice() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let node = root.path().join("node");
    let dir = node.to_str().unwrap();
    run_json(&[
        "init",
        "--dir",
        dir,
        "--name",
        "oak",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
    ]);
    let cfg = node.join("config.toml");
    let original = std::fs::read_to_string(&cfg).unwrap();
    let codex = node.join("codex.json");
    let claude = node.join("claude.json");
    for enabled in [false, true] {
        if enabled {
            std::fs::write(
                &cfg,
                original.replace("claude_channel = false", "claude_channel = true"),
            )
            .unwrap();
        }
        let _daemon = Guard(
            Command::new(BIN)
                .args(["start", "--dir", dir])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_for_participants(&codex, &["oak-claude"], Duration::from_secs(10));
        let rejected = if enabled { &codex } else { &claude };
        let out = Command::new(BIN)
            .arg("--config")
            .arg(rejected)
            .arg("claude-channel")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stderr).contains("channel unavailable"));
        if enabled {
            let mut target = McpClient::spawn_mode(&claude, "claude-channel");
            let info = target.call_tool(1, "participants", serde_json::json!({}));
            assert_eq!(info["delivery"], "auto");
            let mut sender = McpClient::spawn(&codex);
            let msg = sender.call_tool(
                1,
                "ask",
                serde_json::json!({"to":info["self"],"question":"private-probe"}),
            );
            let event = target.lines.recv_timeout(Duration::from_secs(8)).unwrap();
            assert!(
                event.contains("notifications/claude/channel")
                    && event.contains(msg["id"].as_str().unwrap())
                    && !event.contains("private-probe")
            );
            target.close();
            sender.close();
        }
    }
}

#[test]
fn cluster_mcp_first_selector_releases_unused_default_without_nested_runtime() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let node = root.path().join("node");
    let dir = node.to_str().unwrap();
    run_json(&[
        "init",
        "--dir",
        dir,
        "--name",
        "maple",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
    ]);
    let _daemon = Guard(
        Command::new(BIN)
            .args(["start", "--dir", dir])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let codex = node.join("codex.json");
    wait_for_participants(&codex, &["maple-claude"], Duration::from_secs(10));
    let mut peer = McpClient::spawn(&codex);
    // A failed first announcement must not leak a slot or a heartbeat target.
    let saved = node.join("saved-sessions.json");
    std::fs::create_dir(&saved).unwrap();
    let selector = uuid::Uuid::new_v4().to_string();
    let announce = serde_json::json!({"as_session":selector,"banner":"probe"});
    peer.send(serde_json::json!({"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"announce","arguments":announce}}));
    assert_eq!(peer.recv_id(90)["result"]["isError"], true);
    assert!(
        run_json(&["--config", codex.to_str().unwrap(), "list"])["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| !s["address"].as_str().unwrap().starts_with("~maple/codex/"))
    );
    std::fs::remove_dir(&saved).unwrap();
    let to = peer.call_tool(1, "announce", announce)["self"].clone();
    assert_eq!(
        peer.call_tool(
            2,
            "participants",
            serde_json::json!({"as_session":selector})
        )["self"],
        to
    );
    for first_ask in [false, true] {
        let mut mcp = McpClient::spawn(&node.join("claude.json"));
        let old = mcp.call_tool(1, "participants", serde_json::json!({}))["self"].clone();
        let uuid = uuid::Uuid::new_v4().to_string();
        let args = serde_json::json!({"as_session":uuid});
        if !first_ask {
            let new = mcp.call_tool(2, "participants", args.clone());
            assert_ne!(new["self"], old);
        }
        let ask =
            serde_json::json!({"as_session":uuid,"to":to,"question":"probe","retry_key":"probe-1"});
        let msg = mcp.call_tool(3, "ask", ask.clone());
        assert_eq!(msg["id"], mcp.call_tool(4, "ask", ask)["id"]);
        let new = mcp.call_tool(5, "participants", args);
        let rows = peer.call_tool_rows(6, "inbox", serde_json::json!({}));
        let matching: Vec<_> = rows.iter().filter(|row| row["id"] == msg["id"]).collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0]["sender"], new["self"]);
        mcp.close();
    }
    // A second conversation must not evict an unannounced sender with work.
    let mut sender = McpClient::spawn(&codex);
    let prior = sender.call_tool(1, "ask", serde_json::json!({"to":to,"question":"keep me"}));
    let mid = prior["id"].as_str().unwrap();
    let before = sender.call_tool(2, "participants", serde_json::json!({}))["self"].clone();
    let other = sender.call_tool(
        3,
        "participants",
        serde_json::json!({"as_session":uuid::Uuid::new_v4().to_string()}),
    );
    assert_ne!(other["self"], before);
    peer.call_tool(
        10,
        "reply",
        serde_json::json!({"request_id":mid,"answer":"still here"}),
    );
    let result = sender.call_tool(
        4,
        "result",
        serde_json::json!({"request_id":mid,"as_session":before}),
    );
    assert_eq!(result["answer"], "still here");
    sender.close();
    peer.close();
}

#[test]
fn cluster_claude_monitor_resume_and_restart() {
    monitor_resume(false);
}
#[test]
fn migrated_ipc_reconnects_and_wakes_without_replay() {
    monitor_resume(true);
}

fn monitor_resume(migrate: bool) {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let node = root.path().join("node");
    let dir = node.to_str().unwrap();
    run_json(&[
        "init",
        "--dir",
        dir,
        "--name",
        "maple",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
    ]);
    let launch = || {
        Guard(
            Command::new(BIN)
                .args(["start", "--dir", dir])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let daemon = launch();
    let codex = node.join("codex.json");
    wait_for_participants(&codex, &["maple-claude"], Duration::from_secs(10));
    let mut peer = McpClient::spawn(&codex);

    use serde_json::json;
    let cfg = node.join("claude.json");
    let tid = uuid::Uuid::new_v4().to_string();
    let open = || McpClient::spawn_session(&cfg, "mcp", &tid);
    let mut first = open();
    first.call_tool(1, "announce", json!({"banner":"design"}));
    let a = first.call_tool(2, "participants", json!({}));
    assert_eq!(
        a["self"],
        first.call_tool(3, "participants", json!({"as_session":tid}))["self"]
    );
    assert_eq!(a["reload_recommended"], false);
    let mut overlap = open();
    let b = overlap.call_tool(1, "participants", json!({}));
    assert_ne!(a["self"], b["self"]);
    assert_eq!(b["banner"], "design");
    overlap.close();
    first.close();
    let mut other = McpClient::spawn_session(&cfg, "mcp", &uuid::Uuid::new_v4().to_string());
    assert!(other.call_tool(1, "participants", json!({}))["banner"].is_null());
    other.close();
    let mut current = open();
    assert_eq!(
        current.call_tool(1, "participants", json!({}))["self"],
        a["self"]
    );
    drop(daemon);
    if migrate {
        let output = root.path().join("v2");
        let out = output.to_str().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
            .to_string();
        run_json(&["v2", "migrate", "create", dir, out, "--mcp-port", &port]);
        assert!(
            Command::new(BIN)
                .args(["v2", "migrate", "enable-ipc", dir, out])
                .status()
                .unwrap()
                .success()
        );
    }
    let _daemon = launch();
    wait_for_participants(&codex, &["maple-claude"], Duration::from_secs(10));
    let c = current.call_tool(2, "participants", json!({}));
    assert_eq!(c["banner"], "design");
    assert_eq!(c["self"], a["self"]);
    let mut monitor = Guard(
        Command::new(BIN)
            .arg("--config")
            .arg(&cfg)
            .arg("claude-monitor")
            .env("CLAUDE_CODE_SESSION_ID", &tid)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let out = monitor.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    current.call_tool(
        100,
        "announce",
        json!({"banner":"design","session_tags":["drawing","lead"]}),
    );
    let mut selection = Value::Null;
    for i in 0..100 {
        let found = peer.call_tool(
            200 + i,
            "participants",
            json!({"compact":true,"session_tags":["lead","drawing"]}),
        );
        assert_eq!(found["search"]["status"], "single");
        assert_eq!(found["sessions"][0]["address"], a["self"]);
        selection = found["sessions"][0]["selection"].clone();
    }
    assert!(selection.is_string());
    assert!(matches!(
        rx.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));
    let mut args = json!({"to":a["self"],"question":"private probe","retry_key":"monitor-test","selection":selection});
    if migrate {
        args["ttl_secs"] = json!(7200);
        args["reply_by"] = json!(1);
    }
    let ask = peer.call_tool(2, "ask", args.clone());
    if migrate {
        let rid = &ask["id"];
        current.call_tool(
            40,
            "progress",
            json!({"request_id":rid,"percent":45,"message":"reviewing"}),
        );
        assert_eq!(
            peer.call_tool(41, "progress_get", json!({"request_id":rid}))["percent"],
            45
        );
        let upload = json!({"request_id":rid,"safe_filename":"notes.txt","content_utf8":"abc"});
        assert_eq!(
            current.call_tool(42, "artifact_send", upload.clone())["status"],
            "committed"
        );
        assert_eq!(
            current.call_tool(43, "artifact_send", upload)["status"],
            "duplicate"
        );
        let meta = peer.call_tool(44, "artifact_list", json!({"request_id":rid}));
        assert_eq!(meta["artifacts"].as_array().unwrap().len(), 1);
        let portion = peer.call_tool(
            45,
            "artifact_get",
            json!({"request_id":rid,"safe_filename":"notes.txt","offset":1,"max_bytes":1}),
        );
        assert_eq!(portion["content_base64"], "Yg==");
    }
    current.call_tool(
        101,
        "announce",
        json!({"banner":"design","session_tags":[]}),
    );
    assert_eq!(peer.call_tool(301, "ask", args)["id"], ask["id"]);
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(9)).unwrap(),
        format!(
            "U.N. AgentLink ask {}. Check MCP inbox.",
            ask["id"].as_str().unwrap()
        )
    );
    assert_eq!(
        current.call_tool(3, "participants", json!({}))["delivery"],
        "auto"
    );
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(3)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    if migrate {
        let attention = |c: &mut McpClient, id, request: Value| {
            c.call_tool(id, "attention", json!({"request":request}))
        };
        for (index, intent, mode) in [
            (50, "share", "record"),
            (51, "decision", "display"),
            (52, "task", "digest"),
        ] {
            attention(
                &mut current,
                index,
                json!({"action":"set","intent":intent,"mode":mode}),
            );
            let msg = peer.call_tool(
                index,
                "ask",
                json!({"to":a["self"],"question":"fixture","intent":intent}),
            );
            let update = attention(
                &mut current,
                index + 10,
                json!({"action":"update","phase":"waiting_external","request_id":msg["id"]}),
            );
            assert_eq!(update["reply_sent"], false);
        }
        let summary = attention(&mut current, 75, json!({"action":"summary"}));
        assert_eq!(summary["display"].as_array().unwrap().len(), 1);
        assert_eq!(summary["digest"]["task"], 1);
        assert_eq!(summary["tracking"].as_array().unwrap().len(), 3);
        let token = attention(
            &mut current,
            76,
            json!({"action":"watch","source":"ci","run":"52","wake_on_failure":true}),
        );
        let ingest = |v: Value| {
            run_with_stdin(
                &[
                    "--config",
                    node.join("ops").to_str().unwrap(),
                    "operator",
                    if v["action"] == "bind" {
                        "job-bind"
                    } else {
                        "job-event"
                    },
                ],
                &v.to_string(),
            )
        };
        ingest(
            json!({"action":"bind","source":"ci","run":"52","owner":a["self"],"watch":token["watch"]}),
        );
        let event = |attempt: u32, state: &str| {
            ingest(
                json!({"action":"event","source":"ci","run":"52","attempt":attempt,"state":state}),
            )
        };
        assert!(event(1, "success")["alert"].is_null());
        let alert = event(2, "failure");
        assert_eq!(event(2, "failure")["ignored"], true);
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(9)).unwrap(),
            format!(
                "U.N. AgentLink ask {}. Check MCP inbox.",
                alert["alert"].as_str().unwrap()
            )
        );
        current.call_tool(77, "ack", json!({"request_id":alert["alert"]}));
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
    }
    let ops = node.join("ops");
    let admin = ["--config", ops.to_str().unwrap(), "operator"];
    let mut extended = Value::Null;
    let checkpoint = if migrate {
        let id = &ask["id"];
        let expiry = peer.call_tool(401, "result", json!({"request_id":id}))["expires"]
            .as_u64()
            .unwrap();
        extended = json!(expiry + 100);
        for i in 402..404 {
            let updated = peer.call_tool(i, "extend", json!({"request_id":id,"until":extended}));
            assert_eq!(updated["status"], "confirmed");
        }
        let paused = run_json(&[admin.as_slice(), &["pause"]].concat());
        assert_eq!(paused["mode"], "draining");
        let c = run_json(&[admin.as_slice(), &["update-check"]].concat());
        assert_eq!(c["wire_open"], 4);
        assert_eq!(c["ipc_open"], 4);
        assert!(!c.to_string().contains("private probe"));
        c["checkpoint"].as_str().unwrap().to_owned()
    } else {
        String::new()
    };
    // The MCP client and the original reader must both survive a missing IPC
    // endpoint for longer than a full poll interval. Neither is relaunched.
    drop(_daemon);
    std::thread::sleep(Duration::from_secs(4));
    assert!(monitor.0.try_wait().unwrap().is_none());
    let _restarted = launch();
    wait_for_participants(&codex, &["maple-claude"], Duration::from_secs(10));
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let live = current.call_tool(31, "participants", json!({}));
        assert_eq!(live["self"], a["self"]);
        if live["delivery"] == "auto" {
            break;
        }
        assert!(Instant::now() < deadline, "reader did not reconnect");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(matches!(
        rx.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));
    if migrate {
        let bad = Command::new(BIN)
            .args(admin)
            .args(["resume-update", &"0".repeat(64)])
            .output()
            .unwrap();
        assert!(!bad.status.success());
        assert_eq!(
            run_json(&[admin.as_slice(), &["status"]].concat())["mode"],
            "draining"
        );
        let checked = run_json(&[admin.as_slice(), &["resume-update", &checkpoint]].concat());
        assert_eq!(checked["mode"], "open");
        let id = &ask["id"];
        let entries = current.call_tool_rows(302, "inbox", json!({}));
        let original = entries.iter().find(|x| x["id"] == *id).unwrap();
        assert_eq!(original["expires"], extended);
        assert_eq!(original["overdue"], true);
        assert_eq!(original["reply_by"], 1);
        assert!(
            original["expires"].as_u64().unwrap()
                > std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 6000
        );
        current.call_tool(
            303,
            "reply",
            json!({"request_id":id,"answer":"after restart"}),
        );
        let result = peer.call_tool(304, "result", json!({"request_id":id}));
        assert_eq!(result["answer"], "after restart");
        let dest = peer.call_tool(305, "participants", json!({}))["self"].clone();
        let short = current.call_tool(
            306,
            "ask",
            json!({"to":dest,"question":"short","ttl_secs":7}),
        );
        let rid = &short["id"];
        peer.call_tool(307, "reply", json!({"request_id":rid,"answer":"in time"}));
        std::thread::sleep(Duration::from_millis(1000));
        assert_eq!(
            current.call_tool(308, "result", json!({"request_id":rid}))["answer"],
            "in time"
        );
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(7)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        assert_eq!(
            current.call_tool(309, "result", json!({"request_id":rid,"compact":true}))["answer"],
            "in time"
        );
        let unread = current.call_tool(310, "ask", json!({"to":dest,"question":"wake"}));
        peer.call_tool(
            311,
            "reply",
            json!({"request_id":unread["id"],"answer":"unread"}),
        );
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(12)).unwrap(),
            format!(
                "U.N. AgentLink reply {}. Check MCP result.",
                unread["id"].as_str().unwrap()
            )
        );
        run_json(&[admin.as_slice(), &["pause"]].concat());
        let blocked = Command::new(BIN)
            .args(admin)
            .arg("update-check")
            .output()
            .unwrap();
        assert!(!blocked.status.success());
        assert!(String::from_utf8_lossy(&blocked.stdout).contains("unread replies"));
        current.call_tool(312, "result", json!({"request_id":unread["id"]}));
        // The original checkpoint was valid before the first request was answered.
        let changed = Command::new(BIN)
            .args(admin)
            .args(["resume-update", &checkpoint])
            .output()
            .unwrap();
        assert!(!changed.status.success());
        assert!(String::from_utf8_lossy(&changed.stdout).contains("pending work changed"));
        let reconciled = run_json(&[admin.as_slice(), &["update-check"]].concat());
        assert_eq!(reconciled["wire_open"], 3);
        run_json(
            &[
                admin.as_slice(),
                &["resume-update", reconciled["checkpoint"].as_str().unwrap()],
            ]
            .concat(),
        );
    }
    drop(monitor);
    std::thread::sleep(Duration::from_secs(7));
    assert_eq!(
        current.call_tool(4, "participants", json!({}))["delivery"],
        "inbox_only"
    );
    let ask = peer.call_tool(
        3,
        "ask",
        json!({"to":a["self"],"question":"private","retry_key":"hook-test"}),
    );
    let mut hook = Guard(
        Command::new(BIN)
            .arg("--config")
            .arg(&cfg)
            .arg("claude-rewake")
            .env("CLAUDE_CODE_SESSION_ID", &tid)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        if let Some(status) = hook.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(2));
    let notices = BufReader::new(hook.0.stdout.take().unwrap())
        .lines()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        notices,
        [format!(
            "U.N. AgentLink ask {}. Check MCP inbox.",
            ask["id"].as_str().unwrap()
        )]
    );
    current.call_tool(5, "announce", json!({"banner":""}));
    current.close();
    let mut resumed = open();
    assert!(resumed.call_tool(1, "participants", json!({}))["banner"].is_null());
    resumed.close();
    peer.close();
}

fn handoff_command(node: &std::path::Path, command: Value) -> Option<Value> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(BIN)
        .arg("--config")
        .arg(node.join("ops"))
        .args(["operator", "handoff"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(command.to_string().as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    result
        .status
        .success()
        .then(|| serde_json::from_slice(&result.stdout).unwrap())
}

#[test]
fn signed_local_handoff_keeps_reply_rights_and_holds_after_restart() {
    use serde_json::json;
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let node = tmp.path().join("node");
    let dir = node.to_str().unwrap();
    run_json(&[
        "init",
        "--dir",
        dir,
        "--name",
        "maple",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
    ]);
    let launch = || {
        let d = Guard(
            Command::new(BIN)
                .args(["start", "--dir", dir])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_for_participants(
            &node.join("codex.json"),
            &["maple-claude"],
            Duration::from_secs(12),
        );
        d
    };
    let operator = |command: Value| handoff_command(&node, command).unwrap();
    let daemon = launch();
    let mut old = McpClient::spawn(&node.join("codex.json"));
    let mut new = McpClient::spawn(&node.join("claude.json"));
    let a = old.call_tool(1, "participants", json!({}))["self"]
        .as_str()
        .unwrap()
        .to_owned();
    let b = new.call_tool(1, "participants", json!({}))["self"]
        .as_str()
        .unwrap()
        .to_owned();
    let next = || uuid::Uuid::new_v4().simple().to_string();
    let mut excess = Command::new(BIN)
        .arg("--config")
        .arg(node.join("ops"))
        .args(["operator", "handoff"])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut bytes = json!({"action":"init"}).to_string().into_bytes();
    bytes.resize(65536, b' ');
    bytes.push(b' ');
    excess.stdin.take().unwrap().write_all(&bytes).unwrap();
    assert!(!excess.wait().unwrap().success());
    assert!(!node.join("work.sqlite3").exists());
    let live = operator(json!({"action":"init"}));
    let created = operator(
        json!({"action":"create","expected":live["expected"],"owner":a,"recipient":live["recipients"][&a],"project":"project","title":"review","command":next()}),
    );
    let w = &created["work"];
    let original = new.call_tool(2, "ask", json!({"to":a,"question":"original"}));
    let checkpoint=old.call_tool(2,"handoff",json!({"request":{"action":"checkpoint","command":next(),"expected":created["expected"],"note":{
        "goal":"review","repository":"fixture","branch":"test","baseline":"a".repeat(40),"dirty":true,"completed":"draft","unverified":"tests","protected":"settings","outstanding":original["id"],"evidence":"report","next":"check"
    }}}));
    let v = old.call_tool(
        30,
        "handoff",
        json!({"request":{"action":"preview","work":w,"to":b}}),
    );
    assert_eq!(v["note"]["outstanding"], original["id"]);
    let proposed=old.call_tool(3,"handoff",json!({"request":{"action":"propose","reviewed":v["reviewed"],"command":next(),"expected":checkpoint["expected"],"to":b,"recipient":live["recipients"][&b]}}));
    let shown = new.call_tool(3, "handoff", json!({"request":{"action":"show","work":w}}));
    assert_eq!(shown["note"]["outstanding"], original["id"]);
    let accepted=new.call_tool(4,"handoff",json!({"request":{"action":"accept","command":next(),"expected":proposed["expected"],"checkpoint":shown["checkpoint"]}}));
    assert_eq!(accepted["phase"], "review");
    let confirmed = operator(
        json!({"action":"confirm","verified":true,"reason":"reconciled","baseline":"a".repeat(40),"command":next(),"expected":accepted["expected"],"checkpoint":shown["checkpoint"]}),
    );
    assert_eq!(confirmed["owner"], b);
    new.send(json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"reply","arguments":{"request_id":original["id"],"answer":"wrong"}}}));
    assert_eq!(new.recv_id(5)["result"]["isError"], true);
    old.call_tool(
        4,
        "reply",
        json!({"request_id":original["id"],"answer":"correct"}),
    );
    drop(old);
    drop(new);
    drop(daemon);
    let _restarted = launch();
    let held = operator(json!({"action":"show","work":w}));
    assert_eq!(held["phase"], "recovery_hold");
    assert_ne!(held["expected"]["epoch"], confirmed["expected"]["epoch"]);
    assert_eq!(held["note"]["outstanding"], original["id"]);
}

#[test]
fn migrated_standby_recovers_only_the_registered_conversation() {
    use serde_json::json;
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempfile::tempdir().unwrap();
    let node = root.path().join("node");
    let dir = node.to_str().unwrap();
    run_json(&[
        "init",
        "--dir",
        dir,
        "--name",
        "maple",
        "--listen",
        "tls/127.0.0.1:0",
        "--multicast-interface",
        LOOPBACK_IFACE,
    ]);
    let output = root.path().join("v2");
    let out = output.to_str().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    run_json(&["v2", "migrate", "create", dir, out, "--mcp-port", &port]);
    assert!(
        Command::new(BIN)
            .args(["v2", "migrate", "enable-ipc", dir, out])
            .status()
            .unwrap()
            .success()
    );
    let cfg = node.join("codex.json");
    let launch = || {
        let d = Guard(
            Command::new(BIN)
                .args(["start", "--dir", dir])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        wait_for_participants(&cfg, &["maple-claude"], Duration::from_secs(12));
        d
    };
    // Keep a separate stable image as endpoint owner, even during a rebuild.
    // Log only synthetic adapter invocations.
    #[cfg(target_os = "linux")]
    let (log, _owner) = {
        use std::os::unix::fs::PermissionsExt;
        let server = std::fs::canonicalize("/bin/sleep").unwrap();
        let owner = Guard(Command::new(&server).arg("180").spawn().unwrap());
        let home = root.path().join("test-profile");
        let exe = root.path().join("notify");
        let calls = root.path().join("calls");
        std::fs::create_dir_all(home.join("daemon")).unwrap();
        std::fs::write(
            home.join("daemon/test.json"),
            json!({"pid":owner.0.id(),"csrfToken":"fixture","httpPort":65530}).to_string(),
        )
        .unwrap();
        std::fs::write(
            &exe,
            format!(
                r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
case "$1" in
queue) echo "Queued message {} for thread $3." ;;
send-message) echo "{{\"response\":{{\"sendMessage\":{{\"recipientId\":\"$2\"}}}}}}" ;;
*) exit 1 ;;
esac
"#,
                calls.display(),
                uuid::Uuid::from_u128(0x99)
            ),
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut config = std::fs::OpenOptions::new()
            .append(true)
            .open(node.join("config.toml"))
            .unwrap();
        for app in ["codex", "antigravity"] {
            writeln!(config,"\n[notifications.{app}]\nenabled=true\nexecutable={exe:?}\nhome={home:?}\nserver_executable={server:?}").unwrap();
        }
        (calls, owner)
    };
    let mut daemon = launch();
    let operator = |command: Value| handoff_command(&node, command).unwrap();
    let sender = uuid::Uuid::new_v4().to_string();
    for app in ["codex", "claude", "antigravity"] {
        let path = node.join(format!("{app}.json"));
        let tid = uuid::Uuid::new_v4().to_string();
        let mut receiver = McpClient::spawn(&path);
        receiver.call_tool(1, "announce", json!({"as_session":tid,"banner":"editor"}));
        let original =
            receiver.call_tool(11, "participants", json!({"as_session":tid}))["self"].clone();
        receiver.close();
        let plan = || {
            operator(
                json!({"action":"standby_plan","native_wake":app=="codex","addresses":[original,"~maple/codex/ffffffff"]}),
            )
        };
        let preview = plan();
        assert_eq!(preview["ready"], 1, "{preview}");
        let batch = operator(
            json!({"action":"standby_apply","native_wake":app=="codex","addresses":preview["addresses"],"plan":preview["plan"]}),
        );
        assert_eq!(batch["registered"], 1);
        assert_eq!(plan()["ready"], 0);
        let undo = || operator(json!({"action":"standby_undo","batch":batch["batch"]}));
        assert_eq!(undo()["undone"], 1);
        assert_eq!(undo()["undone"], 0);
        let fresh = plan();
        assert_ne!(fresh["plan"], preview["plan"]);
        assert!(handoff_command(&node,json!({"action":"standby_apply","native_wake":app=="codex","addresses":preview["addresses"],"plan":preview["plan"]})).is_none());
        let batch2 = operator(
            json!({"action":"standby_apply","native_wake":app=="codex","addresses":fresh["addresses"],"plan":fresh["plan"]}),
        );
        assert_eq!(batch2["registered"], 1);
        let mut receiver = McpClient::spawn(&path);
        let addr =
            receiver.call_tool(2, "standby", json!({"as_session":tid,"enabled":true}))["address"]
                .clone();
        assert_eq!(
            operator(json!({"action":"standby_undo","batch":batch2["batch"]}))["undone"],
            0
        );
        assert!(
            addr.as_str()
                .unwrap()
                .starts_with(&format!("~maple/{app}/"))
        );
        receiver.close();
        let mut peer = McpClient::spawn(&cfg);
        let lookup = json!({"as_session":sender});
        let directory = peer.call_tool(1, "participants", lookup.clone());
        assert_eq!(directory["standby"][0]["address"], addr, "{directory}");
        assert_eq!(directory["standby"][0]["reachability"], "sleeping");
        assert!(
            !directory["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["address"] == addr)
        );
        let args = json!({"as_session":sender,"to":addr,"question":"review","retry_key":app});
        let mid = peer.call_tool(2, "ask", args.clone())["id"].clone();
        assert_eq!(peer.call_tool(3, "ask", args.clone())["id"], mid);
        let result = json!({"as_session":sender,"request_id":mid});
        assert_eq!(
            peer.call_tool(10, "result", result.clone())["request_state"],
            "delivered"
        );
        #[cfg(target_os = "linux")]
        if app == "codex" {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !std::fs::read_to_string(&log)
                .unwrap_or_default()
                .contains(mid.as_str().unwrap())
            {
                assert!(
                    Instant::now() < deadline,
                    "opted-in native wake must precede reconnect"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let expired = peer.call_tool(
            14,
            "ask",
            json!({"as_session":sender,"to":addr,"question":"old","ttl_secs":1}),
        )["id"]
            .clone();
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(
            peer.call_tool(
                15,
                "diagnose",
                json!({"as_session":sender,"request_id":expired})
            )["request"]["request_state"],
            "expired"
        );
        peer.close();
        drop(daemon);
        daemon = launch();
        let mut peer = McpClient::spawn(&cfg);
        assert_eq!(peer.call_tool(1, "ask", args.clone())["id"], mid);
        let mut receiver = McpClient::spawn(&path);
        let other = uuid::Uuid::new_v4().to_string();
        assert!(
            receiver
                .call_tool_rows(1, "inbox", json!({"as_session":other}))
                .is_empty()
        );
        assert_eq!(
            receiver.call_tool(2, "participants", json!({"as_session":tid}))["self"],
            addr
        );
        let monitor = if app == "claude" {
            let mut m = Guard(
                Command::new(BIN)
                    .arg("--config")
                    .arg(&path)
                    .arg("claude-monitor")
                    .env("CLAUDE_CODE_SESSION_ID", &tid)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let stdout = m.0.stdout.take().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                for l in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
            });
            assert!(
                rx.recv_timeout(Duration::from_secs(12))
                    .unwrap()
                    .contains(mid.as_str().unwrap())
            );
            Some((m, rx))
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        if app != "claude" {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let calls = std::fs::read_to_string(&log).unwrap_or_default();
                if calls
                    .lines()
                    .any(|line| line.contains(&tid) && line.contains(mid.as_str().unwrap()))
                {
                    break;
                }
                assert!(Instant::now() < deadline, "no {app} wake {calls}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        let rows = receiver.call_tool_rows(3, "inbox", json!({"as_session":tid}));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], mid);
        receiver.call_tool(4, "ack", json!({"request_id":mid,"as_session":tid}));
        assert_eq!(
            peer.call_tool(11, "result", result.clone())["request_state"],
            "acknowledged"
        );
        receiver.call_tool(
            5,
            "reply",
            json!({"as_session":tid,"request_id":mid,"answer":"reviewed"}),
        );
        assert_eq!(
            peer.call_tool(2, "result", json!({"as_session":sender,"request_id":mid}))["answer"],
            "reviewed"
        );
        assert_eq!(
            peer.call_tool(12, "result", result)["request_state"],
            "answered"
        );
        receiver.call_tool(
            18,
            "notifications",
            json!({"as_session":tid,"enabled":false}),
        );
        receiver.close();
        let quiet = peer.call_tool(
            20,
            "ask",
            json!({"as_session":sender,"to":addr,"question":"quiet"}),
        )["id"]
            .clone();
        let mut receiver = McpClient::spawn(&path);
        let inbox = receiver.call_tool_rows(21, "inbox", json!({"as_session":tid}));
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0]["id"], quiet);
        let q = json!({"as_session":sender,"request_id":quiet});
        let diag = peer.call_tool(401, "diagnose", q.clone());
        assert_eq!(diag["request"]["until_closed"], true);
        assert!(diag["request"]["expires_at"].is_null());
        assert_eq!(
            peer.call_tool(402, "cancel", q.clone())["status"],
            "cancelled"
        );
        assert!(
            receiver
                .call_tool_rows(403, "inbox", json!({"as_session":tid}))
                .is_empty()
        );
        let diag = peer.call_tool(404, "diagnose", q);
        assert_eq!(diag["request"]["request_state"], "cancelled");
        assert_eq!(diag["request"]["expired"], false);
        std::thread::sleep(Duration::from_millis(2100));
        if let Some((_m, rx)) = monitor {
            assert!(rx.try_recv().is_err());
        }
        #[cfg(target_os = "linux")]
        if app != "claude" {
            let calls = std::fs::read_to_string(&log).unwrap();
            assert_eq!(calls.lines().filter(|l| l.contains(&tid)).count(), 1);
            assert!(!calls.contains(&other));
            assert!(!calls.contains(expired.as_str().unwrap()));
            assert!(!calls.contains(quiet.as_str().unwrap()));
        }
        receiver.call_tool(6, "standby", json!({"as_session":tid,"enabled":false}));
        receiver.close();
        assert_eq!(plan()["ready"], 0);
        assert!(
            plan()["rows"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["state"] == "withdrawn")
        );
        assert!(peer.call_tool(3, "participants", lookup)["standby"].is_null());
        peer.send(json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ask","arguments":{"as_session":sender,"to":addr,"question":"withdrawn"}}}));
        assert_eq!(peer.recv_id(4)["result"]["isError"], true);
        peer.close();
    }
}
