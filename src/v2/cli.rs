//! Isolated `un-agent-link v2 ...` CLI command surface returning versioned
//! `WorkerJsonResponse` payloads (`CLI_CONTRACT_VERSION = 2`) when `--json` is requested.

#![forbid(unsafe_code)]

use crate::v2::admin_ipc::{
    AdminIpcCommand, AdminIpcRevokeScope, call_admin_ipc, call_admin_ipc_invite,
};
use crate::v2::cli_contract::{WorkerJsonResponse, build_doctor_v2_report};
use crate::v2::daemon::{
    DEFAULT_CA_BACKUP_ITERATIONS, MAX_INVITE_MINUTES, ProfileAccess, V2InitOptions, V2NodeConfig,
    V2ProfileDir, acquire_profile_access, decode_pem, default_v2_dir, export_v2_ca_backup,
    import_v2_ca_backup, init_v2_cluster, load_known_peers, load_v2_identity_and_store,
    override_v2_recovery_single_peer, promote_v2_issuer, revoke_v2_target_with_selector,
    save_enrolled_v2_node,
};
use crate::v2::mcp_dialects::{
    ClientDialect, EditOp, EditOptions, TransportSpec, edit_client_config,
};
use crate::v2::mcp_http::system_now_unix;
use crate::v2::onboarding::{
    InviteIssuerParams, InviteJoinerParams, OnboardingTransportError, run_invite_issuer_tcp,
    run_invite_joiner_tcp_with_hooks,
};
use crate::v2::tokens::TokenStore;
use serde_json::{Value, json};
use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes, sha256};
use un_agent_link_protocol::identity::{NodeName, pubkey_sha256, to_lower_hex};
use un_agent_link_protocol::onboarding::{
    InviteAttemptLimiter, InviteMode, OnboardingErrorCode, normalize_invite_code,
};
use un_agent_link_protocol::state::RevocationScope;
use zeroize::Zeroizing;

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return Err("invalid hex length or non-ascii characters".to_owned());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let s = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| "invalid hex utf8".to_owned())?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| "invalid hex digit".to_owned())?);
    }
    Ok(out)
}

fn sync_parent_dir_io(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn sync_parent_dir(path: &Path) -> Result<(), String> {
    sync_parent_dir_io(path).map_err(|e| e.to_string())
}

fn write_private_json_atomic(path: &Path, val: &Value) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let payload = Zeroizing::new(serde_json::to_vec(val).map_err(|e| e.to_string())?);
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    std::io::Write::write_all(&mut tmp, &payload).map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.error.to_string())?;
    sync_parent_dir(path)?;
    Ok(())
}

fn print_ok(cmd: &str, data: Value, as_json: bool) {
    if as_json {
        let resp = WorkerJsonResponse::ok(cmd, data);
        println!(
            "{}",
            serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string())
        );
    }
}

fn format_err(cmd: &str, code: &str, msg: String, as_json: bool) -> String {
    if as_json {
        let resp: WorkerJsonResponse<Value> = WorkerJsonResponse::err(cmd, code, msg);
        serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned())
    } else {
        msg
    }
}

fn resolve_dir(dir: Option<PathBuf>) -> Result<PathBuf, String> {
    match dir {
        Some(d) => Ok(d),
        None => default_v2_dir().map_err(|e| e.to_string()),
    }
}

fn parse_node_name(raw: Option<String>) -> Result<NodeName, String> {
    let s = raw.unwrap_or_else(|| "node".to_owned());
    NodeName::parse(&s).map_err(|e| format!("invalid node name '{s}': {e}"))
}

fn parse_dialect(raw: &str) -> Result<ClientDialect, String> {
    match raw {
        "claude-code" | "claude_code" => Ok(ClientDialect::ClaudeCode),
        "codex" => Ok(ClientDialect::Codex),
        "antigravity" => Ok(ClientDialect::Antigravity),
        "cursor" => Ok(ClientDialect::Cursor),
        "claude-desktop" | "claude_desktop" => Ok(ClientDialect::ClaudeDesktop),
        other => Err(format!(
            "unknown MCP dialect '{other}'; expected claude-code|codex|antigravity|cursor|claude-desktop"
        )),
    }
}

fn parse_scope(raw: Option<&str>) -> Result<RevocationScope, String> {
    match raw.unwrap_or("node") {
        "node" => Ok(RevocationScope::Node),
        "pubkey" => Ok(RevocationScope::Pubkey),
        "cert" | "certificate" => Ok(RevocationScope::Certificate),
        other => Err(format!(
            "unknown revocation scope '{other}'; expected node|pubkey|cert"
        )),
    }
}

fn read_passphrase(
    passphrase_env: Option<&str>,
    prompt: &str,
) -> Result<Zeroizing<String>, String> {
    if let Some(var) = passphrase_env {
        env::var(var)
            .map(Zeroizing::new)
            .map_err(|_| format!("environment variable not set: {var}"))
    } else {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|e| e.to_string())
    }
}

fn parse_hex32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("expected 64 hex characters for --ca-pin".to_owned());
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
            _ => return Err("invalid hex digit in --ca-pin".to_owned()),
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
            _ => return Err("invalid hex digit in --ca-pin".to_owned()),
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

#[derive(Default)]
struct CliFlags {
    dir: Option<PathBuf>,
    name: Option<String>,
    description: Option<String>,
    tags: Vec<String>,
    listen: Vec<String>,
    connect: Vec<String>,
    no_multicast: bool,
    mcp_port: Option<u16>,
    bind: Option<SocketAddr>,
    host: Option<SocketAddr>,
    minutes: u64,
    uses: u32,
    ca_pin: Option<String>,
    profile: String,
    agent: Option<String>,
    port: Option<u16>,
    token_id: Option<String>,
    grace_secs: u64,
    url: Option<String>,
    bearer_env: Option<String>,
    allow_git_tracked: bool,
    reset_pending: bool,
    force_reset: bool,
    reset_keys: bool,
    accept_uncertain: bool,
    scope: Option<String>,
    serial: Option<String>,
    pubkey_hash: Option<String>,
    reason: Option<String>,
    passphrase_env: Option<String>,
    iterations: u32,
    as_json: bool,
    positional: Vec<String>,
}

fn parse_flags(args: &[&str]) -> Result<CliFlags, String> {
    let mut f = CliFlags {
        minutes: 10,
        uses: 1,
        profile: "default".to_owned(),
        grace_secs: 300,
        iterations: DEFAULT_CA_BACKUP_ITERATIONS,
        ..CliFlags::default()
    };
    let mut rest = args;
    while let Some((&arg, tail)) = rest.split_first() {
        match arg {
            "--dir" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --dir")?;
                f.dir = Some(PathBuf::from(v));
                rest = t;
            }
            "--name" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --name")?;
                f.name = Some(v.to_owned());
                rest = t;
            }
            "--description" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --description")?;
                f.description = Some(v.to_owned());
                rest = t;
            }
            "--tag" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --tag")?;
                f.tags.push(v.to_owned());
                rest = t;
            }
            "--listen" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --listen")?;
                f.listen.push(v.to_owned());
                rest = t;
            }
            "--connect" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --connect")?;
                f.connect.push(v.to_owned());
                rest = t;
            }
            "--no-multicast" => {
                f.no_multicast = true;
                rest = tail;
            }
            "--mcp-port" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --mcp-port")?;
                f.mcp_port = Some(v.parse().map_err(|_| "invalid --mcp-port")?);
                rest = t;
            }
            "--bind" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --bind")?;
                f.bind = Some(v.parse().map_err(|_| "invalid --bind IP:PORT")?);
                rest = t;
            }
            "--host" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --host")?;
                f.host = Some(v.parse().map_err(|_| "invalid --host IP:PORT")?);
                rest = t;
            }
            "--minutes" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --minutes")?;
                f.minutes = v.parse().map_err(|_| "invalid --minutes")?;
                rest = t;
            }
            "--uses" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --uses")?;
                f.uses = v.parse().map_err(|_| "invalid --uses")?;
                rest = t;
            }
            "--ca-pin" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --ca-pin")?;
                f.ca_pin = Some(v.to_owned());
                rest = t;
            }
            "--profile" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --profile")?;
                f.profile = v.to_owned();
                rest = t;
            }
            "--agent" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --agent")?;
                f.agent = Some(v.to_owned());
                rest = t;
            }
            "--port" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --port")?;
                f.port = Some(v.parse().map_err(|_| "invalid --port")?);
                rest = t;
            }
            "--token-id" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --token-id")?;
                f.token_id = Some(v.to_owned());
                rest = t;
            }
            "--grace-secs" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --grace-secs")?;
                f.grace_secs = v.parse().map_err(|_| "invalid --grace-secs")?;
                rest = t;
            }
            "--url" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --url")?;
                f.url = Some(v.to_owned());
                rest = t;
            }
            "--bearer-env" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --bearer-env")?;
                f.bearer_env = Some(v.to_owned());
                rest = t;
            }
            "--allow-git-tracked" => {
                f.allow_git_tracked = true;
                rest = tail;
            }
            "--reset-pending" => {
                f.reset_pending = true;
                rest = tail;
            }
            "--force-reset" => {
                f.force_reset = true;
                rest = tail;
            }
            "--reset-keys" => {
                f.reset_keys = true;
                rest = tail;
            }
            "--accept-uncertain" => {
                f.accept_uncertain = true;
                rest = tail;
            }
            "--scope" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --scope")?;
                f.scope = Some(v.to_owned());
                rest = t;
            }
            "--serial" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --serial")?;
                f.serial = Some(v.to_owned());
                rest = t;
            }
            "--pubkey-hash" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --pubkey-hash")?;
                f.pubkey_hash = Some(v.to_owned());
                rest = t;
            }
            "--reason" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --reason")?;
                f.reason = Some(v.to_owned());
                rest = t;
            }
            "--passphrase-env" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --passphrase-env")?;
                f.passphrase_env = Some(v.to_owned());
                rest = t;
            }
            "--iterations" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --iterations")?;
                f.iterations = v.parse().map_err(|_| "invalid --iterations")?;
                rest = t;
            }
            "--json" => {
                f.as_json = true;
                rest = tail;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown v2 option: {other}"));
            }
            pos => {
                f.positional.push(pos.to_owned());
                rest = tail;
            }
        }
    }
    Ok(f)
}

fn v2_usage() -> String {
    #[cfg(all(feature = "zenoh", any(unix, windows)))]
    let migration = "  v2 migrate --help  (offline migration from a stopped v1 cluster)\n";
    #[cfg(not(all(feature = "zenoh", any(unix, windows))))]
    let migration = "";
    format!(
        "un-agent-link v2 init|invite|join|start|doctor|token|mcp|revoke|ca [OPTIONS]\n\
{migration}  v2 init [--dir DIR] [--name NODE] [--description TEXT] [--tag TAG ...] [--listen EP ...] [--connect EP ...] [--no-multicast] [--mcp-port PORT] [--json]\n\
  v2 invite [--dir DIR] [--bind IP:PORT] [--minutes N] [--uses N] [--json]  (NDJSON: listening, then completed; includes ca_pubkey_hash_hex for --uses > 1)\n\
  v2 join CODE --host IP:PORT [--dir DIR] [--name NODE] [--ca-pin HEX] [--listen EP ...] [--connect EP ...] [--no-multicast] [--mcp-port PORT] [--reset-pending] [--force-reset] [--reset-keys] [--accept-uncertain] [--json]\n\
  v2 start [--dir DIR] [--json]\n\
  v2 doctor [--dir DIR] [--json]\n\
  v2 token issue|rotate|revoke|list [--dir DIR] [--profile PROFILE] [--agent AGENT] [--port PORT] [--token-id ID] [--grace-secs N] [--json]\n\
  v2 mcp APP diff|apply|remove FILE [--dir DIR] [--profile PROFILE] [--agent AGENT] [--url URL] [--bearer-env VAR] [--allow-git-tracked] [--json]\n\
  v2 revoke NODE [--dir DIR] [--scope node|pubkey|cert] [--serial HEX] [--pubkey-hash HEX] [--reason TEXT] [--json]\n\
  v2 ca export FILE [--dir DIR] [--passphrase-env VAR] [--iterations N] [--json]\n\
  v2 ca import FILE --dir DIR [--passphrase-env VAR] [--json]\n\
  v2 ca promote --dir DIR [--json]\n\
  v2 recover-override --dir DIR [--json]\n\
  v2 recover-ack --dir DIR [--json]"
    )
}

fn build_rt() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

/// Entrypoint for all isolated `un-agent-link v2 ...` CLI commands.
pub fn run_v2_cli(args: &[&str]) -> Result<(), String> {
    let as_json = args.contains(&"--json");
    let Some((&sub, rest)) = args.split_first() else {
        return Err(format_err("v2", "missing_command", v2_usage(), as_json));
    };
    if sub == "--json" {
        return Err(format_err("v2", "missing_command", v2_usage(), true));
    }
    if matches!(sub, "--help" | "-h" | "help") {
        println!("{}", v2_usage());
        return Ok(());
    }
    let cmd_name = format!("v2 {sub}");
    let mut flags =
        parse_flags(rest).map_err(|e| format_err(&cmd_name, "invalid_args", e, as_json))?;
    if as_json {
        flags.as_json = true;
    }
    dispatch_v2(&cmd_name, sub, flags)
}

fn dispatch_v2(cmd_name: &str, sub: &str, flags: CliFlags) -> Result<(), String> {
    let as_json = flags.as_json;
    let err = |code: &str, msg: String| format_err(cmd_name, code, msg, as_json);
    let now = system_now_unix();

    match sub {
        "init" => {
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let node = parse_node_name(flags.name).map_err(|e| err("invalid_node", e))?;
            let mut opts = V2InitOptions::with_node(node);
            opts.profile = flags.profile;
            if let Some(desc) = flags.description {
                opts.description = desc;
            }
            opts.tags = flags.tags;
            opts.listen = flags.listen;
            opts.connect = flags.connect;
            opts.multicast = !flags.no_multicast;
            if let Some(p) = flags.mcp_port {
                opts.mcp_http_port = p;
            }
            let summary =
                init_v2_cluster(&dir, opts, now).map_err(|e| err("init_failed", e.to_string()))?;
            let val =
                serde_json::to_value(summary).map_err(|e| err("encode_failed", e.to_string()))?;
            print_ok(cmd_name, val, as_json);
            Ok(())
        }
        "invite" => {
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            let bind_addr = flags
                .bind
                .unwrap_or_else(|| "0.0.0.0:0".parse().expect("valid SocketAddr"));
            let _profile_lock = match acquire_profile_access(&pdir)
                .map_err(|e| err("lock_error", e.to_string()))?
            {
                ProfileAccess::RunningDaemon => {
                    let out = call_admin_ipc_invite(
                        &pdir.ipc_path(),
                        bind_addr.to_string(),
                        flags.minutes.max(1),
                        flags.uses.max(1),
                        |listening| print_ok(cmd_name, listening, as_json),
                    )
                    .map_err(|(c, m)| err(&c, m))?;
                    print_ok(cmd_name, out, as_json);
                    return Ok(());
                }
                ProfileAccess::Offline(lock) => lock,
            };
            let (cfg, id, store) = load_v2_identity_and_store(&dir, now)
                .map_err(|e| err("load_failed", e.to_string()))?;
            if !store.can_issue() {
                return Err(err(
                    "not_active_issuer",
                    "node is not active issuer".to_owned(),
                ));
            }
            let has_other_active_peers = {
                let mut revoked = std::collections::BTreeSet::new();
                let mut rcur = None;
                while let Ok((page, has_more)) = store.revocations().page_after(rcur, 64) {
                    for r in page {
                        rcur = r.entry_digest().ok();
                        if r.scope == RevocationScope::Node {
                            revoked.insert(r.target_node);
                        }
                    }
                    if !has_more {
                        break;
                    }
                }
                let mut others = std::collections::BTreeSet::new();
                let mut icur = None;
                while let Ok((page, has_more)) = store.issuances().page_after(icur, 64) {
                    for ev in page {
                        icur = ev.entry_digest().ok();
                        if ev.node_name != id.local_node && !revoked.contains(&ev.node_name) {
                            others.insert(ev.node_name);
                        }
                    }
                    if !has_more {
                        break;
                    }
                }
                for s in &cfg.bootstrap_peers {
                    if let Ok(n) = NodeName::parse(s)
                        && n != id.local_node
                        && !revoked.contains(&n)
                    {
                        others.insert(n);
                    }
                }
                for n in load_known_peers(&pdir.known_peers_path()) {
                    if n != id.local_node && !revoked.contains(&n) {
                        others.insert(n);
                    }
                }
                !others.is_empty()
            };
            if has_other_active_peers {
                return Err(err(
                    "not_ready",
                    "other active peers exist; start the v2 daemon to sync IssuerEpochV2 before inviting"
                        .to_owned(),
                ));
            }
            let Some(ca_key) = id.ca_key else {
                return Err(err(
                    "not_admin",
                    "CA private key is required to create invites".to_owned(),
                ));
            };
            let ca_pem =
                std::fs::read(pdir.ca_cert_path()).map_err(|e| err("io_error", e.to_string()))?;
            let ca_der =
                decode_pem(&ca_pem, "CERTIFICATE").map_err(|e| err("bad_ca", e.to_string()))?;
            let invite_id = random_bytes::<16>().map_err(|e| err("rng_failed", e.to_string()))?;
            let raw_num = u32::from_be_bytes(
                random_bytes::<4>().map_err(|e| err("rng_failed", e.to_string()))?,
            ) % 1_000_000;
            let raw_code = format!("{raw_num:06}");
            let code =
                normalize_invite_code(&raw_code).map_err(|e| err("code_failed", e.to_string()))?;
            let max_uses = flags.uses.max(1);
            if flags.minutes == 0 || flags.minutes > MAX_INVITE_MINUTES {
                return Err(err(
                    "invalid_minutes",
                    format!("--minutes must be in 1..={MAX_INVITE_MINUTES}"),
                ));
            }
            let minutes = flags.minutes;
            let expires_at = now.saturating_add(minutes.saturating_mul(60));
            let shared_store = Arc::new(Mutex::new(store));
            shared_store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .create_invite(invite_id, &code, expires_at, u64::from(max_uses), now)
                .map_err(|e| err("store_error", e.to_string()))?;
            let rt = build_rt().map_err(|e| err("runtime_error", e))?;
            let joined = rt
                .block_on(async move {
                    let listener = TcpListener::bind(bind_addr)
                        .await
                        .map_err(|e| e.to_string())?;
                    let addr = listener.local_addr().map_err(|e| e.to_string())?;
                    let ca_pin_hex = to_lower_hex(&pubkey_sha256(&ca_key.public_bytes()));
                    let invite_uri =
                        format!("ual2://join?host={addr}&code={code}&ca_pin={ca_pin_hex}");
                    print_ok(
                        "v2 invite",
                        json!({
                            "event": "listening",
                            "invite_id_hex": to_lower_hex(&invite_id),
                            "invite_code": code,
                            "ca_pubkey_hash_hex": ca_pin_hex,
                            "invite_uri": invite_uri,
                            "listen": addr.to_string(),
                            "expires_at": expires_at,
                            "max_uses": max_uses,
                        }),
                        as_json,
                    );
                    let limiter = Arc::new(Mutex::new(InviteAttemptLimiter::new(invite_id, 5)));
                    let ca_der_arc = Arc::new(ca_der);
                    let ca_pem_arc = Arc::new(ca_pem);
                    let ca_seed = *ca_key.seed_bytes();
                    let desc_arc = Arc::new(cfg.description);
                    let conn_sem = Arc::new(tokio::sync::Semaphore::new(8));
                    let mut join_set: tokio::task::JoinSet<
                        Result<NodeName, crate::v2::onboarding::OnboardingTransportError>,
                    > = tokio::task::JoinSet::new();
                    let mut accepted = Vec::new();
                    let deadline = tokio::time::Instant::now()
                        .checked_add(Duration::from_secs(minutes * 60))
                        .ok_or_else(|| "invite deadline overflow".to_owned())?;
                    while accepted.len() < max_uses as usize {
                        tokio::select! {
                            done = join_set.join_next(), if !join_set.is_empty() => {
                                if let Some(Ok(Ok(name))) = done {
                                    accepted.push(name.as_str().to_owned());
                                }
                            }
                            accept_res = tokio::time::timeout_at(deadline, listener.accept()) => {
                                match accept_res {
                                    Err(_) => break,
                                    Ok(Err(_)) => {
                                        tokio::time::sleep(Duration::from_millis(50)).await;
                                        continue;
                                    }
                                    Ok(Ok((mut sock, _))) => {
                                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                                            continue;
                                        };
                                        let st_c = shared_store.clone();
                                        let lim_c = limiter.clone();
                                        let der_c = ca_der_arc.clone();
                                        let pem_c = ca_pem_arc.clone();
                                        let desc_c = desc_arc.clone();
                                        let local_node_chk = id.local_node.clone();
                                        let known_peers_chk = pdir.known_peers_path();
                                        join_set.spawn(async move {
                                            let _permit = permit;
                                            let key = Ed25519Keypair::from_seed(ca_seed);
                                            let offline_readiness: crate::v2::IssuerReadinessCheck =
                                                Arc::new(move |s, _| {
                                                    if !s.can_issue() {
                                                        return false;
                                                    }
                                                    let Ok(this_invite_nodes) =
                                                        s.invite_enrolled_nodes(invite_id)
                                                    else {
                                                        return false;
                                                    };
                                                    let mut revoked = std::collections::BTreeSet::new();
                                                    let mut rcur = None;
                                                    while let Ok((page, more)) =
                                                        s.revocations().page_after(rcur, 64)
                                                    {
                                                        for e in page {
                                                            rcur = e.entry_digest().ok();
                                                            if e.scope == un_agent_link_protocol::state::RevocationScope::Node {
                                                                revoked.insert(e.target_node);
                                                            }
                                                        }
                                                        if !more {
                                                            break;
                                                        }
                                                    }
                                                    let mut cur = None;
                                                    while let Ok((page, more)) =
                                                        s.issuances().page_after(cur, 64)
                                                    {
                                                        for ev in page {
                                                            cur = ev.entry_digest().ok();
                                                            if ev.node_name != local_node_chk
                                                                && !revoked.contains(&ev.node_name)
                                                                && !this_invite_nodes
                                                                    .contains(&ev.node_name)
                                                            {
                                                                return false;
                                                            }
                                                        }
                                                        if !more {
                                                            break;
                                                        }
                                                    }
                                                    for n in load_known_peers(&known_peers_chk) {
                                                        if n != local_node_chk
                                                            && !revoked.contains(&n)
                                                            && !this_invite_nodes.contains(&n)
                                                        {
                                                            return false;
                                                        }
                                                    }
                                                    true
                                                });
                                            run_invite_issuer_tcp(
                                                &mut sock,
                                                st_c,
                                                lim_c,
                                                InviteIssuerParams {
                                                    invite_id,
                                                    ca_cert_der: &der_c,
                                                    ca_pem: &pem_c,
                                                    ca_key: &key,
                                                    cluster_description: &desc_c,
                                                    readiness_check: offline_readiness,
                                                    clock: Arc::new(system_now_unix),
                                                },
                                            )
                                            .await
                                        });
                                    }
                                }
                            }
                        }
                    }
                    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    while !join_set.is_empty() {
                        match tokio::time::timeout_at(drain_deadline, join_set.join_next()).await {
                            Ok(Some(Ok(Ok(name)))) => accepted.push(name.as_str().to_owned()),
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => break,
                        }
                    }
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    Ok::<Vec<String>, String>(accepted)
                })
                .map_err(|e| err("invite_failed", e))?;
            print_ok(
                cmd_name,
                json!({ "event": "completed", "joined": joined }),
                as_json,
            );
            Ok(())
        }
        "join" => {
            let Some(code) = flags.positional.first() else {
                return Err(err("missing_code", "expected invite code".to_owned()));
            };
            let Some(host) = flags.host else {
                return Err(err("missing_host", "--host IP:PORT is required".to_owned()));
            };
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let target_pdir = V2ProfileDir::new(&dir);
            target_pdir
                .ensure_isolated_from_v1()
                .map_err(|e| err("invalid_dir", e.to_string()))?;
            if target_pdir.is_v2_dir() {
                return Err(err(
                    "already_initialized",
                    "v2 profile already initialized".to_owned(),
                ));
            }
            if dir.exists()
                && std::fs::read_dir(&dir)
                    .map_err(|e| err("invalid_dir", e.to_string()))?
                    .next()
                    .is_some()
            {
                return Err(err(
                    "invalid_dir",
                    "target directory is not empty".to_owned(),
                ));
            }
            let node = parse_node_name(flags.name).map_err(|e| err("invalid_node", e))?;
            let mut ca_pin = match flags.ca_pin.as_deref() {
                Some(h) => Some(parse_hex32(h).map_err(|e| err("invalid_ca_pin", e))?),
                None => None,
            };
            let mut opts = V2InitOptions::with_node(node.clone());
            opts.profile = flags.profile;
            if let Some(desc) = flags.description {
                opts.description = desc;
            }
            opts.tags = flags.tags;
            opts.listen = flags.listen;
            opts.connect = flags.connect;
            opts.multicast = !flags.no_multicast;
            if let Some(p) = flags.mcp_port {
                opts.mcp_http_port = p;
            }
            let parent = dir
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent).map_err(|e| err("save_failed", e.to_string()))?;
            let target_name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .unwrap_or("profile");
            let pending_dir = parent.join(format!(".{target_name}.v2-join-pending"));
            // Keep retry keys outside pending_dir so renaming staging -> pending_dir never destroys keys.
            let pending_keys_path = parent.join(format!(".{target_name}.v2-join-keys.json"));
            let norm_code =
                normalize_invite_code(code).map_err(|e| err("invalid_code", e.to_string()))?;
            let code_sha_hex = to_lower_hex(&sha256(norm_code.as_bytes()));
            let mut ca_pin_hex_opt = ca_pin.as_ref().map(|h| to_lower_hex(h));

            let commit_dir_atomic = |src: &Path, dst: &Path| -> std::io::Result<()> {
                if dst.exists() {
                    std::fs::remove_dir(dst)?;
                    if let Err(e) = std::fs::rename(src, dst) {
                        let _ = std::fs::create_dir(dst);
                        return Err(e);
                    }
                    sync_parent_dir_io(dst)?;
                    return Ok(());
                }
                std::fs::rename(src, dst)?;
                sync_parent_dir_io(dst)?;
                Ok(())
            };

            #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
            #[serde(rename_all = "snake_case")]
            enum PendingJoinState {
                Staged,
                CommitUncertain,
                Confirmed,
                Rejected,
            }

            #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
            struct PendingJoinMeta {
                version: u64,
                state: PendingJoinState,
                node_name: String,
                admin_node: String,
                invite_code_sha256: String,
                ca_pubkey_hash_hex: String,
                cluster_id_hex: String,
                leaf_cert_sha256_hex: String,
            }

            // Explicit, separate cleanup operations for pending directory vs retry keys.
            if flags.reset_pending && pending_dir.exists() {
                let meta_path = pending_dir.join("pending-join-meta.json");
                let safe_without_force = std::fs::read(&meta_path)
                    .ok()
                    .and_then(|raw| serde_json::from_slice::<PendingJoinMeta>(&raw).ok())
                    .is_some_and(|m| {
                        m.version == 1
                            && matches!(
                                m.state,
                                PendingJoinState::Staged | PendingJoinState::Rejected
                            )
                    });
                if !safe_without_force && !flags.force_reset {
                    return Err(err(
                        "reset_requires_force",
                        "pending join holds CommitUncertain/Confirmed or unreadable metadata; pass --force-reset to discard or --accept-uncertain to adopt"
                            .to_owned(),
                    ));
                }
                std::fs::remove_dir_all(&pending_dir)
                    .map_err(|e| err("save_failed", e.to_string()))?;
                sync_parent_dir(&pending_dir).map_err(|e| err("save_failed", e))?;
            }
            if flags.reset_keys && pending_keys_path.exists() {
                std::fs::remove_file(&pending_keys_path)
                    .map_err(|e| err("save_failed", e.to_string()))?;
                sync_parent_dir(&pending_keys_path).map_err(|e| err("save_failed", e))?;
            }

            // Resume a previously staged enrollment, validating typed metadata, CA hash,
            // invite hash, and full profile BEFORE moving into dir.
            if V2ProfileDir::new(&pending_dir).is_v2_dir() {
                let meta_path = pending_dir.join("pending-join-meta.json");
                let meta_raw = std::fs::read(&meta_path).map_err(|e| {
                    err(
                        "pending_join_corrupt",
                        format!("missing pending join metadata: {e}"),
                    )
                })?;
                let mut meta: PendingJoinMeta = serde_json::from_slice(&meta_raw).map_err(|e| {
                    err(
                        "pending_join_corrupt",
                        format!("corrupt pending join metadata: {e}"),
                    )
                })?;
                if meta.version != 1 {
                    return Err(err(
                        "pending_join_corrupt",
                        "unsupported pending join metadata version".to_owned(),
                    ));
                }
                match meta.state {
                    PendingJoinState::Rejected => {
                        return Err(err(
                            "join_rejected",
                            "staged join was explicitly rejected by issuer".to_owned(),
                        ));
                    }
                    PendingJoinState::Staged => {
                        return Err(err(
                            "pending_join_uncommitted",
                            "staged join never attempted EnrollCommit; re-run with --reset-pending to clear the staged directory while keeping your retry keys"
                                .to_owned(),
                        ));
                    }
                    PendingJoinState::CommitUncertain | PendingJoinState::Confirmed => {}
                }
                if meta.node_name != node.as_str() {
                    return Err(err(
                        "pending_join_mismatch",
                        format!(
                            "pending join belongs to node '{}', not '{}'",
                            meta.node_name,
                            node.as_str()
                        ),
                    ));
                }
                if meta.invite_code_sha256 != code_sha_hex {
                    return Err(err(
                        "pending_join_mismatch",
                        "pending join invite code does not match requested invite code".to_owned(),
                    ));
                }
                if let Some(ref exp_pin) = ca_pin_hex_opt
                    && meta.ca_pubkey_hash_hex != *exp_pin
                {
                    return Err(err(
                        "pending_join_mismatch",
                        "pending join CA pin does not match --ca-pin".to_owned(),
                    ));
                }
                let expected_admin = NodeName::parse(&meta.admin_node).map_err(|_| {
                    err(
                        "pending_join_corrupt",
                        "invalid admin_node in pending join metadata".to_owned(),
                    )
                })?;
                {
                    let (cfg_chk, id_chk, store_chk) =
                        load_v2_identity_and_store(&pending_dir, now)
                            .map_err(|e| err("pending_join_corrupt", e.to_string()))?;
                    if id_chk.local_node != node || cfg_chk.node_name != node.as_str() {
                        return Err(err(
                            "pending_join_mismatch",
                            "pending join identity does not match requested node name".to_owned(),
                        ));
                    }
                    let actual_pin_hex = to_lower_hex(&pubkey_sha256(&id_chk.ca_pub));
                    if meta.ca_pubkey_hash_hex != actual_pin_hex {
                        return Err(err(
                            "pending_join_mismatch",
                            "pending join metadata CA hash does not match staged CA certificate"
                                .to_owned(),
                        ));
                    }
                    if let Some(ref exp_pin) = ca_pin_hex_opt
                        && actual_pin_hex != *exp_pin
                    {
                        return Err(err(
                            "pending_join_mismatch",
                            "pending join CA key does not match --ca-pin".to_owned(),
                        ));
                    }
                    if meta.cluster_id_hex != id_chk.cluster_id.to_hex() {
                        return Err(err(
                            "pending_join_corrupt",
                            "pending join cluster_id mismatch".to_owned(),
                        ));
                    }
                    let actual_leaf_sha_hex = to_lower_hex(&sha256(&id_chk.leaf_cert_der));
                    if meta.leaf_cert_sha256_hex != actual_leaf_sha_hex {
                        return Err(err(
                            "pending_join_corrupt",
                            "pending join leaf certificate hash mismatch".to_owned(),
                        ));
                    }
                    let active_issuer_ok = match store_chk.issuer_epochs().current_active() {
                        Ok(Some(ie)) => ie.active_issuer_node == expected_admin,
                        _ => load_known_peers(&V2ProfileDir::new(&pending_dir).known_peers_path())
                            .contains(&expected_admin),
                    };
                    if !active_issuer_ok {
                        return Err(err(
                            "pending_join_mismatch",
                            "pending join admin_node does not match staged issuer metadata"
                                .to_owned(),
                        ));
                    }
                    drop(store_chk);
                    drop(id_chk);
                }
                // For CommitUncertain, verify the staged enrollment BEFORE sending EnrollCommit
                // on reconnect. Explicit mismatches always fail even with --accept-uncertain.
                let mut adopt_reason: Option<String> = None;
                if meta.state == PendingJoinState::CommitUncertain {
                    enum UncertainConfirmError {
                        UnreachableOrClosed(String),
                        Mismatch(String),
                    }
                    let confirm_res: Result<(), UncertainConfirmError> = (|| {
                        if !pending_keys_path.exists() {
                            return Err(UncertainConfirmError::UnreachableOrClosed(
                                "saved retry keys not found".to_owned(),
                            ));
                        }
                        let raw =
                            Zeroizing::new(std::fs::read(&pending_keys_path).map_err(|e| {
                                UncertainConfirmError::UnreachableOrClosed(e.to_string())
                            })?);
                        let dto: Value = serde_json::from_slice(&raw).map_err(|e| {
                            UncertainConfirmError::UnreachableOrClosed(e.to_string())
                        })?;
                        let ed_hex = dto["ed25519_pkcs8_hex"].as_str().ok_or_else(|| {
                            UncertainConfirmError::UnreachableOrClosed(
                                "missing ed25519 key".to_owned(),
                            )
                        })?;
                        let x_hex = dto["x25519_secret_hex"].as_str().ok_or_else(|| {
                            UncertainConfirmError::UnreachableOrClosed(
                                "missing x25519 key".to_owned(),
                            )
                        })?;
                        let ed_der = Zeroizing::new(
                            decode_hex_bytes(ed_hex)
                                .map_err(UncertainConfirmError::UnreachableOrClosed)?,
                        );
                        let x_vec = Zeroizing::new(
                            decode_hex_bytes(x_hex)
                                .map_err(UncertainConfirmError::UnreachableOrClosed)?,
                        );
                        let x_arr: [u8; 32] = x_vec.as_slice().try_into().map_err(|_| {
                            UncertainConfirmError::UnreachableOrClosed(
                                "invalid x25519 key len".to_owned(),
                            )
                        })?;
                        let ed_k = Ed25519Keypair::from_pkcs8_der(&ed_der).map_err(|e| {
                            UncertainConfirmError::UnreachableOrClosed(e.to_string())
                        })?;
                        let x_k = X25519Secret::from_bytes(x_arr);
                        let exp_leaf_sha = meta.leaf_cert_sha256_hex.clone();
                        let exp_cluster_id = meta.cluster_id_hex.clone();
                        let exp_admin_node = meta.admin_node.clone();
                        let exp_pin = parse_hex32(&meta.ca_pubkey_hash_hex)
                            .map_err(UncertainConfirmError::Mismatch)?;
                        let mismatch_slot = std::sync::Arc::new(std::sync::Mutex::new(None));
                        let mismatch_hook = mismatch_slot.clone();
                        let code_c = norm_code.clone();
                        let node_c = node.clone();
                        let rt = build_rt().map_err(UncertainConfirmError::UnreachableOrClosed)?;
                        rt.block_on(async move {
                            let mut sock = TcpStream::connect(host).await.map_err(|e| {
                                UncertainConfirmError::UnreachableOrClosed(e.to_string())
                            })?;
                            let join_res = run_invite_joiner_tcp_with_hooks(
                                &mut sock,
                                InviteJoinerParams {
                                    invite_id: None,
                                    mode: InviteMode::SingleUse {
                                        ca_pubkey_hash: Some(exp_pin),
                                    },
                                    code: &code_c,
                                    joiner_node: node_c,
                                    joiner_ed_key: &ed_k,
                                    joiner_enc_x25519_pub: x_k.public_bytes(),
                                    now_unix: now,
                                },
                                |enrolled| {
                                    let got_leaf = to_lower_hex(&sha256(&enrolled.leaf_cert_der));
                                    if got_leaf != exp_leaf_sha {
                                        let msg = "reconnected leaf certificate hash does not match staged enrollment".to_owned();
                                        *mismatch_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                        return Err(msg);
                                    }
                                    if enrolled.cluster_id.to_hex() != exp_cluster_id {
                                        let msg = "reconnected cluster_id does not match staged enrollment".to_owned();
                                        *mismatch_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                        return Err(msg);
                                    }
                                    if enrolled.admin_node.as_str() != exp_admin_node {
                                        let msg = "reconnected admin_node does not match staged enrollment".to_owned();
                                        *mismatch_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                        return Err(msg);
                                    }
                                    Ok(())
                                },
                                || Ok(()),
                            )
                            .await;
                            if let Some(m) = mismatch_slot
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                            {
                                return Err(UncertainConfirmError::Mismatch(m));
                            }
                            match join_res {
                                Ok(_) => Ok(()),
                                Err(OnboardingTransportError::RemoteError {
                                    code:
                                        OnboardingErrorCode::NameUnavailable
                                        | OnboardingErrorCode::Conflict
                                        | OnboardingErrorCode::SasMismatch,
                                    message,
                                }) => Err(UncertainConfirmError::Mismatch(message)),
                                Err(e) => Err(UncertainConfirmError::UnreachableOrClosed(
                                    e.to_string(),
                                )),
                            }
                        })
                    })();
                    match confirm_res {
                        Ok(()) => {
                            meta.state = PendingJoinState::Confirmed;
                            let val = serde_json::to_value(&meta)
                                .map_err(|e| err("save_failed", e.to_string()))?;
                            write_private_json_atomic(&meta_path, &val)
                                .map_err(|e| err("save_failed", e))?;
                        }
                        Err(UncertainConfirmError::Mismatch(reason)) => {
                            return Err(err("pending_join_mismatch", reason));
                        }
                        Err(UncertainConfirmError::UnreachableOrClosed(reason))
                            if !flags.accept_uncertain =>
                        {
                            return Err(err(
                                "join_commit_uncertain",
                                format!(
                                    "pending join at '{}' is CommitUncertain and issuer could not confirm commit; re-run while invite is open, or pass --accept-uncertain after verifying enrollment on the cluster (or --reset-pending --force-reset to discard): {reason}",
                                    pending_dir.display()
                                ),
                            ));
                        }
                        Err(UncertainConfirmError::UnreachableOrClosed(reason)) => {
                            adopt_reason = Some(reason);
                        }
                    }
                }
                // Keep pending-join-meta.json intact across rename so move failures remain resumable.
                commit_dir_atomic(&pending_dir, &dir).map_err(|e| {
                    err(
                        "save_failed",
                        format!(
                            "failed to move pending join '{}' into '{}': {e}",
                            pending_dir.display(),
                            dir.display()
                        ),
                    )
                })?;
                let _ = std::fs::remove_file(dir.join("pending-join-meta.json"));
                let _ = std::fs::remove_file(&pending_keys_path);
                let (cfg_done, id_done, store_done) = load_v2_identity_and_store(&dir, now)
                    .map_err(|e| err("load_failed", e.to_string()))?;
                let mut out = json!({
                    "dir": dir.display().to_string(),
                    "cluster_id_hex": id_done.cluster_id.to_hex(),
                    "ca_pubkey_hash_hex": to_lower_hex(&pubkey_sha256(&id_done.ca_pub)),
                    "node_name": id_done.local_node.as_str(),
                    "is_admin": cfg_done.is_admin,
                    "trust_state": format!("{:?}", store_done.trust_state()).to_lowercase(),
                    "mcp_http_bind": cfg_done.mcp_http_bind,
                    "mcp_http_port": cfg_done.mcp_http_port,
                    "resumed": true,
                    "resumed_state": meta.state,
                });
                if meta.state == PendingJoinState::CommitUncertain
                    && let Some(obj) = out.as_object_mut()
                {
                    obj.insert(
                        "warning".to_owned(),
                        json!("resumed_from_commit_uncertain_verify_cluster_sync"),
                    );
                    if let Some(reason) = adopt_reason {
                        obj.insert("adopt_reason".to_owned(), json!(reason));
                    }
                }
                print_ok(cmd_name, out, as_json);
                return Ok(());
            }

            // Persist joiner keys beside pending_dir BEFORE connecting so retries keep identical keys.
            let (ed_key, x_key) = if pending_keys_path.exists() {
                let raw = Zeroizing::new(
                    std::fs::read(&pending_keys_path)
                        .map_err(|e| err("pending_join_corrupt", e.to_string()))?,
                );
                let dto: Value = serde_json::from_slice(&raw)
                    .map_err(|e| err("pending_join_corrupt", e.to_string()))?;
                if dto["node_name"].as_str() != Some(node.as_str()) {
                    return Err(err(
                        "pending_join_mismatch",
                        "saved pending join keys belong to a different node name; pass --reset-keys only if no certificate was issued for the previous node"
                            .to_owned(),
                    ));
                }
                if let Some(saved_pin) = dto["ca_pin_hex"].as_str() {
                    if let Some(ref exp_pin) = ca_pin_hex_opt {
                        if saved_pin != exp_pin {
                            return Err(err(
                                "pending_join_mismatch",
                                "saved pending join keys belong to a different --ca-pin; pass --reset-keys only if no certificate was issued for the previous cluster"
                                    .to_owned(),
                            ));
                        }
                    } else {
                        let parsed =
                            parse_hex32(saved_pin).map_err(|e| err("pending_join_corrupt", e))?;
                        ca_pin = Some(parsed);
                        ca_pin_hex_opt = Some(saved_pin.to_owned());
                    }
                }
                let ed_hex = dto["ed25519_pkcs8_hex"]
                    .as_str()
                    .ok_or_else(|| err("pending_join_corrupt", "missing ed25519 key".to_owned()))?;
                let x_hex = dto["x25519_secret_hex"]
                    .as_str()
                    .ok_or_else(|| err("pending_join_corrupt", "missing x25519 key".to_owned()))?;
                let ed_der = Zeroizing::new(
                    decode_hex_bytes(ed_hex).map_err(|e| err("pending_join_corrupt", e))?,
                );
                let x_vec = Zeroizing::new(
                    decode_hex_bytes(x_hex).map_err(|e| err("pending_join_corrupt", e))?,
                );
                let x_arr: [u8; 32] = x_vec.as_slice().try_into().map_err(|_| {
                    err("pending_join_corrupt", "invalid x25519 key len".to_owned())
                })?;
                let ed = Ed25519Keypair::from_pkcs8_der(&ed_der)
                    .map_err(|e| err("pending_join_corrupt", e.to_string()))?;
                // Allow re-binding pre-stage retry keys to a corrected/fresh invite code while
                // keeping node_name, ca_pin, and keypair identical. Persist a newly supplied pin too.
                let code_changed =
                    dto["invite_code_sha256"].as_str() != Some(code_sha_hex.as_str());
                let pin_added = dto["ca_pin_hex"].as_str().is_none() && ca_pin_hex_opt.is_some();
                if code_changed || pin_added {
                    let mut updated = dto.clone();
                    if let Some(obj) = updated.as_object_mut() {
                        obj.insert("invite_code_sha256".to_owned(), json!(code_sha_hex));
                        if let Some(ref p) = ca_pin_hex_opt {
                            obj.insert("ca_pin_hex".to_owned(), json!(p));
                        }
                    }
                    write_private_json_atomic(&pending_keys_path, &updated)
                        .map_err(|e| err("save_failed", e))?;
                }
                (ed, X25519Secret::from_bytes(x_arr))
            } else {
                let ed =
                    Ed25519Keypair::generate().map_err(|e| err("keygen_failed", e.to_string()))?;
                let x =
                    X25519Secret::generate().map_err(|e| err("keygen_failed", e.to_string()))?;
                let ed_der = Zeroizing::new(ed.to_pkcs8_der());
                let x_bytes = x.to_bytes();
                let key_doc = json!({
                    "version": 1,
                    "node_name": node.as_str(),
                    "invite_code_sha256": code_sha_hex,
                    "ca_pin_hex": ca_pin_hex_opt,
                    "ed25519_pkcs8_hex": to_lower_hex(&ed_der),
                    "x25519_secret_hex": to_lower_hex(&*x_bytes),
                });
                write_private_json_atomic(&pending_keys_path, &key_doc)
                    .map_err(|e| err("save_failed", e))?;
                (ed, x)
            };
            let x_pub = x_key.public_bytes();
            let stage_nonce = random_bytes::<8>().map_err(|e| err("rng_failed", e.to_string()))?;
            let staging_tmp = parent.join(format!(".v2-join-{}", to_lower_hex(&stage_nonce)));
            let staged_ok = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let staged_ok_hook = staged_ok.clone();
            let commit_uncertain_persisted =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let commit_uncertain_hook = commit_uncertain_persisted.clone();
            let staged_meta: std::sync::Arc<std::sync::Mutex<Option<PendingJoinMeta>>> =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            let staged_meta_hook = staged_meta.clone();
            let staged_meta_attempt = staged_meta.clone();
            let staging_for_hook = staging_tmp.clone();
            let pending_for_hook = pending_dir.clone();
            let pending_for_attempt = pending_dir.clone();
            let opts_for_hook = opts.clone();
            let node_c = node.clone();
            let node_meta = node.clone();
            let code_c = norm_code;
            let code_sha_meta = code_sha_hex;
            enum JoinAttemptError {
                ExplicitRejection(String),
                Uncertain(String),
            }
            let rt = build_rt().map_err(|e| err("runtime_error", e))?;
            let summary_res = rt.block_on(async move {
                let mut sock = TcpStream::connect(host)
                    .await
                    .map_err(|e| JoinAttemptError::Uncertain(e.to_string()))?;
                let mut saved_summary = None;
                let join_res = run_invite_joiner_tcp_with_hooks(
                    &mut sock,
                    InviteJoinerParams {
                        invite_id: None,
                        mode: InviteMode::SingleUse {
                            ca_pubkey_hash: ca_pin,
                        },
                        code: &code_c,
                        joiner_node: node_c,
                        joiner_ed_key: &ed_key,
                        joiner_enc_x25519_pub: x_pub,
                        now_unix: now,
                    },
                    |enrolled| {
                        let s = save_enrolled_v2_node(
                            &staging_for_hook,
                            enrolled,
                            &ed_key,
                            &x_key,
                            opts_for_hook,
                        )
                        .map_err(|e| e.to_string())?;
                        let meta_doc = PendingJoinMeta {
                            version: 1,
                            state: PendingJoinState::Staged,
                            node_name: node_meta.as_str().to_owned(),
                            admin_node: enrolled.admin_node.as_str().to_owned(),
                            invite_code_sha256: code_sha_meta,
                            ca_pubkey_hash_hex: s.ca_pubkey_hash_hex.clone(),
                            cluster_id_hex: s.cluster_id_hex.clone(),
                            leaf_cert_sha256_hex: to_lower_hex(&sha256(&enrolled.leaf_cert_der)),
                        };
                        let meta_val =
                            serde_json::to_value(&meta_doc).map_err(|e| e.to_string())?;
                        write_private_json_atomic(
                            &staging_for_hook.join("pending-join-meta.json"),
                            &meta_val,
                        )?;
                        // Atomically rename completed profile into pending_dir BEFORE any commit send.
                        std::fs::rename(&staging_for_hook, &pending_for_hook)
                            .map_err(|e| e.to_string())?;
                        sync_parent_dir(&pending_for_hook)?;
                        *staged_meta_hook.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(meta_doc);
                        staged_ok_hook.store(true, std::sync::atomic::Ordering::Release);
                        saved_summary = Some(s);
                        Ok(())
                    },
                    || {
                        let mut g = staged_meta_attempt
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let meta = g
                            .as_mut()
                            .ok_or_else(|| "missing staged join metadata".to_owned())?;
                        meta.state = PendingJoinState::CommitUncertain;
                        let val = serde_json::to_value(&*meta).map_err(|e| e.to_string())?;
                        write_private_json_atomic(
                            &pending_for_attempt.join("pending-join-meta.json"),
                            &val,
                        )?;
                        commit_uncertain_hook.store(true, std::sync::atomic::Ordering::Release);
                        Ok(())
                    },
                )
                .await;
                if let Err(e) = join_res {
                    // Once CommitUncertain is persisted (EnrollCommit may be sent), NEVER wipe
                    // pending_dir or pending_keys_path. Before send, always keep pending_keys_path
                    // intact on any RemoteError so idempotent retries can reuse the same keys.
                    if commit_uncertain_hook.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(JoinAttemptError::Uncertain(e.to_string()));
                    }
                    return match e {
                        OnboardingTransportError::RemoteError {
                            code:
                                OnboardingErrorCode::Expired
                                | OnboardingErrorCode::AuthFailed
                                | OnboardingErrorCode::NameUnavailable
                                | OnboardingErrorCode::AttemptsExhausted
                                | OnboardingErrorCode::SasMismatch
                                | OnboardingErrorCode::Conflict,
                            message,
                        } => Err(JoinAttemptError::ExplicitRejection(message)),
                        other => Err(JoinAttemptError::Uncertain(other.to_string())),
                    };
                }
                saved_summary.ok_or_else(|| {
                    JoinAttemptError::Uncertain("missing staged enrollment summary".to_owned())
                })
            });
            let mut summary = match summary_res {
                Ok(s) => s,
                Err(JoinAttemptError::ExplicitRejection(msg)) => {
                    let _ = std::fs::remove_dir_all(&staging_tmp);
                    if staged_ok.load(std::sync::atomic::Ordering::Acquire) {
                        let _ = std::fs::remove_dir_all(&pending_dir);
                    }
                    return Err(err("join_rejected", msg));
                }
                Err(JoinAttemptError::Uncertain(e)) => {
                    let _ = std::fs::remove_dir_all(&staging_tmp);
                    if commit_uncertain_persisted.load(std::sync::atomic::Ordering::Acquire) {
                        // Preserve pending_dir & metadata after EnrollCommit may have reached issuer!
                        return Err(err(
                            "join_commit_uncertain",
                            format!(
                                "enrollment credentials preserved at '{}'; re-run `v2 join` to finalize after verifying commit: {e}",
                                pending_dir.display()
                            ),
                        ));
                    }
                    if staged_ok.load(std::sync::atomic::Ordering::Acquire) {
                        let _ = std::fs::remove_dir_all(&pending_dir);
                    }
                    return Err(err("join_failed", e));
                }
            };
            if let Some(mut meta) = staged_meta.lock().unwrap_or_else(|e| e.into_inner()).take() {
                meta.state = PendingJoinState::Confirmed;
                let val = serde_json::to_value(&meta).map_err(|e| {
                    err(
                        "save_failed",
                        format!(
                            "enrollment credentials preserved at '{}'; failed to encode confirmed metadata: {e}",
                            pending_dir.display()
                        ),
                    )
                })?;
                write_private_json_atomic(&pending_dir.join("pending-join-meta.json"), &val)
                    .map_err(|e| {
                        err(
                            "save_failed",
                            format!(
                                "enrollment credentials preserved at '{}'; failed to persist confirmed metadata: {e}",
                                pending_dir.display()
                            ),
                        )
                    })?;
            }
            // Keep pending-join-meta.json intact across final rename so move failures remain resumable.
            if let Err(e) = commit_dir_atomic(&pending_dir, &dir) {
                return Err(err(
                    "save_failed",
                    format!(
                        "enrollment credentials preserved at '{}'; re-run `v2 join` to finalize move into '{}': {e}",
                        pending_dir.display(),
                        dir.display()
                    ),
                ));
            }
            let _ = std::fs::remove_file(dir.join("pending-join-meta.json"));
            let _ = std::fs::remove_file(&pending_keys_path);
            summary.dir = dir.display().to_string();
            let val =
                serde_json::to_value(summary).map_err(|e| err("encode_failed", e.to_string()))?;
            print_ok(cmd_name, val, as_json);
            Ok(())
        }
        "start" => {
            #[cfg(feature = "zenoh")]
            {
                let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
                let rt = build_rt().map_err(|e| err("runtime_error", e))?;
                rt.block_on(async move {
                    let handle = crate::v2::daemon::start_v2_daemon(
                        &dir,
                        crate::v2::daemon::V2DaemonOptions::default(),
                    )
                    .await
                    .map_err(|e| err("start_failed", e.to_string()))?;
                    let report = handle.doctor_report();
                    let val = serde_json::to_value(&report)
                        .map_err(|e| err("encode_failed", e.to_string()))?;
                    print_ok("v2 start", val, as_json);
                    #[cfg(unix)]
                    {
                        use tokio::signal::unix::{SignalKind, signal};
                        let mut sigterm = signal(SignalKind::terminate())
                            .map_err(|e| err("signal_error", e.to_string()))?;
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = sigterm.recv() => {}
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                    handle.shutdown().await;
                    Ok(())
                })
            }
            #[cfg(not(feature = "zenoh"))]
            {
                let _ = flags;
                Err(err(
                    "unsupported",
                    "v2 start requires the zenoh feature".to_owned(),
                ))
            }
        }
        "doctor" => {
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            let _profile_lock = match acquire_profile_access(&pdir)
                .map_err(|e| err("lock_error", e.to_string()))?
            {
                ProfileAccess::RunningDaemon => {
                    let val = call_admin_ipc(&pdir.ipc_path(), AdminIpcCommand::Doctor)
                        .map_err(|(c, m)| err(&c, m))?;
                    print_ok(cmd_name, val, as_json);
                    return Ok(());
                }
                ProfileAccess::Offline(lock) => lock,
            };
            let (cfg, _id, store) = load_v2_identity_and_store(&dir, now)
                .map_err(|e| err("load_failed", e.to_string()))?;
            let mcp_addr = if cfg.mcp_http_enabled {
                cfg.mcp_bind_ip()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, cfg.mcp_http_port))
            } else {
                None
            };
            let report = build_doctor_v2_report(&store, mcp_addr, None);
            let val =
                serde_json::to_value(report).map_err(|e| err("encode_failed", e.to_string()))?;
            print_ok(cmd_name, val, as_json);
            Ok(())
        }
        "token" => {
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            let action = flags
                .positional
                .first()
                .map(String::as_str)
                .ok_or_else(|| {
                    err(
                        "missing_action",
                        "expected issue|rotate|revoke|list".to_owned(),
                    )
                })?;
            let _profile_lock = match acquire_profile_access(&pdir)
                .map_err(|e| err("lock_error", e.to_string()))?
            {
                ProfileAccess::RunningDaemon => {
                    let cmd = match action {
                        "issue" => {
                            let agent = flags.agent.ok_or_else(|| {
                                err("missing_agent", "--agent is required".to_owned())
                            })?;
                            AdminIpcCommand::TokenIssue {
                                profile: flags.profile,
                                agent,
                                port: flags.port,
                            }
                        }
                        "rotate" => {
                            let agent = flags.agent.ok_or_else(|| {
                                err("missing_agent", "--agent is required".to_owned())
                            })?;
                            AdminIpcCommand::TokenRotate {
                                profile: flags.profile,
                                agent,
                                port: flags.port,
                                grace_secs: flags.grace_secs,
                            }
                        }
                        "revoke" => {
                            if flags.token_id.is_none() && flags.agent.is_none() {
                                return Err(err(
                                    "missing_target",
                                    "specify --token-id or --agent".to_owned(),
                                ));
                            }
                            AdminIpcCommand::TokenRevoke {
                                token_id: flags.token_id,
                                profile: flags.profile,
                                agent: flags.agent,
                            }
                        }
                        "list" => AdminIpcCommand::TokenList,
                        other => {
                            return Err(err(
                                "unknown_action",
                                format!("unknown token action '{other}'"),
                            ));
                        }
                    };
                    let val = call_admin_ipc(&pdir.ipc_path(), cmd).map_err(|(c, m)| err(&c, m))?;
                    print_ok(cmd_name, val, as_json);
                    return Ok(());
                }
                ProfileAccess::Offline(lock) => lock,
            };
            let mut tokens = TokenStore::open(pdir.tokens_path())
                .map_err(|e| err("token_store_error", e.to_string()))?;
            match action {
                "issue" => {
                    let agent = flags
                        .agent
                        .as_deref()
                        .ok_or_else(|| err("missing_agent", "--agent is required".to_owned()))?;
                    let port = match flags.port {
                        Some(p) => p,
                        None => V2NodeConfig::load(&pdir.config_path())
                            .map(|c| c.mcp_http_port)
                            .map_err(|e| err("config_error", e.to_string()))?,
                    };
                    let (rec, raw_tok) = tokens
                        .issue_token(&flags.profile, agent, port, now)
                        .map_err(|e| err("issue_failed", e.to_string()))?;
                    print_ok(
                        cmd_name,
                        json!({
                            "token_id": rec.token_id,
                            "token_family_id": rec.token_family_id,
                            "profile": rec.profile,
                            "agent": rec.agent,
                            "bound_port": rec.bound_port,
                            "status": "active",
                            "token": raw_tok.as_str(),
                        }),
                        as_json,
                    );
                    Ok(())
                }
                "rotate" => {
                    let agent = flags
                        .agent
                        .as_deref()
                        .ok_or_else(|| err("missing_agent", "--agent is required".to_owned()))?;
                    let port = match flags.port {
                        Some(p) => p,
                        None => V2NodeConfig::load(&pdir.config_path())
                            .map(|c| c.mcp_http_port)
                            .map_err(|e| err("config_error", e.to_string()))?,
                    };
                    let (auth, new_tok) = tokens
                        .prepare_rotation(&flags.profile, agent, port, flags.grace_secs, now)
                        .map_err(|e| err("rotate_failed", e.to_string()))?;
                    tokens
                        .activate_dual_accepted(&flags.profile, agent, now)
                        .map_err(|e| err("rotate_failed", e.to_string()))?;
                    print_ok(
                        cmd_name,
                        json!({
                            "token_id": auth.token_id,
                            "token_family_id": auth.token_family_id,
                            "profile": auth.profile,
                            "agent": auth.agent,
                            "bound_port": auth.bound_port,
                            "phase": "dual_accepted",
                            "token": new_tok.as_str(),
                        }),
                        as_json,
                    );
                    Ok(())
                }
                "revoke" => {
                    let revoked = if let Some(tid) = flags.token_id.as_deref() {
                        tokens
                            .emergency_revoke_token(tid, now)
                            .map_err(|e| err("revoke_failed", e.to_string()))?
                    } else if let Some(agent) = flags.agent.as_deref() {
                        tokens
                            .emergency_revoke_agent(&flags.profile, agent, now)
                            .map_err(|e| err("revoke_failed", e.to_string()))?
                    } else {
                        return Err(err(
                            "missing_target",
                            "specify --token-id or --agent".to_owned(),
                        ));
                    };
                    print_ok(cmd_name, json!({ "revoked_token_ids": revoked }), as_json);
                    Ok(())
                }
                "list" => {
                    let items: Vec<Value> = tokens
                        .records()
                        .iter()
                        .map(|r| {
                            json!({
                                "token_id": r.token_id,
                                "token_family_id": r.token_family_id,
                                "profile": r.profile,
                                "agent": r.agent,
                                "bound_port": r.bound_port,
                                "status": format!("{:?}", r.status),
                                "created_at": r.created_at,
                                "retired_at": r.retired_at,
                            })
                        })
                        .collect();
                    print_ok(cmd_name, json!({ "tokens": items }), as_json);
                    Ok(())
                }
                other => Err(err(
                    "unknown_action",
                    format!("unknown token action '{other}'"),
                )),
            }
        }
        "mcp" => {
            if flags.positional.len() != 3 {
                return Err(err(
                    "invalid_args",
                    "expected: v2 mcp APP diff|apply|remove FILE".to_owned(),
                ));
            }
            let dialect = parse_dialect(&flags.positional[0]).map_err(|e| err("invalid_app", e))?;
            let op = match flags.positional[1].as_str() {
                "diff" => EditOp::Diff,
                "apply" => EditOp::Apply,
                "remove" => EditOp::Remove,
                other => return Err(err("invalid_op", format!("unknown mcp op '{other}'"))),
            };
            let file = Path::new(&flags.positional[2]);
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            let cfg = V2NodeConfig::load(&pdir.config_path())
                .map_err(|e| err("config_error", e.to_string()))?;
            let agent = flags.agent.as_deref().unwrap_or(dialect.as_str());
            let token_store = TokenStore::open(pdir.tokens_path()).ok();
            if dialect == ClientDialect::ClaudeDesktop {
                return Err(err(
                    "unsupported_dialect",
                    "claude-desktop requires a v2 stdio bridge which is not yet available; use an HTTP MCP client dialect".to_owned(),
                ));
            }
            let spec = {
                let url = flags.url.clone().unwrap_or_else(|| {
                    format!(
                        "http://{}:{}/mcp/{agent}",
                        cfg.mcp_http_bind, cfg.mcp_http_port
                    )
                });
                let (bearer_token, bearer_token_env_var) = if let Some(var) = flags.bearer_env {
                    (None, Some(var))
                } else {
                    (None, Some("UN_AGENT_LINK_MCP_TOKEN".to_owned()))
                };
                TransportSpec::Http {
                    url,
                    bearer_token,
                    bearer_token_env_var,
                }
            };
            let opts = EditOptions {
                profile: &flags.profile,
                agent,
                allow_plaintext_in_git: flags.allow_git_tracked,
                token_store: token_store.as_ref(),
            };
            let res = edit_client_config(dialect, op, file, &spec, &opts)
                .map_err(|e| err("mcp_edit_failed", e.to_string()))?;
            print_ok(
                cmd_name,
                json!({
                    "dialect": res.dialect.as_str(),
                    "change": format!("{:?}", res.change).to_lowercase(),
                    "preview": res.masked_snippet,
                }),
                as_json,
            );
            Ok(())
        }
        "revoke" => {
            let Some(target_raw) = flags.positional.first() else {
                return Err(err("missing_node", "expected target node name".to_owned()));
            };
            let target =
                NodeName::parse(target_raw).map_err(|e| err("invalid_node", e.to_string()))?;
            let scope = parse_scope(flags.scope.as_deref()).map_err(|e| err("invalid_scope", e))?;
            let cert_serial_override = match flags.serial.as_deref() {
                Some(h) => {
                    let b = decode_hex_bytes(h).map_err(|e| err("invalid_serial", e))?;
                    let arr: [u8; 16] = b.as_slice().try_into().map_err(|_| {
                        err(
                            "invalid_serial",
                            "expected 32 hex chars for --serial".to_owned(),
                        )
                    })?;
                    let ser = un_agent_link_protocol::identity::CertSerial::from_bytes(arr)
                        .map_err(|e| err("invalid_serial", e.to_string()))?;
                    Some((h.to_owned(), ser))
                }
                None => None,
            };
            let pubkey_override = match flags.pubkey_hash.as_deref() {
                Some(h) => {
                    let arr = parse_hex32(h).map_err(|e| err("invalid_pubkey_hash", e))?;
                    Some((h.to_owned(), arr))
                }
                None => None,
            };
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            let reason = flags
                .reason
                .unwrap_or_else(|| "revoked by admin".to_owned());
            let _profile_lock = match acquire_profile_access(&pdir)
                .map_err(|e| err("lock_error", e.to_string()))?
            {
                ProfileAccess::RunningDaemon => {
                    let out = call_admin_ipc(
                        &pdir.ipc_path(),
                        AdminIpcCommand::Revoke {
                            target_node: target.as_str().to_owned(),
                            scope: AdminIpcRevokeScope::from(scope),
                            reason,
                            cert_serial_hex: cert_serial_override.as_ref().map(|(h, _)| h.clone()),
                            pubkey_sha256_hex: pubkey_override.as_ref().map(|(h, _)| h.clone()),
                        },
                    )
                    .map_err(|(c, m)| err(&c, m))?;
                    print_ok(cmd_name, out, as_json);
                    return Ok(());
                }
                ProfileAccess::Offline(lock) => lock,
            };
            let out = revoke_v2_target_with_selector(
                &dir,
                target,
                scope,
                reason,
                cert_serial_override.map(|(_, s)| s),
                pubkey_override.map(|(_, h)| h),
                now,
            )
            .map_err(|e| err("revoke_failed", e.to_string()))?;
            print_ok(cmd_name, out, as_json);
            Ok(())
        }
        "ca" => {
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            match flags.positional.first().map(String::as_str) {
                Some("export") if flags.positional.len() == 2 => {
                    let raw_file = PathBuf::from(&flags.positional[1]);
                    let abs_file = if raw_file.is_absolute() {
                        raw_file
                    } else {
                        std::env::current_dir()
                            .map_err(|e| err("io_error", e.to_string()))?
                            .join(raw_file)
                    };
                    let pass =
                        read_passphrase(flags.passphrase_env.as_deref(), "CA backup passphrase: ")
                            .map_err(|e| err("passphrase_error", e))?;
                    let _profile_lock = match acquire_profile_access(&pdir)
                        .map_err(|e| err("lock_error", e.to_string()))?
                    {
                        ProfileAccess::RunningDaemon => {
                            let out = call_admin_ipc(
                                &pdir.ipc_path(),
                                AdminIpcCommand::CaExport {
                                    out_file: abs_file.display().to_string(),
                                    passphrase: (*pass).clone(),
                                    iterations: flags.iterations,
                                },
                            )
                            .map_err(|(c, m)| err(&c, m))?;
                            print_ok(cmd_name, out, as_json);
                            return Ok(());
                        }
                        ProfileAccess::Offline(lock) => lock,
                    };
                    let out = export_v2_ca_backup(&dir, &abs_file, &pass, flags.iterations, now)
                        .map_err(|e| err("ca_export_failed", e.to_string()))?;
                    print_ok(cmd_name, out, as_json);
                    Ok(())
                }
                Some("import") if flags.positional.len() == 2 => {
                    let _profile_lock = match acquire_profile_access(&pdir)
                        .map_err(|e| err("lock_error", e.to_string()))?
                    {
                        ProfileAccess::RunningDaemon => {
                            return Err(err(
                                "daemon_running",
                                "stop the running v2 daemon before importing a CA backup"
                                    .to_owned(),
                            ));
                        }
                        ProfileAccess::Offline(lock) => lock,
                    };
                    let file = Path::new(&flags.positional[1]);
                    let pass =
                        read_passphrase(flags.passphrase_env.as_deref(), "CA backup passphrase: ")
                            .map_err(|e| err("passphrase_error", e))?;
                    let out = import_v2_ca_backup(&dir, file, &pass, now)
                        .map_err(|e| err("ca_import_failed", e.to_string()))?;
                    print_ok(cmd_name, out, as_json);
                    Ok(())
                }
                Some("promote") if flags.positional.len() == 1 => {
                    let _profile_lock = match acquire_profile_access(&pdir)
                        .map_err(|e| err("lock_error", e.to_string()))?
                    {
                        ProfileAccess::RunningDaemon => {
                            let out = call_admin_ipc(&pdir.ipc_path(), AdminIpcCommand::CaPromote)
                                .map_err(|(c, m)| err(&c, m))?;
                            print_ok(cmd_name, out, as_json);
                            return Ok(());
                        }
                        ProfileAccess::Offline(lock) => lock,
                    };
                    let out = promote_v2_issuer(&dir, now)
                        .map_err(|e| err("ca_promote_failed", e.to_string()))?;
                    print_ok(cmd_name, out, as_json);
                    Ok(())
                }
                _ => Err(err(
                    "invalid_args",
                    "expected: v2 ca export FILE | import FILE | promote".to_owned(),
                )),
            }
        }
        "recover-override" => {
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            let _profile_lock = match acquire_profile_access(&pdir)
                .map_err(|e| err("lock_error", e.to_string()))?
            {
                ProfileAccess::RunningDaemon => {
                    let out = call_admin_ipc(&pdir.ipc_path(), AdminIpcCommand::RecoverOverride)
                        .map_err(|(c, m)| err(&c, m))?;
                    print_ok(cmd_name, out, as_json);
                    return Ok(());
                }
                ProfileAccess::Offline(lock) => lock,
            };
            let out = override_v2_recovery_single_peer(&dir, now)
                .map_err(|e| err("recover_override_failed", e.to_string()))?;
            print_ok(cmd_name, out, as_json);
            Ok(())
        }
        "recover-ack" => {
            let dir = resolve_dir(flags.dir).map_err(|e| err("invalid_dir", e))?;
            let pdir = V2ProfileDir::new(&dir);
            let _profile_lock = match acquire_profile_access(&pdir)
                .map_err(|e| err("lock_error", e.to_string()))?
            {
                ProfileAccess::RunningDaemon => {
                    let out = call_admin_ipc(&pdir.ipc_path(), AdminIpcCommand::RecoverAck)
                        .map_err(|(c, m)| err(&c, m))?;
                    print_ok(cmd_name, out, as_json);
                    return Ok(());
                }
                ProfileAccess::Offline(lock) => lock,
            };
            let (_, _, mut store) = load_v2_identity_and_store(&dir, now)
                .map_err(|e| err("recover_ack_failed", e.to_string()))?;
            let had_unacked = store.floorless_recovery_warning().is_some();
            store
                .acknowledge_recovery_audit()
                .map_err(|e| err("recover_ack_failed", e.to_string()))?;
            let out = json!({
                "acknowledged": true,
                "was_unacknowledged": had_unacked,
                "trust_state": format!("{:?}", store.trust_state()).to_lowercase(),
            });
            print_ok(cmd_name, out, as_json);
            Ok(())
        }
        other => Err(err(
            "unknown_command",
            format!("unknown v2 command '{other}'\n{}", v2_usage()),
        )),
    }
}
