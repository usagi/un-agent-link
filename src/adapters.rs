//! Local native routes. Remote messages cannot choose executables or target IDs.
mod activity;
pub(crate) mod agentapi;
#[cfg(any(windows, test))]
pub(crate) mod wake;
use crate::{Config, database, message};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command};
use un_agent_link::sqlite::{
    Notice,
    notification::{Dispatch, Submission},
};
use uuid::Uuid;

pub fn content(n: &Notice) -> String {
    format!(
        "U.N. AgentLink {} {}. Check MCP {}.",
        n.kind,
        n.request_id,
        if n.kind == "ask" { "inbox" } else { "result" }
    )
}

fn batch_content(batch: &[Notice]) -> String {
    if batch.len() == 1 {
        content(&batch[0])
    } else {
        let ids = batch
            .iter()
            .map(|item| item.request_id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!("U.N. AgentLink replies {ids}. Check MCP result for each ID.")
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ResumeAt {
    LoopbackPort(std::num::NonZeroU16),
    LocalSocket,
    Profile,
}

pub(crate) enum Native {
    Codex(PathBuf, Option<String>),
    AgentProfile(PathBuf, PathBuf),
    Antigravity(String, std::ffi::OsString),
}

// Codex can put a symlink in CODEX_HOME pointing to a shorter Unix
// socket path. Pin the resolved socket name under an owner-only directory.
#[cfg(unix)]
fn private_socket(home: &Path) -> Result<String, ()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let root = home.symlink_metadata().map_err(|_| ())?;
    let path = home.join("app.sock").canonicalize().map_err(|_| ())?;
    let parent = path
        .parent()
        .ok_or(())?
        .symlink_metadata()
        .map_err(|_| ())?;
    let socket = path.symlink_metadata().map_err(|_| ())?;
    if !root.is_dir()
        || root.mode() & 0o077 != 0
        || !parent.is_dir()
        || parent.mode() & 0o077 != 0
        || parent.uid() != root.uid()
        || !socket.file_type().is_socket()
        || socket.uid() != root.uid()
    {
        return Err(());
    }
    Ok(format!("unix://{}", path.to_str().ok_or(())?))
}

impl Native {
    // Keep native thread IDs out of the Zenoh directory, TLS CN and wire payloads.
    // Changing the local target also changes the address, fencing old pending rows.
    pub(crate) fn network_route(
        path: &Path,
        recipient: &str,
        target: &str,
    ) -> Result<(Self, Uuid), String> {
        use ring::digest::{SHA256, digest};
        let (prefix, tag) = recipient.rsplit_once('-').ok_or("invalid trial alias")?;
        if !matches!(prefix, "trial-codex" | "trial-antigravity") {
            return Err("invalid native trial alias".into());
        }
        let hash = digest(&SHA256, target.as_bytes());
        let expected = hash.as_ref()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if tag != expected {
            return Err("trial alias and target mismatch".into());
        }
        Self::route(path, &format!("{prefix}-{target}"))
    }

    pub(crate) fn route(path: &Path, actor: &str) -> Result<(Self, Uuid), String> {
        let rest = actor
            .strip_prefix("trial-")
            .ok_or("trial mailbox required")?;
        let (app, target) = rest.split_once('-').ok_or("missing trial target")?;
        let id = Uuid::parse_str(target).map_err(|_| "invalid trial UUID")?;
        if id.is_nil() || id.to_string() != target {
            return Err("invalid trial UUID".into());
        }
        let route = match app {
            "codex" => {
                let home = path.with_file_name("codex-home");
                if !home.is_dir() || home.is_symlink() {
                    return Err("missing dedicated codex-home".into());
                }
                Self::Codex(home.canonicalize().map_err(|_| "trial home")?, None)
            }
            "antigravity" => {
                let addr = std::env::var("UAL_TRIAL_LS_ADDRESS")
                    .ok()
                    .and_then(|s| s.parse::<std::net::SocketAddrV4>().ok())
                    .filter(|a| a.ip() == &std::net::Ipv4Addr::LOCALHOST && a.port() != 0)
                    .ok_or("trial loopback endpoint required")?;
                let token = std::env::var_os("UAL_TRIAL_CSRF_TOKEN")
                    .filter(|t| !t.is_empty())
                    .ok_or("trial endpoint token required")?;
                Self::Antigravity(addr.to_string(), token)
            }
            _ => return Err("unknown trial adapter".into()),
        };
        Ok((route, id))
    }

    pub(crate) fn profile(
        app: &str,
        home: &Path,
        server: Option<&Path>,
        target: &str,
    ) -> Result<(Self, Uuid), String> {
        if !home.is_absolute() || !home.is_dir() || home.is_symlink() {
            return Err("expected an absolute local profile directory".into());
        }
        let home = home.canonicalize().map_err(|_| "profile unavailable")?;
        let id = Uuid::parse_str(target).map_err(|_| "invalid target")?;
        if id.is_nil() || id.to_string() != target {
            return Err("invalid target".into());
        }
        let adapter = match (app, server) {
            ("codex", None) => Self::Codex(home, None),
            ("antigravity", Some(bin)) => {
                validate_antigravity_bin(bin)?;
                Self::AgentProfile(home, bin.canonicalize().map_err(|_| "invalid server")?)
            }
            _ => return Err("invalid application profile".into()),
        };
        Ok((adapter, id))
    }

    pub(crate) fn resume_at(&mut self, endpoint: ResumeAt) -> Result<(), String> {
        let Self::Codex(home, remote) = self else {
            return Err("resume requires Codex".into());
        };
        *remote = Some(match endpoint {
            ResumeAt::Profile => String::new(),
            ResumeAt::LoopbackPort(port) => format!("ws://127.0.0.1:{port}"),
            #[cfg(unix)]
            ResumeAt::LocalSocket => {
                private_socket(home).map_err(|_| "expected a private Codex app.sock")?
            }
            #[cfg(not(unix))]
            ResumeAt::LocalSocket => {
                let _ = home;
                return Err("local socket requires Unix".into());
            }
        });
        Ok(())
    }

    fn confirmed(&self, id: &str, output: &[u8]) -> bool {
        match self {
            Self::Codex(..) => {
                let Ok(text) = std::str::from_utf8(output) else {
                    return false;
                };
                let words: Vec<_> = text.split_whitespace().collect();
                matches!(words.as_slice(), ["Queued", "message", msg, "for", "thread", thread]
                    if Uuid::parse_str(msg).is_ok() && thread.strip_suffix('.')==Some(id))
            }
            Self::AgentProfile(..) | Self::Antigravity(..) => {
                serde_json::from_slice::<Value>(output)
                    .is_ok_and(|v| v["response"]["sendMessage"]["recipientId"] == id)
            }
        }
    }

    pub(crate) async fn hold_reply(&self, target: Uuid, notice: Option<&Notice>) -> bool {
        let Self::Codex(home, _) = self else {
            return false;
        };
        if !notice.is_some_and(|n| n.kind == "reply") {
            return false;
        }
        let home = home.clone();
        !matches!(
            tokio::task::spawn_blocking(move || activity::idle(&home, target)).await,
            Ok(Ok(true))
        )
    }

    pub(crate) async fn submit(
        &self,
        bin: &Path,
        target: Uuid,
        batch: &[Notice],
        hint: &str,
        guard: Option<&std::sync::Mutex<crate::Database>>,
    ) -> Submission {
        let id = target.to_string();
        let Some(n) = batch.first() else {
            return Submission::NotSubmitted;
        };
        let mut text = batch_content(batch);
        if n.kind == "ask" {
            text.push_str(hint);
        }
        let resolved_agent = match self {
            Self::AgentProfile(home, server) => {
                let Some((addr, token, live_server)) = agentapi::endpoint(home, server) else {
                    return Submission::NotSubmitted;
                };
                let use_live = bin == server || bin.canonicalize().as_ref().ok() == Some(server);
                Some((addr, token, live_server, use_live))
            }
            _ => None,
        };
        let codex_bin = match self {
            Self::Codex(..) => resolve_versioned_bin(bin),
            _ => None,
        };
        let exec_bin = match (&resolved_agent, &codex_bin) {
            (Some((_, _, live_server, true)), _) => live_server.as_path(),
            (_, Some(live_codex)) => live_codex.as_path(),
            _ => bin,
        };
        let mut command = Command::new(exec_bin);
        command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for key in ["SystemRoot", "WINDIR", "TEMP", "TMP", "PATH"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        match self {
            Self::Codex(home, remote) => {
                command
                    .env("CODEX_HOME", home)
                    .env("HOME", home)
                    .env("USERPROFILE", home)
                    .current_dir(home)
                    .args(["queue", "--thread", &id, "--message", &text]);
                if let Some(endpoint) = remote {
                    #[cfg(unix)]
                    if endpoint.starts_with("unix:")
                        && private_socket(home).as_ref() != Ok(endpoint)
                    {
                        return Submission::NotSubmitted;
                    }
                    // One attempt only. Even a resume warning may follow a successful queue.
                    command.arg("--resume");
                    if !endpoint.is_empty() {
                        command.args(["--remote", endpoint]);
                    }
                }
            }
            Self::AgentProfile(..) => {
                let (addr, token, _, use_live) = resolved_agent.unwrap();
                if use_live {
                    command.arg("agentapi");
                }
                command
                    .env("ANTIGRAVITY_LS_ADDRESS", addr)
                    .env("ANTIGRAVITY_CSRF_TOKEN", token)
                    .args(["send-message", &id, &text]);
            }
            Self::Antigravity(addr, token) => {
                command
                    .env("ANTIGRAVITY_LS_ADDRESS", addr)
                    .env("ANTIGRAVITY_CSRF_TOKEN", token)
                    .args(["send-message", &id, &text]);
            }
        }
        // Endpoint discovery may have taken long enough for a concurrent
        // result/ack. Serialize only the last check and spawn with receipts.
        let Ok(mut child) = ({
            let mut locked = match guard.map(|db| db.lock()).transpose() {
                Ok(v) => v,
                Err(_) => return Submission::NotSubmitted,
            };
            if let Some(db) = locked.as_mut()
                && !batch
                    .iter()
                    .all(|item| db.reservation_current(item).unwrap_or(false))
            {
                return Submission::NotSubmitted;
            }
            #[cfg(windows)]
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
            command.spawn()
        }) else {
            return Submission::NotSubmitted;
        };
        // Once spawned, even a non-zero exit may follow a committed send.
        let completed = tokio::time::timeout(Duration::from_secs(10), async {
            let mut bytes = Vec::new();
            child
                .stdout
                .take()?
                .take(65537)
                .read_to_end(&mut bytes)
                .await
                .ok()?;
            if bytes.len() > 65536 || !child.wait().await.ok()?.success() {
                return None;
            }
            Some(bytes)
        })
        .await;
        match completed {
            Ok(Some(bytes)) if self.confirmed(&id, &bytes) => Submission::Accepted,
            _ => Submission::Unknown,
        }
    }
}

pub(crate) fn validate_bin(bin: &Path) -> Result<(), String> {
    if !bin.is_absolute() || !bin.is_file() {
        return Err("absolute adapter executable required".into());
    }
    #[cfg(windows)]
    if !bin
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err("native exe required".into());
    }
    Ok(())
}

pub(crate) fn validate_antigravity_bin(bin: &Path) -> Result<(), String> {
    if bin.is_absolute() && bin.is_dir() && !bin.is_symlink() {
        return Ok(());
    }
    validate_bin(bin)
}

type MsixVersion = (u64, u64, u64, u64);

fn parse_msix_package(name: &str) -> Option<(&str, MsixVersion, &str)> {
    let (left, publisher) = name.split_once("__")?;
    if publisher.is_empty()
        || publisher.contains("__")
        || !publisher.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    let (name_and_ver, arch) = left.rsplit_once('_')?;
    if arch.is_empty() || !arch.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let (pkg_name, ver_str) = name_and_ver.rsplit_once('_')?;
    if pkg_name.is_empty() {
        return None;
    }
    let mut parts = ver_str.split('.');
    let v1 = parts.next()?.parse::<u64>().ok()?;
    let v2 = parts.next()?.parse::<u64>().ok()?;
    let v3 = parts.next()?.parse::<u64>().ok()?;
    let v4 = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let suffix_start = name_and_ver.len();
    Some((pkg_name, (v1, v2, v3, v4), &name[suffix_start..]))
}

fn split_msix_path(path: &Path) -> Option<(PathBuf, String, String, PathBuf)> {
    if !path.is_absolute() {
        return None;
    }
    let comps: Vec<_> = path.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        let std::path::Component::Normal(os) = comp else {
            continue;
        };
        let Some(name) = os.to_str() else {
            continue;
        };
        let Some((pkg_name, _, suffix)) = parse_msix_package(name) else {
            continue;
        };
        if idx + 1 >= comps.len() {
            return None;
        }
        let mut parent = PathBuf::new();
        for c in &comps[..idx] {
            parent.push(c.as_os_str());
        }
        let mut rel = PathBuf::new();
        for c in &comps[idx + 1..] {
            rel.push(c.as_os_str());
        }
        return Some((parent, format!("{pkg_name}_"), suffix.to_owned(), rel));
    }
    None
}

#[cfg(windows)]
fn resolve_msix_via_registry(
    parent: &Path,
    prefix: &str,
    suffix: &str,
    rel: &Path,
) -> Option<PathBuf> {
    use std::os::windows::process::CommandExt;
    let output = std::process::Command::new("reg.exe")
        .args([
            "query",
            r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
        ])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut best: Option<((u64, u64, u64, u64), PathBuf)> = None;
    for line in text.lines() {
        let Some(name) = line.trim().rsplit('\\').next() else {
            continue;
        };
        if !name.starts_with(prefix) || !name.ends_with(suffix) {
            continue;
        }
        let Some((pkg_name, ver, pkg_suffix)) = parse_msix_package(name) else {
            continue;
        };
        if format!("{pkg_name}_") != prefix || pkg_suffix != suffix {
            continue;
        }
        let cand = parent.join(name).join(rel);
        if validate_bin(&cand).is_ok() && best.as_ref().is_none_or(|(best_ver, _)| ver > *best_ver)
        {
            best = Some((ver, cand));
        }
    }
    best.map(|(_, p)| p)
}

pub(crate) fn resolve_versioned_bin(configured: &Path) -> Option<PathBuf> {
    if !configured.is_absolute() {
        return None;
    }
    if let Some((parent, prefix, suffix, rel)) = split_msix_path(configured) {
        if let Ok(entries) = std::fs::read_dir(&parent) {
            let mut best: Option<((u64, u64, u64, u64), PathBuf)> = None;
            for entry in entries.flatten() {
                let os_name = entry.file_name();
                let Some(name) = os_name.to_str() else {
                    continue;
                };
                if !name.starts_with(&prefix) || !name.ends_with(&suffix) {
                    continue;
                }
                let Some((pkg_name, ver, pkg_suffix)) = parse_msix_package(name) else {
                    continue;
                };
                if format!("{pkg_name}_") != prefix || pkg_suffix != suffix {
                    continue;
                }
                let cand = entry.path().join(&rel);
                if validate_bin(&cand).is_ok()
                    && best.as_ref().is_none_or(|(best_ver, _)| ver > *best_ver)
                {
                    best = Some((ver, cand));
                }
            }
            if let Some((_, p)) = best {
                return Some(p);
            }
        } else if validate_bin(configured).is_ok() {
            return Some(configured.to_path_buf());
        }
        #[cfg(windows)]
        if let Some(p) = resolve_msix_via_registry(&parent, &prefix, &suffix, &rel) {
            return Some(p);
        }
        return None;
    }
    validate_bin(configured)
        .is_ok()
        .then(|| configured.to_path_buf())
}

pub(crate) fn validate_codex_bin(bin: &Path) -> Result<PathBuf, String> {
    if let Some(resolved) = resolve_versioned_bin(bin) {
        return Ok(resolved);
    }
    if bin.is_absolute() && bin.is_file() {
        validate_bin(bin)?;
    }
    Err("absolute adapter executable required".into())
}

pub fn run(path: &Path, config: &Config, args: &[&str]) -> Result<(), String> {
    match args {
        ["notify-once", exe] => {
            let bin = Path::new(exe);
            validate_bin(bin)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "adapter runtime")?;
            let (adapter, id) = Native::route(path, &config.actor)?;
            let outcome = database(path, config)?
                .dispatch_for(&config.actor, |n| {
                    rt.block_on(adapter.submit(bin, id, std::slice::from_ref(n), "", None))
                })
                .map_err(message)?;
            let status = match outcome {
                Dispatch::Idle => "idle",
                Dispatch::Queued => "queued",
                Dispatch::AlreadyFetched => "fetched",
                Dispatch::Uncertain => "uncertain",
                Dispatch::Deferred => "deferred",
            };
            println!("{}", json!({"status":status}));
            Ok(())
        }
        _ => Err("invalid trial adapter or mailbox".into()),
    }
}

#[test]
fn native_confirmations_require_the_exact_target() {
    let codex = Native::Codex(PathBuf::new(), None);
    let ag = Native::Antigravity(String::new(), Default::default());
    let id = Uuid::from_u128(1).to_string();
    let other = Uuid::from_u128(2).to_string();
    for (adapter, response) in [
        (codex, format!("Queued message {other} for thread {id}.")),
        (
            ag,
            json!({"response":{"sendMessage":{"recipientId":id}}}).to_string(),
        ),
    ] {
        assert!(adapter.confirmed(&id, response.as_bytes()));
        assert!(!adapter.confirmed(&other, response.as_bytes()));
        assert!(!adapter.confirmed(&id, b""));
        assert!(!adapter.confirmed(&id, format!("{response} extra").as_bytes()));
    }
}

#[test]
fn resume_endpoint_is_explicit_and_loopback_only() {
    let parse = |text: &str| serde_json::from_str::<ResumeAt>(text);
    for value in [
        r#"{"loopback_port":0}"#,
        r#"{"loopback_port":65536}"#,
        r#"{"loopback_port":99,"host":"remote"}"#,
        r#""ws://example.org""#,
        r#""unix:///tmp/other""#,
    ] {
        assert!(parse(value).is_err());
    }
    let mut adapter = Native::Codex(PathBuf::new(), None);
    adapter
        .resume_at(parse(r#"{"loopback_port":8080}"#).unwrap())
        .unwrap();
    assert!(matches!(adapter,Native::Codex(_,Some(ref url)) if url=="ws://127.0.0.1:8080"));
    let mut ag = Native::Antigravity(String::new(), Default::default());
    assert!(ag.resume_at(ResumeAt::LocalSocket).is_err());
}

#[cfg(unix)]
#[test]
fn codex_socket_requires_private_directories_and_tracks_the_same_target() {
    use std::os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixListener,
    };
    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let home = root.path().join("h");
    let short = root.path().join("s");
    for dir in [&home, &short] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = home.join("app.sock");
    assert!(private_socket(&home).is_err());
    let socket = short.join("a");
    let _listener = UnixListener::bind(&socket).unwrap();
    symlink(&socket, &path).unwrap();
    let pinned = private_socket(&home).unwrap();
    std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(private_socket(&home).is_err());
    std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_file(&path).unwrap();
    let _new = UnixListener::bind(&path).unwrap();
    assert_ne!(private_socket(&home).unwrap(), pinned);
}

#[test]
fn msix_versioned_bin_resolves_latest_matching_package_and_rejects_mismatches() {
    let tmp = tempfile::tempdir().unwrap();
    let apps = tmp.path().join("WindowsApps");
    let mk = |pkg: &str, rel: &str| {
        let p = apps.join(pkg).join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"stub").unwrap();
        p
    };
    let rel = "app/resources/codex.exe";
    let v1_2 = mk("Example.Codex_1.2.0.0_x64__abc123def4560", rel);
    // Mismatched siblings that must never be selected.
    mk("Example.Codex_9.9.9.9_x64__otherpub99999", rel);
    mk("Example.Codex_9.9.9.9_arm64__abc123def4560", rel);
    mk(
        "Example.CodexPrimaryRuntime_9.9.9.9_x64__abc123def4560",
        rel,
    );

    let old = apps
        .join("Example.Codex_1.0.0.0_x64__abc123def4560")
        .join(rel);
    assert_eq!(resolve_versioned_bin(&old), Some(v1_2.clone()));
    assert_eq!(validate_codex_bin(&old).unwrap(), v1_2);

    // Numeric comparison selects 1.10.0.0 over 1.2.0.0.
    let v1_10 = mk("Example.Codex_1.10.0.0_x64__abc123def4560", rel);
    assert_eq!(resolve_versioned_bin(&old), Some(v1_10));

    // Normal non-MSIX paths still validate directly.
    let plain = tmp.path().join("plain-codex.exe");
    std::fs::write(&plain, b"stub").unwrap();
    assert_eq!(resolve_versioned_bin(&plain), Some(plain));
    assert!(resolve_versioned_bin(Path::new("relative/codex.exe")).is_none());
    assert!(validate_codex_bin(&tmp.path().join("missing.exe")).is_err());
}
