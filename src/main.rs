#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]
mod adapters;
#[cfg(windows)]
mod claude_owner;
#[cfg(windows)]
fn claude_settings_dir() -> Result<std::path::PathBuf, String> {
    let p = env::var_os("CLAUDE_CONFIG_DIR")
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::home_dir().map(|h| h.join(".claude")))
        .ok_or("Claude settings directory unavailable")?;
    if !p.is_absolute() {
        return Err("expected absolute Claude settings directory".into());
    }
    Ok(p)
}
#[cfg(all(feature = "zenoh", any(unix, windows)))]
mod cluster;
#[cfg(any(unix, windows))]
mod daemon;
#[cfg(feature = "gui")]
mod gui;
mod i18n;
mod mcp;
#[cfg(all(feature = "zenoh", any(unix, windows)))]
mod mcp_register;
mod rehearsal;
#[cfg(any(unix, windows))]
mod service;

use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Read},
    path::Path,
    process::ExitCode,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use un_agent_link::{
    Error,
    protocol::Call,
    sqlite::{Store, StoreError},
};

enum Backend {
    Direct(Box<Database>),
    #[cfg(any(unix, windows))]
    Socket(std::path::PathBuf, Box<ring::signature::Ed25519KeyPair>),
}

impl Backend {
    fn poll(
        &mut self,
        call: &Call,
        actor: &str,
        start: Instant,
    ) -> Result<(Value, Duration), String> {
        match self {
            Self::Direct(db) => call
                .poll(db, actor, start)
                .map_err(|e| message(e).to_string()),
            #[cfg(any(unix, windows))]
            Self::Socket(path, key) => daemon::request(path, key, actor, call, start.elapsed()),
        }
    }
}

type Database = Store<fn() -> i64>;
const USAGE: &str = "un-agent-link --config FILE [--machine NAME --app APP --session UUID] [--role LABEL] list | announce TEXT [--thread UUID]|--clear | notifications [on|off] | ask [--ttl SECONDS] [--retry-key KEY] TO [TEXT] | inbox | ack ID | diagnose [ID] | recover ID | db-check | attention | cancel ID | extend ID UNTIL | progress-get ID | artifact-list ID | artifact-get ID NAME [OFFSET LENGTH] | artifact-send ID NAME | operator status|pause|update-check|resume-update CHECKPOINT|freeze|thaw|resume|handoff|job-bind|job-event|job-retire|unresolved [AFTER] | reply ID [TEXT] | get ID [--wait SECONDS] [--compact] | mcp | claude-monitor | claude-rewake | daemon | session-keygen | app-keygen | app-run COMMAND [ARG ...]";

/// Optional compatibility checks in a dedicated client. These fields never
/// select a signing key and are never forwarded to IPC or directory peers.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientIdentity {
    machine: String,
    app: String,
    session: String,
}

impl ClientIdentity {
    fn valid(&self) -> bool {
        un_agent_link::sqlite::directory::valid_name(&self.machine)
            && un_agent_link::sqlite::directory::valid_name(&self.app)
            && uuid::Uuid::parse_str(&self.session)
                .is_ok_and(|id| !id.is_nil() && id.to_string() == self.session)
    }

    fn check_cli<'a>(&self, mut args: &'a [&'a str]) -> Result<&'a [&'a str], String> {
        let mut fields = std::collections::BTreeSet::new();
        while let [
            flag @ ("--machine" | "--app" | "--session"),
            value,
            rest @ ..,
        ] = args
        {
            let expected = match *flag {
                "--machine" => &self.machine,
                "--app" => &self.app,
                _ => &self.session,
            };
            if *value != expected || !fields.insert(*flag) {
                return Err("client identity mismatch".into());
            }
            args = rest;
        }
        if !fields.contains("--session") {
            return Err("client session required".into());
        }
        Ok(args)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(skip)]
    digest: Vec<u8>,
    reply_language: Option<un_agent_link::language::ReplyLanguage>,
    client: Option<ClientIdentity>,
    #[serde(default)]
    actor: String,
    #[cfg(any(unix, windows))]
    app: Option<String>,
    #[serde(default)]
    sessions: Vec<String>,
    #[serde(default)]
    ipc: bool,
    #[cfg(all(any(unix, windows), feature = "zenoh"))]
    zenoh: Option<daemon::network::Endpoint>,
}

impl Config {
    fn paired(&self) -> bool {
        #[cfg(all(any(unix, windows), feature = "zenoh"))]
        {
            self.zenoh.is_some()
        }
        #[cfg(not(all(any(unix, windows), feature = "zenoh")))]
        {
            false
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before Unix epoch")
        .as_secs() as i64
}

fn load(path: &Path) -> Result<Config, &'static str> {
    let bytes = fs::read(path).map_err(|_| "cannot read configuration")?;
    let mut config: Config = serde_json::from_slice(&bytes).map_err(|_| "invalid configuration")?;
    config.digest = ring::digest::digest(&ring::digest::SHA256, &bytes)
        .as_ref()
        .to_vec();
    if config
        .client
        .as_ref()
        .is_some_and(|c| !config.ipc || !c.valid())
    {
        return Err("invalid client identity");
    }
    #[cfg(any(unix, windows))]
    if let Some(app) = &config.app {
        if !config.ipc
            || !config.actor.is_empty()
            || !config.sessions.is_empty()
            || config.paired()
            || !un_agent_link::sqlite::directory::valid_name(app)
        {
            return Err("invalid application configuration");
        }
        return Ok(config);
    }
    #[cfg(all(any(unix, windows), feature = "zenoh"))]
    let config = match &config.zenoh {
        Some(daemon::network::Endpoint::Mesh(mesh)) => {
            if !config.sessions.is_empty() {
                return Err("mesh defines sessions through owners");
            }
            Config {
                sessions: mesh.owners.keys().cloned().collect(),
                ..config
            }
        }
        Some(daemon::network::Endpoint::Cluster(cluster)) => {
            if !config.sessions.is_empty() {
                return Err("cluster defines sessions through owners");
            }
            Config {
                sessions: cluster.owners.keys().cloned().collect(),
                ..config
            }
        }
        _ => config,
    };
    if !(config.sessions.contains(&config.actor) || (config.actor.is_empty() && config.ipc))
        || config
            .sessions
            .iter()
            .any(|s| s.starts_with('~') || s.trim().is_empty() || s.trim() != s)
    {
        return Err("invalid mailbox configuration");
    }
    #[cfg(all(any(unix, windows), feature = "zenoh"))]
    if config.zenoh.is_some() && !config.ipc {
        return Err("Zenoh requires ipc=true");
    }
    Ok(config)
}

fn check_database(path: &Path) -> Result<(), String> {
    let version = un_agent_link::sqlite::schema::check(path).map_err(message)?;
    println!(
        "{}",
        json!({"db_version":version,"supported":un_agent_link::sqlite::schema::VERSION,"integrity":"ok"})
    );
    Ok(())
}

fn db_path(path: &Path, config: &Config) -> std::path::PathBuf {
    path.with_file_name(if config.paired() {
        "un-agent-link-node.sqlite3"
    } else if config.ipc {
        "un-agent-link-local.sqlite3"
    } else {
        "un-agent-link-rs.sqlite3"
    })
}

fn database(path: &Path, config: &Config) -> Result<Database, &'static str> {
    let db = db_path(path, config);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db)
        {
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err("cannot create database"),
        }
    }
    let store = Store::open(
        db,
        config.sessions.iter().map(String::as_str),
        now as fn() -> i64,
    )
    .map_err(message)?;
    Ok(store)
}

fn message(error: StoreError) -> &'static str {
    match error {
        StoreError::Rule(Error::UnknownSession) => "unknown session",
        StoreError::Rule(Error::SelfAddressed) => "invalid destination",
        StoreError::Rule(Error::InvalidBody) => "expected 1 to 4096 characters",
        StoreError::Rule(Error::Unavailable) => "unknown or expired request",
        StoreError::Rule(Error::AlreadyAnswered) => "already answered",
        StoreError::Corrupt => "database integrity check failed",
        StoreError::Incompatible => "incompatible database schema",
        StoreError::IntakePaused => {
            "INTAKE_PAUSED: new questions are paused; existing requests remain available"
        }
        StoreError::FreezeUnsupported => {
            "v2 IPC cannot freeze network traffic; stop the daemon before offline reconciliation"
        }
        StoreError::JobsFull => {
            "job ledger full; retire a closed source before registering new runs"
        }
        StoreError::Exchange(reason) => reason,
        StoreError::SelectionChanged => "participant changed; search again",
        StoreError::Conflict => "conflicting request",
        _ => "storage error",
    }
}

#[cfg(feature = "gui")]
fn has_desktop_session() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(not(windows))]
    {
        ["DISPLAY", "WAYLAND_DISPLAY"]
            .into_iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    }
}

fn run(args: &[&str]) -> Result<(), String> {
    let args = if let ["--lang", tag, rest @ ..] = args {
        i18n::select(tag)?;
        rest
    } else {
        args
    };
    #[cfg(all(windows, feature = "zenoh"))]
    if let ["claude-wake", op, rest @ ..] = args {
        let dir = match rest {
            [] => cluster::default_dir().map_err(|e| e.to_string())?,
            ["--dir", d] => std::path::PathBuf::from(d),
            _ => return Err("claude-wake on|off|status [--dir DIR]".into()),
        };
        let enabled = mcp_register::desktop_wake(&dir, op).map_err(|e| e.to_string())?;
        println!("{}", json!({"claude_desktop_wake":enabled}));
        return Ok(());
    }
    #[cfg(all(feature = "zenoh", any(unix, windows)))]
    if let ["v2", "migrate", rest @ ..] = args {
        return cluster::migration::run(rest).map_err(|e| format!("{e:#}"));
    }
    if let ["v2", rest @ ..] = args {
        return un_agent_link::v2::run_v2_cli(rest);
    }
    #[cfg(all(feature = "zenoh", any(unix, windows)))]
    if let Some(first) = args.first().copied()
        && matches!(
            first,
            "init"
                | "invite"
                | "join"
                | "scan"
                | "approve"
                | "start"
                | "daemon"
                | "status"
                | "doctor"
                | "renew"
                | "revoke"
                | "agent"
                | "ca"
                | "service"
                | "mcp"
                | "artifact"
                | "top"
                | "monitor"
        )
    {
        return run_cluster_cli(args);
    }
    #[cfg(feature = "gui")]
    if let ["--gui", rest @ ..] = args {
        if rest.len() > 1 {
            return Err("expected --gui [DIR]".into());
        }
        let dir = rest.first().copied();
        return gui::run(dir).map_err(|e| e.to_string());
    }
    #[cfg(feature = "gui")]
    if args.is_empty() && has_desktop_session() {
        return gui::run(None).map_err(|e| e.to_string());
    }
    #[cfg(all(feature = "gui", target_os = "linux"))]
    if let ["--export-desktop", dir] = args {
        return gui::icon::export(dir).map_err(|e| e.to_string());
    }
    if args == ["--rehearse"] {
        let summary = rehearsal::run().map_err(|e| format!("offline rehearsal failed: {e}"))?;
        println!("{summary}");
        return Ok(());
    }
    if args == ["--version"] {
        println!("un-agent-link {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.is_empty() || matches!(args, ["--help"] | ["-h"]) {
        println!("U.N. AgentLink");
        #[cfg(all(feature = "zenoh", any(unix, windows)))]
        println!(
            "un-agent-link init [--dir DIR] [--name NODE] [--tag TAG ...] [--description TEXT]\n\
un-agent-link invite [--dir DIR] [--minutes N] [--uses N]\n\
un-agent-link join [CODE] [--dir DIR] [--name NODE] [--tag TAG ...] [--host IP:PORT]\n\
un-agent-link scan [--timeout SECS] | approve NODE [--dir DIR]\n\
un-agent-link start [--dir DIR] | status [--dir DIR] | doctor [--dir DIR] | renew [--dir DIR] | top [--dir DIR] | monitor [--dir DIR]\n\
un-agent-link revoke NODE [--dir DIR]\n\
un-agent-link agent list|add NAME|remove NAME [--dir DIR]\n\
un-agent-link service install|uninstall|status [--dir DIR]\n\
un-agent-link ca export FILE|import FILE [--dir DIR] [--passphrase-env VAR]\n\
un-agent-link mcp APP diff|apply|remove FILE [--dir DIR]\n\
un-agent-link mcp print [--as AGENT] [--dir DIR] [--toml]\n\
un-agent-link [--dir DIR] [--as AGENT] list|announce TEXT [--thread UUID]|--clear|inbox|ask TO [TEXT]|ack ID|reply ID [TEXT]|get ID [--wait SECS] [--compact]|progress ID MSG [--percent N]|diagnose [ID]|recover ID|mcp\n\
un-agent-link artifact send NODE REQUEST_ID FILE [--dir DIR] | artifact list [REQUEST_ID] [--dir DIR]"
        );
        #[cfg(feature = "gui")]
        println!(
            "un-agent-link [--lang system|en|ja] --gui [DIR]  {}",
            i18n::tr("gui")
        );
        #[cfg(all(feature = "gui", target_os = "linux"))]
        println!("un-agent-link --export-desktop NEW_DIR");
        #[cfg(all(windows, feature = "zenoh"))]
        println!("un-agent-link claude-wake on|off|status [--dir DIR]");
        #[cfg(all(feature = "zenoh", any(unix, windows)))]
        println!("un-agent-link v2 migrate --help");
        println!("un-agent-link v2 init|invite|join|start|doctor|token|mcp|revoke|ca [OPTIONS]");
        println!("{USAGE}");
        println!("un-agent-link --rehearse ({})", i18n::tr("rehearse"));
        return Ok(());
    }
    #[cfg(all(feature = "zenoh", any(unix, windows)))]
    if !matches!(args.first().copied(), Some("--config")) {
        return run_default_client_cli(args);
    }
    let ["--config", file, command @ ..] = args else {
        return Err(USAGE.into());
    };
    if command.first() == Some(&"--rehearse") {
        return Err("--rehearse does not accept a configuration".into());
    }
    let path = Path::new(file);
    // Managed installations pass the profile filename to both commands.
    #[cfg(all(feature = "zenoh", any(unix, windows)))]
    if matches!(command, ["daemon"] | ["db-check"])
        && path.file_name().is_some_and(|name| name == "config.toml")
        && let Some(dir) = path.parent()
        && cluster::is_cluster_dir(dir)
    {
        if command == ["daemon"] {
            return run_cluster_cli(&[
                "start",
                "--dir",
                dir.to_str().ok_or("invalid profile path")?,
            ]);
        }
        let active = cluster::migration::verified_profile(dir).map_err(|e| e.to_string())?;
        return check_database(
            &active
                .as_deref()
                .unwrap_or(dir)
                .join("un-agent-link-node.sqlite3"),
        );
    }
    let config = load(path)?;
    #[cfg(any(target_os = "linux", windows))]
    if let Some(app) = &config.app {
        let (pipe, args) = match command.get(1..) {
            Some(["--passphrase-stdin", args @ ..]) => (true, args),
            _ => (false, command.get(1..).unwrap_or_default()),
        };
        match command.first().copied() {
            Some("app-keygen") if args.is_empty() => return daemon::app::generate(path, app, pipe),
            Some("app-run") => {
                return daemon::app::run(
                    path,
                    app,
                    pipe,
                    args,
                    #[cfg(windows)]
                    config.client,
                    #[cfg(windows)]
                    config.reply_language,
                );
            }
            Some("daemon" | "session-keygen") => {
                return Err("application config cannot administer a daemon".into());
            }
            _ => {}
        }
        #[cfg(windows)]
        return Err("use app-run with a built-in command".into());
        #[cfg(target_os = "linux")]
        let (actor, key) = daemon::app::identity(app)?;
        #[cfg(target_os = "linux")]
        return execute(
            command,
            actor,
            Backend::Socket(daemon::socket(path), Box::new(key)),
            config.client,
            config.reply_language,
        );
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    if config.app.is_some() {
        return Err("app key management is supported on Linux and Windows".into());
    }
    #[cfg(all(windows, feature = "zenoh"))]
    if command == ["node-key-protect"] {
        return daemon::network::protect_node(path, &config);
    }
    if config.client.is_some() && matches!(command.first(), Some(&"operator" | &"daemon")) {
        return Err("dedicated client cannot administer daemon".into());
    }
    if command == ["db-check"] {
        return check_database(&db_path(path, &config));
    }
    if config.actor.is_empty() && command.first() != Some(&"daemon") {
        return Err("a mailbox is required".into());
    }
    #[cfg(any(unix, windows))]
    if command == ["session-keygen"] {
        return daemon::auth::generate(path, &config);
    }
    #[cfg(any(unix, windows))]
    if let ["daemon", rest @ ..] = command {
        let (routes, allow_wake) = match rest {
            [] => (None, false),
            ["--trial-notifications" | "--notifications", file] => (Some(Path::new(file)), false),
            #[cfg(windows)]
            ["--notifications", file, "--allow-desktop-wake"] => (Some(Path::new(file)), true),
            _ => return Err("expected daemon [--notifications FILE]".into()),
        };
        if !config.ipc {
            return Err("daemon requires ipc=true".into());
        }
        return daemon::serve(path, config, routes, allow_wake);
    }
    #[cfg(any(unix, windows))]
    if let ["operator", args @ ..] = command {
        use un_agent_link::sqlite::control::Operator;
        if !config.ipc {
            return Err("operator requires signed IPC".into());
        }
        if matches!(args, ["handoff" | "job-bind" | "job-event" | "job-retire"]) {
            let mut raw = Vec::new();
            io::stdin()
                .take(65537)
                .read_to_end(&mut raw)
                .map_err(|_| "cannot read operator input")?;
            if raw.len() > 65536 {
                return Err("operator input exceeds 65536 bytes".into());
            }
            let request: Value = serde_json::from_slice(&raw)
                .map_err(|_| "expected an operator JSON command on stdin")?;
            let key = daemon::auth::load(path, &config.actor)?;
            let socket = daemon::socket(path);
            let (data, _) = if args != ["handoff"] {
                let action = match args {
                    ["job-bind"] => "bind",
                    ["job-retire"] => "retire",
                    _ => "event",
                };
                if request["action"] != action {
                    return Err("operator action mismatch".into());
                }
                daemon::request(
                    &socket,
                    &key,
                    &config.actor,
                    &daemon::auth::Job { job: request },
                    Duration::ZERO,
                )?
            } else {
                daemon::request(
                    &socket,
                    &key,
                    &config.actor,
                    &daemon::auth::WorkAdmin {
                        work_admin: request,
                    },
                    Duration::ZERO,
                )?
            };
            println!("{data}");
            return Ok(());
        }
        let op = match args {
            ["status"] => Operator::Status {},
            ["activity"] => Operator::Activity {},
            ["unresolved"] => Operator::Unresolved { after: 0 },
            ["unresolved", cursor] => Operator::Unresolved {
                after: cursor.parse().map_err(|_| "invalid cursor")?,
            },
            ["update-check"] => Operator::UpdateCheck {},
            ["resume-update", checkpoint] => Operator::ResumeUpdate {
                checkpoint: checkpoint.to_string(),
            },
            ["pause"] => Operator::Pause {},
            ["freeze"] => Operator::Freeze {},
            ["thaw"] => Operator::Thaw {},
            ["resume"] => Operator::Resume {},
            _ => return Err("unknown operator command".into()),
        };
        let (data, _) = daemon::request(
            &daemon::socket(path),
            &daemon::auth::load(path, &config.actor)?,
            &config.actor,
            &op,
            Duration::ZERO,
        )?;
        println!("{data}");
        return Ok(());
    }
    if command.first() == Some(&"notify-once") {
        if config.ipc {
            return Err("notify-once requires a direct database".into());
        }
        return adapters::run(path, &config, command);
    }
    let backend = if config.ipc {
        #[cfg(any(unix, windows))]
        {
            Backend::Socket(
                daemon::socket(path),
                Box::new(daemon::auth::load(path, &config.actor)?),
            )
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err("IPC requires Unix".into());
        }
    } else {
        Backend::Direct(Box::new(database(path, &config)?))
    };
    execute(
        command,
        config.actor,
        backend,
        config.client,
        config.reply_language,
    )
}

fn execute(
    command: &[&str],
    actor: String,
    mut backend: Backend,
    client: Option<ClientIdentity>,
    language: Option<un_agent_link::language::ReplyLanguage>,
) -> Result<(), String> {
    if command == ["claude-channel"] || command == ["mcp-watch"] {
        let mode = if command == ["mcp-watch"] {
            if client.is_some() || matches!(backend, Backend::Direct(_)) {
                return Err(
                    "watch requires dedicated IPC without shared session parameters".into(),
                );
            }
            mcp::Mode::Watch
        } else {
            mcp::Mode::Claude
        };
        if matches!(backend, Backend::Direct(_)) && actor != "trial-claude" {
            return Err("channel requires IPC".into());
        }
        #[cfg(all(feature = "zenoh", any(unix, windows)))]
        let dynamic = matches!(&backend, Backend::Socket(path, _) if client.is_none() && !actor.starts_with('~') && path.parent().is_some_and(|d| cluster::is_cluster_dir(d) && cluster::read_cluster_meta(d).is_ok()));
        #[cfg(not(all(feature = "zenoh", any(unix, windows))))]
        let dynamic = false;
        #[cfg(any(unix, windows))]
        if !dynamic && let Backend::Socket(path, key) = &backend {
            daemon::request(
                path,
                key,
                &actor,
                &daemon::auth::Channel::Probe {},
                Duration::ZERO,
            )?;
        }
        return mcp::serve(
            actor,
            backend,
            mode,
            client.map(|c| c.session),
            language,
            dynamic,
        )
        .map_err(String::from);
    }
    if command == ["mcp"] {
        #[cfg(all(feature = "zenoh", any(unix, windows)))]
        let dynamic = matches!(&backend, Backend::Socket(path, _) if client.is_none() && !actor.starts_with('~') && path.parent().is_some_and(|d| cluster::is_cluster_dir(d) && cluster::read_cluster_meta(d).is_ok()));
        #[cfg(not(all(feature = "zenoh", any(unix, windows))))]
        let dynamic = false;
        return mcp::serve(
            actor,
            backend,
            mcp::Mode::Tools,
            client.map(|c| c.session),
            language,
            dynamic,
        )
        .map_err(String::from);
    }
    let command = match client {
        Some(c) => c.check_cli(command)?,
        None => {
            let mut rest = command;
            while let Some((first, tail)) = rest.split_first() {
                match *first {
                    flag @ ("--machine" | "--app" | "--session") => {
                        return Err(format!(
                            "{flag} requires a dedicated client config (cannot be combined with a fixed-actor config); omit it for standard cluster profiles"
                        ));
                    }
                    "--role" if !tail.is_empty() => {
                        rest = &tail[1..];
                    }
                    "--notifications" | "--no-notifications" => {
                        rest = tail;
                    }
                    _ => break,
                }
            }
            command
        }
    };
    #[cfg(any(unix, windows))]
    if command == ["claude-monitor"]
        || command == ["claude-rewake"]
        || (cfg!(windows) && command == ["claude-desktop-rewake"])
    {
        let once = command != ["claude-monitor"];
        use std::io::Write;
        let Backend::Socket(path, key) = &backend else {
            return Err("monitor requires signed IPC".into());
        };
        let thread_id = env::var("CLAUDE_CODE_SESSION_ID")
            .ok()
            .and_then(|id| uuid::Uuid::parse_str(&id).ok())
            .filter(|id| !id.is_nil())
            .ok_or("missing Claude Code session")?
            .to_string();
        #[cfg(windows)]
        let owner = if command == ["claude-desktop-rewake"] {
            let Some(owner) = claude_owner::Owner::find(&thread_id)? else {
                return Ok(());
            };
            Some(owner)
        } else {
            None
        };
        // SessionStart and Stop may overlap. Never run two readers for one session.
        let lock_path = path.with_file_name(format!(".monitor-{thread_id}.lock"));
        let lock = std::fs::File::options()
            .create(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|_| "monitor lock unavailable")?;
        let acquired = lock.try_lock();
        #[cfg(windows)]
        let acquired = {
            let mut result = acquired;
            for _ in 0..3 {
                if !matches!(result, Err(std::fs::TryLockError::WouldBlock))
                    || !owner.as_ref().is_some_and(|o| o.alive(100))
                {
                    break;
                }
                result = lock.try_lock();
            }
            result
        };
        match acquired {
            Ok(()) => (),
            Err(std::fs::TryLockError::WouldBlock) if once => return Ok(()),
            Err(_) => return Err("monitor already active or lock unavailable".into()),
        }
        let monitor = |confirm| {
            daemon::request(
                path,
                key,
                &actor,
                &daemon::auth::Control::ClaudeMonitor {
                    thread_id: thread_id.clone(),
                    confirm,
                },
                Duration::ZERO,
            )
        };
        let mut missing = 0;
        loop {
            #[cfg(windows)]
            if owner.as_ref().is_some_and(|o| !o.alive(0)) {
                return Ok(());
            }
            match monitor(None) {
                Ok((serde_json::Value::Bool(false), _)) => missing += 1,
                Ok((value, _)) if !value.is_null() => {
                    #[cfg(windows)]
                    if owner.as_ref().is_some_and(|o| !o.alive(0)) {
                        return Err("Claude closed during notification".into());
                    }
                    missing = 0;
                    let n: un_agent_link::sqlite::Notice =
                        serde_json::from_value(value).map_err(|_| "invalid notification")?;
                    let mut stdout = io::stdout().lock();
                    writeln!(stdout, "{}", adapters::content(&n))
                        .and_then(|_| stdout.flush())
                        .map_err(|_| "monitor output uncertain")?;
                    if monitor(Some(n))?.0 != true {
                        return Err("monitor confirmation uncertain".into());
                    }
                    if once {
                        // Claude asyncRewake consumes the flushed notice on exit 2.
                        drop(stdout);
                        drop(lock);
                        std::process::exit(2);
                    }
                }
                Ok(_) => missing = 0,
                // Only poll again before emitting a notice. A lost claim stays
                // uncertain in SQLite; confirmation errors above are terminal.
                #[cfg(windows)]
                Err(e) if claude_owner::transport_failure(&e) => {
                    if missing >= 29 {
                        return Err(e);
                    }
                    missing += 1;
                }
                #[cfg(unix)]
                Err(e) if e == "IPC failure" => missing += 1,
                Err(e) if e == "daemon unavailable" => missing += 1,
                Err(e) => return Err(e),
            }
            if missing >= 30 {
                return Err("no unique live Claude session".into());
            }
            #[cfg(windows)]
            if let Some(o) = &owner {
                if !o.alive(2000) {
                    return Ok(());
                }
                continue;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
    if command == ["reminder"] {
        use daemon::auth::Channel;
        use std::io::Write;
        let Backend::Socket(path, key) = &backend else {
            return Err("reminder requires signed IPC".into());
        };
        let (data, _) = daemon::request(path, key, &actor, &Channel::Claim {}, Duration::ZERO)?;
        let notice: Option<un_agent_link::sqlite::Notice> =
            serde_json::from_value(data).map_err(|_| "invalid notification")?;
        if let Some(n) = notice {
            let mut stdout = io::stdout().lock();
            let hint = if n.kind == "ask" {
                un_agent_link::language::ReplyLanguage::hint(language.as_ref())
            } else {
                String::new()
            };
            writeln!(stdout, "{}{}", adapters::content(&n), hint)
                .and_then(|_| stdout.flush())
                .map_err(|_| "reminder output uncertain")?;
            daemon::request(
                path,
                key,
                &actor,
                &Channel::Confirm {
                    request_id: n.request_id,
                    kind: n.kind,
                },
                Duration::ZERO,
            )?;
        }
        return Ok(());
    }
    let mut stdin = String::new();
    if matches!(
        command,
        ["artifact-send", _, _]
            | ["ask" | "reply", _]
            | ["ask", "--retry-key" | "--selection", _, _]
            | ["ask", "--selection", _, "--retry-key", _, _]
    ) {
        let limit = if command[0] == "artifact-send" {
            90000
        } else {
            16384
        };
        io::stdin()
            .take(limit + 1)
            .read_to_string(&mut stdin)
            .map_err(|_| "invalid standard input")?;
        if stdin.len() as u64 > limit {
            return Err("standard input too long".into());
        }
    }
    let call = Call::cli_detailed(command, &stdin)?;
    let start = Instant::now();
    loop {
        let (data, delay) = backend.poll(&call, &actor, start)?;
        if delay.is_zero() {
            println!("{data}");
            return Ok(());
        }
        std::thread::sleep(delay);
    }
}

#[cfg(all(feature = "zenoh", any(unix, windows)))]
fn run_cluster_cli(args: &[&str]) -> Result<(), String> {
    use std::path::PathBuf;
    let cmd = args[0];
    let mut rest = &args[1..];

    let mut dir: Option<PathBuf> = None;
    let mut name: Option<String> = None;
    let mut reply_language: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut description: Option<String> = None;
    let mut minutes: u64 = 10;
    let mut uses: u32 = 5;
    let mut code: Option<String> = None;
    let mut host: Option<std::net::SocketAddr> = None;
    let mut bind_ip: Option<std::net::Ipv4Addr> = None;
    let mut timeout_secs: u64 = 30;
    let mut listen: Option<String> = None;
    let mut connect: Vec<String> = Vec::new();
    let mut multicast = true;
    let mut multicast_address: Option<String> = None;
    let mut multicast_interface: Option<String> = None;
    let mut notifications: Option<PathBuf> = None;
    let mut allow_wake = false;
    let mut agent_opt: Option<String> = None;
    let mut passphrase_env: Option<String> = None;
    let mut as_toml = false;
    let mut positional: Vec<&str> = Vec::new();

    while let Some((&arg, tail)) = rest.split_first() {
        match arg {
            "--dir" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --dir")?;
                dir = Some(PathBuf::from(v));
                rest = t;
            }
            "--name" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --name")?;
                name = Some(v.to_owned());
                rest = t;
            }
            "--reply-language" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --reply-language")?;
                un_agent_link::language::ReplyLanguage::try_from(v.to_owned())
                    .map_err(|e| e.to_string())?;
                reply_language = Some(v.to_owned());
                rest = t;
            }
            "--tag" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --tag")?;
                tags.push(v.to_owned());
                rest = t;
            }
            "--description" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --description")?;
                description = Some(v.to_owned());
                rest = t;
            }
            "--minutes" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --minutes")?;
                minutes = v.parse().map_err(|_| "invalid --minutes")?;
                rest = t;
            }
            "--uses" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --uses")?;
                uses = v.parse().map_err(|_| "invalid --uses")?;
                rest = t;
            }
            "--code" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --code")?;
                code = Some(v.to_owned());
                rest = t;
            }
            "--host" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --host")?;
                host = Some(v.parse().map_err(|_| "invalid --host IP:PORT")?);
                rest = t;
            }
            "--bind" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --bind")?;
                bind_ip = Some(v.parse().map_err(|_| "invalid --bind IPv4")?);
                rest = t;
            }
            "--timeout" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --timeout")?;
                timeout_secs = v.parse().map_err(|_| "invalid --timeout")?;
                rest = t;
            }
            "--listen" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --listen")?;
                listen = Some(v.to_owned());
                rest = t;
            }
            "--connect" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --connect")?;
                connect.push(v.to_owned());
                rest = t;
            }
            "--no-multicast" => {
                multicast = false;
                rest = tail;
            }
            "--multicast-address" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --multicast-address")?;
                multicast_address = Some(v.to_owned());
                rest = t;
            }
            "--multicast-interface" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --multicast-interface")?;
                multicast_interface = Some(v.to_owned());
                rest = t;
            }
            "--notifications" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --notifications")?;
                notifications = Some(PathBuf::from(v));
                rest = t;
            }
            "--allow-desktop-wake" => {
                allow_wake = true;
                rest = tail;
            }
            "--as" => {
                let (&v, t) = tail.split_first().ok_or("missing value for --as")?;
                agent_opt = Some(v.to_owned());
                rest = t;
            }
            "--passphrase-env" => {
                let (&v, t) = tail
                    .split_first()
                    .ok_or("missing value for --passphrase-env")?;
                passphrase_env = Some(v.to_owned());
                rest = t;
            }
            "--toml" => {
                as_toml = true;
                rest = tail;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}"));
            }
            pos => {
                positional.push(pos);
                rest = tail;
            }
        }
    }

    let rt = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    };

    match cmd {
        "init" => {
            let out = cluster::init_cluster(cluster::InitOptions {
                dir,
                node: name,
                reply_language,
                tags,
                description,
                listen,
                connect,
                multicast,
                multicast_address,
                multicast_interface,
            })
            .map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(())
        }
        "invite" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let runtime = rt()?;
            let joined = runtime
                .block_on(cluster::run_invite_server(
                    cluster::InviteOptions {
                        dir: target_dir,
                        ttl: Duration::from_secs(minutes.saturating_mul(60).max(5)),
                        max_uses: uses.max(1),
                        bind_ip,
                        code,
                        multicast,
                    },
                    |display_code, addr| {
                        println!(
                            "{}",
                            json!({
                                "invite_code": display_code,
                                "listen": addr.to_string(),
                                "expires_minutes": minutes,
                                "max_uses": uses.max(1),
                            })
                        );
                    },
                ))
                .map_err(|e| e.to_string())?;
            println!("{}", json!({"joined": joined}));
            Ok(())
        }
        "join" => {
            let runtime = rt()?;
            let invite_code = code.or_else(|| positional.first().map(|s| (*s).to_owned()));
            if let Some(join_code) = invite_code {
                let out = runtime
                    .block_on(cluster::join_with_code(cluster::JoinOptions {
                        dir,
                        node: name,
                        code: join_code,
                        host,
                        timeout: Duration::from_secs(timeout_secs.max(1)),
                        reply_language,
                        tags,
                        description,
                        listen,
                        connect,
                        multicast,
                        multicast_address,
                        multicast_interface,
                        beacon_ip: bind_ip,
                    }))
                    .map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(())
            } else {
                let out = runtime
                    .block_on(cluster::wait_for_approval(
                        cluster::InitOptions {
                            dir,
                            node: name,
                            reply_language,
                            tags,
                            description,
                            listen,
                            connect,
                            multicast,
                            multicast_address,
                            multicast_interface,
                        },
                        Duration::from_secs(timeout_secs.max(5)),
                        bind_ip,
                        |node_name, confirm_code, addr| {
                            println!(
                                "{}",
                                json!({
                                    "waiting": true,
                                    "node": node_name,
                                    "confirm_code": confirm_code,
                                    "listen": addr.to_string(),
                                })
                            );
                        },
                    ))
                    .map_err(|e| e.to_string())?;
                println!("{out}");
                Ok(())
            }
        }
        "scan" => {
            let list = cluster::scan_waiting_nodes(
                bind_ip,
                Duration::from_secs(timeout_secs.clamp(2, 10)),
            )
            .map_err(|e| e.to_string())?;
            println!("{}", json!({"waiting": list}));
            Ok(())
        }
        "approve" => {
            let target_node = positional
                .first()
                .copied()
                .ok_or("expected: un-agent-link approve NODE [--dir DIR]")?;
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let list = cluster::scan_waiting_nodes(
                bind_ip,
                Duration::from_secs(timeout_secs.clamp(2, 10)),
            )
            .map_err(|e| e.to_string())?;
            let target = list
                .into_iter()
                .find(|w| w.node == target_node)
                .ok_or_else(|| format!("waiting node '{target_node}' not found on LAN"))?;
            let runtime = rt()?;
            let out = runtime
                .block_on(cluster::approve_waiting_node(&target_dir, &target))
                .map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(())
        }
        "start" | "daemon" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            if cluster::is_cluster_dir(&target_dir) {
                let config = cluster::load_daemon_config(
                    &target_dir,
                    listen,
                    connect,
                    !multicast,
                    multicast_address,
                    multicast_interface,
                )
                .map_err(|e| e.to_string())?;
                return daemon::serve(
                    &target_dir.join("node.pem"),
                    config,
                    notifications.as_deref(),
                    allow_wake,
                );
            }
            let node_path = target_dir.join("node.json");
            let config = load(&node_path)?;
            daemon::serve(&node_path, config, notifications.as_deref(), allow_wake)
        }
        "status" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let out = cluster::status(&target_dir).map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(())
        }
        "doctor" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let out = cluster::doctor(&target_dir).map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(())
        }
        "renew" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let before_cert = fs::read(target_dir.join("node.pem")).ok();
            let mut out =
                cluster::trigger_cluster_cert_renewal(&target_dir).map_err(|e| e.to_string())?;
            if out["scope"] == "self" {
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(5) {
                    if let Ok(cur) = fs::read(target_dir.join("node.pem"))
                        && before_cert.as_deref() != Some(cur.as_slice())
                    {
                        if let Ok(days) = cluster::cert_days_left(&target_dir) {
                            out["certificate_days_left"] = json!(days);
                        }
                        out["renewed"] = json!(true);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
            println!("{out}");
            Ok(())
        }
        "revoke" => {
            let target_node = positional
                .first()
                .copied()
                .ok_or("expected: un-agent-link revoke NODE [--dir DIR]")?;
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let out = cluster::revoke_node(&target_dir, target_node).map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(())
        }
        "agent" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            match positional.as_slice() {
                ["list"] => {
                    let list = cluster::list_agents(&target_dir).map_err(|e| e.to_string())?;
                    println!("{}", json!({"agents": list}));
                    Ok(())
                }
                ["add", ag] => {
                    let out = cluster::add_agent(&target_dir, ag).map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                ["remove", ag] => {
                    let out = cluster::remove_agent(&target_dir, ag).map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                _ => Err(
                    "expected: un-agent-link agent list|add NAME|remove NAME [--dir DIR]".into(),
                ),
            }
        }
        "service" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let out = match positional.as_slice() {
                ["install"] => service::install(&target_dir),
                ["uninstall"] => service::uninstall(&target_dir),
                ["status"] => service::status(&target_dir),
                _ => {
                    return Err(
                        "expected: un-agent-link service install|uninstall|status [--dir DIR]"
                            .into(),
                    );
                }
            }
            .map_err(|e| e.to_string())?;
            println!("{out}");
            Ok(())
        }
        "ca" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let read_pass = |prompt: &str| -> Result<String, String> {
                if let Some(var) = &passphrase_env {
                    env::var(var).map_err(|_| format!("environment variable not set: {var}"))
                } else {
                    rpassword::prompt_password(prompt).map_err(|e| e.to_string())
                }
            };
            match positional.as_slice() {
                ["export", file] => {
                    let pass = read_pass("CA backup passphrase: ")?;
                    let out = cluster::export_ca(&target_dir, Path::new(file), &pass)
                        .map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                ["import", file] => {
                    let pass = read_pass("CA backup passphrase: ")?;
                    let out = cluster::import_ca(&target_dir, Path::new(file), &pass)
                        .map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                _ => Err(
                    "expected: un-agent-link ca export|import FILE [--dir DIR] [--passphrase-env VAR]"
                        .into(),
                ),
            }
        }
        "mcp" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            match positional.as_slice() {
                ["print"] => {
                    let ag = agent_opt.as_deref().unwrap_or("codex");
                    let snippet = mcp_register::print_snippet(&target_dir, ag, as_toml)
                        .map_err(|e| e.to_string())?;
                    print!("{snippet}");
                    Ok(())
                }
                [app, op, file] => {
                    let out = mcp_register::change(&target_dir, app, op, Path::new(file))
                        .map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                _ => Err(
                    "expected: un-agent-link mcp APP diff|apply|remove FILE [--dir DIR] | mcp print [--as AGENT] [--dir DIR] [--toml]"
                        .into(),
                ),
            }
        }
        "artifact" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            match positional.as_slice() {
                ["send", to_node, request_id, file] => {
                    let runtime = rt()?;
                    let out = runtime
                        .block_on(cluster::send_artifact(
                            &target_dir,
                            to_node,
                            request_id,
                            Path::new(file),
                        ))
                        .map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                ["list"] => {
                    let out = cluster::list_artifacts(&target_dir, None)
                        .map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                ["list", request_id] => {
                    let out = cluster::list_artifacts(&target_dir, Some(request_id))
                        .map_err(|e| e.to_string())?;
                    println!("{out}");
                    Ok(())
                }
                _ => Err(
                    "expected: un-agent-link artifact send NODE REQUEST_ID FILE | list [REQUEST_ID]"
                        .into(),
                ),
            }
        }
        "top" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            cluster::run_top(&target_dir).map_err(|e| e.to_string())
        }
        "monitor" => {
            let target_dir = match dir {
                Some(d) => d,
                None => cluster::default_dir().map_err(|e| e.to_string())?,
            };
            let s = target_dir.to_string_lossy();
            #[cfg(feature = "gui")]
            {
                gui::run_monitor(Some(&s)).map_err(|e| e.to_string())
            }
            #[cfg(not(feature = "gui"))]
            {
                let _ = s;
                cluster::run_top(&target_dir).map_err(|e| e.to_string())
            }
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(all(feature = "zenoh", any(unix, windows)))]
fn run_default_client_cli(args: &[&str]) -> Result<(), String> {
    let mut dir: Option<std::path::PathBuf> = None;
    let mut agent: Option<String> = None;
    let mut rest_args: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--dir" => {
                let v = args.get(i + 1).ok_or("missing value for --dir")?;
                dir = Some(std::path::PathBuf::from(v));
                i += 2;
            }
            "--as" => {
                let v = args.get(i + 1).ok_or("missing value for --as")?;
                agent = Some((*v).to_owned());
                i += 2;
            }
            other => {
                rest_args.push(other);
                i += 1;
            }
        }
    }
    if rest_args.is_empty() {
        return Err(USAGE.into());
    }
    let target_dir = match dir {
        Some(d) => d,
        None => cluster::default_dir().map_err(|e| e.to_string())?,
    };
    let cfg_path = cluster::resolve_client_config_path(&target_dir, agent.as_deref())
        .map_err(|e| e.to_string())?;
    let cfg_str = cfg_path.to_string_lossy().into_owned();
    let mut forwarded = Vec::with_capacity(rest_args.len() + 2);
    forwarded.push("--config");
    forwarded.push(&cfg_str);
    forwarded.extend_from_slice(&rest_args);
    run(&forwarded)
}

fn main() -> ExitCode {
    #[cfg(all(windows, feature = "gui"))]
    {
        let args_peek: Vec<String> = env::args().skip(1).collect();
        let wants_gui =
            args_peek.is_empty() || matches!(args_peek.first().map(String::as_str), Some("--gui"));
        if !wants_gui {
            use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
            use windows_sys::Win32::System::Console::{
                ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_OUTPUT_HANDLE,
            };
            // SAFETY: Win32 console attachment only runs when stdout is not already redirected/piped.
            unsafe {
                let out = GetStdHandle(STD_OUTPUT_HANDLE);
                if out.is_null() || out == INVALID_HANDLE_VALUE {
                    let _ = AttachConsole(ATTACH_PARENT_PROCESS);
                }
            }
        }
    }
    if let Err(error) = un_agent_link::install::check_startup() {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    let args: Vec<_> = env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if matches!(
                args.as_slice(),
                [
                    "--config",
                    _,
                    "mcp"
                        | "mcp-watch"
                        | "claude-desktop-rewake"
                        | "claude-rewake"
                        | "claude-monitor"
                        | "claude-channel"
                        | "daemon"
                        | "app-run"
                        | "app-keygen",
                    ..
                ] | ["start" | "daemon", ..]
            ) {
                eprintln!("{err}");
            } else if matches!(args.as_slice(), ["v2", ..]) && args.contains(&"--json") {
                println!("{err}");
            } else {
                println!("{}", json!({"error":err}));
            }
            ExitCode::FAILURE
        }
    }
}
