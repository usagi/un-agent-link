#[cfg(any(target_os = "linux", windows))]
pub mod app;
pub mod auth;
mod notifications;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
pub(crate) mod windows;
mod work;
#[cfg(unix)]
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::UnixStream,
    },
};
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeServer as Stream;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream as Stream};
#[cfg(windows)]
pub use windows::request;
#[cfg(feature = "zenoh")]
pub mod network;

use crate::{Config, Database, database, message};
use serde_json::Value;
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Shared = Arc<Mutex<Database>>;
type Response = Result<(Value, Duration), String>;
const LIMIT: u64 = 128 * 1024;
const TIMEOUT: Duration = Duration::from_secs(8);

pub fn socket(path: &Path) -> PathBuf {
    path.with_file_name("ual.sock")
}

#[cfg(unix)]
pub fn request(
    path: &Path,
    key: &ring::signature::Ed25519KeyPair,
    actor: &str,
    call: &impl serde::Serialize,
    elapsed: Duration,
) -> Response {
    let mut stream = UnixStream::connect(path).map_err(|_| "daemon unavailable")?;
    let mut exchange = || -> std::io::Result<Response> {
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let data = serde_json::to_vec(&(actor, call, elapsed))?;
        let mut nonce = [0; 32];
        stream.read_exact(&mut nonce)?;
        let sig = key.sign(&auth::signed(&nonce, &data));
        stream.write_all(sig.as_ref())?;
        stream.write_all(&data)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf)?;
        Ok(serde_json::from_slice(&buf)?)
    };
    exchange().map_err(|_| "IPC failure")?
}

#[cfg(feature = "zenoh")]
static HOOK_QUEUE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
#[cfg(feature = "zenoh")]
static HOOK_SEMAPHORE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

#[cfg(feature = "zenoh")]
pub(crate) async fn spawn_incoming_hook(
    dir: &Path,
    node: &str,
    event: &str,
    request_id: &str,
    from: &str,
    to: &str,
) {
    if !matches!(event, "ask" | "reply") {
        return;
    }
    let hook = crate::cluster::read_hook_prefs(dir);
    if let Some((prog, args)) = hook.on_incoming.split_first()
        && !prog.is_empty()
    {
        let prog = prog.clone();
        let args = args.to_vec();
        let ev = event.to_owned();
        let id = request_id.to_owned();
        let f = from.to_owned();
        let t = to.to_owned();
        let n = node.to_owned();
        // Backpressure outside the storage lock. Never drop a fifth arrival.
        let Ok(permit) = HOOK_QUEUE.acquire().await else {
            return;
        };
        tokio::spawn(async move {
            let Ok(_running) = HOOK_SEMAPHORE.acquire().await else {
                return;
            };
            drop(permit);
            let mut cmd = tokio::process::Command::new(prog);
            cmd.args(args).env_clear();
            for key in [
                "PATH",
                "HOME",
                "USERPROFILE",
                "SYSTEMROOT",
                "COMSPEC",
                "TEMP",
                "TMP",
                "TMPDIR",
                "LANG",
                "LC_ALL",
            ] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                cmd.env("UAL_EVENT", ev)
                    .env("UAL_REQUEST_ID", id)
                    .env("UAL_FROM", f)
                    .env("UAL_TO", t)
                    .env("UAL_NODE", n)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .status(),
            )
            .await;
        });
    }
}

async fn handle(
    mut stream: Stream,
    db: Shared,
    registry: Arc<Mutex<auth::Registry>>,
    profile_dir: Option<PathBuf>,
) -> std::io::Result<()> {
    let nonce = auth::challenge()?;
    stream.write_all(&nonce).await?;
    let mut sig = [0; 64];
    stream.read_exact(&mut sig).await?;
    #[cfg(windows)]
    let data = windows::read_frame(&mut stream, LIMIT as u32).await?;
    #[cfg(unix)]
    let data = {
        let mut data = Vec::new();
        (&mut stream).take(LIMIT + 1).read_to_end(&mut data).await?;
        if data.len() as u64 > LIMIT {
            return Ok(());
        }
        data
    };
    let (who, op, elapsed): (String, auth::Operation, Duration) = serde_json::from_slice(&data)?;
    #[cfg_attr(not(feature = "zenoh"), allow(dead_code))]
    struct HookEvent {
        node: String,
        event: String,
        id: String,
        from: String,
        to: String,
    }
    let (result, hook_event): (Response, Option<HookEvent>) =
        tokio::task::spawn_blocking(move || {
            let mut store = match db.lock() {
                Ok(s) => s,
                Err(_) => return (Err("storage error".to_owned()), None),
            };
            let mut registry = match registry.lock() {
                Ok(r) => r,
                Err(_) => return (Err("authentication unavailable".to_owned()), None),
            };
            if let Err(e) = registry.authorize(&mut store, &who, &op, &nonce, &data, &sig) {
                return (Err(e), None);
            }
            if matches!(
                &op,
                auth::Operation::WorkAdmin(_) | auth::Operation::Mail(crate::Call::Handoff { .. })
            ) && !matches!(store.current_mode().as_deref(), Ok("open"))
            {
                return (
                    Err("handoff unavailable while intake is paused".into()),
                    None,
                );
            }
            match op {
                auth::Operation::Job(job) => (
                    store
                        .job(job.job)
                        .map(|v| (v, Duration::ZERO))
                        .map_err(|e| message(e).to_owned()),
                    None,
                ),
                auth::Operation::WorkAdmin(op)
                    if op.work_admin["action"]
                        .as_str()
                        .is_some_and(|a| a.starts_with("standby_")) =>
                {
                    (
                        registry
                            .standby_admin(&mut store, op.work_admin)
                            .map(|v| (v, Duration::ZERO)),
                        None,
                    )
                }
                auth::Operation::WorkAdmin(op) => {
                    (registry.handoff(&who, true, op.work_admin), None)
                }
                auth::Operation::Mail(crate::Call::Handoff { request }) => {
                    (registry.handoff(&who, false, request), None)
                }
                auth::Operation::Admin(op) => (
                    store
                        .operate(op)
                        .map(|v| (v, Duration::ZERO))
                        .map_err(|e| message(e).to_owned()),
                    None,
                ),
                auth::Operation::Mail(crate::Call::Standby { enabled }) => (
                    registry
                        .standby(&mut store, &who, enabled)
                        .map(|v| (v, Duration::ZERO)),
                    None,
                ),
                auth::Operation::Mail(call) => {
                    let start = Instant::now()
                        .checked_sub(elapsed)
                        .ok_or_else(|| "invalid elapsed time".to_owned());
                    let prior_retry = match &call {
                        crate::Call::Ask {
                            retry_key: Some(key),
                            ..
                        } => store.has_retry_key(&who, key),
                        _ => false,
                    };
                    let change = match &call {
                        crate::Call::Announce { banner, .. }
                        | crate::Call::Participants {
                            role: Some(banner), ..
                        } => Some((banner, store.checkpoint_session(&who))),
                        _ => None,
                    };
                    let res = match start {
                        Ok(s) => call
                            .poll(&mut store, &who, s)
                            .map_err(|e| message(e).to_string()),
                        Err(e) => Err(e),
                    };
                    if let Some((banner, undo)) = change {
                        if res.is_err() {
                            undo(&mut store);
                        } else if let Err(e) = registry.record_announce(
                            &who,
                            banner,
                            store.local_target(&who),
                            |base, id| store.pinned_registration(base, id),
                        ) {
                            undo(&mut store);
                            return (Err(e), None);
                        }
                    }
                    let hook = if let Ok((ref val, _)) = res {
                        match &call {
                            crate::Call::Ask { to, .. }
                                if !store.uses_v2()
                                    && !prior_retry
                                    && store.local_sessions().contains(to) =>
                            {
                                val["id"].as_str().map(|id| HookEvent {
                                    node: store.node_name().to_owned(),
                                    event: "ask".to_owned(),
                                    id: id.to_owned(),
                                    from: who.clone(),
                                    to: to.clone(),
                                })
                            }
                            crate::Call::Reply { request_id, .. } if !store.uses_v2() => store
                                .recent_activity()
                                .into_iter()
                                .rev()
                                .find(|ev| ev.id == *request_id && ev.kind == "reply")
                                .filter(|ev| store.local_sessions().contains(&ev.to))
                                .map(|ev| HookEvent {
                                    node: store.node_name().to_owned(),
                                    event: "reply".to_owned(),
                                    id: request_id.clone(),
                                    from: who.clone(),
                                    to: ev.to,
                                }),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    (res, hook)
                }
                auth::Operation::Channel(op) => (notifications::channel(&mut store, who, op), None),
                auth::Operation::Manage(control) => (
                    registry.manage(&mut store, &who, control).and_then(|v| {
                        store.publish_ipc().map_err(|e| message(e).to_string())?;
                        Ok((v, Duration::ZERO))
                    }),
                    None,
                ),
            }
        })
        .await
        .unwrap_or_else(|_| (Err("worker failed".to_owned()), None));
    #[cfg(feature = "zenoh")]
    if let (Some(dir), Some(ev)) = (profile_dir.as_deref(), hook_event) {
        spawn_incoming_hook(dir, &ev.node, &ev.event, &ev.id, &ev.from, &ev.to).await;
    }
    #[cfg(not(feature = "zenoh"))]
    let _ = (profile_dir, hook_event);
    let bytes = serde_json::to_vec(&result)?;
    #[cfg(windows)]
    {
        windows::write_frame(&mut stream, &bytes, windows::MAX_RESPONSE).await?;
        // Keep the instance alive until the client has consumed the response.
        stream.read_u8().await?;
        Ok(())
    }
    #[cfg(unix)]
    stream.write_all(&bytes).await
}

#[cfg(unix)]
struct SocketGuard(PathBuf);
#[cfg(unix)]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 1)]
pub async fn serve(
    path: &Path,
    config: Config,
    routes: Option<&Path>,
    allow_wake: bool,
) -> Result<(), String> {
    let sock = socket(path);
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_file_name("ual.lock"))
        .map_err(|_| "cannot open daemon lock")?;
    lock.try_lock().map_err(|_| "daemon already running")?;
    for name in [
        ".restoring",
        ".rotation",
        ".review",
        ".ual-backup",
        ".network-conflict",
    ] {
        if !matches!(path.with_file_name(name).try_exists(), Ok(false)) {
            return Err("incomplete profile operation".into());
        }
    }
    if !config.digest.is_empty() && crate::load(path)?.digest != config.digest {
        return Err("configuration changed; retry".into());
    }
    #[cfg(unix)]
    if let Ok(meta) = fs::symlink_metadata(&sock) {
        if !meta.file_type().is_socket() {
            return Err("socket path occupied".into());
        }
        if !matches!(UnixStream::connect(&sock),Err(e) if e.kind()==std::io::ErrorKind::ConnectionRefused)
        {
            return Err("IPC socket already active".into());
        }
        fs::remove_file(&sock).map_err(|_| "cannot remove stale socket")?;
    }
    #[cfg(feature = "zenoh")]
    let profile =
        crate::cluster::migration::active_profile(path.parent().unwrap_or(Path::new(".")))
            .map_err(|e| e.to_string())?;
    #[cfg(not(feature = "zenoh"))]
    let profile: Option<PathBuf> = None;
    let ipc_path = profile.as_ref().map(|d| d.join("ipc.pem"));
    let db = Arc::new(Mutex::new(if let Some(ipc) = ipc_path {
        un_agent_link::sqlite::Store::open_journal(
            &crate::db_path(&ipc, &config),
            config.sessions.iter().map(String::as_str),
            crate::now as fn() -> i64,
        )
        .map_err(message)?
    } else {
        database(path, &config)?
    }));
    #[cfg(feature = "zenoh")]
    if profile.is_some() {
        let Some(network::Endpoint::Cluster(c)) = &config.zenoh else {
            return Err("v2 requires cluster IPC".into());
        };
        db.lock()
            .unwrap()
            .bind_profile(&c.node, &c.owners, &Default::default())
            .map_err(message)?;
    }
    #[cfg(feature = "zenoh")]
    let pair = if profile.is_some() {
        None
    } else {
        network::prepare(path, &config, &mut db.lock().unwrap())?
    };
    // Validate the local allowlist after ownership binding and before opening the network.
    let mut registry = auth::Registry::load(path, db.lock().unwrap().local_sessions())?;
    let workers = notifications::prepare(
        path,
        routes,
        &mut registry,
        config.paired(),
        allow_wake,
        &mut db.lock().unwrap(),
    )?;
    let cluster_dir = path.parent().filter(|_d| {
        #[cfg(feature = "zenoh")]
        {
            crate::cluster::is_cluster_dir(_d) && crate::cluster::read_cluster_meta(_d).is_ok()
        }
        #[cfg(not(feature = "zenoh"))]
        {
            false
        }
    });
    if let Some(dir) = cluster_dir {
        let mut store = db.lock().unwrap();
        store.set_audit_log_path(dir.join("activity-log.jsonl"));
        let node = store.node_name().to_owned();
        store.record_audit(
            "info",
            "daemon",
            format!("daemon started on {node}"),
            None,
            None,
        );
        #[cfg(feature = "zenoh")]
        if crate::mcp_register::read_channel_enabled(dir) {
            registry.enable_cluster_claude_channel(&node);
        }
        registry.enable_saved_sessions(dir, &mut store)?;
    }
    let has_saved = cluster_dir.is_some();
    let dynamic_adapters = match cluster_dir {
        Some(dir) => notifications::prepare_cluster(
            dir,
            config.reply_language.as_ref(),
            &mut db.lock().unwrap(),
        ),
        None => Vec::new(),
    };
    // Finish local validation before opening v2 network workers.
    #[cfg(feature = "zenoh")]
    let v2 = if let Some(dir) = profile.as_deref() {
        db.lock().unwrap().enable_attention(dir).map_err(message)?;
        let handle = un_agent_link::v2::daemon::start_v2_with_ipc(
            dir,
            Default::default(),
            registry.saved_reservations(),
        )
        .await
        .map_err(|e| e.to_string())?;
        let attached = db.lock().unwrap().attach_v2(handle.runtime());
        if let Err(error) = attached {
            handle.shutdown().await;
            return Err(message(error).into());
        }
        Some(handle)
    } else {
        None
    };
    #[cfg(windows)]
    let (_tray, tray_shutdown_rx) = {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tray = path.parent().and_then(|dir| {
            #[cfg(feature = "zenoh")]
            let node = match &config.zenoh {
                Some(network::Endpoint::Cluster(c)) => Some(c.node.clone()),
                _ => None,
            };
            #[cfg(not(feature = "zenoh"))]
            let node: Option<String> = None;
            node.and_then(|n| tray::start(dir.to_path_buf(), n, db.clone(), tx))
        });
        let rx = if tray.is_some() { Some(rx) } else { None };
        (tray, rx)
    };
    #[cfg(not(windows))]
    let tray_shutdown_rx: Option<tokio::sync::oneshot::Receiver<()>> = None;
    let tray_shutdown = async move {
        if let Some(rx) = tray_shutdown_rx
            && rx.await.is_ok()
        {
            return;
        }
        std::future::pending::<()>().await;
    };

    #[cfg(feature = "zenoh")]
    let network = {
        let shared = db.clone();
        let open = network::open(pair).await?;
        let using_v2 = v2.is_some();
        async move {
            if !using_v2 {
                return network::run(path, config, open, shared).await;
            }
            let mut next_purge = std::time::Instant::now();
            loop {
                let db = shared.clone();
                let prefs_dir = (std::time::Instant::now() >= next_purge).then(|| {
                    next_purge = std::time::Instant::now() + Duration::from_secs(6 * 3600);
                    path.parent().unwrap_or(Path::new(".")).to_owned()
                });
                let (node,hooks)=tokio::task::spawn_blocking(move || {
                    let mut store = db.lock().map_err(|_| "IPC storage unavailable")?;
                    if let Some(dir) = prefs_dir {
                        match crate::cluster::try_read_storage_prefs(&dir) {
                            Ok(prefs) if prefs.retention_days > 0 => {
                                let cutoff = crate::now().saturating_sub(prefs.retention_days.saturating_mul(86400) as i64);
                                store.purge_older_than(cutoff).map_err(message)?;
                            }
                            Err(_) => eprintln!("un-agent-link: skipping IPC purge due to invalid retention settings"),
                            _ => {}
                        }
                    }
                    store.refresh_ipc().map_err(message)?; Ok::<_, &'static str>((store.node_name().to_owned(),store.take_projected_hooks(HOOK_QUEUE.available_permits())))
                })
                .await
                .map_err(|_| "IPC refresh failed")??;
                if let Some(dir) = cluster_dir {
                    for (event, id, from, to) in hooks {
                        spawn_incoming_hook(dir, &node, event, &id, &from, &to).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    };
    #[cfg(not(feature = "zenoh"))]
    let network = std::future::pending::<Result<(), String>>();
    let notifications = notifications::run(workers, dynamic_adapters, db.clone());
    let registry = Arc::new(Mutex::new(registry));
    let keepalive_db = db.clone();
    let keepalive_reg = registry.clone();
    let keepalive = async move {
        if !has_saved {
            return std::future::pending::<()>().await;
        }
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let kdb = keepalive_db.clone();
            let kreg = keepalive_reg.clone();
            let _ = tokio::task::spawn_blocking(move || {
                // Keep lock order identical to handle(): db then registry.
                if let (Ok(mut store), Ok(reg)) = (kdb.lock(), kreg.lock()) {
                    reg.refresh_saved_fixed(&mut store);
                }
            })
            .await;
        }
    };
    let hook_dir = cluster_dir.map(Path::to_path_buf);
    #[cfg(windows)]
    let local = windows::listen(&sock, db, registry, hook_dir);

    #[cfg(unix)]
    let local = listen(sock, db, registry, hook_dir);
    let result = tokio::select! {
        res=network=>res,
        res=notifications=>res,
        res=local=>res,
        _=keepalive=>Ok(()),
        _=tray_shutdown=>Ok(()),
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=terminate()=>Ok(()),
    };
    #[cfg(feature = "zenoh")]
    if let Some(handle) = v2 {
        handle.shutdown().await;
    }
    result
}

async fn terminate() {
    // The GUI subsystem has no console for Ctrl+C. Only an explicit
    // supervisor pipe can request shutdown. EOF (lost owner) is not a stop.
    #[cfg(windows)]
    if std::env::var_os("UAL_SUPERVISED_STOP").as_deref() == Some(std::ffi::OsStr::new("stdin-v1"))
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        if std::thread::Builder::new()
            .name("managed-stop".into())
            .spawn(move || {
                use std::io::Read;
                let mut line = [0u8; 5];
                if std::io::stdin().read_exact(&mut line).is_ok() && &line == b"stop\n" {
                    let _ = tx.send(());
                }
            })
            .is_ok()
            && rx.await.is_ok()
        {
            return;
        }
    }
    #[cfg(unix)]
    if let Ok(mut stream) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        stream.recv().await;
        return;
    }
    std::future::pending::<()>().await;
}

#[cfg(unix)]
async fn listen(
    sock: PathBuf,
    db: Shared,
    registry: Arc<Mutex<auth::Registry>>,
    hook_dir: Option<PathBuf>,
) -> Result<(), String> {
    let listener = UnixListener::bind(&sock).map_err(|_| "cannot bind IPC socket")?;
    let _guard = SocketGuard(sock.clone());
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))
        .map_err(|_| "socket permissions")?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "signal handler")?;
    let accept = async {
        loop {
            let (stream, _) = listener.accept().await.map_err(|_| "IPC accept failed")?;
            tokio::spawn(tokio::time::timeout(
                TIMEOUT,
                handle(stream, db.clone(), registry.clone(), hook_dir.clone()),
            ));
        }
    };

    tokio::select! { _=terminate.recv()=>Ok(()), result=accept=>result }
}
