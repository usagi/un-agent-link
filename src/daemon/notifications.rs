//! Notification routes belong to the daemon. No IPC command can supply an executable.
use super::{Response, Shared, auth};
use crate::{
    Database,
    adapters::{Native, validate_bin},
    message,
};
use serde_json::json;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};
use un_agent_link::sqlite::{Notice, notification::Dispatch};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    recipient: Option<String>,
    app: Option<String>,
    adapter: Option<String>,
    executable: Option<PathBuf>,
    target: Option<String>,
    resume_at: Option<crate::adapters::ResumeAt>,
    home: Option<PathBuf>,
    server_executable: Option<PathBuf>,
    desktop_executable: Option<PathBuf>,
    reply_language: Option<un_agent_link::language::ReplyLanguage>,
}

pub(super) struct Worker {
    recipient: String,
    adapter: Native,
    target: uuid::Uuid,
    bin: PathBuf,
    hint: String,
    #[cfg(windows)]
    desktop: Option<PathBuf>,
}

pub(super) fn prepare(
    path: &Path,
    file: Option<&Path>,
    registry: &mut auth::Registry,
    networked: bool,
    allow_wake: bool,
    db: &mut Database,
) -> Result<Vec<Worker>, String> {
    let Some(file) = file else { return Ok(vec![]) };
    let routes: Vec<Route> = serde_json::from_slice(
        &std::fs::read(file).map_err(|_| "cannot read notification routes")?,
    )
    .map_err(|_| "invalid notification routes")?;
    if routes.is_empty() {
        return Err("empty notification routes".into());
    }
    let mut seen = BTreeSet::new();
    let mut workers = vec![];
    let mut pins = vec![];
    for Route {
        recipient,
        app,
        adapter,
        executable,
        target,
        resume_at,
        home,
        server_executable,
        desktop_executable,
        reply_language,
    } in routes
    {
        if (home.is_some() && !matches!(adapter.as_deref(), Some("codex" | "antigravity")))
            || (server_executable.is_some() && home.is_none())
            || (reply_language.is_some()
                && !matches!(adapter.as_deref(), Some("codex" | "antigravity")))
        {
            return Err("profile options require a named native adapter".into());
        }
        if let Some(gui) = &desktop_executable {
            if !cfg!(windows)
                || !allow_wake
                || adapter.as_deref() != Some("codex")
                || home.is_none()
                || recipient.is_none()
            {
                return Err(
                    "desktop wake requires explicit Windows permission and fixed Codex profile"
                        .into(),
                );
            }
            validate_bin(gui)?;
        }
        if resume_at.is_some() && adapter.as_deref() != Some("codex") {
            return Err("resume requires a named Codex route".into());
        }
        let recipient = match (recipient, app) {
            (None, Some(app)) if adapter.as_deref() == Some("channel") => {
                if executable.is_some() || target.is_some() || !registry.enable_app_channel(app) {
                    return Err("invalid application channel".into());
                }
                continue;
            }
            (None, Some(app)) if adapter.is_some() && registry.enable_native(&app) => {
                // This prefix cannot name a fixed mailbox or a complete lease.
                format!("~{}/{app}/", db.node_name())
            }
            (Some(name), None) if registry.has_fixed(&name) && seen.insert(name.clone()) => name,
            _ => return Err("unknown or duplicate notification recipient".into()),
        };
        if adapter.as_deref() == Some("channel")
            || (adapter.is_none() && recipient == "trial-claude")
        {
            if executable.is_some() || target.is_some() {
                return Err("unexpected channel target".into());
            }
            pins.push((recipient.clone(), format!("channel:{recipient}")));
            registry.channels.insert(recipient);
            continue;
        }
        let (mut adapter, target) = if let Some(name) = adapter {
            if !matches!(name.as_str(), "codex" | "antigravity") || recipient.starts_with("trial-")
            {
                return Err("invalid named adapter".into());
            }
            let id = target.ok_or("missing target")?;
            if let Some(home) = home {
                Native::profile(&name, &home, server_executable.as_deref(), &id)?
            } else {
                Native::route(path, &format!("trial-{name}-{id}"))?
            }
        } else {
            match (networked, target) {
                (true, Some(id)) => Native::network_route(path, &recipient, &id)?,
                (false, None) => Native::route(path, &recipient)?,
                _ => return Err("native target required only for Zenoh trials".into()),
            }
        };
        if let Some(endpoint) = resume_at {
            adapter.resume_at(endpoint)?;
        }
        pins.push((
            recipient.clone(),
            format!(
                "{}:{target}",
                match adapter {
                    Native::Codex(..) => "codex",
                    Native::AgentProfile(..) | Native::Antigravity(..) => "antigravity",
                }
            ),
        ));
        let bin = executable.ok_or("missing executable")?;
        validate_bin(&bin)?;
        workers.push(Worker {
            recipient,
            adapter,
            target,
            bin,
            hint: un_agent_link::language::ReplyLanguage::hint(reply_language.as_ref()),
            #[cfg(windows)]
            desktop: desktop_executable
                .map(|p| p.canonicalize().map_err(|_| "invalid desktop executable"))
                .transpose()?,
        });
    }
    db.bind_notifications(&pins)
        .map_err(|_| "notification destination changed or reused")?;
    Ok(workers)
}

pub(super) struct DynamicAdapter {
    app: String,
    adapter: Native,
    bin: PathBuf,
    hint: String,
    #[cfg(windows)]
    desktop: Option<PathBuf>,
}

#[cfg(feature = "zenoh")]
pub(super) fn prepare_cluster(
    dir: &Path,
    reply_language: Option<&un_agent_link::language::ReplyLanguage>,
    db: &mut Database,
) -> Vec<DynamicAdapter> {
    let prefs = crate::cluster::read_notification_prefs(dir);
    let hint = un_agent_link::language::ReplyLanguage::hint(reply_language);
    let dummy = uuid::Uuid::from_u128(1).to_string();
    let mut adapters = Vec::new();
    let mut enabled = BTreeSet::new();
    for (app, pref) in prefs {
        if !pref.enabled {
            continue;
        }
        if !matches!(app.as_str(), "codex" | "antigravity") {
            continue;
        }
        let bin_check = if app == "antigravity" {
            crate::adapters::validate_antigravity_bin(&pref.executable)
        } else if app == "codex" {
            crate::adapters::validate_codex_bin(&pref.executable).map(|_| ())
        } else {
            validate_bin(&pref.executable)
        };
        if let Err(err) = bin_check {
            eprintln!("warning: skipping notification adapter {app}: {err}");
            db.record_adapter_issue(&app, "config_error", &err);
            continue;
        }
        let server_ref = if app == "antigravity" {
            pref.server_executable
                .as_deref()
                .or(Some(pref.executable.as_path()))
        } else {
            None
        };
        let mut adapter = match Native::profile(&app, &pref.home, server_ref, &dummy) {
            Ok((a, _)) => a,
            Err(err) => {
                eprintln!("warning: skipping notification adapter {app}: {err}");
                db.record_adapter_issue(&app, "config_error", &err);
                continue;
            }
        };
        if app == "codex"
            && let Some(resume) = pref.resume.as_deref()
        {
            let endpoint = match resume {
                "profile" => Some(crate::adapters::ResumeAt::Profile),
                "local_socket" => Some(crate::adapters::ResumeAt::LocalSocket),
                other => other
                    .strip_prefix("loopback_port:")
                    .and_then(|s| s.parse::<std::num::NonZeroU16>().ok())
                    .map(crate::adapters::ResumeAt::LoopbackPort),
            };
            if let Some(ep) = endpoint
                && let Err(err) = adapter.resume_at(ep)
            {
                eprintln!("warning: skipping codex resume option: {err}");
            }
        }
        #[cfg(windows)]
        let desktop = if app == "codex" && pref.allow_desktop_wake {
            pref.desktop_executable
                .as_deref()
                .and_then(|p| crate::adapters::validate_codex_bin(p).ok())
                .and_then(|p| p.canonicalize().ok())
        } else {
            None
        };
        enabled.insert(app.clone());
        adapters.push(DynamicAdapter {
            app,
            adapter,
            bin: pref.executable,
            hint: hint.clone(),
            #[cfg(windows)]
            desktop,
        });
    }
    db.set_enabled_adapters(enabled);
    adapters
}

#[cfg(not(feature = "zenoh"))]
pub(super) fn prepare_cluster(
    _dir: &Path,
    _reply_language: Option<&un_agent_link::language::ReplyLanguage>,
    _db: &mut Database,
) -> Vec<DynamicAdapter> {
    Vec::new()
}

pub(super) fn channel(db: &mut Database, who: String, op: auth::Channel) -> Response {
    let data = match op {
        auth::Channel::Probe {} => {
            db.set_channel_session(&who, true);
            json!(true)
        }
        auth::Channel::Unread {} => db.unread_notices(&who).map_err(message)?,
        auth::Channel::Claim {} => {
            db.set_channel_session(&who, true);
            json!(db.claim_for(&who).map_err(message)?)
        }
        auth::Channel::Confirm { request_id, kind } => {
            let notice = Notice {
                request_id,
                kind,
                recipient: who,
            };
            json!(db.mark_queued(&notice).map_err(message)?)
        }
    };
    Ok((data, Duration::ZERO))
}

async fn with_store<T: Send + 'static>(
    db: &Shared,
    op: impl FnOnce(&mut Database) -> Result<T, un_agent_link::sqlite::StoreError> + Send + 'static,
) -> Result<T, String> {
    let db = db.clone();
    tokio::task::spawn_blocking(move || {
        let mut store = db.lock().map_err(|_| "storage error")?;
        op(&mut store).map_err(message)
    })
    .await
    .map_err(|_| "notification task failed")?
    .map_err(String::from)
}

impl Worker {
    async fn run(self, db: Shared) -> Result<(), String> {
        #[cfg(windows)]
        let mut wake: Option<(tokio::time::Instant, Vec<Notice>)> = None;
        let mut delay = Duration::from_millis(300);
        let mut candidate = None;
        loop {
            tokio::time::sleep(delay).await;
            #[cfg(windows)]
            if wake
                .as_ref()
                .is_some_and(|(due, _)| *due <= tokio::time::Instant::now())
            {
                let (_, notice) = wake.take().unwrap();
                if let (Some(gui), Native::Codex(home, _)) = (&self.desktop, &self.adapter)
                    && crate::adapters::wake::attempt(&db, home, gui, self.target, &notice, false)
                        .await
                        == crate::adapters::wake::Decision::WaitForIdle
                {
                    wake = Some((
                        tokio::time::Instant::now() + Duration::from_secs(60),
                        notice,
                    ));
                }
            }
            let recipient = self.recipient.clone();
            let mut previous = candidate.take();
            if self
                .adapter
                .hold_reply(self.target, previous.as_ref())
                .await
            {
                previous = None;
            }
            let (next, reserved) = with_store(&db, move |store| {
                if recipient.starts_with('~') {
                    store.expire();
                    let Some(active) = store
                        .local_sessions()
                        .iter()
                        .find(|name| name.starts_with(&recipient))
                        .cloned()
                    else {
                        return Ok((Vec::new(), false));
                    };
                    store.claim_native_batch(&active, previous.as_ref())
                } else {
                    store.claim_native_batch(&recipient, previous.as_ref())
                }
            })
            .await?;
            let Some(n) = next.first() else {
                delay = Duration::from_millis(300);
                continue;
            };
            if !reserved {
                candidate = Some(n.clone());
                // MCP long polls recheck at most one second apart.
                delay = delay.max(Duration::from_millis(1500));
                continue;
            }
            // The reservation survives a killed daemon. Never hold the shared
            // connection while waiting for an external process.
            let result = self
                .adapter
                .submit(&self.bin, self.target, &next, &self.hint, Some(&db))
                .await;
            #[cfg(windows)]
            let ticket = self.desktop.as_ref().map(|_| next.clone());
            let app_name = match self.adapter {
                Native::Codex(..) => "codex",
                Native::AgentProfile(..) | Native::Antigravity(..) => "antigravity",
            };
            let outcome = with_store(&db, move |store| {
                let outcome = store.complete_batch(&next, result)?;
                match outcome {
                    Dispatch::Queued => store.clear_adapter_issue(app_name),
                    Dispatch::Deferred => store.record_adapter_issue(
                        app_name,
                        "deferred",
                        "notification deferred; target app endpoint unavailable or busy",
                    ),
                    Dispatch::Uncertain => store.record_adapter_issue(
                        app_name,
                        "uncertain",
                        "notification delivery uncertain; inspect recipient or run recover",
                    ),
                    Dispatch::AlreadyFetched | Dispatch::Idle => {}
                }
                Ok(outcome)
            })
            .await?;
            #[cfg(windows)]
            if outcome == Dispatch::Queued && wake.is_none() {
                wake = ticket.map(|notice| {
                    (
                        tokio::time::Instant::now() + Duration::from_secs(125),
                        notice,
                    )
                });
            }
            delay = match outcome {
                Dispatch::Deferred => (delay * 2).min(Duration::from_secs(30)),
                _ => Duration::from_millis(300),
            };
        }
    }
}

async fn run_dynamic(adapters: Vec<DynamicAdapter>, db: Shared) -> Result<(), String> {
    use std::collections::BTreeMap;
    let map: BTreeMap<String, DynamicAdapter> =
        adapters.into_iter().map(|a| (a.app.clone(), a)).collect();
    if map.is_empty() {
        return std::future::pending().await;
    }
    let mut previous: BTreeMap<String, Notice> = BTreeMap::new();
    let mut next_due: BTreeMap<String, tokio::time::Instant> = BTreeMap::new();
    #[cfg(windows)]
    let mut wakes: BTreeMap<
        String,
        (
            tokio::time::Instant,
            Vec<Notice>,
            PathBuf,
            PathBuf,
            uuid::Uuid,
        ),
    > = BTreeMap::new();
    loop {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let now = tokio::time::Instant::now();
        #[cfg(windows)]
        {
            let due_keys: Vec<String> = wakes
                .iter()
                .filter_map(|(k, (due, _, _, _, _))| (*due <= now).then_some(k.clone()))
                .collect();
            for k in due_keys {
                if let Some((_, notice, home, gui, target)) = wakes.remove(&k)
                    && crate::adapters::wake::attempt(&db, &home, &gui, target, &notice, true).await
                        == crate::adapters::wake::Decision::WaitForIdle
                {
                    wakes.insert(
                        k,
                        (
                            tokio::time::Instant::now() + Duration::from_secs(60),
                            notice,
                            home,
                            gui,
                            target,
                        ),
                    );
                }
            }
        }
        let targets = with_store(&db, |store| store.native_targets()).await?;
        let active_set: BTreeSet<String> = targets.iter().map(|(s, _, _)| s.clone()).collect();
        previous.retain(|k, _| active_set.contains(k));
        next_due.retain(|k, _| active_set.contains(k));
        // Sleeping seats disappear from native_targets once the notice is queued.
        // Revalidate the binding at wake time independently of pending submissions.

        for (session, app, tid) in targets {
            let Some(adapter) = map.get(&app) else {
                continue;
            };
            let Ok(target_uuid) = uuid::Uuid::parse_str(&tid) else {
                continue;
            };
            if next_due.get(&session).is_some_and(|due| *due > now) {
                continue;
            }
            let mut prev = previous.remove(&session);
            if adapter.adapter.hold_reply(target_uuid, prev.as_ref()).await {
                prev = None;
            }
            let sess_clone = session.clone();
            let (next, reserved) = with_store(&db, move |store| {
                store.claim_native_batch(&sess_clone, prev.as_ref())
            })
            .await?;
            let Some(notice) = next.first() else {
                next_due.insert(session, now + Duration::from_millis(300));
                continue;
            };
            if !reserved {
                previous.insert(session.clone(), notice.clone());
                next_due.insert(session, now + Duration::from_millis(1500));
                continue;
            }
            let result = adapter
                .adapter
                .submit(&adapter.bin, target_uuid, &next, &adapter.hint, Some(&db))
                .await;
            #[cfg(windows)]
            let wake_info = match (&adapter.desktop, &adapter.adapter) {
                (Some(gui), Native::Codex(home, _)) => {
                    Some((home.clone(), gui.clone(), next.clone()))
                }
                _ => None,
            };
            let app_name = app.clone();
            let outcome = with_store(&db, move |store| {
                let outcome = store.complete_batch(&next, result)?;
                match outcome {
                    Dispatch::Queued => store.clear_adapter_issue(&app_name),
                    Dispatch::Deferred => store.record_adapter_issue(
                        &app_name,
                        "deferred",
                        "notification deferred; target app endpoint unavailable or busy",
                    ),
                    Dispatch::Uncertain => store.record_adapter_issue(
                        &app_name,
                        "uncertain",
                        "notification delivery uncertain; inspect recipient app or inbox",
                    ),
                    Dispatch::AlreadyFetched | Dispatch::Idle => {}
                }
                Ok(outcome)
            })
            .await?;
            #[cfg(windows)]
            if outcome == Dispatch::Queued
                && !wakes.contains_key(&session)
                && let Some((home, gui, wn)) = wake_info
            {
                wakes.insert(
                    session.clone(),
                    (
                        tokio::time::Instant::now() + Duration::from_secs(125),
                        wn,
                        home,
                        gui,
                        target_uuid,
                    ),
                );
            }
            let backoff = match outcome {
                Dispatch::Deferred => Duration::from_secs(2),
                _ => Duration::from_millis(300),
            };
            next_due.insert(session, tokio::time::Instant::now() + backoff);
        }
    }
}

pub(super) async fn run(
    workers: Vec<Worker>,
    dynamic_adapters: Vec<DynamicAdapter>,
    db: Shared,
) -> Result<(), String> {
    let mut tasks = tokio::task::JoinSet::new();
    for worker in workers {
        tasks.spawn(worker.run(db.clone()));
    }
    if !dynamic_adapters.is_empty() {
        tasks.spawn(run_dynamic(dynamic_adapters, db));
    }
    match tasks.join_next().await {
        None => std::future::pending().await,
        Some(Ok(result)) => result,
        Some(Err(_)) => Err("notification worker failed".into()),
    }
}
