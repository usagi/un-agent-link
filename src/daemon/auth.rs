//! IPC proof of session key possession. The daemon trusts only its own registry.
use crate::Config;
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{self, Ed25519KeyPair, KeyPair},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
const DOMAIN: &[u8] = b"UN-AgentLink/IPC/1\0";
pub type Challenge = [u8; 32];
type Public = [u8; 32];

fn key_path(config: &Path) -> PathBuf {
    let mut file = config.as_os_str().to_os_string();
    file.push(".session.key");
    file.into()
}

pub fn generate(path: &Path, config: &Config) -> Result<(), String> {
    println!("{}", create_key(path, config)?);
    Ok(())
}
pub fn create_key(path: &Path, config: &Config) -> Result<serde_json::Value, String> {
    if !config.ipc {
        return Err("session keys require IPC".into());
    }
    let secret = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "key generation failed")?;
    let pair = Ed25519KeyPair::from_pkcs8(secret.as_ref()).map_err(|_| "invalid session key")?;
    let bytes = secret.as_ref();
    #[cfg(windows)]
    let bytes = &super::windows::protect(&format!("session/{}", config.actor), bytes)?;
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .create_new(true)
        .write(true)
        .open(key_path(path))
        .map_err(|_| "cannot create session key (already exists or not writable)")?;
    file.write_all(bytes)
        .map_err(|_| "cannot write session key")?;
    Ok(serde_json::json!({(config.actor.clone()):pair.public_key().as_ref()}))
}

pub fn load(path: &Path, _actor: &str) -> Result<Ed25519KeyPair, String> {
    let file = key_path(path);
    let meta = fs::symlink_metadata(&file).map_err(|_| "session key missing")?;
    #[cfg(unix)]
    if meta.permissions().mode() & 0o077 != 0 {
        return Err("session key must be a private regular file".into());
    }
    if !meta.is_file() || meta.len() > 65536 {
        return Err("session key must be a private regular file".into());
    }
    let bytes = zeroize::Zeroizing::new(fs::read(file).map_err(|_| "cannot read session key")?);
    #[cfg(windows)]
    let bytes = super::windows::unprotect(&format!("session/{_actor}"), &bytes)?;
    Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| "invalid session key".into())
}

pub fn challenge() -> std::io::Result<Challenge> {
    let mut nonce = [0; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| std::io::Error::other("random source unavailable"))?;
    Ok(nonce)
}

pub fn signed(nonce: &Challenge, data: &[u8]) -> Vec<u8> {
    [DOMAIN, nonce, data].concat()
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Control {
    Register {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_banner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_tags: Option<un_agent_link::session_tags::SessionTags>,
        public: Public,
        #[serde(default)]
        scope_key: Option<String>,
        #[serde(default)]
        preferred_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume_scope: Option<String>,
        #[serde(default)]
        thread_id: Option<String>,
    },
    ClaudeMonitor {
        thread_id: String,
        confirm: Option<un_agent_link::sqlite::Notice>,
    },
    Renew,
    Leave,
    SetTarget {
        target: Option<String>,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Channel {
    #[serde(rename = "channel_probe")]
    Probe {},
    #[serde(rename = "channel_unread")]
    Unread {},
    #[serde(rename = "channel_claim")]
    Claim {},
    #[serde(rename = "channel_confirm")]
    Confirm { request_id: String, kind: String },
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
pub enum Operation {
    Job(Job),
    WorkAdmin(WorkAdmin),
    Admin(un_agent_link::sqlite::control::Operator),
    Mail(crate::Call),
    Manage(Control),
    Channel(Channel),
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub job: serde_json::Value,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkAdmin {
    pub work_admin: serde_json::Value,
}

const MAX_SAVED_DYNAMIC: usize = 64;

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SavedSessionsFile {
    fixed: BTreeMap<String, SavedFixed>,
    dynamic: Vec<SavedDynamic>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedFixed {
    banner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thread_id: Option<String>,
    #[serde(default)]
    updated_at: i64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedDynamic {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reservation_scope: Option<String>,
    base_actor: String,
    session_id: String,
    banner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope_key: Option<String>,
    #[serde(default)]
    updated_at: i64,
}

impl SavedDynamic {
    fn stable_scope(&self) -> String {
        self.reservation_scope
            .clone()
            .or_else(|| self.thread_id.as_ref().map(|t| format!("tid:{t}")))
            .or_else(|| self.scope_key.clone())
            .unwrap_or_default()
    }
}

#[derive(Clone)]
struct LiveMeta {
    role_key: std::sync::Arc<Ed25519KeyPair>,
    incarnation: String,
    reservation_scope: String,
    base_actor: String,
    scope_key: Option<String>,
    thread_id: Option<String>,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn saved_id(saved: Option<&SavedSessionsFile>, actor: &str, id: &str) -> bool {
    saved.is_some_and(|data| {
        data.dynamic
            .iter()
            .any(|entry| entry.base_actor == actor && entry.session_id == id)
    })
}

fn fresh_id(saved: Option<&SavedSessionsFile>, actor: &str, random: Challenge) -> Option<String> {
    let bits = u32::from_be_bytes(random[..4].try_into().unwrap());
    let id = format!("{bits:08x}");
    (!saved_id(saved, actor, &id)).then_some(id)
}
#[test]
fn random_candidates_skip_unrestored_saved_addresses() {
    let data: SavedSessionsFile = serde_json::from_str(
        r#"{"dynamic":[{"base_actor":"oak-codex","session_id":"1234abcd","banner":"waiting"}]}"#,
    )
    .unwrap();
    assert!(saved_id(Some(&data), "oak-codex", "1234abcd"));
    assert!(!saved_id(Some(&data), "oak-claude", "1234abcd"));
    let mut r = challenge().unwrap();
    r[..4].copy_from_slice(&0x1234abcdu32.to_be_bytes());
    assert!(fresh_id(Some(&data), "oak-codex", r).is_none());
    assert_eq!(
        fresh_id(Some(&data), "oak-claude", r).as_deref(),
        Some("1234abcd")
    );
}

fn valid_short_id(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn normalize_thread_id(raw: Option<&str>) -> Option<String> {
    let parsed = uuid::Uuid::parse_str(raw?.trim()).ok()?;
    (!parsed.is_nil()).then(|| parsed.to_string())
}

impl SavedSessionsFile {
    fn valid(&self) -> bool {
        use un_agent_link::sqlite::directory::valid_role;
        let valid = |banner: &str, tid: Option<&str>| {
            valid_role(banner) && normalize_thread_id(tid).as_deref() == tid
        };
        let mut seen = BTreeSet::new();
        self.dynamic.len() <= MAX_SAVED_DYNAMIC
            && self
                .fixed
                .iter()
                .all(|(a, e)| !a.is_empty() && valid(&e.banner, e.thread_id.as_deref()))
            && self.dynamic.iter().all(|e| {
                !e.base_actor.is_empty()
                    && valid_short_id(&e.session_id)
                    && seen.insert((&e.base_actor, &e.session_id))
                    && valid(&e.banner, e.thread_id.as_deref())
            })
    }
}

#[test]
fn reject_corrupt_session_identity() {
    let entry = serde_json::json!({"session_id":"aabbccdd","base_actor":"a","banner":"x"});
    for value in [
        serde_json::json!([entry, entry]),
        serde_json::json!([{"session_id":"invalid","base_actor":"a","banner":"x"}]),
        serde_json::json!([{"session_id":"aabbccdd","base_actor":"a","banner":"x","thread_id":"oops"}]),
    ] {
        assert!(
            !serde_json::from_value::<SavedSessionsFile>(serde_json::json!({"dynamic":value}))
                .unwrap()
                .valid()
        );
    }
}

fn load_saved_sessions(path: &Path) -> Result<SavedSessionsFile, &'static str> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {
            let bytes = fs::read(path).map_err(|_| "cannot read saved session metadata")?;
            serde_json::from_slice::<SavedSessionsFile>(&bytes)
                .ok()
                .filter(SavedSessionsFile::valid)
                .ok_or("invalid saved session metadata")
        }
        Ok(_) => Err("invalid saved session file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(_) => Err("cannot read saved session metadata"),
    }
}

#[cfg(feature = "zenoh")]
pub(crate) fn validate_saved(dir: &Path) -> Result<Vec<(String, String, String)>, &'static str> {
    Ok(load_saved_sessions(&dir.join("saved-sessions.json"))?
        .dynamic
        .iter()
        .map(|e| (e.base_actor.clone(), e.session_id.clone(), e.stable_scope()))
        .collect())
}

fn save_sessions_file(path: &Path, data: &SavedSessionsFile) -> std::io::Result<()> {
    let parent = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    if !data.valid() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let bytes = serde_json::to_vec_pretty(data)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub struct Registry {
    pub channels: BTreeSet<String>,
    pub channel_apps: BTreeSet<String>,
    native_apps: BTreeSet<String>,
    operators: BTreeMap<String, Public>,
    fixed: BTreeMap<String, Public>,
    apps: BTreeMap<String, Public>,
    live: BTreeMap<String, Public>,
    live_meta: BTreeMap<String, LiveMeta>,
    saved: Option<(PathBuf, SavedSessionsFile)>,
    work_epoch: String,
}

fn read_registry(path: &Path) -> Result<BTreeMap<String, Public>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
                return Err("unsafe public key registry".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o022 != 0 {
                    return Err("writable public key registry".into());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => return Err("cannot inspect public key registry".into()),
    }
    match fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|_| "invalid public key registry".into())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(_) => Err("cannot read public key registry".into()),
    }
}

impl Registry {
    pub fn load(path: &Path, local: &BTreeSet<String>) -> Result<Self, String> {
        let fixed = read_registry(&path.with_file_name("authorized.json"))?;
        let apps = read_registry(&path.with_file_name("apps.json"))?;
        let operators = read_registry(&path.with_file_name("operators.json"))?;
        let keys = fixed
            .values()
            .chain(apps.values())
            .chain(operators.values())
            .collect::<BTreeSet<_>>();
        if (fixed.is_empty() && apps.is_empty())
            || operators.keys().any(|name| {
                !un_agent_link::sqlite::directory::valid_name(name)
                    || apps.contains_key(name)
                    || local.contains(name)
            })
            || fixed.keys().any(|s| !local.contains(s))
            || apps
                .keys()
                .any(|a| !un_agent_link::sqlite::directory::valid_name(a))
            || keys.len() != fixed.len() + apps.len() + operators.len()
        {
            return Err("authorize local sessions, apps and operators with distinct keys".into());
        }
        Ok(Self {
            channels: BTreeSet::new(),
            channel_apps: BTreeSet::new(),
            native_apps: BTreeSet::new(),
            operators,
            fixed,
            apps,
            live: BTreeMap::new(),
            live_meta: BTreeMap::new(),
            saved: None,
            work_epoch: String::new(),
        })
    }

    pub fn enable_saved_sessions(
        &mut self,
        dir: &Path,
        store: &mut crate::Database,
    ) -> Result<(), &'static str> {
        let path = dir.join("saved-sessions.json");
        let data = load_saved_sessions(&path)?;
        for (actor, entry) in &data.fixed {
            if store.local_sessions().contains(actor) {
                let _ = store.announce(actor, &entry.banner);
                if let Some(tid) = entry.thread_id.as_deref() {
                    let _ = store.set_local_target(actor, Some(tid));
                }
            }
        }
        self.work_epoch = un_agent_link_protocol::identity::to_lower_hex(
            &challenge().map_err(|_| "random source unavailable")?,
        );
        self.saved = Some((path, data));
        Ok(())
    }

    #[cfg(feature = "zenoh")]
    pub fn saved_reservations(&self) -> Vec<(String, String, String)> {
        self.saved
            .iter()
            .flat_map(|(_, data)| &data.dynamic)
            .map(|e| (e.base_actor.clone(), e.session_id.clone(), e.stable_scope()))
            .collect()
    }

    pub fn refresh_saved_fixed(&self, store: &mut crate::Database) {
        let Some((_, data)) = &self.saved else {
            return;
        };
        for (actor, entry) in &data.fixed {
            if store.local_sessions().contains(actor) {
                let _ = store.announce(actor, &entry.banner);
            }
        }
    }

    pub fn standby_admin(
        &self,
        store: &mut crate::Database,
        input: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        use serde_json::json;
        use un_agent_link_protocol::{crypto::sha256, identity::to_lower_hex};
        #[derive(serde::Deserialize)]
        #[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
        enum Request {
            #[serde(rename = "standby_plan")]
            Plan {
                addresses: Vec<String>,
                #[serde(default)]
                native_wake: bool,
            },
            #[serde(rename = "standby_apply")]
            Apply {
                addresses: Vec<String>,
                plan: String,
                #[serde(default)]
                native_wake: bool,
            },
            #[serde(rename = "standby_undo")]
            Undo { batch: String },
        }
        let (mut addresses, apply, native_wake) =
            match serde_json::from_value(input).map_err(|_| "invalid standby request")? {
                Request::Plan {
                    addresses,
                    native_wake,
                } => (addresses, None, native_wake),
                Request::Apply {
                    addresses,
                    plan,
                    native_wake,
                } => (addresses, Some(plan), native_wake),
                Request::Undo { batch } => {
                    let count = store
                        .standby_batch(&batch, &[], true)
                        .map_err(crate::message)?;
                    return Ok(json!({"undone":count,"batch":batch}));
                }
            };
        if addresses.is_empty() || addresses.len() > 64 {
            return Err("expected 1-64 addresses".into());
        }
        addresses.sort();
        addresses.dedup();
        let node = store.node_name();
        let mut rows = Vec::new();
        let mut entries = Vec::new();
        let mut bindings = Vec::new();
        let saved = &self
            .saved
            .as_ref()
            .ok_or("missing session history")?
            .1
            .dynamic;
        let address = |s: &SavedDynamic| {
            let app = s
                .base_actor
                .strip_prefix(&format!("{node}-"))
                .unwrap_or(&s.base_actor);
            format!("~{node}/{app}/{}", s.session_id)
        };
        for a in &addresses {
            let mut state = "unverified";
            let mut banner = None;
            let mut wake = false;
            let (revision, batch) = store.standby_revision(a).map_err(crate::message)?;
            let mut matches = saved.iter().filter(|s| address(s) == *a);
            if let Some(s) = matches.next()
                && let Some(tid) = s.thread_id.as_deref()
            {
                let scope = format!("tid:{tid}");
                bindings.push(json!([a, revision, s]));
                if matches.next().is_some()
                    || saved.iter().any(|e| {
                        e.base_actor == s.base_actor
                            && e.session_id != s.session_id
                            && e.thread_id.as_deref() == Some(tid)
                            && (e.updated_at >= s.updated_at
                                || addresses.contains(&address(e))
                                || store.on_standby(&address(e))
                                || self.live.contains_key(&address(e))
                                || store
                                    .standby_revision(&address(e))
                                    .ok()
                                    .is_none_or(|(_, b)| b == "withdrawn"))
                    })
                {
                    state = "conflict";
                } else if s.stable_scope() == scope
                    && s.updated_at > 0
                    && !s.banner.trim().is_empty()
                    && store
                        .owns_ipc_reservation(a, &scope)
                        .map_err(crate::message)?
                {
                    banner = Some(&s.banner);
                    if store.on_standby(a) {
                        state = "registered";
                    } else if batch == "withdrawn" {
                        state = "withdrawn";
                    } else if self.live_meta.get(a).is_some_and(|m| {
                        m.reservation_scope != scope || m.thread_id.as_deref() != Some(tid)
                    }) {
                        state = "conflict";
                    } else {
                        state = "ready";
                        wake = native_wake
                            && un_agent_link::sqlite::directory::parse_session(a).is_some_and(
                                |(_, app, _)| {
                                    matches!(app, "codex" | "antigravity")
                                        && store.enabled_adapters().iter().any(|x| x == app)
                                },
                            );
                        entries.push((
                            a.clone(),
                            s.banner.clone(),
                            s.updated_at as u64,
                            wake.then(|| tid.to_string()),
                        ));
                    }
                }
            }
            rows.push(json!({"address":a,"state":state,"banner":banner,"enable_native_wake":wake}));
        }
        let plan = to_lower_hex(&sha256(
            json!(["standby.v1", self.work_epoch, native_wake, bindings, rows])
                .to_string()
                .as_bytes(),
        ));
        if let Some(confirm) = apply {
            if confirm != plan || entries.is_empty() {
                return Err("stale or empty standby plan; inspect again".into());
            }
            let count = store
                .standby_batch(&plan, &entries, false)
                .map_err(crate::message)?;
            return Ok(json!({"batch":plan,"registered":count}));
        }
        Ok(json!({"plan":plan,"addresses":addresses,"rows":rows,"ready":entries.len()}))
    }
    pub fn standby(
        &self,
        store: &mut crate::Database,
        who: &str,
        enabled: bool,
    ) -> Result<serde_json::Value, String> {
        let banner = if enabled {
            let meta = self.live_meta.get(who).ok_or("dynamic mailbox required")?;
            let tid = meta
                .thread_id
                .as_deref()
                .ok_or("conversation UUID required")?;
            let scope = format!("tid:{tid}");
            let id = who.rsplit('/').next().ok_or("invalid address")?;
            let entry = self
                .saved
                .iter()
                .flat_map(|(_, s)| &s.dynamic)
                .find(|e| {
                    e.base_actor == meta.base_actor
                        && e.session_id == id
                        && e.thread_id.as_deref() == Some(tid)
                })
                .ok_or("announce a banner with this UUID first")?;
            if self.saved.iter().flat_map(|(_, s)| &s.dynamic).any(|e| {
                e.base_actor == meta.base_actor
                    && e.session_id != id
                    && e.thread_id.as_deref() == Some(tid)
                    && store.pinned_registration(&e.base_actor, &e.session_id)
            }) {
                return Err("conversation already registered on another address".into());
            }
            if meta.reservation_scope != scope
                || !store
                    .owns_ipc_reservation(who, &scope)
                    .map_err(crate::message)?
            {
                return Err("UUID-bound v2 reservation required".into());
            }
            Some(entry.banner.as_str())
        } else {
            None
        };
        store.set_standby(who, banner).map_err(crate::message)?;
        Ok(serde_json::json!({"address":who,"standby":enabled}))
    }

    pub fn record_announce(
        &mut self,
        who: &str,
        banner: &str,
        current_thread_id: Option<&str>,
        pinned: impl Fn(&str, &str) -> bool,
    ) -> Result<(), String> {
        let Some((path, current)) = self.saved.as_mut() else {
            return Ok(());
        };
        let mut data = current.clone();
        let now = now_unix();
        let tid = normalize_thread_id(current_thread_id);
        let changed = if let Some((_, _, sess_id)) =
            un_agent_link::sqlite::directory::parse_session(who)
        {
            if let Some(meta) = self.live_meta.get(who) {
                let base_actor = meta.base_actor.clone();
                let scope_key = meta.scope_key.clone();
                let eff_tid = tid.or_else(|| meta.thread_id.clone());
                let prev_len = data.dynamic.len();
                data.dynamic
                    .retain(|e| e.base_actor != base_actor || e.session_id != sess_id);
                if banner.is_empty() {
                    data.dynamic.len() != prev_len
                } else {
                    data.dynamic.push(SavedDynamic {
                        reservation_scope: Some(meta.reservation_scope.clone()),
                        base_actor,
                        session_id: sess_id.to_owned(),
                        banner: banner.to_owned(),
                        thread_id: eff_tid,
                        scope_key,
                        updated_at: now,
                    });
                    if data.dynamic.len() > MAX_SAVED_DYNAMIC {
                        data.dynamic
                            .sort_by_key(|e| (pinned(&e.base_actor, &e.session_id), e.updated_at));
                        let overflow = data.dynamic.len() - MAX_SAVED_DYNAMIC;
                        data.dynamic.drain(0..overflow);
                    }
                    true
                }
            } else {
                false
            }
        } else if self.fixed.contains_key(who) {
            if banner.is_empty() {
                data.fixed.remove(who).is_some()
            } else {
                data.fixed.insert(
                    who.to_owned(),
                    SavedFixed {
                        banner: banner.to_owned(),
                        thread_id: tid,
                        updated_at: now,
                    },
                );
                true
            }
        } else {
            false
        };
        if changed {
            save_sessions_file(path, &data)
                .map_err(|_| "cannot persist session metadata".to_owned())?;
            *current = data;
        }
        Ok(())
    }

    pub fn record_target(&mut self, who: &str, target: Option<&str>) -> Result<(), String> {
        self.persist_target(who, target)?;
        if let Some(meta) = self.live_meta.get_mut(who) {
            meta.thread_id = normalize_thread_id(target);
        }
        Ok(())
    }
    fn persist_target(&mut self, who: &str, target: Option<&str>) -> Result<(), String> {
        let tid = normalize_thread_id(target);

        let Some((path, current)) = self.saved.as_mut() else {
            return Ok(());
        };
        let mut data = current.clone();
        let mut changed = false;
        if let Some((_, _, sess_id)) = un_agent_link::sqlite::directory::parse_session(who) {
            if let Some(meta) = self.live_meta.get(who) {
                for entry in &mut data.dynamic {
                    if entry.base_actor == meta.base_actor
                        && entry.session_id == sess_id
                        && (entry.thread_id != tid || entry.reservation_scope.is_none())
                    {
                        entry.reservation_scope = Some(meta.reservation_scope.clone());
                        entry.thread_id = tid.clone();
                        entry.updated_at = now_unix();
                        changed = true;
                    }
                }
            }
        } else if let Some(entry) = data.fixed.get_mut(who)
            && entry.thread_id != tid
        {
            entry.thread_id = tid.clone();
            entry.updated_at = now_unix();
            changed = true;
        }
        if changed {
            save_sessions_file(path, &data)
                .map_err(|_| "cannot persist session metadata".to_owned())?;
            *current = data;
        }
        Ok(())
    }

    // Cluster sessions derive from the local fixed mailbox. Keep channel
    // access scoped to live Claude sessions, never the fixed mailbox itself.
    #[cfg(feature = "zenoh")]
    pub(super) fn enable_cluster_claude_channel(&mut self, node: &str) {
        if self.has_fixed(&format!("{node}-claude")) && !self.native_apps.contains("claude") {
            self.channel_apps.insert("claude".to_owned());
        }
    }

    pub fn enable_app_channel(&mut self, app: String) -> bool {
        self.apps.contains_key(&app)
            && !self.native_apps.contains(&app)
            && self.channel_apps.insert(app)
    }

    pub fn enable_native(&mut self, app: &str) -> bool {
        self.apps.contains_key(app)
            && !self.channel_apps.contains(app)
            && self.native_apps.insert(app.into())
    }

    pub fn has_fixed(&self, name: &str) -> bool {
        self.fixed.contains_key(name)
    }

    pub fn authorize(
        &mut self,
        store: &mut crate::Database,
        who: &str,
        op: &Operation,
        nonce: &Challenge,
        data: &[u8],
        sig: &[u8],
    ) -> Result<(), String> {
        store.expire();
        self.live.retain(|s, _| store.local_sessions().contains(s));
        self.live_meta
            .retain(|s, _| store.local_sessions().contains(s));
        let key = match op {
            Operation::Job(_) | Operation::Admin(_) | Operation::WorkAdmin(_) => {
                self.operators.get(who)
            }
            Operation::Manage(Control::Register { .. }) => {
                self.apps.get(who).or_else(|| self.fixed.get(who))
            }
            Operation::Manage(Control::ClaudeMonitor { .. }) => self
                .fixed
                .get(who)
                .filter(|_| who == format!("{}-claude", store.node_name())),
            Operation::Manage(_) => self.live.get(who),
            Operation::Channel(_) if self.channels.contains(who) => self.fixed.get(who),
            Operation::Channel(_) => self.live.get(who).filter(|_| {
                un_agent_link::sqlite::directory::parse_session(who).is_some_and(
                    |(node, app, _)| {
                        self.channel_apps.contains(app)
                            || self.channels.contains(&format!("{node}-{app}"))
                    },
                )
            }),
            Operation::Mail(_) => self.fixed.get(who).or_else(|| self.live.get(who)),
        }
        .ok_or("session authentication failed")?;
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(&signed(nonce, data), sig)
            .map_err(|_| "session authentication failed".into())
    }

    pub fn handoff(
        &self,
        who: &str,
        admin: bool,
        request: serde_json::Value,
    ) -> Result<(serde_json::Value, std::time::Duration), String> {
        if !admin
            && matches!(
                request["action"].as_str(),
                Some("role_identity" | "role_sign")
            )
        {
            let key = &self
                .live_meta
                .get(who)
                .ok_or("dynamic session required")?
                .role_key;
            return super::work::role::sign(who, key, request)
                .map(|v| (v, std::time::Duration::ZERO));
        }
        let path = self
            .saved
            .as_ref()
            .ok_or("handoff requires a local profile")?
            .0
            .with_file_name("work.sqlite3");
        let live = self
            .live_meta
            .iter()
            .filter(|(addr, _)| self.live.contains_key(*addr))
            .map(|(addr, m)| (addr.clone(), m.incarnation.clone()))
            .collect();
        super::work::handle(&path, &self.work_epoch, &live, who, admin, request)
            .map(|v| (v, std::time::Duration::ZERO))
    }

    pub fn manage(
        &mut self,
        store: &mut crate::Database,
        who: &str,
        op: Control,
    ) -> Result<serde_json::Value, String> {
        use serde_json::json;
        match op {
            Control::ClaudeMonitor { thread_id, confirm } => {
                if self.channel_apps.contains("claude") || self.channels.contains(who) {
                    return Err("Claude channel already configured".into());
                }
                let tid = normalize_thread_id(Some(&thread_id)).ok_or("invalid monitor session")?;
                let mut targets = self.live_meta.iter().filter(|(addr, meta)| {
                    meta.base_actor == who && store.local_target(addr) == Some(&tid)
                });
                let Some((addr, _)) = targets.next() else {
                    return Ok(json!(false));
                };
                if targets.next().is_some() {
                    return Ok(json!(false));
                }
                if let Some(n) = confirm {
                    if n.recipient != *addr || !store.confirm_monitor(&n).map_err(crate::message)? {
                        return Err("monitor confirmation uncertain".into());
                    }
                    return Ok(json!(true));
                }
                store.refresh_monitor(addr);
                Ok(json!(store.claim_for(addr).map_err(crate::message)?))
            }
            Control::Register {
                initial_banner,
                initial_tags,
                public,
                scope_key,
                preferred_id,
                resume_scope,
                thread_id,
            } => {
                let role_key = std::sync::Arc::new(
                    Ed25519KeyPair::from_seed_unchecked(
                        &challenge().map_err(|_| "random unavailable")?,
                    )
                    .map_err(|_| "invalid role key")?,
                );
                let incarnation = un_agent_link_protocol::identity::to_lower_hex(
                    &challenge().map_err(|_| "random source unavailable")?,
                );
                if self.native_apps.contains(who)
                    && self.live.keys().any(|s| s.split('/').nth(1) == Some(who))
                {
                    return Err("native notification profile already active".into());
                }
                if self
                    .fixed
                    .values()
                    .chain(self.apps.values())
                    .chain(self.operators.values())
                    .chain(self.live.values())
                    .any(|p| *p == public)
                {
                    return Err("duplicate public key".into());
                }
                let req_tid = normalize_thread_id(thread_id.as_deref());
                let (address, saved_match) = if self.apps.contains_key(who) {
                    let random = challenge().map_err(|_| "random source unavailable")?;
                    let id = u128::from_be_bytes(random[..16].try_into().unwrap());
                    (format!("~{}/{who}/{id:032x}", store.node_name()), None)
                } else if self.fixed.contains_key(who) {
                    let node = store.node_name();
                    let prefix = format!("{node}-");
                    let app = who.strip_prefix(&prefix).unwrap_or(who);
                    if !un_agent_link::sqlite::directory::valid_name(app) {
                        return Err("invalid agent name".into());
                    }
                    let is_free = |id: &str| {
                        let cand = format!("~{node}/{app}/{id}");
                        !store.local_sessions().contains(&cand) && !self.live.contains_key(&cand)
                    };
                    let matched = self.saved.as_ref().and_then(|(_, data)| {
                        let candidates = || data.dynamic.iter().filter(|e| e.base_actor == who);
                        if let (Some(pid), Some(tid)) =
                            (preferred_id.as_deref(), req_tid.as_deref())
                            && let Some(entry) = candidates().find(|e| {
                                e.session_id == pid && e.thread_id.as_deref() == Some(tid)
                            })
                        {
                            return Some(entry.clone());
                        }
                        if let Some(tid) = req_tid.as_deref()
                            && let Some(hit) = candidates()
                                .filter(|e| e.thread_id.as_deref() == Some(tid))
                                .max_by_key(|e| {
                                    (
                                        store.pinned_registration(&e.base_actor, &e.session_id),
                                        e.updated_at,
                                    )
                                })
                        {
                            return Some(hit.clone());
                        }
                        if let Some(pid) = preferred_id.as_deref()
                            && let Some(hit) = candidates().find(|e| {
                                e.session_id == pid
                                    && scope_key.is_some()
                                    && e.scope_key == scope_key
                                    && is_free(pid)
                                    && (req_tid.is_none() || e.thread_id.is_none())
                            })
                        {
                            return Some(hit.clone());
                        }
                        if let Some(sk) = scope_key.as_deref() {
                            let mut same_scope = candidates().filter(|e| {
                                e.scope_key.as_deref() == Some(sk)
                                    && (req_tid.is_none() || e.thread_id.is_none())
                            });
                            if let Some(hit) = same_scope.next()
                                && same_scope.next().is_none()
                                && is_free(&hit.session_id)
                            {
                                return Some(hit.clone());
                            }
                        }
                        None
                    });
                    // A second connection for the same UUID owns a separate mailbox.
                    // Its verified reservation wins over an older saved banner.
                    let scope = req_tid
                        .as_ref()
                        .map(|t| format!("tid:{t}"))
                        .or_else(|| scope_key.clone())
                        .unwrap_or_default();
                    let resume = preferred_id
                        .as_deref()
                        .filter(|id| valid_short_id(id) && is_free(id));
                    let chosen = if let Some(previous) = resume_scope.as_deref()
                        && store.uses_v2()
                    {
                        let id = resume.ok_or("previous session unavailable")?;
                        if !store
                            .owns_ipc_reservation(&format!("~{node}/{app}/{id}"), previous)
                            .map_err(crate::message)?
                        {
                            return Err("previous reservation unavailable".into());
                        }
                        Some(id.to_owned())
                    } else if let Some(id) = resume
                        && store
                            .owns_ipc_reservation(&format!("~{node}/{app}/{id}"), &scope)
                            .map_err(crate::message)?
                    {
                        Some(id.to_owned())
                    } else if let Some(ref m) = matched
                        && is_free(&m.session_id)
                    {
                        Some(m.session_id.clone())
                    } else if let Some(pid) = preferred_id.as_deref()
                        && valid_short_id(pid)
                        && !saved_id(self.saved.as_ref().map(|s| &s.1), who, pid)
                        && is_free(pid)
                    {
                        Some(pid.to_owned())
                    } else {
                        let mut gen_id = None;
                        for _ in 0..16 {
                            let random = challenge().map_err(|_| "random source unavailable")?;
                            if let Some(short) =
                                fresh_id(self.saved.as_ref().map(|s| &s.1), who, random)
                                && is_free(&short)
                            {
                                gen_id = Some(short);
                                break;
                            }
                        }
                        gen_id
                    }
                    .ok_or("cannot allocate unique session id")?;
                    (format!("~{node}/{app}/{chosen}"), matched)
                } else {
                    return Err("session authentication failed".into());
                };
                let saved_match = saved_match.filter(|entry| {
                    address.rsplit('/').next() == Some(entry.session_id.as_str())
                        || (req_tid.is_some() && entry.thread_id == req_tid)
                });
                // Derive the first binding solely from persisted metadata. Even a
                // crash between the JSON write and digest upgrade yields the same scope.
                if let Some(m) = saved_match.as_ref()
                    && m.reservation_scope.is_none()
                    && let Some((path, data)) = self.saved.as_mut()
                    && let Some(entry) = data
                        .dynamic
                        .iter_mut()
                        .find(|e| e.base_actor == m.base_actor && e.session_id == m.session_id)
                {
                    entry.reservation_scope = Some(m.stable_scope());
                    if save_sessions_file(path, data).is_err() {
                        if let Some(entry) = data
                            .dynamic
                            .iter_mut()
                            .find(|e| e.base_actor == m.base_actor && e.session_id == m.session_id)
                        {
                            entry.reservation_scope = None;
                        }
                        return Err("cannot persist session reservation".into());
                    }
                }
                // Overlapping clients for the same thread inherit the banner,
                // but only the original address may upgrade its legacy reservation.
                let restoring = saved_match
                    .as_ref()
                    .filter(|m| address.rsplit('/').next() == Some(m.session_id.as_str()));
                let scope = resume_scope
                    .clone()
                    .or_else(|| restoring.map(SavedDynamic::stable_scope))
                    .or_else(|| {
                        req_tid
                            .as_ref()
                            .map(|t| format!("tid:{t}"))
                            .or_else(|| scope_key.clone())
                    })
                    .unwrap_or_default();
                let mut address = address;
                if store.on_standby(&address)
                    && (req_tid.as_ref().map(|t| format!("tid:{t}")).as_ref() != Some(&scope)
                        || restoring.is_some_and(|s| s.thread_id != req_tid))
                {
                    return Err("standby identity mismatch".into());
                }
                let mut registration = store.register_scoped(&address, &scope, restoring.is_some());
                if store.uses_v2()
                    && resume_scope.is_none()
                    && restoring.is_none()
                    && self.fixed.contains_key(who)
                {
                    for _ in 0..16 {
                        if !matches!(
                            registration,
                            Err(un_agent_link::sqlite::StoreError::Conflict)
                        ) {
                            break;
                        }
                        let (prefix, _) = address.rsplit_once('/').ok_or("invalid session")?;
                        let random = challenge().map_err(|_| "random source unavailable")?;
                        let Some(id) = fresh_id(self.saved.as_ref().map(|s| &s.1), who, random)
                        else {
                            continue;
                        };
                        address = format!("{prefix}/{id}");
                        if self.live.contains_key(&address) {
                            continue;
                        }
                        registration = store.register_scoped(&address, &scope, false);
                    }
                }
                let expires = registration.map_err(crate::message)?;
                self.live.insert(address.clone(), public);
                let effective_thread = saved_match
                    .as_ref()
                    .and_then(|m| m.thread_id.clone())
                    .or_else(|| req_tid.clone());
                self.live_meta.insert(
                    address.clone(),
                    LiveMeta {
                        role_key,
                        incarnation,
                        reservation_scope: scope.clone(),
                        base_actor: who.to_owned(),
                        scope_key: scope_key.clone(),
                        thread_id: effective_thread.clone(),
                    },
                );
                let restored_banner = initial_banner
                    .clone()
                    .or_else(|| saved_match.as_ref().map(|m| m.banner.clone()))
                    .filter(|s| !s.is_empty());
                let commit = (|| -> Result<(), String> {
                    if let Some(ref tid) = effective_thread {
                        store
                            .set_local_target(&address, Some(tid))
                            .map_err(crate::message)?;
                    }
                    if let Some(b) = restored_banner.as_deref() {
                        store.announce(&address, b).map_err(crate::message)?;
                    }
                    if let Some(tags) = initial_tags.as_ref() {
                        store
                            .set_session_tags(&address, tags)
                            .map_err(crate::message)?;
                    }
                    if let Some(b) = initial_banner.as_deref() {
                        self.record_announce(
                            &address,
                            b,
                            effective_thread.as_deref(),
                            |base, id| store.pinned_registration(base, id),
                        )?;
                    } else if let Some(ref m) = saved_match
                        && let Some(ref tid) = req_tid
                        && m.thread_id.as_deref() != Some(tid.as_str())
                    {
                        self.record_target(&address, Some(tid))?;
                    }
                    Ok(())
                })();
                if let Err(err) = commit {
                    self.live.remove(&address);
                    self.live_meta.remove(&address);
                    store.leave(&address).map_err(crate::message)?;
                    return Err(err);
                }
                if store.on_standby(&address)
                    && let Err(e) = store.refresh_ipc()
                {
                    self.live.remove(&address);
                    self.live_meta.remove(&address);
                    store.leave(&address).map_err(crate::message)?;
                    return Err(crate::message(e).into());
                }
                let delivery = store.delivery_label(&address);
                Ok(json!({
                    "address": address,
                    "resume_scope":store.uses_v2().then_some(scope),
                    "daemon_version": env!("CARGO_PKG_VERSION"),
                    "expires": expires,
                    "banner": restored_banner,
                    "thread_id": effective_thread,
                    "delivery": delivery,
                    "restored": restored_banner.is_some(),
                }))
            }
            Control::Renew => {
                let expires = store.renew(who).map_err(crate::message)?;
                store.touch_standby(who).map_err(crate::message)?;
                Ok(json!({"expires":expires}))
            }
            Control::Leave => {
                store.leave(who).map_err(crate::message)?;
                self.live.remove(who);
                self.live_meta.remove(who);
                Ok(json!({"removed":who}))
            }
            Control::SetTarget { target } => {
                let undo = store.checkpoint_session(who);
                let delivery = store
                    .set_local_target(who, target.as_deref())
                    .map_err(crate::message)?;
                if let Err(err) = self.record_target(who, store.local_target(who)) {
                    undo(store);
                    return Err(err);
                }
                Ok(json!({"self": who, "delivery": delivery}))
            }
        }
    }
}

#[cfg(test)]
mod channel_tests {
    use super::*;

    #[test]
    fn metadata_failure_does_not_change_registry() {
        let mut reg = Registry {
            channels: BTreeSet::new(),
            channel_apps: BTreeSet::new(),
            native_apps: BTreeSet::new(),
            operators: BTreeMap::new(),
            fixed: BTreeMap::new(),
            apps: BTreeMap::new(),
            live: BTreeMap::new(),
            live_meta: BTreeMap::new(),
            saved: None,
            work_epoch: String::new(),
        };

        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let path = tmp.path().join("sessions");
        reg.fixed.insert("oak".into(), [1; 32]);
        reg.saved = Some((path.clone(), SavedSessionsFile::default()));
        reg.record_announce("oak", "saved", None, |_, _| false)
            .unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(reg.record_announce("oak", "", None, |_, _| false).is_err());
        assert!(
            reg.record_target("oak", Some(&uuid::Uuid::from_u128(1).to_string()))
                .is_err()
        );
        let e = &reg.saved.as_ref().unwrap().1.fixed["oak"];
        assert_eq!(e.banner, "saved");
        assert!(e.thread_id.is_none());
    }
    #[test]
    fn channel_requires_explicit_route_and_own_fixed_signature() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let mut db = crate::Database::open(
            dir.path().join("mail"),
            ["trial-claude", "other"],
            crate::now,
        )
        .unwrap();
        let mut reg = Registry {
            channels: BTreeSet::new(),
            channel_apps: BTreeSet::new(),
            native_apps: BTreeSet::new(),
            operators: BTreeMap::new(),
            fixed: BTreeMap::new(),
            apps: BTreeMap::new(),
            live: BTreeMap::new(),
            live_meta: BTreeMap::new(),
            saved: None,
            work_epoch: String::new(),
        };
        let key = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let other = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        for (actor, k) in [("trial-claude", &key), ("other", &other)] {
            reg.fixed
                .insert(actor.into(), k.public_key().as_ref().try_into().unwrap());
        }
        for request in [
            Channel::Probe {},
            Channel::Unread {},
            Channel::Claim {},
            Channel::Confirm {
                request_id: "test".into(),
                kind: "reply".into(),
            },
        ] {
            for (enabled, actor, k, ok) in [
                (false, "trial-claude", &key, false),
                (true, "other", &other, false),
                (true, "trial-claude", &other, false),
                (true, "trial-claude", &key, true),
            ] {
                reg.channels.clear();
                if enabled {
                    reg.channels.insert("trial-claude".into());
                }
                let bytes = serde_json::to_vec(&request).unwrap();
                let op = serde_json::from_slice(&bytes).unwrap();
                let nonce = challenge().unwrap();
                let sig = k.sign(&signed(&nonce, &bytes));
                assert_eq!(
                    reg.authorize(&mut db, actor, &op, &nonce, &bytes, sig.as_ref())
                        .is_ok(),
                    ok
                );
            }
        }
    }
}
