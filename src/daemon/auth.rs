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
        public: Public,
        #[serde(default)]
        scope_key: Option<String>,
        #[serde(default)]
        preferred_id: Option<String>,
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
    Admin(un_agent_link::sqlite::control::Operator),
    Mail(crate::Call),
    Manage(Control),
    Channel(Channel),
}

const MAX_SAVED_DYNAMIC: usize = 64;

#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct SavedSessionsFile {
    fixed: BTreeMap<String, SavedFixed>,
    dynamic: Vec<SavedDynamic>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct SavedFixed {
    banner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thread_id: Option<String>,
    #[serde(default)]
    updated_at: i64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct SavedDynamic {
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

#[derive(Clone)]
struct LiveMeta {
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

fn valid_short_id(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn normalize_thread_id(raw: Option<&str>) -> Option<String> {
    let parsed = uuid::Uuid::parse_str(raw?.trim()).ok()?;
    (!parsed.is_nil()).then(|| parsed.to_string())
}

fn load_saved_sessions(path: &Path) -> SavedSessionsFile {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_sessions_file(path: &Path, data: &SavedSessionsFile) {
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(bytes) = serde_json::to_vec_pretty(data) else {
        return;
    };
    let Ok(mut tmp) = tempfile::NamedTempFile::new_in(parent) else {
        return;
    };
    #[cfg(unix)]
    let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
    if tmp.write_all(&bytes).is_ok() && tmp.as_file().sync_all().is_ok() {
        let _ = tmp.persist(path);
    }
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
        })
    }

    pub fn enable_saved_sessions(&mut self, dir: &Path, store: &mut crate::Database) {
        let path = dir.join("saved-sessions.json");
        let data = load_saved_sessions(&path);
        for (actor, entry) in &data.fixed {
            if store.local_sessions().contains(actor) {
                let _ = store.announce(actor, &entry.banner);
                if let Some(tid) = entry.thread_id.as_deref() {
                    let _ = store.set_local_target(actor, Some(tid));
                }
            }
        }
        self.saved = Some((path, data));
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

    pub fn record_announce(&mut self, who: &str, banner: &str, current_thread_id: Option<&str>) {
        let Some((path, data)) = self.saved.as_mut() else {
            return;
        };
        let now = now_unix();
        let tid = normalize_thread_id(current_thread_id);
        let changed =
            if let Some((_, _, sess_id)) = un_agent_link::sqlite::directory::parse_session(who) {
                if let Some(meta) = self.live_meta.get(who) {
                    let base_actor = meta.base_actor.clone();
                    let scope_key = meta.scope_key.clone();
                    let eff_tid = tid.or_else(|| meta.thread_id.clone());
                    let prev_len = data.dynamic.len();
                    data.dynamic.retain(|e| {
                        !(e.base_actor == base_actor
                            && (e.session_id == sess_id
                                || (eff_tid.is_some() && e.thread_id == eff_tid)))
                    });
                    if banner.is_empty() {
                        data.dynamic.len() != prev_len
                    } else {
                        data.dynamic.push(SavedDynamic {
                            base_actor,
                            session_id: sess_id.to_owned(),
                            banner: banner.to_owned(),
                            thread_id: eff_tid,
                            scope_key,
                            updated_at: now,
                        });
                        if data.dynamic.len() > MAX_SAVED_DYNAMIC {
                            data.dynamic.sort_by_key(|e| e.updated_at);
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
            save_sessions_file(path, data);
        }
    }

    pub fn record_target(&mut self, who: &str, target: Option<&str>) {
        let tid = normalize_thread_id(target);
        if let Some(meta) = self.live_meta.get_mut(who) {
            meta.thread_id = tid.clone();
        }
        let Some((path, data)) = self.saved.as_mut() else {
            return;
        };
        let mut changed = false;
        if let Some((_, _, sess_id)) = un_agent_link::sqlite::directory::parse_session(who) {
            if let Some(meta) = self.live_meta.get(who) {
                for entry in &mut data.dynamic {
                    if entry.base_actor == meta.base_actor
                        && entry.session_id == sess_id
                        && entry.thread_id != tid
                    {
                        entry.thread_id = tid.clone();
                        entry.updated_at = now_unix();
                        changed = true;
                    }
                }
            }
        } else if let Some(entry) = data.fixed.get_mut(who)
            && entry.thread_id != tid
        {
            entry.thread_id = tid;
            entry.updated_at = now_unix();
            changed = true;
        }
        if changed {
            save_sessions_file(path, data);
        }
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
            Operation::Admin(_) => self.operators.get(who),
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
                    if n.recipient != *addr || !store.mark_queued(&n).map_err(crate::message)? {
                        return Err("monitor confirmation uncertain".into());
                    }
                    return Ok(json!(true));
                }
                store.refresh_monitor(addr);
                Ok(json!(store.claim_for(addr).map_err(crate::message)?))
            }
            Control::Register {
                public,
                scope_key,
                preferred_id,
                thread_id,
            } => {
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
                        if let Some(tid) = req_tid.as_deref()
                            && let Some(hit) = candidates()
                                .filter(|e| e.thread_id.as_deref() == Some(tid))
                                .max_by_key(|e| e.updated_at)
                        {
                            return Some(hit.clone());
                        }
                        if let Some(pid) = preferred_id.as_deref()
                            && let Some(hit) = candidates().find(|e| {
                                e.session_id == pid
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
                    let chosen = if let Some(ref m) = matched
                        && is_free(&m.session_id)
                    {
                        Some(m.session_id.clone())
                    } else if let Some(pid) = preferred_id.as_deref()
                        && valid_short_id(pid)
                        && !self.saved.as_ref().is_some_and(|(_, data)| {
                            data.dynamic
                                .iter()
                                .any(|e| e.base_actor == who && e.session_id == pid)
                        })
                        && is_free(pid)
                    {
                        Some(pid.to_owned())
                    } else {
                        let mut gen_id = None;
                        for _ in 0..16 {
                            let random = challenge().map_err(|_| "random source unavailable")?;
                            let id = u32::from_be_bytes(random[..4].try_into().unwrap());
                            let short = format!("{id:08x}");
                            if is_free(&short) {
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
                let expires = store.register(&address).map_err(crate::message)?;
                self.live.insert(address.clone(), public);
                let effective_thread = saved_match
                    .as_ref()
                    .and_then(|m| m.thread_id.clone())
                    .or_else(|| req_tid.clone());
                self.live_meta.insert(
                    address.clone(),
                    LiveMeta {
                        base_actor: who.to_owned(),
                        scope_key: scope_key.clone(),
                        thread_id: effective_thread.clone(),
                    },
                );
                if let Some(ref tid) = effective_thread {
                    let _ = store.set_local_target(&address, Some(tid));
                }
                let restored_banner = saved_match.as_ref().map(|m| m.banner.clone());
                if let Some(ref b) = restored_banner {
                    let _ = store.announce(&address, b);
                }
                if let Some(ref m) = saved_match
                    && let Some(ref tid) = req_tid
                    && m.thread_id.as_deref() != Some(tid.as_str())
                {
                    self.record_target(&address, Some(tid));
                }
                let delivery = store.delivery_label(&address);
                Ok(json!({
                    "address": address,
                    "daemon_version": env!("CARGO_PKG_VERSION"),
                    "expires": expires,
                    "banner": restored_banner,
                    "thread_id": effective_thread,
                    "delivery": delivery,
                    "restored": restored_banner.is_some(),
                }))
            }
            Control::Renew => Ok(json!({"expires":store.renew(who).map_err(crate::message)?})),
            Control::Leave => {
                store.leave(who).map_err(crate::message)?;
                self.live.remove(who);
                self.live_meta.remove(who);
                Ok(json!({"removed":who}))
            }
            Control::SetTarget { target } => {
                let delivery = store
                    .set_local_target(who, target.as_deref())
                    .map_err(crate::message)?;
                self.record_target(who, store.local_target(who));
                Ok(json!({"self": who, "delivery": delivery}))
            }
        }
    }
}

#[cfg(test)]
mod channel_tests {
    use super::*;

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
