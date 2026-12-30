//! Volatile mailbox leases. A restart invalidates local registrations.
use super::{Result, Store, StoreError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const LEASE_SECONDS: i64 = 90;
pub const MAX_SESSIONS: usize = 256;
pub const MAX_ROLE_CHARS: usize = 120;

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub address: String,
    pub expires: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<String>,
}

fn valid_delivery(mode: &str) -> bool {
    matches!(mode, "auto" | "inbox_only")
}

pub fn valid_role(role: &str) -> bool {
    !role.trim().is_empty()
        && role.chars().count() <= MAX_ROLE_CHARS
        && !role.chars().any(char::is_control)
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

pub fn parse_session(address: &str) -> Option<(&str, &str, &str)> {
    let mut parts = address.strip_prefix('~')?.split('/');
    let node = parts.next()?;
    let app = parts.next()?;
    let id = parts.next()?;
    (valid_name(node)
        && valid_name(app)
        && (id.len() == 8 || id.len() == 32)
        && id.bytes().all(|c| c.is_ascii_hexdigit())
        && parts.next().is_none())
    .then_some((node, app, id))
}

pub fn owner(address: &str) -> Option<&str> {
    parse_session(address).map(|(node, _, _)| node)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_tags: Option<crate::session_tags::SessionTags>,
    pub address: String,
    pub node: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgressNote {
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgressUpdate {
    pub request_id: String,
    pub from: String,
    pub to: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivityEvent {
    pub seq: u64,
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    pub timestamp: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdapterIssue {
    pub app: String,
    pub kind: String, // "deferred" | "uncertain" | "config_error"
    pub detail: String,
    pub at: i64,
    pub count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub at: i64,
    pub level: String,    // "info" | "warn" | "error"
    pub category: String, // "daemon" | "intake" | "adapter" | "traffic"
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

const MAX_AUDIT_ENTRIES: usize = 200;
const AUDIT_COMPACT_THRESHOLD: usize = 400;
const ISSUE_LOG_COOLDOWN_SECS: i64 = 300;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeCapabilities {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mailboxes: Vec<String>,
    #[serde(default)]
    pub last_seen: i64,
}

#[derive(Default)]
pub(super) struct Directory {
    pub(super) standby_native: BTreeMap<String, String>,
    pub standby: BTreeMap<String, (String, u64)>,
    pub node: Option<String>,
    pub owners: BTreeMap<String, String>,
    pub(super) session_tags: BTreeMap<String, crate::session_tags::SessionTags>,
    pub(super) roles: BTreeMap<String, String>,
    deliveries: BTreeMap<String, String>,
    /// Local-only mapping of session address to native thread/conversation UUID.
    /// Never serialized or sent over Zenoh.
    local_targets: BTreeMap<String, String>,
    enabled_adapters: BTreeSet<String>,
    channel_sessions: BTreeSet<String>,
    monitor_until: BTreeMap<String, i64>,
    pub leases: BTreeMap<String, i64>,
    pub nodes: BTreeMap<String, NodeCapabilities>,
    pub progress: BTreeMap<String, ProgressNote>,
    pub pending_progress: Vec<ProgressUpdate>,
    pub activity_seq: u64,
    pub activity: std::collections::VecDeque<ActivityEvent>,
    adapter_issues: BTreeMap<String, AdapterIssue>,
    audit_log: std::collections::VecDeque<AuditEntry>,
    audit_path: Option<std::path::PathBuf>,
    audit_disk_lines: usize,
    last_issue_logged: BTreeMap<(String, String), i64>,
}

impl<F: Fn() -> i64> Store<F> {
    pub fn node_name(&self) -> &str {
        self.directory.node.as_deref().unwrap_or("local")
    }

    pub fn expire(&mut self) {
        let now = (self.clock)();
        self.directory.leases.retain(|s, expiry| {
            if *expiry <= now {
                self.directory.roles.remove(s);
                self.directory.session_tags.remove(s);
                self.directory.deliveries.remove(s);
                if s.starts_with('~') {
                    self.local.remove(s);
                    self.sessions.remove(s);
                    self.directory.local_targets.remove(s);
                    self.directory.channel_sessions.remove(s);
                    self.directory.monitor_until.remove(s);
                }
                false
            } else {
                true
            }
        });
    }

    pub fn register(&mut self, address: &str) -> Result<i64> {
        self.register_scoped(address, "", false)
    }

    pub fn register_scoped(&mut self, address: &str, scope: &str, saved: bool) -> Result<i64> {
        self.expire();
        if owner(address) != Some(self.node_name())
            || self.sessions.contains(address)
            || self
                .directory
                .leases
                .keys()
                .filter(|s| self.local.contains(*s))
                .count()
                >= MAX_SESSIONS
        {
            return Err(StoreError::Conflict);
        }
        self.reserve_ipc(address, scope, saved)?;
        self.clear_watches(address)?;
        let expires = (self.clock)().saturating_add(LEASE_SECONDS);
        self.directory.leases.insert(address.into(), expires);
        self.local.insert(address.into());
        self.sessions.insert(address.into());
        Ok(expires)
    }

    pub fn renew(&mut self, address: &str) -> Result<i64> {
        self.expire();
        if owner(address).is_none() || !self.local.contains(address) {
            return Err(StoreError::Conflict);
        }
        let end = self
            .directory
            .leases
            .get_mut(address)
            .ok_or(StoreError::Conflict)?;
        *end = (self.clock)().saturating_add(LEASE_SECONDS);
        Ok(*end)
    }

    pub fn leave(&mut self, address: &str) -> Result<()> {
        if owner(address).is_none()
            || !self.local.contains(address)
            || self.directory.leases.remove(address).is_none()
        {
            return Err(StoreError::Conflict);
        }
        self.directory.roles.remove(address);
        self.directory.session_tags.remove(address);
        self.directory.deliveries.remove(address);
        self.directory.local_targets.remove(address);
        self.directory.channel_sessions.remove(address);
        self.directory.monitor_until.remove(address);
        self.local.remove(address);
        self.sessions.remove(address);
        Ok(())
    }

    pub fn set_enabled_adapters(&mut self, apps: BTreeSet<String>) {
        self.directory.enabled_adapters = apps;
    }

    pub fn enabled_adapters(&self) -> Vec<String> {
        self.directory.enabled_adapters.iter().cloned().collect()
    }

    pub fn refresh_monitor(&mut self, actor: &str) {
        self.directory
            .monitor_until
            .insert(actor.to_owned(), (self.clock)().saturating_add(6));
    }

    pub fn set_channel_session(&mut self, actor: &str, active: bool) {
        if active {
            self.directory.channel_sessions.insert(actor.to_owned());
        } else {
            self.directory.channel_sessions.remove(actor);
        }
    }

    /// Bind or clear the local-only native thread/conversation UUID for `actor`.
    /// This UUID never leaves the local daemon process.
    pub fn set_local_target(&mut self, actor: &str, target: Option<&str>) -> Result<String> {
        self.participants(actor)?;
        if self.on_standby(actor)
            && target.is_none_or(|t| {
                !self
                    .owns_ipc_reservation(actor, &format!("tid:{t}"))
                    .unwrap_or(false)
            })
        {
            return Err(StoreError::Conflict);
        }
        if self.local_target(actor) != target {
            self.directory.monitor_until.remove(actor);
        }
        match target {
            None | Some("") => {
                self.directory.local_targets.remove(actor);
            }
            Some(raw) => {
                let parsed = uuid::Uuid::parse_str(raw.trim()).map_err(|_| StoreError::Conflict)?;
                if parsed.is_nil() {
                    return Err(StoreError::Conflict);
                }
                self.directory
                    .local_targets
                    .insert(actor.to_owned(), parsed.to_string());
            }
        }
        Ok(self.delivery_label(actor))
    }

    /// Undo an in-memory metadata change if the IPC registry cannot commit it.
    pub fn checkpoint_session(&self, actor: &str) -> impl FnOnce(&mut Self) + use<F> {
        let actor = actor.to_owned();
        let d = &self.directory;
        let labels = d.session_tags.get(&actor).cloned();
        let role = d.roles.get(&actor).cloned();
        let lease = d.leases.get(&actor).copied();
        let target = d.local_targets.get(&actor).cloned();
        let monitor = d.monitor_until.get(&actor).copied();
        move |store| {
            fn restore<T>(map: &mut BTreeMap<String, T>, key: &str, old: Option<T>) {
                if let Some(v) = old {
                    map.insert(key.into(), v);
                } else {
                    map.remove(key);
                }
            }
            let d = &mut store.directory;
            restore(&mut d.session_tags, &actor, labels);
            restore(&mut d.roles, &actor, role);
            restore(&mut d.leases, &actor, lease);
            restore(&mut d.local_targets, &actor, target);
            restore(&mut d.monitor_until, &actor, monitor);
        }
    }

    /// Return the local-only native thread/conversation UUID bound to `actor`, if any.
    pub fn local_target(&self, actor: &str) -> Option<&str> {
        self.directory.local_targets.get(actor).map(String::as_str)
    }

    /// Active local sessions and fixed mailboxes with a bound native UUID `(address, app, uuid)`.
    pub fn local_target_sessions(&mut self) -> Vec<(String, String, String)> {
        self.expire();
        let node = self.node_name().to_owned();
        let prefix = format!("{node}-");
        self.directory
            .local_targets
            .iter()
            .filter(|(addr, _)| self.local.contains(*addr))
            .filter_map(|(addr, tid)| {
                let app = parse_session(addr)
                    .map(|(_, a, _)| a)
                    .or_else(|| addr.strip_prefix(&prefix))?;
                Some((addr.clone(), app.to_owned(), tid.clone()))
            })
            .collect()
    }

    /// A single read for all disconnected targets. No per-seat write polling.
    pub fn native_targets(&mut self) -> Result<Vec<(String, String, String)>> {
        let mut targets = self.local_target_sessions();
        if self.directory.standby_native.is_empty() {
            return Ok(targets);
        }
        let mut q = self.db.prepare_cached(
            "SELECT actor FROM attention.deferred UNION
            SELECT c.dest FROM outbox o JOIN consultations c ON c.id=o.request_id
            WHERE o.kind='ask' AND o.state='pending' AND c.expires>? AND c.answer IS NULL",
        )?;
        for addr in q.query_map([(self.clock)()], |row| row.get::<_, String>(0))? {
            let addr = addr?;
            if !self.local.contains(&addr)
                && self.on_standby(&addr)
                && let Some(tid) = self.directory.standby_native.get(&addr)
                && let Some((_, app, _)) = parse_session(&addr)
            {
                targets.push((addr.clone(), app.to_owned(), tid.clone()));
            }
        }
        Ok(targets)
    }

    /// Non-sensitive delivery mode label (`"auto"` or `"inbox_only"`).
    pub fn delivery_label(&self, address: &str) -> String {
        if self.local.contains(address) {
            if self.directory.channel_sessions.contains(address)
                || self
                    .directory
                    .monitor_until
                    .get(address)
                    .is_some_and(|until| *until > (self.clock)())
            {
                return "auto".to_owned();
            }
            if self.directory.local_targets.contains_key(address) {
                let app = parse_session(address).map(|(_, a, _)| a).or_else(|| {
                    let node = self.node_name();
                    address.strip_prefix(&format!("{node}-"))
                });
                if app.is_some_and(|a| self.directory.enabled_adapters.contains(a)) {
                    return "auto".to_owned();
                }
            }
            "inbox_only".to_owned()
        } else {
            self.directory
                .deliveries
                .get(address)
                .cloned()
                .unwrap_or_else(|| "inbox_only".to_owned())
        }
    }

    /// Delivery status for a recipient as reported to senders in `diagnose` / compact `result`.
    pub fn recipient_delivery_status(&mut self, address: &str) -> String {
        self.expire();
        if !self.sessions.contains(address) {
            return if self.on_standby(address) {
                "sleeping"
            } else {
                "offline"
            }
            .to_owned();
        }
        if self.local.contains(address) {
            let muted = self
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM muted WHERE recipient=?)",
                    [address],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false);
            if muted {
                return "muted".to_owned();
            }
        }
        self.delivery_label(address)
    }

    /// Set or clear a public banner/role for the authenticated mailbox or session.
    pub fn announce(&mut self, actor: &str, banner: &str) -> Result<Option<String>> {
        self.participants(actor)?;
        if self
            .directory
            .standby
            .get(actor)
            .is_some_and(|(b, _)| b != banner)
        {
            return Err(StoreError::Exchange(
                "disable standby before changing or clearing its banner",
            ));
        }
        if banner.is_empty() {
            self.directory.roles.remove(actor);
            if !actor.starts_with('~') {
                self.directory.leases.remove(actor);
            }
            return Ok(None);
        }
        if !valid_role(banner)
            || (!self.directory.leases.contains_key(actor)
                && self
                    .directory
                    .leases
                    .keys()
                    .filter(|id| self.local.contains(*id))
                    .count()
                    >= MAX_SESSIONS)
        {
            return Err(StoreError::Conflict);
        }
        self.directory.roles.insert(actor.into(), banner.into());
        if !actor.starts_with('~') {
            self.directory
                .leases
                .insert(actor.into(), (self.clock)().saturating_add(LEASE_SECONDS));
        }
        Ok(Some(banner.to_owned()))
    }

    pub fn set_session_tags(
        &mut self,
        actor: &str,
        labels: &crate::session_tags::SessionTags,
    ) -> Result<()> {
        self.expire();
        if !self.local.contains(actor)
            || !self.directory.leases.contains_key(actor)
            || parse_session(actor).is_none()
        {
            return Err(StoreError::Conflict);
        }
        self.directory
            .session_tags
            .insert(actor.into(), labels.clone());
        Ok(())
    }

    /// Return all currently active dynamic sessions across local and discovered nodes.
    pub fn active_sessions(&mut self) -> Vec<SessionSummary> {
        self.expire();
        self.directory
            .leases
            .keys()
            .filter_map(|addr| {
                let (node, agent, _) = parse_session(addr)?;
                let tags = self
                    .directory
                    .nodes
                    .get(node)
                    .map(|n| n.tags.clone())
                    .unwrap_or_default();
                Some(SessionSummary {
                    session_tags: self
                        .directory
                        .session_tags
                        .get(addr)
                        .cloned()
                        .or_else(|| self.local.contains(addr).then(Default::default)),
                    address: addr.clone(),
                    node: node.to_owned(),
                    agent: agent.to_owned(),
                    banner: self.directory.roles.get(addr).cloned(),
                    delivery: Some(self.delivery_label(addr)),
                    tags,
                })
            })
            .collect()
    }

    /// A fixed mailbox can advertise a role without becoming a leased address.
    pub(crate) fn presence(
        &mut self,
        actor: &str,
        role: Option<&str>,
    ) -> Result<serde_json::Value> {
        self.participants(actor)?;
        if let Some(label) = role {
            self.announce(actor, label)?;
        }
        let mut recent = serde_json::Map::new();
        for (name, expires) in &self.directory.leases {
            let mut item = serde_json::json!({"expires":expires,"last_seen":expires.saturating_sub(LEASE_SECONDS)});
            if let Some(label) = self.directory.roles.get(name) {
                item["role"] = label.clone().into();
            }
            recent.insert(name.clone(), item);
        }
        Ok(recent.into())
    }

    /// Refresh a signed mesh under the daemon lock. Keep local app leases
    /// alive but drop all remote leases until the new TLS links authenticate.
    pub fn refresh_mesh(
        &mut self,
        node: &str,
        owners: &BTreeMap<String, String>,
        retired: &BTreeSet<String>,
    ) -> Result<()> {
        let fixed: BTreeSet<_> = self
            .local
            .iter()
            .filter(|a| !a.starts_with('~'))
            .cloned()
            .collect();
        if self.node_name() != node
            || fixed
                != owners
                    .iter()
                    .filter(|(_, v)| *v == node)
                    .map(|(k, _)| k.clone())
                    .collect()
        {
            return Err(StoreError::Conflict);
        }
        let old = std::mem::replace(&mut self.sessions, owners.keys().cloned().collect());
        let local = self.local.clone();
        if let Err(e) = self.bind_profile(node, owners, retired) {
            self.sessions = old;
            return Err(e);
        }
        self.directory.leases.retain(|id, _| local.contains(id));
        self.directory.roles.retain(|id, _| local.contains(id));
        self.directory.deliveries.clear();
        self.directory
            .local_targets
            .retain(|id, _| local.contains(id));
        self.directory
            .channel_sessions
            .retain(|id| local.contains(id));
        self.directory
            .monitor_until
            .retain(|id, _| local.contains(id));
        self.sessions.extend(local.iter().cloned());
        self.local = local;
        Ok(())
    }

    pub fn local_leases(&mut self) -> Vec<Lease> {
        self.expire();
        self.directory
            .leases
            .iter()
            .filter(|(s, _)| self.local.contains(*s))
            .map(|(s, t)| Lease {
                address: s.clone(),
                expires: *t,
                role: self.directory.roles.get(s).cloned(),
                delivery: s.starts_with('~').then(|| self.delivery_label(s)),
            })
            .collect()
    }

    pub fn local_mailboxes(&self) -> Vec<String> {
        self.local
            .iter()
            .filter(|s| !s.starts_with('~'))
            .cloned()
            .collect()
    }

    pub fn owner_of<'a>(&'a self, address: &'a str) -> Option<&'a str> {
        self.directory
            .owners
            .get(address)
            .map(String::as_str)
            .or_else(|| owner(address))
    }

    pub fn set_local_capabilities(&mut self, tags: Vec<String>, description: Option<String>) {
        let node = self.node_name().to_owned();
        let mailboxes = self.local_mailboxes();
        let now = (self.clock)();
        self.directory.nodes.insert(
            node,
            NodeCapabilities {
                tags,
                description,
                mailboxes,
                last_seen: now,
            },
        );
    }

    pub fn cluster_nodes(&self) -> BTreeMap<String, NodeCapabilities> {
        let mut nodes = self.directory.nodes.clone();
        if let Some(local) = nodes.get_mut(self.node_name()) {
            local.last_seen = (self.clock)();
        }
        nodes
    }

    pub(crate) fn push_activity(
        &mut self,
        id: &str,
        from: &str,
        to: &str,
        kind: &str,
        percent: Option<u8>,
    ) {
        self.directory.activity_seq = self.directory.activity_seq.saturating_add(1);
        let ev = ActivityEvent {
            seq: self.directory.activity_seq,
            id: id.to_owned(),
            from: from.to_owned(),
            to: to.to_owned(),
            kind: kind.to_owned(),
            percent,
            timestamp: (self.clock)(),
        };
        self.directory.activity.push_back(ev);
        while self.directory.activity.len() > 40 {
            self.directory.activity.pop_front();
        }
        self.record_audit(
            "info",
            "traffic",
            format!("{from} -> {to} [{kind}]"),
            None,
            Some(id),
        );
    }

    pub fn set_audit_log_path(&mut self, path: std::path::PathBuf) {
        use std::io::{BufRead, BufReader};
        self.directory.audit_path = Some(path.clone());
        self.directory.audit_log.clear();
        self.directory.audit_disk_lines = 0;
        let Ok(file) = std::fs::File::open(&path) else {
            return;
        };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(std::result::Result::ok) {
            self.directory.audit_disk_lines = self.directory.audit_disk_lines.saturating_add(1);
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                self.directory.audit_log.push_back(entry);
                while self.directory.audit_log.len() > MAX_AUDIT_ENTRIES {
                    self.directory.audit_log.pop_front();
                }
            }
        }
    }

    pub fn record_audit(
        &mut self,
        level: &str,
        category: &str,
        summary: impl Into<String>,
        app: Option<&str>,
        request_id: Option<&str>,
    ) {
        use std::io::Write;
        let entry = AuditEntry {
            at: (self.clock)(),
            level: level.to_owned(),
            category: category.to_owned(),
            summary: summary.into(),
            app: app.map(str::to_owned),
            request_id: request_id.map(str::to_owned),
        };
        self.directory.audit_log.push_back(entry.clone());
        while self.directory.audit_log.len() > MAX_AUDIT_ENTRIES {
            self.directory.audit_log.pop_front();
        }
        let Some(path) = self.directory.audit_path.clone() else {
            return;
        };
        if self.directory.audit_disk_lines >= AUDIT_COMPACT_THRESHOLD {
            if let Some(parent) = path.parent()
                && let Ok(mut tmp) = tempfile::NamedTempFile::new_in(parent)
            {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        tmp.path(),
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
                let mut ok = true;
                for item in &self.directory.audit_log {
                    if let Ok(line) = serde_json::to_string(item)
                        && writeln!(tmp, "{line}").is_err()
                    {
                        ok = false;
                        break;
                    }
                }
                if ok && tmp.as_file().sync_all().is_ok() && tmp.persist(&path).is_ok() {
                    self.directory.audit_disk_lines = self.directory.audit_log.len();
                }
            }
            return;
        }
        if let Ok(line) = serde_json::to_string(&entry) {
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut file) = opts.open(&path) {
                if writeln!(file, "{line}").is_ok() {
                    self.directory.audit_disk_lines =
                        self.directory.audit_disk_lines.saturating_add(1);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
    }

    pub fn recent_audit_log(&self) -> Vec<AuditEntry> {
        self.directory.audit_log.iter().cloned().collect()
    }

    pub fn record_adapter_issue(&mut self, app: &str, kind: &str, detail: &str) {
        let now = (self.clock)();
        let count = match self.directory.adapter_issues.get(app) {
            Some(prev) if prev.kind == kind => prev.count.saturating_add(1),
            _ => 1,
        };
        self.directory.adapter_issues.insert(
            app.to_owned(),
            AdapterIssue {
                app: app.to_owned(),
                kind: kind.to_owned(),
                detail: detail.to_owned(),
                at: now,
                count,
            },
        );
        let key = (app.to_owned(), kind.to_owned());
        let should_log = self
            .directory
            .last_issue_logged
            .get(&key)
            .is_none_or(|last| now.saturating_sub(*last) >= ISSUE_LOG_COOLDOWN_SECS);
        if should_log {
            self.directory.last_issue_logged.insert(key, now);
            let level = match kind {
                "uncertain" | "config_error" => "error",
                _ => "warn",
            };
            self.record_audit(
                level,
                "adapter",
                format!("adapter {app} [{kind}]: {detail}"),
                Some(app),
                None,
            );
        }
    }

    pub fn clear_adapter_issue(&mut self, app: &str) {
        if self.directory.adapter_issues.remove(app).is_some() {
            self.directory
                .last_issue_logged
                .retain(|(a, _), _| a != app);
            self.record_audit(
                "info",
                "adapter",
                format!("adapter {app} recovered"),
                Some(app),
                None,
            );
        }
    }

    pub fn adapter_issues(&self) -> Vec<AdapterIssue> {
        self.directory.adapter_issues.values().cloned().collect()
    }

    pub fn recent_activity(&self) -> Vec<ActivityEvent> {
        self.directory.activity.iter().cloned().collect()
    }

    pub fn progress_of(&self, request_id: &str) -> Option<ProgressNote> {
        self.directory.progress.get(request_id).cloned()
    }

    /// Record a live progress update from the recipient while working on a request.
    pub fn report_progress(
        &mut self,
        actor: &str,
        request_id: &str,
        message: &str,
        percent: Option<u8>,
    ) -> Result<ProgressNote> {
        self.participants(actor)?;
        let msg = message.trim();
        if msg.is_empty() || msg.chars().count() > 500 || percent.is_some_and(|p| p > 100) {
            return Err(crate::Error::InvalidBody.into());
        }
        let sender: String = self
            .db
            .query_row(
                "SELECT sender FROM consultations WHERE id=?1 AND dest=?2 AND answer IS NULL",
                rusqlite::params![request_id, actor],
                |r| r.get(0),
            )
            .map_err(|_| StoreError::Rule(crate::Error::Unavailable))?;
        let now = (self.clock)();
        if self.bridge.is_some() {
            self.progress_v2(actor, request_id, msg, percent)?;
        }
        let note = ProgressNote {
            message: msg.to_owned(),
            percent,
            updated_at: now,
        };
        self.directory
            .progress
            .insert(request_id.to_owned(), note.clone());
        self.push_activity(request_id, actor, &sender, "progress", percent);
        if self.bridge.is_none() && !self.local.contains(&sender) {
            self.directory.pending_progress.push(ProgressUpdate {
                request_id: request_id.to_owned(),
                from: actor.to_owned(),
                to: sender,
                message: note.message.clone(),
                percent,
                updated_at: now,
            });
        }
        Ok(note)
    }

    /// Apply a progress update received over Zenoh from the remote worker.
    pub fn receive_progress(&mut self, update: ProgressUpdate) {
        let note = ProgressNote {
            message: update.message.chars().take(500).collect(),
            percent: update.percent.filter(|&p| p <= 100),
            updated_at: update.updated_at,
        };
        self.directory
            .progress
            .insert(update.request_id.clone(), note);
        self.push_activity(
            &update.request_id,
            &update.from,
            &update.to,
            "progress",
            update.percent,
        );
    }

    pub fn take_pending_progress(&mut self) -> Vec<ProgressUpdate> {
        std::mem::take(&mut self.directory.pending_progress)
    }

    /// Dynamically register or refresh a peer discovered via Zenoh cluster scouting.
    pub fn discover_cluster(
        &mut self,
        node: &str,
        mailboxes: Vec<String>,
        entries: Vec<Lease>,
    ) -> Result<()> {
        self.discover_cluster_with_caps(node, mailboxes, entries, Vec::new(), None)
    }

    /// Dynamically register or refresh a peer along with its advertised capabilities.
    pub fn discover_cluster_with_caps(
        &mut self,
        node: &str,
        mailboxes: Vec<String>,
        entries: Vec<Lease>,
        tags: Vec<String>,
        description: Option<String>,
    ) -> Result<()> {
        self.expire();
        if node == self.node_name()
            || !valid_name(node)
            || mailboxes.len() > MAX_SESSIONS
            || mailboxes.iter().any(|m| {
                m.starts_with('~')
                    || !valid_name(m)
                    || self.local.contains(m)
                    || self
                        .directory
                        .owners
                        .get(m)
                        .is_some_and(|existing| existing != node)
            })
        {
            return Err(StoreError::Conflict);
        }
        let next_boxes: BTreeSet<String> = mailboxes.into_iter().collect();
        // Remove stale fixed mailboxes previously owned by this node.
        let removed: Vec<String> = self
            .directory
            .owners
            .iter()
            .filter(|(m, o)| o.as_str() == node && !next_boxes.contains(*m))
            .map(|(m, _)| m.clone())
            .collect();
        for m in removed {
            self.directory.owners.remove(&m);
            self.directory.leases.remove(&m);
            self.directory.roles.remove(&m);
            self.sessions.remove(&m);
        }
        for m in &next_boxes {
            self.directory.owners.insert(m.clone(), node.to_owned());
            self.sessions.insert(m.clone());
        }
        let now = (self.clock)();
        self.directory.nodes.insert(
            node.to_owned(),
            NodeCapabilities {
                tags: tags.into_iter().take(16).collect(),
                description: description.map(|d| d.chars().take(160).collect()),
                mailboxes: next_boxes.into_iter().collect(),
                last_seen: now,
            },
        );
        if entries.is_empty() {
            // Clear dynamic leases for this peer if none are advertised.
            let belongs = |s: &str| {
                owner(s) == Some(node) || self.directory.owners.get(s).is_some_and(|n| n == node)
            };
            self.directory.leases.retain(|s, _| {
                if belongs(s) {
                    self.directory.roles.remove(s);
                    self.directory.session_tags.remove(s);
                    self.directory.deliveries.remove(s);
                    if s.starts_with('~') {
                        self.sessions.remove(s);
                    }
                    false
                } else {
                    true
                }
            });
            return Ok(());
        }
        // Normalize live cluster lease expiry against the local clock so small
        // clock skew between peers never causes an entire /info snapshot drop.
        let normalized_expires = now.saturating_add(LEASE_SECONDS);
        let normalized_entries = entries
            .into_iter()
            .map(|mut l| {
                l.expires = normalized_expires;
                l
            })
            .collect();
        self.discover(node, normalized_entries)
    }

    /// Remove a revoked or departed cluster peer from the live directory.
    pub fn drop_cluster_peer(&mut self, node: &str) {
        if node == self.node_name() {
            return;
        }
        self.directory.nodes.remove(node);
        let owned: Vec<String> = self
            .directory
            .owners
            .iter()
            .filter(|(_, o)| o.as_str() == node)
            .map(|(m, _)| m.clone())
            .collect();
        for m in owned {
            self.directory.owners.remove(&m);
            self.directory.leases.remove(&m);
            self.directory.roles.remove(&m);
            self.directory.deliveries.remove(&m);
            self.sessions.remove(&m);
        }
        self.directory.leases.retain(|s, _| {
            if owner(s) == Some(node) {
                self.directory.roles.remove(s);
                self.directory.session_tags.remove(s);
                self.directory.deliveries.remove(s);
                self.sessions.remove(s);
                false
            } else {
                true
            }
        });
    }

    /// Replace only the authenticated peer's snapshot. Invalid snapshots are rejected in full.
    pub fn discover(&mut self, node: &str, entries: Vec<Lease>) -> Result<()> {
        self.expire();
        let now = (self.clock)();
        let mut names = BTreeSet::new();
        let belongs = |s: &str| {
            owner(s) == Some(node) || self.directory.owners.get(s).is_some_and(|n| n == node)
        };
        if node == self.node_name()
            || (!self.directory.owners.is_empty()
                && !self.directory.owners.values().any(|owner| owner == node))
            || entries.len() > MAX_SESSIONS
            || entries.iter().any(|l| {
                !belongs(&l.address)
                    || (!l.address.starts_with('~') && l.role.is_none())
                    || l.role.as_ref().is_some_and(|s| !valid_role(s))
                    || l.delivery.as_ref().is_some_and(|d| !valid_delivery(d))
                    || l.expires > now.saturating_add(LEASE_SECONDS)
                    || !names.insert(&l.address)
            })
        {
            return Err(StoreError::Conflict);
        }
        self.directory.leases.retain(|s, _| {
            if belongs(s) {
                self.directory.roles.remove(s);
                self.directory.session_tags.remove(s);
                self.directory.deliveries.remove(s);
                if s.starts_with('~') {
                    self.sessions.remove(s);
                }
                false
            } else {
                true
            }
        });
        for l in entries.into_iter().filter(|l| l.expires > now) {
            if let Some(role) = l.role {
                self.directory.roles.insert(l.address.clone(), role);
            }
            if let Some(delivery) = l.delivery {
                self.directory
                    .deliveries
                    .insert(l.address.clone(), delivery);
            }
            self.sessions.insert(l.address.clone());
            self.directory.leases.insert(l.address, l.expires);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_address_formats_and_banner_validation() {
        assert_eq!(
            parse_session("~workstation/codex/01a0c72f"),
            Some(("workstation", "codex", "01a0c72f"))
        );
        assert_eq!(owner("~workstation/codex/01a0c72f"), Some("workstation"));
        assert_eq!(
            parse_session("~a/app/0123456789abcdef0123456789abcdef"),
            Some(("a", "app", "0123456789abcdef0123456789abcdef"))
        );
        assert!(parse_session("~workstation/codex/01a0c72").is_none());
        assert!(parse_session("~workstation/codex/01a0c72g").is_none());
        assert!(parse_session("workstation-codex").is_none());

        assert!(valid_role(
            "開発・制作：メインセッション【第1期】 (01a0c72f)"
        ));
        assert!(valid_role(&"あ".repeat(MAX_ROLE_CHARS)));
        assert!(!valid_role(&"あ".repeat(MAX_ROLE_CHARS + 1)));
        assert!(!valid_role("   "));
        assert!(!valid_role("hidden\ncommand"));
        assert!(!valid_role("hidden\tcommand"));
        assert!(!valid_role("esc\x1b[31mred"));
    }

    #[test]
    fn cluster_discovery_tolerates_peer_clock_skew() {
        let mut store = Store::open(":memory:", ["alpha-codex"], || 1_000).unwrap();
        let skewed = vec![Lease {
            address: "~beta/codex/01a0c72f".into(),
            expires: 1_000 + LEASE_SECONDS + 3_600,
            role: Some("Webサイト：メイン制作・管理".into()),
            delivery: Some("auto".into()),
        }];
        store
            .discover_cluster_with_caps(
                "beta",
                vec!["beta-codex".into()],
                skewed,
                vec!["linux".into()],
                None,
            )
            .unwrap();
        let sessions = store.active_sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].address, "~beta/codex/01a0c72f");
        assert_eq!(
            sessions[0].banner.as_deref(),
            Some("Webサイト：メイン制作・管理")
        );
        assert_eq!(sessions[0].delivery.as_deref(), Some("auto"));
        assert_eq!(sessions[0].tags, vec!["linux"]);
    }

    #[test]
    fn local_target_uuid_stays_private_and_drives_delivery_status() {
        let mut store = Store::open(":memory:", ["alpha-codex"], || 1_000).unwrap();
        let owners = BTreeMap::from([("alpha-codex".to_owned(), "alpha".to_owned())]);
        store
            .bind_profile("alpha", &owners, &BTreeSet::new())
            .unwrap();
        let sess = "~alpha/codex/01a0c72f";
        store.register(sess).unwrap();
        assert_eq!(store.delivery_label(sess), "inbox_only");

        let tid = uuid::Uuid::from_u128(0x101).to_string();
        assert_eq!(
            store.set_local_target(sess, Some(&tid)).unwrap(),
            "inbox_only"
        );
        assert!(store.set_local_target(sess, Some("not-a-uuid")).is_err());

        let mut adapters = BTreeSet::new();
        adapters.insert("codex".to_owned());
        store.set_enabled_adapters(adapters);
        assert_eq!(store.delivery_label(sess), "auto");

        // Lease exported over Zenoh must never contain the raw UUID.
        let leases = store.local_leases();
        let encoded = serde_json::to_string(&leases).unwrap();
        assert!(!encoded.contains(&tid));
        assert!(encoded.contains("\"delivery\":\"auto\""));

        assert_eq!(
            store.local_target_sessions(),
            vec![(sess.to_owned(), "codex".to_owned(), tid)]
        );
        assert_eq!(store.set_local_target(sess, None).unwrap(), "inbox_only");
        assert!(store.local_target_sessions().is_empty());
    }

    #[test]
    fn fixed_mailbox_local_target_drives_auto_wake() {
        let mut store = Store::open(":memory:", ["workstation-antigravity"], || 1_000).unwrap();
        let owners = BTreeMap::from([(
            "workstation-antigravity".to_owned(),
            "workstation".to_owned(),
        )]);
        store
            .bind_profile("workstation", &owners, &BTreeSet::new())
            .unwrap();
        let mut adapters = BTreeSet::new();
        adapters.insert("antigravity".to_owned());
        store.set_enabled_adapters(adapters);

        let tid = uuid::Uuid::from_u128(0x202).to_string();
        let delivery = store
            .set_local_target("workstation-antigravity", Some(&tid))
            .unwrap();
        assert_eq!(delivery, "auto");
        assert_eq!(
            store.local_target("workstation-antigravity"),
            Some(tid.as_str())
        );
        assert_eq!(
            store.local_target_sessions(),
            vec![(
                "workstation-antigravity".to_owned(),
                "antigravity".to_owned(),
                tid
            )]
        );
        assert_eq!(
            store
                .set_local_target("workstation-antigravity", None)
                .unwrap(),
            "inbox_only"
        );
        assert!(store.local_target("workstation-antigravity").is_none());
        assert!(store.local_target_sessions().is_empty());
    }
}
