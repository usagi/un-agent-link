//! Desktop interface for U.N. AgentLink built on `unuit-ui` Workspace, Split, and Table.
mod host;
pub(crate) mod icon;
mod instance;
mod panel;
pub(super) mod state;

use crate::{
    cluster::{self, InitOptions, InviteOptions, JoinOptions, WaitingNode},
    i18n::{self, Lang},
    mcp_register,
};
use host::ReplySender;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use unuit::layout::Track;
use unuit_ui::{
    Action, Choice, Column, Control, Editor, Field, Form, Input, PanelStyle, Record, Severity,
    Split, Width,
    software::Fonts,
    workspace::{Tool, Workspace},
};

pub type GuiResult<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) type Id = u32;

// Tabs
pub(super) const TAB_MESH: Id = 10;
pub(super) const TAB_LOG: Id = 11;
pub(super) const TAB_APPS: Id = 12;
pub(super) const TAB_SETTINGS: Id = 13;

// Toolbar
pub(super) const TOOL_HEALTH: Id = 20;
pub(super) const TOOL_INTAKE: Id = 21;
pub(super) const TOOL_REFRESH: Id = 22;
pub(super) const TOOL_RESET_SPLIT: Id = 23;

// Context menus
pub(super) const CTX_COPY_ADDR: Id = 30;
pub(super) const CTX_COPY_LOG: Id = 31;
pub(super) const CTX_COPY_PATH: Id = 32;

// Setup
pub(super) const INP_FOLDER: Id = 100;
pub(super) const INP_NODE: Id = 101;
pub(super) const ACT_CREATE: Id = 102;
pub(super) const INP_CODE: Id = 103;
pub(super) const ACT_JOIN: Id = 104;
pub(super) const ACT_WAIT: Id = 105;

// Tab 1: Mesh & Sessions
pub(super) const INP_SESSION_FILTER: Id = 200;
pub(super) const TBL_SESSIONS: Id = 201;
pub(super) const TBL_SESSION_DETAIL: Id = 202;
pub(super) const ACT_COPY_ADDR: Id = 203;

// Tab 2: Traffic & Failure Log
pub(super) const INP_LOG_FILTER: Id = 300;
pub(super) const TBL_LOGS: Id = 301;
pub(super) const TBL_LOG_DETAIL: Id = 302;
pub(super) const ACT_UNRESOLVED: Id = 303;
pub(super) const ACT_COPY_LOG: Id = 304;

// Tab 3: AI Apps / MCP
pub(super) const TBL_APPS: Id = 400;
pub(super) const TBL_APP_INFO: Id = 401;
pub(super) const INP_MCP_FILE: Id = 402;
pub(super) const TBL_MCP_PREVIEW: Id = 403;
pub(super) const ACT_MCP_APPLY: Id = 404;
pub(super) const ACT_MCP_REMOVE: Id = 405;
#[cfg(windows)]
pub(super) const WAKE_ON: Id = 407;
#[cfg(windows)]
pub(super) const WAKE_OFF: Id = 408;
pub(super) const ACT_COPY_SNIPPET: Id = 406;
const APP_ROW_BASE: Id = 450;

// Tab 4: Devices & Settings
pub(super) const TBL_DEVICES: Id = 500;
pub(super) const ACT_INVITE: Id = 501;
pub(super) const ACT_SCAN: Id = 502;
pub(super) const ACT_APPROVE: Id = 503;
pub(super) const ACT_RENEW_CERTS: Id = 504;
pub(super) const RAD_THEME: Id = 505;
pub(super) const RAD_LANG: Id = 506;
pub(super) const ACT_SERVICE: Id = 507;
pub(super) const ACT_REFRESH_SETTINGS: Id = 508;

const OPT_THEME_MOON: Id = 520;
const OPT_THEME_LIGHT: Id = 521;
const OPT_THEME_DARK: Id = 522;
const OPT_THEME_SYSTEM: Id = 523;
const OPT_LANG_JA: Id = 530;
const OPT_LANG_EN: Id = 531;

const DETAIL_ROW_BASE: Id = 20_000;

pub(super) const APPS: [(&str, &str); 4] = [
    ("codex", "Codex"),
    ("antigravity", "Antigravity"),
    ("claude", "Claude"),
    ("cursor", "Cursor"),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Tab {
    Setup,
    Mesh,
    Log,
    Apps,
    Settings,
}

impl Tab {
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Mesh => "mesh",
            Self::Log => "log",
            Self::Apps => "apps",
            Self::Settings => "settings",
        }
    }

    pub(super) fn from_key(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "setup" => Some(Self::Setup),
            "mesh" => Some(Self::Mesh),
            "log" | "logs" | "traffic" => Some(Self::Log),
            "apps" => Some(Self::Apps),
            "settings" | "devices" => Some(Self::Settings),
            _ => None,
        }
    }

    pub(super) fn workspace_id(self) -> Option<Id> {
        match self {
            Self::Setup => None,
            Self::Mesh => Some(TAB_MESH),
            Self::Log => Some(TAB_LOG),
            Self::Apps => Some(TAB_APPS),
            Self::Settings => Some(TAB_SETTINGS),
        }
    }

    pub(super) fn from_workspace_id(id: Id) -> Option<Self> {
        match id {
            TAB_MESH => Some(Self::Mesh),
            TAB_LOG => Some(Self::Log),
            TAB_APPS => Some(Self::Apps),
            TAB_SETTINGS => Some(Self::Settings),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Job {
    Create,
    Join,
    Wait,
    Invite,
    Scan,
    Approve,
    Refresh,
    Pause,
    Resume,
    Unresolved,
    McpApply,
    #[cfg(windows)]
    ClaudeWake(bool),
    McpRemove,
    RenewCerts,
    ServiceToggle,
}

impl Job {
    fn is_setup_or_refresh(self) -> bool {
        matches!(self, Self::Create | Self::Join | Self::Wait | Self::Refresh)
    }
}

#[derive(Clone)]
struct JobDraft {
    folder: String,
    node: String,
    code: String,
    app: String,
    mcp_file: String,
}

#[derive(Clone)]
enum ReplyPayload {
    Status(Value, Option<Value>),
    SetupCompleted {
        status: Value,
        activity: Option<Value>,
        service_installed: bool,
        service_warning: Option<String>,
    },
    ServiceSynced(bool),
    DaemonStarted,
    InviteCode(String),
    InviteDone(Vec<String>),
    WaitingList(Vec<WaitingNode>),
    Approved(String),
    WaitingConfirm(String),
    Unresolved(Value),
    McpApplied,
    #[cfg(windows)]
    ClaudeWake(bool),
    McpRemoved,
    ActivityTick(Option<Value>),
    IntakeToggled(Value),
    CertRenewed(Value, Value),
    ServiceUpdated(bool),
}

type ReplyMsg = (Option<Job>, Result<ReplyPayload, String>);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ThemePref {
    System,
    Moon,
    Dark,
    Light,
}

impl ThemePref {
    pub(super) fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "moon" | "shadow" => Self::Moon,
            "dark" | "night" => Self::Dark,
            "light" | "day" => Self::Light,
            "system" | "os" | "auto" => Self::System,
            _ => Self::Moon,
        }
    }

    pub(super) fn key(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Moon => "moon",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    pub(super) fn option_id(self) -> Id {
        match self {
            Self::Moon => OPT_THEME_MOON,
            Self::Light => OPT_THEME_LIGHT,
            Self::Dark => OPT_THEME_DARK,
            Self::System => OPT_THEME_SYSTEM,
        }
    }

    pub(super) fn from_option_id(id: Id) -> Option<Self> {
        match id {
            OPT_THEME_MOON => Some(Self::Moon),
            OPT_THEME_LIGHT => Some(Self::Light),
            OPT_THEME_DARK => Some(Self::Dark),
            OPT_THEME_SYSTEM => Some(Self::System),
            _ => None,
        }
    }

    pub(super) fn resolve(self, os_dark: bool) -> ResolvedTheme {
        match self {
            Self::System => {
                if os_dark {
                    ResolvedTheme::Dark
                } else {
                    ResolvedTheme::Light
                }
            }
            Self::Moon => ResolvedTheme::Moon,
            Self::Dark => ResolvedTheme::Dark,
            Self::Light => ResolvedTheme::Light,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ResolvedTheme {
    Moon,
    Dark,
    Light,
}

pub(super) struct Palette {
    pub bg: u32,
    pub card: u32,
    pub border: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub focus: u32,
    pub ok: u32,
    pub warn: u32,
    pub err: u32,
    pub on_badge: u32,
    pub selection: u32,
    pub alert_bg: u32,
}

impl Palette {
    pub(super) fn panel_style(&self) -> PanelStyle<Id> {
        let mut style = PanelStyle::default();
        style.field.colors.fill = self.card;
        style.field.colors.border = self.border;
        style.field.colors.text = self.text;
        style.field.colors.muted = self.muted;
        style.field.colors.focus = self.focus;
        style.field.colors.error = self.err;
        style.field.colors.selection = self.selection;
        style.field.colors.alert = self.alert_bg;
        style.primary = self.accent;
        style.on_primary = self.on_badge;
        style
    }
}

/// UNArtDesign DAY-inspired warm light palette.
pub(super) const LIGHT: Palette = Palette {
    bg: 0xf6efe1,
    card: 0xfff9ee,
    border: 0xc9bba6,
    text: 0x161b33,
    muted: 0x56526b,
    accent: 0x5c3d8a,
    focus: 0x684491,
    ok: 0x0f766e,
    warn: 0xa15500,
    err: 0xb42318,
    on_badge: 0xfff9ee,
    selection: 0xe3d6f5,
    alert_bg: 0xfce7e5,
};

/// UNArtDesign SHADOW / Lunar Eclipse palette.
pub(super) const MOON: Palette = Palette {
    bg: 0x1d172c,
    card: 0x261f3a,
    border: 0x574a7a,
    text: 0xfff3de,
    muted: 0xc6bad9,
    accent: 0xffce46,
    focus: 0xcdb6ff,
    ok: 0x4ad6a7,
    warn: 0xffbe55,
    err: 0xff8274,
    on_badge: 0x211831,
    selection: 0x453566,
    alert_bg: 0x47232c,
};

/// UNArtDesign NIGHT palette.
pub(super) const DARK: Palette = Palette {
    bg: 0x0b1020,
    card: 0x131a2e,
    border: 0x3b496e,
    text: 0xfff6e7,
    muted: 0xb2bbd4,
    accent: 0xffcf39,
    focus: 0xc5acff,
    ok: 0x45d6a4,
    warn: 0xffc15e,
    err: 0xff8073,
    on_badge: 0x0b1020,
    selection: 0x28385e,
    alert_bg: 0x3d1c22,
};

fn detect_os_dark() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        if let Ok(out) = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "/v",
                "AppsUseLightTheme",
            ])
            .creation_flags(0x0800_0000)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("0x0") {
                return true;
            }
            if text.contains("0x1") {
                return false;
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(t) = std::env::var("GTK_THEME")
            && t.to_ascii_lowercase().contains("dark")
        {
            return true;
        }
    }
    false
}

pub(super) fn default_mcp_path(app: &str) -> String {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let Some(home) = home else {
        return String::new();
    };
    let path = match app {
        "codex" => home.join(".codex").join("config.toml"),
        "claude" => home.join(".claude.json"),
        "antigravity" => home.join(".gemini").join("config").join("mcp_config.json"),
        "cursor" => home.join(".cursor").join("mcp.json"),
        _ => return String::new(),
    };
    path.display().to_string()
}

fn stable_row_id(key: &str, used: &mut BTreeSet<Id>) -> Id {
    let mut hash: u32 = 2_166_136_261;
    for b in key.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(16_777_619);
    }
    let mut id = 10_000u32.saturating_add(hash % (u32::MAX - 20_000));
    if id < 10_000 {
        id = 10_000;
    }
    while !used.insert(id) {
        id = id.wrapping_add(1);
        if id < 10_000 {
            id = 10_000;
        }
    }
    id
}

fn format_time_hms(ts: i64) -> String {
    let secs = ts.rem_euclid(86_400);
    let h = secs / 3_600;
    let m = (secs % 3_600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[derive(Clone, Debug)]
pub(super) struct SessionRow {
    pub id: Id,
    pub address: String,
    pub node: String,
    pub app: String,
    pub delivery: String,
    pub banner: String,
    pub tags: String,
    pub session_tags: Option<String>,
    pub is_self: bool,
    pub is_node_placeholder: bool,
}

#[derive(Clone, Debug)]
pub(super) struct LogRow {
    pub id: Id,
    pub level: String,
    pub time_str: String,
    pub category: String,
    pub summary: String,
    pub detail: String,
    pub app: Option<String>,
    pub request_id: Option<String>,
    pub count: Option<u64>,
    pub pinned: bool,
}

#[derive(Clone, Debug)]
pub(super) struct McpPreviewData {
    pub status: state::McpAppStatus,
    pub lines: Vec<String>,
    pub copy_snippet: String,
}

impl Default for McpPreviewData {
    fn default() -> Self {
        Self {
            status: state::McpAppStatus::Missing,
            lines: Vec::new(),
            copy_snippet: String::new(),
        }
    }
}

pub(super) struct Model {
    pub(super) tab: Tab,
    pub(super) lang: Lang,
    pub(super) theme_pref: ThemePref,
    pub(super) os_dark: bool,
    pub(super) japanese: bool,
    pub(super) draft_folder: String,
    pub(super) draft_node: String,
    pub(super) draft_code: String,
    pub(super) session_filter: String,
    pub(super) log_filter: String,
    pub(super) selected_app: &'static str,
    pub(super) mcp_file_path: String,
    pub(super) status: Value,
    pub(super) active_invite: Option<String>,
    pub(super) waiting_confirm: Option<String>,
    pub(super) waiting_nodes: Vec<WaitingNode>,
    pub(super) activity: Option<Value>,
    pub(super) unresolved: Option<Value>,
    pub(super) mcp_statuses: BTreeMap<&'static str, state::McpAppStatus>,
    pub(super) mcp_preview: McpPreviewData,
    pub(super) session_rows: Vec<SessionRow>,
    pub(super) log_rows: Vec<LogRow>,
    pub(super) service_installed: bool,
    pub(super) anim_tick: u64,
    monitor_stop: Option<Arc<AtomicBool>>,
    pub(super) busy: bool,
    pub(super) info: Option<(Severity, String)>,
}

fn editor(value: &str) -> Editor {
    Editor::new(value.to_owned()).unwrap_or_else(|_| Editor::new(String::new()).unwrap())
}

fn input_ctl(id: Id, label: &'static str, placeholder: &'static str, val: &str) -> Control<Id> {
    let mut b = Input::new(id, label);
    if !placeholder.is_empty() {
        b = b.placeholder(placeholder);
    }
    b.initial(editor(val)).history(20).build()
}

fn action_ctl(id: Id, label: impl Into<String>, primary: bool, enabled: bool) -> Control<Id> {
    let a = Action::new(id, label.into());
    let a = if primary { a.primary() } else { a };
    let c = a.build();
    if enabled { c } else { c.disabled() }
}

fn log_row_record(r: &LogRow) -> Record<Id> {
    let summary = if r.pinned {
        format!("! {}", r.summary)
    } else {
        r.summary.clone()
    };
    Record::new(
        r.id,
        [
            r.level.clone(),
            r.time_str.clone(),
            r.category.clone(),
            summary,
        ],
    )
}

fn kv_records(items: impl IntoIterator<Item = (&'static str, String)>) -> Vec<Record<Id>> {
    items
        .into_iter()
        .enumerate()
        .map(|(i, (k, v))| Record::new(DETAIL_ROW_BASE + i as Id, [k.to_owned(), v]))
        .collect()
}

impl Model {
    pub(super) fn stop_monitor(&mut self) {
        if let Some(stop) = self.monitor_stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
    }

    pub(super) fn palette(&self) -> &'static Palette {
        match self.theme_pref.resolve(self.os_dark) {
            ResolvedTheme::Moon => &MOON,
            ResolvedTheme::Dark => &DARK,
            ResolvedTheme::Light => &LIGHT,
        }
    }

    fn t(&self, key: &'static str) -> &'static str {
        self.lang.text(key)
    }

    pub(super) fn is_admin(&self) -> bool {
        self.status["admin"] == true
    }

    fn new(dir: Option<&str>, lang: Lang, japanese: bool, os_dark: bool) -> Self {
        let folder = dir
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| cluster::default_dir().ok().map(|p| p.display().to_string()))
            .unwrap_or_default();
        let env_theme = std::env::var("UAL_THEME").ok();
        let saved_theme = (!folder.is_empty())
            .then(|| cluster::read_ui_theme(Path::new(&folder)))
            .flatten();
        let theme_pref = env_theme
            .or(saved_theme)
            .map(|s| ThemePref::from_str(&s))
            .unwrap_or(ThemePref::Moon);
        let node = cluster::default_node_name();
        let service_installed = (!folder.is_empty())
            .then(|| crate::service::status(Path::new(&folder)).ok())
            .flatten()
            .and_then(|v| v["installed"].as_bool())
            .unwrap_or(false);
        let mut model = Self {
            tab: Tab::Setup,
            lang,
            theme_pref,
            os_dark,
            japanese,
            draft_folder: folder.clone(),
            draft_node: node,
            draft_code: String::new(),
            session_filter: String::new(),
            log_filter: String::new(),
            selected_app: "codex",
            mcp_file_path: default_mcp_path("codex"),
            status: Value::Null,
            active_invite: None,
            waiting_confirm: None,
            waiting_nodes: Vec::new(),
            activity: None,
            unresolved: None,
            mcp_statuses: BTreeMap::new(),
            mcp_preview: McpPreviewData::default(),
            session_rows: Vec::new(),
            log_rows: Vec::new(),
            service_installed,
            anim_tick: 0,
            monitor_stop: None,
            busy: false,
            info: None,
        };
        if !folder.is_empty()
            && cluster::is_cluster_dir(Path::new(&folder))
            && let Ok(st) = cluster::status(Path::new(&folder))
        {
            model.status = st;
            model.activity = cluster::fetch_activity(Path::new(&folder)).ok();
            model.tab = Tab::Mesh;
        }
        model.refresh_mcp_statuses();
        model.mcp_preview = model.compute_mcp_preview();
        model.session_rows = model.build_session_rows("");
        model.log_rows = model.build_log_rows("");
        model
    }

    pub(super) fn refresh_mcp_statuses(&mut self) {
        let dir = PathBuf::from(self.draft_folder.trim());
        self.mcp_statuses.clear();
        for (id, _) in APPS {
            let path = if self.selected_app == id && !self.mcp_file_path.trim().is_empty() {
                self.mcp_file_path.trim().to_owned()
            } else {
                default_mcp_path(id)
            };
            let st = state::inspect_mcp_status(&dir, id, Path::new(&path));
            self.mcp_statuses.insert(id, st);
        }
    }

    pub(super) fn app_status_label(&self, st: &state::McpAppStatus) -> &'static str {
        let ja = self.lang == Lang::Ja;
        match st {
            state::McpAppStatus::Registered => {
                if ja {
                    "登録済み"
                } else {
                    "Registered"
                }
            }
            state::McpAppStatus::NotRegistered => {
                if ja {
                    "未登録"
                } else {
                    "Not added"
                }
            }
            state::McpAppStatus::Conflict(_) => {
                if ja {
                    "競合"
                } else {
                    "Conflict"
                }
            }
            state::McpAppStatus::Missing => self.t("missing"),
        }
    }

    pub(super) fn health_label(&self) -> String {
        let ja = self.lang == Lang::Ja;
        let n = self
            .activity
            .as_ref()
            .and_then(|a| a["nodes"].as_object())
            .map_or(0, |o| o.len());
        match state::extract_health(self.activity.as_ref()) {
            state::OverallHealth::Error => {
                if ja {
                    "異常あり".into()
                } else {
                    "ERROR".into()
                }
            }
            state::OverallHealth::Warning => {
                if ja {
                    format!("注意 · {n}台")
                } else {
                    format!("WARN · {n}")
                }
            }
            state::OverallHealth::Paused => {
                if ja {
                    "一時停止中".into()
                } else {
                    "PAUSED".into()
                }
            }
            state::OverallHealth::Frozen => {
                if ja {
                    "凍結中".into()
                } else {
                    "FROZEN".into()
                }
            }
            state::OverallHealth::Ok => {
                if ja {
                    format!("稼働中 · {n}台")
                } else {
                    format!("LIVE · {n}")
                }
            }
            state::OverallHealth::Offline => {
                if ja {
                    "オフライン".into()
                } else {
                    "OFFLINE".into()
                }
            }
        }
    }

    pub(super) fn build_session_rows(&self, filter: &str) -> Vec<SessionRow> {
        let Some(act) = &self.activity else {
            return Vec::new();
        };
        let self_node = act["self_node"].as_str().unwrap_or("");
        let (exact, free): (Vec<_>, Vec<_>) =
            filter.split_whitespace().partition(|s| s.starts_with('#'));
        let needle = free.join(" ").to_ascii_lowercase();
        let matches = |fields: &[&str]| {
            needle.is_empty()
                || fields
                    .iter()
                    .any(|f| f.to_ascii_lowercase().contains(&needle))
        };
        let mut used = BTreeSet::new();
        let mut rows = Vec::new();
        let mut seen_nodes = BTreeSet::new();

        if let Some(sessions) = act["sessions"].as_array() {
            for s in sessions {
                let address = s["address"].as_str().unwrap_or("").to_owned();
                let node = s["node"].as_str().unwrap_or("").to_owned();
                let app = s["agent"].as_str().unwrap_or("").to_owned();
                let delivery = s["delivery"].as_str().unwrap_or("inbox_only").to_owned();
                let banner = s["banner"].as_str().unwrap_or("").to_owned();
                let tags = s["tags"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                if !node.is_empty() {
                    seen_nodes.insert(node.clone());
                }
                let labels = s["session_tags"].as_array().map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|t| format!("#{t}"))
                        .collect::<Vec<_>>()
                });
                if !exact
                    .iter()
                    .all(|q| labels.as_ref().is_some_and(|v| v.iter().any(|t| t == q)))
                {
                    continue;
                }
                let session_tags = labels.map(|v| v.join(" "));
                if !matches(&[
                    &node,
                    &app,
                    &delivery,
                    &banner,
                    &address,
                    &tags,
                    session_tags.as_deref().unwrap_or_default(),
                ]) {
                    continue;
                }
                let key = if address.is_empty() {
                    format!("session:{node}:{app}:{banner}")
                } else {
                    format!("session:{address}")
                };
                rows.push(SessionRow {
                    id: stable_row_id(&key, &mut used),
                    is_self: node == self_node,
                    is_node_placeholder: false,
                    session_tags,
                    address,
                    node,
                    app,
                    delivery,
                    banner,
                    tags,
                });
            }
        }

        if let Some(nodes) = act["nodes"].as_object() {
            for (node, info) in nodes {
                if !exact.is_empty() || seen_nodes.contains(node) {
                    continue;
                }
                let tags = info["tags"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                let banner = info["description"].as_str().unwrap_or("").to_owned();
                let mailboxes = info["mailboxes"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                if !matches(&[node, &banner, &tags, &mailboxes]) {
                    continue;
                }
                rows.push(SessionRow {
                    id: stable_row_id(&format!("node:{node}"), &mut used),
                    address: mailboxes,
                    node: node.clone(),
                    app: "-".into(),
                    delivery: "online".into(),
                    banner,
                    tags,
                    is_self: node == self_node,
                    is_node_placeholder: true,
                    session_tags: None,
                });
            }
        }
        rows
    }

    pub(super) fn build_session_detail(&self, row: Option<&SessionRow>) -> Vec<Record<Id>> {
        let ja = self.lang == Lang::Ja;
        let nodes = self
            .activity
            .as_ref()
            .and_then(|a| a["nodes"].as_object())
            .map_or(0, |o| o.len());
        let Some(row) = row else {
            return kv_records([
                (if ja { "健全性" } else { "Health" }, self.health_label()),
                (
                    if ja { "オンライン端末" } else { "Nodes" },
                    nodes.to_string(),
                ),
                (
                    if ja { "セッション" } else { "Sessions" },
                    self.session_rows.len().to_string(),
                ),
            ]);
        };
        let node_lbl = if row.is_self {
            if ja {
                format!("{} (自端末)", row.node)
            } else {
                format!("{} (this)", row.node)
            }
        } else {
            row.node.clone()
        };
        let banner = if row.banner.is_empty() {
            "-".into()
        } else {
            row.banner.clone()
        };
        let tags = if row.tags.is_empty() {
            "-".into()
        } else {
            row.tags.clone()
        };
        let addr_key = if row.is_node_placeholder {
            if ja {
                "メールボックス"
            } else {
                "Mailboxes"
            }
        } else if ja {
            "アドレス"
        } else {
            "Address"
        };
        kv_records([
            (if ja { "端末" } else { "Node" }, node_lbl),
            (if ja { "アプリ" } else { "App" }, row.app.clone()),
            (if ja { "配信" } else { "Delivery" }, row.delivery.clone()),
            (addr_key, row.address.clone()),
            (if ja { "バナー" } else { "Banner" }, banner),
            (
                if ja { "担当タグ" } else { "Session tags" },
                match row.session_tags.as_deref() {
                    Some("") => "-".into(),
                    Some(tags) => tags.to_owned(),
                    None if row.is_node_placeholder => "-".into(),
                    None => if ja { "不明" } else { "Unknown" }.into(),
                },
            ),
            (if ja { "端末タグ" } else { "Node tags" }, tags),
        ])
    }

    pub(super) fn build_log_rows(&self, filter: &str) -> Vec<LogRow> {
        let ja = self.lang == Lang::Ja;
        let needle = filter.trim().to_ascii_lowercase();
        let matches = |row: &LogRow| {
            needle.is_empty()
                || row.level.to_ascii_lowercase().contains(&needle)
                || row.category.to_ascii_lowercase().contains(&needle)
                || row.summary.to_ascii_lowercase().contains(&needle)
                || row.detail.to_ascii_lowercase().contains(&needle)
                || row
                    .app
                    .as_deref()
                    .is_some_and(|a| a.to_ascii_lowercase().contains(&needle))
                || row
                    .request_id
                    .as_deref()
                    .is_some_and(|r| r.to_ascii_lowercase().contains(&needle))
        };
        let mut used = BTreeSet::new();
        let mut out = Vec::new();
        let mut push_if = |row: LogRow| {
            if matches(&row) {
                out.push(row);
            }
        };

        if let Some(act) = &self.activity {
            if let Some(issues) = act["adapter_issues"].as_array() {
                for issue in issues {
                    let app = issue["app"].as_str().unwrap_or("unknown");
                    let kind = issue["kind"].as_str().unwrap_or("deferred");
                    let detail = issue["detail"].as_str().unwrap_or("");
                    let at = issue["at"].as_i64().unwrap_or(0);
                    let count = issue["count"].as_u64().unwrap_or(1);
                    let level = if matches!(kind, "uncertain" | "config_error") {
                        "ERROR"
                    } else {
                        "WARN"
                    };
                    push_if(LogRow {
                        id: stable_row_id(&format!("issue:{app}:{kind}"), &mut used),
                        level: level.into(),
                        time_str: format_time_hms(at),
                        category: "adapter".into(),
                        summary: format!("{app} [{kind}] (x{count})"),
                        detail: detail.to_owned(),
                        app: Some(app.to_owned()),
                        request_id: None,
                        count: Some(count),
                        pinned: true,
                    });
                }
            }

            let uncertain = act["status"]["drain"]["uncertain"].as_u64().unwrap_or(0);
            if uncertain > 0 {
                push_if(LogRow {
                    id: stable_row_id("status:uncertain", &mut used),
                    level: "ERROR".into(),
                    time_str: format_time_hms(act["as_of"].as_i64().unwrap_or(0)),
                    category: "drain".into(),
                    summary: if ja {
                        format!("不確定配信が {uncertain} 件あります")
                    } else {
                        format!("{uncertain} uncertain delivery item(s)")
                    },
                    detail: if ja {
                        "「未解決を確認」または un-agent-link recover で確認してください。".into()
                    } else {
                        "Use 'Check unresolved' or run un-agent-link recover.".into()
                    },
                    app: None,
                    request_id: None,
                    count: Some(uncertain),
                    pinned: true,
                });
            }

            let stalled = act["status"]["stalled_notices"].as_u64().unwrap_or(0);
            if stalled > 0 {
                push_if(LogRow {
                    id: stable_row_id("status:stalled", &mut used),
                    level: "WARN".into(),
                    time_str: format_time_hms(act["as_of"].as_i64().unwrap_or(0)),
                    category: "notice".into(),
                    summary: if ja {
                        format!("滞留中の通知が {stalled} 件あります")
                    } else {
                        format!("{stalled} stalled pending notice(s)")
                    },
                    detail: if ja {
                        "受信側アプリが応答待ちまたはオフラインの可能性があります。".into()
                    } else {
                        "Recipient application may be offline or waiting for manual inbox read."
                            .into()
                    },
                    app: None,
                    request_id: None,
                    count: Some(stalled),
                    pinned: true,
                });
            }

            let expired = act["status"]["expired_unanswered"].as_u64().unwrap_or(0);
            if expired > 0 {
                push_if(LogRow {
                    id: stable_row_id("status:expired", &mut used),
                    level: "WARN".into(),
                    time_str: format_time_hms(act["as_of"].as_i64().unwrap_or(0)),
                    category: "expired".into(),
                    summary: if ja {
                        format!("期限切れ未応答が {expired} 件あります")
                    } else {
                        format!("{expired} expired unanswered consultation(s)")
                    },
                    detail: if ja {
                        "再送が必要な場合は送信元から新たに依頼してください。".into()
                    } else {
                        "Resubmit from sender if still required.".into()
                    },
                    app: None,
                    request_id: None,
                    count: Some(expired),
                    pinned: true,
                });
            }
        }

        if let Some(entries) = self
            .unresolved
            .as_ref()
            .and_then(|u| u["entries"].as_array())
        {
            for e in entries {
                let id_str = e["id"].as_str().unwrap_or("");
                let mut flags = Vec::new();
                if e["uncertain"] == true {
                    flags.push("uncertain");
                }
                if e["unanswered"] == true {
                    flags.push("unanswered");
                }
                if e["unread_reply"] == true {
                    flags.push("unread_reply");
                }
                if e["pending_transfer"] == true {
                    flags.push("pending_transfer");
                }
                if e["expired"] == true {
                    flags.push("expired");
                }
                let flag_text = if flags.is_empty() {
                    "open".into()
                } else {
                    flags.join(", ")
                };
                push_if(LogRow {
                    id: stable_row_id(&format!("unresolved:{id_str}"), &mut used),
                    level: if e["uncertain"] == true {
                        "ERROR".into()
                    } else {
                        "WARN".into()
                    },
                    time_str: "--:--:--".into(),
                    category: "unresolved".into(),
                    summary: format!("{id_str} [{flag_text}]"),
                    detail: format!("un-agent-link recover {id_str}"),
                    app: None,
                    request_id: (!id_str.is_empty()).then(|| id_str.to_owned()),
                    count: None,
                    pinned: true,
                });
            }
        }

        if let Some(attention) = self.activity.as_ref().and_then(|a| a.get("attention")) {
            if let Some(summary) = attention["digest"].as_object() {
                for (intent, n) in summary {
                    let count = n.as_u64().unwrap_or(0);
                    let label = if ja {
                        match intent.as_str() {
                            "share" => "共有",
                            "decision" => "判断依頼",
                            "task" => "作業",
                            _ => "質問",
                        }
                    } else {
                        intent
                    };
                    let title = if ja {
                        format!("{label} · 未受領 {count} 件")
                    } else {
                        format!("{label} · {count} unacknowledged")
                    };
                    push_if(LogRow {
                        id: stable_row_id(&format!("digest:{intent}"), &mut used),
                        level: "INFO".into(),
                        time_str: String::new(),
                        category: if ja { "まとめ" } else { "Digest" }.into(),
                        summary: title.clone(),
                        detail: title,
                        app: None,
                        request_id: None,
                        count: Some(count),
                        pinned: false,
                    });
                }
            }
            if attention["display_has_more"] == true {
                let title = if ja {
                    "最新100件を表示中。続きは受信箱へ"
                } else {
                    "Showing the latest 100. Check inbox for more."
                }
                .to_owned();
                push_if(LogRow {
                    id: stable_row_id("more-notices", &mut used),
                    level: "INFO".into(),
                    time_str: String::new(),
                    category: "Inbox".into(),
                    summary: title.clone(),
                    detail: title,
                    app: None,
                    request_id: None,
                    count: None,
                    pinned: false,
                });
            }
            if let Some(rows) = attention["display"].as_array() {
                for item in rows {
                    let Some(id) = item["id"].as_str() else {
                        continue;
                    };
                    let text = format!(
                        "{} → {}",
                        item["intent"].as_str().unwrap_or(""),
                        item["owner"].as_str().unwrap_or("")
                    );
                    push_if(LogRow {
                        id: stable_row_id(&format!("display:{id}"), &mut used),
                        level: "INFO".into(),
                        time_str: String::new(),
                        category: if ja { "受信" } else { "Inbox" }.into(),
                        summary: text.clone(),
                        detail: text,
                        app: None,
                        request_id: Some(id.into()),
                        count: None,
                        pinned: false,
                    });
                }
            }
            for kind in ["jobs", "tracking"] {
                let Some(rows) = attention[kind].as_array() else {
                    continue;
                };
                for item in rows {
                    let field = |key: &str| item[key].as_str().unwrap_or("");
                    let job = kind == "jobs";
                    let state = field(if job { "state" } else { "phase" });
                    let label = match (ja, state) {
                        (true, "running") => "実行中",
                        (true, "success") => "成功",
                        (true, "failure") => "失敗",
                        (true, "cancelled") => "中止",
                        (true, "accepted") => "引受済み",
                        (true, "waiting_external") => "外部待ち",
                        (true, "waiting_decision") => "判断待ち",
                        (true, "completed") => "完了",
                        (false, "waiting_external") => "Waiting for external work",
                        (false, "waiting_decision") => "Waiting for decision",
                        _ => state,
                    };
                    let name = if job {
                        format!(
                            "{} / {} #{}",
                            field("source"),
                            field("run"),
                            item["attempt"]
                        )
                    } else {
                        field("id").to_owned()
                    };
                    let summary = format!("{label} · {name}");
                    let mut detail = format!("{summary} · {}", field("owner"));
                    if let Some(next) = item["next"].as_str() {
                        detail.push_str(&format!(" → {next}"));
                    }
                    if let Some(status) = item["notification"].as_str() {
                        detail.push_str(&format!(" · {status}"));
                    }
                    push_if(LogRow {
                        id: stable_row_id(&format!("{kind}:{name}"), &mut used),
                        level: if state == "failure" { "WARN" } else { "INFO" }.into(),
                        time_str: format_time_hms(item["at"].as_i64().unwrap_or_default()),
                        category: if job {
                            "CI"
                        } else if ja {
                            "担当"
                        } else {
                            "Work"
                        }
                        .into(),
                        summary,
                        detail,
                        app: None,
                        request_id: item[if job { "alert" } else { "id" }]
                            .as_str()
                            .map(str::to_owned),
                        count: None,
                        pinned: false,
                    });
                }
            }
        }
        let recent_log = self
            .activity
            .as_ref()
            .and_then(|a| a["recent_log"].as_array());
        if let Some(logs) = recent_log
            && !logs.is_empty()
        {
            for (idx, item) in logs.iter().enumerate().rev() {
                let at = item["at"].as_i64().unwrap_or(0);
                let level = item["level"]
                    .as_str()
                    .unwrap_or("info")
                    .to_ascii_uppercase();
                let category = item["category"].as_str().unwrap_or("log").to_owned();
                let summary = item["summary"].as_str().unwrap_or("").to_owned();
                let app = item["app"].as_str().map(str::to_owned);
                let request_id = item["request_id"].as_str().map(str::to_owned);
                let key = format!("audit:{idx}:{at}:{category}:{summary}");
                push_if(LogRow {
                    id: stable_row_id(&key, &mut used),
                    level,
                    time_str: format_time_hms(at),
                    category,
                    detail: summary.clone(),
                    summary,
                    app,
                    request_id,
                    count: None,
                    pinned: false,
                });
            }
        } else if let Some(events) = self.activity.as_ref().and_then(|a| a["events"].as_array()) {
            for ev in events.iter().rev() {
                let seq = ev["seq"].as_u64().unwrap_or(0);
                let id_str = ev["id"].as_str().unwrap_or("");
                let from = ev["from"].as_str().unwrap_or("");
                let to = ev["to"].as_str().unwrap_or("");
                let kind = ev["kind"].as_str().unwrap_or("ask");
                let ts = ev["timestamp"].as_i64().unwrap_or(0);
                let summary = format!("{from} -> {to} [{kind}]");
                push_if(LogRow {
                    id: stable_row_id(&format!("ev:{seq}:{id_str}:{kind}"), &mut used),
                    level: "INFO".into(),
                    time_str: format_time_hms(ts),
                    category: "traffic".into(),
                    detail: summary.clone(),
                    summary,
                    app: None,
                    request_id: (!id_str.is_empty()).then(|| id_str.to_owned()),
                    count: None,
                    pinned: false,
                });
            }
        }
        out
    }

    pub(super) fn build_log_detail(&self, row: Option<&LogRow>) -> Vec<Record<Id>> {
        let ja = self.lang == Lang::Ja;
        let Some(row) = row else {
            return kv_records([
                (if ja { "健全性" } else { "Health" }, self.health_label()),
                (
                    if ja { "ログ件数" } else { "Entries" },
                    self.log_rows.len().to_string(),
                ),
            ]);
        };
        let mut items = vec![
            (if ja { "種別" } else { "Level" }, row.level.clone()),
            (if ja { "時刻" } else { "Time" }, row.time_str.clone()),
            (if ja { "分類" } else { "Category" }, row.category.clone()),
            (
                if ja { "アプリ" } else { "App" },
                row.app.clone().unwrap_or_else(|| "-".into()),
            ),
            (
                if ja {
                    "リクエスト ID"
                } else {
                    "Request ID"
                },
                row.request_id.clone().unwrap_or_else(|| "-".into()),
            ),
            (if ja { "概要" } else { "Summary" }, row.summary.clone()),
            (if ja { "詳細" } else { "Detail" }, row.detail.clone()),
        ];
        if let Some(c) = row.count {
            items.push((if ja { "回数" } else { "Count" }, c.to_string()));
        }
        if let Some(id) = &row.request_id {
            items.push((
                if ja { "復旧コマンド" } else { "Command" },
                format!("un-agent-link recover {id}"),
            ));
        }
        kv_records(items)
    }

    pub(super) fn compute_mcp_preview(&self) -> McpPreviewData {
        let ja = self.lang == Lang::Ja;
        let dir = Path::new(self.draft_folder.trim());
        let app = self.selected_app;
        let file_str = self.mcp_file_path.trim();
        let file = Path::new(file_str);
        let status = state::inspect_mcp_status(dir, app, file);
        let agent = if app == "claude-desktop" {
            "claude"
        } else {
            app
        };
        let toml = app == "codex" || file.extension().is_some_and(|e| e == "toml");
        let copy_snippet = mcp_register::print_snippet(dir, agent, toml).unwrap_or_default();

        let mut lines = Vec::new();
        match &status {
            state::McpAppStatus::Missing | state::McpAppStatus::NotRegistered => {
                if !state::can_preview_mcp(file_str, false) {
                    lines.push(if ja {
                        "設定ファイルパスを入力してください".into()
                    } else {
                        "Enter a settings file path".into()
                    });
                } else {
                    match mcp_register::change(dir, app, "diff", file) {
                        Ok(v) => {
                            lines.push(if ja {
                                format!("{file_str} へ以下を追記します:")
                            } else {
                                format!("Will add to {file_str}:")
                            });
                            if let Some(entry) = v["entry"].as_str() {
                                for line in entry.lines() {
                                    lines.push(format!("+ {line}"));
                                }
                            }
                        }
                        Err(e) => {
                            lines.push(format!("! {e}"));
                        }
                    }
                }
            }
            state::McpAppStatus::Registered => {
                lines.push(if ja {
                    "✓ 登録済み — 適用中の設定:".into()
                } else {
                    "✓ Registered — active entry:".into()
                });
                for line in copy_snippet.lines() {
                    lines.push(format!("  {line}"));
                }
            }
            state::McpAppStatus::Conflict(reason) => {
                lines.push(if ja {
                    "! 競合を検出 — 既存ファイルは保護され未変更です".into()
                } else {
                    "! Conflict — existing file left untouched".into()
                });
                lines.push(format!("! {reason}"));
                lines.push(if ja {
                    "「設定を上書き修復」で un-agent-link の設定だけ更新できます（他の設定は保持されます）".into()
                } else {
                    "Click 'Overwrite & repair' to update only the un-agent-link entry (other settings are preserved)".into()
                });
                if !copy_snippet.is_empty() {
                    lines.push(if ja {
                        "期待される設定:".into()
                    } else {
                        "Expected entry:".into()
                    });
                    for line in copy_snippet.lines() {
                        lines.push(format!("  {line}"));
                    }
                }
            }
        }

        McpPreviewData {
            status,
            lines,
            copy_snippet,
        }
    }

    fn app_records(&self) -> Vec<Record<Id>> {
        APPS.iter()
            .enumerate()
            .map(|(i, (id, name))| {
                let st = self
                    .mcp_statuses
                    .get(id)
                    .unwrap_or(&state::McpAppStatus::Missing);
                let path = if self.selected_app == *id && !self.mcp_file_path.trim().is_empty() {
                    self.mcp_file_path.trim().to_owned()
                } else {
                    default_mcp_path(id)
                };
                Record::new(
                    APP_ROW_BASE + i as Id,
                    [
                        (*name).to_owned(),
                        self.app_status_label(st).to_owned(),
                        path,
                    ],
                )
            })
            .collect()
    }

    fn app_info_records(&self) -> Vec<Record<Id>> {
        let ja = self.lang == Lang::Ja;
        let name = APPS
            .iter()
            .find(|(id, _)| *id == self.selected_app)
            .map_or(self.selected_app, |(_, n)| *n);
        let status_lbl = self.app_status_label(&self.mcp_preview.status).to_owned();
        let detail = match &self.mcp_preview.status {
            state::McpAppStatus::Conflict(r) => r.clone(),
            state::McpAppStatus::Registered => {
                if ja {
                    "一致する設定が反映済みです".into()
                } else {
                    "Matching entry is installed".into()
                }
            }
            state::McpAppStatus::NotRegistered => {
                if ja {
                    "設定ファイルに未登録です".into()
                } else {
                    "Entry not present in config file".into()
                }
            }
            state::McpAppStatus::Missing => {
                if ja {
                    "設定ファイルはまだ存在しません".into()
                } else {
                    "Settings file does not exist yet".into()
                }
            }
        };
        kv_records([
            (if ja { "アプリ" } else { "App" }, name.to_owned()),
            (if ja { "状態" } else { "Status" }, status_lbl),
            (if ja { "詳細" } else { "Detail" }, detail),
        ])
    }

    fn preview_records(&self) -> Vec<Record<Id>> {
        self.mcp_preview
            .lines
            .iter()
            .enumerate()
            .map(|(i, line)| Record::new(DETAIL_ROW_BASE + i as Id, [line.clone()]))
            .collect()
    }

    fn device_records(&self) -> Vec<Record<Id>> {
        let ja = self.lang == Lang::Ja;
        let s = &self.status;
        let node = s["node"].as_str().unwrap_or("-").to_owned();
        let role = if self.is_admin() {
            if ja { "管理者 (CA)" } else { "Admin (CA)" }
        } else if ja {
            "メンバー"
        } else {
            "Member"
        }
        .to_owned();
        let days = match s["certificate_days_left"].as_i64() {
            Some(d) if ja => format!("残り {d} 日"),
            Some(d) => format!("{d} days left"),
            None => "-".into(),
        };
        let epoch = s["cert_epoch"].as_u64().unwrap_or(0).to_string();
        let cluster_id = s["cluster_id"].as_str().unwrap_or("-").to_owned();
        let svc = if self.service_installed {
            if ja { "登録済み" } else { "Enabled" }
        } else if ja {
            "未登録"
        } else {
            "Disabled"
        }
        .to_owned();

        let mut rows = vec![
            (if ja { "この端末" } else { "This node" }, node),
            (if ja { "役割" } else { "Role" }, role),
            (if ja { "証明書" } else { "Certificate" }, days),
            (if ja { "証明書世代" } else { "Cert epoch" }, epoch),
            (if ja { "クラスタ ID" } else { "Cluster ID" }, cluster_id),
            (if ja { "自動起動" } else { "Autostart" }, svc),
            (
                if ja { "保存先" } else { "Profile dir" },
                self.draft_folder.clone(),
            ),
        ];
        if let Some(code) = &self.active_invite {
            rows.push((if ja { "招待コード" } else { "Invite code" }, code.clone()));
        }
        for w in &self.waiting_nodes {
            rows.push((
                if ja { "参加待ち" } else { "Waiting" },
                format!("{} ({})", w.node, w.confirm_code),
            ));
        }
        kv_records(rows)
    }

    pub(super) fn footer_notice(&self) -> Option<(Severity, String)> {
        if let Some((sev, msg)) = &self.info {
            return Some((*sev, msg.clone()));
        }
        if matches!(self.tab, Tab::Mesh | Tab::Log) {
            let ja = self.lang == Lang::Ja;
            let health = state::extract_health(self.activity.as_ref());
            let issue_count = self
                .activity
                .as_ref()
                .and_then(|a| a["adapter_issues"].as_array())
                .map_or(0, Vec::len);
            let uncertain = self
                .activity
                .as_ref()
                .and_then(|a| a["status"]["drain"]["uncertain"].as_u64())
                .unwrap_or(0);
            match health {
                state::OverallHealth::Error => {
                    let mut parts = Vec::new();
                    if issue_count > 0 {
                        parts.push(if ja {
                            format!("アダプタ異常 {issue_count} 件")
                        } else {
                            format!("{issue_count} adapter issue(s)")
                        });
                    }
                    if uncertain > 0 {
                        parts.push(if ja {
                            format!("不確定配信 {uncertain} 件")
                        } else {
                            format!("{uncertain} uncertain")
                        });
                    }
                    let body = if parts.is_empty() {
                        if ja {
                            "異常を検出しました".to_owned()
                        } else {
                            "Errors detected".to_owned()
                        }
                    } else {
                        parts.join(" / ")
                    };
                    let msg = if ja {
                        format!("{body}（「通信と異常ログ」で確認）")
                    } else {
                        format!("{body} (see Traffic & Log)")
                    };
                    return Some((Severity::Error, msg));
                }
                state::OverallHealth::Warning => {
                    let stalled = self
                        .activity
                        .as_ref()
                        .and_then(|a| a["status"]["stalled_notices"].as_u64())
                        .unwrap_or(0);
                    let expired = self
                        .activity
                        .as_ref()
                        .and_then(|a| a["status"]["expired_unanswered"].as_u64())
                        .unwrap_or(0);
                    let mut parts = Vec::new();
                    if issue_count > 0 {
                        parts.push(if ja {
                            format!("アダプタ遅延 {issue_count} 件")
                        } else {
                            format!("{issue_count} deferred")
                        });
                    }
                    if stalled > 0 {
                        parts.push(if ja {
                            format!("滞留通知 {stalled} 件")
                        } else {
                            format!("{stalled} stalled")
                        });
                    }
                    if expired > 0 {
                        parts.push(if ja {
                            format!("期限切れ未応答 {expired} 件")
                        } else {
                            format!("{expired} expired unanswered")
                        });
                    }
                    let body = if parts.is_empty() {
                        if ja {
                            "注意項目があります".to_owned()
                        } else {
                            "Warnings active".to_owned()
                        }
                    } else {
                        parts.join(" / ")
                    };
                    let msg = if ja {
                        format!("{body}（「通信と異常ログ」で確認）")
                    } else {
                        format!("{body} (see Traffic & Log)")
                    };
                    return Some((Severity::Warning, msg));
                }
                _ => {}
            }
        }
        None
    }

    pub(super) fn build_setup_form(&self) -> Form<Id> {
        let t = |k| self.t(k);
        let mut f = Form::new([
            input_ctl(
                INP_FOLDER,
                t("folder"),
                t("folderExample"),
                &self.draft_folder,
            )
            .full_row(),
            input_ctl(INP_NODE, t("node"), "", &self.draft_node).full_row(),
            action_ctl(ACT_CREATE, t("clusterCreate"), true, !self.busy).full_row(),
            input_ctl(INP_CODE, t("clusterJoinCode"), "482-917", &self.draft_code).full_row(),
            action_ctl(ACT_JOIN, t("clusterJoin"), false, !self.busy),
            action_ctl(ACT_WAIT, t("clusterWait"), false, !self.busy),
        ])
        .unwrap();
        f.columns(10., [Track::fill(1), Track::fill(1)]).unwrap();
        f
    }

    pub(super) fn build_mesh_form(&self) -> Form<Id> {
        let ja = self.lang == Lang::Ja;
        let rows: Vec<Record<Id>> = self
            .session_rows
            .iter()
            .map(|r| {
                Record::new(
                    r.id,
                    [
                        r.node.clone(),
                        r.app.clone(),
                        r.delivery.clone(),
                        if r.banner.is_empty() {
                            r.address.clone()
                        } else {
                            r.banner.clone()
                        },
                    ],
                )
            })
            .collect();
        let selected = self.session_rows.first().map(|r| r.id);
        let detail = self.build_session_detail(self.session_rows.first());
        let mut f = Form::new([
            input_ctl(
                INP_SESSION_FILTER,
                if ja { "検索" } else { "Filter" },
                if ja {
                    "端末・アプリ・バナー、または #製品 #担当"
                } else {
                    "Node, app, banner or #product #role"
                },
                &self.session_filter,
            ),
            Control::table(
                TBL_SESSIONS,
                [
                    Column::new(if ja { "端末" } else { "Node" }, 112.),
                    Column::new(if ja { "アプリ" } else { "App" }, 104.),
                    Column::new(if ja { "配信" } else { "Delivery" }, 100.),
                    Column::new(
                        if ja {
                            "バナー / アドレス"
                        } else {
                            "Banner / Address"
                        },
                        244.,
                    ),
                ],
                rows,
                selected,
                10,
            )
            .unwrap(),
            Control::table(
                TBL_SESSION_DETAIL,
                [
                    Column::new(if ja { "項目" } else { "Field" }, 110.),
                    Column::new(if ja { "値" } else { "Value" }, 280.),
                ],
                detail,
                None,
                6,
            )
            .unwrap(),
            action_ctl(
                ACT_COPY_ADDR,
                if ja {
                    "アドレスをコピー"
                } else {
                    "Copy address"
                },
                false,
                !self.session_rows.is_empty(),
            ),
        ])
        .unwrap();
        f.split(Split::new(TBL_SESSION_DETAIL, [320., 280.], Width::Ratio(0.55)).unwrap())
            .unwrap();
        f.focus_on(TBL_SESSIONS);
        f
    }

    pub(super) fn build_log_form(&self) -> Form<Id> {
        let ja = self.lang == Lang::Ja;
        let rows: Vec<Record<Id>> = self.log_rows.iter().map(log_row_record).collect();
        let selected = self.log_rows.first().map(|r| r.id);
        let detail = self.build_log_detail(self.log_rows.first());
        let online = self.activity.is_some();
        let mut f = Form::new([
            input_ctl(
                INP_LOG_FILTER,
                if ja { "検索" } else { "Filter" },
                if ja {
                    "種別・分類・内容で絞り込み"
                } else {
                    "Filter by level, category, summary"
                },
                &self.log_filter,
            ),
            Control::table(
                TBL_LOGS,
                [
                    Column::new(if ja { "種別" } else { "Level" }, 72.),
                    Column::new(if ja { "時刻" } else { "Time" }, 82.),
                    Column::new(if ja { "分類" } else { "Category" }, 94.),
                    Column::new(if ja { "概要" } else { "Summary" }, 302.),
                ],
                rows,
                selected,
                10,
            )
            .unwrap(),
            Control::table(
                TBL_LOG_DETAIL,
                [
                    Column::new(if ja { "項目" } else { "Field" }, 110.),
                    Column::new(if ja { "値" } else { "Value" }, 280.),
                ],
                detail,
                None,
                7,
            )
            .unwrap(),
            action_ctl(
                ACT_UNRESOLVED,
                if ja {
                    "未解決を確認"
                } else {
                    "Check unresolved"
                },
                false,
                online && !self.busy,
            ),
            action_ctl(
                ACT_COPY_LOG,
                if ja {
                    "詳細をコピー"
                } else {
                    "Copy detail"
                },
                false,
                !self.log_rows.is_empty(),
            ),
        ])
        .unwrap();
        f.split(Split::new(TBL_LOG_DETAIL, [320., 280.], Width::Ratio(0.55)).unwrap())
            .unwrap();
        f.focus_on(TBL_LOGS);
        f
    }

    pub(super) fn build_apps_form(&self) -> Form<Id> {
        let ja = self.lang == Lang::Ja;
        let sel_idx = APPS
            .iter()
            .position(|(id, _)| *id == self.selected_app)
            .unwrap_or(0);
        let can_apply =
            state::can_apply_mcp(&self.mcp_preview.status, &self.mcp_file_path, self.busy);
        let can_remove = state::can_remove_mcp(&self.mcp_preview.status, self.busy);
        let mut f = Form::new([
            Control::table(
                TBL_APPS,
                [
                    Column::new(if ja { "アプリ" } else { "App" }, 112.),
                    Column::new(if ja { "状態" } else { "Status" }, 92.),
                    Column::new(
                        if ja {
                            "設定ファイル"
                        } else {
                            "Config path"
                        },
                        216.,
                    ),
                ],
                self.app_records(),
                Some(APP_ROW_BASE + sel_idx as Id),
                4,
            )
            .unwrap(),
            Control::table(
                TBL_APP_INFO,
                [
                    Column::new(if ja { "項目" } else { "Field" }, 92.),
                    Column::new(if ja { "値" } else { "Value" }, 260.),
                ],
                self.app_info_records(),
                None,
                3,
            )
            .unwrap(),
            input_ctl(
                INP_MCP_FILE,
                self.t("file"),
                self.t("fileHint"),
                &self.mcp_file_path,
            ),
            Control::table(
                TBL_MCP_PREVIEW,
                [Column::new(
                    if ja {
                        "インライン差分 / 適用内容プレビュー"
                    } else {
                        "Inline diff / configuration preview"
                    },
                    420.,
                )],
                self.preview_records(),
                None,
                6,
            )
            .unwrap(),
            action_ctl(
                ACT_MCP_APPLY,
                if matches!(self.mcp_preview.status, state::McpAppStatus::Conflict(_)) {
                    if ja {
                        "設定を上書き修復"
                    } else {
                        "Overwrite & repair"
                    }
                } else {
                    self.t("apply")
                },
                true,
                can_apply,
            ),
            #[cfg(windows)]
            action_ctl(
                WAKE_ON,
                if ja {
                    "Claude 全会話の自動起床を有効化（モデル使用）"
                } else {
                    "Enable Claude wake for all chats (uses credits)"
                },
                false,
                self.selected_app == "claude" && can_remove,
            ),
            #[cfg(windows)]
            action_ctl(
                WAKE_OFF,
                if ja {
                    "Claude 全会話の自動起床を解除"
                } else {
                    "Disable Claude wake for all chats"
                },
                false,
                self.selected_app == "claude" && !self.busy,
            ),
            action_ctl(ACT_MCP_REMOVE, self.t("removeMcp"), false, can_remove),
            action_ctl(
                ACT_COPY_SNIPPET,
                if ja {
                    "スニペットをコピー"
                } else {
                    "Copy snippet"
                },
                false,
                !self.mcp_preview.copy_snippet.is_empty(),
            ),
        ])
        .unwrap();
        f.split(Split::new(INP_MCP_FILE, [310., 310.], Width::Ratio(0.46)).unwrap())
            .unwrap();
        f.focus_on(TBL_APPS);
        f
    }

    pub(super) fn build_settings_form(&self) -> Form<Id> {
        let ja = self.lang == Lang::Ja;
        let is_admin = self.is_admin();
        let renew_label = match (is_admin, ja) {
            (true, true) => "全ノードの証明書を更新",
            (true, false) => "Renew all node certs",
            (false, true) => "この端末の証明書を更新",
            (false, false) => "Renew this node cert",
        };
        let svc_label = match (self.service_installed, ja) {
            (true, true) => "自動起動を解除",
            (true, false) => "Remove autostart",
            (false, true) => "自動起動を登録",
            (false, false) => "Enable autostart",
        };
        let approve_label = if let Some(first) = self.waiting_nodes.first() {
            format!(
                "{}: {} ({})",
                self.t("clusterApprove"),
                first.node,
                first.confirm_code
            )
        } else {
            self.t("clusterApprove").to_owned()
        };
        let themes = [
            Choice::new(OPT_THEME_MOON, if ja { "月食 (Moon)" } else { "Moon" }),
            Choice::new(OPT_THEME_LIGHT, if ja { "ライト (Day)" } else { "Light" }),
            Choice::new(OPT_THEME_DARK, if ja { "ダーク (Night)" } else { "Dark" }),
            Choice::new(
                OPT_THEME_SYSTEM,
                if ja { "OS に合わせる" } else { "System" },
            ),
        ];

        let mut controls = vec![
            Control::table(
                TBL_DEVICES,
                [
                    Column::new(if ja { "項目" } else { "Field" }, 116.),
                    Column::new(if ja { "値" } else { "Value" }, 284.),
                ],
                self.device_records(),
                None,
                7,
            )
            .unwrap(),
        ];
        if is_admin {
            controls.push(action_ctl(
                ACT_INVITE,
                self.t("clusterInvite"),
                true,
                !self.busy,
            ));
            controls.push(action_ctl(
                ACT_SCAN,
                self.t("clusterScan"),
                false,
                !self.busy,
            ));
            controls.push(action_ctl(
                ACT_APPROVE,
                approve_label,
                true,
                !self.busy && !self.waiting_nodes.is_empty(),
            ));
        }
        controls.push(action_ctl(
            ACT_RENEW_CERTS,
            renew_label,
            !is_admin,
            !self.busy,
        ));
        controls
            .push(Control::radio(RAD_THEME, themes, Some(self.theme_pref.option_id())).unwrap());
        if self.japanese {
            let langs = [
                Choice::new(OPT_LANG_JA, self.t("langJa")),
                Choice::new(OPT_LANG_EN, self.t("langEn")),
            ];
            let cur = if self.lang == Lang::Ja {
                OPT_LANG_JA
            } else {
                OPT_LANG_EN
            };
            controls.push(Control::radio(RAD_LANG, langs, Some(cur)).unwrap());
        }
        controls.push(action_ctl(ACT_SERVICE, svc_label, false, !self.busy));
        controls.push(action_ctl(
            ACT_REFRESH_SETTINGS,
            self.t("refresh"),
            false,
            !self.busy,
        ));

        let mut f = Form::new(controls).unwrap();
        f.split(Split::new(RAD_THEME, [330., 260.], Width::Ratio(0.55)).unwrap())
            .unwrap();
        f
    }

    pub(super) fn build_workspace(&self) -> (Form<Id>, Workspace<Id>) {
        let ja = self.lang == Lang::Ja;
        let root = self.build_mesh_form();
        let mut ws = Workspace::new(
            TAB_MESH,
            if ja {
                "メッシュとセッション"
            } else {
                "Mesh & Sessions"
            },
        );
        ws.add_tab(
            TAB_LOG,
            if ja {
                "通信と異常ログ"
            } else {
                "Traffic & Log"
            },
            self.build_log_form(),
        )
        .unwrap();
        ws.add_tab(
            TAB_APPS,
            if ja { "AI アプリ連携" } else { "AI Apps" },
            self.build_apps_form(),
        )
        .unwrap();
        ws.add_tab(
            TAB_SETTINGS,
            if ja {
                "端末と設定"
            } else {
                "Devices & Settings"
            },
            self.build_settings_form(),
        )
        .unwrap();
        ws.toolbar([
            Tool::new(Action::new(TOOL_HEALTH, self.health_label()), 176., 20)
                .unwrap()
                .pinned(),
            Tool::new(Action::new(TOOL_INTAKE, self.t("livePause")), 152., 15)
                .unwrap()
                .pinned(),
            Tool::new(Action::new(TOOL_REFRESH, self.t("refresh")), 112., 10).unwrap(),
            Tool::new(
                Action::new(
                    TOOL_RESET_SPLIT,
                    if ja { "分割を戻す" } else { "Reset split" },
                ),
                128.,
                1,
            )
            .unwrap(),
        ])
        .unwrap();
        ws.context(
            TBL_SESSIONS,
            [Action::new(
                CTX_COPY_ADDR,
                if ja {
                    "アドレスをコピー"
                } else {
                    "Copy address"
                },
            )],
        )
        .unwrap();
        ws.context(
            TBL_LOGS,
            [Action::new(
                CTX_COPY_LOG,
                if ja {
                    "詳細をコピー"
                } else {
                    "Copy detail"
                },
            )],
        )
        .unwrap();
        ws.context(
            TBL_APPS,
            [Action::new(
                CTX_COPY_PATH,
                if ja {
                    "パスをコピー"
                } else {
                    "Copy path"
                },
            )],
        )
        .unwrap();
        self.sync_toolbar(&mut ws);
        (root, ws)
    }

    pub(super) fn sync_toolbar(&self, ws: &mut Workspace<Id>) {
        ws.set_tool_label(TOOL_HEALTH, self.health_label());
        ws.set_tool_enabled(TOOL_HEALTH, true);
        let intake = state::extract_intake_mode(self.activity.as_ref());
        let (intake_label, intake_enabled) = if intake.can_pause() {
            (self.t("livePause"), !self.busy)
        } else if intake.can_resume() {
            (self.t("liveResume"), !self.busy)
        } else {
            (self.t("livePause"), false)
        };
        ws.set_tool_label(TOOL_INTAKE, intake_label);
        ws.set_tool_enabled(TOOL_INTAKE, intake_enabled);
        ws.set_tool_enabled(TOOL_REFRESH, !self.busy);
    }

    pub(super) fn sync_mesh_form(&mut self, form: &mut Form<Id>) {
        if let Some(f) = form.field(INP_SESSION_FILTER) {
            self.session_filter = f.value().to_owned();
        }
        self.session_rows = self.build_session_rows(&self.session_filter);
        let rows: Vec<Record<Id>> = self
            .session_rows
            .iter()
            .map(|r| {
                Record::new(
                    r.id,
                    [
                        r.node.clone(),
                        r.app.clone(),
                        r.delivery.clone(),
                        if r.banner.is_empty() {
                            r.address.clone()
                        } else {
                            r.banner.clone()
                        },
                    ],
                )
            })
            .collect();
        let _ = form.replace_records(TBL_SESSIONS, rows);
        let sel = form.selected(TBL_SESSIONS);
        let current = sel
            .and_then(|id| self.session_rows.iter().find(|r| r.id == id))
            .or_else(|| self.session_rows.first());
        let _ = form.replace_records(TBL_SESSION_DETAIL, self.build_session_detail(current));
        form.set_enabled(ACT_COPY_ADDR, current.is_some());
    }

    pub(super) fn sync_log_form(&mut self, form: &mut Form<Id>) {
        if let Some(f) = form.field(INP_LOG_FILTER) {
            self.log_filter = f.value().to_owned();
        }
        self.log_rows = self.build_log_rows(&self.log_filter);
        let rows: Vec<Record<Id>> = self.log_rows.iter().map(log_row_record).collect();
        let _ = form.replace_records(TBL_LOGS, rows);
        let sel = form.selected(TBL_LOGS);
        let current = sel
            .and_then(|id| self.log_rows.iter().find(|r| r.id == id))
            .or_else(|| self.log_rows.first());
        let _ = form.replace_records(TBL_LOG_DETAIL, self.build_log_detail(current));
        form.set_enabled(ACT_UNRESOLVED, self.activity.is_some() && !self.busy);
        form.set_enabled(ACT_COPY_LOG, current.is_some());
    }

    pub(super) fn sync_apps_form(&mut self, form: &mut Form<Id>) {
        if let Some(f) = form.field(INP_MCP_FILE) {
            self.mcp_file_path = f.value().to_owned();
        }
        self.refresh_mcp_statuses();
        self.mcp_preview = self.compute_mcp_preview();
        let _ = form.replace_records(TBL_APPS, self.app_records());
        let _ = form.replace_records(TBL_APP_INFO, self.app_info_records());
        let _ = form.replace_records(TBL_MCP_PREVIEW, self.preview_records());
        let ja = self.lang == Lang::Ja;
        form.set_action_label(
            ACT_MCP_APPLY,
            if matches!(self.mcp_preview.status, state::McpAppStatus::Conflict(_)) {
                if ja {
                    "設定を上書き修復"
                } else {
                    "Overwrite & repair"
                }
            } else {
                self.t("apply")
            },
        );
        form.set_enabled(
            ACT_MCP_APPLY,
            state::can_apply_mcp(&self.mcp_preview.status, &self.mcp_file_path, self.busy),
        );
        form.set_enabled(
            ACT_MCP_REMOVE,
            state::can_remove_mcp(&self.mcp_preview.status, self.busy),
        );
        #[cfg(windows)]
        {
            form.set_enabled(
                WAKE_ON,
                self.selected_app == "claude"
                    && state::can_remove_mcp(&self.mcp_preview.status, self.busy),
            );
            form.set_enabled(WAKE_OFF, self.selected_app == "claude" && !self.busy);
        }
        form.set_enabled(ACT_COPY_SNIPPET, !self.mcp_preview.copy_snippet.is_empty());
    }

    pub(super) fn sync_settings_form(&mut self, form: &mut Form<Id>) {
        let ja = self.lang == Lang::Ja;
        let _ = form.replace_records(TBL_DEVICES, self.device_records());
        if self.is_admin() {
            let approve_label = if let Some(first) = self.waiting_nodes.first() {
                format!(
                    "{}: {} ({})",
                    self.t("clusterApprove"),
                    first.node,
                    first.confirm_code
                )
            } else {
                self.t("clusterApprove").to_owned()
            };
            form.set_action_label(ACT_APPROVE, approve_label);
            form.set_enabled(ACT_APPROVE, !self.busy && !self.waiting_nodes.is_empty());
            form.set_enabled(ACT_INVITE, !self.busy);
            form.set_enabled(ACT_SCAN, !self.busy);
        }
        let svc_label = match (self.service_installed, ja) {
            (true, true) => "自動起動を解除",
            (true, false) => "Remove autostart",
            (false, true) => "自動起動を登録",
            (false, false) => "Enable autostart",
        };
        form.set_action_label(ACT_SERVICE, svc_label);
        form.set_enabled(ACT_RENEW_CERTS, !self.busy);
        form.set_enabled(ACT_SERVICE, !self.busy);
        form.set_enabled(ACT_REFRESH_SETTINGS, !self.busy);
    }

    pub(super) fn sync_active_tab(&mut self, form: &mut Form<Id>) {
        match self.tab {
            Tab::Setup => {}
            Tab::Mesh => self.sync_mesh_form(form),
            Tab::Log => self.sync_log_form(form),
            Tab::Apps => self.sync_apps_form(form),
            Tab::Settings => self.sync_settings_form(form),
        }
    }

    fn apply_reply(&mut self, job: Option<Job>, res: Result<ReplyPayload, String>) -> bool {
        let keep_busy = matches!(
            res,
            Ok(ReplyPayload::InviteCode(_)
                | ReplyPayload::WaitingConfirm(_)
                | ReplyPayload::ActivityTick(_))
        );
        if !keep_busy {
            self.busy = false;
        }
        let mut entered_workspace = false;
        match res {
            Ok(ReplyPayload::Status(st, act)) => {
                self.status = st;
                if act.is_some() {
                    self.activity = act;
                }
                if self.tab == Tab::Setup {
                    self.tab = Tab::Mesh;
                    entered_workspace = true;
                }
                self.active_invite = None;
                self.waiting_confirm = None;
                let msg = match job {
                    Some(Job::Create) => self.t("clusterCreated"),
                    Some(Job::Join | Job::Wait) => self.t("clusterJoined"),
                    _ => self.t("ready"),
                };
                self.info = Some((Severity::Success, msg.into()));
            }
            Ok(ReplyPayload::SetupCompleted {
                status,
                activity,
                service_installed,
                service_warning,
            }) => {
                self.status = status;
                if activity.is_some() {
                    self.activity = activity;
                }
                self.service_installed = service_installed;
                if self.tab == Tab::Setup {
                    self.tab = Tab::Mesh;
                    entered_workspace = true;
                }
                self.active_invite = None;
                self.waiting_confirm = None;
                let base = match job {
                    Some(Job::Create) => self.t("clusterCreated"),
                    Some(Job::Join | Job::Wait) => self.t("clusterJoined"),
                    _ => self.t("ready"),
                };
                self.info = Some(if let Some(err) = service_warning {
                    let msg = if self.lang == Lang::Ja {
                        format!(
                            "{base}（常駐サービスの自動登録に失敗しました: {err} — 端末と設定タブから再試行できます）"
                        )
                    } else {
                        format!(
                            "{base} (autostart registration failed: {err} — retry from Devices & Settings)"
                        )
                    };
                    (Severity::Warning, msg)
                } else if service_installed {
                    let msg = if self.lang == Lang::Ja {
                        format!("{base}（常駐サービスを登録・起動しました）")
                    } else {
                        format!("{base} (autostart service registered and started)")
                    };
                    (Severity::Success, msg)
                } else {
                    (Severity::Success, base.into())
                });
            }
            Ok(ReplyPayload::ServiceSynced(installed)) => {
                self.service_installed = installed;
                let msg = if self.lang == Lang::Ja {
                    "常駐サービスの実行パスを現在のアプリへ更新しました"
                } else {
                    "Updated autostart service to the current executable"
                };
                self.info = Some((Severity::Info, msg.into()));
            }
            Ok(ReplyPayload::DaemonStarted) => {
                let msg = if self.lang == Lang::Ja {
                    "バックグラウンドデーモンを起動しました（ウィンドウを閉じてもトレイに常駐します）"
                } else {
                    "Background daemon started (stays active in tray after closing this window)"
                };
                self.info = Some((Severity::Success, msg.into()));
            }
            Ok(ReplyPayload::InviteCode(code)) => {
                self.active_invite = Some(code);
                self.info = Some((Severity::Info, self.t("clusterInviteReady").into()));
            }
            Ok(ReplyPayload::InviteDone(joined)) => {
                self.active_invite = None;
                let text = if joined.is_empty() {
                    self.t("clusterDone").into()
                } else {
                    format!("{}: {}", self.t("clusterApproved"), joined.join(", "))
                };
                self.info = Some((Severity::Success, text));
            }
            Ok(ReplyPayload::WaitingConfirm(code)) => {
                self.waiting_confirm = Some(code);
                self.info = Some((Severity::Info, self.t("clusterWaiting").into()));
            }
            Ok(ReplyPayload::WaitingList(list)) => {
                self.waiting_nodes = list;
                if self.waiting_nodes.is_empty() {
                    self.info = Some((Severity::Info, self.t("clusterNoWaiting").into()));
                } else {
                    self.info = None;
                }
            }
            Ok(ReplyPayload::Approved(node)) => {
                self.waiting_nodes.retain(|w| w.node != node);
                self.info = Some((
                    Severity::Success,
                    format!("{}: {node}", self.t("clusterApproved")),
                ));
            }
            Ok(ReplyPayload::Unresolved(val)) => {
                let n = val["entries"].as_array().map_or(0, Vec::len);
                self.unresolved = Some(val);
                let msg = if self.lang == Lang::Ja {
                    format!("未解決項目を {n} 件取得しました")
                } else {
                    format!("Loaded {n} unresolved item(s)")
                };
                self.info = Some((Severity::Info, msg));
            }
            Ok(ReplyPayload::McpApplied) => {
                self.refresh_mcp_statuses();
                self.mcp_preview = self.compute_mcp_preview();
                self.info = Some((Severity::Success, self.t("added").into()));
            }
            #[cfg(windows)]
            Ok(ReplyPayload::ClaudeWake(enabled)) => {
                let msg = match (self.lang == Lang::Ja, enabled) {
                    (true, true) => "自動起床を有効にした。Claude Desktop を再起動してください。",
                    (true, false) => "自動起床を解除した。Claude Desktop を再起動してください。",
                    (false, true) => "Wake enabled. Restart Claude Desktop.",
                    (false, false) => "Wake disabled. Restart Claude Desktop.",
                };
                self.info = Some((Severity::Success, msg.into()));
            }
            Ok(ReplyPayload::McpRemoved) => {
                self.refresh_mcp_statuses();
                self.mcp_preview = self.compute_mcp_preview();
                self.info = Some((Severity::Success, self.t("removedMcp").into()));
            }
            Ok(ReplyPayload::ActivityTick(snap)) => {
                self.anim_tick = self.anim_tick.wrapping_add(1);
                if snap.is_some() {
                    self.activity = snap;
                }
            }
            Ok(ReplyPayload::IntakeToggled(val)) => {
                let mode = val["mode"].as_str().unwrap_or("");
                if let Some(act) = &mut self.activity {
                    act["mode"] = val["mode"].clone();
                }
                let msg = match (self.lang, mode) {
                    (Lang::Ja, "draining") => "新規受付を一時停止しました",
                    (Lang::Ja, _) => "新規受付を再開しました",
                    (Lang::En, "draining") => "Intake paused",
                    (Lang::En, _) => "Intake resumed",
                };
                self.info = Some((Severity::Success, msg.into()));
            }
            Ok(ReplyPayload::CertRenewed(res, st)) => {
                self.status = st;
                let msg = if res["scope"] == "cluster" {
                    let ep = res["epoch"].as_u64().unwrap_or(0);
                    if self.lang == Lang::Ja {
                        format!("全ノードの証明書更新を開始しました (epoch {ep})")
                    } else {
                        format!("Cluster certificate renewal triggered (epoch {ep})")
                    }
                } else if res["renewed"] == true {
                    if self.lang == Lang::Ja {
                        "この端末の証明書を更新しました".into()
                    } else {
                        "Node certificate renewed".into()
                    }
                } else if self.lang == Lang::Ja {
                    "管理者へ更新を要求しました（デーモン稼働中に自動反映）".into()
                } else {
                    "Renewal requested (applies automatically while daemon runs)".into()
                };
                self.info = Some((Severity::Success, msg));
            }
            Ok(ReplyPayload::ServiceUpdated(installed)) => {
                self.service_installed = installed;
                let msg = match (self.lang, installed) {
                    (Lang::Ja, true) => "自動起動サービスを登録しました",
                    (Lang::Ja, false) => "自動起動サービスを解除しました",
                    (Lang::En, true) => "Autostart service installed",
                    (Lang::En, false) => "Autostart service removed",
                };
                self.info = Some((Severity::Success, msg.into()));
            }
            Err(err) => {
                self.active_invite = None;
                self.waiting_confirm = None;
                if matches!(job, Some(Job::McpApply | Job::McpRemove)) {
                    self.refresh_mcp_statuses();
                    self.mcp_preview = self.compute_mcp_preview();
                }
                self.info = Some((Severity::Error, err));
            }
        }
        if job.is_some_and(Job::is_setup_or_refresh) {
            self.refresh_mcp_statuses();
            self.mcp_preview = self.compute_mcp_preview();
        }
        entered_workspace
    }
}

fn busy_message(job: Job, lang: Lang) -> &'static str {
    let ja = lang == Lang::Ja;
    match job {
        Job::RenewCerts => {
            if ja {
                "証明書を更新しています..."
            } else {
                "Renewing certificates..."
            }
        }
        Job::ServiceToggle => {
            if ja {
                "自動起動設定を更新しています..."
            } else {
                "Updating autostart service..."
            }
        }
        Job::Scan => {
            if ja {
                "LAN 内の参加待ち端末を検索しています..."
            } else {
                "Scanning LAN for waiting devices..."
            }
        }
        Job::Invite => {
            if ja {
                "招待コードを発行しています..."
            } else {
                "Creating invite code..."
            }
        }
        Job::Approve => {
            if ja {
                "端末を承認しています..."
            } else {
                "Approving device..."
            }
        }
        #[cfg(windows)]
        Job::ClaudeWake(_) => {
            if ja {
                "自動起床の設定中…"
            } else {
                "Updating Claude wake…"
            }
        }
        Job::McpApply | Job::McpRemove => {
            if ja {
                "MCP 設定を処理しています..."
            } else {
                "Updating MCP settings..."
            }
        }
        Job::Create => {
            if ja {
                "クラスタを作成しています..."
            } else {
                "Creating cluster..."
            }
        }
        Job::Join | Job::Wait => {
            if ja {
                "クラスタへ参加しています..."
            } else {
                "Joining cluster..."
            }
        }
        Job::Unresolved => {
            if ja {
                "未解決項目を確認しています..."
            } else {
                "Checking unresolved items..."
            }
        }
        _ => {
            if ja {
                "状態を更新しています..."
            } else {
                "Updating status..."
            }
        }
    }
}

fn spawn_job(job: Job, m: &mut Model, reply: ReplySender) {
    m.busy = true;
    m.info = Some((Severity::Info, busy_message(job, m.lang).into()));
    let draft = JobDraft {
        folder: m.draft_folder.trim().to_owned(),
        node: m.draft_node.trim().to_owned(),
        code: m.draft_code.trim().to_owned(),
        app: m.selected_app.to_owned(),
        mcp_file: m.mcp_file_path.trim().to_owned(),
    };
    let target = if job == Job::Approve {
        m.waiting_nodes.first().cloned()
    } else {
        None
    };
    let _ = std::thread::Builder::new().spawn(move || {
        let dir = PathBuf::from(&draft.folder);
        let rt = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())
        };
        let outcome: Result<ReplyPayload, String> = match job {
            Job::Create => cluster::init_cluster(InitOptions {
                dir: Some(dir.clone()),
                node: (!draft.node.is_empty()).then_some(draft.node),
                multicast: true,
                ..Default::default()
            })
            .map_err(|e| e.to_string())
            .and_then(|_| finalize_setup_with_service(&dir)),
            Job::Join => rt().and_then(|r| {
                r.block_on(cluster::join_with_code(JoinOptions {
                    dir: Some(dir.clone()),
                    node: (!draft.node.is_empty()).then_some(draft.node),
                    code: draft.code,
                    host: None,
                    timeout: Duration::from_secs(15),
                    reply_language: None,
                    tags: Vec::new(),
                    description: None,
                    listen: None,
                    connect: Vec::new(),
                    multicast: true,
                    multicast_address: None,
                    multicast_interface: None,
                    beacon_ip: None,
                }))
                .map_err(|e| e.to_string())
                .and_then(|_| finalize_setup_with_service(&dir))
            }),
            Job::Wait => rt().and_then(|r| {
                let progress = reply.clone();
                r.block_on(cluster::wait_for_approval(
                    InitOptions {
                        dir: Some(dir.clone()),
                        node: (!draft.node.is_empty()).then_some(draft.node),
                        multicast: true,
                        ..Default::default()
                    },
                    Duration::from_secs(120),
                    None,
                    move |_, confirm_code, _| {
                        progress.post((
                            Some(Job::Wait),
                            Ok(ReplyPayload::WaitingConfirm(confirm_code.to_owned())),
                        ));
                    },
                ))
                .map_err(|e| e.to_string())
                .and_then(|_| finalize_setup_with_service(&dir))
            }),
            Job::Invite => rt().and_then(|r| {
                let progress = reply.clone();
                r.block_on(cluster::run_invite_server(
                    InviteOptions {
                        dir,
                        ttl: Duration::from_secs(600),
                        max_uses: 5,
                        bind_ip: None,
                        code: None,
                        multicast: true,
                    },
                    move |display_code, _| {
                        progress.post((
                            Some(Job::Invite),
                            Ok(ReplyPayload::InviteCode(display_code.to_owned())),
                        ));
                    },
                ))
                .map(ReplyPayload::InviteDone)
                .map_err(|e| e.to_string())
            }),
            Job::Scan => cluster::scan_waiting_nodes(None, Duration::from_secs(3))
                .map(ReplyPayload::WaitingList)
                .map_err(|e| e.to_string()),
            Job::Approve => match target {
                Some(t) => rt().and_then(|r| {
                    r.block_on(cluster::approve_waiting_node(&dir, &t))
                        .map(|_| ReplyPayload::Approved(t.node))
                        .map_err(|e| e.to_string())
                }),
                None => Err("no target selected".into()),
            },
            Job::Refresh => cluster::status(&dir)
                .map(|st| ReplyPayload::Status(st, cluster::fetch_activity(&dir).ok()))
                .map_err(|e| e.to_string()),
            Job::Pause => cluster::set_intake_paused(&dir, true)
                .map(ReplyPayload::IntakeToggled)
                .map_err(|e| e.to_string()),
            Job::Resume => cluster::set_intake_paused(&dir, false)
                .map(ReplyPayload::IntakeToggled)
                .map_err(|e| e.to_string()),
            Job::Unresolved => cluster::fetch_unresolved(&dir)
                .map(ReplyPayload::Unresolved)
                .map_err(|e| e.to_string()),
            #[cfg(windows)]
            Job::ClaudeWake(on) => mcp_register::desktop_wake(&dir, if on { "on" } else { "off" })
                .map(ReplyPayload::ClaudeWake)
                .map_err(|e| e.to_string()),
            Job::McpApply => {
                if draft.mcp_file.is_empty() {
                    Err("Select or enter the application settings file path".into())
                } else {
                    let target_file = Path::new(&draft.mcp_file);
                    let op = if matches!(
                        state::inspect_mcp_status(&dir, &draft.app, target_file),
                        state::McpAppStatus::Conflict(_)
                    ) {
                        "replace"
                    } else {
                        "apply"
                    };
                    mcp_register::change(&dir, &draft.app, op, target_file)
                        .map(|_| ReplyPayload::McpApplied)
                        .map_err(|e| e.to_string())
                }
            }
            Job::McpRemove => {
                if draft.mcp_file.is_empty() {
                    Err("Select or enter the application settings file path".into())
                } else {
                    mcp_register::change(&dir, &draft.app, "remove", Path::new(&draft.mcp_file))
                        .map(|_| ReplyPayload::McpRemoved)
                        .map_err(|e| e.to_string())
                }
            }
            Job::RenewCerts => (|| {
                let before_cert = std::fs::read(dir.join("node.pem")).ok();
                let mut res = cluster::trigger_cluster_cert_renewal(&dir)?;
                if res["scope"] == "self" {
                    let start = std::time::Instant::now();
                    while start.elapsed() < Duration::from_secs(4) {
                        if let Ok(cur) = std::fs::read(dir.join("node.pem"))
                            && before_cert.as_deref() != Some(cur.as_slice())
                        {
                            res["renewed"] = json!(true);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
                let st = cluster::status(&dir)?;
                Ok(ReplyPayload::CertRenewed(res, st))
            })()
            .map_err(|e: anyhow::Error| e.to_string()),
            Job::ServiceToggle => (|| {
                let currently = crate::service::status(&dir)?["installed"] == true;
                let res = if currently {
                    crate::service::uninstall(&dir)?
                } else {
                    crate::service::install(&dir)?
                };
                Ok(ReplyPayload::ServiceUpdated(res["installed"] == true))
            })()
            .map_err(|e: anyhow::Error| e.to_string()),
        };
        reply.post((Some(job), outcome));
    });
}

fn finalize_setup_with_service(dir: &Path) -> Result<ReplyPayload, String> {
    let (service_installed, service_warning, activity) = match crate::service::install(dir) {
        Ok(sv) => {
            let installed = sv["installed"] == true;
            let mut act = None;
            if installed {
                for _ in 0..10 {
                    if let Ok(snap) = cluster::fetch_activity(dir) {
                        act = Some(snap);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
            (installed, None, act)
        }
        Err(e) => (
            false,
            Some(e.to_string()),
            cluster::fetch_activity(dir).ok(),
        ),
    };
    let status = cluster::status(dir).map_err(|e| e.to_string())?;
    Ok(ReplyPayload::SetupCompleted {
        status,
        activity,
        service_installed,
        service_warning,
    })
}

fn trigger_service_path_sync(m: &Model, reply: &ReplySender) {
    if m.tab == Tab::Setup || m.draft_folder.trim().is_empty() {
        return;
    }
    let dir = PathBuf::from(m.draft_folder.trim());
    let tx = reply.clone();
    let _ =
        std::thread::Builder::new().spawn(move || match crate::service::sync_installed_executable(
            &dir,
        ) {
            Ok(crate::service::ServiceSyncOutcome::Updated(st)) => {
                let installed = st["installed"] == true;
                let _ = tx.post((None, Ok(ReplyPayload::ServiceSynced(installed))));
                std::thread::sleep(Duration::from_millis(300));
                let snap = cluster::fetch_activity(&dir).ok();
                let _ = tx.post((None, Ok(ReplyPayload::ActivityTick(snap))));
            }
            Ok(crate::service::ServiceSyncOutcome::Started) => {
                let mut snap = None;
                for _ in 0..10 {
                    if let Ok(s) = cluster::fetch_activity(&dir) {
                        snap = Some(s);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                let _ = tx.post((None, Ok(ReplyPayload::ActivityTick(snap))));
                let _ = tx.post((None, Ok(ReplyPayload::DaemonStarted)));
            }
            Ok(
                crate::service::ServiceSyncOutcome::NotInstalled
                | crate::service::ServiceSyncOutcome::UpToDate
                | crate::service::ServiceSyncOutcome::DifferentProfile,
            ) => {}
            Err(e) => {
                let _ = tx.post((None, Err(e.to_string())));
            }
        });
}

fn trigger_refresh(m: &Model, reply: &ReplySender) {
    if m.tab == Tab::Setup {
        return;
    }
    let dir = PathBuf::from(m.draft_folder.trim());
    let tx = reply.clone();
    let _ = std::thread::Builder::new().spawn(move || {
        let snap = cluster::fetch_activity(&dir).ok();
        let _ = tx.post((None, Ok(ReplyPayload::ActivityTick(snap))));
    });
}

fn ensure_monitor_loop(m: &mut Model, reply: &ReplySender) {
    if m.tab == Tab::Setup || m.monitor_stop.is_some() {
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    m.monitor_stop = Some(stop.clone());
    let dir = PathBuf::from(m.draft_folder.trim());
    let tx = reply.clone();
    let _ = std::thread::Builder::new().spawn(move || {
        let mut step = 0u64;
        while !stop.load(Ordering::Relaxed) {
            let snap = if step.is_multiple_of(8) {
                cluster::fetch_activity(&dir).ok()
            } else {
                None
            };
            if !tx.post((None, Ok(ReplyPayload::ActivityTick(snap)))) {
                break;
            }
            step = step.wrapping_add(1);
            std::thread::sleep(Duration::from_millis(120));
        }
    });
}

fn set_field_text(form: &mut Form<Id>, id: Id, value: &str) {
    if let Some(field) = form.field_mut(id) {
        *field = Field::new(editor(value), 20);
    }
}

pub fn run(dir: Option<&str>) -> GuiResult<()> {
    run_with_tab(dir, Tab::Mesh, false)
}

pub fn run_monitor(dir: Option<&str>) -> GuiResult<()> {
    run_with_tab(dir, Tab::Mesh, true)
}

fn run_with_tab(dir: Option<&str>, preferred: Tab, explicit_tab: bool) -> GuiResult<()> {
    if let Some(p) = dir
        && Editor::new(p.into()).is_err()
    {
        return Err("invalid path".into());
    }
    let profile_dir = dir
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| cluster::default_dir().ok())
        .unwrap_or_default();
    let env_tab = std::env::var("UAL_TAB")
        .ok()
        .and_then(|s| Tab::from_key(&s))
        .filter(|t| *t != Tab::Setup);
    let raise_tab = env_tab
        .map(Tab::key)
        .or_else(|| explicit_tab.then_some(preferred.key()));
    if !profile_dir.as_os_str().is_empty() && instance::try_raise_existing(&profile_dir, raise_tab)
    {
        return Ok(());
    }
    let mut fonts = Fonts::system_latin()?;
    fonts.tabular_digits(true);
    let japanese = fonts.ensure_japanese().is_ok();
    let lang = if japanese { i18n::language() } else { Lang::En };
    let saved_geom = (!profile_dir.as_os_str().is_empty())
        .then(|| instance::load_geometry(&profile_dir, host::MIN_W, host::MIN_H))
        .flatten();
    let os_dark = detect_os_dark();
    let mut m = Model::new(dir, lang, japanese, os_dark);
    if m.tab != Tab::Setup {
        let saved_tab = saved_geom
            .as_ref()
            .and_then(|g| g.tab.as_deref())
            .and_then(Tab::from_key)
            .filter(|t| *t != Tab::Setup);
        m.tab = env_tab
            .or_else(|| explicit_tab.then_some(preferred))
            .or(saved_tab)
            .unwrap_or(preferred);
    }
    host::run(m, fonts, profile_dir, saved_geom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_builds_four_tabs_and_preserves_state() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("station");
        cluster::init_cluster(InitOptions {
            dir: Some(dir.clone()),
            node: Some("station".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();

        let mut m = Model::new(Some(dir.to_str().unwrap()), Lang::Ja, true, false);
        assert_eq!(m.tab, Tab::Mesh);
        m.activity = Some(json!({
            "self_node": "station",
            "mode": "open",
            "health": "ok",
            "nodes": { "station": { "tags": ["lab"] } },
            "sessions": [],
            "events": [],
            "adapter_issues": [],
            "recent_log": [],
            "status": { "drain": { "uncertain": 0 }, "stalled_notices": 0, "expired_unanswered": 0 }
        }));

        let (mut root, mut ws) = m.build_workspace();
        assert_eq!(ws.active_tab(), Some(TAB_MESH));
        assert!(ws.inactive_mut(TAB_LOG).is_some());
        assert!(ws.inactive_mut(TAB_APPS).is_some());
        assert!(ws.inactive_mut(TAB_SETTINGS).is_some());

        // Toolbar reflects IntakeMode transitions cleanly.
        m.sync_toolbar(&mut ws);
        assert!(ws.set_tool_enabled(TOOL_INTAKE, true));
        m.activity.as_mut().unwrap()["mode"] = json!("draining");
        m.sync_toolbar(&mut ws);
        m.activity.as_mut().unwrap()["mode"] = json!("frozen");
        m.sync_toolbar(&mut ws);
        m.activity = None;
        m.sync_toolbar(&mut ws);

        // Filter text stays intact on inactive tab when switching via DialogHost.
        set_field_text(&mut root, INP_SESSION_FILTER, "alpha-filter");
        let mut host = unuit_ui::dialog::DialogHost::<Id, Arc<unuit_ui::software::Run>>::default();
        host.install(ws);
        assert!(host.select_tab(&mut root, TAB_LOG));
        assert_eq!(host.workspace().unwrap().active_tab(), Some(TAB_LOG));
        assert!(host.select_tab(&mut root, TAB_MESH));
        assert_eq!(
            root.field(INP_SESSION_FILTER).unwrap().value(),
            "alpha-filter"
        );

        // Backward-compatible tab aliases.
        assert_eq!(Tab::from_key("devices"), Some(Tab::Settings));
        assert_eq!(Tab::from_key("traffic"), Some(Tab::Log));
    }

    #[test]
    fn sessions_and_logs_have_no_truncation_and_pin_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("station");
        cluster::init_cluster(InitOptions {
            dir: Some(dir.clone()),
            node: Some("station".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();

        let long_banner = "Synthetic Long Session Banner For Full Width Verification 01";
        let mut nodes = serde_json::Map::new();
        let mut sessions = Vec::new();
        for n in 0..12 {
            let node_name = format!("node-{n:02}");
            nodes.insert(node_name.clone(), json!({ "tags": ["synthetic"] }));
            for s in 0..3 {
                sessions.push(json!({
                    "address": format!("~{node_name}/codex/{n:02}{s:02}abcd"),
                    "node": node_name,
                    "agent": "codex",
                    "delivery": "auto",
                    "banner": format!("{long_banner}-{n:02}-{s}"),
                    "session_tags":["Project",format!("role{s}")],
                    "tags": ["synthetic"]
                }));
            }
        }
        let mut recent_log = Vec::new();
        for i in 0..250 {
            recent_log.push(json!({
                "at": 1_700_000_000 + i,
                "level": "info",
                "category": "traffic",
                "summary": format!("event-{i}")
            }));
        }

        let mut m = Model::new(Some(dir.to_str().unwrap()), Lang::En, true, false);
        m.activity = Some(json!({
            "self_node": "node-00",
            "mode": "open",
            "health": "warning",
            "as_of": 1_700_000_300,
            "nodes": nodes,
            "sessions": sessions,
            "events": [],
            "adapter_issues": [
                {
                    "app": "codex",
                    "kind": "deferred",
                    "detail": "endpoint busy",
                    "at": 1_700_000_299,
                    "count": 3
                }
            ],
            "recent_log": recent_log,
            "status": { "drain": { "uncertain": 0 }, "stalled_notices": 1, "expired_unanswered": 0 }
        }));

        let all_sessions = m.build_session_rows("");
        assert_eq!(all_sessions.len(), 36);
        assert!(all_sessions[0].banner.starts_with(long_banner));
        assert!(all_sessions[0].banner.len() > 50);

        let filtered = m.build_session_rows("node-11");
        assert_eq!(filtered.len(), 3);
        let detail = m.build_session_detail(Some(&all_sessions[0]));
        assert_eq!(detail.len(), 7);
        assert_eq!(m.build_session_rows("#Project #role1 node-11").len(), 1);
        assert!(m.build_session_rows("#project").is_empty());
        assert!(m.build_session_rows("#synthetic").is_empty());

        let logs = m.build_log_rows("");
        assert_eq!(logs.len(), 252);
        assert!(logs[0].pinned);
        assert_eq!(logs[0].category, "adapter");
        assert!(logs[1].pinned);
        assert_eq!(logs[1].category, "notice");
        assert!(!logs[2].pinned);
        assert_eq!(logs[2].summary, "event-249");

        // footer_notice omits zero counts and surfaces active warnings cleanly.
        m.activity.as_mut().unwrap()["adapter_issues"] = json!([]);
        m.activity.as_mut().unwrap()["status"]["stalled_notices"] = json!(0);
        m.activity.as_mut().unwrap()["status"]["expired_unanswered"] = json!(3);
        let (sev, msg) = m.footer_notice().unwrap();
        assert_eq!(sev, Severity::Warning);
        assert!(msg.contains("3"));
        assert!(!msg.contains("0 "));
    }

    #[test]
    fn mcp_inline_preview_covers_all_four_states_and_gates_actions() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("station");
        let app_dir = tmp.path().join("client");
        std::fs::create_dir_all(&app_dir).unwrap();
        cluster::init_cluster(InitOptions {
            dir: Some(dir.clone()),
            node: Some("station".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();

        let mut m = Model::new(Some(dir.to_str().unwrap()), Lang::En, true, false);
        m.selected_app = "cursor";
        let cfg = app_dir.join("mcp.json");
        m.mcp_file_path = cfg.display().to_string();

        // Missing
        m.mcp_preview = m.compute_mcp_preview();
        assert_eq!(m.mcp_preview.status, state::McpAppStatus::Missing);
        assert!(m.mcp_preview.lines.iter().any(|l| l.starts_with("+ ")));
        let f = m.build_apps_form();
        assert!(f.enabled(ACT_MCP_APPLY));
        assert!(!f.enabled(ACT_MCP_REMOVE));

        // NotRegistered
        std::fs::write(&cfg, r#"{"mcpServers":{}}"#).unwrap();
        m.mcp_preview = m.compute_mcp_preview();
        assert_eq!(m.mcp_preview.status, state::McpAppStatus::NotRegistered);
        let f = m.build_apps_form();
        assert!(f.enabled(ACT_MCP_APPLY));
        assert!(!f.enabled(ACT_MCP_REMOVE));

        // Registered
        mcp_register::change(&dir, "cursor", "apply", &cfg).unwrap();
        m.mcp_preview = m.compute_mcp_preview();
        assert_eq!(m.mcp_preview.status, state::McpAppStatus::Registered);
        let f = m.build_apps_form();
        assert!(!f.enabled(ACT_MCP_APPLY));
        assert!(f.enabled(ACT_MCP_REMOVE));
        #[cfg(windows)]
        {
            let mut form = f;
            assert!(!form.enabled(WAKE_ON) && !form.enabled(WAKE_OFF));
            m.selected_app = "claude";
            mcp_register::change(&dir, "cursor", "remove", &cfg).unwrap();
            mcp_register::change(&dir, "claude", "apply", &cfg).unwrap();
            m.sync_apps_form(&mut form);
            assert!(form.enabled(WAKE_ON) && form.enabled(WAKE_OFF));
            m.busy = true;
            m.sync_apps_form(&mut form);
            assert!(!form.enabled(WAKE_ON) && !form.enabled(WAKE_OFF));
            m.busy = false;
            m.selected_app = "cursor";
        }

        // Conflict
        std::fs::write(
            &cfg,
            r#"{"mcpServers":{"un-agent-link":{"command":"other","args":[]}}}"#,
        )
        .unwrap();
        m.mcp_preview = m.compute_mcp_preview();
        assert!(matches!(
            m.mcp_preview.status,
            state::McpAppStatus::Conflict(_)
        ));
        assert!(m.mcp_preview.lines.iter().any(|l| l.contains("Conflict")));
        let f = m.build_apps_form();
        assert!(f.enabled(ACT_MCP_APPLY));
        assert!(!f.enabled(ACT_MCP_REMOVE));
    }

    #[test]
    fn setup_mode_transitions_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("station");
        let dir_str = dir.to_str().unwrap();

        let m = Model::new(Some(dir_str), Lang::Ja, true, false);
        assert_eq!(m.tab, Tab::Setup);
        let f = m.build_setup_form();
        assert!(f.enabled(ACT_CREATE));
        assert!(f.enabled(ACT_JOIN));
        assert!(f.enabled(ACT_WAIT));

        cluster::init_cluster(InitOptions {
            dir: Some(dir.clone()),
            node: Some("station".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();

        let m2 = Model::new(Some(dir_str), Lang::En, true, false);
        assert_eq!(m2.tab, Tab::Mesh);
        assert_eq!(m2.theme_pref, ThemePref::Moon);
        assert_eq!(ThemePref::from_str("unknown"), ThemePref::Moon);
        assert_eq!(ThemePref::System.resolve(true), ResolvedTheme::Dark);
        assert_eq!(ThemePref::System.resolve(false), ResolvedTheme::Light);
        assert!(!default_mcp_path("codex").is_empty());
        assert!(
            Path::new(&default_mcp_path("antigravity"))
                .ends_with(Path::new(".gemini").join("config").join("mcp_config.json"))
        );
    }
}
