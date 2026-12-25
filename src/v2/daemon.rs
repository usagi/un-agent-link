//! Protocol v2 daemon profile persistence, persistent X25519 key-grace storage,
//! CA backup/restore, and full runtime orchestration (`docs/protocol.md`,
//! `docs/zenoh-transport.md`, `docs/mcp-http.md`).

#![forbid(unsafe_code)]

use crate::v2::artifact_journal::ArtifactJournalConfig;
use crate::v2::cli_contract::{DoctorV2Report, build_doctor_v2_report};
use crate::v2::mcp_http::{
    DEFAULT_MCP_HTTP_PORT, McpHttpConfig, McpHttpError, McpHttpHandle, McpHttpServer,
    system_now_unix,
};
use crate::v2::onboarding::EnrolledNodeArtifacts;
use crate::v2::outbox_worker::{
    OutboxWorkerConfig, OutboxWorkerHandle, V2OutboundTransport, spawn_outbox_worker,
};
use crate::v2::runtime::{
    DaemonIdentity, MaintenanceReport, V2DaemonRuntime, WorkerHandles, spawn_in_memory_workers,
};
use crate::v2::saved_sessions::{SavedSessionsError, SavedSessionsStore};
use crate::v2::store::{V2Store, V2StoreError};
use crate::v2::tokens::{TokenError, TokenStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, generate_ca, issue_leaf_cert, verify_ca_cert, verify_leaf_cert,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes};
use un_agent_link_protocol::identity::{
    ClusterId, MailboxId, NodeName, pubkey_sha256, to_lower_hex,
};
use un_agent_link_protocol::payloads::{CaBackupPlaintextV2, CaBackupV2, StateSyncReqV2};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceKind, IssuerEpochV2, RevocationEntryV2,
    RevocationScope, generate_unique_serial,
};
use un_agent_link_protocol::{ProtocolError, Purpose};
use un_agent_link_zenoh::{InMemoryNode, KeyExprV2};
use zeroize::Zeroizing;

pub const V2_CONFIG_VERSION: u32 = 2;
pub const V2_X25519_VERSION: u32 = 1;
pub const DEFAULT_CA_BACKUP_ITERATIONS: u32 = 600_000;
const DEFAULT_CA_TTL_SECS: u64 = 10 * 365 * 86_400;
const DEFAULT_LEAF_TTL_SECS: u64 = 90 * 86_400;
const DEFAULT_FIXED_MAILBOXES: [&str; 4] = ["codex", "claude", "antigravity", "cursor"];
const MAX_STATE_SYNC_PAGES_PER_PEER: usize = 16;
const STATE_SYNC_REV_PAGE: u64 = 64;
const STATE_SYNC_ISS_PAGE: u64 = 32;
const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug)]
pub enum V2DaemonError {
    Io(io::Error),
    Protocol(ProtocolError),
    Store(V2StoreError),
    Token(TokenError),
    SavedSessions(SavedSessionsError),
    Mcp(McpHttpError),
    #[cfg(feature = "zenoh")]
    Transport(un_agent_link_zenoh::TransportError),
    InvalidConfig(String),
    AlreadyInitialized(&'static str),
    ConflictWithV1,
    SymlinkRejected,
}

impl std::fmt::Display for V2DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "v2 daemon I/O error: {e}"),
            Self::Protocol(e) => write!(f, "v2 protocol error: {e}"),
            Self::Store(e) => write!(f, "v2 store error: {e}"),
            Self::Token(e) => write!(f, "v2 token store error: {e}"),
            Self::SavedSessions(e) => write!(f, "v2 saved sessions error: {e}"),
            Self::Mcp(e) => write!(f, "v2 MCP HTTP error: {e}"),
            #[cfg(feature = "zenoh")]
            Self::Transport(e) => write!(f, "v2 transport error: {e}"),
            Self::InvalidConfig(msg) => write!(f, "invalid v2 configuration: {msg}"),
            Self::AlreadyInitialized(msg) => write!(f, "already initialized: {msg}"),
            Self::ConflictWithV1 => f.write_str(
                "directory already contains Protocol v1 files; use a separate --dir for v2",
            ),
            Self::SymlinkRejected => {
                f.write_str("v2 profile file or directory must not be a symlink")
            }
        }
    }
}

impl std::error::Error for V2DaemonError {}

impl From<io::Error> for V2DaemonError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<ProtocolError> for V2DaemonError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}
impl From<V2StoreError> for V2DaemonError {
    fn from(e: V2StoreError) -> Self {
        Self::Store(e)
    }
}
impl From<TokenError> for V2DaemonError {
    fn from(e: TokenError) -> Self {
        Self::Token(e)
    }
}
impl From<SavedSessionsError> for V2DaemonError {
    fn from(e: SavedSessionsError) -> Self {
        Self::SavedSessions(e)
    }
}
impl From<McpHttpError> for V2DaemonError {
    fn from(e: McpHttpError) -> Self {
        Self::Mcp(e)
    }
}
#[cfg(feature = "zenoh")]
impl From<un_agent_link_zenoh::TransportError> for V2DaemonError {
    fn from(e: un_agent_link_zenoh::TransportError) -> Self {
        Self::Transport(e)
    }
}

/// Pure-Rust PEM encoder with standard 64-column line wrapping.
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        b64.push(B64_ALPHA[(b0 >> 2) as usize] as char);
        b64.push(B64_ALPHA[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        b64.push(if chunk.len() > 1 {
            B64_ALPHA[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            B64_ALPHA[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn b64_val(b: u8) -> Result<u8, V2DaemonError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(V2DaemonError::InvalidConfig(
            "invalid base64 in PEM".to_owned(),
        )),
    }
}

/// Pure-Rust single-block PEM decoder verifying the exact header/footer label.
pub fn decode_pem(pem_bytes: &[u8], expected_label: &str) -> Result<Vec<u8>, V2DaemonError> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|_| V2DaemonError::InvalidConfig("PEM is not valid UTF-8".to_owned()))?;
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let mut in_block = false;
    let mut finished = false;
    let mut b64 = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if !in_block {
            if line == begin && !finished {
                in_block = true;
            } else {
                return Err(V2DaemonError::InvalidConfig(format!(
                    "expected single {expected_label} PEM block"
                )));
            }
        } else if line == end {
            in_block = false;
            finished = true;
        } else {
            b64.push_str(line);
        }
    }
    if in_block || !finished || !b64.len().is_multiple_of(4) {
        return Err(V2DaemonError::InvalidConfig(format!(
            "malformed {expected_label} PEM block"
        )));
    }
    let bytes = b64.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        let c0 = b64_val(chunk[0])?;
        let c1 = b64_val(chunk[1])?;
        out.push((c0 << 2) | (c1 >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(V2DaemonError::InvalidConfig(
                    "bad PEM base64 padding".to_owned(),
                ));
            }
            break;
        }
        let c2 = b64_val(chunk[2])?;
        out.push(((c1 & 0x0F) << 4) | (c2 >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return Err(V2DaemonError::InvalidConfig(
                    "bad PEM base64 padding".to_owned(),
                ));
            }
            break;
        }
        let c3 = b64_val(chunk[3])?;
        out.push(((c2 & 0x03) << 6) | c3);
    }
    Ok(out)
}

fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], V2DaemonError> {
    if hex.len() != N * 2 {
        return Err(V2DaemonError::InvalidConfig(
            "invalid hex length".to_owned(),
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, V2DaemonError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(V2DaemonError::InvalidConfig("invalid hex digit".to_owned())),
    }
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), V2DaemonError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(V2DaemonError::SymlinkRejected);
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(V2DaemonError::Io(e)),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    if fs::symlink_metadata(parent)?.file_type().is_symlink() {
        return Err(V2DaemonError::SymlinkRejected);
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| V2DaemonError::Io(e.error))?;
    #[cfg(unix)]
    {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), V2DaemonError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    if fs::symlink_metadata(parent)?.file_type().is_symlink() {
        return Err(V2DaemonError::SymlinkRejected);
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Path layout for an isolated Protocol v2 profile directory.
#[derive(Debug, Clone)]
pub struct V2ProfileDir {
    root: PathBuf,
}

impl V2ProfileDir {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("v2-config.json")
    }
    pub fn ca_cert_path(&self) -> PathBuf {
        self.root.join("v2-ca.pem")
    }
    pub fn ca_key_path(&self) -> PathBuf {
        self.root.join("v2-ca.key")
    }
    pub fn node_cert_path(&self) -> PathBuf {
        self.root.join("v2-node.pem")
    }
    pub fn node_key_path(&self) -> PathBuf {
        self.root.join("v2-node.key")
    }
    pub fn x25519_path(&self) -> PathBuf {
        self.root.join("v2-x25519.json")
    }
    pub fn known_peers_path(&self) -> PathBuf {
        self.root.join("v2-known-peers.json")
    }
    pub fn db_path(&self) -> PathBuf {
        self.root.join("ual-v2.sqlite3")
    }
    pub fn floor_path(&self) -> PathBuf {
        self.root.join("trust-floor.json")
    }
    pub fn tokens_path(&self) -> PathBuf {
        self.root.join("mcp-tokens.json")
    }
    pub fn saved_sessions_path(&self) -> PathBuf {
        self.root.join("saved-sessions.json")
    }
    pub fn artifacts_dir(&self) -> PathBuf {
        self.root.join("artifacts")
    }

    pub fn is_v2_dir(&self) -> bool {
        self.config_path().exists()
    }

    pub fn has_v1_files(&self) -> bool {
        self.root.join("un-agent-link-node.sqlite3").exists() || self.root.join("node.pem").exists()
    }

    pub fn ensure_isolated_from_v1(&self) -> Result<(), V2DaemonError> {
        if self.has_v1_files() {
            return Err(V2DaemonError::ConflictWithV1);
        }
        Ok(())
    }
}

/// Persisted configuration for a Protocol v2 node (`v2-config.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2NodeConfig {
    pub version: u32,
    pub profile: String,
    pub cluster_id_hex: String,
    pub node_name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub fixed_mailboxes: Vec<String>,
    #[serde(default)]
    pub listen: Vec<String>,
    #[serde(default)]
    pub connect: Vec<String>,
    #[serde(default = "default_true")]
    pub multicast: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast_address: Option<String>,
    #[serde(default = "default_true")]
    pub mcp_http_enabled: bool,
    #[serde(default = "default_mcp_bind")]
    pub mcp_http_bind: String,
    #[serde(default = "default_mcp_port")]
    pub mcp_http_port: u16,
    #[serde(default = "default_true")]
    pub mcp_http_sse_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_export_dir: Option<PathBuf>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap_peers: Vec<String>,
}

const fn default_true() -> bool {
    true
}
fn default_mcp_bind() -> String {
    "127.0.0.1".to_owned()
}
const fn default_mcp_port() -> u16 {
    DEFAULT_MCP_HTTP_PORT
}

impl V2NodeConfig {
    pub fn cluster_id(&self) -> Result<ClusterId, V2DaemonError> {
        Ok(ClusterId(decode_hex_fixed::<16>(&self.cluster_id_hex)?))
    }

    pub fn node_name(&self) -> Result<NodeName, V2DaemonError> {
        NodeName::parse(&self.node_name)
            .map_err(|e| V2DaemonError::InvalidConfig(format!("invalid node_name: {e}")))
    }

    pub fn parsed_fixed_mailboxes(&self) -> Result<Vec<MailboxId>, V2DaemonError> {
        self.fixed_mailboxes
            .iter()
            .map(|m| {
                MailboxId::parse(m).map_err(|e| {
                    V2DaemonError::InvalidConfig(format!("invalid fixed mailbox '{m}': {e}"))
                })
            })
            .collect()
    }

    pub fn mcp_bind_ip(&self) -> Result<IpAddr, V2DaemonError> {
        let ip: IpAddr = self
            .mcp_http_bind
            .parse()
            .map_err(|_| V2DaemonError::InvalidConfig("invalid mcp_http_bind IP".to_owned()))?;
        if !ip.is_loopback() {
            return Err(V2DaemonError::InvalidConfig(
                "mcp_http_bind must be a loopback address".to_owned(),
            ));
        }
        Ok(ip)
    }

    pub fn load(path: &Path) -> Result<Self, V2DaemonError> {
        let bytes = fs::read(path)?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .map_err(|e| V2DaemonError::InvalidConfig(format!("parse v2-config.json: {e}")))?;
        if cfg.version != V2_CONFIG_VERSION {
            return Err(V2DaemonError::InvalidConfig(format!(
                "unsupported v2-config version {}",
                cfg.version
            )));
        }
        let _ = cfg.cluster_id()?;
        let _ = cfg.node_name()?;
        let _ = cfg.parsed_fixed_mailboxes()?;
        let _ = cfg.mcp_bind_ip()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), V2DaemonError> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| V2DaemonError::InvalidConfig(format!("serialize v2-config.json: {e}")))?;
        write_private_atomic(path, &bytes)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedX25519 {
    version: u32,
    active_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_until: Option<u64>,
}

const MAX_KNOWN_PEERS: usize = 256;

/// Load persisted verified cluster peer names from `v2-known-peers.json` (used by
/// `RecoverySyncOnly` and startup ACL construction without relying on `Purpose::Info`).
pub fn load_known_peers(path: &Path) -> Vec<NodeName> {
    let Ok(raw) = fs::read(path) else {
        return Vec::new();
    };
    let Ok(list) = serde_json::from_slice::<Vec<String>>(&raw) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for s in list {
        if let Ok(n) = NodeName::parse(&s)
            && seen.insert(n.clone())
        {
            out.push(n);
            if out.len() >= MAX_KNOWN_PEERS {
                break;
            }
        }
    }
    out
}

/// Atomically persist deduplicated known peer names with `0o600` permissions.
pub fn save_known_peers(path: &Path, peers: &[NodeName]) -> Result<(), V2DaemonError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for p in peers {
        if seen.insert(p.as_str().to_owned()) {
            out.push(p.as_str().to_owned());
            if out.len() >= MAX_KNOWN_PEERS {
                break;
            }
        }
    }
    let bytes = serde_json::to_vec_pretty(&out)
        .map_err(|e| V2DaemonError::InvalidConfig(format!("serialize known peers: {e}")))?;
    write_private_atomic(path, &bytes)
}

fn merge_known_peers(path: &Path, local_node: &NodeName, discovered: &[NodeName]) {
    if discovered.is_empty() {
        return;
    }
    let existing = load_known_peers(path);
    let mut set: BTreeSet<NodeName> = existing.into_iter().collect();
    let before = set.len();
    for n in discovered {
        if n != local_node {
            set.insert(n.clone());
        }
    }
    if set.len() > before {
        let merged: Vec<NodeName> = set.into_iter().collect();
        let _ = save_known_peers(path, &merged);
    }
}

/// Persist active and optional grace-window previous X25519 decryption keys with `0o600`.
pub fn save_x25519_keys(
    path: &Path,
    active: &X25519Secret,
    previous: Option<&(X25519Secret, u64)>,
) -> Result<(), V2DaemonError> {
    let active_bytes = active.to_bytes();
    let (previous_hex, previous_until) = match previous {
        Some((k, until)) => {
            let b = k.to_bytes();
            (Some(to_lower_hex(&*b)), Some(*until))
        }
        None => (None, None),
    };
    let dto = PersistedX25519 {
        version: V2_X25519_VERSION,
        active_hex: to_lower_hex(&*active_bytes),
        previous_hex,
        previous_until,
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&dto)
            .map_err(|e| V2DaemonError::InvalidConfig(format!("serialize v2-x25519.json: {e}")))?,
    );
    write_private_atomic(path, &bytes)
}

/// Load active X25519 key and unexpired previous X25519 key (surviving daemon restarts).
pub fn load_x25519_keys(
    path: &Path,
    now_unix: u64,
) -> Result<(X25519Secret, Option<(X25519Secret, u64)>), V2DaemonError> {
    let raw = Zeroizing::new(fs::read(path)?);
    let dto: PersistedX25519 = serde_json::from_slice(&raw)
        .map_err(|e| V2DaemonError::InvalidConfig(format!("parse v2-x25519.json: {e}")))?;
    if dto.version != V2_X25519_VERSION {
        return Err(V2DaemonError::InvalidConfig(format!(
            "unsupported v2-x25519 version {}",
            dto.version
        )));
    }
    let active_bytes = Zeroizing::new(decode_hex_fixed::<32>(&dto.active_hex)?);
    let active = X25519Secret::from_bytes(*active_bytes);
    let previous = match (dto.previous_hex, dto.previous_until) {
        (Some(hex), Some(until)) if until > now_unix => {
            let prev_bytes = Zeroizing::new(decode_hex_fixed::<32>(&hex)?);
            Some((X25519Secret::from_bytes(*prev_bytes), until))
        }
        _ => None,
    };
    Ok((active, previous))
}

#[derive(Debug, Clone)]
pub struct V2InitOptions {
    pub profile: String,
    pub node_name: NodeName,
    pub description: String,
    pub tags: Vec<String>,
    pub fixed_mailboxes: Vec<String>,
    pub listen: Vec<String>,
    pub connect: Vec<String>,
    pub multicast: bool,
    pub multicast_address: Option<String>,
    pub mcp_http_enabled: bool,
    pub mcp_http_bind: String,
    pub mcp_http_port: u16,
    pub mcp_http_sse_enabled: bool,
    pub allowed_export_dir: Option<PathBuf>,
}

impl V2InitOptions {
    pub fn with_node(node_name: NodeName) -> Self {
        Self {
            profile: "default".to_owned(),
            node_name,
            description: "UN-AgentLink v2 node".to_owned(),
            tags: Vec::new(),
            fixed_mailboxes: DEFAULT_FIXED_MAILBOXES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            listen: Vec::new(),
            connect: Vec::new(),
            multicast: true,
            multicast_address: None,
            mcp_http_enabled: true,
            mcp_http_bind: default_mcp_bind(),
            mcp_http_port: DEFAULT_MCP_HTTP_PORT,
            mcp_http_sse_enabled: true,
            allowed_export_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V2InitSummary {
    pub dir: String,
    pub cluster_id_hex: String,
    pub ca_pubkey_hash_hex: String,
    pub node_name: String,
    pub is_admin: bool,
    pub trust_state: String,
    pub mcp_http_bind: String,
    pub mcp_http_port: u16,
}

/// Initialize a brand-new isolated Protocol v2 admin cluster in `dir`.
pub fn init_v2_cluster(
    dir: &Path,
    opts: V2InitOptions,
    now_unix: u64,
) -> Result<V2InitSummary, V2DaemonError> {
    let pdir = V2ProfileDir::new(dir);
    pdir.ensure_isolated_from_v1()?;
    if pdir.is_v2_dir() {
        return Err(V2DaemonError::AlreadyInitialized(
            "v2 profile already initialized",
        ));
    }
    fs::create_dir_all(pdir.root())?;
    fs::create_dir_all(pdir.artifacts_dir())?;

    let cluster_id = ClusterId(random_bytes::<16>()?);
    let ca = generate_ca(
        cluster_id,
        now_unix.saturating_sub(60),
        now_unix.saturating_add(DEFAULT_CA_TTL_SECS),
    )?;
    let node_ed = Ed25519Keypair::generate()?;
    let node_x = X25519Secret::generate()?;
    let init_pk = pubkey_sha256(&node_ed.public_bytes());
    let ext = LeafExtV2 {
        cert_seq: 0,
        enc_x25519_pub: node_x.public_bytes(),
        initial_pubkey_sha256: init_pk,
    };
    let leaf_serial = generate_unique_serial(
        &un_agent_link_protocol::state::RevocationSet::new(),
        &un_agent_link_protocol::state::IssuanceSet::new(),
    )?;
    let leaf_not_after = now_unix.saturating_add(DEFAULT_LEAF_TTL_SECS);
    let leaf_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der: &ca.cert_der,
        ca_key: &ca.keypair,
        node_name: &opts.node_name,
        leaf_ed25519_pub: &node_ed.public_bytes(),
        ext: &ext,
        serial: leaf_serial,
        not_before_unix: now_unix.saturating_sub(60),
        not_after_unix: leaf_not_after,
    })?;

    let mut store = V2Store::open(
        pdir.db_path(),
        pdir.floor_path(),
        cluster_id,
        opts.node_name.clone(),
        ca.keypair.public_bytes(),
        DaemonTrustState::Healthy,
    )?;
    let iss_ev = IssuanceEventV2::sign(
        &ca.keypair,
        cluster_id,
        opts.node_name.clone(),
        init_pk,
        init_pk,
        leaf_serial,
        0,
        IssuanceKind::Enroll,
        leaf_not_after,
        opts.node_name.clone(),
        1,
        now_unix,
    )?;
    let cert_epoch = CertEpochV2::sign(&ca.keypair, cluster_id, 1, now_unix)?;
    let issuer_epoch =
        IssuerEpochV2::sign(&ca.keypair, cluster_id, 1, opts.node_name.clone(), now_unix)?;
    store.insert_issuance(iss_ev)?;
    store.insert_cert_epoch(cert_epoch)?;
    store.promote_active_issuer(issuer_epoch)?;
    store.mark_initialized()?;
    drop(store);

    let ca_key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &ca.keypair.to_pkcs8_der()));
    let node_key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &node_ed.to_pkcs8_der()));
    write_private_atomic(&pdir.ca_cert_path(), ca.cert_pem.as_bytes())?;
    write_private_atomic(&pdir.ca_key_path(), ca_key_pem.as_bytes())?;
    write_private_atomic(
        &pdir.node_cert_path(),
        encode_pem("CERTIFICATE", &leaf_der).as_bytes(),
    )?;
    write_private_atomic(&pdir.node_key_path(), node_key_pem.as_bytes())?;
    save_x25519_keys(&pdir.x25519_path(), &node_x, None)?;
    let _ = TokenStore::open(pdir.tokens_path())?;
    let _ = SavedSessionsStore::open(pdir.saved_sessions_path())?;

    let cfg = V2NodeConfig {
        version: V2_CONFIG_VERSION,
        profile: opts.profile,
        cluster_id_hex: cluster_id.to_hex(),
        node_name: opts.node_name.as_str().to_owned(),
        description: opts.description,
        tags: opts.tags,
        fixed_mailboxes: opts.fixed_mailboxes,
        listen: opts.listen,
        connect: opts.connect,
        multicast: opts.multicast,
        multicast_address: opts.multicast_address,
        mcp_http_enabled: opts.mcp_http_enabled,
        mcp_http_bind: opts.mcp_http_bind.clone(),
        mcp_http_port: opts.mcp_http_port,
        mcp_http_sse_enabled: opts.mcp_http_sse_enabled,
        allowed_export_dir: opts.allowed_export_dir,
        is_admin: true,
        bootstrap_peers: Vec::new(),
    };
    cfg.save(&pdir.config_path())?;

    Ok(V2InitSummary {
        dir: pdir.root().display().to_string(),
        cluster_id_hex: cluster_id.to_hex(),
        ca_pubkey_hash_hex: to_lower_hex(&pubkey_sha256(&ca.keypair.public_bytes())),
        node_name: opts.node_name.as_str().to_owned(),
        is_admin: true,
        trust_state: "healthy".to_owned(),
        mcp_http_bind: opts.mcp_http_bind,
        mcp_http_port: opts.mcp_http_port,
    })
}

/// Persist a newly joined member node profile in `BootstrapSyncRequired` state.
pub fn save_enrolled_v2_node(
    dir: &Path,
    enrolled: &EnrolledNodeArtifacts,
    ed_key: &Ed25519Keypair,
    x25519_key: &X25519Secret,
    opts: V2InitOptions,
) -> Result<V2InitSummary, V2DaemonError> {
    let pdir = V2ProfileDir::new(dir);
    pdir.ensure_isolated_from_v1()?;
    if pdir.is_v2_dir() {
        return Err(V2DaemonError::AlreadyInitialized(
            "v2 profile already initialized",
        ));
    }
    fs::create_dir_all(pdir.root())?;
    fs::create_dir_all(pdir.artifacts_dir())?;

    let mut store = V2Store::open(
        pdir.db_path(),
        pdir.floor_path(),
        enrolled.cluster_id,
        opts.node_name.clone(),
        enrolled.verified.ca_pubkey,
        enrolled.verified.initial_trust_state(),
    )?;
    store.issuances_mut().observe_leaf(&enrolled.verified.leaf);
    drop(store);

    let node_key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &ed_key.to_pkcs8_der()));
    write_private_atomic(
        &pdir.ca_cert_path(),
        encode_pem("CERTIFICATE", &enrolled.verified.ca_cert_der).as_bytes(),
    )?;
    write_private_atomic(
        &pdir.node_cert_path(),
        encode_pem("CERTIFICATE", &enrolled.leaf_cert_der).as_bytes(),
    )?;
    write_private_atomic(&pdir.node_key_path(), node_key_pem.as_bytes())?;
    save_x25519_keys(&pdir.x25519_path(), x25519_key, None)?;
    let _ = TokenStore::open(pdir.tokens_path())?;
    let _ = SavedSessionsStore::open(pdir.saved_sessions_path())?;

    save_known_peers(
        &pdir.known_peers_path(),
        std::slice::from_ref(&enrolled.admin_node),
    )?;

    let cfg = V2NodeConfig {
        version: V2_CONFIG_VERSION,
        profile: opts.profile,
        cluster_id_hex: enrolled.cluster_id.to_hex(),
        node_name: opts.node_name.as_str().to_owned(),
        description: opts.description,
        tags: opts.tags,
        fixed_mailboxes: opts.fixed_mailboxes,
        listen: opts.listen,
        connect: opts.connect,
        multicast: opts.multicast,
        multicast_address: opts.multicast_address,
        mcp_http_enabled: opts.mcp_http_enabled,
        mcp_http_bind: opts.mcp_http_bind.clone(),
        mcp_http_port: opts.mcp_http_port,
        mcp_http_sse_enabled: opts.mcp_http_sse_enabled,
        allowed_export_dir: opts.allowed_export_dir,
        is_admin: false,
        bootstrap_peers: vec![enrolled.admin_node.as_str().to_owned()],
    };
    cfg.save(&pdir.config_path())?;

    Ok(V2InitSummary {
        dir: pdir.root().display().to_string(),
        cluster_id_hex: enrolled.cluster_id.to_hex(),
        ca_pubkey_hash_hex: to_lower_hex(&pubkey_sha256(&enrolled.verified.ca_pubkey)),
        node_name: opts.node_name.as_str().to_owned(),
        is_admin: false,
        trust_state: "bootstrap_sync_required".to_owned(),
        mcp_http_bind: opts.mcp_http_bind,
        mcp_http_port: opts.mcp_http_port,
    })
}

/// Load a Protocol v2 profile's configuration, verified cryptographic identity (including
/// unexpired `previous_x25519` grace key), and `V2Store`.
pub fn load_v2_identity_and_store(
    dir: &Path,
    now_unix: u64,
) -> Result<(V2NodeConfig, DaemonIdentity, V2Store), V2DaemonError> {
    let pdir = V2ProfileDir::new(dir);
    let cfg = V2NodeConfig::load(&pdir.config_path())?;
    let cluster_id = cfg.cluster_id()?;
    let local_node = cfg.node_name()?;
    let fixed_mailboxes = cfg.parsed_fixed_mailboxes()?;

    let ca_pem = fs::read(pdir.ca_cert_path())?;
    let ca_cert_der = decode_pem(&ca_pem, "CERTIFICATE")?;
    let ca_pub = verify_ca_cert(&ca_cert_der, now_unix)?;

    let leaf_pem = fs::read(pdir.node_cert_path())?;
    let leaf_cert_der = decode_pem(&leaf_pem, "CERTIFICATE")?;
    let verified_leaf = verify_leaf_cert(&ca_cert_der, &leaf_cert_der, &local_node, now_unix)?;

    let key_pem = Zeroizing::new(fs::read(pdir.node_key_path())?);
    let key_der = Zeroizing::new(decode_pem(&key_pem, "PRIVATE KEY")?);
    let ed25519_key = Ed25519Keypair::from_pkcs8_der(&key_der)?;
    if ed25519_key.public_bytes() != verified_leaf.ed25519_pub {
        return Err(V2DaemonError::InvalidConfig(
            "node private key does not match leaf certificate".to_owned(),
        ));
    }

    let (active_x25519, previous_x25519) = load_x25519_keys(&pdir.x25519_path(), now_unix)?;
    let ca_key = if pdir.ca_key_path().exists() {
        let ca_key_pem = Zeroizing::new(fs::read(pdir.ca_key_path())?);
        let ca_key_der = Zeroizing::new(decode_pem(&ca_key_pem, "PRIVATE KEY")?);
        let kp = Ed25519Keypair::from_pkcs8_der(&ca_key_der)?;
        if kp.public_bytes() != ca_pub {
            return Err(V2DaemonError::InvalidConfig(
                "CA private key does not match CA certificate".to_owned(),
            ));
        }
        Some(kp)
    } else {
        None
    };

    // If an initialized profile config exists while both SQLite DB and external trust floor
    // are missing, fail closed into `RecoverySyncOnly` rather than reopening empty `Healthy`.
    let initial_trust = if !pdir.db_path().exists() && !pdir.floor_path().exists() {
        DaemonTrustState::RecoverySyncOnly
    } else {
        DaemonTrustState::Healthy
    };
    let store = V2Store::open(
        pdir.db_path(),
        pdir.floor_path(),
        cluster_id,
        local_node.clone(),
        ca_pub,
        initial_trust,
    )?;

    let identity = DaemonIdentity {
        cluster_id,
        local_node,
        ca_cert_der,
        ca_pub,
        leaf_cert_der,
        ed25519_key,
        active_x25519,
        previous_x25519,
        ca_key,
        node_description: cfg.description.clone(),
        tags: cfg.tags.clone(),
        fixed_mailboxes,
    };

    Ok((cfg, identity, store))
}

fn collect_all_revocations(store: &V2Store) -> Result<Vec<RevocationEntryV2>, V2DaemonError> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let (page, has_more) = store.revocations().page_after(cursor, 64)?;
        for entry in page {
            cursor = Some(entry.entry_digest()?);
            out.push(entry);
        }
        if !has_more {
            break;
        }
    }
    Ok(out)
}

fn collect_all_issuances(store: &V2Store) -> Result<Vec<IssuanceEventV2>, V2DaemonError> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let (page, has_more) = store.issuances().page_after(cursor, 64)?;
        for ev in page {
            cursor = Some(ev.entry_digest()?);
            out.push(ev);
        }
        if !has_more {
            break;
        }
    }
    Ok(out)
}

/// Export an encrypted `CaBackupV2` container without overwriting an existing file.
pub fn export_v2_ca_backup(
    dir: &Path,
    out_file: &Path,
    passphrase: &str,
    iterations: u32,
    now_unix: u64,
) -> Result<Value, V2DaemonError> {
    let pdir = V2ProfileDir::new(dir);
    let (_cfg, id, store) = load_v2_identity_and_store(dir, now_unix)?;
    let Some(ca_key) = id.ca_key else {
        return Err(V2DaemonError::InvalidConfig(
            "CA private key is required to export a backup".to_owned(),
        ));
    };
    let issuer_epoch = store
        .issuer_epochs()
        .current_active()
        .map_err(|_| V2DaemonError::InvalidConfig("issuer epoch conflict".to_owned()))?
        .ok_or_else(|| V2DaemonError::InvalidConfig("no active issuer epoch".to_owned()))?;
    let cert_epoch = store
        .latest_cert_epoch()
        .cloned()
        .ok_or_else(|| V2DaemonError::InvalidConfig("no cert epoch in store".to_owned()))?;
    let issuance_events = collect_all_issuances(&store)?;
    let revocation_entries = collect_all_revocations(&store)?;
    let ca_pem = fs::read(pdir.ca_cert_path())?;
    let plain = CaBackupPlaintextV2 {
        cluster_id: id.cluster_id,
        ca_pem,
        ca_key_pkcs8: ca_key.to_pkcs8_der().to_vec(),
        issuer_epoch: issuer_epoch.clone(),
        cert_epoch,
        issuance_events,
        revocation_entries,
    };
    let sealed = CaBackupV2::seal(&plain, passphrase, iterations)?;
    write_new_private_file(out_file, &sealed)?;
    Ok(json!({
        "file": out_file.display().to_string(),
        "bytes": sealed.len(),
        "iterations": iterations,
        "issuances": plain.issuance_events.len(),
        "revocations": plain.revocation_entries.len(),
    }))
}

/// Restore an encrypted `CaBackupV2` container onto an EXISTING enrolled member node profile
/// in the same cluster. Never issues a new leaf certificate during restore and always places
/// the node in `RestoredHold` standby (`can_issue == false`) until full `StateSync` completes
/// and an operator explicitly runs `v2 ca promote`.
pub fn import_v2_ca_backup(
    dir: &Path,
    in_file: &Path,
    passphrase: &str,
    now_unix: u64,
) -> Result<Value, V2DaemonError> {
    let pdir = V2ProfileDir::new(dir);
    pdir.ensure_isolated_from_v1()?;
    if !pdir.is_v2_dir() || !pdir.node_cert_path().exists() || !pdir.node_key_path().exists() {
        return Err(V2DaemonError::InvalidConfig(
            "CA backup restore requires an existing enrolled member profile in the same cluster; join the node before importing CA backup".to_owned(),
        ));
    }
    let raw = fs::read(in_file)?;
    let restored = CaBackupV2::open(&raw, passphrase)?.verify(now_unix)?;
    let (mut cfg, existing_id, mut store) = load_v2_identity_and_store(dir, now_unix)?;
    if restored.plain.cluster_id != existing_id.cluster_id
        || restored.ca_pubkey != existing_id.ca_pub
    {
        return Err(V2DaemonError::InvalidConfig(
            "CA backup cluster_id or CA public key does not match this enrolled node profile"
                .to_owned(),
        ));
    }
    let ca_key = Ed25519Keypair::from_pkcs8_der(&restored.plain.ca_key_pkcs8)?;

    for ev in &restored.plain.issuance_events {
        store.insert_issuance(ev.clone())?;
    }
    for rev in &restored.plain.revocation_entries {
        store.insert_revocation(rev.clone(), now_unix)?;
    }
    store.insert_cert_epoch(restored.plain.cert_epoch.clone())?;
    store.insert_issuer_epoch(restored.plain.issuer_epoch.clone())?;
    if store.trust_state() != DaemonTrustState::RecoverySyncOnly {
        store.enter_restored_hold()?;
    }
    let can_issue = store.can_issue();
    let trust_state_str = match store.trust_state() {
        DaemonTrustState::RecoverySyncOnly => "recovery_sync_only",
        _ => "restored_hold",
    };
    let mut restored_peers = Vec::new();
    for ev in &restored.plain.issuance_events {
        if ev.node_name != existing_id.local_node {
            restored_peers.push(ev.node_name.clone());
        }
    }
    drop(store);

    let ca_key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &ca_key.to_pkcs8_der()));
    write_private_atomic(&pdir.ca_key_path(), ca_key_pem.as_bytes())?;
    merge_known_peers(
        &pdir.known_peers_path(),
        &existing_id.local_node,
        &restored_peers,
    );

    cfg.is_admin = true;
    cfg.save(&pdir.config_path())?;

    Ok(json!({
        "dir": pdir.root().display().to_string(),
        "cluster_id_hex": existing_id.cluster_id.to_hex(),
        "node_name": existing_id.local_node.as_str(),
        "trust_state": trust_state_str,
        "can_issue": can_issue,
        "issuances": restored.plain.issuance_events.len(),
        "revocations": restored.plain.revocation_entries.len(),
    }))
}

/// Explicitly promote this CA-capable admin node to active issuer (`issuer_epoch = max + 1`).
/// Requires `Healthy` trust state (completed full sync out of `RestoredHold`/`RecoverySyncOnly`).
pub fn promote_v2_issuer(dir: &Path, now_unix: u64) -> Result<Value, V2DaemonError> {
    let (_cfg, id, mut store) = load_v2_identity_and_store(dir, now_unix)?;
    let Some(ca_key) = id.ca_key else {
        return Err(V2DaemonError::InvalidConfig(
            "CA private key is required to promote active issuer".to_owned(),
        ));
    };
    if store.trust_state() != DaemonTrustState::Healthy {
        return Err(V2DaemonError::InvalidConfig(
            "cannot promote issuer before completing full state_sync to healthy state".to_owned(),
        ));
    }
    let next_epoch = store.issuer_epochs().next_promote_epoch()?;
    let epoch = IssuerEpochV2::sign(
        &ca_key,
        id.cluster_id,
        next_epoch,
        id.local_node.clone(),
        now_unix,
    )?;
    store.promote_active_issuer(epoch)?;
    Ok(json!({
        "active_issuer_node": id.local_node.as_str(),
        "issuer_epoch": next_epoch,
        "can_issue": store.can_issue(),
    }))
}

/// Explicit operator single-peer recovery override to exit `RecoverySyncOnly` with warning.
pub fn override_v2_recovery_single_peer(dir: &Path, now_unix: u64) -> Result<Value, V2DaemonError> {
    let (_cfg, _id, mut store) = load_v2_identity_and_store(dir, now_unix)?;
    let completion = store.complete_recovery_sync(true, now_unix)?;
    Ok(json!({
        "completion": format!("{completion:?}"),
        "trust_state": format!("{:?}", store.trust_state()).to_lowercase(),
    }))
}

/// Sign and persist a revocation entry using the admin CA key.
pub fn revoke_v2_target(
    dir: &Path,
    target_node: NodeName,
    scope: RevocationScope,
    reason: String,
    now_unix: u64,
) -> Result<Value, V2DaemonError> {
    let (_cfg, id, mut store) = load_v2_identity_and_store(dir, now_unix)?;
    let Some(ca_key) = id.ca_key else {
        return Err(V2DaemonError::InvalidConfig(
            "CA private key is required to issue revocations".to_owned(),
        ));
    };
    let (pubkey_hash, cert_serial, cert_not_after) = match scope {
        RevocationScope::Node => (None, None, 0),
        RevocationScope::Pubkey => {
            let ev = find_latest_issuance(&store, &target_node).ok_or_else(|| {
                V2DaemonError::InvalidConfig(format!(
                    "no issuance record found for node '{target_node}'"
                ))
            })?;
            (Some(ev.current_pubkey_sha256), None, ev.not_after)
        }
        RevocationScope::Certificate => {
            let ev = find_latest_issuance(&store, &target_node).ok_or_else(|| {
                V2DaemonError::InvalidConfig(format!(
                    "no issuance record found for node '{target_node}'"
                ))
            })?;
            (None, Some(ev.cert_serial), ev.not_after)
        }
    };
    let entry = RevocationEntryV2::sign(
        &ca_key,
        id.cluster_id,
        scope,
        target_node.clone(),
        pubkey_hash,
        cert_serial,
        id.local_node,
        now_unix,
        reason.clone(),
        cert_not_after,
    )?;
    let digest = to_lower_hex(&entry.entry_digest()?);
    let result = store.insert_revocation(entry, now_unix)?;
    Ok(json!({
        "target_node": target_node.as_str(),
        "scope": format!("{scope:?}").to_lowercase(),
        "reason": reason,
        "entry_digest_hex": digest,
        "result": format!("{result:?}"),
        "revocation_count": store.revocations().len(),
    }))
}

fn find_latest_issuance(store: &V2Store, target: &NodeName) -> Option<IssuanceEventV2> {
    let mut best: Option<IssuanceEventV2> = None;
    let mut cursor = None;
    while let Ok((page, has_more)) = store.issuances().page_after(cursor, 64) {
        for ev in page {
            cursor = ev.entry_digest().ok();
            if &ev.node_name == target && best.as_ref().is_none_or(|b| ev.cert_seq >= b.cert_seq) {
                best = Some(ev);
            }
        }
        if !has_more {
            break;
        }
    }
    best
}

/// Runtime options for launching a Protocol v2 daemon instance.
#[derive(Clone)]
pub struct V2DaemonOptions {
    pub info_publish_interval: Duration,
    pub sync_interval: Duration,
    pub maintenance_interval: Duration,
    pub outbox_cfg: OutboxWorkerConfig,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for V2DaemonOptions {
    fn default() -> Self {
        Self {
            info_publish_interval: Duration::from_secs(30),
            sync_interval: Duration::from_secs(15),
            maintenance_interval: Duration::from_secs(60),
            outbox_cfg: OutboxWorkerConfig::default(),
            clock: Arc::new(system_now_unix),
        }
    }
}

/// Handle to a running Protocol v2 daemon (inbound workers, outbox worker,
/// optional loopback MCP HTTP server, coordinator loop, and optional Zenoh controller).
pub struct V2DaemonHandle {
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<dyn V2OutboundTransport>,
    #[cfg(feature = "zenoh")]
    zenoh_controller: Option<un_agent_link_zenoh::TransportController>,
    mcp_handle: Option<McpHttpHandle>,
    workers: WorkerHandles,
    outbox_worker: OutboxWorkerHandle,
    coordinator_shutdown: watch::Sender<bool>,
    coordinator_task: Option<JoinHandle<()>>,
    info_notify: Arc<Notify>,
    latest_maintenance: Arc<Mutex<Option<MaintenanceReport>>>,
    rpc_timeout: Duration,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    x25519_path: PathBuf,
    known_peers_path: PathBuf,
    bootstrap_peers: Vec<NodeName>,
}

impl V2DaemonHandle {
    pub fn runtime(&self) -> Arc<V2DaemonRuntime> {
        self.runtime.clone()
    }

    pub fn mcp_addr(&self) -> Option<SocketAddr> {
        self.mcp_handle.as_ref().map(McpHttpHandle::local_addr)
    }

    pub fn mcp_handle(&self) -> Option<&McpHttpHandle> {
        self.mcp_handle.as_ref()
    }

    pub fn info_notify(&self) -> Arc<Notify> {
        self.info_notify.clone()
    }

    pub fn latest_maintenance(&self) -> Option<MaintenanceReport> {
        self.latest_maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn doctor_report(&self) -> DoctorV2Report {
        #[cfg(feature = "zenoh")]
        let transport_diag = self
            .zenoh_controller
            .as_ref()
            .map(|c| c.diagnostics().into());
        #[cfg(not(feature = "zenoh"))]
        let transport_diag = None;
        let s = self.runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        let mut rep = build_doctor_v2_report(&s, self.mcp_addr(), transport_diag);
        drop(s);
        if let Some(m) = self.latest_maintenance() {
            for err in m.errors {
                rep.warnings.push(format!("maintenance_error: {err}"));
            }
        }
        rep
    }

    /// Update active session claims from MCP HTTP, publish local `InfoSnapshotV2`,
    /// and run wildcard peer discovery to populate `PeerDirectory`.
    pub async fn publish_info_and_discover_once(&self) {
        let now = (self.clock)();
        if let Some(ref mcp) = self.mcp_handle {
            self.runtime
                .set_active_sessions(mcp.active_session_claims(now));
        }
        publish_and_discover_once(
            &self.runtime,
            self.transport.as_ref(),
            self.rpc_timeout,
            now,
            &self.known_peers_path,
        )
        .await;
    }

    /// Run one anti-entropy `StateSync` pass against known/bootstrap/discovered peers
    /// and advance `BootstrapSyncRequired` / `RecoverySyncOnly` / `RestoredHold` when converged.
    pub async fn sync_peers_once(&self) {
        let synced = sync_with_known_peers_once(
            &self.runtime,
            self.transport.as_ref(),
            self.rpc_timeout,
            &self.clock,
            &self.known_peers_path,
            &self.bootstrap_peers,
        )
        .await;
        #[cfg(feature = "zenoh")]
        if synced && let Some(ref ctrl) = self.zenoh_controller {
            let can_issue = self
                .runtime
                .store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .can_issue();
            let _ = ctrl.set_active_issuer(can_issue).await;
        }
        #[cfg(not(feature = "zenoh"))]
        let _ = synced;
    }

    /// Run one periodic maintenance pass and persist any expired `previous_x25519` state.
    pub fn run_maintenance_once(&self) -> MaintenanceReport {
        let now = (self.clock)();
        let prev_existed = self
            .runtime
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .previous_x25519
            .is_some();
        let rep = self.runtime.run_periodic_maintenance(now);
        if !rep.errors.is_empty() {
            eprintln!("v2 maintenance errors: {:?}", rep.errors);
        }
        let prev_now = self
            .runtime
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .previous_x25519
            .is_some();
        if prev_existed && !prev_now {
            let id = self
                .runtime
                .identity
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let _ = save_x25519_keys(&self.x25519_path, &id.active_x25519, None);
        }
        if let Some(ref mcp) = self.mcp_handle {
            let _ = mcp.retire_completed_or_expired();
        }
        *self
            .latest_maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(rep.clone());
        rep
    }

    /// Gracefully stop background tasks, MCP HTTP server, inbound workers, and Zenoh transport.
    pub async fn shutdown(mut self) {
        let _ = self.coordinator_shutdown.send(true);
        if let Some(task) = self.coordinator_task.take() {
            task.abort();
        }
        self.outbox_worker.abort_all();
        self.workers.abort_all();
        if let Some(ref mut mcp) = self.mcp_handle {
            mcp.shutdown();
        }
        #[cfg(feature = "zenoh")]
        if let Some(ctrl) = self.zenoh_controller.take() {
            let _ = ctrl.drain_and_close(Duration::from_secs(2)).await;
        }
    }
}

async fn publish_and_discover_once(
    runtime: &V2DaemonRuntime,
    transport: &dyn V2OutboundTransport,
    rpc_timeout: Duration,
    now: u64,
    known_peers_path: &Path,
) {
    if !runtime.allows_outbound(Purpose::Info) {
        return;
    }
    if let Ok(put_bytes) = runtime.build_info_snapshot_put(now) {
        let _ = transport.put_info(put_bytes).await;
    }
    if let Ok(query_env) = runtime.build_info_query(None, now) {
        let nonce = query_env.envelope.nonce;
        if let Ok(replies) = transport
            .get_wildcard_info(query_env.encoded, rpc_timeout)
            .await
        {
            let mut discovered = Vec::new();
            for reply in replies {
                let node_opt = reply.key.destination_node().cloned();
                if runtime.apply_info_query_reply(&reply.payload, node_opt.as_ref(), nonce, now)
                    && let Some(n) = node_opt
                {
                    discovered.push(n);
                }
            }
            let local = runtime
                .identity
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .local_node
                .clone();
            for p in runtime
                .peers
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .peer_names()
            {
                if p != local && !discovered.contains(&p) {
                    discovered.push(p);
                }
            }
            merge_known_peers(known_peers_path, &local, &discovered);
        }
    }
}

async fn sync_with_known_peers_once(
    runtime: &V2DaemonRuntime,
    transport: &dyn V2OutboundTransport,
    rpc_timeout: Duration,
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
    known_peers_path: &Path,
    bootstrap_peers: &[NodeName],
) -> bool {
    let (cluster_id, local_node) = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        (id.cluster_id, id.local_node.clone())
    };
    let mut candidate_set: BTreeSet<NodeName> = BTreeSet::new();
    let revoked_nodes: BTreeSet<NodeName> = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        let mut rev_set = BTreeSet::new();
        let mut cur = None;
        while let Ok((page, has_more)) = s.revocations().page_after(cur, 64) {
            for r in page {
                cur = r.entry_digest().ok();
                if r.scope == RevocationScope::Node {
                    rev_set.insert(r.target_node);
                }
            }
            if !has_more {
                break;
            }
        }
        let mut icur = None;
        while let Ok((page, has_more)) = s.issuances().page_after(icur, 64) {
            for ev in page {
                icur = ev.entry_digest().ok();
                if ev.node_name != local_node && !rev_set.contains(&ev.node_name) {
                    candidate_set.insert(ev.node_name);
                }
            }
            if !has_more {
                break;
            }
        }
        rev_set
    };
    for p in runtime
        .peers
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .peer_names()
    {
        if p != local_node && !revoked_nodes.contains(&p) {
            candidate_set.insert(p);
        }
    }
    for p in bootstrap_peers {
        if p != &local_node && !revoked_nodes.contains(p) {
            candidate_set.insert(p.clone());
        }
    }
    for p in load_known_peers(known_peers_path) {
        if p != local_node && !revoked_nodes.contains(&p) {
            candidate_set.insert(p);
        }
    }

    let peer_list: Vec<NodeName> = if candidate_set.is_empty()
        && runtime.allows_outbound(Purpose::Info)
    {
        let now = clock();
        if let Ok(q) = runtime.build_info_query(None, now) {
            let nonce = q.envelope.nonce;
            let mut discovered = Vec::new();
            if let Ok(replies) = transport.get_wildcard_info(q.encoded, rpc_timeout).await {
                for r in replies {
                    if let Some(node) = r.key.destination_node() {
                        let node_c = node.clone();
                        if runtime.apply_info_query_reply(&r.payload, Some(&node_c), nonce, now) {
                            discovered.push(node_c);
                        }
                    }
                }
            }
            for p in discovered {
                if p != local_node && !revoked_nodes.contains(&p) {
                    candidate_set.insert(p);
                }
            }
            for p in runtime
                .peers
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .peer_names()
            {
                if p != local_node && !revoked_nodes.contains(&p) {
                    candidate_set.insert(p);
                }
            }
            let merged: Vec<NodeName> = candidate_set.iter().cloned().collect();
            merge_known_peers(known_peers_path, &local_node, &merged);
            merged
        } else {
            Vec::new()
        }
    } else {
        candidate_set.into_iter().collect()
    };

    let mut any_synced = false;
    let mut synced_peers = Vec::new();
    for peer in peer_list {
        let mut rev_cursor = None;
        let mut iss_cursor = None;
        for _ in 0..MAX_STATE_SYNC_PAGES_PER_PEER {
            let now = clock();
            let Ok(req_env) = runtime.build_state_sync_request(&peer, rev_cursor, iss_cursor, now)
            else {
                break;
            };
            let req_nonce = req_env.envelope.nonce;
            let (rev_h, iss_h) = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                (s.revocations().set_hash(), s.issuances().set_hash())
            };
            let req_payload = StateSyncReqV2 {
                rev_after_digest: rev_cursor,
                rev_max_entries: STATE_SYNC_REV_PAGE,
                requester_rev_set_hash: rev_h,
                iss_after_digest: iss_cursor,
                iss_max_entries: STATE_SYNC_ISS_PAGE,
                requester_iss_set_hash: iss_h,
            };
            let key = KeyExprV2::state_sync(cluster_id, peer.clone());
            let Ok(reply_bytes) = transport
                .get_unicast(key, req_env.encoded, rpc_timeout)
                .await
            else {
                break;
            };
            let Ok(step) = runtime.apply_state_sync_reply(
                &reply_bytes,
                &peer,
                &req_payload,
                req_nonce,
                clock(),
            ) else {
                break;
            };
            rev_cursor = step.next_rev_cursor;
            iss_cursor = step.next_iss_cursor;
            if !step.rev_has_more && !step.iss_has_more {
                if step.cycle_converged && !step.had_page_error {
                    any_synced = true;
                    synced_peers.push(peer.clone());
                    let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    match s.trust_state() {
                        DaemonTrustState::BootstrapSyncRequired if step.hashes_match => {
                            let _ = s.complete_bootstrap_sync(
                                step.peer_rev_set_hash,
                                step.peer_iss_set_hash,
                            );
                        }
                        DaemonTrustState::RecoverySyncOnly => {
                            let _ = s.complete_recovery_sync(false, clock());
                        }
                        DaemonTrustState::RestoredHold => {
                            let _ = s.complete_restored_sync_to_standby();
                        }
                        _ => {}
                    }
                }
                break;
            }
        }
    }
    merge_known_peers(known_peers_path, &local_node, &synced_peers);
    any_synced
}

#[allow(clippy::too_many_arguments)]
async fn start_v2_daemon_core(
    pdir: V2ProfileDir,
    cfg: V2NodeConfig,
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<dyn V2OutboundTransport>,
    #[cfg(feature = "zenoh")] zenoh_controller: Option<un_agent_link_zenoh::TransportController>,
    workers: WorkerHandles,
    opts: V2DaemonOptions,
) -> Result<V2DaemonHandle, V2DaemonError> {
    let now = (opts.clock)();
    let startup_maint = runtime.run_startup_maintenance(now);
    if !startup_maint.errors.is_empty() {
        eprintln!("v2 startup maintenance errors: {:?}", startup_maint.errors);
    }
    let latest_maintenance = Arc::new(Mutex::new(Some(startup_maint)));

    let (mcp_handle, outbound_rx) = if cfg.mcp_http_enabled {
        let tokens = Arc::new(Mutex::new(TokenStore::open(pdir.tokens_path())?));
        let saved = Arc::new(Mutex::new(SavedSessionsStore::open(
            pdir.saved_sessions_path(),
        )?));
        let mut mcp_cfg = McpHttpConfig::loopback_default(&cfg.profile, pdir.artifacts_dir());
        mcp_cfg.bind = cfg.mcp_bind_ip()?;
        mcp_cfg.port = cfg.mcp_http_port;
        mcp_cfg.enforce_bound_port = cfg.mcp_http_port != 0;
        mcp_cfg.sse_enabled = cfg.mcp_http_sse_enabled;
        mcp_cfg.allowed_export_dir = cfg.allowed_export_dir.clone();
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let handle = McpHttpServer::bind(
            mcp_cfg,
            runtime.store.clone(),
            tokens,
            saved,
            opts.clock.clone(),
            Some(runtime.clone()),
            Some(out_tx),
        )
        .await?;
        runtime.set_sse_notifier(handle.sse_notifier());
        (Some(handle), Some(out_rx))
    } else {
        (None, None)
    };

    let outbox_worker = spawn_outbox_worker_dyn(
        runtime.clone(),
        transport.clone(),
        opts.outbox_cfg.clone(),
        opts.clock.clone(),
        outbound_rx,
    );

    let bootstrap_peers: Vec<NodeName> = cfg
        .bootstrap_peers
        .iter()
        .filter_map(|s| NodeName::parse(s).ok())
        .collect();
    let known_peers_path = pdir.known_peers_path();

    let (coordinator_shutdown, mut shutdown_rx) = watch::channel(false);
    let info_notify = Arc::new(Notify::new());
    let coord_task = {
        let r = runtime.clone();
        let t = transport.clone();
        let clk = opts.clock.clone();
        let maint_slot = latest_maintenance.clone();
        let n_info = info_notify.clone();
        let rpc_timeout = opts.outbox_cfg.rpc_timeout;
        let x_path = pdir.x25519_path();
        let kp_path = known_peers_path.clone();
        let bp = bootstrap_peers.clone();
        let info_iv = opts.info_publish_interval.max(Duration::from_millis(50));
        let sync_iv = opts.sync_interval.max(Duration::from_millis(50));
        let maint_iv = opts.maintenance_interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            let mut info_tick = tokio::time::interval(info_iv);
            let mut sync_tick = tokio::time::interval(sync_iv);
            let mut maint_tick = tokio::time::interval(maint_iv);
            info_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            maint_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = n_info.notified() => {
                        publish_and_discover_once(&r, t.as_ref(), rpc_timeout, clk(), &kp_path).await;
                    }
                    _ = info_tick.tick() => {
                        publish_and_discover_once(&r, t.as_ref(), rpc_timeout, clk(), &kp_path).await;
                    }
                    _ = sync_tick.tick() => {
                        let _ = sync_with_known_peers_once(&r, t.as_ref(), rpc_timeout, &clk, &kp_path, &bp).await;
                    }
                    _ = maint_tick.tick() => {
                        let now_m = clk();
                        let prev_before = r.identity.read().unwrap_or_else(|e| e.into_inner()).previous_x25519.is_some();
                        let rep = r.run_periodic_maintenance(now_m);
                        if !rep.errors.is_empty() {
                            eprintln!("v2 maintenance errors: {:?}", rep.errors);
                        }
                        let prev_after = r.identity.read().unwrap_or_else(|e| e.into_inner()).previous_x25519.is_some();
                        if prev_before && !prev_after {
                            let id = r.identity.read().unwrap_or_else(|e| e.into_inner());
                            let _ = save_x25519_keys(&x_path, &id.active_x25519, None);
                        }
                        *maint_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(rep);
                    }
                }
            }
        })
    };

    Ok(V2DaemonHandle {
        runtime,
        transport,
        #[cfg(feature = "zenoh")]
        zenoh_controller,
        mcp_handle,
        workers,
        outbox_worker,
        coordinator_shutdown,
        coordinator_task: Some(coord_task),
        info_notify,
        latest_maintenance,
        rpc_timeout: opts.outbox_cfg.rpc_timeout,
        clock: opts.clock,
        x25519_path: pdir.x25519_path(),
        known_peers_path,
        bootstrap_peers,
    })
}

fn spawn_outbox_worker_dyn(
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<dyn V2OutboundTransport>,
    cfg: OutboxWorkerConfig,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    outbound_rx: Option<mpsc::UnboundedReceiver<crate::v2::mcp_http::OutboundMcpEvent>>,
) -> OutboxWorkerHandle {
    struct DynTransport(Arc<dyn V2OutboundTransport>);
    impl V2OutboundTransport for DynTransport {
        fn put_info<'a>(
            &'a self,
            payload: Vec<u8>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), un_agent_link_zenoh::TransportError>>
                    + Send
                    + 'a,
            >,
        > {
            self.0.put_info(payload)
        }
        fn get_unicast<'a>(
            &'a self,
            key: KeyExprV2,
            payload: Vec<u8>,
            timeout: Duration,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Vec<u8>, un_agent_link_zenoh::TransportError>,
                    > + Send
                    + 'a,
            >,
        > {
            self.0.get_unicast(key, payload, timeout)
        }
        fn get_wildcard_info<'a>(
            &'a self,
            payload: Vec<u8>,
            timeout: Duration,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            Vec<un_agent_link_zenoh::WildcardReply>,
                            un_agent_link_zenoh::TransportError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            self.0.get_wildcard_info(payload, timeout)
        }
    }
    spawn_outbox_worker(
        runtime,
        Arc::new(DynTransport(transport)),
        cfg,
        clock,
        outbound_rx,
    )
}

/// Start a Protocol v2 daemon backed by an in-memory transport node (no network sockets).
pub async fn start_v2_daemon_with_in_memory(
    dir: &Path,
    node: Arc<InMemoryNode>,
    opts: V2DaemonOptions,
) -> Result<V2DaemonHandle, V2DaemonError> {
    let pdir = V2ProfileDir::new(dir);
    let now = (opts.clock)();
    let (cfg, identity, store) = load_v2_identity_and_store(dir, now)?;
    let art_cfg = ArtifactJournalConfig::new(pdir.artifacts_dir());
    let runtime = Arc::new(V2DaemonRuntime::new(store, identity, art_cfg));
    let workers = spawn_in_memory_workers(node.clone(), runtime.clone(), opts.clock.clone());
    start_v2_daemon_core(
        pdir,
        cfg,
        runtime,
        node,
        #[cfg(feature = "zenoh")]
        None,
        workers,
        opts,
    )
    .await
}

/// Start a Protocol v2 daemon backed by the real mTLS Zenoh transport.
#[cfg(feature = "zenoh")]
pub async fn start_v2_daemon(
    dir: &Path,
    opts: V2DaemonOptions,
) -> Result<V2DaemonHandle, V2DaemonError> {
    use un_agent_link_zenoh::{
        ConnectionMode, InboundQueuesConfig, OutboundSchedulerConfig, PreAuthRateLimitConfig,
        TlsCredentials, TransportConfig, TransportController,
    };

    let pdir = V2ProfileDir::new(dir);
    let now = (opts.clock)();
    let (cfg, identity, store) = load_v2_identity_and_store(dir, now)?;
    let cluster_id = identity.cluster_id;
    let local_node = identity.local_node.clone();
    let can_issue = store.can_issue();

    let mut revoked_peers = BTreeSet::new();
    for rev in collect_all_revocations(&store)? {
        if rev.scope == RevocationScope::Node {
            revoked_peers.insert(rev.target_node);
        }
    }
    let mut allowed_peers = BTreeSet::new();
    for ev in collect_all_issuances(&store)? {
        if ev.node_name != local_node && !revoked_peers.contains(&ev.node_name) {
            allowed_peers.insert(ev.node_name);
        }
    }
    for s in &cfg.bootstrap_peers {
        if let Ok(n) = NodeName::parse(s)
            && n != local_node
            && !revoked_peers.contains(&n)
        {
            allowed_peers.insert(n);
        }
    }
    for n in load_known_peers(&pdir.known_peers_path()) {
        if n != local_node && !revoked_peers.contains(&n) {
            allowed_peers.insert(n);
        }
    }
    let has_known_peers = !allowed_peers.is_empty();

    let mode = match (cfg.listen.is_empty(), cfg.connect.is_empty()) {
        (true, true) => ConnectionMode::Auto {
            multicast_address: cfg.multicast_address.clone(),
            multicast_interface: None,
        },
        (false, true) => ConnectionMode::ExplicitListen {
            listen: cfg.listen.clone(),
            multicast: cfg.multicast,
            multicast_address: cfg.multicast_address.clone(),
            multicast_interface: None,
        },
        (true, false) => ConnectionMode::OutboundOnly {
            connect: cfg.connect.clone(),
        },
        (false, false) => ConnectionMode::ExplicitBoth {
            listen: cfg.listen.clone(),
            connect: cfg.connect.clone(),
            multicast: cfg.multicast,
            multicast_address: cfg.multicast_address.clone(),
            multicast_interface: None,
        },
    };

    let ca_pem = fs::read(pdir.ca_cert_path())?;
    let node_pem = fs::read(pdir.node_cert_path())?;
    let node_key_pem = fs::read(pdir.node_key_path())?;
    let transport_cfg = TransportConfig {
        cluster_id,
        local_node,
        mode,
        tls: TlsCredentials::new(ca_pem, node_pem, node_key_pem),
        allowed_peers,
        revoked_peers,
        queues: InboundQueuesConfig::default(),
        pre_auth_limiter: PreAuthRateLimitConfig::default(),
        outbound: OutboundSchedulerConfig::default(),
    };
    let (controller, receivers) = TransportController::open(&transport_cfg, now).await?;
    // Do not advertise active issuer until initial peer epoch sync completes when peers exist.
    let initial_issuer_active = if has_known_peers { false } else { can_issue };
    controller.set_active_issuer(initial_issuer_active).await?;
    let outbound = Arc::new(controller.outbound());
    let art_cfg = ArtifactJournalConfig::new(pdir.artifacts_dir());
    let runtime = Arc::new(V2DaemonRuntime::new(store, identity, art_cfg));
    let workers =
        crate::v2::runtime::spawn_zenoh_workers(receivers, runtime.clone(), opts.clock.clone());
    start_v2_daemon_core(
        pdir,
        cfg,
        runtime,
        outbound,
        Some(controller),
        workers,
        opts,
    )
    .await
}

/// Default isolated Protocol v2 profile directory (`~/.config/un-agent-link-v2` on Linux,
/// `%LOCALAPPDATA%\un-agent-link-v2` on Windows, or `$UAL_V2_DIR`).
pub fn default_v2_dir() -> Result<PathBuf, V2DaemonError> {
    if let Some(dir) = std::env::var_os("UAL_V2_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(base).join("un-agent-link-v2"));
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(".config").join("un-agent-link-v2"));
    }
    let _ = Ipv4Addr::LOCALHOST;
    let _ = Purpose::Info;
    Err(V2DaemonError::InvalidConfig(
        "cannot determine default v2 directory; pass --dir DIR".to_owned(),
    ))
}
