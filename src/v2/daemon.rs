//! Protocol v2 daemon profile persistence, persistent X25519 key-grace storage,
//! CA backup/restore, and full runtime orchestration (`docs/protocol.md`,
//! `docs/zenoh-transport.md`, `docs/mcp-http.md`).

#![forbid(unsafe_code)]

use crate::v2::admin_ipc::{
    AdminIpcCommand, AdminIpcHandler, AdminIpcReplySink, AdminIpcResponse, AdminIpcServer,
};
use crate::v2::artifact_journal::ArtifactJournalConfig;
use crate::v2::cli_contract::{DoctorV2Report, build_doctor_v2_report};
use crate::v2::mcp_http::{
    DEFAULT_MCP_HTTP_PORT, McpHttpConfig, McpHttpError, McpHttpHandle, McpHttpServer,
    system_now_unix,
};
use crate::v2::onboarding::{
    EnrolledNodeArtifacts, InviteIssuerParams, run_invite_issuer_tcp_with_hook,
};
use crate::v2::outbox_worker::{
    OutboxWorkerConfig, OutboxWorkerHandle, SwappableOutboundTransport, V2OutboundTransport,
    spawn_outbox_worker,
};
use crate::v2::reload::should_auto_renew;
use crate::v2::runtime::{
    DaemonIdentity, IssuerReadinessCheck, MaintenanceReport, V2DaemonRuntime, WorkerHandles,
    spawn_in_memory_workers,
};
use crate::v2::saved_sessions::{SavedSessionsError, SavedSessionsStore};
use crate::v2::store::{
    NodeRenewalRecord, NodeRenewalStage, PeerSyncRecord, V2Store, V2StoreError,
};
use crate::v2::tokens::{TokenError, TokenStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;
use un_agent_link_protocol::cert::{
    LeafExtV2, LeafIssueParams, VerifiedLeafCert, generate_ca, issue_leaf_cert, verify_ca_cert,
    verify_leaf_cert,
};
use un_agent_link_protocol::crypto::{Ed25519Keypair, X25519Secret, random_bytes, sha256};
use un_agent_link_protocol::envelope::{
    EnvelopeTarget, PayloadV2, SealEnvelopeParams, seal_envelope, verify_ack,
};
use un_agent_link_protocol::identity::{
    CertSerial, ClusterId, MailboxId, NodeName, pubkey_sha256, to_lower_hex,
};
use un_agent_link_protocol::onboarding::{InviteAttemptLimiter, normalize_invite_code};
use un_agent_link_protocol::payloads::{
    CaBackupPlaintextV2, CaBackupV2, RenewCommitV2, RenewRequestV2, RenewResponseV2, StateSyncReqV2,
};
use un_agent_link_protocol::state::{
    CertEpochV2, DaemonTrustState, IssuanceEventV2, IssuanceKind, IssuerEpochV2, RevocationEntryV2,
    RevocationScope, generate_unique_serial,
};
use un_agent_link_protocol::{AckStatus, AckSubcode, HPKE_KEY_GRACE_SECS, ProtocolError, Purpose};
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
    AlreadyRunning(&'static str),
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
            Self::AlreadyRunning(msg) => write!(f, "daemon already running: {msg}"),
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
    pub fn active_identity_path(&self) -> PathBuf {
        self.root.join("v2-identity-active.json")
    }
    pub fn known_peers_path(&self) -> PathBuf {
        self.root.join("v2-known-peers.json")
    }
    pub fn lock_path(&self) -> PathBuf {
        self.root.join("v2-daemon.lock")
    }
    pub fn ipc_path(&self) -> PathBuf {
        self.root.join("v2-admin-ipc.json")
    }
    pub fn pending_renewal_path(&self) -> PathBuf {
        self.root.join("v2-pending-renewal.json")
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast_interface: Option<String>,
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
                if m.starts_with('~') {
                    return Err(V2DaemonError::InvalidConfig(
                        "leased address cannot be a fixed mailbox".into(),
                    ));
                }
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
        self.parsed_fixed_mailboxes()?;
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

fn merge_known_peers_checked(
    path: &Path,
    local_node: &NodeName,
    discovered: &[NodeName],
) -> Result<(), V2DaemonError> {
    if discovered.is_empty() {
        return Ok(());
    }
    // Publication and state sync may discover different peers concurrently.
    static MERGE: Mutex<()> = Mutex::new(());
    let _guard = MERGE.lock().unwrap_or_else(|e| e.into_inner());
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
        save_known_peers(path, &merged)?;
    }
    Ok(())
}

fn merge_known_peers(path: &Path, local_node: &NodeName, discovered: &[NodeName]) {
    let _ = merge_known_peers_checked(path, local_node, discovered);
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

/// Exclusive OS advisory lock held for the lifetime of a running v2 daemon profile
/// or an offline mutating CLI command.
pub struct ProfileLock {
    _file: File,
    profile_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl Drop for ProfileLock {
    fn drop(&mut self) {
        // A concurrent fork may retain a duplicate descriptor until exec.
        // Release flock at the end of this guard's lifetime even in that window.
        let _ = self._file.unlock();
    }
}

impl ProfileLock {
    /// Root profile directory bound to this exclusive lock.
    pub fn profile_root(&self) -> &Path {
        &self.profile_root
    }
}

/// Result of atomically classifying a v2 profile's lock ownership before performing
/// management operations.
pub enum ProfileAccess {
    /// No daemon is running; caller holds the exclusive lock until this value is dropped.
    Offline(ProfileLock),
    /// A live daemon currently holds the exclusive lock; caller must route via admin IPC.
    RunningDaemon,
}

/// Acquire the exclusive profile lock before binding any ports or opening the daemon store.
pub fn try_acquire_profile_lock(pdir: &V2ProfileDir) -> Result<ProfileLock, V2DaemonError> {
    fs::create_dir_all(pdir.root())?;
    let path = pdir.lock_path();
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(ProfileLock {
            _file: file,
            profile_root: pdir.root().to_path_buf(),
        }),
        Err(fs::TryLockError::WouldBlock) => Err(V2DaemonError::AlreadyRunning(
            "another v2 daemon holds this profile lock",
        )),
        Err(fs::TryLockError::Error(e)) => Err(V2DaemonError::Io(e)),
    }
}

/// Atomically acquire the exclusive profile lock for offline operations or detect a
/// running daemon (`WouldBlock`). Propagates I/O errors instead of assuming offline.
pub fn acquire_profile_access(pdir: &V2ProfileDir) -> Result<ProfileAccess, V2DaemonError> {
    if !pdir.root().exists() {
        return Err(V2DaemonError::InvalidConfig(
            "v2 profile directory does not exist".to_owned(),
        ));
    }
    let path = pdir.lock_path();
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(ProfileAccess::Offline(ProfileLock {
            _file: file,
            profile_root: pdir.root().to_path_buf(),
        })),
        Err(fs::TryLockError::WouldBlock) => Ok(ProfileAccess::RunningDaemon),
        Err(fs::TryLockError::Error(e)) => Err(V2DaemonError::Io(e)),
    }
}

/// Return `true` if a live v2 daemon currently holds this profile's exclusive lock.
pub fn is_profile_daemon_running(pdir: &V2ProfileDir) -> bool {
    let path = pdir.lock_path();
    if !path.exists() {
        return false;
    }
    let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&path) else {
        return false;
    };
    matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock))
}

/// Load active X25519 key and unexpired previous X25519 key (surviving daemon restarts).
pub fn load_x25519_keys(
    path: &Path,
    now_unix: u64,
) -> Result<(X25519Secret, Option<(X25519Secret, u64)>), V2DaemonError> {
    let (active, previous, _) = load_x25519_keys_checked(path, now_unix)?;
    Ok((active, previous))
}

type LoadedX25519 = (X25519Secret, Option<(X25519Secret, u64)>, bool);

fn load_x25519_keys_checked(path: &Path, now_unix: u64) -> Result<LoadedX25519, V2DaemonError> {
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
    let had_previous = dto.previous_hex.is_some() || dto.previous_until.is_some();
    let previous = match (dto.previous_hex, dto.previous_until) {
        (Some(hex), Some(until)) if until > now_unix => {
            let prev_bytes = Zeroizing::new(decode_hex_fixed::<32>(&hex)?);
            Some((X25519Secret::from_bytes(*prev_bytes), until))
        }
        _ => None,
    };
    let had_expired_previous = had_previous && previous.is_none();
    Ok((active, previous, had_expired_previous))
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
    pub multicast_interface: Option<String>,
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
            description: "U.N. AgentLink v2 node".to_owned(),
            tags: Vec::new(),
            fixed_mailboxes: DEFAULT_FIXED_MAILBOXES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            listen: Vec::new(),
            connect: Vec::new(),
            multicast: true,
            multicast_address: None,
            multicast_interface: None,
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

struct StagingCleanupGuard(Option<PathBuf>);

impl StagingCleanupGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn prepare_staging_dir(target: &Path) -> Result<(PathBuf, StagingCleanupGuard), V2DaemonError> {
    let pdir = V2ProfileDir::new(target);
    pdir.ensure_isolated_from_v1()?;
    if pdir.is_v2_dir() {
        return Err(V2DaemonError::AlreadyInitialized(
            "v2 profile already initialized",
        ));
    }
    if target.exists() {
        let mut rd = fs::read_dir(target)?;
        if rd.next().is_some() {
            return Err(V2DaemonError::AlreadyInitialized(
                "target directory is not empty",
            ));
        }
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let nonce = random_bytes::<8>()?;
    let staging = parent.join(format!(".v2-staging-{}", to_lower_hex(&nonce)));
    fs::create_dir(&staging)?;
    Ok((staging.clone(), StagingCleanupGuard(Some(staging))))
}

fn commit_staging_dir(
    staging: &Path,
    target: &Path,
    guard: &mut StagingCleanupGuard,
) -> Result<(), V2DaemonError> {
    if target.exists() {
        // Require empty target directory and single-rename commit; never fall back to partial per-file moves.
        fs::remove_dir(target)?;
        if let Err(e) = fs::rename(staging, target) {
            let _ = fs::create_dir(target);
            return Err(V2DaemonError::Io(e));
        }
        guard.disarm();
        return Ok(());
    }
    fs::rename(staging, target)?;
    guard.disarm();
    Ok(())
}

/// Initialize a brand-new isolated Protocol v2 admin cluster in `dir` via atomic staging.
pub fn init_v2_cluster(
    dir: &Path,
    opts: V2InitOptions,
    now_unix: u64,
) -> Result<V2InitSummary, V2DaemonError> {
    let (staging, mut staging_guard) = prepare_staging_dir(dir)?;
    let pdir = V2ProfileDir::new(&staging);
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
    // This fresh leaf already belongs to the initial epoch. Leaving the
    // applied epoch at zero would rotate it on the first maintenance tick.
    store.set_applied_cert_epoch(cert_epoch.cert_epoch)?;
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
        multicast_interface: opts.multicast_interface,
        mcp_http_enabled: opts.mcp_http_enabled,
        mcp_http_bind: opts.mcp_http_bind.clone(),
        mcp_http_port: opts.mcp_http_port,
        mcp_http_sse_enabled: opts.mcp_http_sse_enabled,
        allowed_export_dir: opts.allowed_export_dir,
        is_admin: true,
        bootstrap_peers: Vec::new(),
    };
    cfg.save(&pdir.config_path())?;
    commit_staging_dir(&staging, dir, &mut staging_guard)?;

    Ok(V2InitSummary {
        dir: dir.display().to_string(),
        cluster_id_hex: cluster_id.to_hex(),
        ca_pubkey_hash_hex: to_lower_hex(&pubkey_sha256(&ca.keypair.public_bytes())),
        node_name: opts.node_name.as_str().to_owned(),
        is_admin: true,
        trust_state: "healthy".to_owned(),
        mcp_http_bind: opts.mcp_http_bind,
        mcp_http_port: opts.mcp_http_port,
    })
}

/// Persist a newly joined member node profile in `BootstrapSyncRequired` state via atomic staging.
pub fn save_enrolled_v2_node(
    dir: &Path,
    enrolled: &EnrolledNodeArtifacts,
    ed_key: &Ed25519Keypair,
    x25519_key: &X25519Secret,
    opts: V2InitOptions,
) -> Result<V2InitSummary, V2DaemonError> {
    let (staging, mut staging_guard) = prepare_staging_dir(dir)?;
    let pdir = V2ProfileDir::new(&staging);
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
    // Record only the epoch verified during enrollment. A newer epoch
    // learned during bootstrap must still trigger renewal.
    store.set_applied_cert_epoch(enrolled.verified.cert_epoch)?;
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
        multicast_interface: opts.multicast_interface,
        mcp_http_enabled: opts.mcp_http_enabled,
        mcp_http_bind: opts.mcp_http_bind.clone(),
        mcp_http_port: opts.mcp_http_port,
        mcp_http_sse_enabled: opts.mcp_http_sse_enabled,
        allowed_export_dir: opts.allowed_export_dir,
        is_admin: false,
        bootstrap_peers: vec![enrolled.admin_node.as_str().to_owned()],
    };
    cfg.save(&pdir.config_path())?;
    commit_staging_dir(&staging, dir, &mut staging_guard)?;

    Ok(V2InitSummary {
        dir: dir.display().to_string(),
        cluster_id_hex: enrolled.cluster_id.to_hex(),
        ca_pubkey_hash_hex: to_lower_hex(&pubkey_sha256(&enrolled.verified.ca_pubkey)),
        node_name: opts.node_name.as_str().to_owned(),
        is_admin: false,
        trust_state: "bootstrap_sync_required".to_owned(),
        mcp_http_bind: opts.mcp_http_bind,
        mcp_http_port: opts.mcp_http_port,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedActiveIdentity {
    version: u32,
    leaf_cert_der_hex: String,
    ed25519_pkcs8_hex: String,
    active_x25519_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_x25519_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_x25519_until: Option<u64>,
}

const V2_ACTIVE_IDENTITY_VERSION: u32 = 1;

fn write_active_identity_bundle(
    pdir: &V2ProfileDir,
    cert_der: &[u8],
    ed_key: &Ed25519Keypair,
    active_x: &X25519Secret,
    previous_x: Option<&(X25519Secret, u64)>,
) -> Result<(), V2DaemonError> {
    let ed_der = Zeroizing::new(ed_key.to_pkcs8_der());
    let active_bytes = active_x.to_bytes();
    let (previous_x25519_hex, previous_x25519_until) = match previous_x {
        Some((sec, until)) => {
            let b = sec.to_bytes();
            (Some(to_lower_hex(&*b)), Some(*until))
        }
        None => (None, None),
    };
    let dto = PersistedActiveIdentity {
        version: V2_ACTIVE_IDENTITY_VERSION,
        leaf_cert_der_hex: to_lower_hex(cert_der),
        ed25519_pkcs8_hex: to_lower_hex(&ed_der),
        active_x25519_hex: to_lower_hex(&*active_bytes),
        previous_x25519_hex,
        previous_x25519_until,
    };
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(&dto).map_err(|e| {
        V2DaemonError::InvalidConfig(format!("serialize v2-identity-active.json: {e}"))
    })?);
    // Single atomic rename commits cert + Ed25519 + X25519 together as the authoritative source.
    write_private_atomic(&pdir.active_identity_path(), &bytes)?;

    // Best-effort refresh of cert/key mirror files; fail loudly if purging expired previous_x25519 fails.
    let cert_pem = encode_pem("CERTIFICATE", cert_der);
    let key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", &ed_der));
    let _ = write_private_atomic(&pdir.node_cert_path(), cert_pem.as_bytes());
    let _ = write_private_atomic(&pdir.node_key_path(), key_pem.as_bytes());
    if previous_x.is_none() {
        save_x25519_keys(&pdir.x25519_path(), active_x, None)?;
    } else {
        let _ = save_x25519_keys(&pdir.x25519_path(), active_x, previous_x);
    }
    Ok(())
}

type LoadedActiveIdentity = (
    Vec<u8>,
    Ed25519Keypair,
    X25519Secret,
    Option<(X25519Secret, u64)>,
    bool,
);

fn load_active_identity_bundle(
    path: &Path,
    now_unix: u64,
) -> Result<LoadedActiveIdentity, V2DaemonError> {
    let raw = Zeroizing::new(fs::read(path)?);
    let dto: PersistedActiveIdentity = serde_json::from_slice(&raw)
        .map_err(|e| V2DaemonError::InvalidConfig(format!("parse v2-identity-active.json: {e}")))?;
    if dto.version != V2_ACTIVE_IDENTITY_VERSION {
        return Err(V2DaemonError::InvalidConfig(format!(
            "unsupported v2-identity-active version {}",
            dto.version
        )));
    }
    let cert_der = decode_hex_vec(&dto.leaf_cert_der_hex)?;
    let ed_der = Zeroizing::new(decode_hex_vec(&dto.ed25519_pkcs8_hex)?);
    let ed = Ed25519Keypair::from_pkcs8_der(&ed_der)?;
    let active_bytes = Zeroizing::new(decode_hex_fixed::<32>(&dto.active_x25519_hex)?);
    let active = X25519Secret::from_bytes(*active_bytes);
    let (previous, had_expired) = match (dto.previous_x25519_hex, dto.previous_x25519_until) {
        (Some(hex), Some(until)) if now_unix <= until => {
            let pb = Zeroizing::new(decode_hex_fixed::<32>(&hex)?);
            (Some((X25519Secret::from_bytes(*pb), until)), false)
        }
        (Some(_), Some(_)) => (None, true),
        (None, None) => (None, false),
        _ => {
            return Err(V2DaemonError::InvalidConfig(
                "incomplete previous_x25519 fields in v2-identity-active.json".to_owned(),
            ));
        }
    };
    Ok((cert_der, ed, active, previous, had_expired))
}

fn load_v2_identity_and_store_checked(
    dir: &Path,
    now_unix: u64,
) -> Result<(V2NodeConfig, DaemonIdentity, V2Store, bool), V2DaemonError> {
    let pdir = V2ProfileDir::new(dir);
    let cfg = V2NodeConfig::load(&pdir.config_path())?;
    let cluster_id = cfg.cluster_id()?;
    let local_node = cfg.node_name()?;
    let fixed_mailboxes = cfg.parsed_fixed_mailboxes()?;

    let ca_pem = fs::read(pdir.ca_cert_path())?;
    let ca_cert_der = decode_pem(&ca_pem, "CERTIFICATE")?;
    let ca_pub = verify_ca_cert(&ca_cert_der, now_unix)?;

    let (leaf_cert_der, ed25519_key, active_x25519, previous_x25519, had_expired_previous) =
        if pdir.active_identity_path().exists() {
            load_active_identity_bundle(&pdir.active_identity_path(), now_unix)?
        } else {
            let leaf_pem = fs::read(pdir.node_cert_path())?;
            let leaf_der = decode_pem(&leaf_pem, "CERTIFICATE")?;
            let key_pem = Zeroizing::new(fs::read(pdir.node_key_path())?);
            let key_der = Zeroizing::new(decode_pem(&key_pem, "PRIVATE KEY")?);
            let ed_key = Ed25519Keypair::from_pkcs8_der(&key_der)?;
            let (act_x, prev_x, expired) = load_x25519_keys_checked(&pdir.x25519_path(), now_unix)?;
            (leaf_der, ed_key, act_x, prev_x, expired)
        };

    let verified_leaf = verify_leaf_cert(&ca_cert_der, &leaf_cert_der, &local_node, now_unix)?;
    if ed25519_key.public_bytes() != verified_leaf.ed25519_pub {
        return Err(V2DaemonError::InvalidConfig(
            "node private key does not match leaf certificate".to_owned(),
        ));
    }
    if active_x25519.public_bytes() != verified_leaf.ext.enc_x25519_pub {
        return Err(V2DaemonError::InvalidConfig(
            "active X25519 private key does not match leaf certificate extension".to_owned(),
        ));
    }

    let mut x25519_flush_needed = false;
    if had_expired_previous {
        let flush_res = if pdir.active_identity_path().exists() {
            write_active_identity_bundle(&pdir, &leaf_cert_der, &ed25519_key, &active_x25519, None)
        } else {
            save_x25519_keys(&pdir.x25519_path(), &active_x25519, None)
        };
        if flush_res.is_err() {
            x25519_flush_needed = true;
        }
    } else if pdir.active_identity_path().exists()
        && previous_x25519.is_none()
        && pdir.x25519_path().exists()
    {
        // Reconcile legacy X25519 mirror if it still carries a stale previous key or mismatched active key.
        let mirror_stale = match load_x25519_keys_checked(&pdir.x25519_path(), now_unix) {
            Ok((m_active, m_prev, m_expired)) => {
                m_prev.is_some()
                    || m_expired
                    || m_active.public_bytes() != active_x25519.public_bytes()
            }
            Err(_) => true,
        };
        if mirror_stale && save_x25519_keys(&pdir.x25519_path(), &active_x25519, None).is_err() {
            x25519_flush_needed = true;
        }
    }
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

    Ok((cfg, identity, store, x25519_flush_needed))
}

/// Load a Protocol v2 profile's configuration, verified cryptographic identity (including
/// unexpired `previous_x25519` grace key), and `V2Store`.
pub fn load_v2_identity_and_store(
    dir: &Path,
    now_unix: u64,
) -> Result<(V2NodeConfig, DaemonIdentity, V2Store), V2DaemonError> {
    let (cfg, id, store, _) = load_v2_identity_and_store_checked(dir, now_unix)?;
    Ok((cfg, id, store))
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

#[allow(clippy::too_many_arguments)]
fn snapshot_ca_backup_plaintext(
    pdir: &V2ProfileDir,
    cluster_id: ClusterId,
    ca_key: &Ed25519Keypair,
    store: &V2Store,
) -> Result<CaBackupPlaintextV2, V2DaemonError> {
    let issuer_epoch = store
        .issuer_epochs()
        .current_active()
        .map_err(|_| V2DaemonError::InvalidConfig("issuer epoch conflict".to_owned()))?
        .ok_or_else(|| V2DaemonError::InvalidConfig("no active issuer epoch".to_owned()))?;
    let cert_epoch = store
        .latest_cert_epoch()
        .cloned()
        .ok_or_else(|| V2DaemonError::InvalidConfig("no cert epoch in store".to_owned()))?;
    let issuance_events = collect_all_issuances(store)?;
    let revocation_entries = collect_all_revocations(store)?;
    let ca_pem = fs::read(pdir.ca_cert_path())?;
    Ok(CaBackupPlaintextV2 {
        cluster_id,
        ca_pem,
        ca_key_pkcs8: ca_key.to_pkcs8_der().to_vec(),
        issuer_epoch: issuer_epoch.clone(),
        cert_epoch,
        issuance_events,
        revocation_entries,
    })
}

fn seal_and_write_ca_backup(
    plain: &CaBackupPlaintextV2,
    out_file: &Path,
    passphrase: &str,
    iterations: u32,
) -> Result<Value, V2DaemonError> {
    let sealed = CaBackupV2::seal(plain, passphrase, iterations)?;
    write_new_private_file(out_file, &sealed)?;
    Ok(json!({
        "file": out_file.display().to_string(),
        "bytes": sealed.len(),
        "iterations": iterations,
        "issuances": plain.issuance_events.len(),
        "revocations": plain.revocation_entries.len(),
    }))
}

fn export_v2_ca_backup_from_state(
    pdir: &V2ProfileDir,
    cluster_id: ClusterId,
    ca_key: &Ed25519Keypair,
    store: &V2Store,
    out_file: &Path,
    passphrase: &str,
    iterations: u32,
) -> Result<Value, V2DaemonError> {
    let plain = snapshot_ca_backup_plaintext(pdir, cluster_id, ca_key, store)?;
    seal_and_write_ca_backup(&plain, out_file, passphrase, iterations)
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
    export_v2_ca_backup_from_state(
        &pdir,
        id.cluster_id,
        &ca_key,
        &store,
        out_file,
        passphrase,
        iterations,
    )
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
    if pdir.has_v1_files() {
        // Only an already enrolled v2 member may have the migration journal.
        let cfg = V2NodeConfig::load(&pdir.config_path())?;
        let journal = dir.join("un-agent-link-node.sqlite3");
        if dir.join("node.pem").try_exists()?
            || !journal.symlink_metadata().is_ok_and(|m| m.is_file())
            || fs::read(dir.join("v1-mutes-imported")).ok().as_deref()
                != Some(cfg.node_name.as_bytes())
            || crate::sqlite::schema::check(&journal).ok() != Some(crate::sqlite::schema::VERSION)
            || rusqlite::Connection::open_with_flags(
                &journal,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .and_then(|db| {
                db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM binding WHERE local=? AND peer='')",
                    [&cfg.node_name],
                    |r| r.get::<_, bool>(0),
                )
            })
            .ok()
                != Some(true)
        {
            return Err(V2DaemonError::ConflictWithV1);
        }
    }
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
    store.mark_restored_standby()?;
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
    let completion = store.override_recovery_single_peer(now_unix)?;
    Ok(json!({
        "completion": format!("{completion:?}"),
        "trust_state": format!("{:?}", store.trust_state()).to_lowercase(),
    }))
}

pub const MAX_INVITE_MINUTES: u64 = 10_080;

fn collect_issuances_for_node(store: &V2Store, target: &NodeName) -> Vec<IssuanceEventV2> {
    let mut out = Vec::new();
    let mut cursor = None;
    while let Ok((page, has_more)) = store.issuances().page_after(cursor, 64) {
        for ev in page {
            cursor = ev.entry_digest().ok();
            if &ev.node_name == target {
                out.push(ev);
            }
        }
        if !has_more {
            break;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn sign_and_insert_revocation(
    store: &mut V2Store,
    ca_key: &Ed25519Keypair,
    cluster_id: ClusterId,
    local_node: NodeName,
    target_node: NodeName,
    scope: RevocationScope,
    reason: String,
    cert_serial_override: Option<CertSerial>,
    pubkey_sha256_override: Option<[u8; 32]>,
    now_unix: u64,
) -> Result<Value, V2DaemonError> {
    let (pubkey_hash, cert_serial, cert_not_after) = match scope {
        RevocationScope::Node => {
            if cert_serial_override.is_some() || pubkey_sha256_override.is_some() {
                return Err(V2DaemonError::InvalidConfig(
                    "--serial and --pubkey-hash cannot be used with scope=node".to_owned(),
                ));
            }
            (None, None, 0)
        }
        RevocationScope::Pubkey => {
            if cert_serial_override.is_some() {
                return Err(V2DaemonError::InvalidConfig(
                    "--serial cannot be used with scope=pubkey; use --pubkey-hash".to_owned(),
                ));
            }
            let events = collect_issuances_for_node(store, &target_node);
            if events.is_empty() {
                return Err(V2DaemonError::InvalidConfig(format!(
                    "no issuance record found for node '{target_node}'"
                )));
            }
            let mut distinct: Vec<[u8; 32]> = Vec::new();
            let mut active: Vec<[u8; 32]> = Vec::new();
            for ev in &events {
                if !distinct.contains(&ev.current_pubkey_sha256) {
                    distinct.push(ev.current_pubkey_sha256);
                }
                let is_rev = store.revocations().is_revoked(
                    &target_node,
                    &ev.current_pubkey_sha256,
                    ev.cert_serial,
                );
                if !is_rev && !active.contains(&ev.current_pubkey_sha256) {
                    active.push(ev.current_pubkey_sha256);
                }
            }
            let chosen = if let Some(pk) = pubkey_sha256_override {
                if !distinct.contains(&pk) {
                    return Err(V2DaemonError::InvalidConfig(format!(
                        "specified pubkey hash not found in issuance records for node '{target_node}'"
                    )));
                }
                pk
            } else if active.len() == 1 {
                active[0]
            } else if active.len() > 1 {
                let list: Vec<String> = active.iter().map(|h| to_lower_hex(h)).collect();
                return Err(V2DaemonError::InvalidConfig(format!(
                    "multiple active public keys exist for '{target_node}'; specify --pubkey-hash <64-hex> from: {}",
                    list.join(", ")
                )));
            } else if distinct.len() == 1 {
                distinct[0]
            } else {
                let list: Vec<String> = distinct.iter().map(|h| to_lower_hex(h)).collect();
                return Err(V2DaemonError::InvalidConfig(format!(
                    "multiple public keys exist for '{target_node}'; specify --pubkey-hash <64-hex> from: {}",
                    list.join(", ")
                )));
            };
            // protocol §6.4: cert_not_after MUST be 0 when scope != Certificate.
            (Some(chosen), None, 0)
        }
        RevocationScope::Certificate => {
            if pubkey_sha256_override.is_some() {
                return Err(V2DaemonError::InvalidConfig(
                    "--pubkey-hash cannot be used with scope=certificate; use --serial".to_owned(),
                ));
            }
            let events = collect_issuances_for_node(store, &target_node);
            if events.is_empty() {
                return Err(V2DaemonError::InvalidConfig(format!(
                    "no issuance record found for node '{target_node}'"
                )));
            }
            let active: Vec<&IssuanceEventV2> = events
                .iter()
                .filter(|ev| {
                    !store.revocations().is_revoked(
                        &target_node,
                        &ev.current_pubkey_sha256,
                        ev.cert_serial,
                    )
                })
                .collect();
            let chosen = if let Some(ser) = cert_serial_override {
                events
                    .iter()
                    .find(|ev| ev.cert_serial == ser)
                    .ok_or_else(|| {
                        V2DaemonError::InvalidConfig(format!(
                            "certificate serial {} not found for node '{target_node}'",
                            to_lower_hex(ser.as_bytes())
                        ))
                    })?
            } else if active.len() == 1 {
                active[0]
            } else if active.len() > 1 {
                let list: Vec<String> = active
                    .iter()
                    .map(|ev| {
                        format!(
                            "{}(seq={})",
                            to_lower_hex(ev.cert_serial.as_bytes()),
                            ev.cert_seq
                        )
                    })
                    .collect();
                return Err(V2DaemonError::InvalidConfig(format!(
                    "multiple active certificates exist for '{target_node}'; specify --serial <32-hex> from: {}",
                    list.join(", ")
                )));
            } else if events.len() == 1 {
                &events[0]
            } else {
                let list: Vec<String> = events
                    .iter()
                    .map(|ev| {
                        format!(
                            "{}(seq={})",
                            to_lower_hex(ev.cert_serial.as_bytes()),
                            ev.cert_seq
                        )
                    })
                    .collect();
                return Err(V2DaemonError::InvalidConfig(format!(
                    "multiple certificates exist for '{target_node}'; specify --serial <32-hex> from: {}",
                    list.join(", ")
                )));
            };
            (None, Some(chosen.cert_serial), chosen.not_after)
        }
    };
    let entry = RevocationEntryV2::sign(
        ca_key,
        cluster_id,
        scope,
        target_node.clone(),
        pubkey_hash,
        cert_serial,
        local_node,
        now_unix,
        reason.clone(),
        cert_not_after,
    )?;
    let digest = to_lower_hex(&entry.entry_digest()?);
    let result = store.insert_revocation(entry, now_unix)?;
    Ok(json!({
        "target_node": target_node.as_str(),
        "scope": format!("{scope:?}").to_lowercase(),
        "cert_serial_hex": cert_serial.map(|s| to_lower_hex(s.as_bytes())),
        "pubkey_sha256_hex": pubkey_hash.map(|h| to_lower_hex(&h)),
        "reason": reason,
        "entry_digest_hex": digest,
        "result": format!("{result:?}"),
        "revocation_count": store.revocations().len(),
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
    revoke_v2_target_with_selector(dir, target_node, scope, reason, None, None, now_unix)
}

/// Variant of `revoke_v2_target` allowing explicit certificate serial or pubkey hash selection.
pub fn revoke_v2_target_with_selector(
    dir: &Path,
    target_node: NodeName,
    scope: RevocationScope,
    reason: String,
    cert_serial_override: Option<CertSerial>,
    pubkey_sha256_override: Option<[u8; 32]>,
    now_unix: u64,
) -> Result<Value, V2DaemonError> {
    let (_cfg, id, mut store) = load_v2_identity_and_store(dir, now_unix)?;
    let Some(ca_key) = id.ca_key else {
        return Err(V2DaemonError::InvalidConfig(
            "CA private key is required to issue revocations".to_owned(),
        ));
    };
    sign_and_insert_revocation(
        &mut store,
        &ca_key,
        id.cluster_id,
        id.local_node,
        target_node,
        scope,
        reason,
        cert_serial_override,
        pubkey_sha256_override,
        now_unix,
    )
}

/// Runtime options for launching a Protocol v2 daemon instance.
#[derive(Clone)]
pub struct V2DaemonOptions {
    pub info_publish_interval: Duration,
    pub sync_interval: Duration,
    pub maintenance_interval: Duration,
    pub issuer_isolation_timeout_secs: u64,
    pub outbox_cfg: OutboxWorkerConfig,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for V2DaemonOptions {
    fn default() -> Self {
        Self {
            info_publish_interval: Duration::from_secs(30),
            sync_interval: Duration::from_secs(15),
            maintenance_interval: Duration::from_secs(60),
            issuer_isolation_timeout_secs: 3_600,
            outbox_cfg: OutboxWorkerConfig::default(),
            clock: Arc::new(system_now_unix),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerProbeStatus {
    Reachable { synced_issuer_epoch: bool },
    Unreachable,
    LocalError,
}

#[derive(Debug, Clone, Default)]
struct SyncPassOutcome {
    synced_any: bool,
    synced_issuer_epoch: bool,
    peer_probes: Vec<(NodeName, PeerProbeStatus, u64)>,
    persist_errors: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct PeerProbeRecord {
    probed_at: u64,
    reachable: bool,
}

#[derive(Debug, Clone)]
struct IssuerReadinessState {
    last_verified_epoch_sync_at: Option<u64>,
    verified_synced_issuer_epoch: u64,
    all_peers_unreachable_at: Option<u64>,
    all_peers_unreachable_epoch: u64,
    peer_probes: BTreeMap<NodeName, PeerProbeRecord>,
    isolation_timeout_secs: u64,
}

impl IssuerReadinessState {
    fn new(isolation_timeout_secs: u64) -> Self {
        Self {
            last_verified_epoch_sync_at: None,
            verified_synced_issuer_epoch: 0,
            all_peers_unreachable_at: None,
            all_peers_unreachable_epoch: 0,
            peer_probes: BTreeMap::new(),
            isolation_timeout_secs,
        }
    }

    fn is_ready(
        &self,
        store: &V2Store,
        active_known_peers: &BTreeSet<NodeName>,
        now_unix: u64,
    ) -> bool {
        if !store.can_issue() {
            return false;
        }
        if active_known_peers.is_empty() {
            return true;
        }
        let cur_epoch = store
            .issuer_epochs()
            .current_active()
            .ok()
            .flatten()
            .map_or(0, |e| e.issuer_epoch);
        let verified_ok = self.last_verified_epoch_sync_at.is_some_and(|ts| {
            cur_epoch == self.verified_synced_issuer_epoch
                && now_unix.saturating_sub(ts) <= self.isolation_timeout_secs
        });
        if verified_ok {
            return true;
        }
        let unreachable_epoch_ok = self.all_peers_unreachable_at.is_some_and(|ts| {
            cur_epoch == self.all_peers_unreachable_epoch
                && now_unix.saturating_sub(ts) <= self.isolation_timeout_secs
        });
        unreachable_epoch_ok
            && active_known_peers.iter().all(|p| {
                self.peer_probes.get(p).is_some_and(|rec| {
                    !rec.reachable
                        && now_unix.saturating_sub(rec.probed_at) <= self.isolation_timeout_secs
                })
            })
    }

    fn record_sync_pass(
        &mut self,
        store: &V2Store,
        active_known_peers: &BTreeSet<NodeName>,
        outcome: &SyncPassOutcome,
        now_unix: u64,
    ) {
        self.peer_probes
            .retain(|p, _| active_known_peers.contains(p));
        let mut any_reachable = false;
        for (peer, status, ts) in &outcome.peer_probes {
            match status {
                PeerProbeStatus::Reachable { .. } => {
                    any_reachable = true;
                    self.peer_probes.insert(
                        peer.clone(),
                        PeerProbeRecord {
                            probed_at: *ts,
                            reachable: true,
                        },
                    );
                }
                PeerProbeStatus::Unreachable => {
                    self.peer_probes.insert(
                        peer.clone(),
                        PeerProbeRecord {
                            probed_at: *ts,
                            reachable: false,
                        },
                    );
                }
                PeerProbeStatus::LocalError => {
                    // Drop any older unreachable record so a local transport/build error
                    // never contributes to all_peers_unreachable_at.
                    self.peer_probes.remove(peer);
                }
            }
        }
        let cur_epoch = store
            .issuer_epochs()
            .current_active()
            .ok()
            .flatten()
            .map_or(0, |e| e.issuer_epoch);
        if outcome.synced_issuer_epoch {
            self.last_verified_epoch_sync_at = Some(now_unix);
            self.verified_synced_issuer_epoch = cur_epoch;
            self.all_peers_unreachable_at = None;
            self.all_peers_unreachable_epoch = 0;
        } else if any_reachable {
            self.all_peers_unreachable_at = None;
            self.all_peers_unreachable_epoch = 0;
        } else if !active_known_peers.is_empty() {
            let mut min_probed_at: Option<u64> = None;
            let all_unreach = active_known_peers.iter().all(|p| {
                let Some(rec) = self.peer_probes.get(p) else {
                    return false;
                };
                if rec.reachable
                    || now_unix.saturating_sub(rec.probed_at) > self.isolation_timeout_secs
                {
                    return false;
                }
                min_probed_at = Some(min_probed_at.map_or(rec.probed_at, |m| m.min(rec.probed_at)));
                true
            });
            if all_unreach && let Some(min_ts) = min_probed_at {
                self.all_peers_unreachable_at = Some(min_ts);
                self.all_peers_unreachable_epoch = cur_epoch;
            } else {
                self.all_peers_unreachable_at = None;
                self.all_peers_unreachable_epoch = 0;
            }
        }
    }

    fn on_local_promote(&mut self, next_epoch: u64) {
        if self.last_verified_epoch_sync_at.is_some() {
            self.verified_synced_issuer_epoch = next_epoch;
        }
        if self.all_peers_unreachable_at.is_some() {
            self.all_peers_unreachable_epoch = next_epoch;
        }
    }
}

fn compute_active_known_peers_with_store(
    store: &V2Store,
    local_node: &NodeName,
    pdir: &V2ProfileDir,
    bootstrap_peers: &[NodeName],
) -> BTreeSet<NodeName> {
    let mut revoked_peers = BTreeSet::new();
    if let Ok(revs) = collect_all_revocations(store) {
        for rev in revs {
            if rev.scope == RevocationScope::Node {
                revoked_peers.insert(rev.target_node);
            }
        }
    }
    let issuances = collect_all_issuances(store).unwrap_or_default();
    let mut active = BTreeSet::new();
    for ev in issuances {
        if ev.node_name != *local_node && !revoked_peers.contains(&ev.node_name) {
            active.insert(ev.node_name);
        }
    }
    for n in bootstrap_peers {
        if n != local_node && !revoked_peers.contains(n) {
            active.insert(n.clone());
        }
    }
    for n in load_known_peers(&pdir.known_peers_path()) {
        if n != *local_node && !revoked_peers.contains(&n) {
            active.insert(n);
        }
    }
    active
}

fn compute_active_known_peers(
    pdir: &V2ProfileDir,
    runtime: &V2DaemonRuntime,
    bootstrap_peers: &[NodeName],
) -> BTreeSet<NodeName> {
    let local_node = runtime
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .local_node
        .clone();
    let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
    compute_active_known_peers_with_store(&s, &local_node, pdir, bootstrap_peers)
}

const V2_PENDING_RENEWAL_VERSION: u32 = 2;
const UNCOMMITTED_RENEWAL_TTL_SECS: u64 = 3_600;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingRenewalFile {
    version: u32,
    renewal_id_hex: String,
    requested_epoch: u64,
    stage: String,
    is_self_renewal: bool,
    issued_at: u64,
    new_ed25519_pkcs8_hex: String,
    new_x25519_secret_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_cert_der_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_cert_sha256_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resp_cert_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resp_issuer_epoch_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resp_cert_epoch_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admin_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_cert_der_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_ed25519_pkcs8_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_x25519_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    self_issuance_event_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    self_resp_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old_cert_serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old_cert_not_after: Option<u64>,
}

struct PendingRenewalState {
    renewal_id: [u8; 16],
    requested_epoch: u64,
    stage: NodeRenewalStage,
    is_self_renewal: bool,
    issued_at: u64,
    new_ed: Ed25519Keypair,
    new_x: X25519Secret,
    new_cert_der: Option<Vec<u8>>,
    new_cert_sha256: Option<[u8; 32]>,
    resp_cert_epoch: Option<u64>,
    resp_issuer_epoch_cbor: Option<Vec<u8>>,
    resp_cert_epoch_cbor: Option<Vec<u8>>,
    admin_node: Option<NodeName>,
    prev_cert_der: Option<Vec<u8>>,
    prev_ed: Option<Ed25519Keypair>,
    prev_x: Option<X25519Secret>,
    self_issuance_event_cbor: Option<Vec<u8>>,
    self_resp_cbor: Option<Vec<u8>>,
    old_cert_serial: Option<CertSerial>,
    old_cert_not_after: Option<u64>,
}

fn renewal_stage_str(stage: NodeRenewalStage) -> &'static str {
    match stage {
        NodeRenewalStage::Prepared => "prepared",
        NodeRenewalStage::ResponseVerified => "response_verified",
        NodeRenewalStage::CredentialsInstalled => "credentials_installed",
        NodeRenewalStage::TransportReloaded => "transport_reloaded",
        NodeRenewalStage::CommitPending => "commit_pending",
        NodeRenewalStage::Committed => "committed",
    }
}

fn parse_renewal_stage_str(s: &str) -> Result<NodeRenewalStage, V2DaemonError> {
    match s {
        "prepared" => Ok(NodeRenewalStage::Prepared),
        "response_verified" => Ok(NodeRenewalStage::ResponseVerified),
        "credentials_installed" => Ok(NodeRenewalStage::CredentialsInstalled),
        "transport_reloaded" => Ok(NodeRenewalStage::TransportReloaded),
        "commit_pending" => Ok(NodeRenewalStage::CommitPending),
        "committed" => Ok(NodeRenewalStage::Committed),
        other => Err(V2DaemonError::InvalidConfig(format!(
            "invalid pending renewal stage '{other}'"
        ))),
    }
}

fn renewal_stage_rank(stage: NodeRenewalStage) -> u8 {
    match stage {
        NodeRenewalStage::Prepared => 0,
        NodeRenewalStage::ResponseVerified => 1,
        NodeRenewalStage::CredentialsInstalled => 2,
        NodeRenewalStage::TransportReloaded => 3,
        NodeRenewalStage::CommitPending => 4,
        NodeRenewalStage::Committed => 5,
    }
}

#[cfg(feature = "zenoh")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct AclFingerprint {
    rev_hash: [u8; 32],
    iss_hash: [u8; 32],
    leaf_cert_sha256: [u8; 32],
    known_peers_hash: [u8; 32],
}

#[cfg(feature = "zenoh")]
struct ZenohLiveManager {
    controller: Option<un_agent_link_zenoh::TransportController>,
    workers: WorkerHandles,
    backoff: un_agent_link_zenoh::ReloadBackoffState,
    base_mode: un_agent_link_zenoh::ConnectionMode,
    active_fingerprint: AclFingerprint,
    degraded_reason: Option<String>,
    last_backoff_save_error: Option<String>,
}

#[cfg(feature = "zenoh")]
fn compute_acl_inputs(
    pdir: &V2ProfileDir,
    runtime: &V2DaemonRuntime,
    bootstrap_peers: &[NodeName],
) -> Result<(BTreeSet<NodeName>, BTreeSet<NodeName>, AclFingerprint), V2DaemonError> {
    let (local_node, leaf_sha) = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        (id.local_node.clone(), sha256(&id.leaf_cert_der))
    };
    let (rev_hash, iss_hash, revoked_peers, issuances) = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        let mut rev_set = BTreeSet::new();
        for rev in collect_all_revocations(&s)? {
            if rev.scope == RevocationScope::Node {
                rev_set.insert(rev.target_node);
            }
        }
        let iss = collect_all_issuances(&s)?;
        (
            s.revocations().set_hash(),
            s.issuances().set_hash(),
            rev_set,
            iss,
        )
    };
    let mut allowed_peers = BTreeSet::new();
    for ev in issuances {
        if ev.node_name != local_node && !revoked_peers.contains(&ev.node_name) {
            allowed_peers.insert(ev.node_name);
        }
    }
    for n in bootstrap_peers {
        if n != &local_node && !revoked_peers.contains(n) {
            allowed_peers.insert(n.clone());
        }
    }
    let known = load_known_peers(&pdir.known_peers_path());
    for n in &known {
        if n != &local_node && !revoked_peers.contains(n) {
            allowed_peers.insert(n.clone());
        }
    }
    let mut kp_buf = Vec::new();
    for n in &allowed_peers {
        kp_buf.extend_from_slice(n.as_str().as_bytes());
        kp_buf.push(0);
    }
    let fp = AclFingerprint {
        rev_hash,
        iss_hash,
        leaf_cert_sha256: leaf_sha,
        known_peers_hash: sha256(&kp_buf),
    };
    Ok((allowed_peers, revoked_peers, fp))
}

#[cfg(feature = "zenoh")]
async fn live_tls_needs_cert_reload(
    zenoh_mgr: Option<&Arc<tokio::sync::Mutex<ZenohLiveManager>>>,
    expected_leaf_sha: [u8; 32],
) -> bool {
    let Some(mgr_arc) = zenoh_mgr else {
        return false;
    };
    let mgr = mgr_arc.lock().await;
    mgr.controller.is_none() || mgr.active_fingerprint.leaf_cert_sha256 != expected_leaf_sha
}

#[cfg(feature = "zenoh")]
#[allow(clippy::too_many_arguments)]
async fn sync_live_reload_if_needed(
    mgr_arc: &Arc<tokio::sync::Mutex<ZenohLiveManager>>,
    pdir: &V2ProfileDir,
    runtime: &Arc<V2DaemonRuntime>,
    swappable: &Arc<SwappableOutboundTransport>,
    readiness: &Arc<Mutex<IssuerReadinessState>>,
    bootstrap_peers: &[NodeName],
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
    force_reload: bool,
) -> Result<bool, V2DaemonError> {
    sync_live_reload_with_commit_hook(
        mgr_arc,
        pdir,
        runtime,
        swappable,
        readiness,
        bootstrap_peers,
        clock,
        force_reload,
        |_out| async { Ok(()) },
    )
    .await
}

#[cfg(feature = "zenoh")]
#[allow(clippy::too_many_arguments)]
async fn run_live_reload_detached(
    mgr_arc: Arc<tokio::sync::Mutex<ZenohLiveManager>>,
    pdir: V2ProfileDir,
    runtime: Arc<V2DaemonRuntime>,
    swappable: Arc<SwappableOutboundTransport>,
    readiness: Arc<Mutex<IssuerReadinessState>>,
    bootstrap_peers: Vec<NodeName>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    force_reload: bool,
) -> Result<bool, V2DaemonError> {
    let task = tokio::spawn(async move {
        sync_live_reload_if_needed(
            &mgr_arc,
            &pdir,
            &runtime,
            &swappable,
            &readiness,
            &bootstrap_peers,
            &clock,
            force_reload,
        )
        .await
    });
    task.await
        .map_err(|e| V2DaemonError::InvalidConfig(format!("detached reload task failed: {e}")))?
}

#[cfg(feature = "zenoh")]
#[allow(clippy::too_many_arguments)]
async fn sync_live_reload_with_commit_hook<F, Fut>(
    mgr_arc: &Arc<tokio::sync::Mutex<ZenohLiveManager>>,
    pdir: &V2ProfileDir,
    runtime: &Arc<V2DaemonRuntime>,
    swappable: &Arc<SwappableOutboundTransport>,
    readiness: &Arc<Mutex<IssuerReadinessState>>,
    bootstrap_peers: &[NodeName],
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
    force_reload: bool,
    commit_hook: F,
) -> Result<bool, V2DaemonError>
where
    F: FnOnce(un_agent_link_zenoh::OutboundClient) -> Fut,
    Fut: std::future::Future<Output = Result<(), un_agent_link_zenoh::TransportError>>,
{
    let mut mgr = mgr_arc.lock().await;
    // Compute ACL inputs and readiness AFTER acquiring `mgr` lock so stale snapshots cannot overwrite newer revocations.
    let (allowed_peers, revoked_peers, fp) = compute_acl_inputs(pdir, runtime, bootstrap_peers)?;
    let now_unix = clock();
    let now_ms = now_unix.saturating_mul(1_000);
    let desired_issuer_active = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        readiness
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_ready(&s, &allowed_peers, now_unix)
    };
    let is_degraded = mgr.controller.is_none();
    let needs_reload = force_reload || is_degraded || mgr.active_fingerprint != fp;
    if !needs_reload {
        if let Some(ref ctrl) = mgr.controller {
            let _ = ctrl.set_active_issuer(desired_issuer_active).await;
        }
        return Ok(false);
    }
    let (cluster_id, local_node, ca_pem, node_pem, node_key_pem) = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        (
            id.cluster_id,
            id.local_node.clone(),
            encode_pem("CERTIFICATE", &id.ca_cert_der).into_bytes(),
            encode_pem("CERTIFICATE", &id.leaf_cert_der).into_bytes(),
            encode_pem("PRIVATE KEY", &id.ed25519_key.to_pkcs8_der()).into_bytes(),
        )
    };
    let new_cfg = un_agent_link_zenoh::TransportConfig {
        cluster_id,
        local_node,
        mode: mgr.base_mode.clone(),
        tls: un_agent_link_zenoh::TlsCredentials::new(ca_pem, node_pem, node_key_pem),
        allowed_peers,
        revoked_peers,
        queues: un_agent_link_zenoh::InboundQueuesConfig::default(),
        pre_auth_limiter: un_agent_link_zenoh::PreAuthRateLimitConfig::default(),
        outbound: un_agent_link_zenoh::OutboundSchedulerConfig::default(),
    };
    let Some(old_ctrl) = mgr.controller.take() else {
        // Reopen transport after a prior StopThenRebind failure / loss once backoff expires (or forced).
        mgr.backoff.mark_inactive();
        if !force_reload && !mgr.backoff.should_attempt_reload(now_ms) {
            return Err(V2DaemonError::InvalidConfig(
                "zenoh transport degraded; awaiting reload backoff".to_owned(),
            ));
        }
        match un_agent_link_zenoh::TransportController::open(&new_cfg, now_unix).await {
            Ok((new_ctrl, new_rx)) => {
                let _ = new_ctrl.set_active_issuer(desired_issuer_active).await;
                let hook_res = commit_hook(new_ctrl.outbound()).await;
                let next_outbound = Arc::new(new_ctrl.outbound());
                swappable.swap(next_outbound);
                let old_workers = std::mem::replace(
                    &mut mgr.workers,
                    crate::v2::runtime::spawn_zenoh_workers(new_rx, runtime.clone(), clock.clone()),
                );
                old_workers.abort_all();
                let cert_sha = new_ctrl.active_cert_sha256();
                let acl_sha = new_ctrl.active_acl_sha256();
                mgr.backoff.set_persisted_cert_sha256(cert_sha);
                mgr.backoff.set_persisted_acl_sha256(acl_sha);
                mgr.backoff.record_success_with_acl(cert_sha, acl_sha);
                mgr.active_fingerprint = fp;
                mgr.controller = Some(new_ctrl);
                mgr.degraded_reason = None;
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                mgr.last_backoff_save_error =
                    crate::v2::reload::save_reload_backoff(&mut s, &mgr.backoff)
                        .err()
                        .map(|e| e.to_string());
                drop(s);
                if let Err(e) = hook_res {
                    return Err(V2DaemonError::Transport(e));
                }
                return Ok(true);
            }
            Err(e) => {
                mgr.backoff.mark_inactive();
                mgr.backoff.record_failure(now_ms);
                mgr.degraded_reason = Some(e.to_string());
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                mgr.last_backoff_save_error =
                    crate::v2::reload::save_reload_backoff(&mut s, &mgr.backoff)
                        .err()
                        .map(|e| e.to_string());
                return Err(V2DaemonError::Transport(e));
            }
        }
    };
    match crate::v2::reload::execute_live_reload_with_outbound(
        old_ctrl,
        &new_cfg,
        now_unix,
        now_ms,
        Duration::from_secs(2),
        &mut mgr.backoff,
        commit_hook,
    )
    .await
    {
        Ok((new_ctrl, new_rx, _outcome)) => {
            let _ = new_ctrl.set_active_issuer(desired_issuer_active).await;
            let next_outbound = Arc::new(new_ctrl.outbound());
            swappable.swap(next_outbound);
            let old_workers = std::mem::replace(
                &mut mgr.workers,
                crate::v2::runtime::spawn_zenoh_workers(new_rx, runtime.clone(), clock.clone()),
            );
            old_workers.abort_all();
            let cert_sha = new_ctrl.active_cert_sha256();
            let acl_sha = new_ctrl.active_acl_sha256();
            mgr.backoff.set_persisted_cert_sha256(cert_sha);
            mgr.backoff.set_persisted_acl_sha256(acl_sha);
            mgr.backoff.record_success_with_acl(cert_sha, acl_sha);
            mgr.active_fingerprint = fp;
            mgr.controller = Some(new_ctrl);
            mgr.degraded_reason = None;
            {
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                mgr.last_backoff_save_error =
                    crate::v2::reload::save_reload_backoff(&mut s, &mgr.backoff)
                        .err()
                        .map(|e| e.to_string());
            }
            Ok(true)
        }
        Err(err) => {
            if let Some(ctrl) = err.controller {
                let _ = ctrl.set_active_issuer(desired_issuer_active).await;
                if let Some(rx) = err.receivers {
                    let next_outbound = Arc::new(ctrl.outbound());
                    swappable.swap(next_outbound);
                    let old_workers = std::mem::replace(
                        &mut mgr.workers,
                        crate::v2::runtime::spawn_zenoh_workers(rx, runtime.clone(), clock.clone()),
                    );
                    old_workers.abort_all();
                }
                mgr.controller = Some(ctrl);
                mgr.degraded_reason = None;
            } else {
                mgr.backoff.mark_inactive();
                mgr.degraded_reason = Some(err.source.to_string());
            }
            {
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                mgr.last_backoff_save_error =
                    crate::v2::reload::save_reload_backoff(&mut s, &mgr.backoff)
                        .err()
                        .map(|e| e.to_string());
            }
            Err(V2DaemonError::Transport(err.source))
        }
    }
}

const MAX_DIAGNOSTIC_WARNINGS: usize = 32;

fn push_diagnostic_warning(slot: &Arc<Mutex<Vec<String>>>, msg: String) {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_DIAGNOSTIC_WARNINGS {
        guard.remove(0);
    }
    guard.push(msg);
}

fn attach_acl_reload_status(val: &mut Value, res: Result<bool, V2DaemonError>) {
    if let Some(obj) = val.as_object_mut() {
        match res {
            Ok(reloaded) => {
                obj.insert("acl_reloaded".to_owned(), Value::Bool(reloaded));
            }
            Err(e) => {
                obj.insert("acl_reloaded".to_owned(), Value::Bool(false));
                obj.insert(
                    "acl_reload_warning".to_owned(),
                    Value::String(e.to_string()),
                );
            }
        }
    }
}

/// Handle to a running Protocol v2 daemon (inbound workers, outbox worker,
/// optional loopback MCP HTTP server, authenticated admin IPC server,
/// coordinator loop, profile lock, and optional live Zenoh manager).
pub struct V2DaemonHandle {
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<SwappableOutboundTransport>,
    #[cfg(feature = "zenoh")]
    zenoh_mgr: Option<Arc<tokio::sync::Mutex<ZenohLiveManager>>>,
    mcp_handle: Arc<Mutex<Option<McpHttpHandle>>>,
    mcp_addr: Option<SocketAddr>,
    admin_ipc: Option<AdminIpcServer>,
    workers: Option<WorkerHandles>,
    outbox_worker: OutboxWorkerHandle,
    coordinator_shutdown: watch::Sender<bool>,
    coordinator_task: Option<JoinHandle<()>>,
    info_task: Option<JoinHandle<()>>,
    info_notify: Arc<Notify>,
    latest_maintenance: Arc<Mutex<Option<MaintenanceReport>>>,
    rpc_timeout: Duration,
    in_flight_lease_secs: u64,
    pending_x25519_flush: Arc<AtomicBool>,
    readiness: Arc<Mutex<IssuerReadinessState>>,
    diagnostic_warnings: Arc<Mutex<Vec<String>>>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    pdir: V2ProfileDir,
    bootstrap_peers: Vec<NodeName>,
    _profile_lock: ProfileLock,
}

impl V2DaemonHandle {
    pub fn runtime(&self) -> Arc<V2DaemonRuntime> {
        self.runtime.clone()
    }

    pub fn mcp_addr(&self) -> Option<SocketAddr> {
        self.mcp_addr
    }

    pub fn mcp_handle(&self) -> Arc<Mutex<Option<McpHttpHandle>>> {
        self.mcp_handle.clone()
    }

    pub fn admin_ipc_addr(&self) -> Option<SocketAddr> {
        self.admin_ipc.as_ref().map(AdminIpcServer::local_addr)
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
}

#[allow(clippy::too_many_arguments)]
fn build_live_doctor_report(
    runtime: &V2DaemonRuntime,
    #[cfg(feature = "zenoh")] zenoh_mgr: Option<&Arc<tokio::sync::Mutex<ZenohLiveManager>>>,
    mcp_addr: Option<SocketAddr>,
    latest_maintenance: &Arc<Mutex<Option<MaintenanceReport>>>,
    outbox_db_errors: &Arc<AtomicU64>,
    diagnostic_warnings: &Arc<Mutex<Vec<String>>>,
) -> DoctorV2Report {
    #[cfg(feature = "zenoh")]
    let (transport_diag, degraded_warning, backoff_save_warning) = match zenoh_mgr {
        None => (None, None, None),
        Some(m) => match m.try_lock() {
            Ok(g) => {
                let diag = g.controller.as_ref().map(|c| c.diagnostics().into());
                let warn = if g.controller.is_none() {
                    Some(format!(
                        "transport_degraded: {}",
                        g.degraded_reason.as_deref().unwrap_or("controller stopped")
                    ))
                } else {
                    g.degraded_reason
                        .as_deref()
                        .map(|r| format!("transport_degraded: {r}"))
                };
                let b_warn = g
                    .last_backoff_save_error
                    .as_deref()
                    .map(|r| format!("reload_backoff_save_error: {r}"));
                (diag, warn, b_warn)
            }
            Err(_) => (None, Some("transport_reloading".to_owned()), None),
        },
    };
    #[cfg(not(feature = "zenoh"))]
    let (transport_diag, degraded_warning, backoff_save_warning): (
        _,
        Option<String>,
        Option<String>,
    ) = (None, None, None);
    let (mut rep, floorless_warn) = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        (
            build_doctor_v2_report(&s, mcp_addr, transport_diag),
            s.floorless_recovery_warning().map(str::to_owned),
        )
    };
    rep.recent_delivery_issues = runtime.recent_delivery_issues();
    rep.replay_capacity_rejections = runtime.replay_capacity_rejections();
    if let Some(w) = floorless_warn {
        rep.warnings.push(w);
    }
    if let Some(w) = degraded_warning {
        rep.warnings.push(w);
    }
    if let Some(w) = backoff_save_warning {
        rep.warnings.push(w);
    }
    if let Some(m) = latest_maintenance
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        for err in m.errors {
            rep.warnings.push(format!("maintenance_error: {err}"));
        }
    }
    let db_errs = outbox_db_errors.load(Ordering::Relaxed);
    if db_errs > 0 {
        rep.warnings.push(format!("outbox_db_errors: {db_errs}"));
    }
    for w in diagnostic_warnings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
    {
        rep.warnings.push(w.clone());
    }
    rep
}

impl V2DaemonHandle {
    pub fn doctor_report(&self) -> DoctorV2Report {
        build_live_doctor_report(
            &self.runtime,
            #[cfg(feature = "zenoh")]
            self.zenoh_mgr.as_ref(),
            self.mcp_addr(),
            &self.latest_maintenance,
            &self.outbox_worker.db_error_counter(),
            &self.diagnostic_warnings,
        )
    }

    /// Explicitly attempt live TLS/ACL reload or reopen a degraded Zenoh transport.
    #[cfg(feature = "zenoh")]
    pub async fn sync_transport_reload_once(&self) -> Result<bool, V2DaemonError> {
        let Some(ref mgr) = self.zenoh_mgr else {
            return Ok(false);
        };
        sync_live_reload_if_needed(
            mgr,
            &self.pdir,
            &self.runtime,
            &self.transport,
            &self.readiness,
            &self.bootstrap_peers,
            &self.clock,
            false,
        )
        .await
    }

    /// Update active session claims from MCP HTTP, publish local `InfoSnapshotV2`,
    /// and run wildcard peer discovery to populate `PeerDirectory`.
    pub async fn publish_info_and_discover_once(&self) {
        let now = (self.clock)();
        publish_and_discover_once(
            &self.runtime,
            self.transport.as_ref(),
            self.rpc_timeout,
            now,
            &self.pdir.known_peers_path(),
        )
        .await;
    }

    /// Run one anti-entropy `StateSync` pass against known/bootstrap/discovered peers,
    /// advancing trust state with verified evidence and triggering live Zenoh reload on change.
    pub async fn sync_peers_once(&self) {
        let outcome = sync_with_known_peers_once(
            &self.runtime,
            self.transport.as_ref(),
            self.rpc_timeout,
            &self.clock,
            &self.pdir.known_peers_path(),
            &self.bootstrap_peers,
            false,
        )
        .await;
        apply_sync_pass_outcome(
            &self.pdir,
            &self.runtime,
            &self.readiness,
            &self.bootstrap_peers,
            &self.diagnostic_warnings,
            &outcome,
            (self.clock)(),
        );
        #[cfg(feature = "zenoh")]
        if let Some(ref mgr) = self.zenoh_mgr {
            let _ = sync_live_reload_if_needed(
                mgr,
                &self.pdir,
                &self.runtime,
                &self.transport,
                &self.readiness,
                &self.bootstrap_peers,
                &self.clock,
                false,
            )
            .await;
        }
        #[cfg(not(feature = "zenoh"))]
        let _ = outcome.synced_any;
    }

    /// Run certificate auto-renewal if threshold or epoch update requires it.
    pub async fn trigger_auto_renewal_once(&self) -> Result<bool, V2DaemonError> {
        run_auto_renewal_once(
            &self.pdir,
            &self.runtime,
            &self.transport,
            #[cfg(feature = "zenoh")]
            self.zenoh_mgr.as_ref(),
            &self.readiness,
            &self.diagnostic_warnings,
            &self.bootstrap_peers,
            self.rpc_timeout,
            &self.clock,
        )
        .await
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
        let mut rep = self
            .runtime
            .run_periodic_maintenance_with_lease(now, self.in_flight_lease_secs);
        let prev_now = self
            .runtime
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .previous_x25519
            .is_some();
        if (prev_existed && !prev_now) || self.pending_x25519_flush.load(Ordering::Acquire) {
            let save_res = {
                let id = self
                    .runtime
                    .identity
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                if self.pdir.active_identity_path().exists() {
                    write_active_identity_bundle(
                        &self.pdir,
                        &id.leaf_cert_der,
                        &id.ed25519_key,
                        &id.active_x25519,
                        None,
                    )
                } else {
                    save_x25519_keys(&self.pdir.x25519_path(), &id.active_x25519, None)
                }
            };
            match save_res {
                Ok(()) => self.pending_x25519_flush.store(false, Ordering::Release),
                Err(e) => {
                    self.pending_x25519_flush.store(true, Ordering::Release);
                    rep.errors.push(format!("save_x25519_keys: {e}"));
                }
            }
        }
        if !rep.errors.is_empty() {
            eprintln!("v2 maintenance errors: {:?}", rep.errors);
        }
        if let Some(ref mcp) = *self.mcp_handle.lock().unwrap_or_else(|e| e.into_inner()) {
            let _ = mcp.retire_completed_or_expired();
        }
        *self
            .latest_maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(rep.clone());
        rep
    }

    /// Gracefully stop local servers, coordinator, outbox worker, Zenoh transport, and
    /// in-flight inbound blocking tasks with finite timeouts.
    pub async fn shutdown(mut self) {
        if let Some(mut ipc) = self.admin_ipc.take() {
            ipc.shutdown().await;
        }
        if let Some(ref mut mcp) = *self.mcp_handle.lock().unwrap_or_else(|e| e.into_inner()) {
            mcp.shutdown();
        }
        let _ = self.coordinator_shutdown.send(true);
        for mut task in [self.info_task.take(), self.coordinator_task.take()]
            .into_iter()
            .flatten()
        {
            if tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
        self.outbox_worker.shutdown(Duration::from_secs(2)).await;
        #[cfg(feature = "zenoh")]
        if let Some(mgr) = self.zenoh_mgr.take() {
            let mut g = mgr.lock().await;
            if let Some(ctrl) = g.controller.take() {
                let _ = ctrl.drain_and_close(Duration::from_secs(2)).await;
            }
            let workers = std::mem::replace(
                &mut g.workers,
                crate::v2::runtime::spawn_in_memory_workers(
                    Arc::new(
                        un_agent_link_zenoh::InMemoryBus::new(ClusterId([0; 16]))
                            .register_node(
                                NodeName::parse("drain").expect("valid node"),
                                false,
                                &un_agent_link_zenoh::InboundQueuesConfig::default(),
                                un_agent_link_zenoh::PreAuthRateLimitConfig::default(),
                                un_agent_link_zenoh::OutboundSchedulerConfig::default(),
                            )
                            .expect("dummy node"),
                    ),
                    self.runtime.clone(),
                    self.clock.clone(),
                ),
            );
            workers.shutdown(Duration::from_secs(2)).await;
            g.workers.abort_all();
        }
        if let Some(w) = self.workers.take() {
            w.shutdown(Duration::from_secs(2)).await;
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
    if let Ok((put_bytes, labels)) = runtime.build_directory_puts(now)
        && transport.put_info(put_bytes).await.is_ok()
        && let Some(extra) = labels
    {
        let _ = transport.put_info(extra).await;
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

#[allow(clippy::too_many_arguments)]
fn apply_sync_pass_outcome(
    pdir: &V2ProfileDir,
    runtime: &V2DaemonRuntime,
    readiness: &Arc<Mutex<IssuerReadinessState>>,
    bootstrap_peers: &[NodeName],
    diagnostic_warnings: &Arc<Mutex<Vec<String>>>,
    outcome: &SyncPassOutcome,
    now_unix: u64,
) {
    let local_node = runtime
        .identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .local_node
        .clone();
    {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        let active_peers =
            compute_active_known_peers_with_store(&s, &local_node, pdir, bootstrap_peers);
        readiness
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_sync_pass(&s, &active_peers, outcome, now_unix);
    }
    for e in &outcome.persist_errors {
        push_diagnostic_warning(diagnostic_warnings, e.clone());
    }
}

fn is_remote_unreachable_transport_error(err: &un_agent_link_zenoh::TransportError) -> bool {
    matches!(
        err,
        un_agent_link_zenoh::TransportError::RpcTimeout
            | un_agent_link_zenoh::TransportError::NoResponder
    )
}

async fn sync_with_known_peers_once(
    runtime: &V2DaemonRuntime,
    transport: &dyn V2OutboundTransport,
    rpc_timeout: Duration,
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
    known_peers_path: &Path,
    bootstrap_peers: &[NodeName],
    respect_backoff: bool,
) -> SyncPassOutcome {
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

    let mut outcome = SyncPassOutcome::default();
    let mut synced_peers = Vec::new();
    for peer in peer_list {
        let now_start = clock();
        let persisted = {
            let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            match s.load_peer_sync_state(&peer) {
                Ok(rec) => rec,
                Err(e) => {
                    outcome
                        .persist_errors
                        .push(format!("load_peer_sync_state({peer}): {e}"));
                    None
                }
            }
        };
        if respect_backoff
            && let Some(ref rec) = persisted
            && rec.next_retry_at > now_start
        {
            continue;
        }
        let mut peer_reachable = false;
        let mut local_error_failed = false;
        let mut peer_synced_issuer_epoch = false;
        let mut rev_cursor = persisted.as_ref().and_then(|r| r.rev_cursor);
        let mut iss_cursor = persisted.as_ref().and_then(|r| r.iss_cursor);
        let mut cycle_id = persisted.as_ref().map_or(0, |r| r.cycle_id);
        let mut consecutive_failures = persisted.as_ref().map_or(0, |r| r.consecutive_failures);
        let mut failed_this_peer = false;
        let mut converged_this_peer = false;
        let mut hit_page_cap = true;

        for _ in 0..MAX_STATE_SYNC_PAGES_PER_PEER {
            let now = clock();
            let Ok(req_env) = runtime.build_state_sync_request(&peer, rev_cursor, iss_cursor, now)
            else {
                local_error_failed = true;
                failed_this_peer = true;
                hit_page_cap = false;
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
            let reply_bytes = match transport
                .get_unicast(key, req_env.encoded, rpc_timeout)
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    if !is_remote_unreachable_transport_error(&e) {
                        local_error_failed = true;
                    }
                    failed_this_peer = true;
                    hit_page_cap = false;
                    break;
                }
            };
            peer_reachable = true;
            let step = match runtime.apply_state_sync_reply(
                &reply_bytes,
                &peer,
                &req_payload,
                req_nonce,
                clock(),
            ) {
                Ok(s) => s,
                Err(e) => {
                    if matches!(
                        e,
                        V2StoreError::Database(_) | V2StoreError::Floor(_) | V2StoreError::Io(_)
                    ) {
                        outcome
                            .persist_errors
                            .push(format!("apply_state_sync_reply({peer}): {e}"));
                    }
                    failed_this_peer = true;
                    hit_page_cap = false;
                    break;
                }
            };
            cycle_id = step.cycle_id;
            rev_cursor = step.next_rev_cursor.or(rev_cursor);
            iss_cursor = step.next_iss_cursor.or(iss_cursor);
            if step.had_page_error {
                failed_this_peer = true;
                hit_page_cap = false;
                break;
            }
            if !step.rev_has_more && !step.iss_has_more {
                hit_page_cap = false;
                if step.cycle_converged
                    && let Some(ref ev) = step.verified_sync
                {
                    converged_this_peer = true;
                    outcome.synced_any = true;
                    if ev.has_issuer_epoch() {
                        peer_synced_issuer_epoch = true;
                        outcome.synced_issuer_epoch = true;
                    }
                    synced_peers.push(peer.clone());
                    let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    let previous = s.trust_state();
                    match s.trust_state() {
                        DaemonTrustState::BootstrapSyncRequired => {
                            if let Err(e) = s.complete_bootstrap_sync_verified(ev) {
                                outcome
                                    .persist_errors
                                    .push(format!("complete_bootstrap_sync({peer}): {e}"));
                            }
                        }
                        DaemonTrustState::RecoverySyncOnly => {
                            if let Err(e) = s.complete_recovery_sync_verified(ev, clock()) {
                                outcome
                                    .persist_errors
                                    .push(format!("complete_recovery_sync({peer}): {e}"));
                            }
                        }
                        DaemonTrustState::RestoredHold => {
                            if let Err(e) = s.complete_restored_sync_verified(ev) {
                                outcome
                                    .persist_errors
                                    .push(format!("complete_restored_sync({peer}): {e}"));
                            }
                        }
                        _ => {}
                    }
                    if previous != s.trust_state() {
                        runtime.info_changed.notify_one();
                    }
                }
                break;
            }
        }
        let now_end = clock();
        let probe_status = if peer_reachable {
            PeerProbeStatus::Reachable {
                synced_issuer_epoch: peer_synced_issuer_epoch,
            }
        } else if local_error_failed {
            PeerProbeStatus::LocalError
        } else {
            PeerProbeStatus::Unreachable
        };
        outcome
            .peer_probes
            .push((peer.clone(), probe_status, now_end));
        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        if converged_this_peer {
            if let Err(e) = s.reset_peer_sync_cursors(&peer, now_end) {
                outcome
                    .persist_errors
                    .push(format!("reset_peer_sync_cursors({peer}): {e}"));
            }
        } else if failed_this_peer {
            consecutive_failures = consecutive_failures.saturating_add(1);
            let exp = consecutive_failures.min(8) as u32;
            let delay = (1u64 << exp).min(300);
            if let Err(e) = s.save_peer_sync_state(&PeerSyncRecord {
                peer_node: peer.clone(),
                cycle_id: 0,
                rev_cursor: None,
                iss_cursor: None,
                consecutive_failures,
                next_retry_at: now_end.saturating_add(delay),
                updated_at: now_end,
            }) {
                outcome
                    .persist_errors
                    .push(format!("save_peer_sync_state({peer}): {e}"));
            }
        } else if hit_page_cap {
            // Persist continuation cursors so the next sync tick resumes instead of restarting at page 1.
            if let Err(e) = s.save_peer_sync_state(&PeerSyncRecord {
                peer_node: peer.clone(),
                cycle_id,
                rev_cursor,
                iss_cursor,
                consecutive_failures: 0,
                next_retry_at: 0,
                updated_at: now_end,
            }) {
                outcome
                    .persist_errors
                    .push(format!("save_peer_sync_state({peer}): {e}"));
            }
        } else {
            // Terminal non-converged scan: clear cycle & cursors and apply backoff so next pass restarts cleanly.
            runtime.clear_sync_cycle(&peer);
            consecutive_failures = consecutive_failures.saturating_add(1);
            let exp = consecutive_failures.min(8) as u32;
            let delay = (1u64 << exp).min(300);
            if let Err(e) = s.save_peer_sync_state(&PeerSyncRecord {
                peer_node: peer.clone(),
                cycle_id: 0,
                rev_cursor: None,
                iss_cursor: None,
                consecutive_failures,
                next_retry_at: now_end.saturating_add(delay),
                updated_at: now_end,
            }) {
                outcome
                    .persist_errors
                    .push(format!("save_peer_sync_state({peer}): {e}"));
            }
        }
    }
    if let Err(e) = merge_known_peers_checked(known_peers_path, &local_node, &synced_peers) {
        outcome
            .persist_errors
            .push(format!("merge_known_peers: {e}"));
    }
    outcome
}

fn load_pending_renewal_file(path: &Path) -> Result<Option<PendingRenewalState>, V2DaemonError> {
    let raw = match fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(V2DaemonError::Io(e)),
    };
    let dto: PendingRenewalFile = serde_json::from_slice(&raw)
        .map_err(|e| V2DaemonError::InvalidConfig(format!("corrupt pending renewal file: {e}")))?;
    if dto.version != V2_PENDING_RENEWAL_VERSION {
        return Err(V2DaemonError::InvalidConfig(format!(
            "unsupported pending renewal version {}",
            dto.version
        )));
    }
    let renewal_id = decode_hex_fixed::<16>(&dto.renewal_id_hex)?;
    let stage = parse_renewal_stage_str(&dto.stage)?;
    let ed_der = Zeroizing::new(decode_hex_vec(&dto.new_ed25519_pkcs8_hex)?);
    let x_bytes = Zeroizing::new(decode_hex_fixed::<32>(&dto.new_x25519_secret_hex)?);
    let new_ed = Ed25519Keypair::from_pkcs8_der(&ed_der)?;
    let new_x = X25519Secret::from_bytes(*x_bytes);
    let new_cert_der = match dto.new_cert_der_hex {
        Some(h) => Some(decode_hex_vec(&h)?),
        None => None,
    };
    let new_cert_sha256 = match dto.new_cert_sha256_hex {
        Some(h) => Some(decode_hex_fixed::<32>(&h)?),
        None => None,
    };
    let resp_issuer_epoch_cbor = match dto.resp_issuer_epoch_cbor_hex {
        Some(h) => Some(decode_hex_vec(&h)?),
        None => None,
    };
    let resp_cert_epoch_cbor = match dto.resp_cert_epoch_cbor_hex {
        Some(h) => Some(decode_hex_vec(&h)?),
        None => None,
    };
    let admin_node =
        match dto.admin_node {
            Some(s) => Some(NodeName::parse(&s).map_err(|e| {
                V2DaemonError::InvalidConfig(format!("bad pending admin_node: {e}"))
            })?),
            None => None,
        };
    let prev_cert_der = match dto.prev_cert_der_hex {
        Some(h) => Some(decode_hex_vec(&h)?),
        None => None,
    };
    let prev_ed = match dto.prev_ed25519_pkcs8_hex {
        Some(h) => {
            let der = Zeroizing::new(decode_hex_vec(&h)?);
            Some(Ed25519Keypair::from_pkcs8_der(&der)?)
        }
        None => None,
    };
    let prev_x = match dto.prev_x25519_secret_hex {
        Some(h) => {
            let b = Zeroizing::new(decode_hex_fixed::<32>(&h)?);
            Some(X25519Secret::from_bytes(*b))
        }
        None => None,
    };
    let self_issuance_event_cbor = match dto.self_issuance_event_cbor_hex {
        Some(h) => Some(decode_hex_vec(&h)?),
        None => None,
    };
    let self_resp_cbor = match dto.self_resp_cbor_hex {
        Some(h) => Some(decode_hex_vec(&h)?),
        None => None,
    };
    let old_cert_serial = match dto.old_cert_serial_hex {
        Some(h) => Some(CertSerial::from_bytes(decode_hex_fixed::<16>(&h)?)?),
        None => None,
    };
    Ok(Some(PendingRenewalState {
        renewal_id,
        requested_epoch: dto.requested_epoch,
        stage,
        is_self_renewal: dto.is_self_renewal,
        issued_at: dto.issued_at,
        new_ed,
        new_x,
        new_cert_der,
        new_cert_sha256,
        resp_cert_epoch: dto.resp_cert_epoch,
        resp_issuer_epoch_cbor,
        resp_cert_epoch_cbor,
        admin_node,
        prev_cert_der,
        prev_ed,
        prev_x,
        self_issuance_event_cbor,
        self_resp_cbor,
        old_cert_serial,
        old_cert_not_after: dto.old_cert_not_after,
    }))
}

fn save_pending_renewal_state(path: &Path, st: &PendingRenewalState) -> Result<(), V2DaemonError> {
    let ed_der = Zeroizing::new(st.new_ed.to_pkcs8_der());
    let x_bytes = st.new_x.to_bytes();
    let prev_ed_hex = st.prev_ed.as_ref().map(|k| {
        let d = Zeroizing::new(k.to_pkcs8_der());
        to_lower_hex(&d)
    });
    let prev_x_hex = st.prev_x.as_ref().map(|k| {
        let b = k.to_bytes();
        to_lower_hex(&*b)
    });
    let dto = PendingRenewalFile {
        version: V2_PENDING_RENEWAL_VERSION,
        renewal_id_hex: to_lower_hex(&st.renewal_id),
        requested_epoch: st.requested_epoch,
        stage: renewal_stage_str(st.stage).to_owned(),
        is_self_renewal: st.is_self_renewal,
        issued_at: st.issued_at,
        new_ed25519_pkcs8_hex: to_lower_hex(&ed_der),
        new_x25519_secret_hex: to_lower_hex(&*x_bytes),
        new_cert_der_hex: st.new_cert_der.as_deref().map(to_lower_hex),
        new_cert_sha256_hex: st.new_cert_sha256.as_ref().map(|h| to_lower_hex(h)),
        resp_cert_epoch: st.resp_cert_epoch,
        resp_issuer_epoch_cbor_hex: st.resp_issuer_epoch_cbor.as_deref().map(to_lower_hex),
        resp_cert_epoch_cbor_hex: st.resp_cert_epoch_cbor.as_deref().map(to_lower_hex),
        admin_node: st.admin_node.as_ref().map(|n| n.as_str().to_owned()),
        prev_cert_der_hex: st.prev_cert_der.as_deref().map(to_lower_hex),
        prev_ed25519_pkcs8_hex: prev_ed_hex,
        prev_x25519_secret_hex: prev_x_hex,
        self_issuance_event_cbor_hex: st.self_issuance_event_cbor.as_deref().map(to_lower_hex),
        self_resp_cbor_hex: st.self_resp_cbor.as_deref().map(to_lower_hex),
        old_cert_serial_hex: st
            .old_cert_serial
            .as_ref()
            .map(|s| to_lower_hex(s.as_bytes())),
        old_cert_not_after: st.old_cert_not_after,
    };
    let bytes =
        Zeroizing::new(serde_json::to_vec_pretty(&dto).map_err(|e| {
            V2DaemonError::InvalidConfig(format!("serialize pending renewal: {e}"))
        })?);
    write_private_atomic(path, &bytes)
}

fn clone_ed25519(k: &Ed25519Keypair) -> Ed25519Keypair {
    Ed25519Keypair::from_seed(*k.seed_bytes())
}

fn clone_x25519(k: &X25519Secret) -> X25519Secret {
    X25519Secret::from_bytes(*k.to_bytes())
}

fn decode_hex_vec(hex: &str) -> Result<Vec<u8>, V2DaemonError> {
    if !hex.len().is_multiple_of(2) {
        return Err(V2DaemonError::InvalidConfig("odd hex length".to_owned()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let s = std::str::from_utf8(&b[i..i + 2])
            .map_err(|_| V2DaemonError::InvalidConfig("invalid hex utf8".to_owned()))?;
        out.push(
            u8::from_str_radix(s, 16)
                .map_err(|_| V2DaemonError::InvalidConfig("invalid hex digit".to_owned()))?,
        );
    }
    Ok(out)
}

fn persist_rotated_identity(
    pdir: &V2ProfileDir,
    runtime: &V2DaemonRuntime,
    new_cert_der: Vec<u8>,
    new_ed: Ed25519Keypair,
    new_x: X25519Secret,
    prev_x_override: Option<X25519Secret>,
    now_unix: u64,
) -> Result<(), V2DaemonError> {
    let grace_until = now_unix.saturating_add(HPKE_KEY_GRACE_SECS);
    let prev_x = match prev_x_override {
        Some(p) => p,
        None => {
            let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
            clone_x25519(&id.active_x25519)
        }
    };
    let prev_pair = (prev_x, grace_until);
    write_active_identity_bundle(pdir, &new_cert_der, &new_ed, &new_x, Some(&prev_pair))?;
    runtime
        .identity
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .rotate_identity(new_cert_der, new_ed, new_x, now_unix);
    Ok(())
}

fn verify_leaf_cert_allowing_expired(
    ca_cert_der: &[u8],
    cert_der: &[u8],
    local_node: &NodeName,
    now_unix: u64,
    fallback_time: u64,
) -> Result<(VerifiedLeafCert, bool), V2DaemonError> {
    if let Ok(leaf) = verify_leaf_cert(ca_cert_der, cert_der, local_node, now_unix) {
        return Ok((leaf, true));
    }
    let leaf = verify_leaf_cert(ca_cert_der, cert_der, local_node, fallback_time)?;
    Ok((leaf, false))
}

fn validate_pending_renewal_consistency(
    st: &PendingRenewalState,
    db_rec: Option<&NodeRenewalRecord>,
    ca_cert_der: &[u8],
    local_node: &NodeName,
    active_leaf_sha: [u8; 32],
    now_unix: u64,
) -> Result<(), V2DaemonError> {
    if let Some(rec) = db_rec {
        if rec.renewal_id != st.renewal_id {
            return Err(V2DaemonError::InvalidConfig(
                "pending renewal_id mismatch with DB".to_owned(),
            ));
        }
        if rec.requested_epoch != st.requested_epoch {
            return Err(V2DaemonError::InvalidConfig(
                "pending requested_epoch mismatch with DB".to_owned(),
            ));
        }
        if let (Some(file_sha), Some(db_sha)) = (st.new_cert_sha256, rec.new_cert_sha256)
            && file_sha != db_sha
        {
            return Err(V2DaemonError::InvalidConfig(
                "pending renewal cert hash mismatch with DB".to_owned(),
            ));
        }
        if rec.state == NodeRenewalStage::CommitPending && st.new_cert_der.is_none() {
            return Err(V2DaemonError::InvalidConfig(
                "DB expects CommitPending but pending file lacks new_cert_der".to_owned(),
            ));
        }
    }
    if st.is_self_renewal {
        if st.self_issuance_event_cbor.is_none()
            || st.self_resp_cbor.is_none()
            || st.old_cert_serial.is_none()
            || st.old_cert_not_after.is_none()
        {
            return Err(V2DaemonError::InvalidConfig(
                "incomplete self-renewal fields in pending file".to_owned(),
            ));
        }
    } else if st.admin_node.is_none() {
        return Err(V2DaemonError::InvalidConfig(
            "missing admin_node in pending member renewal".to_owned(),
        ));
    }
    let (prev_cert, prev_ed, prev_x, old_ser) = match (
        st.prev_cert_der.as_deref(),
        st.prev_ed.as_ref(),
        st.prev_x.as_ref(),
        st.old_cert_serial,
        st.old_cert_not_after,
    ) {
        (Some(c), Some(e), Some(x), Some(ser), Some(_)) => (c, e, x, ser),
        _ => {
            return Err(V2DaemonError::InvalidConfig(
                "incomplete predecessor credentials in pending renewal".to_owned(),
            ));
        }
    };
    let (prev_leaf, _) = verify_leaf_cert_allowing_expired(
        ca_cert_der,
        prev_cert,
        local_node,
        now_unix,
        st.issued_at,
    )?;
    if prev_leaf.ed25519_pub != prev_ed.public_bytes() {
        return Err(V2DaemonError::InvalidConfig(
            "pending predecessor ed25519 key mismatch".to_owned(),
        ));
    }
    if prev_leaf.ext.enc_x25519_pub != prev_x.public_bytes() {
        return Err(V2DaemonError::InvalidConfig(
            "pending predecessor x25519 key mismatch".to_owned(),
        ));
    }
    if prev_leaf.serial != old_ser {
        return Err(V2DaemonError::InvalidConfig(
            "pending predecessor serial mismatch".to_owned(),
        ));
    }
    if renewal_stage_rank(st.stage) >= renewal_stage_rank(NodeRenewalStage::ResponseVerified)
        || st.new_cert_der.is_some()
    {
        let new_cert = st.new_cert_der.as_deref().ok_or_else(|| {
            V2DaemonError::InvalidConfig("missing new_cert_der in pending renewal".to_owned())
        })?;
        let computed_sha = sha256(new_cert);
        let Some(expected_sha) = st.new_cert_sha256 else {
            return Err(V2DaemonError::InvalidConfig(
                "missing new_cert_sha256 in pending renewal".to_owned(),
            ));
        };
        if expected_sha != computed_sha {
            return Err(V2DaemonError::InvalidConfig(
                "pending new_cert_sha256 mismatch".to_owned(),
            ));
        }
        let (new_leaf, _) = verify_leaf_cert_allowing_expired(
            ca_cert_der,
            new_cert,
            local_node,
            now_unix,
            st.issued_at,
        )?;
        if new_leaf.ed25519_pub != st.new_ed.public_bytes() {
            return Err(V2DaemonError::InvalidConfig(
                "pending new ed25519 key mismatch".to_owned(),
            ));
        }
        if new_leaf.ext.enc_x25519_pub != st.new_x.public_bytes() {
            return Err(V2DaemonError::InvalidConfig(
                "pending new x25519 key mismatch".to_owned(),
            ));
        }
        if new_leaf.ext.initial_pubkey_sha256 != prev_leaf.ext.initial_pubkey_sha256
            || new_leaf.ext.cert_seq != prev_leaf.ext.cert_seq.saturating_add(1)
        {
            return Err(V2DaemonError::InvalidConfig(
                "pending new certificate lineage mismatch with predecessor".to_owned(),
            ));
        }
        if renewal_stage_rank(st.stage)
            >= renewal_stage_rank(NodeRenewalStage::CredentialsInstalled)
        {
            let matches_new = active_leaf_sha == expected_sha;
            let matches_prev = active_leaf_sha == sha256(prev_cert);
            if !matches_new && !matches_prev {
                return Err(V2DaemonError::InvalidConfig(
                    "active leaf certificate matches neither pending new nor predecessor cert"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

async fn probe_revocations_with_predecessor(
    runtime: &Arc<V2DaemonRuntime>,
    transport: &dyn V2OutboundTransport,
    admin_node: &NodeName,
    prev_cert_der: &[u8],
    prev_ed: &Ed25519Keypair,
    rpc_timeout: Duration,
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
) {
    let (cluster_id, local_node) = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        (id.cluster_id, id.local_node.clone())
    };
    let mut rev_cursor: Option<[u8; 32]> = None;
    for _ in 0..MAX_STATE_SYNC_PAGES_PER_PEER {
        let now = clock();
        let (rev_h, iss_h) = {
            let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            (s.revocations().set_hash(), s.issuances().set_hash())
        };
        let req_payload = StateSyncReqV2 {
            rev_after_digest: rev_cursor,
            rev_max_entries: STATE_SYNC_REV_PAGE,
            requester_rev_set_hash: rev_h,
            iss_after_digest: None,
            iss_max_entries: 0,
            requester_iss_set_hash: iss_h,
        };
        let Ok(sealed_req) = seal_envelope(SealEnvelopeParams {
            cluster_id,
            sender_node: &local_node,
            sender_cert_der: prev_cert_der,
            sender_key: prev_ed,
            target: EnvelopeTarget::UnencryptedNode(admin_node),
            allow_artifact_compression: false,
            issued_at: now,
            ttl_secs: Purpose::StateSync.default_ttl_secs(),
            nonce: None,
            payload: &PayloadV2::StateSync(Box::new(
                un_agent_link_protocol::payloads::StateSyncMessageV2::Request(req_payload.clone()),
            )),
        }) else {
            break;
        };
        let req_nonce = sealed_req.envelope.nonce;
        let key = KeyExprV2::state_sync(cluster_id, admin_node.clone());
        let Ok(reply_bytes) = transport
            .get_unicast(key, sealed_req.encoded, rpc_timeout)
            .await
        else {
            break;
        };
        let Ok(step) = runtime.apply_state_sync_reply(
            &reply_bytes,
            admin_node,
            &req_payload,
            req_nonce,
            clock(),
        ) else {
            break;
        };
        if step.had_page_error || !step.rev_has_more {
            break;
        }
        rev_cursor = step.next_rev_cursor.or(rev_cursor);
    }
}

#[allow(clippy::too_many_arguments)]
async fn rollback_pending_renewal_to_predecessor(
    pdir: &V2ProfileDir,
    runtime: &Arc<V2DaemonRuntime>,
    swappable: &Arc<SwappableOutboundTransport>,
    #[cfg(feature = "zenoh")] zenoh_mgr: Option<&Arc<tokio::sync::Mutex<ZenohLiveManager>>>,
    readiness: &Arc<Mutex<IssuerReadinessState>>,
    bootstrap_peers: &[NodeName],
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
    pending: &PendingRenewalState,
) -> Result<(), V2DaemonError> {
    let now_unix = clock();
    let pend_path = pdir.pending_renewal_path();
    let (prev_cert, prev_ed, prev_x) = match (
        pending.prev_cert_der.clone(),
        pending.prev_ed.as_ref().map(clone_ed25519),
        pending.prev_x.as_ref().map(clone_x25519),
    ) {
        (Some(c), Some(e), Some(x)) => (c, e, x),
        _ => {
            return Err(V2DaemonError::InvalidConfig(
                "refusing renewal rollback: missing predecessor credentials".to_owned(),
            ));
        }
    };
    let (ca_cert_der, local_node) = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        (id.ca_cert_der.clone(), id.local_node.clone())
    };
    let prev_leaf = verify_leaf_cert(&ca_cert_der, &prev_cert, &local_node, now_unix)?;
    let prev_revoked = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        s.revocations().is_revoked(
            &local_node,
            &pubkey_sha256(&prev_ed.public_bytes()),
            prev_leaf.serial,
        )
    };
    if prev_revoked {
        return Err(V2DaemonError::InvalidConfig(
            "refusing renewal rollback: predecessor cert is revoked".to_owned(),
        ));
    }
    let grace_until = now_unix.saturating_add(HPKE_KEY_GRACE_SECS);
    let grace_bundle = (clone_x25519(&pending.new_x), grace_until);
    write_active_identity_bundle(pdir, &prev_cert, &prev_ed, &prev_x, Some(&grace_bundle))?;
    {
        let mut id = runtime.identity.write().unwrap_or_else(|e| e.into_inner());
        id.leaf_cert_der = prev_cert;
        id.ed25519_key = prev_ed;
        id.active_x25519 = prev_x;
        id.previous_x25519 = Some(grace_bundle);
    }
    {
        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        s.clear_node_renewal_state()?;
    }
    if let Err(e) = fs::remove_file(&pend_path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(V2DaemonError::Io(e));
    }
    #[cfg(feature = "zenoh")]
    if let Some(mgr) = zenoh_mgr {
        let _ = sync_live_reload_if_needed(
            mgr,
            pdir,
            runtime,
            swappable,
            readiness,
            bootstrap_peers,
            clock,
            true,
        )
        .await;
    }
    #[cfg(not(feature = "zenoh"))]
    let _ = (swappable, readiness, bootstrap_peers, clock);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn rediscover_active_issuer_node(
    pdir: &V2ProfileDir,
    runtime: &Arc<V2DaemonRuntime>,
    swappable: &Arc<SwappableOutboundTransport>,
    readiness: &Arc<Mutex<IssuerReadinessState>>,
    diagnostic_warnings: &Arc<Mutex<Vec<String>>>,
    bootstrap_peers: &[NodeName],
    rpc_timeout: Duration,
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
    local_node: &NodeName,
) -> Option<NodeName> {
    publish_and_discover_once(
        runtime,
        swappable.as_ref(),
        rpc_timeout,
        clock(),
        &pdir.known_peers_path(),
    )
    .await;
    let outcome = sync_with_known_peers_once(
        runtime,
        swappable.as_ref(),
        rpc_timeout,
        clock,
        &pdir.known_peers_path(),
        bootstrap_peers,
        false,
    )
    .await;
    apply_sync_pass_outcome(
        pdir,
        runtime,
        readiness,
        bootstrap_peers,
        diagnostic_warnings,
        &outcome,
        clock(),
    );
    let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
    s.issuer_epochs()
        .current_active()
        .ok()
        .flatten()
        .map(|ie| ie.active_issuer_node.clone())
        .filter(|n| n != local_node)
}

#[allow(clippy::too_many_arguments)]
async fn send_renew_commit_over_transport(
    runtime: &Arc<V2DaemonRuntime>,
    transport: &dyn V2OutboundTransport,
    cluster_id: ClusterId,
    admin_node: &NodeName,
    renewal_id: [u8; 16],
    new_cert_sha: [u8; 32],
    rpc_timeout: Duration,
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
) -> Result<
    (
        un_agent_link_protocol::envelope::SentRequestContext,
        Result<Vec<u8>, V2DaemonError>,
    ),
    V2DaemonError,
> {
    let commit_now = clock();
    let sealed_commit = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        seal_envelope(SealEnvelopeParams {
            cluster_id,
            sender_node: &id.local_node,
            sender_cert_der: &id.leaf_cert_der,
            sender_key: &id.ed25519_key,
            target: EnvelopeTarget::UnencryptedNode(admin_node),
            allow_artifact_compression: false,
            issued_at: commit_now,
            ttl_secs: Purpose::CaRenewCommit.default_ttl_secs(),
            nonce: None,
            payload: &PayloadV2::CaRenewCommit(RenewCommitV2 {
                renewal_id,
                new_cert_sha256: new_cert_sha,
            }),
        })?
    };
    let Some(sent_commit_ctx) = sealed_commit.request_context.clone() else {
        return Err(V2DaemonError::InvalidConfig(
            "missing request context for CaRenewCommit".to_owned(),
        ));
    };
    let commit_key = KeyExprV2::ca_renew_commit(cluster_id, admin_node.clone());
    let mut last_commit_err = None;
    for attempt in 0..3u32 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt))).await;
        }
        match transport
            .get_unicast(
                commit_key.clone(),
                sealed_commit.encoded.clone(),
                rpc_timeout,
            )
            .await
        {
            Ok(bytes) => return Ok((sent_commit_ctx, Ok(bytes))),
            Err(e) => {
                last_commit_err = Some(e);
            }
        }
    }
    let e = last_commit_err.unwrap();
    #[cfg(feature = "zenoh")]
    {
        Ok((sent_commit_ctx, Err(V2DaemonError::Transport(e))))
    }
    #[cfg(not(feature = "zenoh"))]
    {
        Ok((
            sent_commit_ctx,
            Err(V2DaemonError::InvalidConfig(e.to_string())),
        ))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_auto_renewal_once(
    pdir: &V2ProfileDir,
    runtime: &Arc<V2DaemonRuntime>,
    swappable: &Arc<SwappableOutboundTransport>,
    #[cfg(feature = "zenoh")] zenoh_mgr: Option<&Arc<tokio::sync::Mutex<ZenohLiveManager>>>,
    readiness: &Arc<Mutex<IssuerReadinessState>>,
    diagnostic_warnings: &Arc<Mutex<Vec<String>>>,
    bootstrap_peers: &[NodeName],
    rpc_timeout: Duration,
    clock: &Arc<dyn Fn() -> u64 + Send + Sync>,
) -> Result<bool, V2DaemonError> {
    let now = clock();
    let pend_path = pdir.pending_renewal_path();
    let mut existing_pending = load_pending_renewal_file(&pend_path)?;

    let (cluster_id, local_node, ca_cert_der, leaf_der, has_ca_key) = {
        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
        (
            id.cluster_id,
            id.local_node.clone(),
            id.ca_cert_der.clone(),
            id.leaf_cert_der.clone(),
            id.ca_key.is_some(),
        )
    };
    let (trust_state, can_issue, latest_epoch, applied_epoch, active_issuer_node, db_renewal_rec) = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        let db_rec = s.load_node_renewal_state()?;
        (
            s.trust_state(),
            s.can_issue(),
            s.latest_cert_epoch().map_or(0, |e| e.cert_epoch),
            s.applied_cert_epoch(),
            s.issuer_epochs()
                .current_active()
                .ok()
                .flatten()
                .map(|e| e.active_issuer_node.clone()),
            db_rec,
        )
    };
    let has_pending_db = db_renewal_rec.is_some();
    if trust_state != DaemonTrustState::Healthy {
        return Ok(false);
    }

    // Fail closed if pending renewal file disappeared while DB still holds an unfinished renewal.
    if existing_pending.is_none()
        && let Some(ref rec) = db_renewal_rec
        && rec.state != NodeRenewalStage::Committed
    {
        return Err(V2DaemonError::InvalidConfig(format!(
            "pending renewal file missing while DB holds unfinished node_renewal_state (stage={:?}); preserving DB state",
            rec.state
        )));
    }

    let file_stage_initial = existing_pending.as_ref().map(|p| p.stage);
    let db_stage_initial = db_renewal_rec.as_ref().map(|r| r.state);
    let mut file_has_commit_pending = file_stage_initial == Some(NodeRenewalStage::CommitPending);
    let mut db_has_commit_pending = db_stage_initial == Some(NodeRenewalStage::CommitPending);

    let initial_active_sha = sha256(&leaf_der);
    if let Some(ref mut p) = existing_pending {
        validate_pending_renewal_consistency(
            p,
            db_renewal_rec.as_ref(),
            &ca_cert_der,
            &local_node,
            initial_active_sha,
            now,
        )?;
        // Conservatively promote to CommitPending if EITHER file or DB recorded it.
        if let Some(ref rec) = db_renewal_rec
            && rec.state == NodeRenewalStage::CommitPending
            && renewal_stage_rank(p.stage) < renewal_stage_rank(NodeRenewalStage::CommitPending)
        {
            p.stage = NodeRenewalStage::CommitPending;
        }
    }

    // Use predecessor leaf when resuming a pending renewal so expiry of S1 or S2 never blocks completion.
    let current_leaf_check = verify_leaf_cert(&ca_cert_der, &leaf_der, &local_node, now);
    let old_leaf = if let Some(ref p) = existing_pending {
        if let Some(ref prev_cert) = p.prev_cert_der {
            verify_leaf_cert_allowing_expired(
                &ca_cert_der,
                prev_cert,
                &local_node,
                now,
                p.issued_at,
            )?
            .0
        } else {
            current_leaf_check?
        }
    } else {
        current_leaf_check?
    };

    let needs_renew = existing_pending.is_some()
        || should_auto_renew(old_leaf.not_before, old_leaf.not_after, now)
        || latest_epoch > applied_epoch
        || has_pending_db;
    if !needs_renew {
        return Ok(false);
    }

    // Role-transition handling:
    // - A promoted active issuer holding an older member pending MUST resolve it before self-renewing.
    // - A demoted issuer holding a self-renewal pending MUST NEVER fall through to member Case B.
    if let Some(ref p) = existing_pending
        && !p.is_self_renewal
        && can_issue
        && has_ca_key
    {
        let p = existing_pending.take().unwrap();
        let active_sha = sha256(&leaf_der);
        let s2_installed = renewal_stage_rank(p.stage)
            >= renewal_stage_rank(NodeRenewalStage::CredentialsInstalled)
            || p.new_cert_sha256 == Some(active_sha);
        if !s2_installed {
            let has_unrevoked_successor = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                old_leaf
                    .ext
                    .cert_seq
                    .checked_add(1)
                    .is_some_and(|next_seq| {
                        s.has_active_untracked_successor_issuance(
                            &local_node,
                            &old_leaf.ext.initial_pubkey_sha256,
                            next_seq,
                            now,
                        )
                    })
            };
            if has_unrevoked_successor {
                return Err(V2DaemonError::InvalidConfig(format!(
                    "promoted issuer has unrevoked successor at cert_seq={}; preserving pending until revoked or committed",
                    old_leaf.ext.cert_seq.saturating_add(1)
                )));
            }
            {
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                s.clear_node_renewal_state()?;
            }
            if let Err(e) = fs::remove_file(&pend_path)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(V2DaemonError::Io(e));
            }
            // Proceed directly to Case A self-renewal with no stale member pending.
        } else {
            let old_serial = p.old_cert_serial.unwrap_or(old_leaf.serial);
            let new_cert_der = p.new_cert_der.clone().ok_or_else(|| {
                V2DaemonError::InvalidConfig("missing new_cert_der in member pending".to_owned())
            })?;
            let new_cert_sha = p.new_cert_sha256.unwrap_or_else(|| sha256(&new_cert_der));
            let (new_leaf_info, s2_currently_valid) = verify_leaf_cert_allowing_expired(
                &ca_cert_der,
                &new_cert_der,
                &local_node,
                now,
                p.issued_at,
            )?;
            let (already_committed, s2_revoked) = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                let db_committed = s
                    .lookup_issuer_renewal(&local_node, old_serial)?
                    .is_some_and(|row| {
                        row.renewal_id == p.renewal_id
                            && row.new_cert_sha256 == new_cert_sha
                            && matches!(
                                row.state.as_str(),
                                "old_serial_revocation_scheduled" | "old_serial_revoked"
                            )
                    });
                let rev_committed = s.has_signed_renewal_commit_revocation(
                    &local_node,
                    old_serial,
                    &p.renewal_id,
                    &new_cert_sha,
                );
                let r2 = s.revocations().is_revoked(
                    &local_node,
                    &pubkey_sha256(&p.new_ed.public_bytes()),
                    new_leaf_info.serial,
                );
                (db_committed || rev_committed, r2)
            };
            if already_committed && !s2_revoked {
                if !s2_currently_valid {
                    return Err(V2DaemonError::InvalidConfig(
                        "committed renewal certificate is no longer currently valid".to_owned(),
                    ));
                }
                if active_sha != new_cert_sha {
                    persist_rotated_identity(
                        pdir,
                        runtime,
                        new_cert_der.clone(),
                        clone_ed25519(&p.new_ed),
                        clone_x25519(&p.new_x),
                        p.prev_x.as_ref().map(clone_x25519),
                        now,
                    )?;
                }
                #[cfg(feature = "zenoh")]
                if let Some(mgr) = zenoh_mgr
                    && live_tls_needs_cert_reload(zenoh_mgr, new_cert_sha).await
                {
                    sync_live_reload_if_needed(
                        mgr,
                        pdir,
                        runtime,
                        swappable,
                        readiness,
                        bootstrap_peers,
                        clock,
                        false,
                    )
                    .await?;
                }
                {
                    let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    s.set_applied_cert_epoch(p.requested_epoch.max(applied_epoch))?;
                    s.clear_node_renewal_state()?;
                }
                if let Err(e) = fs::remove_file(&pend_path)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    return Err(V2DaemonError::Io(e));
                }
                publish_and_discover_once(
                    runtime,
                    swappable.as_ref(),
                    rpc_timeout,
                    clock(),
                    &pdir.known_peers_path(),
                )
                .await;
                return Ok(true);
            }
            if s2_revoked || p.stage != NodeRenewalStage::CommitPending {
                rollback_pending_renewal_to_predecessor(
                    pdir,
                    runtime,
                    swappable,
                    #[cfg(feature = "zenoh")]
                    zenoh_mgr,
                    readiness,
                    bootstrap_peers,
                    clock,
                    &p,
                )
                .await?;
                return Ok(false);
            }
            // Uncertain member CommitPending (not committed, not S2-revoked): never roll back blindly.
            return Err(V2DaemonError::InvalidConfig(
                "promoted issuer has uncertain member CommitPending; preserving pending renewal until confirmed or revoked"
                    .to_owned(),
            ));
        }
    }

    // Case A: Local active issuer self-renews with crash-safe order:
    //   1. Persist pending bundle + prev backup FIRST
    //   2. Atomically install new identity bundle (no DB revocation scheduled if write fails!)
    //   3. Reload live TLS (must succeed before DB commit!)
    //   4. Record idempotent issuer renewal + commit + epoch + clear pending
    // Any existing self-renewal pending MUST stay inside Case A even after demotion.
    let is_self_flow = existing_pending
        .as_ref()
        .map_or(can_issue && has_ca_key, |p| p.is_self_renewal);
    if is_self_flow {
        if let Some(p) = existing_pending.take() {
            let active_sha = sha256(&leaf_der);
            let s2_installed = renewal_stage_rank(p.stage)
                >= renewal_stage_rank(NodeRenewalStage::CredentialsInstalled)
                || p.new_cert_sha256 == Some(active_sha);
            let old_serial = p.old_cert_serial.unwrap_or(old_leaf.serial);
            let new_cert_sha = p
                .new_cert_sha256
                .or_else(|| p.new_cert_der.as_deref().map(sha256));
            let already_committed = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                let db_committed = match new_cert_sha {
                    Some(sha) => s
                        .lookup_issuer_renewal(&local_node, old_serial)?
                        .is_some_and(|row| {
                            row.renewal_id == p.renewal_id
                                && row.new_cert_sha256 == sha
                                && matches!(
                                    row.state.as_str(),
                                    "old_serial_revocation_scheduled" | "old_serial_revoked"
                                )
                        }),
                    None => false,
                };
                let rev_committed = new_cert_sha.is_some_and(|sha| {
                    s.has_signed_renewal_commit_revocation(
                        &local_node,
                        old_serial,
                        &p.renewal_id,
                        &sha,
                    )
                });
                db_committed || rev_committed
            };
            if already_committed {
                let (Some(cert_der), Some(sha)) = (p.new_cert_der.as_deref(), new_cert_sha) else {
                    return Err(V2DaemonError::InvalidConfig(
                        "committed self-renewal pending is missing new certificate bytes or digest"
                            .to_owned(),
                    ));
                };
                let (nl, currently_valid) = verify_leaf_cert_allowing_expired(
                    &ca_cert_der,
                    cert_der,
                    &local_node,
                    now,
                    p.issued_at,
                )?;
                let s2_rev = {
                    let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    s.revocations().is_revoked(
                        &local_node,
                        &pubkey_sha256(&p.new_ed.public_bytes()),
                        nl.serial,
                    )
                };
                if s2_rev || !currently_valid {
                    return Err(V2DaemonError::InvalidConfig(
                        "committed self-renewal certificate is revoked or expired".to_owned(),
                    ));
                }
                if active_sha != sha {
                    persist_rotated_identity(
                        pdir,
                        runtime,
                        cert_der.to_vec(),
                        clone_ed25519(&p.new_ed),
                        clone_x25519(&p.new_x),
                        p.prev_x.as_ref().map(clone_x25519),
                        now,
                    )?;
                }
                #[cfg(feature = "zenoh")]
                if let Some(mgr) = zenoh_mgr
                    && live_tls_needs_cert_reload(zenoh_mgr, sha).await
                {
                    sync_live_reload_if_needed(
                        mgr,
                        pdir,
                        runtime,
                        swappable,
                        readiness,
                        bootstrap_peers,
                        clock,
                        false,
                    )
                    .await?;
                }
                {
                    let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    s.set_applied_cert_epoch(p.requested_epoch.max(applied_epoch))?;
                    s.clear_node_renewal_state()?;
                }
                if let Err(e) = fs::remove_file(&pend_path)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    return Err(V2DaemonError::Io(e));
                }
                publish_and_discover_once(
                    runtime,
                    swappable.as_ref(),
                    rpc_timeout,
                    clock(),
                    &pdir.known_peers_path(),
                )
                .await;
                return Ok(true);
            }
            if !can_issue || !has_ca_key {
                // Demoted while self-renewal was uncommitted: discard or roll back so next pass
                // renews as a normal member against the new active issuer.
                if !s2_installed {
                    {
                        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        s.clear_node_renewal_state()?;
                    }
                    if let Err(e) = fs::remove_file(&pend_path)
                        && e.kind() != io::ErrorKind::NotFound
                    {
                        return Err(V2DaemonError::Io(e));
                    }
                } else {
                    rollback_pending_renewal_to_predecessor(
                        pdir,
                        runtime,
                        swappable,
                        #[cfg(feature = "zenoh")]
                        zenoh_mgr,
                        readiness,
                        bootstrap_peers,
                        clock,
                        &p,
                    )
                    .await?;
                }
                return Ok(false);
            }
            if now >= p.issued_at.saturating_add(UNCOMMITTED_RENEWAL_TTL_SECS) {
                if !s2_installed {
                    // Never-installed, never-committed self-renewal expired; discard and start fresh.
                    {
                        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        s.clear_node_renewal_state()?;
                    }
                    if let Err(e) = fs::remove_file(&pend_path)
                        && e.kind() != io::ErrorKind::NotFound
                    {
                        return Err(V2DaemonError::Io(e));
                    }
                } else {
                    // Installed but uncommitted S2 expired; roll back explicitly to predecessor S1.
                    rollback_pending_renewal_to_predecessor(
                        pdir,
                        runtime,
                        swappable,
                        #[cfg(feature = "zenoh")]
                        zenoh_mgr,
                        readiness,
                        bootstrap_peers,
                        clock,
                        &p,
                    )
                    .await?;
                    return Ok(false);
                }
            } else {
                existing_pending = Some(p);
            }
        }
        if !can_issue || !has_ca_key {
            return Ok(false);
        }
        let active_peers = compute_active_known_peers(pdir, runtime, bootstrap_peers);
        let issuer_ready = {
            let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            readiness
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_ready(&s, &active_peers, now)
        };
        if !issuer_ready {
            return Ok(false);
        }
        let mut st = if let Some(p) = existing_pending {
            p
        } else {
            let ca_seed = {
                let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                id.ca_key.as_ref().map(|k| *k.seed_bytes())
            };
            let Some(seed) = ca_seed else {
                return Ok(false);
            };
            let (prev_cert_der, prev_ed, prev_x) = {
                let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                (
                    id.leaf_cert_der.clone(),
                    clone_ed25519(&id.ed25519_key),
                    clone_x25519(&id.active_x25519),
                )
            };
            let ca_key = Ed25519Keypair::from_seed(seed);
            let new_ed = Ed25519Keypair::generate()?;
            let new_x = X25519Secret::generate()?;
            let renewal_id = random_bytes::<16>()?;
            let next_seq = old_leaf
                .ext
                .cert_seq
                .checked_add(1)
                .ok_or_else(|| V2DaemonError::InvalidConfig("cert_seq overflow".to_owned()))?;
            let req_epoch = latest_epoch.max(applied_epoch);
            let (new_cert_der, new_cert_sha, resp_cbor, iss_ev_cbor) = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                let active_now =
                    compute_active_known_peers_with_store(&s, &local_node, pdir, bootstrap_peers);
                if !readiness
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_ready(&s, &active_now, now)
                {
                    return Ok(false);
                }
                if s.has_active_untracked_successor_issuance(
                    &local_node,
                    &old_leaf.ext.initial_pubkey_sha256,
                    next_seq,
                    now,
                ) {
                    return Err(V2DaemonError::InvalidConfig(format!(
                        "cannot self-renew cert_seq={next_seq}: active untracked successor certificate already exists for {local_node}"
                    )));
                }
                let new_serial = generate_unique_serial(s.revocations(), s.issuances())?;
                let ext = LeafExtV2 {
                    cert_seq: next_seq,
                    enc_x25519_pub: new_x.public_bytes(),
                    initial_pubkey_sha256: old_leaf.ext.initial_pubkey_sha256,
                };
                let cert_der = issue_leaf_cert(LeafIssueParams {
                    ca_cert_der: &ca_cert_der,
                    ca_key: &ca_key,
                    node_name: &local_node,
                    leaf_ed25519_pub: &new_ed.public_bytes(),
                    ext: &ext,
                    serial: new_serial,
                    not_before_unix: now.saturating_sub(60),
                    not_after_unix: now.saturating_add(DEFAULT_LEAF_TTL_SECS),
                })?;
                let new_leaf = verify_leaf_cert(&ca_cert_der, &cert_der, &local_node, now)?;
                let cert_sha = sha256(&cert_der);
                let ie = s
                    .issuer_epochs()
                    .current_active()
                    .ok()
                    .flatten()
                    .cloned()
                    .ok_or_else(|| {
                        V2DaemonError::InvalidConfig("missing active issuer epoch".to_owned())
                    })?;
                let ce = s
                    .latest_cert_epoch()
                    .cloned()
                    .ok_or_else(|| V2DaemonError::InvalidConfig("missing cert epoch".to_owned()))?;
                let ev = IssuanceEventV2::sign(
                    &ca_key,
                    cluster_id,
                    local_node.clone(),
                    old_leaf.ext.initial_pubkey_sha256,
                    pubkey_sha256(&new_ed.public_bytes()),
                    new_leaf.serial,
                    next_seq,
                    IssuanceKind::Renew,
                    new_leaf.not_after,
                    local_node.clone(),
                    ie.issuer_epoch,
                    now,
                )?;
                let resp = RenewResponseV2::sign(
                    &ca_key,
                    cluster_id,
                    local_node.clone(),
                    renewal_id,
                    new_ed.public_bytes(),
                    cert_der.clone(),
                    ce,
                    ie,
                )?;
                (cert_der, cert_sha, resp.encode()?, ev.encode()?)
            };
            let created = PendingRenewalState {
                renewal_id,
                requested_epoch: req_epoch,
                stage: NodeRenewalStage::ResponseVerified,
                is_self_renewal: true,
                issued_at: now,
                new_ed,
                new_x,
                new_cert_der: Some(new_cert_der),
                new_cert_sha256: Some(new_cert_sha),
                resp_cert_epoch: Some(req_epoch),
                resp_issuer_epoch_cbor: None,
                resp_cert_epoch_cbor: None,
                admin_node: Some(local_node.clone()),
                prev_cert_der: Some(prev_cert_der),
                prev_ed: Some(prev_ed),
                prev_x: Some(prev_x),
                self_issuance_event_cbor: Some(iss_ev_cbor),
                self_resp_cbor: Some(resp_cbor),
                old_cert_serial: Some(old_leaf.serial),
                old_cert_not_after: Some(old_leaf.not_after),
            };
            save_pending_renewal_state(&pend_path, &created)?;
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            s.save_node_renewal_state(
                created.renewal_id,
                created.requested_epoch,
                NodeRenewalStage::ResponseVerified,
                created.new_cert_sha256,
                now,
            )?;
            created
        };

        let new_cert_der = st.new_cert_der.clone().ok_or_else(|| {
            V2DaemonError::InvalidConfig("missing cert in pending self renewal".to_owned())
        })?;
        let new_cert_sha = st.new_cert_sha256.unwrap_or_else(|| sha256(&new_cert_der));
        let iss_ev_cbor = st.self_issuance_event_cbor.clone().ok_or_else(|| {
            V2DaemonError::InvalidConfig(
                "missing issuance event in pending self renewal".to_owned(),
            )
        })?;
        let resp_cbor = st.self_resp_cbor.clone().ok_or_else(|| {
            V2DaemonError::InvalidConfig("missing response in pending self renewal".to_owned())
        })?;
        let old_serial = st.old_cert_serial.unwrap_or(old_leaf.serial);
        let old_not_after = st.old_cert_not_after.unwrap_or(old_leaf.not_after);

        // Step 2: Atomically install credentials BEFORE committing issuer renewal / scheduling old revocation.
        let active_sha = sha256(
            &runtime
                .identity
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .leaf_cert_der,
        );
        if renewal_stage_rank(st.stage) < renewal_stage_rank(NodeRenewalStage::CredentialsInstalled)
            || active_sha != new_cert_sha
        {
            verify_leaf_cert(&ca_cert_der, &new_cert_der, &local_node, clock())?;
            persist_rotated_identity(
                pdir,
                runtime,
                new_cert_der.clone(),
                clone_ed25519(&st.new_ed),
                clone_x25519(&st.new_x),
                st.prev_x.as_ref().map(clone_x25519),
                now,
            )?;
            st.stage = NodeRenewalStage::CredentialsInstalled;
            save_pending_renewal_state(&pend_path, &st)?;
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            s.save_node_renewal_state(
                st.renewal_id,
                st.requested_epoch,
                NodeRenewalStage::CredentialsInstalled,
                Some(new_cert_sha),
                now,
            )?;
        }

        // Step 3: Gate issuer commit on live TLS reload succeeding.
        #[cfg(feature = "zenoh")]
        if let Some(mgr) = zenoh_mgr
            && renewal_stage_rank(st.stage)
                < renewal_stage_rank(NodeRenewalStage::TransportReloaded)
        {
            sync_live_reload_if_needed(
                mgr,
                pdir,
                runtime,
                swappable,
                readiness,
                bootstrap_peers,
                clock,
                true,
            )
            .await?;
            st.stage = NodeRenewalStage::TransportReloaded;
            save_pending_renewal_state(&pend_path, &st)?;
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            s.save_node_renewal_state(
                st.renewal_id,
                st.requested_epoch,
                NodeRenewalStage::TransportReloaded,
                Some(new_cert_sha),
                now,
            )?;
        }

        // Step 4: Now that new credentials are installed and active, re-check issuer authority
        // and readiness after the reload await, then commit issuer renewal idempotently.
        let iss_ev_val = un_agent_link_protocol::cbor::decode(&iss_ev_cbor, 4_096)?;
        let iss_ev = IssuanceEventV2::from_cbor_value(iss_ev_val)?;
        {
            let commit_now = clock();
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            let active_now =
                compute_active_known_peers_with_store(&s, &local_node, pdir, bootstrap_peers);
            let cur_ep = s.issuer_epochs().current_active()?.map(|e| e.issuer_epoch);
            let still_ready = readiness
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_ready(&s, &active_now, commit_now);
            if !s.can_issue() || cur_ep != Some(iss_ev.issuer_epoch) || !still_ready {
                return Ok(false);
            }
            let _ = s.record_issuer_renewal(
                &local_node,
                old_serial,
                old_not_after,
                st.renewal_id,
                iss_ev,
                new_cert_sha,
                st.new_ed.public_bytes(),
                st.new_x.public_bytes(),
                &resp_cbor,
                st.issued_at,
            )?;
            let _ = s.record_issuer_renewal_commit(
                &local_node,
                st.renewal_id,
                new_cert_sha,
                commit_now,
            )?;
            s.set_applied_cert_epoch(st.requested_epoch.max(applied_epoch))?;
            s.clear_node_renewal_state()?;
        }
        if let Err(e) = fs::remove_file(&pend_path)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(V2DaemonError::Io(e));
        }
        publish_and_discover_once(
            runtime,
            swappable.as_ref(),
            rpc_timeout,
            clock(),
            &pdir.known_peers_path(),
        )
        .await;
        return Ok(true);
    }

    // Case B: Member node renews over `CaRenew` / `CaRenewCommit` with persisted stage resumption
    // and automatic rollback to predecessor credentials if uncommitted renewal expires or is revoked.
    let admin_node_opt = existing_pending
        .as_ref()
        .and_then(|p| p.admin_node.clone())
        .or_else(|| active_issuer_node.filter(|n| n != &local_node))
        .or_else(|| bootstrap_peers.iter().find(|n| *n != &local_node).cloned())
        .or_else(|| {
            load_known_peers(&pdir.known_peers_path())
                .into_iter()
                .find(|n| n != &local_node)
        });
    let Some(admin_node) = admin_node_opt else {
        return Ok(false);
    };

    let mut st = if let Some(p) = existing_pending {
        p
    } else {
        let rid = random_bytes::<16>()?;
        let ed = Ed25519Keypair::generate()?;
        let x = X25519Secret::generate()?;
        let ep = latest_epoch.max(applied_epoch);
        let (prev_cert_der, prev_ed, prev_x) = {
            let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
            (
                id.leaf_cert_der.clone(),
                clone_ed25519(&id.ed25519_key),
                clone_x25519(&id.active_x25519),
            )
        };
        let created = PendingRenewalState {
            renewal_id: rid,
            requested_epoch: ep,
            stage: NodeRenewalStage::Prepared,
            is_self_renewal: false,
            issued_at: now,
            new_ed: ed,
            new_x: x,
            new_cert_der: None,
            new_cert_sha256: None,
            resp_cert_epoch: None,
            resp_issuer_epoch_cbor: None,
            resp_cert_epoch_cbor: None,
            admin_node: Some(admin_node.clone()),
            prev_cert_der: Some(prev_cert_der),
            prev_ed: Some(prev_ed),
            prev_x: Some(prev_x),
            self_issuance_event_cbor: None,
            self_resp_cbor: None,
            old_cert_serial: Some(old_leaf.serial),
            old_cert_not_after: Some(old_leaf.not_after),
        };
        save_pending_renewal_state(&pend_path, &created)?;
        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        s.save_node_renewal_state(rid, ep, NodeRenewalStage::Prepared, None, now)?;
        created
    };

    // Stage 0: Prepared -> ResponseVerified (only send CaRenew when no verified response exists yet).
    if st.stage == NodeRenewalStage::Prepared {
        let renew_req = RenewRequestV2::sign(
            cluster_id,
            &local_node,
            st.renewal_id,
            &st.new_ed,
            st.new_x.public_bytes(),
            st.requested_epoch,
        )?;
        let sealed_req = {
            let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
            seal_envelope(SealEnvelopeParams {
                cluster_id,
                sender_node: &id.local_node,
                sender_cert_der: &id.leaf_cert_der,
                sender_key: &id.ed25519_key,
                target: EnvelopeTarget::UnencryptedNode(&admin_node),
                allow_artifact_compression: false,
                issued_at: now,
                ttl_secs: Purpose::CaRenew.default_ttl_secs(),
                nonce: None,
                payload: &PayloadV2::CaRenew(renew_req.clone()),
            })?
        };
        let Some(sent_req_ctx) = sealed_req.request_context.clone() else {
            return Err(V2DaemonError::InvalidConfig(
                "missing request context for CaRenew".to_owned(),
            ));
        };
        let req_key = KeyExprV2::ca_renew(cluster_id, admin_node.clone());
        let ack_bytes = match swappable
            .get_unicast(req_key, sealed_req.encoded, rpc_timeout)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                // zenoh-transport §2.2: rediscover active issuer epoch on timeout / no responder.
                publish_and_discover_once(
                    runtime,
                    swappable.as_ref(),
                    rpc_timeout,
                    clock(),
                    &pdir.known_peers_path(),
                )
                .await;
                let outcome = sync_with_known_peers_once(
                    runtime,
                    swappable.as_ref(),
                    rpc_timeout,
                    clock,
                    &pdir.known_peers_path(),
                    bootstrap_peers,
                    false,
                )
                .await;
                apply_sync_pass_outcome(
                    pdir,
                    runtime,
                    readiness,
                    bootstrap_peers,
                    diagnostic_warnings,
                    &outcome,
                    clock(),
                );
                let newer_admin = {
                    let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    s.issuer_epochs()
                        .current_active()
                        .ok()
                        .flatten()
                        .map(|ie| ie.active_issuer_node.clone())
                        .filter(|n| n != &local_node)
                };
                if let Some(next_admin) = newer_admin
                    && next_admin != admin_node
                {
                    st.admin_node = Some(next_admin);
                    if let Err(save_err) = save_pending_renewal_state(&pend_path, &st) {
                        push_diagnostic_warning(
                            diagnostic_warnings,
                            format!("save_pending_renewal_state(admin_update): {save_err}"),
                        );
                    }
                }
                #[cfg(feature = "zenoh")]
                {
                    return Err(V2DaemonError::Transport(e));
                }
                #[cfg(not(feature = "zenoh"))]
                {
                    return Err(V2DaemonError::InvalidConfig(e.to_string()));
                }
            }
        };
        let revocations_snap = {
            let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            s.revocations().clone()
        };
        let rev = verify_ack(
            &ack_bytes,
            &sent_req_ctx,
            &ca_cert_der,
            &revocations_snap,
            clock(),
        )?;
        if rev.status == AckStatus::Rejected && rev.subcode == AckSubcode::NotActiveIssuer {
            if let Ok(val) = un_agent_link_protocol::cbor::decode(&rev.detail_cbor, 4_096)
                && let Ok(newer_epoch) = IssuerEpochV2::from_cbor_value(val)
            {
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = s.insert_issuer_epoch(newer_epoch)
                    && matches!(
                        e,
                        V2StoreError::Database(_) | V2StoreError::Floor(_) | V2StoreError::Io(_)
                    )
                {
                    return Err(V2DaemonError::Store(e));
                }
            }
            let next_admin = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                s.issuer_epochs()
                    .current_active()
                    .ok()
                    .flatten()
                    .map(|ie| ie.active_issuer_node.clone())
                    .filter(|n| n != &local_node)
            };
            let resolved_admin = match next_admin {
                Some(n) if n != admin_node => Some(n),
                _ => {
                    rediscover_active_issuer_node(
                        pdir,
                        runtime,
                        swappable,
                        readiness,
                        diagnostic_warnings,
                        bootstrap_peers,
                        rpc_timeout,
                        clock,
                        &local_node,
                    )
                    .await
                }
            };
            if let Some(next) = resolved_admin
                && next != admin_node
            {
                st.admin_node = Some(next);
                save_pending_renewal_state(&pend_path, &st)?;
            }
            return Ok(false);
        }
        let ack = rev;
        if ack.status == AckStatus::Rejected && ack.subcode == AckSubcode::RequestClosed {
            {
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                s.clear_node_renewal_state()?;
            }
            if let Err(e) = fs::remove_file(&pend_path)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(V2DaemonError::Io(e));
            }
            return Ok(false);
        }
        if !matches!(ack.status, AckStatus::Ok | AckStatus::Duplicate) {
            push_diagnostic_warning(
                diagnostic_warnings,
                format!(
                    "ca_renew_deferred: admin={admin_node} status={:?} subcode={:?}",
                    ack.status, ack.subcode
                ),
            );
            return Ok(false);
        }
        let renew_resp = RenewResponseV2::decode(&ack.detail_cbor)?;
        let now_resp = clock();
        let new_leaf = renew_resp.verify_for_request(
            &renew_req,
            &old_leaf,
            &ca_cert_der,
            cluster_id,
            now_resp,
        )?;
        let new_cert_der = renew_resp.new_cert_der.clone();
        let new_cert_sha = sha256(&new_cert_der);
        if let Some(ref rec) = db_renewal_rec
            && let Some(db_sha) = rec.new_cert_sha256
            && db_sha != new_cert_sha
        {
            return Err(V2DaemonError::InvalidConfig(
                "re-fetched renewal response cert hash mismatches persisted DB record".to_owned(),
            ));
        }
        let resp_cert_epoch = renew_resp.cert_epoch.cert_epoch;
        let resp_issuer_epoch_cbor =
            un_agent_link_protocol::cbor::encode(&renew_resp.issuer_epoch.to_cbor_value())?;
        let resp_cert_epoch_cbor =
            un_agent_link_protocol::cbor::encode(&renew_resp.cert_epoch.to_cbor_value())?;
        // Persist pending file with new_cert_der and signed epochs BEFORE advancing DB.
        st.stage = NodeRenewalStage::ResponseVerified;
        st.issued_at = now_resp;
        st.new_cert_der = Some(new_cert_der);
        st.new_cert_sha256 = Some(new_cert_sha);
        st.resp_cert_epoch = Some(resp_cert_epoch);
        st.resp_issuer_epoch_cbor = Some(resp_issuer_epoch_cbor);
        st.resp_cert_epoch_cbor = Some(resp_cert_epoch_cbor);
        st.admin_node = Some(admin_node.clone());
        save_pending_renewal_state(&pend_path, &st)?;
        {
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            s.insert_issuer_epoch(renew_resp.issuer_epoch)?;
            s.insert_cert_epoch(renew_resp.cert_epoch)?;
            s.issuances_mut().observe_leaf(&new_leaf);
            s.save_node_renewal_state(
                st.renewal_id,
                st.requested_epoch,
                NodeRenewalStage::ResponseVerified,
                Some(new_cert_sha),
                now_resp,
            )?;
        }
        db_has_commit_pending = false;
    }

    let new_cert_der = st.new_cert_der.clone().ok_or_else(|| {
        V2DaemonError::InvalidConfig("missing new_cert_der in pending renewal".to_owned())
    })?;
    let new_cert_sha = st.new_cert_sha256.unwrap_or_else(|| sha256(&new_cert_der));
    let resp_cert_epoch = st.resp_cert_epoch.unwrap_or(st.requested_epoch);
    let check_now = clock();
    let (new_leaf_info, new_leaf_currently_valid) = verify_leaf_cert_allowing_expired(
        &ca_cert_der,
        &new_cert_der,
        &local_node,
        check_now,
        st.issued_at,
    )?;

    let new_cert_revoked = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        s.revocations().is_revoked(
            &local_node,
            &pubkey_sha256(&st.new_ed.public_bytes()),
            new_leaf_info.serial,
        )
    };

    // Roll back immediately only when S2 is confirmed revoked, or when an uncommitted renewal
    // expired BEFORE entering CommitPending. Once CommitPending is persisted, resend commit first
    // so a lost ACK across a 1h outage never discards a committed S2 or restores a revoked S1.
    if new_cert_revoked
        || (st.stage != NodeRenewalStage::CommitPending
            && (!new_leaf_currently_valid
                || check_now >= st.issued_at.saturating_add(UNCOMMITTED_RENEWAL_TTL_SECS)))
    {
        rollback_pending_renewal_to_predecessor(
            pdir,
            runtime,
            swappable,
            #[cfg(feature = "zenoh")]
            zenoh_mgr,
            readiness,
            bootstrap_peers,
            clock,
            &st,
        )
        .await?;
        return Ok(false);
    }

    // Idempotently replay any signed epochs / DB ResponseVerified advance persisted in the
    // pending file if a previous crash occurred between file write and DB commit.
    if st.resp_issuer_epoch_cbor.is_some() != st.resp_cert_epoch_cbor.is_some() {
        return Err(V2DaemonError::InvalidConfig(
            "pending renewal is missing one of signed issuer/cert epochs".to_owned(),
        ));
    }
    let db_needs_response_verified = db_stage_initial.is_none_or(|ds| {
        renewal_stage_rank(ds) < renewal_stage_rank(NodeRenewalStage::ResponseVerified)
    });
    if db_needs_response_verified
        && (st.resp_issuer_epoch_cbor.is_none() || st.resp_cert_epoch_cbor.is_none())
    {
        return Err(V2DaemonError::InvalidConfig(
            "pending renewal at ResponseVerified lacks signed epoch proofs required to advance DB"
                .to_owned(),
        ));
    }
    if st.resp_issuer_epoch_cbor.is_some()
        || st.resp_cert_epoch_cbor.is_some()
        || db_needs_response_verified
    {
        let decoded_ie = st
            .resp_issuer_epoch_cbor
            .as_deref()
            .map(|raw| {
                un_agent_link_protocol::cbor::decode(raw, 4_096)
                    .and_then(IssuerEpochV2::from_cbor_value)
            })
            .transpose()?;
        let decoded_ce = st
            .resp_cert_epoch_cbor
            .as_deref()
            .map(|raw| {
                un_agent_link_protocol::cbor::decode(raw, 4_096)
                    .and_then(CertEpochV2::from_cbor_value)
            })
            .transpose()?;
        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ie) = decoded_ie {
            s.insert_issuer_epoch(ie)?;
        }
        if let Some(ce) = decoded_ce {
            s.insert_cert_epoch(ce)?;
        }
        s.issuances_mut().observe_leaf(&new_leaf_info);
        if db_needs_response_verified {
            s.save_node_renewal_state(
                st.renewal_id,
                st.requested_epoch,
                NodeRenewalStage::ResponseVerified,
                Some(new_cert_sha),
                check_now,
            )?;
        }
    }

    // Stage 1 -> 2: Atomically install new credentials (preserving predecessor inside pending file).
    let active_sha = sha256(
        &runtime
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .leaf_cert_der,
    );
    let mut credentials_reinstalled = false;
    if renewal_stage_rank(st.stage) < renewal_stage_rank(NodeRenewalStage::CredentialsInstalled)
        || active_sha != new_cert_sha
    {
        verify_leaf_cert(&ca_cert_der, &new_cert_der, &local_node, check_now)?;
        persist_rotated_identity(
            pdir,
            runtime,
            new_cert_der.clone(),
            clone_ed25519(&st.new_ed),
            clone_x25519(&st.new_x),
            st.prev_x.as_ref().map(clone_x25519),
            check_now,
        )?;
        credentials_reinstalled = true;
        // Never regress stage if resuming an already-advanced CommitPending renewal.
        if renewal_stage_rank(st.stage) < renewal_stage_rank(NodeRenewalStage::CredentialsInstalled)
        {
            st.stage = NodeRenewalStage::CredentialsInstalled;
            save_pending_renewal_state(&pend_path, &st)?;
            file_has_commit_pending = false;
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            s.save_node_renewal_state(
                st.renewal_id,
                st.requested_epoch,
                NodeRenewalStage::CredentialsInstalled,
                Some(new_cert_sha),
                check_now,
            )?;
            db_has_commit_pending = false;
        }
    }

    // Stage 2 -> 3 -> 4: Live TLS reload gates CaRenewCommit. On DualSessionSwap (ephemeral
    // listeners), execute CaRenewCommit over the replacement session's OutboundClient BEFORE
    // closing the old TLS session (zenoh-transport §3.4).
    #[cfg_attr(not(feature = "zenoh"), allow(unused_mut))]
    let mut pre_sent_commit: Option<(
        un_agent_link_protocol::envelope::SentRequestContext,
        Result<Vec<u8>, V2DaemonError>,
    )> = None;
    #[cfg(not(feature = "zenoh"))]
    let _ = credentials_reinstalled;
    #[cfg(feature = "zenoh")]
    let live_tls_mismatch = live_tls_needs_cert_reload(zenoh_mgr, new_cert_sha).await;
    #[cfg(feature = "zenoh")]
    if let Some(mgr) = zenoh_mgr
        && (renewal_stage_rank(st.stage) < renewal_stage_rank(NodeRenewalStage::CommitPending)
            || credentials_reinstalled
            || live_tls_mismatch)
    {
        let commit_slot = Arc::new(Mutex::new(None));
        let commit_slot_hook = commit_slot.clone();
        let persisted_both = Arc::new(AtomicBool::new(false));
        let persisted_both_hook = persisted_both.clone();
        let rt_hook = runtime.clone();
        let pend_hook = pend_path.clone();
        let admin_hook = admin_node.clone();
        let clk_hook = clock.clone();
        let rid_hook = st.renewal_id;
        let req_ep_hook = st.requested_epoch;
        let st_stage_hook = Arc::new(Mutex::new(st));
        let st_stage_mut = st_stage_hook.clone();
        sync_live_reload_with_commit_hook(
            mgr,
            pdir,
            runtime,
            swappable,
            readiness,
            bootstrap_peers,
            clock,
            true,
            move |new_outbound| async move {
                // Persist CommitPending durably to BOTH file and DB BEFORE sending CaRenewCommit.
                let cp_now = clk_hook();
                {
                    let mut guard = st_stage_mut.lock().unwrap_or_else(|e| e.into_inner());
                    let prev_stage = guard.stage;
                    guard.stage = NodeRenewalStage::CommitPending;
                    if let Err(e) = save_pending_renewal_state(&pend_hook, &guard) {
                        guard.stage = prev_stage;
                        return Err(un_agent_link_zenoh::TransportError::Backend(format!(
                            "failed to persist CommitPending file before commit send: {e}"
                        )));
                    }
                    let db_res = {
                        let mut s = rt_hook.store.lock().unwrap_or_else(|e| e.into_inner());
                        s.save_node_renewal_state(
                            rid_hook,
                            req_ep_hook,
                            NodeRenewalStage::CommitPending,
                            Some(new_cert_sha),
                            cp_now,
                        )
                    };
                    if let Err(e) = db_res {
                        guard.stage = prev_stage;
                        let _ = save_pending_renewal_state(&pend_hook, &guard);
                        return Err(un_agent_link_zenoh::TransportError::Backend(format!(
                            "failed to persist CommitPending DB state before commit send: {e}"
                        )));
                    }
                    persisted_both_hook.store(true, Ordering::Release);
                }
                if let Ok((ctx, res)) = send_renew_commit_over_transport(
                    &rt_hook,
                    &new_outbound,
                    cluster_id,
                    &admin_hook,
                    rid_hook,
                    new_cert_sha,
                    rpc_timeout,
                    &clk_hook,
                )
                .await
                {
                    *commit_slot_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some((ctx, res));
                }
                Ok(())
            },
        )
        .await?;
        st = Arc::try_unwrap(st_stage_hook)
            .map_err(|_| {
                V2DaemonError::InvalidConfig("pending renewal state still borrowed".to_owned())
            })?
            .into_inner()
            .unwrap_or_else(|e| e.into_inner());
        if persisted_both.load(Ordering::Acquire) {
            file_has_commit_pending = true;
            db_has_commit_pending = true;
        }
        pre_sent_commit = commit_slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    // Guarantee BOTH pending file and DB durably hold CommitPending before sending CaRenewCommit.
    if !file_has_commit_pending
        || !db_has_commit_pending
        || renewal_stage_rank(st.stage) < renewal_stage_rank(NodeRenewalStage::CommitPending)
    {
        let cp_now = clock();
        st.stage = NodeRenewalStage::CommitPending;
        save_pending_renewal_state(&pend_path, &st)?;
        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        s.save_node_renewal_state(
            st.renewal_id,
            st.requested_epoch,
            NodeRenewalStage::CommitPending,
            Some(new_cert_sha),
            cp_now,
        )?;
    }

    // Stage 4: Send CaRenewCommit signed with the newly installed leaf cert & key
    // (or consume the result already sent over the new DualSessionSwap session before old close).
    let (sent_commit_ctx, commit_res) = match pre_sent_commit {
        Some(pair) => pair,
        None => {
            send_renew_commit_over_transport(
                runtime,
                swappable.as_ref(),
                cluster_id,
                &admin_node,
                st.renewal_id,
                new_cert_sha,
                rpc_timeout,
                clock,
            )
            .await?
        }
    };
    let old_serial_for_check = st.old_cert_serial.unwrap_or(old_leaf.serial);
    let old_pk_sha = st
        .prev_ed
        .as_ref()
        .map(|k| pubkey_sha256(&k.public_bytes()))
        .unwrap_or_else(|| pubkey_sha256(&old_leaf.ed25519_pub));
    let commit_ack_bytes = match commit_res {
        Ok(b) => b,
        Err(orig_err) => {
            // Pull newer epochs and revocations without retargeting CommitPending away from the
            // issuing admin node that owns the persisted renewal record (§7.4).
            let _ = rediscover_active_issuer_node(
                pdir,
                runtime,
                swappable,
                readiness,
                diagnostic_warnings,
                bootstrap_peers,
                rpc_timeout,
                clock,
                &local_node,
            )
            .await;
            let (s1_revoked, s1_committed, s2_revoked) = {
                let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                let r1 = s
                    .revocations()
                    .is_revoked(&local_node, &old_pk_sha, old_serial_for_check);
                let c1 = s.has_signed_renewal_commit_revocation(
                    &local_node,
                    old_serial_for_check,
                    &st.renewal_id,
                    &new_cert_sha,
                );
                let r2 = s.revocations().is_revoked(
                    &local_node,
                    &pubkey_sha256(&st.new_ed.public_bytes()),
                    new_leaf_info.serial,
                );
                (r1, c1, r2)
            };
            if s1_committed && !s2_revoked {
                if !new_leaf_currently_valid {
                    return Err(V2DaemonError::InvalidConfig(
                        "committed renewal certificate is no longer currently valid".to_owned(),
                    ));
                }
                let cur_active_sha = sha256(
                    &runtime
                        .identity
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .leaf_cert_der,
                );
                if cur_active_sha != new_cert_sha {
                    persist_rotated_identity(
                        pdir,
                        runtime,
                        new_cert_der.clone(),
                        clone_ed25519(&st.new_ed),
                        clone_x25519(&st.new_x),
                        st.prev_x.as_ref().map(clone_x25519),
                        clock(),
                    )?;
                }
                {
                    let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    s.set_applied_cert_epoch(resp_cert_epoch.max(applied_epoch))?;
                    s.clear_node_renewal_state()?;
                }
                if let Err(e) = fs::remove_file(&pend_path)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    return Err(V2DaemonError::Io(e));
                }
                return Ok(true);
            }
            if s2_revoked {
                rollback_pending_renewal_to_predecessor(
                    pdir,
                    runtime,
                    swappable,
                    #[cfg(feature = "zenoh")]
                    zenoh_mgr,
                    readiness,
                    bootstrap_peers,
                    clock,
                    &st,
                )
                .await?;
                return Ok(false);
            }
            if s1_revoked {
                return Err(V2DaemonError::InvalidConfig(
                    "predecessor revoked without matching renewal commit proof; preserving pending renewal"
                        .to_owned(),
                ));
            }
            if clock() >= st.issued_at.saturating_add(UNCOMMITTED_RENEWAL_TTL_SECS)
                && let (Some(prev_cert), Some(prev_ed)) =
                    (st.prev_cert_der.as_deref(), st.prev_ed.as_ref())
            {
                probe_revocations_with_predecessor(
                    runtime,
                    swappable.as_ref(),
                    &admin_node,
                    prev_cert,
                    prev_ed,
                    rpc_timeout,
                    clock,
                )
                .await;
                let revoked_after_probe = {
                    let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                    s.revocations().is_revoked(
                        &local_node,
                        &pubkey_sha256(&st.new_ed.public_bytes()),
                        new_leaf_info.serial,
                    )
                };
                if revoked_after_probe {
                    rollback_pending_renewal_to_predecessor(
                        pdir,
                        runtime,
                        swappable,
                        #[cfg(feature = "zenoh")]
                        zenoh_mgr,
                        readiness,
                        bootstrap_peers,
                        clock,
                        &st,
                    )
                    .await?;
                    return Ok(false);
                }
            }
            return Err(orig_err);
        }
    };
    let revocations_snap2 = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        s.revocations().clone()
    };
    let commit_ack = verify_ack(
        &commit_ack_bytes,
        &sent_commit_ctx,
        &ca_cert_der,
        &revocations_snap2,
        clock(),
    )?;
    if matches!(commit_ack.status, AckStatus::Ok | AckStatus::Duplicate) {
        {
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            s.set_applied_cert_epoch(resp_cert_epoch.max(applied_epoch))?;
            s.clear_node_renewal_state()?;
        }
        if let Err(e) = fs::remove_file(&pend_path)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(V2DaemonError::Io(e));
        }
        publish_and_discover_once(
            runtime,
            swappable.as_ref(),
            rpc_timeout,
            clock(),
            &pdir.known_peers_path(),
        )
        .await;
        return Ok(true);
    }
    if commit_ack.status == AckStatus::Rejected && commit_ack.subcode == AckSubcode::NotActiveIssuer
    {
        if let Ok(val) = un_agent_link_protocol::cbor::decode(&commit_ack.detail_cbor, 4_096)
            && let Ok(newer_epoch) = IssuerEpochV2::from_cbor_value(val)
        {
            let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = s.insert_issuer_epoch(newer_epoch)
                && matches!(
                    e,
                    V2StoreError::Database(_) | V2StoreError::Floor(_) | V2StoreError::Io(_)
                )
            {
                return Err(V2DaemonError::Store(e));
            }
        }
        let _ = rediscover_active_issuer_node(
            pdir,
            runtime,
            swappable,
            readiness,
            diagnostic_warnings,
            bootstrap_peers,
            rpc_timeout,
            clock,
            &local_node,
        )
        .await;
        let (s1_revoked, s1_committed, s2_revoked) = {
            let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
            let r1 = s
                .revocations()
                .is_revoked(&local_node, &old_pk_sha, old_serial_for_check);
            let c1 = s.has_signed_renewal_commit_revocation(
                &local_node,
                old_serial_for_check,
                &st.renewal_id,
                &new_cert_sha,
            );
            let r2 = s.revocations().is_revoked(
                &local_node,
                &pubkey_sha256(&st.new_ed.public_bytes()),
                new_leaf_info.serial,
            );
            (r1, c1, r2)
        };
        if s1_committed && !s2_revoked {
            if !new_leaf_currently_valid {
                return Err(V2DaemonError::InvalidConfig(
                    "committed renewal certificate is no longer currently valid".to_owned(),
                ));
            }
            let cur_active_sha = sha256(
                &runtime
                    .identity
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .leaf_cert_der,
            );
            if cur_active_sha != new_cert_sha {
                persist_rotated_identity(
                    pdir,
                    runtime,
                    new_cert_der.clone(),
                    clone_ed25519(&st.new_ed),
                    clone_x25519(&st.new_x),
                    st.prev_x.as_ref().map(clone_x25519),
                    clock(),
                )?;
            }
            {
                let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                s.set_applied_cert_epoch(resp_cert_epoch.max(applied_epoch))?;
                s.clear_node_renewal_state()?;
            }
            if let Err(e) = fs::remove_file(&pend_path)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(V2DaemonError::Io(e));
            }
            return Ok(true);
        }
        if s2_revoked {
            rollback_pending_renewal_to_predecessor(
                pdir,
                runtime,
                swappable,
                #[cfg(feature = "zenoh")]
                zenoh_mgr,
                readiness,
                bootstrap_peers,
                clock,
                &st,
            )
            .await?;
            return Ok(false);
        }
        if s1_revoked {
            return Err(V2DaemonError::InvalidConfig(
                "predecessor revoked without matching renewal commit proof; preserving pending renewal"
                    .to_owned(),
            ));
        }
        return Err(V2DaemonError::InvalidConfig(
            "CaRenewCommit hit NotActiveIssuer; preserving both generations until confirmed"
                .to_owned(),
        ));
    }
    let current_issuer_still_admin = {
        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
        s.issuer_epochs()
            .current_active()
            .ok()
            .flatten()
            .is_some_and(|ie| ie.active_issuer_node == admin_node)
    };
    let should_rollback = commit_ack.status == AckStatus::Revoked
        || (commit_ack.status == AckStatus::Invalid
            && (commit_ack.subcode != AckSubcode::IdConflict || current_issuer_still_admin))
        || (commit_ack.status == AckStatus::Rejected
            && (matches!(
                commit_ack.subcode,
                AckSubcode::RequestClosed | AckSubcode::ReplayMismatch
            ) || (commit_ack.subcode == AckSubcode::IdConflict && current_issuer_still_admin)));
    if should_rollback {
        rollback_pending_renewal_to_predecessor(
            pdir,
            runtime,
            swappable,
            #[cfg(feature = "zenoh")]
            zenoh_mgr,
            readiness,
            bootstrap_peers,
            clock,
            &st,
        )
        .await?;
        return Ok(false);
    }
    Err(V2DaemonError::InvalidConfig(format!(
        "CaRenewCommit not finalized: status={:?} subcode={:?}",
        commit_ack.status, commit_ack.subcode
    )))
}

#[allow(clippy::too_many_arguments)]
fn build_admin_ipc_handler(
    pdir: V2ProfileDir,
    cfg: V2NodeConfig,
    runtime: Arc<V2DaemonRuntime>,
    swappable: Arc<SwappableOutboundTransport>,
    #[cfg(feature = "zenoh")] zenoh_mgr: Option<Arc<tokio::sync::Mutex<ZenohLiveManager>>>,
    readiness: Arc<Mutex<IssuerReadinessState>>,
    mcp_handle: Arc<Mutex<Option<McpHttpHandle>>>,
    mcp_addr: Option<SocketAddr>,
    latest_maintenance: Arc<Mutex<Option<MaintenanceReport>>>,
    outbox_db_errors: Arc<AtomicU64>,
    diagnostic_warnings: Arc<Mutex<Vec<String>>>,
    bootstrap_peers: Vec<NodeName>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> AdminIpcHandler {
    Arc::new(move |cmd: AdminIpcCommand, mut sink: AdminIpcReplySink| {
        let pdir = pdir.clone();
        let cfg = cfg.clone();
        let runtime = runtime.clone();
        let swappable = swappable.clone();
        #[cfg(feature = "zenoh")]
        let zenoh_mgr = zenoh_mgr.clone();
        let readiness = readiness.clone();
        let mcp_handle = mcp_handle.clone();
        let latest_maintenance = latest_maintenance.clone();
        let outbox_db_errors = outbox_db_errors.clone();
        let diagnostic_warnings = diagnostic_warnings.clone();
        let bootstrap_peers = bootstrap_peers.clone();
        let clock = clock.clone();
        Box::pin(async move {
            #[cfg(not(feature = "zenoh"))]
            let _ = &swappable;
            let now = clock();
            match cmd {
                AdminIpcCommand::Doctor => {
                    let rep = build_live_doctor_report(
                        &runtime,
                        #[cfg(feature = "zenoh")]
                        zenoh_mgr.as_ref(),
                        mcp_addr,
                        &latest_maintenance,
                        &outbox_db_errors,
                        &diagnostic_warnings,
                    );
                    let val = serde_json::to_value(rep).unwrap_or(Value::Null);
                    let _ = sink.send(&AdminIpcResponse::ok(val)).await;
                }
                AdminIpcCommand::Revoke {
                    target_node,
                    scope,
                    reason,
                    cert_serial_hex,
                    pubkey_sha256_hex,
                } => {
                    let target = match NodeName::parse(&target_node) {
                        Ok(n) => n,
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("invalid_node", e.to_string()))
                                .await;
                            return;
                        }
                    };
                    let cert_serial_override = match cert_serial_hex {
                        Some(h) => match decode_hex_fixed::<16>(&h).and_then(|b| {
                            CertSerial::from_bytes(b).map_err(V2DaemonError::Protocol)
                        }) {
                            Ok(s) => Some(s),
                            Err(e) => {
                                let _ = sink
                                    .send(&AdminIpcResponse::err("invalid_serial", e.to_string()))
                                    .await;
                                return;
                            }
                        },
                        None => None,
                    };
                    let pubkey_sha256_override = match pubkey_sha256_hex {
                        Some(h) => match decode_hex_fixed::<32>(&h) {
                            Ok(b) => Some(b),
                            Err(e) => {
                                let _ = sink
                                    .send(&AdminIpcResponse::err(
                                        "invalid_pubkey_hash",
                                        e.to_string(),
                                    ))
                                    .await;
                                return;
                            }
                        },
                        None => None,
                    };
                    let scope_val = RevocationScope::from(scope);
                    let ca_seed = {
                        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                        id.ca_key.as_ref().map(|k| *k.seed_bytes())
                    };
                    let Some(seed) = ca_seed else {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "revoke_failed",
                                "CA private key is required to sign revocations",
                            ))
                            .await;
                        return;
                    };
                    let (cluster_id, local_node) = {
                        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                        (id.cluster_id, id.local_node.clone())
                    };
                    let ca_key = Ed25519Keypair::from_seed(seed);
                    // protocol §6.3: any CA-capable admin (including standby) may sign emergency revocations.
                    let res = {
                        let mut store = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        sign_and_insert_revocation(
                            &mut store,
                            &ca_key,
                            cluster_id,
                            local_node,
                            target,
                            scope_val,
                            reason,
                            cert_serial_override,
                            pubkey_sha256_override,
                            now,
                        )
                    };
                    match res {
                        Ok(mut val) => {
                            #[cfg(feature = "zenoh")]
                            if let Some(ref mgr) = zenoh_mgr {
                                let r = sync_live_reload_if_needed(
                                    mgr,
                                    &pdir,
                                    &runtime,
                                    &swappable,
                                    &readiness,
                                    &bootstrap_peers,
                                    &clock,
                                    false,
                                )
                                .await;
                                if let Err(ref e) = r {
                                    push_diagnostic_warning(
                                        &diagnostic_warnings,
                                        format!("acl_reload_failed: {e}"),
                                    );
                                }
                                attach_acl_reload_status(&mut val, r);
                            } else {
                                attach_acl_reload_status(&mut val, Ok(true));
                            }
                            #[cfg(not(feature = "zenoh"))]
                            attach_acl_reload_status(&mut val, Ok(true));
                            let _ = sink.send(&AdminIpcResponse::ok(val)).await;
                        }
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("revoke_failed", e.to_string()))
                                .await;
                        }
                    }
                }
                AdminIpcCommand::TokenIssue {
                    profile,
                    agent,
                    port,
                } => {
                    let bound = port.unwrap_or(cfg.mcp_http_port);
                    let res = {
                        let guard = mcp_handle.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.as_ref() {
                            Some(h) => h
                                .issue_token(&profile, &agent, bound)
                                .map_err(|e| ("issue_failed".to_owned(), e.to_string())),
                            None => Err((
                                "mcp_disabled".to_owned(),
                                "MCP HTTP server is disabled on this daemon".to_owned(),
                            )),
                        }
                    };
                    match res {
                        Ok((rec, raw_tok)) => {
                            let _ = sink
                                .send(&AdminIpcResponse::ok(json!({
                                    "token_id": rec.token_id,
                                    "token_family_id": rec.token_family_id,
                                    "profile": rec.profile,
                                    "agent": rec.agent,
                                    "bound_port": rec.bound_port,
                                    "status": "active",
                                    "token": raw_tok.as_str(),
                                })))
                                .await;
                        }
                        Err((c, m)) => {
                            let _ = sink.send(&AdminIpcResponse::err(c, m)).await;
                        }
                    }
                }
                AdminIpcCommand::TokenRotate {
                    profile,
                    agent,
                    port,
                    grace_secs,
                } => {
                    let bound = port.unwrap_or(cfg.mcp_http_port);
                    let res = {
                        let guard = mcp_handle.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.as_ref() {
                            Some(h) => h
                                .prepare_rotation(&profile, &agent, bound, grace_secs)
                                .and_then(|(auth, raw_tok)| {
                                    h.activate_dual_accepted(&profile, &agent)?;
                                    Ok((auth, raw_tok))
                                })
                                .map_err(|e| ("rotate_failed".to_owned(), e.to_string())),
                            None => Err((
                                "mcp_disabled".to_owned(),
                                "MCP HTTP server is disabled on this daemon".to_owned(),
                            )),
                        }
                    };
                    match res {
                        Ok((auth, new_tok)) => {
                            let _ = sink
                                .send(&AdminIpcResponse::ok(json!({
                                    "token_id": auth.token_id,
                                    "token_family_id": auth.token_family_id,
                                    "profile": auth.profile,
                                    "agent": auth.agent,
                                    "bound_port": auth.bound_port,
                                    "phase": "dual_accepted",
                                    "token": new_tok.as_str(),
                                })))
                                .await;
                        }
                        Err((c, m)) => {
                            let _ = sink.send(&AdminIpcResponse::err(c, m)).await;
                        }
                    }
                }
                AdminIpcCommand::TokenRevoke {
                    token_id,
                    profile,
                    agent,
                } => {
                    let res = {
                        let guard = mcp_handle.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.as_ref() {
                            Some(h) => {
                                if let Some(tid) = token_id.as_deref() {
                                    h.emergency_revoke_token(tid)
                                        .map_err(|e| ("revoke_failed".to_owned(), e.to_string()))
                                } else if let Some(ag) = agent.as_deref() {
                                    h.emergency_revoke_agent(&profile, ag)
                                        .map_err(|e| ("revoke_failed".to_owned(), e.to_string()))
                                } else {
                                    Err((
                                        "missing_target".to_owned(),
                                        "specify --token-id or --agent".to_owned(),
                                    ))
                                }
                            }
                            None => Err((
                                "mcp_disabled".to_owned(),
                                "MCP HTTP server is disabled on this daemon".to_owned(),
                            )),
                        }
                    };
                    match res {
                        Ok(revoked) => {
                            let _ = sink
                                .send(&AdminIpcResponse::ok(
                                    json!({ "revoked_token_ids": revoked }),
                                ))
                                .await;
                        }
                        Err((c, m)) => {
                            let _ = sink.send(&AdminIpcResponse::err(c, m)).await;
                        }
                    }
                }
                AdminIpcCommand::TokenList => {
                    let res = {
                        let guard = mcp_handle.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.as_ref() {
                            Some(h) => Ok(h.list_tokens()),
                            None => Err((
                                "mcp_disabled".to_owned(),
                                "MCP HTTP server is disabled on this daemon".to_owned(),
                            )),
                        }
                    };
                    match res {
                        Ok(recs) => {
                            let list: Vec<Value> = recs
                                .into_iter()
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
                            let _ = sink
                                .send(&AdminIpcResponse::ok(json!({ "tokens": list })))
                                .await;
                        }
                        Err((c, m)) => {
                            let _ = sink.send(&AdminIpcResponse::err(c, m)).await;
                        }
                    }
                }
                AdminIpcCommand::CaPromote => {
                    let ca_seed = {
                        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                        id.ca_key.as_ref().map(|k| *k.seed_bytes())
                    };
                    let Some(seed) = ca_seed else {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "ca_promote_failed",
                                "CA private key is required to promote active issuer",
                            ))
                            .await;
                        return;
                    };
                    let (cluster_id, local_node) = {
                        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                        (id.cluster_id, id.local_node.clone())
                    };
                    let ca_key = Ed25519Keypair::from_seed(seed);
                    let res = (|| -> Result<Value, V2DaemonError> {
                        let mut store = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        if store.trust_state() != DaemonTrustState::Healthy {
                            return Err(V2DaemonError::InvalidConfig(
                                "cannot promote issuer before completing full state_sync to healthy state"
                                    .to_owned(),
                            ));
                        }
                        let next_epoch = store.issuer_epochs().next_promote_epoch()?;
                        let epoch = IssuerEpochV2::sign(
                            &ca_key,
                            cluster_id,
                            next_epoch,
                            local_node.clone(),
                            now,
                        )?;
                        store.promote_active_issuer(epoch)?;
                        readiness
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .on_local_promote(next_epoch);
                        Ok(json!({
                            "active_issuer_node": local_node.as_str(),
                            "issuer_epoch": next_epoch,
                            "can_issue": store.can_issue(),
                        }))
                    })();
                    match res {
                        Ok(mut val) => {
                            #[cfg(feature = "zenoh")]
                            if let Some(ref mgr) = zenoh_mgr {
                                let r = sync_live_reload_if_needed(
                                    mgr,
                                    &pdir,
                                    &runtime,
                                    &swappable,
                                    &readiness,
                                    &bootstrap_peers,
                                    &clock,
                                    false,
                                )
                                .await;
                                if let Err(ref e) = r {
                                    push_diagnostic_warning(
                                        &diagnostic_warnings,
                                        format!("acl_reload_failed: {e}"),
                                    );
                                }
                                attach_acl_reload_status(&mut val, r);
                            } else {
                                attach_acl_reload_status(&mut val, Ok(true));
                            }
                            #[cfg(not(feature = "zenoh"))]
                            attach_acl_reload_status(&mut val, Ok(true));
                            let _ = sink.send(&AdminIpcResponse::ok(val)).await;
                        }
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("ca_promote_failed", e.to_string()))
                                .await;
                        }
                    }
                }
                AdminIpcCommand::CaExport {
                    out_file,
                    passphrase,
                    iterations,
                } => {
                    let pass = Zeroizing::new(passphrase);
                    let (ca_seed, cluster_id) = {
                        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                        (id.ca_key.as_ref().map(|k| *k.seed_bytes()), id.cluster_id)
                    };
                    let Some(seed) = ca_seed else {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "ca_export_failed",
                                "CA private key is required to export a backup",
                            ))
                            .await;
                        return;
                    };
                    let ca_key = Ed25519Keypair::from_seed(seed);
                    let plain_res = {
                        let store = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        snapshot_ca_backup_plaintext(&pdir, cluster_id, &ca_key, &store)
                    };
                    let plain = match plain_res {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("ca_export_failed", e.to_string()))
                                .await;
                            return;
                        }
                    };
                    let out_path = PathBuf::from(out_file);
                    let res = tokio::task::spawn_blocking(move || {
                        seal_and_write_ca_backup(&plain, &out_path, &pass, iterations)
                    })
                    .await
                    .unwrap_or_else(|e| {
                        Err(V2DaemonError::InvalidConfig(format!(
                            "ca export worker failed: {e}"
                        )))
                    });
                    match res {
                        Ok(val) => {
                            let _ = sink.send(&AdminIpcResponse::ok(val)).await;
                        }
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("ca_export_failed", e.to_string()))
                                .await;
                        }
                    }
                }
                AdminIpcCommand::RecoverOverride => {
                    let res = {
                        let mut store = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        store.override_recovery_single_peer(now).map(|c| {
                            json!({
                                "completion": format!("{c:?}"),
                                "trust_state": format!("{:?}", store.trust_state()).to_lowercase(),
                            })
                        })
                    };
                    match res {
                        Ok(mut val) => {
                            push_diagnostic_warning(
                                &diagnostic_warnings,
                                "single_peer_recovery_override_used".to_owned(),
                            );
                            #[cfg(feature = "zenoh")]
                            if let Some(ref mgr) = zenoh_mgr {
                                let r = sync_live_reload_if_needed(
                                    mgr,
                                    &pdir,
                                    &runtime,
                                    &swappable,
                                    &readiness,
                                    &bootstrap_peers,
                                    &clock,
                                    false,
                                )
                                .await;
                                if let Err(ref e) = r {
                                    push_diagnostic_warning(
                                        &diagnostic_warnings,
                                        format!("acl_reload_failed: {e}"),
                                    );
                                }
                                attach_acl_reload_status(&mut val, r);
                            } else {
                                attach_acl_reload_status(&mut val, Ok(true));
                            }
                            #[cfg(not(feature = "zenoh"))]
                            attach_acl_reload_status(&mut val, Ok(true));
                            let _ = sink.send(&AdminIpcResponse::ok(val)).await;
                        }
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("recover_failed", e.to_string()))
                                .await;
                        }
                    }
                }
                AdminIpcCommand::RecoverAck => {
                    let res = {
                        let mut store = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        let had_unacked = store.floorless_recovery_warning().is_some();
                        store.acknowledge_recovery_audit().map(|()| {
                            json!({
                                "acknowledged": true,
                                "was_unacknowledged": had_unacked,
                                "trust_state": format!("{:?}", store.trust_state()).to_lowercase(),
                            })
                        })
                    };
                    match res {
                        Ok(val) => {
                            let _ = sink.send(&AdminIpcResponse::ok(val)).await;
                        }
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("recover_ack_failed", e.to_string()))
                                .await;
                        }
                    }
                }
                AdminIpcCommand::InviteRun {
                    bind_addr,
                    minutes,
                    uses,
                } => {
                    if minutes == 0 || minutes > MAX_INVITE_MINUTES {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "invalid_minutes",
                                format!("--minutes must be in 1..={MAX_INVITE_MINUTES}"),
                            ))
                            .await;
                        return;
                    }
                    let (ca_seed, ca_der, ca_pem) = {
                        let id = runtime.identity.read().unwrap_or_else(|e| e.into_inner());
                        (
                            id.ca_key.as_ref().map(|k| *k.seed_bytes()),
                            id.ca_cert_der.clone(),
                            encode_pem("CERTIFICATE", &id.ca_cert_der).into_bytes(),
                        )
                    };
                    let Some(seed) = ca_seed else {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "invite_failed",
                                "CA private key is required to create invites",
                            ))
                            .await;
                        return;
                    };
                    let active_peers =
                        compute_active_known_peers(&pdir, &runtime, &bootstrap_peers);
                    let (can_issue, issuer_ready) = {
                        let s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        let can = s.can_issue();
                        let ready = readiness
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_ready(&s, &active_peers, now);
                        (can, ready)
                    };
                    if !can_issue {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "not_active_issuer",
                                "node is not active issuer",
                            ))
                            .await;
                        return;
                    }
                    if !issuer_ready {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "not_ready",
                                "active issuer must complete peer epoch sync before inviting",
                            ))
                            .await;
                        return;
                    }
                    let invite_id = match random_bytes::<16>() {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("rng_failed", e.to_string()))
                                .await;
                            return;
                        }
                    };
                    let raw_num = match random_bytes::<4>() {
                        Ok(b) => u32::from_be_bytes(b) % 1_000_000,
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("rng_failed", e.to_string()))
                                .await;
                            return;
                        }
                    };
                    let code = match normalize_invite_code(&format!("{raw_num:06}")) {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("code_failed", e.to_string()))
                                .await;
                            return;
                        }
                    };
                    let max_uses = uses.max(1);
                    let expires_at = now.saturating_add(minutes.max(1).saturating_mul(60));
                    let create_res = {
                        let mut s = runtime.store.lock().unwrap_or_else(|e| e.into_inner());
                        s.create_invite(invite_id, &code, expires_at, u64::from(max_uses), now)
                    };
                    if let Err(e) = create_res {
                        let _ = sink
                            .send(&AdminIpcResponse::err("store_error", e.to_string()))
                            .await;
                        return;
                    }
                    let listener = match TcpListener::bind(&bind_addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("bind_failed", e.to_string()))
                                .await;
                            return;
                        }
                    };
                    let addr = match listener.local_addr() {
                        Ok(a) => a,
                        Err(e) => {
                            let _ = sink
                                .send(&AdminIpcResponse::err("bind_failed", e.to_string()))
                                .await;
                            return;
                        }
                    };
                    let ca_key = Ed25519Keypair::from_seed(seed);
                    let ca_pin_hex = to_lower_hex(&pubkey_sha256(&ca_key.public_bytes()));
                    let invite_uri =
                        format!("ual2://join?host={addr}&code={code}&ca_pin={ca_pin_hex}");
                    let _ = sink
                        .send(&AdminIpcResponse::event(
                            "listening",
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
                        ))
                        .await;
                    let limiter = Arc::new(Mutex::new(InviteAttemptLimiter::new(invite_id, 5)));
                    let ca_der_arc = Arc::new(ca_der);
                    let ca_pem_arc = Arc::new(ca_pem);
                    let desc_arc = Arc::new(cfg.description);
                    enum InviteChildOutcome {
                        Joined(NodeName),
                        AclReloadFailed { node: NodeName, error: String },
                        Failed,
                    }
                    let conn_sem = Arc::new(tokio::sync::Semaphore::new(8));
                    let mut join_set: tokio::task::JoinSet<InviteChildOutcome> =
                        tokio::task::JoinSet::new();
                    let mut accepted: Vec<String> = Vec::new();
                    let mut acl_reload_failures: BTreeMap<String, String> = BTreeMap::new();
                    let in_flight_reloads: Arc<Mutex<BTreeSet<String>>> =
                        Arc::new(Mutex::new(BTreeSet::new()));
                    let Some(deadline) =
                        tokio::time::Instant::now().checked_add(Duration::from_secs(minutes * 60))
                    else {
                        let _ = sink
                            .send(&AdminIpcResponse::err(
                                "invalid_minutes",
                                "invite deadline overflow".to_owned(),
                            ))
                            .await;
                        return;
                    };
                    let mut client_disconnected = false;
                    while accepted.len() < max_uses as usize {
                        tokio::select! {
                            _ = sink.closed() => {
                                client_disconnected = true;
                                break;
                            }
                            done = join_set.join_next(), if !join_set.is_empty() => {
                                match done {
                                    Some(Ok(InviteChildOutcome::Joined(name))) => {
                                        let name_s = name.as_str().to_owned();
                                        acl_reload_failures.remove(&name_s);
                                        if !accepted.contains(&name_s) {
                                            accepted.push(name_s);
                                        }
                                    }
                                    Some(Ok(InviteChildOutcome::AclReloadFailed { node, error })) => {
                                        let name_s = node.as_str().to_owned();
                                        acl_reload_failures.insert(name_s, error.clone());
                                        let _ = sink
                                            .send(&AdminIpcResponse::event(
                                                "acl_reload_failed",
                                                json!({
                                                    "event": "acl_reload_failed",
                                                    "node": node.as_str(),
                                                    "error": error,
                                                    "retryable": true,
                                                }),
                                            ))
                                            .await;
                                    }
                                    _ => {}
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
                                        let st_c = runtime.store.clone();
                                        let lim_c = limiter.clone();
                                        let der_c = ca_der_arc.clone();
                                        let pem_c = ca_pem_arc.clone();
                                        let desc_c = desc_arc.clone();
                                        let pdir_c = pdir.clone();
                                        let rt_c = runtime.clone();
                                        let sw_c = swappable.clone();
                                        let rd_c = readiness.clone();
                                        let bp_c = bootstrap_peers.clone();
                                        let clk_c = clock.clone();
                                        let dw_c = diagnostic_warnings.clone();
                                        let ifr_c = in_flight_reloads.clone();
                                        #[cfg(feature = "zenoh")]
                                        let mgr_c = zenoh_mgr.clone();
                                        join_set.spawn(async move {
                                            let _permit = permit;
                                            let key = Ed25519Keypair::from_seed(seed);
                                            let local_node_c = rt_c
                                                .identity
                                                .read()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .local_node
                                                .clone();
                                            let pdir_chk = pdir_c.clone();
                                            let rd_chk = rd_c.clone();
                                            let bp_chk = bp_c.clone();
                                            let invite_readiness: IssuerReadinessCheck =
                                                Arc::new(move |store, now_unix| {
                                                    let active =
                                                        compute_active_known_peers_with_store(
                                                            store,
                                                            &local_node_c,
                                                            &pdir_chk,
                                                            &bp_chk,
                                                        );
                                                    rd_chk
                                                        .lock()
                                                        .unwrap_or_else(|e| e.into_inner())
                                                        .is_ready(store, &active, now_unix)
                                                });
                                            let reload_err_slot: Arc<Mutex<Option<(NodeName, String)>>> =
                                                Arc::new(Mutex::new(None));
                                            let reload_err_hook = reload_err_slot.clone();
                                            let res = run_invite_issuer_tcp_with_hook(
                                                &mut sock,
                                                st_c,
                                                lim_c,
                                                InviteIssuerParams {
                                                    invite_id,
                                                    ca_cert_der: &der_c,
                                                    ca_pem: &pem_c,
                                                    ca_key: &key,
                                                    cluster_description: &desc_c,
                                                    readiness_check: invite_readiness,
                                                    clock: clk_c.clone(),
                                                },
                                                |joined| {
                                                    let joined_name = joined.clone();
                                                    async move {
                                                    #[cfg(feature = "zenoh")]
                                                    if let Some(ref mgr) = mgr_c {
                                                        ifr_c
                                                            .lock()
                                                            .unwrap_or_else(|e| e.into_inner())
                                                            .insert(joined_name.as_str().to_owned());
                                                        let reload_res = run_live_reload_detached(
                                                            mgr.clone(),
                                                            pdir_c,
                                                            rt_c,
                                                            sw_c,
                                                            rd_c,
                                                            bp_c,
                                                            clk_c,
                                                            false,
                                                        )
                                                        .await;
                                                        ifr_c
                                                            .lock()
                                                            .unwrap_or_else(|e| e.into_inner())
                                                            .remove(joined_name.as_str());
                                                        if let Err(e) = reload_res {
                                                            let msg = format!("ACL reload failed: {e}");
                                                            push_diagnostic_warning(
                                                                &dw_c,
                                                                format!("invite_acl_reload_failed: {e}"),
                                                            );
                                                            *reload_err_hook
                                                                .lock()
                                                                .unwrap_or_else(|e| e.into_inner()) =
                                                                Some((joined_name, msg.clone()));
                                                            return Err(msg);
                                                        }
                                                    } else {
                                                        let _ = (&pdir_c, &rt_c, &sw_c, &rd_c, &bp_c, &dw_c, &ifr_c, joined_name);
                                                    }
                                                    #[cfg(not(feature = "zenoh"))]
                                                    let _ = (&pdir_c, &rt_c, &sw_c, &rd_c, &bp_c, &dw_c, &ifr_c, joined_name, &reload_err_hook);
                                                    Ok(())
                                                    }
                                                },
                                            )
                                            .await;
                                            if let Some((node, error)) = reload_err_slot
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .take()
                                            {
                                                return InviteChildOutcome::AclReloadFailed { node, error };
                                            }
                                            match res {
                                                Ok(name) => InviteChildOutcome::Joined(name),
                                                Err(_) => InviteChildOutcome::Failed,
                                            }
                                        });
                                    }
                                }
                            }
                        }
                    }
                    let drain_dur = if accepted.len() >= max_uses as usize {
                        Duration::from_millis(500)
                    } else {
                        Duration::from_secs(2)
                    };
                    let drain_deadline = tokio::time::Instant::now() + drain_dur;
                    while !join_set.is_empty() {
                        match tokio::time::timeout_at(drain_deadline, join_set.join_next()).await {
                            Ok(Some(Ok(InviteChildOutcome::Joined(name)))) => {
                                let name_s = name.as_str().to_owned();
                                acl_reload_failures.remove(&name_s);
                                if !accepted.contains(&name_s) {
                                    accepted.push(name_s);
                                }
                            }
                            Ok(Some(Ok(InviteChildOutcome::AclReloadFailed { node, error }))) => {
                                let name_s = node.as_str().to_owned();
                                acl_reload_failures.insert(name_s, error.clone());
                                if !client_disconnected {
                                    let _ = sink
                                        .send(&AdminIpcResponse::event(
                                            "acl_reload_failed",
                                            json!({
                                                "event": "acl_reload_failed",
                                                "node": node.as_str(),
                                                "error": error,
                                                "retryable": true,
                                            }),
                                        ))
                                        .await;
                                }
                            }
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => break,
                        }
                    }
                    let pending_connections = join_set.len();
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    let pending_reloads: Vec<String> = in_flight_reloads
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .iter()
                        .cloned()
                        .collect();
                    for node_s in &pending_reloads {
                        if !accepted.contains(node_s) {
                            accepted.push(node_s.clone());
                        }
                    }
                    if !client_disconnected {
                        if !acl_reload_failures.is_empty() {
                            let failed_nodes: Vec<String> =
                                acl_reload_failures.keys().cloned().collect();
                            let details: Vec<String> = acl_reload_failures
                                .iter()
                                .map(|(n, e)| format!("{n}: {e}"))
                                .collect();
                            let _ = sink
                                .send(&AdminIpcResponse::event(
                                    "acl_reload_summary",
                                    json!({
                                        "event": "acl_reload_summary",
                                        "joined": accepted,
                                        "acl_reloaded": false,
                                        "acl_reload_failed": failed_nodes,
                                        "acl_reload_pending": pending_reloads,
                                        "pending_connections": pending_connections,
                                    }),
                                ))
                                .await;
                            let _ = sink
                                .send(&AdminIpcResponse::err(
                                    "acl_reload_failed",
                                    format!(
                                        "enrollment confirmed but ACL reload failed for {} node(s): {}",
                                        details.len(),
                                        details.join("; ")
                                    ),
                                ))
                                .await;
                        } else if !pending_reloads.is_empty() || pending_connections > 0 {
                            let _ = sink
                                .send(&AdminIpcResponse::ok(json!({
                                    "event": "completed",
                                    "joined": accepted,
                                    "acl_reloaded": false,
                                    "acl_reload_pending": pending_reloads,
                                    "pending_connections": pending_connections,
                                })))
                                .await;
                        } else {
                            let _ = sink
                                .send(&AdminIpcResponse::ok(json!({
                                    "event": "completed",
                                    "joined": accepted,
                                    "acl_reloaded": true,
                                })))
                                .await;
                        }
                    }
                }
            }
        })
    })
}

pub struct LocalMcpStores(TokenStore, SavedSessionsStore);

impl LocalMcpStores {
    pub fn load(pdir: &V2ProfileDir, cfg: &V2NodeConfig) -> Result<Option<Self>, V2DaemonError> {
        let saved = SavedSessionsStore::open(pdir.saved_sessions_path())?;
        if !cfg.mcp_http_enabled {
            return Ok(None);
        }
        cfg.mcp_bind_ip()?;
        Ok(Some(Self(TokenStore::open(pdir.tokens_path())?, saved)))
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_v2_daemon_core(
    mcp_stores: Option<LocalMcpStores>,
    pdir: V2ProfileDir,
    cfg: V2NodeConfig,
    runtime: Arc<V2DaemonRuntime>,
    transport: Arc<SwappableOutboundTransport>,
    #[cfg(feature = "zenoh")] zenoh_mgr: Option<Arc<tokio::sync::Mutex<ZenohLiveManager>>>,
    workers: Option<WorkerHandles>,
    opts: V2DaemonOptions,
    profile_lock: ProfileLock,
    initial_x25519_flush_needed: bool,
) -> Result<V2DaemonHandle, V2DaemonError> {
    let now = (opts.clock)();
    let startup_maint = runtime.run_startup_maintenance(now);
    if !startup_maint.errors.is_empty() {
        eprintln!("v2 startup maintenance errors: {:?}", startup_maint.errors);
    }
    let latest_maintenance = Arc::new(Mutex::new(Some(startup_maint)));

    let (mcp_handle_raw, outbound_rx) = if let Some(LocalMcpStores(tokens, saved)) = mcp_stores {
        let tokens = Arc::new(Mutex::new(tokens));
        let saved = Arc::new(Mutex::new(saved));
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
    let mcp_addr = mcp_handle_raw.as_ref().map(McpHttpHandle::local_addr);
    let mcp_handle = Arc::new(Mutex::new(mcp_handle_raw));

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

    let readiness = Arc::new(Mutex::new(IssuerReadinessState::new(
        opts.issuer_isolation_timeout_secs,
    )));
    {
        let local_node_c = runtime
            .identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .local_node
            .clone();
        let pdir_chk = pdir.clone();
        let bp_chk = bootstrap_peers.clone();
        let rd_chk = readiness.clone();
        runtime.set_issuer_readiness_check(Arc::new(move |store, now_unix| {
            let active =
                compute_active_known_peers_with_store(store, &local_node_c, &pdir_chk, &bp_chk);
            rd_chk
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_ready(store, &active, now_unix)
        }));
    }
    let diagnostic_warnings = Arc::new(Mutex::new(Vec::new()));
    let ipc_handler = build_admin_ipc_handler(
        pdir.clone(),
        cfg.clone(),
        runtime.clone(),
        transport.clone(),
        #[cfg(feature = "zenoh")]
        zenoh_mgr.clone(),
        readiness.clone(),
        mcp_handle.clone(),
        mcp_addr,
        latest_maintenance.clone(),
        outbox_worker.db_error_counter(),
        diagnostic_warnings.clone(),
        bootstrap_peers.clone(),
        opts.clock.clone(),
    );
    let admin_ipc = Some(
        AdminIpcServer::bind(pdir.ipc_path(), ipc_handler)
            .await
            .map_err(V2DaemonError::InvalidConfig)?,
    );

    let (coordinator_shutdown, mut shutdown_rx) = watch::channel(false);
    let info_notify = runtime.info_changed.clone();
    // Peer synchronization can outlast an advertisement. Keep publication
    // independent and coalesce bursts of session changes.
    let info_task = {
        let mut stop = shutdown_rx.clone();
        let r = runtime.clone();
        let t = transport.clone();
        let clk = opts.clock.clone();
        let path = known_peers_path.clone();
        let timeout = opts.outbox_cfg.rpc_timeout;
        let interval = opts.info_publish_interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _=stop.changed()=>break,
                    _=tick.tick()=>{},
                    _=r.info_changed.notified()=>tokio::time::sleep(Duration::from_millis(150)).await,
                }
                if *stop.borrow() {
                    break;
                }
                publish_and_discover_once(&r, t.as_ref(), timeout, clk(), &path).await;
            }
        })
    };
    let pending_x25519_flush = Arc::new(AtomicBool::new(initial_x25519_flush_needed));
    let in_flight_lease_secs = opts.outbox_cfg.in_flight_lease_secs;
    let coord_task = {
        let r = runtime.clone();
        let t = transport.clone();
        let clk = opts.clock.clone();
        let maint_slot = latest_maintenance.clone();

        let rpc_timeout = opts.outbox_cfg.rpc_timeout;
        let pdir_c = pdir.clone();
        let kp_path = known_peers_path.clone();
        let bp = bootstrap_peers.clone();

        let flush_x = pending_x25519_flush.clone();
        let readiness_c = readiness.clone();
        let diag_c = diagnostic_warnings.clone();
        #[cfg(feature = "zenoh")]
        let mgr_c = zenoh_mgr.clone();

        let sync_iv = opts.sync_interval.max(Duration::from_millis(50));
        let maint_iv = opts.maintenance_interval.max(Duration::from_millis(50));
        tokio::spawn(async move {
            let mut sync_tick = tokio::time::interval(sync_iv);
            let mut maint_tick = tokio::time::interval(maint_iv);

            sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            maint_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate t=0 ticks so peer sockets finish initializing before first backoff.

            let _ = sync_tick.tick().await;
            let _ = maint_tick.tick().await;
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = sync_tick.tick() => {
                        let outcome = sync_with_known_peers_once(&r, t.as_ref(), rpc_timeout, &clk, &kp_path, &bp, true).await;
                        apply_sync_pass_outcome(
                            &pdir_c,
                            &r,
                            &readiness_c,
                            &bp,
                            &diag_c,
                            &outcome,
                            clk(),
                        );
                        #[cfg(feature = "zenoh")]
                        if let Some(ref mgr) = mgr_c {
                            let _ = sync_live_reload_if_needed(
                                mgr, &pdir_c, &r, &t, &readiness_c, &bp, &clk, false,
                            ).await;
                        }
                        #[cfg(not(feature = "zenoh"))]
                        let _ = outcome.synced_any;
                    }
                    _ = maint_tick.tick() => {
                        let now_m = clk();
                        let prev_before = r.identity.read().unwrap_or_else(|e| e.into_inner()).previous_x25519.is_some();
                        let mut rep = r.run_periodic_maintenance_with_lease(now_m, in_flight_lease_secs);
                        let prev_after = r.identity.read().unwrap_or_else(|e| e.into_inner()).previous_x25519.is_some();
                        if (prev_before && !prev_after) || flush_x.load(Ordering::Acquire) {
                            let save_res = {
                                let id = r.identity.read().unwrap_or_else(|e| e.into_inner());
                                if pdir_c.active_identity_path().exists() {
                                    write_active_identity_bundle(
                                        &pdir_c,
                                        &id.leaf_cert_der,
                                        &id.ed25519_key,
                                        &id.active_x25519,
                                        None,
                                    )
                                } else {
                                    save_x25519_keys(&pdir_c.x25519_path(), &id.active_x25519, None)
                                }
                            };
                            match save_res {
                                Ok(()) => flush_x.store(false, Ordering::Release),
                                Err(e) => {
                                    flush_x.store(true, Ordering::Release);
                                    rep.errors.push(format!("save_x25519_keys: {e}"));
                                }
                            }
                        }
                        if !rep.errors.is_empty() {
                            eprintln!("v2 maintenance errors: {:?}", rep.errors);
                        }
                        *maint_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(rep);
                        if let Err(e) = run_auto_renewal_once(
                            &pdir_c,
                            &r,
                            &t,
                            #[cfg(feature = "zenoh")]
                            mgr_c.as_ref(),
                            &readiness_c,
                            &diag_c,
                            &bp,
                            rpc_timeout,
                            &clk,
                        )
                        .await
                        {
                            push_diagnostic_warning(&diag_c, format!("auto_renewal_error: {e}"));
                        }
                        #[cfg(feature = "zenoh")]
                        if let Some(ref mgr) = mgr_c {
                            let _ = sync_live_reload_if_needed(
                                mgr, &pdir_c, &r, &t, &readiness_c, &bp, &clk, false,
                            ).await;
                        }
                    }
                }
            }
        })
    };

    Ok(V2DaemonHandle {
        runtime,
        transport,
        #[cfg(feature = "zenoh")]
        zenoh_mgr,
        mcp_handle,
        mcp_addr,
        admin_ipc,
        workers,
        outbox_worker,
        coordinator_shutdown,
        coordinator_task: Some(coord_task),
        info_task: Some(info_task),
        info_notify,
        latest_maintenance,
        rpc_timeout: opts.outbox_cfg.rpc_timeout,
        in_flight_lease_secs,
        pending_x25519_flush,
        readiness,
        diagnostic_warnings,
        clock: opts.clock,
        pdir,
        bootstrap_peers,
        _profile_lock: profile_lock,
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
    let profile_lock = try_acquire_profile_lock(&pdir)?;
    let now = (opts.clock)();
    let (cfg, identity, store, x25519_flush_needed) = load_v2_identity_and_store_checked(dir, now)?;
    let mcp_stores = LocalMcpStores::load(&pdir, &cfg)?;
    let art_cfg = ArtifactJournalConfig::new(pdir.artifacts_dir());
    let runtime = Arc::new(V2DaemonRuntime::new(store, identity, art_cfg));
    let workers = spawn_in_memory_workers(node.clone(), runtime.clone(), opts.clock.clone());
    let swappable = Arc::new(SwappableOutboundTransport::new(node));
    start_v2_daemon_core(
        mcp_stores,
        pdir,
        cfg,
        runtime,
        swappable,
        #[cfg(feature = "zenoh")]
        None,
        Some(workers),
        opts,
        profile_lock,
        x25519_flush_needed,
    )
    .await
}

/// Start a Protocol v2 daemon backed by the real mTLS Zenoh transport.
#[cfg(feature = "zenoh")]
pub async fn start_v2_daemon(
    dir: &Path,
    opts: V2DaemonOptions,
) -> Result<V2DaemonHandle, V2DaemonError> {
    start_v2_with_ipc(dir, opts, Vec::new()).await
}

/// Reserve saved identities atomically before exposing either transport.
#[cfg(feature = "zenoh")]
pub fn reserve_saved_ipc(
    db: &rusqlite::Connection,
    node: &str,
    saved: Vec<(String, String, String)>,
) -> Result<(), V2DaemonError> {
    if saved.is_empty() {
        return Ok(());
    }
    let tx = db.unchecked_transaction().map_err(V2StoreError::from)?;
    let prefix = format!("{}-", node);
    for (base, id, scope) in saved {
        let app = base
            .strip_prefix(&prefix)
            .ok_or_else(|| V2DaemonError::InvalidConfig("foreign IPC reservation".into()))?;
        let mb = MailboxId::parse(&format!("~{app}/{id}"))
            .map_err(|_| V2DaemonError::InvalidConfig("invalid IPC reservation".into()))?;
        let addr = format!("~{}/{app}/{id}", node);
        let legacy = sha256(format!("un-agent-link:ipc:v1:{addr}").as_bytes());
        let current = sha256(format!("un-agent-link:ipc:v2:{addr}:{scope}").as_bytes());
        tx.execute("INSERT INTO mailbox_history(mailbox,resume_digest) VALUES(?1,?2) ON CONFLICT(mailbox) DO NOTHING",rusqlite::params![mb.as_str(),legacy]).map_err(V2StoreError::from)?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM mailbox_history WHERE mailbox=? AND resume_digest IN (?,?))",rusqlite::params![mb.as_str(),legacy,current],|r|r.get::<_,bool>(0)).map_err(V2StoreError::from)?{
            return Err(V2DaemonError::InvalidConfig(
                "conflicting IPC reservation".into(),
            ));
        }
    }
    tx.commit().map_err(V2StoreError::from)?;
    Ok(())
}

/// Reserve migrated IPC addresses under the profile lock before HTTP can allocate leases.
#[cfg(feature = "zenoh")]
pub async fn start_v2_with_ipc(
    dir: &Path,
    opts: V2DaemonOptions,
    saved: Vec<(String, String, String)>,
) -> Result<V2DaemonHandle, V2DaemonError> {
    use un_agent_link_zenoh::{
        ConnectionMode, InboundQueuesConfig, OutboundSchedulerConfig, PreAuthRateLimitConfig,
        ReloadBackoffState, TlsCredentials, TransportConfig, TransportController,
    };

    let pdir = V2ProfileDir::new(dir);
    let profile_lock = try_acquire_profile_lock(&pdir)?;
    let now = (opts.clock)();
    let (cfg, identity, store, x25519_flush_needed) = load_v2_identity_and_store_checked(dir, now)?;
    let mcp_stores = LocalMcpStores::load(&pdir, &cfg)?;
    reserve_saved_ipc(&store.db, &cfg.node_name, saved)?;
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
    let mut kp_buf = Vec::new();
    for n in &allowed_peers {
        kp_buf.extend_from_slice(n.as_str().as_bytes());
        kp_buf.push(0);
    }
    let initial_fp = AclFingerprint {
        rev_hash: store.revocations().set_hash(),
        iss_hash: store.issuances().set_hash(),
        leaf_cert_sha256: sha256(&identity.leaf_cert_der),
        known_peers_hash: sha256(&kp_buf),
    };
    let backoff = crate::v2::reload::load_reload_backoff(&store, now.saturating_mul(1_000))
        .ok()
        .flatten()
        .unwrap_or_else(|| ReloadBackoffState::new(initial_fp.leaf_cert_sha256, 1_000, 60_000));

    if !cfg.multicast && cfg.listen.is_empty() && cfg.connect.is_empty() {
        return Err(V2DaemonError::InvalidConfig(
            "multicast is disabled and neither listen nor connect endpoints are configured"
                .to_owned(),
        ));
    }
    let mode = match (cfg.listen.is_empty(), cfg.connect.is_empty()) {
        (true, true) => ConnectionMode::Auto {
            multicast_address: cfg.multicast_address.clone(),
            multicast_interface: cfg.multicast_interface.clone(),
        },
        (false, true) => ConnectionMode::ExplicitListen {
            listen: cfg.listen.clone(),
            multicast: cfg.multicast,
            multicast_address: cfg.multicast_address.clone(),
            multicast_interface: cfg.multicast_interface.clone(),
        },
        (true, false) => ConnectionMode::OutboundOnly {
            connect: cfg.connect.clone(),
        },
        (false, false) => ConnectionMode::ExplicitBoth {
            listen: cfg.listen.clone(),
            connect: cfg.connect.clone(),
            multicast: cfg.multicast,
            multicast_address: cfg.multicast_address.clone(),
            multicast_interface: cfg.multicast_interface.clone(),
        },
    };

    // Build TLS credentials from the verified authoritative identity (not split mirror files).
    let ca_pem = encode_pem("CERTIFICATE", &identity.ca_cert_der).into_bytes();
    let node_pem = encode_pem("CERTIFICATE", &identity.leaf_cert_der).into_bytes();
    let node_key_pem = Zeroizing::new(encode_pem(
        "PRIVATE KEY",
        &identity.ed25519_key.to_pkcs8_der(),
    ));
    let transport_cfg = TransportConfig {
        cluster_id,
        local_node,
        mode: mode.clone(),
        tls: TlsCredentials::new(ca_pem, node_pem, node_key_pem.as_bytes().to_vec()),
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
    let swappable = Arc::new(SwappableOutboundTransport::new(outbound));
    let art_cfg = ArtifactJournalConfig::new(pdir.artifacts_dir());
    let runtime = Arc::new(V2DaemonRuntime::new(store, identity, art_cfg));
    let workers =
        crate::v2::runtime::spawn_zenoh_workers(receivers, runtime.clone(), opts.clock.clone());
    let zenoh_mgr = Arc::new(tokio::sync::Mutex::new(ZenohLiveManager {
        controller: Some(controller),
        workers,
        backoff,
        base_mode: mode,
        active_fingerprint: initial_fp,
        degraded_reason: None,
        last_backoff_save_error: None,
    }));
    start_v2_daemon_core(
        mcp_stores,
        pdir,
        cfg,
        runtime,
        swappable,
        Some(zenoh_mgr),
        None,
        opts,
        profile_lock,
        x25519_flush_needed,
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

#[cfg(test)]
mod readiness_transport_tests {
    use super::*;
    use un_agent_link_zenoh::TransportError;

    #[test]
    fn local_transport_errors_clear_stale_unreachable_and_do_not_grant_readiness() {
        assert!(is_remote_unreachable_transport_error(
            &TransportError::RpcTimeout
        ));
        assert!(is_remote_unreachable_transport_error(
            &TransportError::NoResponder
        ));
        assert!(!is_remote_unreachable_transport_error(
            &TransportError::QueueWaitTimeout
        ));
        assert!(!is_remote_unreachable_transport_error(
            &TransportError::TooManyDestinations
        ));
        assert!(!is_remote_unreachable_transport_error(
            &TransportError::Draining
        ));
        assert!(!is_remote_unreachable_transport_error(
            &TransportError::InvalidConfig("bad")
        ));
        assert!(!is_remote_unreachable_transport_error(
            &TransportError::QueueClosed {
                queue: un_agent_link_zenoh::QueueKind::AdminAndSync,
            }
        ));

        let now = 1_700_000_000u64;
        let dir = tempfile::tempdir().unwrap();
        let mut init_opts = V2InitOptions::with_node(NodeName::parse("alpha").unwrap());
        init_opts.mcp_http_enabled = false;
        init_opts.mcp_http_port = 0;
        init_opts.multicast = false;
        let _ = init_v2_cluster(dir.path(), init_opts, now).unwrap();
        let (_, _, store) = load_v2_identity_and_store(dir.path(), now).unwrap();
        let peer = NodeName::parse("beta").unwrap();
        let mut active = BTreeSet::new();
        active.insert(peer.clone());

        let mut readiness = IssuerReadinessState::new(60);
        // Remote RpcTimeout records beta unreachable -> readiness granted via unreachable path.
        readiness.record_sync_pass(
            &store,
            &active,
            &SyncPassOutcome {
                synced_any: false,
                synced_issuer_epoch: false,
                peer_probes: vec![(peer.clone(), PeerProbeStatus::Unreachable, now)],
                persist_errors: Vec::new(),
            },
            now,
        );
        assert!(readiness.is_ready(&store, &active, now));

        // Subsequent local transport error MUST clear stale unreachable probe and revoke readiness.
        readiness.record_sync_pass(
            &store,
            &active,
            &SyncPassOutcome {
                synced_any: false,
                synced_issuer_epoch: false,
                peer_probes: vec![(peer, PeerProbeStatus::LocalError, now + 1)],
                persist_errors: Vec::new(),
            },
            now + 1,
        );
        assert!(!readiness.is_ready(&store, &active, now + 1));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod profile_lock_tests {
    use super::*;

    #[test]
    fn profile_lock_releases_at_shutdown_even_with_an_inherited_descriptor() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = V2ProfileDir::new(tmp.path());
        let owner = try_acquire_profile_lock(&profile).unwrap();
        // A concurrent fork keeps the open file description until exec.
        let duplicate = owner._file.try_clone().unwrap();
        assert!(matches!(
            try_acquire_profile_lock(&profile),
            Err(V2DaemonError::AlreadyRunning(_))
        ));
        drop(owner);
        let next = try_acquire_profile_lock(&profile).unwrap();
        drop(duplicate);
        assert!(matches!(
            try_acquire_profile_lock(&profile),
            Err(V2DaemonError::AlreadyRunning(_))
        ));
        drop(next);
    }
}
