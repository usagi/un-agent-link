//! Zero-ceremony LAN cluster onboarding and certificate management.
//!
//! A cluster shares a single Ed25519 CA (`ca.pem`). Nodes authenticate each other
//! over Zenoh mutual TLS and discover peers automatically via Zenoh scouting.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SignatureAlgorithm,
};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use zeroize::Zeroizing;

pub mod migration;

pub const APPS: [&str; 3] = ["codex", "antigravity", "claude"];
const DAY: i64 = 86400;
const SKEW: i64 = 300;
const FOREVER: i64 = 253402300799;
const DEFAULT_LEAF_DAYS: i64 = 90;
pub const AUTO_RENEW_THRESHOLD_DAYS: i64 = 30;
const CERT_EPOCH_FILE: &str = "cert_epoch.json";
const MEMBER_RENEW_MARKER: &str = "cert_renew_request";
const RENEW_MAX_SKEW: i64 = 300;
const CA_BACKUP_MAGIC: &str = "ual-ca-backup-v1";
const CA_BACKUP_ITERS: u32 = 600_000;
const CA_BACKUP_MIN_ITERS: u32 = 100_000;
const CA_BACKUP_MAX_ITERS: u32 = 5_000_000;
const RETIRED_FILE: &str = "retired.json";
const RESERVED_AGENT_NAMES: &[&str] = &[
    "authorized",
    "operators",
    "revoked",
    "retired",
    "cert_epoch",
    "saved-sessions",
    "gui-window",
    "config",
    "ca",
    "node",
    "ops",
    "artifacts",
    "ual",
    "start-hidden",
];
const BEACON_GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 74, 19), 17449);
const MAX_FRAME: usize = 64 * 1024;
const MAX_FAILED_ATTEMPTS: u32 = 5;

#[cfg(unix)]
const CA_KEY_FILE: &str = "ca.key";
#[cfg(windows)]
const CA_KEY_FILE: &str = "ca.key.dpapi";
#[cfg(unix)]
const NODE_KEY_FILE: &str = "node.key";
#[cfg(windows)]
const NODE_KEY_FILE: &str = "node.key.dpapi";

pub fn default_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("UAL_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    #[cfg(windows)]
    {
        if let Some(base) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(base).join("un-agent-link"));
        }
        anyhow::bail!("LOCALAPPDATA is not set; specify --dir DIR");
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home).join("Library/Application Support/un-agent-link"));
        }
        anyhow::bail!("HOME is not set; specify --dir DIR");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("un-agent-link"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home).join(".local/share/un-agent-link"));
        }
        anyhow::bail!("HOME is not set; specify --dir DIR");
    }
}

pub fn default_node_name() -> String {
    let host = gethostname::gethostname().to_string_lossy().into_owned();
    let mut name = host
        .split('.')
        .next()
        .unwrap_or_default()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    name.truncate(32);
    if name.is_empty() || name.starts_with('-') {
        let hash = digest::digest(&digest::SHA256, host.as_bytes());
        return format!(
            "node-{:08x}",
            u32::from_be_bytes(hash.as_ref()[..4].try_into().unwrap())
        );
    }
    name
}

pub fn valid_node_name(node: &str) -> bool {
    (1..=32).contains(&node.len())
        && node
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !node.starts_with('-')
}

pub fn valid_cluster_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("random generator failed"))?;
    Ok(buf)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn generate_invite_code() -> Result<String> {
    let bytes = random_bytes::<4>()?;
    let num = u32::from_be_bytes(bytes) % 1_000_000;
    Ok(format!("{:03}-{:03}", num / 1000, num % 1000))
}

pub fn normalize_invite_code(raw: &str) -> Result<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    ensure!(
        digits.len() == 6,
        "invite code must be 6 digits (e.g. 482-917)"
    );
    Ok(digits)
}

fn derive_code_key(code_digits: &str) -> hmac::Key {
    let key_bytes = digest::digest(
        &digest::SHA256,
        format!("UN-AgentLink/cluster-invite/v1:{code_digits}").as_bytes(),
    );
    hmac::Key::new(hmac::HMAC_SHA256, key_bytes.as_ref())
}

fn compute_mac(key: &hmac::Key, parts: &[&[u8]]) -> String {
    let mut ctx = hmac::Context::with_key(key);
    for part in parts {
        ctx.update(&(part.len() as u32).to_be_bytes());
        ctx.update(part);
    }
    B64.encode(ctx.sign().as_ref())
}

fn verify_mac(key: &hmac::Key, expected_b64: &str, parts: &[&[u8]]) -> bool {
    let Ok(expected) = B64.decode(expected_b64) else {
        return false;
    };
    let mut msg = Vec::new();
    for part in parts {
        msg.extend_from_slice(&(part.len() as u32).to_be_bytes());
        msg.extend_from_slice(part);
    }
    hmac::verify(key, &msg, &expected).is_ok()
}

fn write_private(path: &Path, bytes: &[u8], overwrite: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = if overwrite {
        opts.write(true).create_new(true).open(&tmp)?
    } else {
        opts.write(true)
            .create_new(true)
            .open(path)
            .with_context(|| format!("file already exists: {}", path.display()))?
    };
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if overwrite {
        fs::rename(&tmp, path)?;
    }
    Ok(())
}

fn store_keypair(
    dir: &Path,
    file_name: &str,
    role: &str,
    label: &str,
    key: &KeyPair,
) -> Result<()> {
    let pem = Zeroizing::new(key.serialize_pem());
    #[cfg(windows)]
    {
        let blob = crate::daemon::windows::protect(&format!("{role}/{label}"), pem.as_bytes())
            .map_err(anyhow::Error::msg)?;
        write_private(&dir.join(file_name), &blob, true)
    }
    #[cfg(unix)]
    {
        let _ = (role, label);
        write_private(&dir.join(file_name), pem.as_bytes(), true)
    }
}

fn load_keypair(dir: &Path, file_name: &str, role: &str, label: &str) -> Result<KeyPair> {
    let path = dir.join(file_name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "private key {} must have 0600 permissions",
            path.display()
        );
    }
    let raw = Zeroizing::new(fs::read(&path)?);
    #[cfg(windows)]
    let raw = {
        crate::daemon::windows::unprotect(&format!("{role}/{label}"), &raw)
            .map_err(anyhow::Error::msg)?
    };
    #[cfg(unix)]
    let _ = (role, label);
    Ok(KeyPair::from_pem(std::str::from_utf8(&raw)?)?)
}

fn ca_params(cluster_id: &str, now: i64) -> Result<CertificateParams> {
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.not_before = OffsetDateTime::from_unix_timestamp(now - SKEW)?;
    p.not_after = OffsetDateTime::from_unix_timestamp(FOREVER)?;
    p.distinguished_name
        .push(DnType::CommonName, format!("ual-cluster-{cluster_id}"));
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(p)
}

fn leaf_params(node: &str, now: i64, days: i64) -> Result<CertificateParams> {
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.not_before = OffsetDateTime::from_unix_timestamp(now - SKEW)?;
    p.not_after = OffsetDateTime::from_unix_timestamp(now + days * DAY)?;
    p.distinguished_name.push(DnType::CommonName, node);
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    Ok(p)
}

struct PeerEd25519Key(Vec<u8>);

impl PublicKeyData for PeerEd25519Key {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

fn sign_public_key_with_ca_days(
    ca_key: &KeyPair,
    cluster_id: &str,
    node: &str,
    pub_key_b64: &str,
    now: i64,
    days: i64,
) -> Result<String> {
    let raw = B64
        .decode(pub_key_b64)
        .context("invalid public key encoding")?;
    ensure!(raw.len() == 32, "expected 32-byte Ed25519 public key");
    let peer_key = PeerEd25519Key(raw);
    let params = leaf_params(node, now, days.clamp(7, 365))?;
    let issuer = Issuer::new(ca_params(cluster_id, now)?, ca_key);
    Ok(params.signed_by(&peer_key, &issuer)?.pem())
}

fn sign_public_key_with_ca(
    ca_key: &KeyPair,
    cluster_id: &str,
    node: &str,
    pub_key_b64: &str,
    now: i64,
) -> Result<String> {
    sign_public_key_with_ca_days(
        ca_key,
        cluster_id,
        node,
        pub_key_b64,
        now,
        DEFAULT_LEAF_DAYS,
    )
}

fn ca_public_key_bytes(ca_pem: &[u8]) -> Result<Vec<u8>> {
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(ca_pem).map_err(|_| anyhow::anyhow!("invalid ca.pem"))?;
    let cert = pem
        .parse_x509()
        .map_err(|_| anyhow::anyhow!("invalid X.509 ca.pem"))?;
    Ok(cert.public_key().subject_public_key.data.to_vec())
}

/// Signed revocation list propagated automatically across cluster peers.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RevocationList {
    pub cluster_id: String,
    pub revision: u64,
    pub nodes: BTreeSet<String>,
    pub signature: String,
}

impl RevocationList {
    fn signing_payload(cluster_id: &str, revision: u64, nodes: &BTreeSet<String>) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": "ual-revocation-v1",
            "cluster_id": cluster_id,
            "revision": revision,
            "nodes": nodes,
        }))
        .unwrap()
    }

    pub fn sign(
        cluster_id: &str,
        revision: u64,
        nodes: BTreeSet<String>,
        ca_key: &KeyPair,
    ) -> Result<Self> {
        let payload = Self::signing_payload(cluster_id, revision, &nodes);
        let der = Zeroizing::new(ca_key.serialize_der());
        let ed = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map_err(|_| anyhow::anyhow!("CA key must be Ed25519"))?;
        let sig = ed.sign(&payload);
        Ok(Self {
            cluster_id: cluster_id.to_owned(),
            revision,
            nodes,
            signature: B64.encode(sig.as_ref()),
        })
    }

    pub fn verify(&self, expected_cluster_id: &str, ca_pem: &[u8]) -> bool {
        if self.cluster_id != expected_cluster_id {
            return false;
        }
        let Ok(pk) = ca_public_key_bytes(ca_pem) else {
            return false;
        };
        let Ok(sig) = B64.decode(&self.signature) else {
            return false;
        };
        let payload = Self::signing_payload(&self.cluster_id, self.revision, &self.nodes);
        UnparsedPublicKey::new(&ED25519, pk)
            .verify(&payload, &sig)
            .is_ok()
    }

    pub fn load(dir: &Path, expected_cluster_id: &str) -> Result<Option<Self>> {
        let path = dir.join("revoked.json");
        if !path.is_file() {
            return Ok(None);
        }
        let ca_pem = fs::read(dir.join("ca.pem"))?;
        let list: Self = serde_json::from_slice(&fs::read(&path)?)?;
        ensure!(
            list.verify(expected_cluster_id, &ca_pem),
            "invalid revocation list signature"
        );
        Ok(Some(list))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_private(
            &dir.join("revoked.json"),
            &serde_json::to_vec_pretty(self)?,
            true,
        )
    }
}

/// Signed certificate renewal epoch propagated across cluster peers.
/// Bumping the epoch instructs all online (and later reconnecting) nodes to renew immediately.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CertEpoch {
    pub cluster_id: String,
    pub epoch: u64,
    pub issued_at: i64,
    pub signature: String,
}

impl CertEpoch {
    fn signing_payload(cluster_id: &str, epoch: u64, issued_at: i64) -> Vec<u8> {
        format!("ual-cert-epoch\n{cluster_id}\n{epoch}\n{issued_at}").into_bytes()
    }

    pub fn sign(cluster_id: &str, epoch: u64, issued_at: i64, ca_key: &KeyPair) -> Result<Self> {
        let payload = Self::signing_payload(cluster_id, epoch, issued_at);
        let der = Zeroizing::new(ca_key.serialize_der());
        let ed = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map_err(|_| anyhow::anyhow!("CA key must be Ed25519"))?;
        let sig = ed.sign(&payload);
        Ok(Self {
            cluster_id: cluster_id.to_owned(),
            epoch,
            issued_at,
            signature: B64.encode(sig.as_ref()),
        })
    }

    pub fn verify(&self, expected_cluster_id: &str, ca_pem: &[u8]) -> bool {
        if self.cluster_id != expected_cluster_id {
            return false;
        }
        let Ok(pk) = ca_public_key_bytes(ca_pem) else {
            return false;
        };
        let Ok(sig) = B64.decode(&self.signature) else {
            return false;
        };
        let payload = Self::signing_payload(&self.cluster_id, self.epoch, self.issued_at);
        UnparsedPublicKey::new(&ED25519, pk)
            .verify(&payload, &sig)
            .is_ok()
    }

    pub fn load(dir: &Path, expected_cluster_id: &str) -> Result<Option<Self>> {
        let path = dir.join(CERT_EPOCH_FILE);
        if !path.is_file() {
            return Ok(None);
        }
        let ca_pem = fs::read(dir.join("ca.pem"))?;
        let rec: Self = serde_json::from_slice(&fs::read(&path)?)?;
        ensure!(
            rec.verify(expected_cluster_id, &ca_pem),
            "invalid cert epoch signature"
        );
        Ok(Some(rec))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_private(
            &dir.join(CERT_EPOCH_FILE),
            &serde_json::to_vec_pretty(self)?,
            true,
        )
    }
}

/// Signed request sent by a cluster member over mTLS to renew its own leaf certificate.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    pub node: String,
    pub public_key_b64: String,
    pub timestamp: i64,
    pub signature: String,
}

impl RenewRequest {
    fn signing_payload(
        cluster_id: &str,
        node: &str,
        timestamp: i64,
        public_key_b64: &str,
    ) -> Vec<u8> {
        format!("ual-cert-renew\n{cluster_id}\n{node}\n{timestamp}\n{public_key_b64}").into_bytes()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewResponse {
    pub cert_pem: String,
}

/// Build a self-signed renewal request using the local node's Ed25519 private key.
pub fn build_renew_request(dir: &Path, cluster_id: &str, node: &str) -> Result<RenewRequest> {
    let node_key = load_keypair(dir, NODE_KEY_FILE, "node", node)?;
    let pub_b64 = B64.encode(node_key.public_key_raw());
    let timestamp = crate::now();
    let payload = RenewRequest::signing_payload(cluster_id, node, timestamp, &pub_b64);
    let der = Zeroizing::new(node_key.serialize_der());
    let ed = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
        .map_err(|_| anyhow::anyhow!("node key must be Ed25519"))?;
    let sig = ed.sign(&payload);
    Ok(RenewRequest {
        node: node.to_owned(),
        public_key_b64: pub_b64,
        timestamp,
        signature: B64.encode(sig.as_ref()),
    })
}

/// Validate and sign a renewal request on the admin node.
pub fn handle_renew_request(
    dir: &Path,
    cluster_id: &str,
    req: &RenewRequest,
    revoked: Option<&RevocationList>,
) -> Result<RenewResponse> {
    ensure!(
        dir.join(CA_KEY_FILE).is_file(),
        "only admin node can issue certificates"
    );
    ensure!(valid_node_name(&req.node), "invalid node name");
    let now = crate::now();
    ensure!(
        (now - req.timestamp).abs() <= RENEW_MAX_SKEW,
        "renewal request timestamp out of range"
    );
    ensure!(
        !revoked.is_some_and(|r| r.nodes.contains(&req.node)),
        "node is revoked"
    );
    let raw_pk = B64
        .decode(&req.public_key_b64)
        .context("invalid public key encoding")?;
    ensure!(raw_pk.len() == 32, "expected 32-byte Ed25519 public key");
    let sig = B64
        .decode(&req.signature)
        .context("invalid signature encoding")?;
    let payload =
        RenewRequest::signing_payload(cluster_id, &req.node, req.timestamp, &req.public_key_b64);
    UnparsedPublicKey::new(&ED25519, &raw_pk)
        .verify(&payload, &sig)
        .map_err(|_| anyhow::anyhow!("invalid renewal signature"))?;
    let ca_key = load_keypair(dir, CA_KEY_FILE, "ca", cluster_id)?;
    let cert_days = read_security_prefs(dir)
        .cert_days
        .unwrap_or(DEFAULT_LEAF_DAYS);
    let cert_pem = sign_public_key_with_ca_days(
        &ca_key,
        cluster_id,
        &req.node,
        &req.public_key_b64,
        now,
        cert_days,
    )?;
    Ok(RenewResponse { cert_pem })
}

/// Compute the proportional auto-renewal threshold for a leaf certificate lifetime.
pub fn auto_renew_threshold_days(cert_days: i64) -> i64 {
    (cert_days / 3).clamp(1, AUTO_RENEW_THRESHOLD_DAYS)
}

/// Return true when `node.pem` is within its proportional renewal window.
pub fn cert_renew_due(dir: &Path) -> Result<bool> {
    let cert_bytes = fs::read(dir.join("node.pem"))?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&cert_bytes)
        .map_err(|_| anyhow::anyhow!("invalid node.pem"))?;
    let cert = pem
        .parse_x509()
        .map_err(|_| anyhow::anyhow!("invalid X.509 node.pem"))?;
    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    let total_days = ((end - start).max(DAY) + DAY - 1).div_euclid(DAY);
    let threshold_days = auto_renew_threshold_days(total_days);
    Ok(end - crate::now() <= threshold_days * DAY)
}

/// Return whole days remaining (rounded up when positive) until `node.pem` expires.
pub fn cert_days_left(dir: &Path) -> Result<i64> {
    let cert_bytes = fs::read(dir.join("node.pem"))?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&cert_bytes)
        .map_err(|_| anyhow::anyhow!("invalid node.pem"))?;
    let cert = pem
        .parse_x509()
        .map_err(|_| anyhow::anyhow!("invalid X.509 node.pem"))?;
    let end = cert.validity().not_after.timestamp();
    let now = crate::now();
    Ok(if end > now {
        (end - now + DAY - 1).div_euclid(DAY)
    } else {
        (end - now).div_euclid(DAY)
    })
}

/// Verify a renewed leaf certificate against `ca.pem` and local `node.key`, then install it.
pub fn install_renewed_cert(
    dir: &Path,
    expected_cluster_id: &str,
    expected_node: &str,
    cert_pem: &str,
) -> Result<i64> {
    let ca_pem = fs::read(dir.join("ca.pem"))?;
    let ca_cn = extract_cn(&ca_pem)?;
    ensure!(
        ca_cn == format!("ual-cluster-{expected_cluster_id}"),
        "CA cluster ID mismatch"
    );
    let ca_pk = ca_public_key_bytes(&ca_pem)?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|_| anyhow::anyhow!("invalid renewed certificate PEM"))?;
    let cert = pem
        .parse_x509()
        .map_err(|_| anyhow::anyhow!("invalid renewed X.509 certificate"))?;
    let cn = extract_cn(cert_pem.as_bytes())?;
    ensure!(cn == expected_node, "renewed certificate CN mismatch");
    let node_key = load_keypair(dir, NODE_KEY_FILE, "node", expected_node)?;
    ensure!(
        cert.public_key().subject_public_key.data.as_ref() == node_key.public_key_raw(),
        "renewed certificate public key mismatch"
    );
    let now = crate::now();
    let end = cert.validity().not_after.timestamp();
    ensure!(end > now, "renewed certificate is already expired");
    UnparsedPublicKey::new(&ED25519, &ca_pk)
        .verify(
            cert.tbs_certificate.as_ref(),
            cert.signature_value.data.as_ref(),
        )
        .map_err(|_| anyhow::anyhow!("renewed certificate signature invalid"))?;
    write_private(&dir.join("node.pem"), cert_pem.as_bytes(), true)?;
    cert_days_left(dir)
}

/// Re-sign the admin node's own leaf certificate locally for a fresh validity window.
pub fn renew_self_as_admin(dir: &Path) -> Result<i64> {
    let (cluster_id, node, is_admin) = read_cluster_meta(dir)?;
    ensure!(is_admin, "only admin node can self-sign");
    let ca_key = load_keypair(dir, CA_KEY_FILE, "ca", &cluster_id)?;
    let node_key = load_keypair(dir, NODE_KEY_FILE, "node", &node)?;
    let pub_b64 = B64.encode(node_key.public_key_raw());
    let now = crate::now();
    let cert_days = read_security_prefs(dir)
        .cert_days
        .unwrap_or(DEFAULT_LEAF_DAYS);
    let cert_pem =
        sign_public_key_with_ca_days(&ca_key, &cluster_id, &node, &pub_b64, now, cert_days)?;
    install_renewed_cert(dir, &cluster_id, &node, &cert_pem)
}

/// Export the cluster CA private key encrypted with a passphrase (PBKDF2-HMAC-SHA256 + AES-256-GCM).
pub fn export_ca(dir: &Path, out_file: &Path, passphrase: &str) -> Result<Value> {
    ensure!(!passphrase.is_empty(), "passphrase must not be empty");
    let (cluster_id, _, is_admin) = read_cluster_meta(dir)?;
    ensure!(is_admin, "only an admin node holds the CA private key");
    let ca_pem = fs::read_to_string(dir.join("ca.pem"))?;
    let ca_key = load_keypair(dir, CA_KEY_FILE, "ca", &cluster_id)?;
    let ca_key_pem = Zeroizing::new(ca_key.serialize_pem());
    let mut plaintext = serde_json::to_vec(&json!({
        "cluster_id": cluster_id,
        "ca_pem": ca_pem,
        "ca_key_pem": ca_key_pem.as_str(),
    }))?;
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt)
        .map_err(|_| anyhow::anyhow!("random generation failed"))?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| anyhow::anyhow!("random generation failed"))?;
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(CA_BACKUP_ITERS).unwrap(),
        &salt,
        passphrase.as_bytes(),
        &mut *key_bytes,
    );
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &*key_bytes)
        .map_err(|_| anyhow::anyhow!("invalid key"))?;
    let key = ring::aead::LessSafeKey::new(unbound);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
    let seal_res = key.seal_in_place_append_tag(
        nonce,
        ring::aead::Aad::from(CA_BACKUP_MAGIC),
        &mut plaintext,
    );
    if seal_res.is_err() {
        zeroize::Zeroize::zeroize(&mut plaintext);
        anyhow::bail!("encryption failed");
    }
    let envelope = json!({
        "format": CA_BACKUP_MAGIC,
        "cluster_id": cluster_id,
        "iterations": CA_BACKUP_ITERS,
        "salt": B64.encode(salt),
        "nonce": B64.encode(nonce_bytes),
        "ciphertext": B64.encode(&plaintext),
    });
    zeroize::Zeroize::zeroize(&mut plaintext);
    write_private(out_file, &serde_json::to_vec_pretty(&envelope)?, true)?;
    Ok(json!({
        "exported": out_file.display().to_string(),
        "cluster_id": cluster_id,
    }))
}

/// Import an encrypted CA backup into a cluster node (verifying cluster ID match).
pub fn import_ca(dir: &Path, in_file: &Path, passphrase: &str) -> Result<Value> {
    require_v1_management(dir)?;
    ensure!(!passphrase.is_empty(), "passphrase must not be empty");
    let (cluster_id, node, _) = read_cluster_meta(dir)?;
    let env: Value = serde_json::from_slice(&fs::read(in_file)?)?;
    ensure!(
        env["format"] == CA_BACKUP_MAGIC,
        "unrecognized CA backup format"
    );
    let iters = env["iterations"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .and_then(std::num::NonZeroU32::new)
        .context("invalid iteration count")?;
    ensure!(
        (CA_BACKUP_MIN_ITERS..=CA_BACKUP_MAX_ITERS).contains(&iters.get()),
        "iteration count out of supported range ({CA_BACKUP_MIN_ITERS}..={CA_BACKUP_MAX_ITERS})"
    );
    let salt = B64.decode(env["salt"].as_str().context("missing salt")?)?;
    let nonce_vec = B64.decode(env["nonce"].as_str().context("missing nonce")?)?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid nonce length"))?;
    let mut ct = B64.decode(env["ciphertext"].as_str().context("missing ciphertext")?)?;
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt,
        passphrase.as_bytes(),
        &mut *key_bytes,
    );
    let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &*key_bytes)
        .map_err(|_| anyhow::anyhow!("invalid key"))?;
    let key = ring::aead::LessSafeKey::new(unbound);
    let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_arr);
    let plain = key
        .open_in_place(nonce, ring::aead::Aad::from(CA_BACKUP_MAGIC), &mut ct)
        .map_err(|_| anyhow::anyhow!("wrong passphrase or corrupted CA backup"))?;
    let payload: Value = serde_json::from_slice(plain)?;
    let backup_cid = payload["cluster_id"]
        .as_str()
        .context("missing cluster_id in backup")?;
    ensure!(
        backup_cid == cluster_id,
        "CA backup belongs to a different cluster ({backup_cid} != {cluster_id})"
    );
    let ca_key_pem = Zeroizing::new(
        payload["ca_key_pem"]
            .as_str()
            .context("missing ca_key_pem in backup")?
            .to_owned(),
    );
    let ca_key = KeyPair::from_pem(&ca_key_pem)?;
    let expected_pk = ca_public_key_bytes(&fs::read(dir.join("ca.pem"))?)?;
    ensure!(
        ca_key.public_key_raw() == expected_pk.as_slice(),
        "imported CA key does not match local ca.pem"
    );
    store_keypair(dir, CA_KEY_FILE, "ca", &cluster_id, &ca_key)?;
    Ok(json!({
        "imported": true,
        "cluster_id": cluster_id,
        "node": node,
        "admin": true,
    }))
}

/// Ask a running member daemon to renew its leaf certificate from the admin node immediately.
pub fn request_member_cert_renewal(dir: &Path) -> Result<()> {
    write_private(
        &dir.join(MEMBER_RENEW_MARKER),
        crate::now().to_string().as_bytes(),
        true,
    )
}

/// Consume the member renewal request marker if present.
pub fn take_member_renew_request(dir: &Path) -> bool {
    let path = dir.join(MEMBER_RENEW_MARKER);
    if path.is_file() {
        let _ = fs::remove_file(&path);
        true
    } else {
        false
    }
}

fn require_v1_management(dir: &Path) -> Result<()> {
    match dir.join(".v2-active").symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => anyhow::bail!(
            "Protocol v2 is active. Manage membership with un-agent-link v2 --help and the migrated profile. / v2 移行済みです。端末の管理には移行先プロファイルと v2 コマンドを使用してください。"
        ),
    }
}

/// Trigger immediate certificate renewal:
/// - On admin node: re-sign self and bump signed `cert_epoch.json` so all linked peers renew.
/// - On member node: write a marker picked up by the running daemon within ~1s.
pub fn trigger_cluster_cert_renewal(dir: &Path) -> Result<Value> {
    require_v1_management(dir)?;
    let (cluster_id, node, is_admin) = read_cluster_meta(dir)?;
    if is_admin {
        let days_left = renew_self_as_admin(dir)?;
        let ca_key = load_keypair(dir, CA_KEY_FILE, "ca", &cluster_id)?;
        let prev = CertEpoch::load(dir, &cluster_id)?.map_or(0, |e| e.epoch);
        let next = CertEpoch::sign(&cluster_id, prev + 1, crate::now(), &ca_key)?;
        next.save(dir)?;
        Ok(json!({
            "scope": "cluster",
            "node": node,
            "epoch": next.epoch,
            "certificate_days_left": days_left,
        }))
    } else {
        request_member_cert_renewal(dir)?;
        Ok(json!({
            "scope": "self",
            "node": node,
            "requested": true,
        }))
    }
}

fn extract_cn(pem_bytes: &[u8]) -> Result<String> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem_bytes)
        .map_err(|_| anyhow::anyhow!("invalid certificate PEM"))?;
    let cert = pem
        .parse_x509()
        .map_err(|_| anyhow::anyhow!("invalid X.509 certificate"))?;
    let mut names = cert.subject().iter_common_name();
    let cn = names
        .next()
        .and_then(|c| c.as_str().ok())
        .context("certificate missing Common Name")?;
    ensure!(
        names.next().is_none(),
        "certificate has multiple Common Names"
    );
    Ok(cn.to_owned())
}

pub fn is_cluster_dir(dir: &Path) -> bool {
    dir.join("ca.pem").is_file()
        && dir.join("node.pem").is_file()
        && dir.join("authorized.json").is_file()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodePrefs {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<String>,
}

impl NodePrefs {
    fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.description.is_none() && self.agents.is_empty()
    }
    pub fn effective_agents(&self) -> Vec<String> {
        if self.agents.is_empty() {
            APPS.iter().map(|s| (*s).to_owned()).collect()
        } else {
            self.agents.clone()
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SecurityPrefs {
    pub cert_days: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct StoragePrefs {
    pub retention_days: u64,
}

impl Default for StoragePrefs {
    fn default() -> Self {
        Self { retention_days: 30 }
    }
}

#[derive(Clone, Debug, Default)]
pub struct HookPrefs {
    pub on_incoming: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct NativeAppPref {
    pub enabled: bool,
    pub executable: PathBuf,
    pub home: PathBuf,
    pub server_executable: Option<PathBuf>,
    pub resume: Option<String>,
    #[allow(dead_code)]
    pub desktop_executable: Option<PathBuf>,
    #[allow(dead_code)]
    pub allow_desktop_wake: bool,
}

pub fn read_notification_prefs(dir: &Path) -> BTreeMap<String, NativeAppPref> {
    let mut map = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(dir.join("config.toml")) else {
        return map;
    };
    let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
        return map;
    };
    let Some(notif) = doc.get("notifications").and_then(|v| v.as_table()) else {
        return map;
    };
    for (app, item) in notif {
        let Some(tbl) = item.as_table() else {
            continue;
        };
        let enabled = tbl.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        let Some(exe) = tbl.get("executable").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(home) = tbl.get("home").and_then(|v| v.as_str()) else {
            continue;
        };
        let server_executable = tbl
            .get("server_executable")
            .and_then(|v| v.as_str())
            .map(PathBuf::from);
        let resume = tbl
            .get("resume")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let desktop_executable = tbl
            .get("desktop_executable")
            .and_then(|v| v.as_str())
            .map(PathBuf::from);
        let allow_desktop_wake = tbl
            .get("allow_desktop_wake")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        map.insert(
            app.to_owned(),
            NativeAppPref {
                enabled,
                executable: PathBuf::from(exe),
                home: PathBuf::from(home),
                server_executable,
                resume,
                desktop_executable,
                allow_desktop_wake,
            },
        );
    }
    map
}

pub fn read_security_prefs(dir: &Path) -> SecurityPrefs {
    let mut prefs = SecurityPrefs::default();
    let Ok(raw) = fs::read_to_string(dir.join("config.toml")) else {
        return prefs;
    };
    let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
        return prefs;
    };
    if let Some(d) = doc
        .get("security")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("cert_days"))
        .and_then(|v| v.as_integer())
    {
        prefs.cert_days = Some(d.clamp(7, 365));
    }
    prefs
}

fn load_config_doc(dir: &Path) -> Result<Option<toml_edit::DocumentMut>> {
    let path = dir.join("config.toml");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .with_context(|| format!("invalid TOML in {}", path.display()))?;
    Ok(Some(doc))
}

pub fn try_read_storage_prefs(dir: &Path) -> Result<StoragePrefs> {
    let mut prefs = StoragePrefs::default();
    let Some(doc) = load_config_doc(dir)? else {
        return Ok(prefs);
    };
    if let Some(d) = doc
        .get("storage")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("retention_days"))
        .and_then(|v| v.as_integer())
        && d >= 0
    {
        prefs.retention_days = d as u64;
    }
    Ok(prefs)
}

pub fn read_hook_prefs(dir: &Path) -> HookPrefs {
    let mut prefs = HookPrefs::default();
    let Ok(raw) = fs::read_to_string(dir.join("config.toml")) else {
        return prefs;
    };
    let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
        return prefs;
    };
    if let Some(arr) = doc
        .get("hooks")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("on_incoming"))
        .and_then(|v| v.as_array())
    {
        prefs.on_incoming = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
    }
    prefs
}

/// Remove artifact directories whose modification time is older than `retention_days`.
pub fn purge_old_artifacts(dir: &Path, retention_days: u64) -> usize {
    if retention_days == 0 {
        return 0;
    }
    let root = dir.join("artifacts");
    let Ok(entries) = fs::read_dir(&root) else {
        return 0;
    };
    let max_age = Duration::from_secs(retention_days.saturating_mul(86_400));
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = p.metadata()
            && let Ok(modified) = meta.modified()
            && let Ok(age) = modified.elapsed()
            && age > max_age
            && ((p.is_dir() && fs::remove_dir_all(&p).is_ok())
                || (p.is_file() && fs::remove_file(&p).is_ok()))
        {
            removed += 1;
        }
    }
    removed
}

pub fn read_node_prefs(dir: &Path) -> NodePrefs {
    let mut prefs = NodePrefs::default();
    let Ok(raw) = fs::read_to_string(dir.join("config.toml")) else {
        return prefs;
    };
    let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
        return prefs;
    };
    let Some(tbl) = doc.get("node").and_then(|v| v.as_table()) else {
        return prefs;
    };
    if let Some(d) = tbl.get("description").and_then(|v| v.as_str()) {
        prefs.description = Some(d.to_owned());
    }
    if let Some(arr) = tbl.get("tags").and_then(|v| v.as_array()) {
        prefs.tags = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
    }
    if let Some(arr) = tbl.get("agents").and_then(|v| v.as_array()) {
        prefs.agents = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
    }
    prefs
}

pub fn list_agents(dir: &Path) -> Result<Vec<String>> {
    let (_, node, _) = read_cluster_meta(dir)?;
    let auth_bytes = fs::read(dir.join("authorized.json"))?;
    let auth_map: BTreeMap<String, Value> = serde_json::from_slice(&auth_bytes)?;
    let prefix = format!("{node}-");
    Ok(auth_map
        .keys()
        .filter_map(|k| k.strip_prefix(&prefix).map(str::to_owned))
        .collect())
}

fn validate_agent_name(agent: &str) -> Result<()> {
    ensure!(valid_node_name(agent), "invalid agent name: {agent}");
    ensure!(
        !RESERVED_AGENT_NAMES.contains(&agent),
        "reserved agent name: {agent}"
    );
    Ok(())
}

pub fn read_retired_mailboxes(dir: &Path) -> BTreeSet<String> {
    let Ok(bytes) = fs::read(dir.join(RETIRED_FILE)) else {
        return BTreeSet::new();
    };
    serde_json::from_slice::<Vec<String>>(&bytes)
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn write_retired_mailboxes(dir: &Path, retired: &BTreeSet<String>) -> Result<()> {
    let list: Vec<&str> = retired.iter().map(String::as_str).collect();
    write_private(
        &dir.join(RETIRED_FILE),
        &serde_json::to_vec_pretty(&list)?,
        true,
    )
}

pub fn add_agent(dir: &Path, agent: &str) -> Result<Value> {
    require_v1_management(dir)?;
    validate_agent_name(agent)?;
    let cfg_path = dir.join("config.toml");
    let mut doc = load_config_doc(dir)?.unwrap_or_default();
    let (_, node, _) = read_cluster_meta(dir)?;
    let actor = format!("{node}-{agent}");
    let auth_path = dir.join("authorized.json");
    let mut auth_map: BTreeMap<String, Value> = serde_json::from_slice(&fs::read(&auth_path)?)?;
    if !auth_map.contains_key(&actor) {
        let key_anchor = dir.join(format!("{agent}.json"));
        let pubkey = create_ipc_key(&key_anchor, &actor)?;
        auth_map.insert(actor.clone(), json!(pubkey));
        write_private(&auth_path, &serde_json::to_vec_pretty(&auth_map)?, true)?;
    }
    let mut retired = read_retired_mailboxes(dir);
    if retired.remove(&actor) {
        write_retired_mailboxes(dir, &retired)?;
    }
    if !doc.contains_key("node") || !doc["node"].is_table() {
        doc["node"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let mut agents = read_node_prefs(dir).effective_agents();
    if !agents.iter().any(|a| a == agent) {
        agents.push(agent.to_owned());
    }
    let mut arr = toml_edit::Array::new();
    for a in &agents {
        arr.push(a.as_str());
    }
    doc["node"]["agents"] = toml_edit::value(arr);
    write_private(&cfg_path, doc.to_string().as_bytes(), true)?;
    Ok(json!({
        "agent": agent,
        "mailbox": actor,
        "agents": agents,
    }))
}

pub fn remove_agent(dir: &Path, agent: &str) -> Result<Value> {
    require_v1_management(dir)?;
    validate_agent_name(agent)?;
    let cfg_path = dir.join("config.toml");
    let mut doc = load_config_doc(dir)?.unwrap_or_default();
    let (_, node, _) = read_cluster_meta(dir)?;
    let actor = format!("{node}-{agent}");
    let auth_path = dir.join("authorized.json");
    let mut auth_map: BTreeMap<String, Value> = serde_json::from_slice(&fs::read(&auth_path)?)?;
    let removed = auth_map.remove(&actor).is_some();
    if removed {
        write_private(&auth_path, &serde_json::to_vec_pretty(&auth_map)?, true)?;
        let mut retired = read_retired_mailboxes(dir);
        if retired.insert(actor.clone()) {
            write_retired_mailboxes(dir, &retired)?;
        }
    }
    let _ = fs::remove_file(dir.join(format!("{agent}.json")));
    let _ = fs::remove_file(dir.join(format!("{agent}.json.session.key")));
    let _ = fs::remove_file(dir.join(format!("{agent}.session.key")));
    let mut agents = read_node_prefs(dir).effective_agents();
    agents.retain(|a| a != agent);
    if !doc.contains_key("node") || !doc["node"].is_table() {
        doc["node"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let mut arr = toml_edit::Array::new();
    for a in &agents {
        arr.push(a.as_str());
    }
    doc["node"]["agents"] = toml_edit::value(arr);
    write_private(&cfg_path, doc.to_string().as_bytes(), true)?;
    Ok(json!({
        "agent": agent,
        "mailbox": actor,
        "removed": removed,
        "agents": agents,
    }))
}

/// Resolve the per-agent local IPC configuration path for `--dir` + optional `--as`.
/// Creates `<agent>.json` on demand if the agent is registered in `authorized.json`.
pub fn resolve_client_config_path(dir: &Path, agent: Option<&str>) -> Result<PathBuf> {
    let (_, node, _) = read_cluster_meta(dir)?;
    let picked = agent
        .map(str::to_owned)
        .or_else(|| std::env::var("UAL_AGENT").ok().filter(|s| !s.is_empty()))
        .or_else(|| read_node_prefs(dir).effective_agents().into_iter().next())
        .unwrap_or_else(|| "codex".to_owned());
    ensure!(valid_node_name(&picked), "invalid agent name: {picked}");
    let actor = format!("{node}-{picked}");
    let cfg_path = dir.join(format!("{picked}.json"));
    if !cfg_path.is_file() {
        let auth_bytes = fs::read(dir.join("authorized.json"))?;
        let auth_map: BTreeMap<String, Value> = serde_json::from_slice(&auth_bytes)?;
        ensure!(
            auth_map.contains_key(&actor),
            "unknown agent '{picked}' (run: un-agent-link agent add {picked})"
        );
        let cfg = json!({
            "actor": actor,
            "ipc": true,
            "sessions": [actor],
        });
        write_private(&cfg_path, &serde_json::to_vec_pretty(&cfg)?, true)?;
    }
    Ok(cfg_path)
}

#[cfg(feature = "gui")]
pub fn read_ui_theme(dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(dir.join("config.toml")).ok()?;
    let doc = raw.parse::<toml_edit::DocumentMut>().ok()?;
    doc.get("ui")?
        .as_table()?
        .get("theme")?
        .as_str()
        .map(str::to_owned)
}

#[cfg(feature = "gui")]
pub fn write_ui_theme(dir: &Path, theme: &str) -> Result<()> {
    let path = dir.join("config.toml");
    let mut doc = load_config_doc(dir)?.unwrap_or_default();
    if !doc.contains_key("ui") || !doc["ui"].is_table() {
        doc["ui"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    doc["ui"]["theme"] = toml_edit::value(theme);
    write_private(&path, doc.to_string().as_bytes(), true)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NetworkPrefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connect: Vec<String>,
    #[serde(default = "default_true_bool")]
    pub multicast: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast_interface: Option<String>,
}

fn default_true_bool() -> bool {
    true
}

impl NetworkPrefs {
    fn is_default(&self) -> bool {
        self.listen.is_none()
            && self.connect.is_empty()
            && self.multicast
            && self.multicast_address.is_none()
            && self.multicast_interface.is_none()
    }
}

fn read_network_prefs(dir: &Path) -> NetworkPrefs {
    let mut net = NetworkPrefs {
        multicast: true,
        ..Default::default()
    };
    let Ok(raw) = fs::read_to_string(dir.join("config.toml")) else {
        return net;
    };
    let Ok(doc) = raw.parse::<toml_edit::DocumentMut>() else {
        return net;
    };
    let Some(tbl) = doc.get("network").and_then(|v| v.as_table()) else {
        return net;
    };
    if let Some(s) = tbl.get("listen").and_then(|v| v.as_str()) {
        net.listen = Some(s.to_owned());
    }
    if let Some(arr) = tbl.get("connect").and_then(|v| v.as_array()) {
        net.connect = arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
    }
    if let Some(b) = tbl.get("multicast").and_then(|v| v.as_bool()) {
        net.multicast = b;
    }
    if let Some(s) = tbl.get("multicast_address").and_then(|v| v.as_str()) {
        net.multicast_address = Some(s.to_owned());
    }
    if let Some(s) = tbl.get("multicast_interface").and_then(|v| v.as_str()) {
        net.multicast_interface = Some(s.to_owned());
    }
    net
}

fn write_config_toml(
    dir: &Path,
    reply_language: Option<&str>,
    node_prefs: &NodePrefs,
    net: &NetworkPrefs,
) -> Result<()> {
    let mut doc = toml_edit::DocumentMut::new();
    if let Some(lang) = reply_language {
        doc["reply_language"] = toml_edit::value(lang);
    }
    if !node_prefs.is_empty() {
        let mut t = toml_edit::Table::new();
        if let Some(d) = &node_prefs.description {
            t["description"] = toml_edit::value(d.as_str());
        }
        if !node_prefs.tags.is_empty() {
            let mut arr = toml_edit::Array::new();
            for tag in &node_prefs.tags {
                arr.push(tag.as_str());
            }
            t["tags"] = toml_edit::value(arr);
        }
        doc["node"] = toml_edit::Item::Table(t);
    }
    let mut notif = toml_edit::Table::new();
    notif["claude_channel"] = toml_edit::value(false);
    doc["notifications"] = toml_edit::Item::Table(notif);

    if !net.is_default() {
        let mut t = toml_edit::Table::new();
        if let Some(l) = &net.listen {
            t["listen"] = toml_edit::value(l.as_str());
        }
        if !net.connect.is_empty() {
            let mut arr = toml_edit::Array::new();
            for c in &net.connect {
                arr.push(c.as_str());
            }
            t["connect"] = toml_edit::value(arr);
        }
        if !net.multicast {
            t["multicast"] = toml_edit::value(false);
        }
        if let Some(a) = &net.multicast_address {
            t["multicast_address"] = toml_edit::value(a.as_str());
        }
        if let Some(i) = &net.multicast_interface {
            t["multicast_interface"] = toml_edit::value(i.as_str());
        }
        doc["network"] = toml_edit::Item::Table(t);
    }
    write_private(&dir.join("config.toml"), doc.to_string().as_bytes(), true)
}

/// Build runtime daemon `Config` directly from `ca.pem`, `node.pem`, `authorized.json`,
/// and optional overrides in `config.toml` (no redundant `node.json` needed).
pub(crate) fn load_daemon_config(
    dir: &Path,
    cli_listen: Option<String>,
    cli_connect: Vec<String>,
    cli_no_multicast: bool,
    cli_multicast_address: Option<String>,
    cli_multicast_interface: Option<String>,
) -> Result<crate::Config> {
    let (cluster_id, node, _) = read_cluster_meta(dir)?;
    let auth_bytes = fs::read(dir.join("authorized.json"))
        .with_context(|| format!("missing authorized.json in {}", dir.display()))?;
    let auth_map: BTreeMap<String, Value> = serde_json::from_slice(&auth_bytes)?;
    let mut owners = BTreeMap::new();
    for mailbox in auth_map.keys() {
        owners.insert(mailbox.clone(), node.clone());
    }
    let mut net = read_network_prefs(dir);
    if let Some(l) = cli_listen {
        net.listen = Some(l);
    }
    if !cli_connect.is_empty() {
        net.connect = cli_connect;
    }
    if cli_no_multicast {
        net.multicast = false;
    }
    if let Some(a) = cli_multicast_address {
        net.multicast_address = Some(a);
    }
    if let Some(i) = cli_multicast_interface {
        net.multicast_interface = Some(i);
    }
    let sessions: Vec<String> = owners.keys().cloned().collect();
    let cluster = crate::daemon::network::Cluster {
        id: cluster_id,
        node,
        owners,
        listen: net.listen,
        connect: net.connect,
        multicast: net.multicast,
        multicast_address: net.multicast_address,
        multicast_interface: net.multicast_interface,
    };
    Ok(crate::Config {
        digest: Vec::new(),
        reply_language: None,
        client: None,
        actor: String::new(),
        #[cfg(any(unix, windows))]
        app: None,
        sessions,
        ipc: true,
        zenoh: Some(crate::daemon::network::Endpoint::Cluster(cluster)),
    })
}
#[allow(clippy::too_many_arguments)]
fn write_node_configs(
    dir: &Path,
    cluster_id: &str,
    node: &str,
    reply_language: Option<&str>,
    node_prefs: &NodePrefs,
    listen: Option<&str>,
    connect: &[String],
    multicast: bool,
    multicast_address: Option<&str>,
    multicast_interface: Option<&str>,
) -> Result<()> {
    let mut owners = BTreeMap::new();
    let mut session_pubkeys = BTreeMap::new();
    for app in APPS {
        let actor = format!("{node}-{app}");
        owners.insert(actor.clone(), node.to_owned());
        let mut cfg = json!({
            "actor": actor,
            "ipc": true,
            "sessions": [actor],
        });
        if let Some(lang) = reply_language {
            cfg["reply_language"] = json!(lang);
        }
        let cfg_path = dir.join(format!("{app}.json"));
        write_private(&cfg_path, &serde_json::to_vec_pretty(&cfg)?, true)?;
        let pubkey = create_ipc_key(&cfg_path, &actor)?;
        session_pubkeys.insert(actor, pubkey);
    }
    write_private(
        &dir.join("authorized.json"),
        &serde_json::to_vec_pretty(&session_pubkeys)?,
        true,
    )?;

    // Operator key for local daemon status/control
    let ops_path = dir.join("ops");
    write_private(
        &ops_path,
        &serde_json::to_vec_pretty(&json!({
            "actor": "ops",
            "ipc": true,
            "sessions": ["ops"]
        }))?,
        true,
    )?;
    let ops_pub = create_ipc_key(&ops_path, "ops")?;
    let mut ops_map = BTreeMap::new();
    ops_map.insert("ops", ops_pub);
    write_private(
        &dir.join("operators.json"),
        &serde_json::to_vec_pretty(&ops_map)?,
        true,
    )?;

    let net_prefs = NetworkPrefs {
        listen: listen.map(str::to_owned),
        connect: connect.to_vec(),
        multicast,
        multicast_address: multicast_address.map(str::to_owned),
        multicast_interface: multicast_interface.map(str::to_owned),
    };
    write_config_toml(dir, reply_language, node_prefs, &net_prefs)?;
    let _ = (cluster_id, owners);
    Ok(())
}

fn create_ipc_key(cfg_path: &Path, actor: &str) -> Result<Vec<u8>> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("cannot generate Ed25519 IPC key"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid Ed25519 IPC key"))?;
    use ring::signature::KeyPair as _;
    let pub_bytes = pair.public_key().as_ref().to_vec();
    let mut key_file = cfg_path.as_os_str().to_os_string();
    key_file.push(".session.key");
    let key_path = PathBuf::from(key_file);
    #[cfg(windows)]
    {
        let blob = crate::daemon::windows::protect(&format!("session/{actor}"), pkcs8.as_ref())
            .map_err(anyhow::Error::msg)?;
        write_private(&key_path, &blob, true)?;
    }
    #[cfg(unix)]
    {
        let _ = actor;
        write_private(&key_path, pkcs8.as_ref(), true)?;
    }
    Ok(pub_bytes)
}

#[derive(Clone, Debug, Default)]
pub struct InitOptions {
    pub dir: Option<PathBuf>,
    pub node: Option<String>,
    pub reply_language: Option<String>,
    pub tags: Vec<String>,
    pub description: Option<String>,
    pub listen: Option<String>,
    pub connect: Vec<String>,
    pub multicast: bool,
    pub multicast_address: Option<String>,
    pub multicast_interface: Option<String>,
}

/// Initialize a new cluster on the first machine.
pub fn init_cluster(opts: InitOptions) -> Result<Value> {
    let dir = match opts.dir {
        Some(d) => d,
        None => default_dir()?,
    };
    let node = opts.node.unwrap_or_else(default_node_name);
    ensure!(
        valid_node_name(&node),
        "node name must be 1..32 lowercase ASCII letters, digits or hyphens"
    );
    ensure!(
        !is_cluster_dir(&dir) && !dir.join("node.json").exists(),
        "profile already exists at {}",
        dir.display()
    );
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }

    let cluster_id = hex_encode(&random_bytes::<8>()?);
    let now = crate::now();
    let ca_key = KeyPair::generate_for(&PKCS_ED25519)?;
    let ca_cert = ca_params(&cluster_id, now)?.self_signed(&ca_key)?;
    let ca_pem = ca_cert.pem();

    let node_key = KeyPair::generate_for(&PKCS_ED25519)?;
    let pub_b64 = B64.encode(node_key.public_key_raw());
    let node_pem = sign_public_key_with_ca(&ca_key, &cluster_id, &node, &pub_b64, now)?;

    store_keypair(&dir, CA_KEY_FILE, "ca", &cluster_id, &ca_key)?;
    store_keypair(&dir, NODE_KEY_FILE, "node", &node, &node_key)?;
    write_private(&dir.join("ca.pem"), ca_pem.as_bytes(), true)?;
    write_private(&dir.join("node.pem"), node_pem.as_bytes(), true)?;

    let revoked = RevocationList::sign(&cluster_id, 0, BTreeSet::new(), &ca_key)?;
    revoked.save(&dir)?;

    let node_prefs = NodePrefs {
        tags: opts.tags,
        description: opts.description,
        agents: Vec::new(),
    };
    write_node_configs(
        &dir,
        &cluster_id,
        &node,
        opts.reply_language.as_deref(),
        &node_prefs,
        opts.listen.as_deref(),
        &opts.connect,
        opts.multicast,
        opts.multicast_address.as_deref(),
        opts.multicast_interface.as_deref(),
    )?;

    Ok(json!({
        "dir": dir.display().to_string(),
        "cluster_id": cluster_id,
        "node": node,
        "admin": true,
        "mailboxes": APPS.iter().map(|a| format!("{node}-{a}")).collect::<Vec<_>>(),
    }))
}

pub fn read_cluster_meta(dir: &Path) -> Result<(String, String, bool)> {
    let ca_bytes = fs::read(dir.join("ca.pem"))
        .with_context(|| format!("no cluster profile found at {}", dir.display()))?;
    let ca_cn = extract_cn(&ca_bytes)?;
    let id = ca_cn
        .strip_prefix("ual-cluster-")
        .filter(|s| valid_cluster_id(s))
        .context("ca.pem is not a U.N. AgentLink cluster CA")?
        .to_owned();
    let node_bytes = fs::read(dir.join("node.pem"))
        .with_context(|| format!("missing node.pem at {}", dir.display()))?;
    let node = extract_cn(&node_bytes)?;
    ensure!(valid_node_name(&node), "invalid node name in node.pem");
    let is_admin = dir.join(CA_KEY_FILE).is_file();
    Ok((id, node, is_admin))
}

/// Revoke a node from the cluster (requires admin CA key).
pub fn revoke_node(dir: &Path, target: &str) -> Result<Value> {
    require_v1_management(dir)?;
    let (cluster_id, my_node, is_admin) = read_cluster_meta(dir)?;
    ensure!(
        is_admin,
        "only an admin node with the cluster CA key can revoke"
    );
    ensure!(valid_node_name(target), "invalid target node name");
    ensure!(target != my_node, "cannot revoke self");

    let ca_key = load_keypair(dir, CA_KEY_FILE, "ca", &cluster_id)?;
    let current = RevocationList::load(dir, &cluster_id)?.unwrap_or_else(|| RevocationList {
        cluster_id: cluster_id.clone(),
        revision: 0,
        nodes: BTreeSet::new(),
        signature: String::new(),
    });
    let mut nodes = current.nodes;
    nodes.insert(target.to_owned());
    let next = RevocationList::sign(&cluster_id, current.revision + 1, nodes, &ca_key)?;
    next.save(dir)?;
    Ok(json!({
        "cluster_id": cluster_id,
        "revoked": target,
        "revision": next.revision,
        "total_revoked": next.nodes.len(),
    }))
}

/// Run a comprehensive local & cluster health diagnostic (`un-agent-link doctor`).
pub fn doctor(dir: &Path) -> Result<Value> {
    let profile = status(dir)?;
    let node_prefs = read_node_prefs(dir);
    let net_prefs = read_network_prefs(dir);
    let sock = crate::daemon::socket(&dir.join("node.pem"));
    let ops_path = dir.join("ops");
    let ops_key = crate::daemon::auth::load(&ops_path, "ops").ok();
    let daemon_status = match ops_key
        .as_ref()
        .ok_or("operator key missing".to_owned())
        .and_then(|key| {
            crate::daemon::request(
                &sock,
                key,
                "ops",
                &un_agent_link::sqlite::control::Operator::Status {},
                Duration::ZERO,
            )
        }) {
        Ok((val, _)) => json!({"running": true, "operator": val}),
        Err(e) => json!({"running": false, "reason": e}),
    };

    let (notification_adapters, adapter_issues, health) = if daemon_status["running"] == true
        && let Some(key) = ops_key.as_ref()
    {
        let act = crate::daemon::request(
            &sock,
            key,
            "ops",
            &un_agent_link::sqlite::control::Operator::Activity {},
            Duration::ZERO,
        )
        .ok()
        .map(|(v, _)| v);
        (
            act.as_ref()
                .and_then(|v| v.get("notification_adapters").cloned())
                .unwrap_or_else(|| json!([])),
            act.as_ref()
                .and_then(|v| v.get("adapter_issues").cloned())
                .unwrap_or_else(|| json!([])),
            act.as_ref()
                .and_then(|v| v.get("health").cloned())
                .unwrap_or_else(|| json!("offline")),
        )
    } else {
        let configured: Vec<String> = read_notification_prefs(dir)
            .into_iter()
            .filter_map(|(k, v)| v.enabled.then_some(k))
            .collect();
        (json!(configured), json!([]), json!("offline"))
    };

    let codex_path = dir.join("codex.json");
    let discovery = if daemon_status["running"] == true {
        let actor = format!("{}-codex", profile["node"].as_str().unwrap_or_default());
        match crate::daemon::auth::load(&codex_path, &actor).and_then(|key| {
            crate::daemon::request(
                &sock,
                &key,
                &actor,
                &un_agent_link::protocol::Call::Participants {
                    session_tags: None,
                    compact: None,
                    role: None,
                    notifications: None,
                },
                Duration::ZERO,
            )
        }) {
            Ok((val, _)) => val,
            Err(e) => json!({"error": e}),
        }
    } else {
        json!({"skipped": "daemon not running"})
    };

    Ok(json!({
        "profile": profile,
        "capabilities": node_prefs,
        "network": net_prefs,
        "health": health,
        "notification_adapters": notification_adapters,
        "adapter_issues": adapter_issues,
        "daemon": daemon_status,
        "discovery": discovery,
    }))
}

/// Inspect local cluster profile status.
pub fn status(dir: &Path) -> Result<Value> {
    let (cluster_id, node, is_admin) = read_cluster_meta(dir)?;
    let revoked = RevocationList::load(dir, &cluster_id)?;
    let days_left = cert_days_left(dir)?;
    let epoch = CertEpoch::load(dir, &cluster_id)?.map_or(0, |e| e.epoch);
    Ok(json!({
        "dir": dir.display().to_string(),
        "cluster_id": cluster_id,
        "node": node,
        "admin": is_admin,
        "certificate_days_left": days_left,
        "cert_epoch": epoch,
        "revoked_nodes": revoked.map(|r| r.nodes).unwrap_or_default(),
        "mailboxes": APPS.iter().map(|a| format!("{node}-{a}")).collect::<Vec<_>>(),
    }))
}

// ============================================================================
// Wire protocol for zero-ceremony onboarding (Invite Code & One-Click Approve)
// ============================================================================

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Beacon {
    ProbeInvite,
    Invite {
        cluster_id: String,
        admin_node: String,
        tcp_port: u16,
    },
    JoinWait {
        node: String,
        tcp_port: u16,
        confirm_code: String,
    },
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireMessage {
    Hello {
        node: String,
        csr_pem: String,
        client_nonce: String,
    },
    Challenge {
        server_nonce: String,
        cluster_id: String,
        admin_node: String,
        server_mac: String,
    },
    Auth {
        client_mac: String,
    },
    Issued {
        cluster_id: String,
        ca_pem: String,
        node_pem: String,
        mac: String,
    },
    Error {
        message: String,
    },
}

async fn write_frame(stream: &mut TcpStream, msg: &WireMessage) -> Result<()> {
    let data = serde_json::to_vec(msg)?;
    ensure!(data.len() <= MAX_FRAME, "frame too large");
    stream.write_all(&(data.len() as u32).to_be_bytes()).await?;
    stream.write_all(&data).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> Result<WireMessage> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(len > 0 && len <= MAX_FRAME, "invalid frame size");
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

fn all_beacon_ips(explicit: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
    if let Some(ip) = explicit {
        return vec![ip];
    }
    let mut ips: Vec<Ipv4Addr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|iface| match iface.ip() {
            std::net::IpAddr::V4(v4) if v4.is_private() => Some(v4),
            _ => None,
        })
        .collect();
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        ips.push(Ipv4Addr::LOCALHOST);
    }
    ips
}

fn beacon_recv_socket(ips: &[Ipv4Addr], port: u16) -> Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    s.set_reuse_address(true)?;
    s.set_multicast_loop_v4(true)?;
    #[cfg(target_os = "linux")]
    s.set_multicast_all_v4(false)?;
    s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    let mut joined = false;
    for ip in ips {
        if s.join_multicast_v4(BEACON_GROUP.ip(), ip).is_ok() {
            joined = true;
        }
    }
    ensure!(joined, "failed to join multicast group on any interface");
    s.set_read_timeout(Some(Duration::from_millis(150)))?;
    Ok(s.into())
}

fn beacon_send_socket() -> Result<Socket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    s.set_reuse_address(true)?;
    s.set_multicast_ttl_v4(1)?;
    s.set_multicast_loop_v4(true)?;
    s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    Ok(s)
}

pub struct InviteOptions {
    pub dir: PathBuf,
    pub ttl: Duration,
    pub max_uses: u32,
    pub bind_ip: Option<Ipv4Addr>,
    pub code: Option<String>,
    pub multicast: bool,
}

/// Run an invite server that accepts join requests authenticated by a 6-digit code.
pub async fn run_invite_server(
    opts: InviteOptions,
    on_ready: impl FnOnce(&str, SocketAddr),
) -> Result<Vec<String>> {
    require_v1_management(&opts.dir)?;
    let (cluster_id, admin_node, is_admin) = read_cluster_meta(&opts.dir)?;
    ensure!(
        is_admin,
        "only an admin node with ca.key can create invites"
    );
    let ca_key = Arc::new(load_keypair(&opts.dir, CA_KEY_FILE, "ca", &cluster_id)?);
    let ca_pem = Arc::new(fs::read_to_string(opts.dir.join("ca.pem"))?);

    let display_code = match opts.code {
        Some(c) => {
            let norm = normalize_invite_code(&c)?;
            format!("{}-{}", &norm[..3], &norm[3..])
        }
        None => generate_invite_code()?,
    };
    let code_digits = normalize_invite_code(&display_code)?;
    let key = Arc::new(derive_code_key(&code_digits));

    let bind_addr = SocketAddr::V4(SocketAddrV4::new(
        opts.bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
        0,
    ));
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    on_ready(&display_code, local_addr);

    let beacon_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let beacon_handle = if opts.multicast {
        let stop = beacon_stop.clone();
        let ips = all_beacon_ips(opts.bind_ip);
        let payload = serde_json::to_vec(&Beacon::Invite {
            cluster_id: cluster_id.clone(),
            admin_node: admin_node.clone(),
            tcp_port: local_addr.port(),
        })?;
        Some(std::thread::spawn(move || {
            let send_sock = beacon_send_socket().ok();
            let recv_sock = beacon_recv_socket(&ips, BEACON_GROUP.port()).ok();
            let dst = BEACON_GROUP.into();
            let mut last_broadcast = Instant::now() - Duration::from_secs(1);
            let mut buf = [0u8; 512];
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Some(ref sock) = send_sock
                    && last_broadcast.elapsed() >= Duration::from_millis(500)
                {
                    for ip in &ips {
                        if sock.set_multicast_if_v4(ip).is_ok() {
                            let _ = sock.send_to(&payload, &dst);
                        }
                    }
                    last_broadcast = Instant::now();
                }
                if let Some(ref rsock) = recv_sock {
                    if let Ok((n, src)) = rsock.recv_from(&mut buf)
                        && let Ok(Beacon::ProbeInvite) = serde_json::from_slice(&buf[..n])
                    {
                        let _ = rsock.send_to(&payload, src);
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
        }))
    } else {
        None
    };

    let deadline = tokio::time::Instant::now() + opts.ttl;
    let joined = Arc::new(Mutex::new(Vec::<String>::new()));
    let failures = Arc::new(Mutex::new(0u32));

    loop {
        if joined.lock().await.len() as u32 >= opts.max_uses {
            break;
        }
        if *failures.lock().await >= MAX_FAILED_ATTEMPTS {
            beacon_stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(h) = beacon_handle {
                let _ = h.join();
            }
            anyhow::bail!("invite revoked after too many failed attempts");
        }
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        let accepted =
            tokio::time::timeout(remain.min(Duration::from_millis(300)), listener.accept()).await;
        let Ok(Ok((mut stream, _peer_addr))) = accepted else {
            continue;
        };
        let ca_key = ca_key.clone();
        let ca_pem = ca_pem.clone();
        let key = key.clone();
        let cluster_id = cluster_id.clone();
        let admin_node = admin_node.clone();
        let joined = joined.clone();
        let failures = failures.clone();

        let _ = handle_invite_client(
            &mut stream,
            &ca_key,
            &ca_pem,
            &key,
            &cluster_id,
            &admin_node,
            &joined,
            &failures,
        )
        .await;
    }

    beacon_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(h) = beacon_handle {
        let _ = h.join();
    }
    let result = joined.lock().await.clone();
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
async fn handle_invite_client(
    stream: &mut TcpStream,
    ca_key: &KeyPair,
    ca_pem: &str,
    key: &hmac::Key,
    cluster_id: &str,
    admin_node: &str,
    joined: &Mutex<Vec<String>>,
    failures: &Mutex<u32>,
) -> Result<()> {
    let WireMessage::Hello {
        node,
        csr_pem,
        client_nonce,
    } = tokio::time::timeout(Duration::from_secs(10), read_frame(stream)).await??
    else {
        let _ = write_frame(
            stream,
            &WireMessage::Error {
                message: "expected hello".into(),
            },
        )
        .await;
        return Ok(());
    };
    if !valid_node_name(&node) || node == admin_node {
        let _ = write_frame(
            stream,
            &WireMessage::Error {
                message: "invalid or duplicate node name".into(),
            },
        )
        .await;
        return Ok(());
    }
    let server_nonce = hex_encode(&random_bytes::<16>()?);
    let server_mac = compute_mac(
        key,
        &[
            b"server",
            server_nonce.as_bytes(),
            client_nonce.as_bytes(),
            cluster_id.as_bytes(),
            admin_node.as_bytes(),
        ],
    );
    write_frame(
        stream,
        &WireMessage::Challenge {
            server_nonce: server_nonce.clone(),
            cluster_id: cluster_id.to_owned(),
            admin_node: admin_node.to_owned(),
            server_mac,
        },
    )
    .await?;

    let WireMessage::Auth { client_mac } =
        tokio::time::timeout(Duration::from_secs(10), read_frame(stream)).await??
    else {
        return Ok(());
    };
    let ok = verify_mac(
        key,
        &client_mac,
        &[
            b"client",
            client_nonce.as_bytes(),
            server_nonce.as_bytes(),
            node.as_bytes(),
            csr_pem.as_bytes(),
        ],
    );
    if !ok {
        *failures.lock().await += 1;
        let _ = write_frame(
            stream,
            &WireMessage::Error {
                message: "invalid invite code".into(),
            },
        )
        .await;
        return Ok(());
    }

    let node_pem = sign_public_key_with_ca(ca_key, cluster_id, &node, &csr_pem, crate::now())?;
    let mac = compute_mac(
        key,
        &[
            b"issued",
            client_nonce.as_bytes(),
            server_nonce.as_bytes(),
            cluster_id.as_bytes(),
            ca_pem.as_bytes(),
            node_pem.as_bytes(),
        ],
    );
    write_frame(
        stream,
        &WireMessage::Issued {
            cluster_id: cluster_id.to_owned(),
            ca_pem: ca_pem.to_owned(),
            node_pem,
            mac,
        },
    )
    .await?;
    joined.lock().await.push(node);
    Ok(())
}

#[derive(Clone, Debug)]
pub struct JoinOptions {
    pub dir: Option<PathBuf>,
    pub node: Option<String>,
    pub code: String,
    pub host: Option<SocketAddr>,
    pub timeout: Duration,
    pub reply_language: Option<String>,
    pub tags: Vec<String>,
    pub description: Option<String>,
    pub listen: Option<String>,
    pub connect: Vec<String>,
    pub multicast: bool,
    pub multicast_address: Option<String>,
    pub multicast_interface: Option<String>,
    pub beacon_ip: Option<Ipv4Addr>,
}

/// Discover an inviting admin on the LAN (or connect to an explicit host) and join using a 6-digit code.
pub async fn join_with_code(opts: JoinOptions) -> Result<Value> {
    let dir = match opts.dir {
        Some(d) => d,
        None => default_dir()?,
    };
    let node = opts.node.unwrap_or_else(default_node_name);
    ensure!(
        valid_node_name(&node),
        "node name must be 1..32 lowercase ASCII letters, digits or hyphens"
    );
    ensure!(
        !is_cluster_dir(&dir) && !dir.join("node.json").exists(),
        "profile already exists at {}",
        dir.display()
    );
    let code_digits = normalize_invite_code(&opts.code)?;
    let key = derive_code_key(&code_digits);

    let target = match opts.host {
        Some(addr) => addr,
        None => {
            let ips = all_beacon_ips(opts.beacon_ip);
            let timeout = opts.timeout;
            tokio::task::spawn_blocking(move || discover_invite_beacon(&ips, timeout)).await??
        }
    };

    let mut stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target))
        .await
        .context("timed out connecting to inviting node")??;
    let detected_lan_iface = stream.local_addr().ok().and_then(|a| match a.ip() {
        std::net::IpAddr::V4(v4) if v4.is_private() => Some(v4.to_string()),
        _ => None,
    });

    let node_key = KeyPair::generate_for(&PKCS_ED25519)?;
    let csr_pem = B64.encode(node_key.public_key_raw());
    let client_nonce = hex_encode(&random_bytes::<16>()?);

    write_frame(
        &mut stream,
        &WireMessage::Hello {
            node: node.clone(),
            csr_pem: csr_pem.clone(),
            client_nonce: client_nonce.clone(),
        },
    )
    .await?;

    let challenge =
        tokio::time::timeout(Duration::from_secs(10), read_frame(&mut stream)).await??;
    let (server_nonce, cluster_id, admin_node) = match challenge {
        WireMessage::Challenge {
            server_nonce,
            cluster_id,
            admin_node,
            server_mac,
        } => {
            ensure!(
                verify_mac(
                    &key,
                    &server_mac,
                    &[
                        b"server",
                        server_nonce.as_bytes(),
                        client_nonce.as_bytes(),
                        cluster_id.as_bytes(),
                        admin_node.as_bytes(),
                    ],
                ),
                "invite code mismatch or untrusted server"
            );
            (server_nonce, cluster_id, admin_node)
        }
        WireMessage::Error { message } => anyhow::bail!("join rejected: {message}"),
        _ => anyhow::bail!("unexpected response during join"),
    };

    let client_mac = compute_mac(
        &key,
        &[
            b"client",
            client_nonce.as_bytes(),
            server_nonce.as_bytes(),
            node.as_bytes(),
            csr_pem.as_bytes(),
        ],
    );
    write_frame(&mut stream, &WireMessage::Auth { client_mac }).await?;

    let issued = tokio::time::timeout(Duration::from_secs(10), read_frame(&mut stream)).await??;
    let (issued_cluster, ca_pem, node_pem) = match issued {
        WireMessage::Issued {
            cluster_id: cid,
            ca_pem,
            node_pem,
            mac,
        } => {
            ensure!(cid == cluster_id, "cluster id mismatch");
            ensure!(
                verify_mac(
                    &key,
                    &mac,
                    &[
                        b"issued",
                        client_nonce.as_bytes(),
                        server_nonce.as_bytes(),
                        cid.as_bytes(),
                        ca_pem.as_bytes(),
                        node_pem.as_bytes(),
                    ],
                ),
                "certificate integrity check failed"
            );
            (cid, ca_pem, node_pem)
        }
        WireMessage::Error { message } => anyhow::bail!("join rejected: {message}"),
        _ => anyhow::bail!("unexpected certificate response"),
    };

    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    store_keypair(&dir, NODE_KEY_FILE, "node", &node, &node_key)?;
    write_private(&dir.join("ca.pem"), ca_pem.as_bytes(), true)?;
    write_private(&dir.join("node.pem"), node_pem.as_bytes(), true)?;
    let node_prefs = NodePrefs {
        tags: opts.tags,
        description: opts.description,
        agents: Vec::new(),
    };
    let multicast_iface = opts.multicast_interface.or(detected_lan_iface);
    write_node_configs(
        &dir,
        &issued_cluster,
        &node,
        opts.reply_language.as_deref(),
        &node_prefs,
        opts.listen.as_deref(),
        &opts.connect,
        opts.multicast,
        opts.multicast_address.as_deref(),
        multicast_iface.as_deref(),
    )?;

    Ok(json!({
        "dir": dir.display().to_string(),
        "cluster_id": issued_cluster,
        "node": node,
        "joined_via": admin_node,
        "mailboxes": APPS.iter().map(|a| format!("{node}-{a}")).collect::<Vec<_>>(),
    }))
}

fn discover_invite_beacon(ips: &[Ipv4Addr], timeout: Duration) -> Result<SocketAddr> {
    // Active probe on an ephemeral socket so replies pass stateful firewalls (e.g. Windows Defender).
    let probe_sock = beacon_send_socket()?;
    probe_sock.set_read_timeout(Some(Duration::from_millis(150)))?;
    let passive_sock = beacon_recv_socket(ips, BEACON_GROUP.port()).ok();
    let probe_bytes = serde_json::to_vec(&Beacon::ProbeInvite)?;
    let dst = BEACON_GROUP.into();

    let start = Instant::now();
    let mut last_probe = Instant::now() - Duration::from_secs(1);
    let mut buf = [0u8; 2048];
    let mut probe_buf = [std::mem::MaybeUninit::uninit(); 2048];

    while start.elapsed() < timeout {
        if last_probe.elapsed() >= Duration::from_millis(500) {
            for ip in ips {
                if probe_sock.set_multicast_if_v4(ip).is_ok() {
                    let _ = probe_sock.send_to(&probe_bytes, &dst);
                }
            }
            last_probe = Instant::now();
        }
        if let Ok((n, from)) = probe_sock.recv_from(&mut probe_buf)
            && let Some(SocketAddr::V4(src)) = from.as_socket()
            && (src.ip().is_private() || src.ip().is_loopback())
        {
            let slice = unsafe { std::slice::from_raw_parts(probe_buf.as_ptr() as *const u8, n) };
            if let Ok(Beacon::Invite { tcp_port, .. }) = serde_json::from_slice(slice)
                && tcp_port != 0
            {
                return Ok(SocketAddr::V4(SocketAddrV4::new(*src.ip(), tcp_port)));
            }
        }
        if let Some(ref sock) = passive_sock {
            match sock.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(src))) => {
                    if !(src.ip().is_private() || src.ip().is_loopback()) {
                        continue;
                    }
                    if let Ok(Beacon::Invite { tcp_port, .. }) = serde_json::from_slice(&buf[..n])
                        && tcp_port != 0
                    {
                        return Ok(SocketAddr::V4(SocketAddrV4::new(*src.ip(), tcp_port)));
                    }
                }
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    anyhow::bail!(
        "no inviting node found on the LAN within {}s",
        timeout.as_secs()
    )
}

/// Discovered node waiting to join without typing a code.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WaitingNode {
    pub node: String,
    pub address: SocketAddr,
    pub confirm_code: String,
}

/// Scan the LAN briefly for nodes waiting in `join` (without code) mode.
pub fn scan_waiting_nodes(
    bind_ip: Option<Ipv4Addr>,
    duration: Duration,
) -> Result<Vec<WaitingNode>> {
    let ips = all_beacon_ips(bind_ip);
    let sock = beacon_recv_socket(&ips, BEACON_GROUP.port())?;
    let start = Instant::now();
    let mut buf = [0u8; 2048];
    let mut found = BTreeMap::new();
    while start.elapsed() < duration {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                if !(src.ip().is_private() || src.ip().is_loopback()) {
                    continue;
                }
                if let Ok(Beacon::JoinWait {
                    node,
                    tcp_port,
                    confirm_code,
                }) = serde_json::from_slice(&buf[..n])
                    && valid_node_name(&node)
                    && tcp_port != 0
                {
                    let addr = SocketAddr::V4(SocketAddrV4::new(*src.ip(), tcp_port));
                    found.insert(
                        node.clone(),
                        WaitingNode {
                            node,
                            address: addr,
                            confirm_code,
                        },
                    );
                }
            }
            Ok(_) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(found.into_values().collect())
}

/// Wait on the LAN to be approved with one click from an admin node.
pub async fn wait_for_approval(
    opts: InitOptions,
    timeout: Duration,
    beacon_ip: Option<Ipv4Addr>,
    on_waiting: impl FnOnce(&str, &str, SocketAddr),
) -> Result<Value> {
    let dir = match opts.dir {
        Some(d) => d,
        None => default_dir()?,
    };
    let node = opts.node.unwrap_or_else(default_node_name);
    ensure!(
        valid_node_name(&node),
        "node name must be 1..32 lowercase ASCII letters, digits or hyphens"
    );
    ensure!(
        !is_cluster_dir(&dir) && !dir.join("node.json").exists(),
        "profile already exists at {}",
        dir.display()
    );

    let confirm_code = generate_invite_code()?;
    let code_digits = normalize_invite_code(&confirm_code)?;
    let key = derive_code_key(&code_digits);

    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
        beacon_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
        0,
    )))
    .await?;
    let local_addr = listener.local_addr()?;
    on_waiting(&node, &confirm_code, local_addr);

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let beacon_handle = if opts.multicast {
        let stop = stop.clone();
        let ips = all_beacon_ips(beacon_ip);
        let payload = serde_json::to_vec(&Beacon::JoinWait {
            node: node.clone(),
            tcp_port: local_addr.port(),
            confirm_code: confirm_code.clone(),
        })?;
        Some(std::thread::spawn(move || {
            if let Ok(sock) = beacon_send_socket() {
                let dst = BEACON_GROUP.into();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    for ip in &ips {
                        if sock.set_multicast_if_v4(ip).is_ok() {
                            let _ = sock.send_to(&payload, &dst);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }))
    } else {
        None
    };

    let result = tokio::time::timeout(timeout, async {
        let (mut stream, _) = listener.accept().await?;
        let node_key = KeyPair::generate_for(&PKCS_ED25519)?;
        let csr_pem = B64.encode(node_key.public_key_raw());
        let client_nonce = hex_encode(&random_bytes::<16>()?);
        write_frame(
            &mut stream,
            &WireMessage::Hello {
                node: node.clone(),
                csr_pem: csr_pem.clone(),
                client_nonce: client_nonce.clone(),
            },
        )
        .await?;
        let WireMessage::Challenge {
            server_nonce,
            cluster_id,
            admin_node,
            server_mac,
        } = read_frame(&mut stream).await?
        else {
            anyhow::bail!("unexpected approval challenge");
        };
        ensure!(
            verify_mac(
                &key,
                &server_mac,
                &[
                    b"server",
                    server_nonce.as_bytes(),
                    client_nonce.as_bytes(),
                    cluster_id.as_bytes(),
                    admin_node.as_bytes(),
                ],
            ),
            "approval authentication failed"
        );
        let client_mac = compute_mac(
            &key,
            &[
                b"client",
                client_nonce.as_bytes(),
                server_nonce.as_bytes(),
                node.as_bytes(),
                csr_pem.as_bytes(),
            ],
        );
        write_frame(&mut stream, &WireMessage::Auth { client_mac }).await?;
        let WireMessage::Issued {
            cluster_id: cid,
            ca_pem,
            node_pem,
            mac,
        } = read_frame(&mut stream).await?
        else {
            anyhow::bail!("approval did not issue certificate");
        };
        ensure!(cid == cluster_id, "cluster id mismatch");
        ensure!(
            verify_mac(
                &key,
                &mac,
                &[
                    b"issued",
                    client_nonce.as_bytes(),
                    server_nonce.as_bytes(),
                    cid.as_bytes(),
                    ca_pem.as_bytes(),
                    node_pem.as_bytes(),
                ],
            ),
            "certificate integrity check failed"
        );

        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        store_keypair(&dir, NODE_KEY_FILE, "node", &node, &node_key)?;
        write_private(&dir.join("ca.pem"), ca_pem.as_bytes(), true)?;
        write_private(&dir.join("node.pem"), node_pem.as_bytes(), true)?;
        let node_prefs = NodePrefs {
            tags: opts.tags,
            description: opts.description,
            agents: Vec::new(),
        };
        write_node_configs(
            &dir,
            &cid,
            &node,
            opts.reply_language.as_deref(),
            &node_prefs,
            opts.listen.as_deref(),
            &opts.connect,
            opts.multicast,
            opts.multicast_address.as_deref(),
            opts.multicast_interface.as_deref(),
        )?;
        Ok::<Value, anyhow::Error>(json!({
            "dir": dir.display().to_string(),
            "cluster_id": cid,
            "node": node,
            "approved_by": admin_node,
        }))
    })
    .await;

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(h) = beacon_handle {
        let _ = h.join();
    }
    result.context("timed out waiting for approval")?
}

/// Approve a waiting node with one click from an admin node.
pub async fn approve_waiting_node(dir: &Path, target: &WaitingNode) -> Result<Value> {
    require_v1_management(dir)?;
    let (cluster_id, admin_node, is_admin) = read_cluster_meta(dir)?;
    ensure!(is_admin, "only an admin node with ca.key can approve");
    let ca_key = load_keypair(dir, CA_KEY_FILE, "ca", &cluster_id)?;
    let ca_pem = fs::read_to_string(dir.join("ca.pem"))?;
    let code_digits = normalize_invite_code(&target.confirm_code)?;
    let key = derive_code_key(&code_digits);

    let mut stream =
        tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target.address)).await??;
    let joined = Mutex::new(Vec::new());
    let failures = Mutex::new(0u32);
    handle_invite_client(
        &mut stream,
        &ca_key,
        &ca_pem,
        &key,
        &cluster_id,
        &admin_node,
        &joined,
        &failures,
    )
    .await?;
    let list = joined.into_inner();
    ensure!(!list.is_empty(), "approval failed");
    Ok(json!({
        "cluster_id": cluster_id,
        "approved": list[0],
    }))
}

// ============================================================================
// Lightweight SHA-256 verified artifact transfer over Zenoh mTLS
// ============================================================================

const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct ArtifactEnvelope {
    request_id: String,
    filename: String,
    sha256: String,
    data_b64: String,
}

fn safe_artifact_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && !s.contains('/')
        && !s.contains('\\')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn save_received_artifact(dir: &Path, raw_json: &[u8]) -> Result<Value> {
    let env: ArtifactEnvelope = serde_json::from_slice(raw_json)?;
    ensure!(
        safe_artifact_segment(&env.request_id) && safe_artifact_segment(&env.filename),
        "unsafe artifact path segment"
    );
    let bytes = B64.decode(&env.data_b64)?;
    ensure!(bytes.len() <= MAX_ARTIFACT_BYTES, "artifact exceeds 2 MiB");
    let actual = hex_encode(digest::digest(&digest::SHA256, &bytes).as_ref());
    ensure!(actual == env.sha256, "artifact sha256 mismatch");
    let dest_dir = dir.join("artifacts").join(&env.request_id);
    fs::create_dir_all(&dest_dir)?;
    let dest = dest_dir.join(&env.filename);
    write_private(&dest, &bytes, true)?;
    Ok(json!({
        "request_id": env.request_id,
        "filename": env.filename,
        "bytes": bytes.len(),
        "sha256": actual,
        "path": dest.display().to_string(),
    }))
}

pub async fn send_artifact(
    dir: &Path,
    to_node: &str,
    request_id: &str,
    file: &Path,
) -> Result<Value> {
    require_v1_management(dir)?;
    ensure!(valid_node_name(to_node), "invalid target node name");
    ensure!(
        safe_artifact_segment(request_id),
        "invalid request_id for artifact"
    );
    let filename = file
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid filename")?;
    ensure!(safe_artifact_segment(filename), "unsafe filename");
    let bytes = fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
    ensure!(
        bytes.len() <= MAX_ARTIFACT_BYTES,
        "artifact exceeds 2 MiB limit"
    );
    let sha256 = hex_encode(digest::digest(&digest::SHA256, &bytes).as_ref());
    let (cluster_id, _, _) = read_cluster_meta(dir)?;
    let cfg = load_daemon_config(dir, None, Vec::new(), false, None, None)?;
    let mut db = crate::database(&dir.join("node.pem"), &cfg).map_err(anyhow::Error::msg)?;
    let prepared = crate::daemon::network::prepare(&dir.join("node.pem"), &cfg, &mut db)
        .map_err(anyhow::Error::msg)?;
    let opened = crate::daemon::network::open(prepared)
        .await
        .map_err(anyhow::Error::msg)?;
    let Some(crate::daemon::network::Network::Cluster { session, .. }) = opened else {
        anyhow::bail!("cluster session unavailable");
    };
    let payload = serde_json::to_vec(&ArtifactEnvelope {
        request_id: request_id.to_owned(),
        filename: filename.to_owned(),
        sha256: sha256.clone(),
        data_b64: B64.encode(&bytes),
    })?;
    let key = format!("ual/c/{cluster_id}/node/{to_node}/artifact");
    // Allow Zenoh scouting a moment to connect to peers.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if let Ok(replies) = session
            .get(&key)
            .payload(payload.clone())
            .timeout(Duration::from_secs(2))
            .await
            && let Ok(reply) = replies.recv_async().await
            && let Ok(sample) = reply.result()
        {
            let val: Value = serde_json::from_slice(&sample.payload().to_bytes())?;
            let _ = session.close().await;
            return Ok(val);
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = session.close().await;
            anyhow::bail!("timed out delivering artifact to {to_node}");
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

pub fn list_artifacts(dir: &Path, request_id: Option<&str>) -> Result<Value> {
    let base = dir.join("artifacts");
    let mut items = Vec::new();
    if !base.is_dir() {
        return Ok(json!({"artifacts": items}));
    }
    let dirs: Vec<PathBuf> = match request_id {
        Some(id) => {
            ensure!(safe_artifact_segment(id), "invalid request_id");
            let p = base.join(id);
            if p.is_dir() { vec![p] } else { vec![] }
        }
        None => fs::read_dir(&base)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect(),
    };
    for d in dirs {
        let req = d
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        for entry in fs::read_dir(&d)?.flatten() {
            let path = entry.path();
            if path.is_file() {
                let meta = entry.metadata()?;
                items.push(json!({
                    "request_id": req,
                    "filename": entry.file_name().to_string_lossy(),
                    "bytes": meta.len(),
                    "path": path.display().to_string(),
                }));
            }
        }
    }
    Ok(json!({"artifacts": items}))
}

pub fn fetch_activity(dir: &Path) -> Result<Value> {
    let sock = crate::daemon::socket(&dir.join("node.pem"));
    let ops_path = dir.join("ops");
    let key = crate::daemon::auth::load(&ops_path, "ops").map_err(anyhow::Error::msg)?;
    let (val, _) = crate::daemon::request(
        &sock,
        &key,
        "ops",
        &un_agent_link::sqlite::control::Operator::Activity {},
        Duration::ZERO,
    )
    .map_err(anyhow::Error::msg)?;
    Ok(val)
}

#[cfg(feature = "gui")]
pub fn fetch_unresolved(dir: &Path) -> Result<Value> {
    let sock = crate::daemon::socket(&dir.join("node.pem"));
    let ops_path = dir.join("ops");
    let key = crate::daemon::auth::load(&ops_path, "ops").map_err(anyhow::Error::msg)?;
    let (val, _) = crate::daemon::request(
        &sock,
        &key,
        "ops",
        &un_agent_link::sqlite::control::Operator::Unresolved { after: 0 },
        Duration::ZERO,
    )
    .map_err(anyhow::Error::msg)?;
    Ok(val)
}

#[cfg(feature = "gui")]
pub fn set_intake_paused(dir: &Path, pause: bool) -> Result<Value> {
    let sock = crate::daemon::socket(&dir.join("node.pem"));
    let ops_path = dir.join("ops");
    let key = crate::daemon::auth::load(&ops_path, "ops").map_err(anyhow::Error::msg)?;
    let op = if pause {
        un_agent_link::sqlite::control::Operator::Pause {}
    } else {
        un_agent_link::sqlite::control::Operator::Resume {}
    };
    let (val, _) = crate::daemon::request(&sock, &key, "ops", &op, Duration::ZERO)
        .map_err(anyhow::Error::msg)?;
    Ok(val)
}

/// Live terminal dashboard (`un-agent-link top`).
pub fn run_top(dir: &Path) -> Result<()> {
    use std::io::IsTerminal;
    let tty = std::io::stdout().is_terminal();
    loop {
        let snap = fetch_activity(dir)?;
        if tty {
            print!("\x1b[2J\x1b[H");
        }
        let self_node = snap["self_node"].as_str().unwrap_or("-");
        let mode = snap["mode"].as_str().unwrap_or("-");
        println!("U.N. AgentLink Live Monitor  |  node: {self_node}  |  intake: {mode}");
        println!("{}", "-".repeat(72));
        if let Some(nodes) = snap["nodes"].as_object() {
            println!("ONLINE NODES ({}):", nodes.len());
            for (name, info) in nodes {
                let tags: Vec<&str> = info["tags"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let desc = info["description"].as_str().unwrap_or("");
                let tag_str = if tags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", tags.join(", "))
                };
                println!("  * {name:<16}{tag_str}  {desc}");
            }
        }
        if let Some(sessions) = snap["sessions"].as_array() {
            println!("\nACTIVE SESSIONS ({}):", sessions.len());
            if sessions.is_empty() {
                println!("  (no active MCP sessions)");
            } else {
                for sess in sessions {
                    let addr = sess["address"].as_str().unwrap_or("-");
                    let banner = sess["banner"].as_str().unwrap_or("(no banner)");
                    let labels = sess["session_tags"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(|t| format!(" #{t}"))
                        .collect::<String>();
                    println!("  - {addr:<30}  {banner}{labels}");
                }
            }
        }
        println!("\nRECENT ACTIVITY:");
        if let Some(events) = snap["events"].as_array() {
            if events.is_empty() {
                println!("  (no traffic yet)");
            } else {
                for ev in events.iter().rev().take(12) {
                    let kind = ev["kind"].as_str().unwrap_or("-");
                    let from = ev["from"].as_str().unwrap_or("-");
                    let to = ev["to"].as_str().unwrap_or("-");
                    let pct = ev["percent"]
                        .as_u64()
                        .map(|p| format!(" {p}%"))
                        .unwrap_or_default();
                    let short_id: String =
                        ev["id"].as_str().unwrap_or("").chars().take(8).collect();
                    println!("  #{short_id}  {from:<18} -> {to:<18}  [{kind}{pct}]");
                }
            }
        }
        let _ = std::io::stdout().flush();
        if !tty {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_epoch_and_renew_request_validation() {
        let root = tempfile::tempdir().unwrap();
        let admin_dir = root.path().join("admin");
        let member_dir = root.path().join("member");
        let init = init_cluster(InitOptions {
            dir: Some(admin_dir.clone()),
            node: Some("admin".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();
        let cluster_id = init["cluster_id"].as_str().unwrap().to_owned();
        let ca_key = load_keypair(&admin_dir, CA_KEY_FILE, "ca", &cluster_id).unwrap();
        let ca_pem = fs::read(admin_dir.join("ca.pem")).unwrap();

        // CertEpoch signature verifies and rejects tampering.
        let ep = CertEpoch::sign(&cluster_id, 3, crate::now(), &ca_key).unwrap();
        assert!(ep.verify(&cluster_id, &ca_pem));
        let mut tampered = ep.clone();
        tampered.epoch = 4;
        assert!(!tampered.verify(&cluster_id, &ca_pem));

        // Create member keypair and initial short-lived cert (3 days <= threshold).
        let member_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        store_keypair(&member_dir, NODE_KEY_FILE, "node", "beta", &member_key).unwrap();
        write_private(&member_dir.join("ca.pem"), &ca_pem, true).unwrap();
        let now = crate::now();
        let short_cert = leaf_params("beta", now, 3)
            .unwrap()
            .signed_by(
                &PeerEd25519Key(member_key.public_key_raw().to_vec()),
                &Issuer::new(ca_params(&cluster_id, now).unwrap(), &ca_key),
            )
            .unwrap()
            .pem();
        write_private(&member_dir.join("node.pem"), short_cert.as_bytes(), true).unwrap();
        assert!(cert_days_left(&member_dir).unwrap() <= AUTO_RENEW_THRESHOLD_DAYS);

        // Valid signed RenewRequest succeeds and renews to 30 days.
        let req = build_renew_request(&member_dir, &cluster_id, "beta").unwrap();
        let resp = handle_renew_request(&admin_dir, &cluster_id, &req, None).unwrap();
        let new_days =
            install_renewed_cert(&member_dir, &cluster_id, "beta", &resp.cert_pem).unwrap();
        assert!(new_days >= 29);

        // Revoked node is rejected.
        let mut rev_nodes = BTreeSet::new();
        rev_nodes.insert("beta".to_owned());
        let rev = RevocationList::sign(&cluster_id, 1, rev_nodes, &ca_key).unwrap();
        assert!(handle_renew_request(&admin_dir, &cluster_id, &req, Some(&rev)).is_err());

        // Tampered request signature is rejected.
        let mut bad_req = req;
        bad_req.timestamp += 1;
        assert!(handle_renew_request(&admin_dir, &cluster_id, &bad_req, None).is_err());
    }

    #[test]
    fn cert_default_90_days_ca_backup_and_custom_agents() {
        let root = tempfile::tempdir().unwrap();
        let admin_dir = root.path().join("admin");
        let member_dir = root.path().join("member");
        let backup = root.path().join("ca-backup.enc");
        let init = init_cluster(InitOptions {
            dir: Some(admin_dir.clone()),
            node: Some("admin".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();
        let cluster_id = init["cluster_id"].as_str().unwrap().to_owned();
        let days = cert_days_left(&admin_dir).unwrap();
        assert!(days >= 89, "expected ~90-day cert, got {days}");

        // Export and re-import CA backup onto a member node.
        export_ca(&admin_dir, &backup, "correct horse battery staple").unwrap();
        assert!(import_ca(&member_dir, &backup, "wrong").is_err());
        let ca_pem = fs::read(admin_dir.join("ca.pem")).unwrap();
        let ca_key = load_keypair(&admin_dir, CA_KEY_FILE, "ca", &cluster_id).unwrap();
        let member_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        store_keypair(&member_dir, NODE_KEY_FILE, "node", "beta", &member_key).unwrap();
        write_private(&member_dir.join("ca.pem"), &ca_pem, true).unwrap();
        let now = crate::now();
        let cert = sign_public_key_with_ca(
            &ca_key,
            &cluster_id,
            "beta",
            &B64.encode(member_key.public_key_raw()),
            now,
        )
        .unwrap();
        write_private(&member_dir.join("node.pem"), cert.as_bytes(), true).unwrap();
        assert!(import_ca(&member_dir, &backup, "wrong").is_err());
        let imported = import_ca(&member_dir, &backup, "correct horse battery staple").unwrap();
        assert_eq!(imported["admin"], true);
        assert!(member_dir.join(CA_KEY_FILE).is_file());

        // Custom agent lifecycle and default client path resolution.
        let added = add_agent(&admin_dir, "cursor").unwrap();
        assert_eq!(added["mailbox"], "admin-cursor");
        assert!(list_agents(&admin_dir).unwrap().contains(&"cursor".into()));
        let cfg = resolve_client_config_path(&admin_dir, Some("cursor")).unwrap();
        assert!(cfg.is_file());
        let removed = remove_agent(&admin_dir, "cursor").unwrap();
        assert_eq!(removed["removed"], true);
        assert!(!list_agents(&admin_dir).unwrap().contains(&"cursor".into()));
    }

    #[test]
    fn proportional_renewal_threshold_avoids_short_cert_loop() {
        assert_eq!(auto_renew_threshold_days(7), 2);
        assert_eq!(auto_renew_threshold_days(30), 10);
        assert_eq!(auto_renew_threshold_days(31), 10);
        assert_eq!(auto_renew_threshold_days(90), 30);

        let root = tempfile::tempdir().unwrap();
        let admin_dir = root.path().join("admin");
        let init = init_cluster(InitOptions {
            dir: Some(admin_dir.clone()),
            node: Some("admin".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();
        let cluster_id = init["cluster_id"].as_str().unwrap().to_owned();
        let ca_key = load_keypair(&admin_dir, CA_KEY_FILE, "ca", &cluster_id).unwrap();
        let node_key = load_keypair(&admin_dir, NODE_KEY_FILE, "node", "admin").unwrap();
        let now = crate::now();

        for days in [7_i64, 30, 31, 90] {
            let fresh = leaf_params("admin", now, days)
                .unwrap()
                .signed_by(
                    &PeerEd25519Key(node_key.public_key_raw().to_vec()),
                    &Issuer::new(ca_params(&cluster_id, now).unwrap(), &ca_key),
                )
                .unwrap()
                .pem();
            write_private(&admin_dir.join("node.pem"), fresh.as_bytes(), true).unwrap();
            assert!(
                !cert_renew_due(&admin_dir).unwrap(),
                "fresh {days}-day cert must not trigger immediate renewal"
            );

            let thr = auto_renew_threshold_days(days);
            let aged = leaf_params("admin", now - (days - thr) * DAY - 60, days)
                .unwrap()
                .signed_by(
                    &PeerEd25519Key(node_key.public_key_raw().to_vec()),
                    &Issuer::new(
                        ca_params(&cluster_id, now - (days - thr) * DAY - 60).unwrap(),
                        &ca_key,
                    ),
                )
                .unwrap()
                .pem();
            write_private(&admin_dir.join("node.pem"), aged.as_bytes(), true).unwrap();
            assert!(
                cert_renew_due(&admin_dir).unwrap(),
                "aged {days}-day cert at threshold {thr} should trigger renewal"
            );
        }
    }

    #[test]
    fn malformed_config_toml_blocks_purge_and_refuses_overwrite() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("admin");
        init_cluster(InitOptions {
            dir: Some(dir.clone()),
            node: Some("admin".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();
        let bad = "[storage\nretention_days = 0\n";
        fs::write(dir.join("config.toml"), bad).unwrap();
        assert!(try_read_storage_prefs(&dir).is_err());
        assert!(add_agent(&dir, "cursor").is_err());
        assert_eq!(fs::read_to_string(dir.join("config.toml")).unwrap(), bad);
    }

    #[test]
    fn agent_remove_retires_mailbox_cleans_key_and_rejects_reserved() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("admin");
        init_cluster(InitOptions {
            dir: Some(dir.clone()),
            node: Some("admin".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();
        for bad in ["revoked", "authorized", "operators", "config"] {
            assert!(add_agent(&dir, bad).is_err(), "expected {bad} rejected");
            assert!(remove_agent(&dir, bad).is_err(), "expected {bad} rejected");
        }
        add_agent(&dir, "cursor").unwrap();
        let cfg_path = resolve_client_config_path(&dir, Some("cursor")).unwrap();
        let key_path = dir.join("cursor.json.session.key");
        assert!(cfg_path.is_file());
        #[cfg(unix)]
        assert!(key_path.is_file());

        // Bind DB with cursor present.
        let db_path = dir.join("un-agent-link-node.sqlite3");
        {
            let cfg = load_daemon_config(&dir, None, Vec::new(), false, None, None).unwrap();
            let mut db = crate::database(&dir.join("node.pem"), &cfg).unwrap();
            let Some(crate::daemon::network::Endpoint::Cluster(ep)) = &cfg.zenoh else {
                panic!("expected cluster endpoint");
            };
            db.bind_profile(&ep.node, &ep.owners, &read_retired_mailboxes(&dir))
                .unwrap();
        }
        assert!(db_path.is_file());

        // Remove cursor: key removed and retired.json recorded; DB rebind succeeds.
        remove_agent(&dir, "cursor").unwrap();
        assert!(!key_path.exists());
        assert!(read_retired_mailboxes(&dir).contains("admin-cursor"));
        {
            let cfg = load_daemon_config(&dir, None, Vec::new(), false, None, None).unwrap();
            let mut db = crate::database(&dir.join("node.pem"), &cfg).unwrap();
            let Some(crate::daemon::network::Endpoint::Cluster(ep)) = &cfg.zenoh else {
                panic!("expected cluster endpoint");
            };
            db.bind_profile(&ep.node, &ep.owners, &read_retired_mailboxes(&dir))
                .unwrap();
        }

        // Re-adding cursor clears retired entry and rebinds cleanly.
        add_agent(&dir, "cursor").unwrap();
        assert!(!read_retired_mailboxes(&dir).contains("admin-cursor"));
        {
            let cfg = load_daemon_config(&dir, None, Vec::new(), false, None, None).unwrap();
            let mut db = crate::database(&dir.join("node.pem"), &cfg).unwrap();
            let Some(crate::daemon::network::Endpoint::Cluster(ep)) = &cfg.zenoh else {
                panic!("expected cluster endpoint");
            };
            db.bind_profile(&ep.node, &ep.owners, &read_retired_mailboxes(&dir))
                .unwrap();
        }
    }

    #[test]
    fn ca_backup_accepts_legacy_200k_and_rejects_extreme_iterations() {
        let root = tempfile::tempdir().unwrap();
        let admin_dir = root.path().join("admin");
        let member_dir = root.path().join("member");
        let backup = root.path().join("ca.enc");
        let init = init_cluster(InitOptions {
            dir: Some(admin_dir.clone()),
            node: Some("admin".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();
        let cluster_id = init["cluster_id"].as_str().unwrap().to_owned();
        export_ca(&admin_dir, &backup, "test-passphrase-123").unwrap();
        let env: Value = serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
        assert_eq!(env["iterations"], CA_BACKUP_ITERS);

        // Prepare valid member dir.
        let ca_pem = fs::read(admin_dir.join("ca.pem")).unwrap();
        let ca_key = load_keypair(&admin_dir, CA_KEY_FILE, "ca", &cluster_id).unwrap();
        let member_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        store_keypair(&member_dir, NODE_KEY_FILE, "node", "beta", &member_key).unwrap();
        write_private(&member_dir.join("ca.pem"), &ca_pem, true).unwrap();
        let cert = sign_public_key_with_ca(
            &ca_key,
            &cluster_id,
            "beta",
            &B64.encode(member_key.public_key_raw()),
            crate::now(),
        )
        .unwrap();
        write_private(&member_dir.join("node.pem"), cert.as_bytes(), true).unwrap();

        // Reject extreme iteration count without spinning.
        let mut extreme = env.clone();
        extreme["iterations"] = json!(u32::MAX);
        let extreme_path = root.path().join("extreme.enc");
        fs::write(&extreme_path, serde_json::to_vec(&extreme).unwrap()).unwrap();
        assert!(import_ca(&member_dir, &extreme_path, "test-passphrase-123").is_err());

        // Accept legacy 200,000-iteration backup format.
        let legacy_path = root.path().join("legacy.enc");
        let plaintext = serde_json::to_vec(&json!({
            "cluster_id": cluster_id,
            "ca_pem": String::from_utf8(ca_pem).unwrap(),
            "ca_key_pem": ca_key.serialize_pem(),
        }))
        .unwrap();
        let salt = [7u8; 16];
        let nonce_bytes = [9u8; 12];
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(200_000).unwrap(),
            &salt,
            b"legacy-pass",
            &mut *key_bytes,
        );
        let key = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &*key_bytes).unwrap(),
        );
        let mut ct = plaintext;
        key.seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce_bytes),
            ring::aead::Aad::from(CA_BACKUP_MAGIC),
            &mut ct,
        )
        .unwrap();
        let legacy_env = json!({
            "format": CA_BACKUP_MAGIC,
            "cluster_id": cluster_id,
            "iterations": 200_000,
            "salt": B64.encode(salt),
            "nonce": B64.encode(nonce_bytes),
            "ciphertext": B64.encode(&ct),
        });
        fs::write(&legacy_path, serde_json::to_vec(&legacy_env).unwrap()).unwrap();
        assert_eq!(
            import_ca(&member_dir, &legacy_path, "legacy-pass").unwrap()["admin"],
            true
        );
    }
}
