//! Authenticated loopback local management IPC for a running Protocol v2 daemon.
//!
//! Ensures mutating CLI commands (`revoke`, `token`, `invite`, `ca promote`,
//! `recover-override`) execute against the daemon's live store, HTTP server, and
//! Zenoh ACL/session controller instead of modifying profile files offline.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use un_agent_link_protocol::crypto::random_bytes;
use un_agent_link_protocol::identity::to_lower_hex;
use un_agent_link_protocol::state::RevocationScope;
use zeroize::Zeroizing;

pub const ADMIN_IPC_VERSION: u32 = 1;
pub const MAX_ADMIN_IPC_FRAME: usize = 256 * 1024;
pub const MAX_ADMIN_IPC_CONNECTIONS: usize = 16;
pub const ADMIN_IPC_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIpcEndpoint {
    pub version: u32,
    pub pid: u32,
    pub addr: String,
    pub secret_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminIpcRevokeScope {
    Node,
    Pubkey,
    #[serde(alias = "cert")]
    Certificate,
}

impl From<RevocationScope> for AdminIpcRevokeScope {
    fn from(value: RevocationScope) -> Self {
        match value {
            RevocationScope::Node => Self::Node,
            RevocationScope::Pubkey => Self::Pubkey,
            RevocationScope::Certificate => Self::Certificate,
        }
    }
}

impl From<AdminIpcRevokeScope> for RevocationScope {
    fn from(value: AdminIpcRevokeScope) -> Self {
        match value {
            AdminIpcRevokeScope::Node => Self::Node,
            AdminIpcRevokeScope::Pubkey => Self::Pubkey,
            AdminIpcRevokeScope::Certificate => Self::Certificate,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminIpcCommand {
    Doctor,
    Revoke {
        target_node: String,
        scope: AdminIpcRevokeScope,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_serial_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pubkey_sha256_hex: Option<String>,
    },
    TokenIssue {
        profile: String,
        agent: String,
        port: Option<u16>,
    },
    TokenRotate {
        profile: String,
        agent: String,
        port: Option<u16>,
        grace_secs: u64,
    },
    TokenRevoke {
        token_id: Option<String>,
        profile: String,
        agent: Option<String>,
    },
    TokenList,
    CaPromote,
    CaExport {
        out_file: String,
        passphrase: String,
        iterations: u32,
    },
    RecoverOverride,
    RecoverAck,
    InviteRun {
        bind_addr: String,
        minutes: u64,
        uses: u32,
    },
}

impl std::fmt::Debug for AdminIpcCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Doctor => f.write_str("Doctor"),
            Self::Revoke {
                target_node,
                scope,
                reason,
                cert_serial_hex,
                pubkey_sha256_hex,
            } => f
                .debug_struct("Revoke")
                .field("target_node", target_node)
                .field("scope", scope)
                .field("reason", reason)
                .field("cert_serial_hex", cert_serial_hex)
                .field("pubkey_sha256_hex", pubkey_sha256_hex)
                .finish(),
            Self::TokenIssue {
                profile,
                agent,
                port,
            } => f
                .debug_struct("TokenIssue")
                .field("profile", profile)
                .field("agent", agent)
                .field("port", port)
                .finish(),
            Self::TokenRotate {
                profile,
                agent,
                port,
                grace_secs,
            } => f
                .debug_struct("TokenRotate")
                .field("profile", profile)
                .field("agent", agent)
                .field("port", port)
                .field("grace_secs", grace_secs)
                .finish(),
            Self::TokenRevoke {
                token_id,
                profile,
                agent,
            } => f
                .debug_struct("TokenRevoke")
                .field("token_id", token_id)
                .field("profile", profile)
                .field("agent", agent)
                .finish(),
            Self::TokenList => f.write_str("TokenList"),
            Self::CaPromote => f.write_str("CaPromote"),
            Self::CaExport {
                out_file,
                passphrase: _,
                iterations,
            } => f
                .debug_struct("CaExport")
                .field("out_file", out_file)
                .field("passphrase", &"<redacted>")
                .field("iterations", iterations)
                .finish(),
            Self::RecoverOverride => f.write_str("RecoverOverride"),
            Self::RecoverAck => f.write_str("RecoverAck"),
            Self::InviteRun {
                bind_addr,
                minutes,
                uses,
            } => f
                .debug_struct("InviteRun")
                .field("bind_addr", bind_addr)
                .field("minutes", minutes)
                .field("uses", uses)
                .finish(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AdminIpcRequest {
    pub secret_hex: String,
    pub command: AdminIpcCommand,
}

impl std::fmt::Debug for AdminIpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminIpcRequest")
            .field("secret_hex", &"<redacted>")
            .field("command", &self.command)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminIpcResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl AdminIpcResponse {
    pub fn ok(data: Value) -> Self {
        Self {
            ok: true,
            event: None,
            code: None,
            message: None,
            data: Some(data),
        }
    }

    pub fn event(name: impl Into<String>, data: Value) -> Self {
        Self {
            ok: true,
            event: Some(name.into()),
            code: None,
            message: None,
            data: Some(data),
        }
    }

    pub fn err(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            event: None,
            code: Some(code.into()),
            message: Some(message.into()),
            data: None,
        }
    }
}

pub struct AdminIpcReplySink {
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
}

impl AdminIpcReplySink {
    pub async fn send(&mut self, resp: &AdminIpcResponse) -> Result<(), String> {
        write_frame_async_writer(&mut self.writer, resp).await
    }

    /// Completes once the connected CLI client closes or disconnects the IPC socket.
    pub async fn closed(&mut self) {
        let mut buf = [0u8; 1];
        loop {
            match self.reader.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }
}

pub type AdminIpcHandler = Arc<
    dyn Fn(AdminIpcCommand, AdminIpcReplySink) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_private_atomic_ipc(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create ipc dir: {e}"))?;
    let nonce = random_bytes::<8>().map_err(|e| format!("rng: {e}"))?;
    let tmp = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("admin-ipc"),
        to_lower_hex(&nonce)
    ));
    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("open tmp ipc: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write tmp ipc: {e}"))?;
        f.sync_all().map_err(|e| format!("sync tmp ipc: {e}"))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| format!("rename ipc: {e}"))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

async fn read_frame_async<T: serde::de::DeserializeOwned>(
    stream: &mut TcpStream,
) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(ADMIN_IPC_IO_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "ipc read timeout".to_owned())?
        .map_err(|e| format!("ipc read len: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_ADMIN_IPC_FRAME {
        return Err("ipc frame length out of bounds".to_owned());
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(ADMIN_IPC_IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| "ipc body timeout".to_owned())?
        .map_err(|e| format!("ipc read body: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("ipc parse json: {e}"))
}

async fn write_frame_async_writer<T: Serialize>(
    stream: &mut OwnedWriteHalf,
    msg: &T,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(msg).map_err(|e| format!("ipc serialize: {e}"))?;
    if bytes.len() > MAX_ADMIN_IPC_FRAME {
        return Err("ipc response exceeds max frame size".to_owned());
    }
    let len_buf = (bytes.len() as u32).to_be_bytes();
    tokio::time::timeout(ADMIN_IPC_IO_TIMEOUT, async {
        stream.write_all(&len_buf).await?;
        stream.write_all(&bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "ipc write timeout".to_owned())?
    .map_err(|e| format!("ipc write: {e}"))
}

async fn write_frame_async<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(msg).map_err(|e| format!("ipc serialize: {e}"))?;
    if bytes.len() > MAX_ADMIN_IPC_FRAME {
        return Err("ipc response exceeds max frame size".to_owned());
    }
    let len_buf = (bytes.len() as u32).to_be_bytes();
    tokio::time::timeout(ADMIN_IPC_IO_TIMEOUT, async {
        stream.write_all(&len_buf).await?;
        stream.write_all(&bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| "ipc write timeout".to_owned())?
    .map_err(|e| format!("ipc write: {e}"))
}

fn read_frame_sync<T: serde::de::DeserializeOwned>(stream: &mut StdTcpStream) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("ipc read len: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_ADMIN_IPC_FRAME {
        return Err("ipc frame length out of bounds".to_owned());
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("ipc read body: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("ipc parse json: {e}"))
}

fn write_frame_sync<T: Serialize>(stream: &mut StdTcpStream, msg: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec(msg).map_err(|e| format!("ipc serialize: {e}"))?;
    if bytes.len() > MAX_ADMIN_IPC_FRAME {
        return Err("ipc request exceeds max frame size".to_owned());
    }
    let len_buf = (bytes.len() as u32).to_be_bytes();
    stream
        .write_all(&len_buf)
        .and_then(|_| stream.write_all(&bytes))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("ipc write: {e}"))
}

pub struct AdminIpcServer {
    ipc_path: PathBuf,
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl AdminIpcServer {
    pub async fn bind(ipc_path: PathBuf, handler: AdminIpcHandler) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind admin ipc: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("admin ipc local_addr: {e}"))?;
        let secret = random_bytes::<32>().map_err(|e| format!("rng: {e}"))?;
        let secret_hex = Zeroizing::new(to_lower_hex(&secret));
        let endpoint = AdminIpcEndpoint {
            version: ADMIN_IPC_VERSION,
            pid: std::process::id(),
            addr: addr.to_string(),
            secret_hex: secret_hex.to_string(),
        };
        let ep_bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&endpoint)
                .map_err(|e| format!("serialize admin ipc endpoint: {e}"))?,
        );
        write_private_atomic_ipc(&ipc_path, &ep_bytes)?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let expected_secret = Arc::new(secret_hex);
        let conn_sem = Arc::new(Semaphore::new(MAX_ADMIN_IPC_CONNECTIONS));
        let task = tokio::spawn(async move {
            let mut join_set = JoinSet::new();
            loop {
                while join_set.try_join_next().is_some() {}
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accept_res = listener.accept() => {
                        let Ok((mut stream, _)) = accept_res else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            let _ = write_frame_async(
                                &mut stream,
                                &AdminIpcResponse::err("overloaded", "too many concurrent admin IPC connections"),
                            )
                            .await;
                            continue;
                        };
                        let h = handler.clone();
                        let exp = expected_secret.clone();
                        join_set.spawn(async move {
                            let _permit = permit;
                            let req: AdminIpcRequest = match read_frame_async(&mut stream).await {
                                Ok(r) => r,
                                Err(_) => return,
                            };
                            if !ct_eq(req.secret_hex.as_bytes(), exp.as_bytes()) {
                                let _ = write_frame_async(
                                    &mut stream,
                                    &AdminIpcResponse::err("unauthorized", "invalid admin IPC secret"),
                                )
                                .await;
                                return;
                            }
                            let (reader, writer) = stream.into_split();
                            let sink = AdminIpcReplySink { reader, writer };
                            h(req.command, sink).await;
                        });
                    }
                }
            }
            let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !join_set.is_empty() {
                if tokio::time::timeout_at(drain_deadline, join_set.join_next())
                    .await
                    .is_err()
                {
                    join_set.abort_all();
                    break;
                }
            }
        });

        Ok(Self {
            ipc_path,
            addr,
            shutdown_tx,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
        let _ = fs::remove_file(&self.ipc_path);
    }
}

impl Drop for AdminIpcServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
        let _ = fs::remove_file(&self.ipc_path);
    }
}

fn connect_endpoint(
    ipc_path: &Path,
    read_timeout: Duration,
) -> Result<(StdTcpStream, String), (String, String)> {
    let raw = Zeroizing::new(fs::read(ipc_path).map_err(|e| {
        (
            "ipc_unavailable".to_owned(),
            format!("running daemon admin IPC endpoint unavailable: {e}"),
        )
    })?);
    let ep: AdminIpcEndpoint = serde_json::from_slice(&raw).map_err(|e| {
        (
            "ipc_corrupt".to_owned(),
            format!("invalid admin IPC endpoint file: {e}"),
        )
    })?;
    if ep.version != ADMIN_IPC_VERSION {
        return Err((
            "ipc_version_mismatch".to_owned(),
            format!("unsupported admin IPC version {}", ep.version),
        ));
    }
    let addr: SocketAddr = ep.addr.parse().map_err(|e| {
        (
            "ipc_corrupt".to_owned(),
            format!("invalid admin IPC address: {e}"),
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err((
            "ipc_invalid_addr".to_owned(),
            "admin IPC endpoint must bind to loopback".to_owned(),
        ));
    }
    let stream = StdTcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| {
        (
            "ipc_connect_failed".to_owned(),
            format!("failed to connect to running daemon admin IPC: {e}"),
        )
    })?;
    let _ = stream.set_write_timeout(Some(ADMIN_IPC_IO_TIMEOUT));
    let _ = stream.set_read_timeout(Some(read_timeout));
    Ok((stream, ep.secret_hex))
}

/// Send a single request/response management command to the running v2 daemon.
pub fn call_admin_ipc(
    ipc_path: &Path,
    command: AdminIpcCommand,
) -> Result<Value, (String, String)> {
    let (mut stream, secret_hex) = connect_endpoint(ipc_path, ADMIN_IPC_IO_TIMEOUT)?;
    let req = AdminIpcRequest {
        secret_hex,
        command,
    };
    write_frame_sync(&mut stream, &req).map_err(|e| ("ipc_write_failed".to_owned(), e))?;
    let resp: AdminIpcResponse =
        read_frame_sync(&mut stream).map_err(|e| ("ipc_read_failed".to_owned(), e))?;
    if resp.ok {
        Ok(resp.data.unwrap_or(Value::Null))
    } else {
        Err((
            resp.code.unwrap_or_else(|| "ipc_error".to_owned()),
            resp.message
                .unwrap_or_else(|| "daemon rejected command".to_owned()),
        ))
    }
}

/// Stream a live `InviteRun` command through the running v2 daemon: invokes `on_listening`
/// once the listener is bound, then waits up to `minutes * 60 + 30` seconds for completion.
pub fn call_admin_ipc_invite<F>(
    ipc_path: &Path,
    bind_addr: String,
    minutes: u64,
    uses: u32,
    on_listening: F,
) -> Result<Value, (String, String)>
where
    F: FnOnce(Value),
{
    let timeout_secs = minutes.max(1).saturating_mul(60).saturating_add(30);
    let (mut stream, secret_hex) = connect_endpoint(ipc_path, Duration::from_secs(timeout_secs))?;
    let req = AdminIpcRequest {
        secret_hex,
        command: AdminIpcCommand::InviteRun {
            bind_addr,
            minutes,
            uses,
        },
    };
    write_frame_sync(&mut stream, &req).map_err(|e| ("ipc_write_failed".to_owned(), e))?;
    let first: AdminIpcResponse =
        read_frame_sync(&mut stream).map_err(|e| ("ipc_read_failed".to_owned(), e))?;
    if !first.ok {
        return Err((
            first.code.unwrap_or_else(|| "invite_failed".to_owned()),
            first
                .message
                .unwrap_or_else(|| "daemon rejected invite".to_owned()),
        ));
    }
    if first.event.as_deref() == Some("listening") {
        on_listening(first.data.unwrap_or(Value::Null));
    } else {
        return Ok(first.data.unwrap_or(Value::Null));
    }
    let second: AdminIpcResponse =
        read_frame_sync(&mut stream).map_err(|e| ("ipc_read_failed".to_owned(), e))?;
    if second.ok {
        Ok(second.data.unwrap_or(Value::Null))
    } else {
        Err((
            second.code.unwrap_or_else(|| "invite_failed".to_owned()),
            second.message.unwrap_or_else(|| "invite failed".to_owned()),
        ))
    }
}

/// Probe whether a TCP loopback listener is accepting connections on `addr`.
#[allow(dead_code)]
pub fn is_loopback_port_open(addr: SocketAddr) -> bool {
    StdTcpListener::bind(addr).is_err()
}
