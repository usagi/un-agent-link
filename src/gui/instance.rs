//! Single-instance management window lock, raise signal, and geometry persistence.
use serde::{Deserialize, Serialize};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
use winit::event_loop::EventLoopProxy;

const GEOMETRY_FILE: &str = "gui-window.json";
const MAX_W: f64 = 3840.;
const MAX_H: f64 = 2160.;
const COORD_MIN: i32 = -4096;
const COORD_MAX: i32 = 8192;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub(super) struct WindowGeometry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    pub width: f64,
    pub height: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab: Option<String>,
}

fn sanitize_coords(x: Option<i32>, y: Option<i32>) -> (Option<i32>, Option<i32>) {
    match (x, y) {
        (Some(px), Some(py))
            if (COORD_MIN..=COORD_MAX).contains(&px) && (COORD_MIN..=COORD_MAX).contains(&py) =>
        {
            (Some(px), Some(py))
        }
        _ => (None, None),
    }
}

pub(super) fn load_geometry(dir: &Path, min_w: f64, min_h: f64) -> Option<WindowGeometry> {
    let raw = std::fs::read_to_string(dir.join(GEOMETRY_FILE)).ok()?;
    let mut geom: WindowGeometry = serde_json::from_str(&raw).ok()?;
    if !geom.width.is_finite() || !geom.height.is_finite() {
        return None;
    }
    geom.width = geom.width.clamp(min_w, MAX_W);
    geom.height = geom.height.clamp(min_h, MAX_H);
    let (x, y) = sanitize_coords(geom.x, geom.y);
    geom.x = x;
    geom.y = y;
    Some(geom)
}

pub(super) fn save_geometry(dir: &Path, geom: &WindowGeometry) {
    use std::io::Write;
    if !dir.is_dir()
        || !geom.width.is_finite()
        || !geom.height.is_finite()
        || geom.width < 100.
        || geom.height < 100.
    {
        return;
    }
    let (x, y) = sanitize_coords(geom.x, geom.y);
    let clean = WindowGeometry {
        x,
        y,
        width: geom.width.clamp(100., MAX_W),
        height: geom.height.clamp(100., MAX_H),
        tab: geom.tab.clone(),
    };
    let Ok(bytes) = serde_json::to_vec_pretty(&clean) else {
        return;
    };
    let Ok(mut tmp) = tempfile::NamedTempFile::new_in(dir) else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600));
    }
    if tmp.write_all(&bytes).is_ok()
        && tmp.write_all(b"\n").is_ok()
        && tmp.as_file().sync_all().is_ok()
    {
        let _ = tmp.persist(dir.join(GEOMETRY_FILE));
    }
}

fn parse_raise_tab(raw: &str) -> Option<Option<String>> {
    let line = raw.lines().next()?.trim();
    let rest = line.strip_prefix("raise:")?.trim();
    if rest.is_empty() {
        Some(None)
    } else {
        Some(Some(rest.to_owned()))
    }
}

#[cfg(unix)]
mod ipc {
    use super::*;
    use std::{
        fs,
        io::{Read, Write},
        os::unix::{
            fs::{FileTypeExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
        path::PathBuf,
        time::Duration,
    };

    fn socket_path(dir: &Path) -> PathBuf {
        dir.join("gui.sock")
    }

    pub(super) struct Guard {
        sock: PathBuf,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.sock);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let _ = fs::remove_file(&self.sock);
        }
    }

    pub(super) fn try_raise(dir: &Path, tab: Option<&str>) -> bool {
        if !dir.is_dir() {
            return false;
        }
        let sock = socket_path(dir);
        let Ok(mut stream) = UnixStream::connect(&sock) else {
            if let Ok(meta) = fs::symlink_metadata(&sock)
                && meta.file_type().is_socket()
            {
                let _ = fs::remove_file(&sock);
            }
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let msg = format!("raise:{}\n", tab.unwrap_or(""));
        if stream.write_all(msg.as_bytes()).is_err() {
            return false;
        }
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut buf = [0u8; 16];
        match stream.read(&mut buf) {
            Ok(n) => buf[..n].starts_with(b"ok"),
            Err(_) => false,
        }
    }

    pub(super) fn start_with(
        dir: &Path,
        on_raise: impl Fn(Option<String>) + Send + 'static,
    ) -> Option<Guard> {
        if !dir.is_dir() {
            return None;
        }
        let sock = socket_path(dir);
        if let Ok(meta) = fs::symlink_metadata(&sock) {
            if !meta.file_type().is_socket() {
                return None;
            }
            if matches!(UnixStream::connect(&sock), Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused)
            {
                let _ = fs::remove_file(&sock);
            } else {
                return None;
            }
        }
        let listener = UnixListener::bind(&sock).ok()?;
        let _ = fs::set_permissions(&sock, fs::Permissions::from_mode(0o600));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handle = thread::Builder::new()
            .name("ual-gui-ipc".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = stream else {
                        break;
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 128];
                    let Ok(n) = stream.read(&mut buf) else {
                        continue;
                    };
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    if let Ok(text) = std::str::from_utf8(&buf[..n])
                        && let Some(tab) = parse_raise_tab(text)
                    {
                        let _ = stream.write_all(b"ok\n");
                        on_raise(tab);
                    }
                }
            })
            .ok()?;
        Some(Guard {
            sock,
            stop,
            handle: Some(handle),
        })
    }
}

#[cfg(windows)]
mod ipc {
    use super::*;
    use ring::digest;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::ClientOptions,
        sync::Notify,
        time::timeout,
    };
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

    fn pipe_name(dir: &Path) -> std::io::Result<String> {
        let canon = dir.canonicalize()?;
        let hash = digest::digest(&digest::SHA256, canon.as_os_str().as_encoded_bytes());
        let hex: String = hash.as_ref()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(format!(r"\\.\pipe\un-agent-link-gui-{hex}"))
    }

    pub(super) struct Guard {
        stop: Arc<AtomicBool>,
        shutdown: Arc<Notify>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.shutdown.notify_waiters();
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    pub(super) fn try_raise(dir: &Path, tab: Option<&str>) -> bool {
        if !dir.is_dir() {
            return false;
        }
        let Ok(name) = pipe_name(dir) else {
            return false;
        };
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return false;
        };
        let msg = format!("raise:{}\n", tab.unwrap_or(""));
        rt.block_on(async move {
            timeout(Duration::from_millis(500), async {
                let mut stream = ClientOptions::new()
                    .security_qos_flags(SECURITY_IDENTIFICATION)
                    .open(&name)?;
                crate::daemon::windows::verify_owner(&stream)?;
                stream.write_all(msg.as_bytes()).await?;
                let mut buf = [0u8; 16];
                let n = stream.read(&mut buf).await?;
                Ok::<bool, std::io::Error>(buf[..n].starts_with(b"ok"))
            })
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false)
        })
    }

    pub(super) fn start_with(
        dir: &Path,
        on_raise: impl Fn(Option<String>) + Send + 'static,
    ) -> Option<Guard> {
        if !dir.is_dir() {
            return None;
        }
        let name = pipe_name(dir).ok()?;
        let sid = crate::daemon::windows::user_sid().ok()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let shutdown = Arc::new(Notify::new());
        let shutdown_rx = shutdown.clone();
        let handle = thread::Builder::new()
            .name("ual-gui-ipc".into())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let Ok(mut server) = crate::daemon::windows::instance(&name, &sid, true) else {
                        return;
                    };
                    loop {
                        let connected = tokio::select! {
                            _ = shutdown_rx.notified() => break,
                            res = server.connect() => res.is_ok(),
                        };
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let next = crate::daemon::windows::instance(&name, &sid, false);
                        if connected {
                            let mut buf = [0u8; 128];
                            if let Ok(Ok(n)) =
                                timeout(Duration::from_millis(500), server.read(&mut buf)).await
                                && let Ok(text) = std::str::from_utf8(&buf[..n])
                                && let Some(tab) = parse_raise_tab(text)
                            {
                                let _ = server.write_all(b"ok\n").await;
                                on_raise(tab);
                            }
                        }
                        match next {
                            Ok(s) => server = s,
                            Err(_) => break,
                        }
                    }
                });
            })
            .ok()?;
        Some(Guard {
            stop,
            shutdown,
            handle: Some(handle),
        })
    }
}

pub(super) struct InstanceGuard(#[allow(dead_code)] ipc::Guard);

pub(super) fn try_raise_existing(dir: &Path, tab: Option<&str>) -> bool {
    ipc::try_raise(dir, tab)
}

pub(super) fn start_listener(
    dir: &Path,
    wake: EventLoopProxy<super::host::HostEvent>,
) -> Option<InstanceGuard> {
    ipc::start_with(dir, move |tab| {
        let _ = wake.send_event(super::host::HostEvent::Raise(tab));
    })
    .map(InstanceGuard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_roundtrip_and_sanitization() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing");
        let geom = WindowGeometry {
            x: Some(120),
            y: Some(80),
            width: 1024.,
            height: 700.,
            tab: Some("apps".into()),
        };
        save_geometry(&missing, &geom);
        assert!(!missing.exists());

        let dir = tmp.path().join("profile");
        std::fs::create_dir_all(&dir).unwrap();
        save_geometry(&dir, &geom);
        assert_eq!(load_geometry(&dir, 860., 560.), Some(geom));

        save_geometry(
            &dir,
            &WindowGeometry {
                x: Some(-32000),
                y: Some(-32000),
                width: 200.,
                height: 9999.,
                tab: Some("mesh".into()),
            },
        );
        let loaded = load_geometry(&dir, 860., 560.).unwrap();
        assert_eq!(loaded.x, None);
        assert_eq!(loaded.y, None);
        assert_eq!(loaded.width, 860.);
        assert_eq!(loaded.height, MAX_H);
        assert_eq!(loaded.tab.as_deref(), Some("mesh"));

        let saved_before = std::fs::read_to_string(dir.join(GEOMETRY_FILE)).unwrap();
        save_geometry(
            &dir,
            &WindowGeometry {
                x: Some(0),
                y: Some(0),
                width: 50.,
                height: 50.,
                tab: None,
            },
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(GEOMETRY_FILE)).unwrap(),
            saved_before
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_single_instance_raise_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let guard = ipc::start_with(tmp.path(), move |tab| {
            let _ = tx.send(tab);
        })
        .expect("listener started");

        assert!(try_raise_existing(tmp.path(), Some("apps")));
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(),
            Some("apps".into())
        );

        drop(guard);
        assert!(!tmp.path().join("gui.sock").exists());
        assert!(!try_raise_existing(tmp.path(), Some("mesh")));
    }
}
