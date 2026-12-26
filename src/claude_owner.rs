//! Keep the Desktop hook bound to one process instance, even across rapid restarts.
use std::{
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
};
use windows_sys::Win32::{
    Foundation::{FILETIME, INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
    System::{Diagnostics::ToolHelp::*, Threading::*},
};

fn parents() -> io::Result<std::collections::HashMap<u32, u32>> {
    // SAFETY: only process metadata is requested. The valid snapshot is owned here.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snap = OwnedHandle::from_raw_handle(h);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut out = std::collections::HashMap::new();
        if Process32FirstW(snap.as_raw_handle(), &mut e) == 0 {
            return Err(io::Error::last_os_error());
        }
        loop {
            out.insert(e.th32ProcessID, e.th32ParentProcessID);
            if Process32NextW(snap.as_raw_handle(), &mut e) == 0 {
                break;
            }
        }
        Ok(out)
    }
}

fn process(pid: u32) -> io::Result<(OwnedHandle, u64, bool)> {
    // SAFETY: non-inheritable query/wait handle with independent output buffers.
    unsafe {
        let raw = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        );
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let h = OwnedHandle::from_raw_handle(raw);
        let mut t = [FILETIME::default(); 4];
        if GetProcessTimes(raw, &mut t[0], &mut t[1], &mut t[2], &mut t[3]) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u16; 32768];
        let mut n = buf.len() as u32;
        if QueryFullProcessImageNameW(raw, 0, buf.as_mut_ptr(), &mut n) == 0 {
            return Err(io::Error::last_os_error());
        }
        let name = String::from_utf16_lossy(&buf[..n as usize]);
        let claude = Path::new(&name)
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("claude.exe"));
        Ok((
            h,
            (u64::from(t[0].dwHighDateTime) << 32) | u64::from(t[0].dwLowDateTime),
            claude,
        ))
    }
}

pub struct Owner(OwnedHandle);
impl Owner {
    pub fn alive(&self, wait_ms: u32) -> bool {
        // SAFETY: self retains the process handle for the entire bounded wait.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), wait_ms) == WAIT_TIMEOUT }
    }
    pub fn find(thread: &str) -> Result<Option<Self>, String> {
        let parents = parents().map_err(|_| "cannot inspect Claude process tree")?;
        let mut id = std::process::id();
        let mut limit = u64::MAX;
        for _ in 0..12 {
            let (handle, start, claude) = process(id).map_err(|_| "Claude process unavailable")?;
            if start > limit {
                return Err("Claude parent changed".into());
            }
            if claude {
                let owner = Self(handle);
                let path = crate::claude_settings_dir()?.join(format!("sessions/{id}.json"));
                for _ in 0..50 {
                    if !owner.alive(0) {
                        return Ok(None);
                    }
                    if let Ok(raw) = std::fs::read(&path)
                        && let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&raw)
                    {
                        if meta["entrypoint"] != "claude-desktop" {
                            return Ok(None);
                        }
                        if meta["pid"] == id && meta["sessionId"] == thread {
                            return Ok(Some(owner));
                        }
                    }
                    if !owner.alive(100) {
                        return Ok(None);
                    }
                }
                return Err("Claude Desktop session not confirmed".into());
            }
            limit = start;
            id = *parents.get(&id).ok_or("missing Claude parent")?;
        }
        Err("missing Claude Desktop owner".into())
    }
}

#[test]
fn owner_wait_ends_on_process_exit() {
    use std::process::{Command, Stdio};
    let mut child = Command::new("cmd.exe")
        .args(["/d", "/q", "/c", "set /p answer= & exit /b 0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let (handle, _, is_claude) = process(child.id()).unwrap();
    let owner = Owner(handle);
    assert!(!is_claude);
    assert!(owner.alive(0));
    drop(child.stdin.take());
    assert!(!owner.alive(5000));
    assert!(child.wait().unwrap().success());
    assert!(!owner.alive(0));
}

// Named-pipe clients report transport errors separately from daemon rejections.
pub fn transport_failure(error: &str) -> bool {
    error == "IPC timeout" || error.starts_with("IPC failure: ")
}

#[test]
fn monitor_reconnect_only_on_transport_failure() {
    assert!(transport_failure("IPC timeout"));
    assert!(transport_failure("IPC failure: pipe closed"));
    for error in [
        "Claude channel already configured",
        "invalid monitor session",
        "monitor confirmation uncertain",
        "invalid signature",
    ] {
        assert!(!transport_failure(error));
    }
}
