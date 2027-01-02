//! Optional, local Windows desktop wake. Never inject input or create a task.
use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::Path,
    time::SystemTime,
};
use un_agent_link::sqlite::Notice;
use uuid::Uuid;

fn eligible(home: &Path, target: Uuid, batch: &[Notice], now: SystemTime) -> Result<bool> {
    let db = |name: &str| -> Result<Connection> {
        let path = home.join(name);
        ensure!(
            path.symlink_metadata()?.is_file(),
            "invalid profile database"
        );
        Ok(Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?)
    };
    let id = target.to_string();
    let Some(n) = batch.first() else {
        return Ok(false);
    };
    let marker = if batch.len() == 1 {
        format!("U.N. AgentLink {} {}.", n.kind, n.request_id)
    } else {
        super::batch_content(batch)
    };
    let first: Option<(i64, bool)> = db("queue_1.sqlite")?
        .query_row(
            "SELECT created_at_ms,instr(payload_json,?1)>0 OR instr(payload_json,?3)>0 FROM queued_items
         WHERE thread_id=?2 ORDER BY queue_order LIMIT 1",
            (&marker, &id, format!("UN-AgentLink {} {}.", n.kind,n.request_id)),
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((queued, true)) = first else {
        return Ok(false);
    };
    let millis = i64::try_from(now.duration_since(SystemTime::UNIX_EPOCH)?.as_millis())?;
    if queued <= 0 || millis - queued < 120000 {
        return Ok(false);
    }
    let path = super::activity::transcript(home, target)?;
    let mut f = fs::File::open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || now.duration_since(m.modified()?)?.as_secs() < 60 {
        return Ok(false);
    }
    f.seek(SeekFrom::Start(m.len().saturating_sub(131072)))?;
    let mut buf = Vec::new();
    f.take(131073).read_to_end(&mut buf)?;
    if buf.len() > 131072 {
        return Ok(false);
    }
    let last = buf
        .rsplit(|c| *c == b'\n')
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    Ok(serde_json::from_slice::<serde_json::Value>(last)
        .is_ok_and(|v| v["type"] == "event_msg" && v["payload"]["type"] == "task_complete"))
}

#[cfg(windows)]
mod desktop {
    use super::*;
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM},
        System::{RemoteDesktop::*, StationsAndDesktops::*, SystemInformation::GetTickCount},
        UI::{Input::KeyboardAndMouse::*, Shell::*, WindowsAndMessaging::*},
    };
    pub(super) fn idle() -> bool {
        // SAFETY: query the active console only and close the input desktop handle.
        unsafe {
            let mut sid = 0;
            if ProcessIdToSessionId(std::process::id(), &mut sid) == 0
                || sid != WTSGetActiveConsoleSessionId()
            {
                return false;
            }
            let mut i = LASTINPUTINFO {
                cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
                dwTime: 0,
            };
            if GetLastInputInfo(&mut i) == 0 || GetTickCount().wrapping_sub(i.dwTime) < 120000 {
                return false;
            }
            let d = OpenInputDesktop(0, 0, 1);
            if d.is_null() {
                return false;
            }
            let mut buf = [0u16; 128];
            let mut used = 0;
            let ok =
                GetUserObjectInformationW(d, UOI_NAME, buf.as_mut_ptr().cast(), 256, &mut used);
            CloseDesktop(d);
            ok != 0
                && String::from_utf16_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(128)])
                    == "Default"
        }
    }
    struct Check<'a> {
        gui: &'a Path,
        found: bool,
    }
    unsafe extern "system" fn inspect(hwnd: HWND, param: LPARAM) -> i32 {
        // SAFETY: EnumWindows synchronously passes our live Check pointer.
        unsafe {
            let check = &mut *(param as *mut Check<'_>);
            let mut pid = 0;
            if IsWindowVisible(hwnd) != 0
                && GetWindowThreadProcessId(hwnd, &mut pid) != 0
                && crate::adapters::agentapi::image(pid).as_deref() == Some(check.gui)
            {
                check.found = true;
                return 0;
            }
        }
        1
    }
    pub(super) fn ready(gui: &Path) -> bool {
        let mut check = Check { gui, found: false };
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        // SAFETY: all string buffers remain live for these synchronous calls.
        unsafe {
            EnumWindows(Some(inspect), &mut check as *mut _ as LPARAM);
            if !check.found
                || AssocQueryStringW(
                    ASSOCF_IS_PROTOCOL,
                    ASSOCSTR_EXECUTABLE,
                    windows_sys::core::w!("codex"),
                    std::ptr::null(),
                    buffer.as_mut_ptr(),
                    &mut size,
                ) != 0
            {
                return false;
            }
        }
        let Some(end) = buffer.iter().position(|c| *c == 0) else {
            return false;
        };
        String::from_utf16(&buffer[..end])
            .ok()
            .and_then(|s| fs::canonicalize(s).ok())
            .as_deref()
            == Some(gui)
    }
    pub(super) fn open(target: Uuid) {
        let uri: Vec<u16> = format!("codex://threads/{target}\0")
            .encode_utf16()
            .collect();
        // SAFETY: only a canonical, locally configured UUID enters the URI.
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                std::ptr::null(),
                uri.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            );
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Cancel,
    WaitForIdle,
    Open,
}

fn decide(allowed: bool, idle: bool) -> Decision {
    match (allowed, idle) {
        (false, _) => Decision::Cancel,
        (true, false) => Decision::WaitForIdle,
        (true, true) => Decision::Open,
    }
}

#[cfg(windows)]
pub(crate) async fn attempt(
    db: &std::sync::Arc<std::sync::Mutex<crate::Database>>,
    home: &Path,
    gui: &Path,
    target: Uuid,
    notices: &[Notice],
    dynamic: bool,
) -> Decision {
    let (home, gui, db, batch) = (
        home.to_owned(),
        gui.to_owned(),
        db.clone(),
        notices.to_vec(),
    );
    tokio::task::spawn_blocking(move || {
        let allowed = || {
            db.lock().is_ok_and(|mut store| {
                batch.iter().any(|n| {
                    if dynamic {
                        store.native_wake_allowed(n, &target.to_string())
                    } else {
                        store.wake_allowed(n)
                    }
                    .unwrap_or(false)
                })
            })
        };
        match decide(allowed(), desktop::idle()) {
            Decision::Open => (),
            other => return other,
        }
        let live_gui = crate::adapters::resolve_versioned_bin(&gui)
            .and_then(|p| fs::canonicalize(p).ok())
            .unwrap_or(gui);
        if !desktop::ready(&live_gui)
            || !eligible(&home, target, &batch, SystemTime::now()).unwrap_or(false)
        {
            return Decision::Cancel;
        }
        let decision = decide(allowed(), desktop::idle());
        if decision == Decision::Open {
            desktop::open(target);
        }
        decision
    })
    .await
    .unwrap_or(Decision::Cancel)
}

#[test]
fn busy_desktop_defers_only_while_allowed() {
    assert_eq!(decide(true, false), Decision::WaitForIdle);
    assert_eq!(decide(false, false), Decision::Cancel);
    assert_eq!(decide(false, true), Decision::Cancel);
    assert_eq!(decide(true, true), Decision::Open);
}

#[test]
fn only_matching_idle_completed_queue_head_is_eligible() {
    use std::time::Duration;
    let d = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let home = d.path().canonicalize().unwrap();
    fs::create_dir(home.join("sessions")).unwrap();
    let target = Uuid::from_u128(1);
    let n = Notice {
        request_id: "ticket".into(),
        recipient: "client".into(),
        kind: "ask".into(),
    };
    let file = home.join(format!("sessions/{target}.jsonl"));
    fs::write(
        &file,
        r#"{"type":"event_msg","payload":{"type":"task_complete"}}"#,
    )
    .unwrap();
    let q = Connection::open(home.join("queue_1.sqlite")).unwrap();
    q.execute_batch("CREATE TABLE queued_items(thread_id,queue_order,created_at_ms,payload_json)")
        .unwrap();
    q.execute(
        "INSERT INTO queued_items VALUES(?,1,50,'U.N. AgentLink ask ticket.')",
        [target.to_string()],
    )
    .unwrap();
    let s = Connection::open(home.join("state_5.sqlite")).unwrap();
    s.execute_batch("CREATE TABLE threads(id,rollout_path,archived)")
        .unwrap();
    s.execute(
        "INSERT INTO threads VALUES(?,?,0)",
        (target.to_string(), file.to_str().unwrap()),
    )
    .unwrap();
    let now = SystemTime::now();
    let later = now + Duration::from_secs(180);
    assert!(!eligible(&home, target, std::slice::from_ref(&n), now).unwrap_or(false));
    assert!(eligible(&home, target, std::slice::from_ref(&n), later).unwrap());
    let replies = [
        Notice {
            kind: "reply".into(),
            ..n.clone()
        },
        Notice {
            kind: "reply".into(),
            request_id: "another".into(),
            ..n.clone()
        },
    ];
    q.execute(
        "UPDATE queued_items SET payload_json=?",
        [super::batch_content(&replies)],
    )
    .unwrap();
    assert!(eligible(&home, target, &replies, later).unwrap());
    q.execute(
        "UPDATE queued_items SET payload_json='U.N. AgentLink ask ticket.'",
        [],
    )
    .unwrap();
    q.execute(
        "INSERT INTO queued_items VALUES(?,0,20,'other')",
        [target.to_string()],
    )
    .unwrap();
    assert!(!eligible(&home, target, std::slice::from_ref(&n), later).unwrap());
    q.execute("DELETE FROM queued_items WHERE queue_order=0", [])
        .unwrap();
    fs::write(&file, b"busy").unwrap();
    assert!(!eligible(&home, target, std::slice::from_ref(&n), later).unwrap());
}
