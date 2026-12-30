//! Native Windows system tray icon (`Shell_NotifyIconW`) for the U.N. AgentLink daemon.
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    ptr::{null, null_mut},
    sync::Mutex,
    thread,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Shell::{
            NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
            DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics, HICON,
            IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTCOLOR, LR_SHARED, LoadIconW, LoadImageW,
            MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
            SM_CXSMICON, SM_CYSMICON, SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
            TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY,
            WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
        },
    },
};

const WM_TRAY: u32 = WM_APP + 1;
const ID_MONITOR: usize = 1001;
const ID_GUI: usize = 1002;
const ID_PAUSE: usize = 1003;
const ID_RESUME: usize = 1004;
const ID_QUIT: usize = 1005;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct TrayState {
    dir: PathBuf,
    japanese: bool,
    db: super::Shared,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

static STATE: Mutex<Option<TrayState>> = Mutex::new(None);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn spawn_self(args: &[&str]) {
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY => {
            let ev = (lparam & 0xffff) as u32;
            match ev {
                WM_LBUTTONUP => {
                    if let Ok(guard) = STATE.lock()
                        && let Some(st) = guard.as_ref()
                    {
                        let d = st.dir.to_string_lossy().into_owned();
                        spawn_self(&["monitor", "--dir", &d]);
                    }
                }
                WM_RBUTTONUP => unsafe {
                    use un_agent_link::sqlite::control::IntakeMode;
                    let (ja, intake) = STATE
                        .lock()
                        .ok()
                        .and_then(|g| {
                            g.as_ref().map(|s| {
                                let mode =
                                    s.db.try_lock().ok().and_then(|db| db.current_mode().ok());
                                (s.japanese, IntakeMode::from_mode_str(mode.as_deref()))
                            })
                        })
                        .unwrap_or((false, IntakeMode::Offline));
                    let menu = CreatePopupMenu();
                    if !menu.is_null() {
                        let lbl = |jp: &str, en: &str| wide(if ja { jp } else { en });
                        AppendMenuW(
                            menu,
                            MF_STRING,
                            ID_MONITOR,
                            lbl("ライブ観測ビューを開く", "Open Live Monitor").as_ptr(),
                        );
                        AppendMenuW(
                            menu,
                            MF_STRING,
                            ID_GUI,
                            lbl("管理画面を開く", "Open Settings").as_ptr(),
                        );
                        AppendMenuW(menu, MF_SEPARATOR, 0, null());
                        let pause_flags = if intake.can_pause() {
                            MF_STRING
                        } else {
                            MF_STRING | MF_GRAYED
                        };
                        AppendMenuW(
                            menu,
                            pause_flags,
                            ID_PAUSE,
                            lbl("受付を一時停止", "Pause intake").as_ptr(),
                        );
                        let resume_flags = if intake.can_resume() {
                            MF_STRING
                        } else {
                            MF_STRING | MF_GRAYED
                        };
                        AppendMenuW(
                            menu,
                            resume_flags,
                            ID_RESUME,
                            lbl("受付を再開", "Resume intake").as_ptr(),
                        );
                        AppendMenuW(menu, MF_SEPARATOR, 0, null());
                        AppendMenuW(
                            menu,
                            MF_STRING,
                            ID_QUIT,
                            lbl("U.N. AgentLink を終了", "Quit U.N. AgentLink").as_ptr(),
                        );
                        let mut pt = POINT { x: 0, y: 0 };
                        GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        TrackPopupMenu(
                            menu,
                            TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            null(),
                        );
                        DestroyMenu(menu);
                    }
                },
                _ => {}
            }
            0
        }
        WM_COMMAND => {
            let cmd = wparam & 0xffff;
            if let Ok(mut guard) = STATE.lock()
                && let Some(st) = guard.as_mut()
            {
                let d = st.dir.to_string_lossy().into_owned();
                match cmd {
                    ID_MONITOR => spawn_self(&["monitor", "--dir", &d]),
                    ID_GUI => spawn_self(&["--gui", &d]),
                    ID_PAUSE => {
                        let db = st.db.clone();
                        let _ = thread::spawn(move || {
                            if let Ok(mut store) = db.lock() {
                                let _ = store
                                    .operate(un_agent_link::sqlite::control::Operator::Pause {});
                            }
                        });
                    }
                    ID_RESUME => {
                        let db = st.db.clone();
                        let _ = thread::spawn(move || {
                            if let Ok(mut store) = db.lock() {
                                let _ = store
                                    .operate(un_agent_link::sqlite::control::Operator::Resume {});
                            }
                        });
                    }
                    ID_QUIT => {
                        if let Some(tx) = st.shutdown.take() {
                            let _ = tx.send(());
                        }
                        unsafe {
                            PostMessageW(hwnd, WM_CLOSE, 0, 0);
                        }
                    }
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

pub struct TrayGuard {
    hwnd: usize,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for TrayGuard {
    fn drop(&mut self) {
        if self.hwnd != 0 {
            unsafe {
                PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0);
            }
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Ok(mut g) = STATE.lock() {
            *g = None;
        }
    }
}

pub fn start(
    dir: PathBuf,
    node: String,
    db: super::Shared,
    shutdown: tokio::sync::oneshot::Sender<()>,
) -> Option<TrayGuard> {
    if std::env::var_os("UAL_NO_TRAY").is_some() {
        return None;
    }
    let japanese = crate::i18n::language() == crate::i18n::Lang::Ja;
    if let Ok(mut g) = STATE.lock() {
        *g = Some(TrayState {
            dir,
            japanese,
            db,
            shutdown: Some(shutdown),
        });
    }
    let (tx, rx) = std::sync::mpsc::channel::<usize>();
    let handle = thread::Builder::new()
        .name("ual-tray".into())
        .spawn(move || unsafe {
            let hinst = GetModuleHandleW(null());
            let class_name = wide("UNAgentLinkTrayWindow");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinst,
                lpszClassName: class_name.as_ptr(),
                ..std::mem::zeroed()
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                wide("U.N. AgentLink").as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            let _ = tx.send(hwnd as usize);
            if hwnd.is_null() {
                return;
            }
            let cx = GetSystemMetrics(SM_CXSMICON);
            let cy = GetSystemMetrics(SM_CYSMICON);
            let mut hicon = LoadImageW(
                hinst,
                std::ptr::without_provenance::<u16>(2),
                IMAGE_ICON,
                cx,
                cy,
                LR_DEFAULTCOLOR | LR_SHARED,
            ) as HICON;
            if hicon.is_null() {
                hicon = LoadIconW(hinst, std::ptr::without_provenance::<u16>(1));
            }
            if hicon.is_null() {
                hicon = LoadIconW(null_mut(), IDI_APPLICATION);
            }
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY;
            nid.hIcon = hicon;
            let tip = wide(&format!("U.N. AgentLink ({node})"));
            let copy_len = tip.len().min(nid.szTip.len());
            nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
            Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Shell_NotifyIconW(NIM_DELETE, &nid);
        })
        .ok()?;
    let hwnd = rx.recv_timeout(std::time::Duration::from_secs(2)).ok()?;
    if hwnd == 0 {
        let _ = handle.join();
        return None;
    }
    Some(TrayGuard {
        hwnd,
        handle: Some(handle),
    })
}
