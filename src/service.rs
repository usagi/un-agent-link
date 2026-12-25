//! Cross-platform background daemon registration (`service install | uninstall | status`).
//! Supports systemd user units (Linux), hidden Scheduled Tasks (Windows), and LaunchAgents (macOS).
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
const SYSTEMD_UNIT_NAME: &str = "un-agent-link.service";
#[cfg(target_os = "macos")]
const LAUNCHD_LABEL: &str = "network.usagi.un-agent-link";
#[cfg(windows)]
const WIN_TASK_NAME: &str = "UN-AgentLink";
#[cfg(windows)]
const WIN_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

#[cfg(any(test, target_os = "linux"))]
pub fn render_systemd_unit(exe: &Path, dir: &Path) -> String {
    let exe_s = exe.display().to_string().replace('"', "\\\"");
    let dir_s = dir.display().to_string().replace('"', "\\\"");
    format!(
        "[Unit]\n\
Description=UN-AgentLink Daemon\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart=\"{exe_s}\" start --dir \"{dir_s}\"\n\
Restart=on-failure\n\
RestartSec=3\n\
\n\
[Install]\n\
WantedBy=default.target\n"
    )
}

#[cfg(any(test, windows))]
pub fn render_windows_run_command(exe: &Path, dir: &Path) -> String {
    format!("\"{}\" start --dir \"{}\"", exe.display(), dir.display())
}

#[cfg(any(test, windows))]
pub(crate) fn parse_windows_run_command(content: &str) -> Option<(String, String)> {
    let line = content
        .lines()
        .map(str::trim)
        .find(|l| l.contains(" start --dir "))?;
    let val = if let Some((_, after)) = line.split_once("REG_SZ") {
        after.trim()
    } else {
        line
    };
    let inner = val.strip_prefix('"')?.strip_suffix('"')?;
    let (exe, dir) = inner.split_once("\" start --dir \"")?;
    Some((exe.to_owned(), dir.to_owned()))
}

#[cfg(any(test, windows))]
pub fn render_windows_vbs(exe: &Path, dir: &Path) -> String {
    let exe_s = exe.display().to_string().replace('"', "\"\"");
    let dir_s = dir.display().to_string().replace('"', "\"\"");
    format!(
        "Set shell = CreateObject(\"WScript.Shell\")\r\n\
shell.Run \"\"\"{exe_s}\"\" start --dir \"\"{dir_s}\"\"\", 0, False\r\n"
    )
}

#[cfg(any(test, target_os = "macos"))]
pub fn render_launchd_plist(exe: &Path, dir: &Path) -> String {
    let xml_escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let exe_s = xml_escape(&exe.display().to_string());
    let dir_s = xml_escape(&dir.display().to_string());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>network.usagi.un-agent-link</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{exe_s}</string>\n\
    <string>start</string>\n\
    <string>--dir</string>\n\
    <string>{dir_s}</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <true/>\n\
</dict>\n\
</plist>\n"
    )
}

#[cfg(target_os = "linux")]
fn unit_path() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .context("HOME or XDG_CONFIG_HOME is not set")?;
    Ok(base.join("systemd/user").join(SYSTEMD_UNIT_NAME))
}

#[cfg(target_os = "macos")]
fn plist_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist")))
}

#[cfg(windows)]
fn vbs_path(dir: &Path) -> PathBuf {
    dir.join("start-hidden.vbs")
}

#[cfg(windows)]
fn query_windows_run_stdout() -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("reg")
        .args(["query", WIN_RUN_KEY, "/v", WIN_TASK_NAME])
        .creation_flags(0x0800_0000)
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

#[cfg(windows)]
fn query_windows_legacy_task() -> bool {
    use std::os::windows::process::CommandExt;
    std::process::Command::new("schtasks")
        .args(["/Query", "/TN", WIN_TASK_NAME])
        .creation_flags(0x0800_0000)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(feature = "gui")]
pub fn start_daemon_detached(dir: &Path) -> Result<bool> {
    if std::env::var_os("UAL_SERVICE_DRY_RUN").is_some() {
        return Ok(false);
    }
    #[cfg(feature = "zenoh")]
    if crate::cluster::fetch_activity(dir).is_ok() {
        return Ok(false);
    }
    let abs_dir = std::path::absolute(dir)?;
    let exe = std::env::current_exe().context("cannot determine current executable path")?;
    #[cfg(target_os = "linux")]
    {
        if unit_path().ok().is_some_and(|p| p.is_file())
            && std::process::Command::new("systemctl")
                .args(["--user", "start", SYSTEMD_UNIT_NAME])
                .status()
                .is_ok_and(|s| s.success())
        {
            return Ok(true);
        }
        std::process::Command::new(&exe)
            .args(["start", "--dir"])
            .arg(&abs_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("failed to start background daemon")?;
        Ok(true)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        std::process::Command::new(&exe)
            .args(["start", "--dir"])
            .arg(&abs_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0800_0000 | 0x0000_0008)
            .spawn()
            .context("failed to start background daemon")?;
        Ok(true)
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new(&exe)
            .args(["start", "--dir"])
            .arg(&abs_dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("failed to start background daemon")?;
        Ok(true)
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = (&exe, &abs_dir);
        Ok(false)
    }
}

pub fn status(dir: &Path) -> Result<Value> {
    let _ = dir;
    #[cfg(target_os = "linux")]
    {
        let path = unit_path()?;
        let installed = path.is_file();
        let enabled = installed
            && std::process::Command::new("systemctl")
                .args(["--user", "is-enabled", "--quiet", SYSTEMD_UNIT_NAME])
                .status()
                .is_ok_and(|s| s.success());
        let active = std::process::Command::new("systemctl")
            .args(["--user", "is-active", "--quiet", SYSTEMD_UNIT_NAME])
            .status()
            .is_ok_and(|s| s.success());
        Ok(json!({
            "platform": "linux-systemd-user",
            "installed": installed,
            "enabled": enabled,
            "active": active,
            "path": path.display().to_string(),
        }))
    }
    #[cfg(windows)]
    {
        let _ = dir;
        let hkcu_run = query_windows_run_stdout().is_some();
        let legacy_schtasks = query_windows_legacy_task();
        let installed = hkcu_run || legacy_schtasks;
        Ok(json!({
            "platform": "windows-hkcu-run",
            "installed": installed,
            "enabled": installed,
            "hkcu_run": hkcu_run,
            "legacy_schtasks": legacy_schtasks,
            "task": WIN_TASK_NAME,
            "path": WIN_RUN_KEY,
        }))
    }
    #[cfg(target_os = "macos")]
    {
        let path = plist_path()?;
        let installed = path.is_file();
        Ok(json!({
            "platform": "macos-launchd",
            "installed": installed,
            "enabled": installed,
            "path": path.display().to_string(),
        }))
    }
}

pub fn install(dir: &Path) -> Result<Value> {
    let exe = std::env::current_exe().context("cannot determine current executable path")?;
    let abs_dir = std::path::absolute(dir)?;
    if std::env::var_os("UAL_SERVICE_DRY_RUN").is_some() {
        return Ok(json!({
            "dry_run": true,
            "exe": exe.display().to_string(),
            "dir": abs_dir.display().to_string(),
        }));
    }
    #[cfg(target_os = "linux")]
    {
        let path = unit_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, render_systemd_unit(&exe, &abs_dir))?;
        let s1 = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()?;
        ensure!(s1.success(), "systemctl --user daemon-reload failed");
        let s2 = std::process::Command::new("systemctl")
            .args(["--user", "enable", SYSTEMD_UNIT_NAME])
            .status()?;
        ensure!(s2.success(), "systemctl --user enable failed");
        let s3 = std::process::Command::new("systemctl")
            .args(["--user", "restart", SYSTEMD_UNIT_NAME])
            .status()?;
        ensure!(s3.success(), "systemctl --user restart failed");
        status(&abs_dir)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let cmd = render_windows_run_command(&exe, &abs_dir);
        let out = std::process::Command::new("reg")
            .args([
                "add",
                WIN_RUN_KEY,
                "/v",
                WIN_TASK_NAME,
                "/t",
                "REG_SZ",
                "/d",
                &cmd,
                "/f",
            ])
            .creation_flags(0x0800_0000)
            .output()
            .context("failed to run reg add")?;
        ensure!(
            out.status.success(),
            "reg add failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        // Best-effort cleanup of legacy schtasks entry and start-hidden.vbs wrapper.
        if query_windows_legacy_task() {
            let _ = std::process::Command::new("schtasks")
                .args(["/Delete", "/F", "/TN", WIN_TASK_NAME])
                .creation_flags(0x0800_0000)
                .output();
        }
        let vbs = vbs_path(&abs_dir);
        if vbs.is_file() {
            let _ = std::fs::remove_file(&vbs);
        }
        #[cfg(feature = "gui")]
        let _ = start_daemon_detached(&abs_dir);
        status(&abs_dir)
    }
    #[cfg(target_os = "macos")]
    {
        let path = plist_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, render_launchd_plist(&exe, &abs_dir))?;
        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", &domain, path.to_str().unwrap_or("")])
            .status();
        let st = std::process::Command::new("launchctl")
            .args(["bootstrap", &domain, path.to_str().unwrap_or("")])
            .status()?;
        ensure!(st.success(), "launchctl bootstrap failed");
        status(&abs_dir)
    }
}

pub fn uninstall(dir: &Path) -> Result<Value> {
    if std::env::var_os("UAL_SERVICE_DRY_RUN").is_some() {
        return Ok(json!({"dry_run": true, "uninstalled": true}));
    }
    #[cfg(target_os = "linux")]
    {
        let path = unit_path()?;
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "disable", "--now", SYSTEMD_UNIT_NAME])
            .status();
        if path.is_file() {
            std::fs::remove_file(&path)?;
        }
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        status(dir)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if query_windows_run_stdout().is_some() {
            let out = std::process::Command::new("reg")
                .args(["delete", WIN_RUN_KEY, "/v", WIN_TASK_NAME, "/f"])
                .creation_flags(0x0800_0000)
                .output()
                .context("failed to run reg delete")?;
            ensure!(
                out.status.success(),
                "reg delete failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let vbs = vbs_path(dir);
        if vbs.is_file() {
            let _ = std::fs::remove_file(&vbs);
        }
        if query_windows_legacy_task() {
            let _ = std::process::Command::new("schtasks")
                .args(["/End", "/TN", WIN_TASK_NAME])
                .creation_flags(0x0800_0000)
                .output();
            let del = std::process::Command::new("schtasks")
                .args(["/Delete", "/F", "/TN", WIN_TASK_NAME])
                .creation_flags(0x0800_0000)
                .output()
                .context("failed to run schtasks /Delete")?;
            if !del.status.success() && query_windows_legacy_task() {
                let err_text = String::from_utf8_lossy(&del.stderr);
                let detail = err_text.trim();
                anyhow::bail!(
                    "旧タスク {WIN_TASK_NAME} を削除できませんでした（管理者権限で作成された可能性があります）: {detail} — 管理者権限で `schtasks /Delete /F /TN {WIN_TASK_NAME}` を実行してください"
                );
            }
        }
        status(dir)
    }
    #[cfg(target_os = "macos")]
    {
        let path = plist_path()?;
        let uid = unsafe { libc::getuid() };
        let domain = format!("gui/{uid}");
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", &domain, path.to_str().unwrap_or("")])
            .status();
        if path.is_file() {
            std::fs::remove_file(&path)?;
        }
        status(dir)
    }
}

#[derive(Debug)]
pub enum ServiceSyncOutcome {
    NotInstalled,
    UpToDate,
    DifferentProfile,
    Updated(Value),
    Started,
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn parse_systemd_exec(content: &str) -> Option<(String, String)> {
    let line = content
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("ExecStart=\""))?;
    let rest = line.strip_prefix("ExecStart=\"")?;
    let mut exe = String::new();
    let mut chars = rest.chars().peekable();
    let mut closed = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'"') {
            exe.push('"');
            chars.next();
        } else if ch == '"' {
            closed = true;
            break;
        } else {
            exe.push(ch);
        }
    }
    if !closed {
        return None;
    }
    let tail: String = chars.collect();
    let dir_rest = tail.strip_prefix(" start --dir \"")?;
    let mut dir = String::new();
    let mut dchars = dir_rest.chars().peekable();
    let mut dclosed = false;
    while let Some(ch) = dchars.next() {
        if ch == '\\' && dchars.peek() == Some(&'"') {
            dir.push('"');
            dchars.next();
        } else if ch == '"' {
            dclosed = true;
            break;
        } else {
            dir.push(ch);
        }
    }
    if !dclosed || dchars.next().is_some() {
        return None;
    }
    Some((exe, dir))
}

#[cfg(any(test, windows))]
pub(crate) fn parse_windows_vbs(content: &str) -> Option<(String, String)> {
    let line = content
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("shell.Run \"\"\""))?;
    let inner = line
        .strip_prefix("shell.Run \"\"\"")?
        .strip_suffix("\"\"\", 0, False")?;
    let (exe_raw, dir_raw) = inner.split_once("\"\" start --dir \"\"")?;
    Some((exe_raw.replace("\"\"", "\""), dir_raw.replace("\"\"", "\"")))
}

#[cfg(any(test, target_os = "macos"))]
pub(crate) fn parse_launchd_plist(content: &str) -> Option<(String, String)> {
    let (_, after_key) = content.split_once("<key>ProgramArguments</key>")?;
    let (_, after_arr) = after_key.split_once("<array>")?;
    let (arr, _) = after_arr.split_once("</array>")?;
    let mut items = Vec::new();
    let mut rest = arr;
    while let Some((_, after_open)) = rest.split_once("<string>") {
        let (val, after_close) = after_open.split_once("</string>")?;
        let unescaped = val
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        items.push(unescaped);
        rest = after_close;
    }
    if items.len() == 4 && items[1] == "start" && items[2] == "--dir" {
        Some((items[0].clone(), items[3].clone()))
    } else {
        None
    }
}

#[cfg(any(test, feature = "gui"))]
pub(crate) fn service_path_needs_sync(
    recorded_exe: &str,
    recorded_dir: &str,
    current_exe: &Path,
    current_dir: &Path,
    case_insensitive: bool,
) -> bool {
    let eq = |a: &str, b: &str| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    let cur_dir = current_dir.display().to_string();
    let cur_exe = current_exe.display().to_string();
    if !eq(recorded_dir, &cur_dir) {
        return false;
    }
    !eq(recorded_exe, &cur_exe)
}

#[cfg(feature = "gui")]
pub fn sync_installed_executable(dir: &Path) -> Result<ServiceSyncOutcome> {
    if std::env::var_os("UAL_SERVICE_DRY_RUN").is_some() {
        return Ok(ServiceSyncOutcome::UpToDate);
    }
    let abs_dir = std::path::absolute(dir)?;
    let st = status(&abs_dir)?;
    let current_exe =
        std::env::current_exe().context("cannot determine current executable path")?;
    if st["installed"] != true {
        if start_daemon_detached(&abs_dir)? {
            return Ok(ServiceSyncOutcome::Started);
        }
        return Ok(ServiceSyncOutcome::NotInstalled);
    }
    #[cfg(windows)]
    if st["hkcu_run"] != true && st["legacy_schtasks"] == true {
        let vbs = vbs_path(&abs_dir);
        let matches_profile = std::fs::read_to_string(&vbs)
            .ok()
            .and_then(|s| parse_windows_vbs(&s))
            .is_some_and(|(_, rec_dir)| {
                rec_dir.eq_ignore_ascii_case(&abs_dir.display().to_string())
            });
        if matches_profile {
            let updated = install(&abs_dir)?;
            return Ok(ServiceSyncOutcome::Updated(updated));
        }
        if start_daemon_detached(&abs_dir)? {
            return Ok(ServiceSyncOutcome::Started);
        }
        return Ok(ServiceSyncOutcome::DifferentProfile);
    }
    let parsed = {
        #[cfg(target_os = "linux")]
        {
            let path = unit_path()?;
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| parse_systemd_exec(&s))
        }
        #[cfg(windows)]
        {
            query_windows_run_stdout().and_then(|s| parse_windows_run_command(&s))
        }
        #[cfg(target_os = "macos")]
        {
            let path = plist_path()?;
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| parse_launchd_plist(&s))
        }
    };
    let Some((rec_exe, rec_dir)) = parsed else {
        if start_daemon_detached(&abs_dir)? {
            return Ok(ServiceSyncOutcome::Started);
        }
        return Ok(ServiceSyncOutcome::DifferentProfile);
    };
    let case_insensitive = cfg!(windows);
    let dir_matches = if case_insensitive {
        rec_dir.eq_ignore_ascii_case(&abs_dir.display().to_string())
    } else {
        rec_dir == abs_dir.display().to_string()
    };
    if !dir_matches {
        if start_daemon_detached(&abs_dir)? {
            return Ok(ServiceSyncOutcome::Started);
        }
        return Ok(ServiceSyncOutcome::DifferentProfile);
    }
    if service_path_needs_sync(&rec_exe, &rec_dir, &current_exe, &abs_dir, case_insensitive) {
        let updated = install(&abs_dir)?;
        return Ok(ServiceSyncOutcome::Updated(updated));
    }
    if start_daemon_detached(&abs_dir)? {
        return Ok(ServiceSyncOutcome::Started);
    }
    Ok(ServiceSyncOutcome::UpToDate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_service_definitions() {
        let exe = Path::new("/opt/un-agent-link/un-agent-link");
        let dir = Path::new("/home/alice/.local/share/un-agent-link");
        let unit = render_systemd_unit(exe, dir);
        assert!(unit.contains("ExecStart=\"/opt/un-agent-link/un-agent-link\" start --dir"));
        assert!(unit.contains("Restart=on-failure"));

        let vbs = render_windows_vbs(
            Path::new(r"C:\App\un-agent-link.exe"),
            Path::new(r"C:\Users\alice\AppData\Local\un-agent-link"),
        );
        assert!(vbs.contains("WScript.Shell"));
        assert!(vbs.contains(", 0, False"));

        let plist = render_launchd_plist(exe, dir);
        assert!(plist.contains("<string>network.usagi.un-agent-link</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));

        assert_eq!(
            parse_systemd_exec(&unit),
            Some((
                "/opt/un-agent-link/un-agent-link".into(),
                "/home/alice/.local/share/un-agent-link".into()
            ))
        );
        assert_eq!(
            parse_windows_vbs(&vbs),
            Some((
                r"C:\App\un-agent-link.exe".into(),
                r"C:\Users\alice\AppData\Local\un-agent-link".into()
            ))
        );
        let run_cmd = render_windows_run_command(
            Path::new(r"C:\App\un-agent-link.exe"),
            Path::new(r"C:\Users\alice\AppData\Local\un-agent-link"),
        );
        assert_eq!(
            parse_windows_run_command(&run_cmd),
            Some((
                r"C:\App\un-agent-link.exe".into(),
                r"C:\Users\alice\AppData\Local\un-agent-link".into()
            ))
        );
        let reg_out = format!(
            "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    UN-AgentLink    REG_SZ    {run_cmd}\r\n\r\n"
        );
        assert_eq!(
            parse_windows_run_command(&reg_out),
            Some((
                r"C:\App\un-agent-link.exe".into(),
                r"C:\Users\alice\AppData\Local\un-agent-link".into()
            ))
        );
        assert_eq!(
            parse_launchd_plist(&plist),
            Some((
                "/opt/un-agent-link/un-agent-link".into(),
                "/home/alice/.local/share/un-agent-link".into()
            ))
        );
    }

    #[test]
    fn sync_detection_respects_profile_and_case() {
        let dir = Path::new("/home/alice/.local/share/un-agent-link");
        let exe1 = Path::new("/opt/un-agent-link/v1/un-agent-link");
        let exe2 = Path::new("/opt/un-agent-link/v2/un-agent-link");
        assert!(!service_path_needs_sync(
            exe1.to_str().unwrap(),
            dir.to_str().unwrap(),
            exe1,
            dir,
            false
        ));
        assert!(service_path_needs_sync(
            exe1.to_str().unwrap(),
            dir.to_str().unwrap(),
            exe2,
            dir,
            false
        ));
        assert!(!service_path_needs_sync(
            exe1.to_str().unwrap(),
            "/opt/other-profile",
            exe2,
            dir,
            false
        ));

        let wdir = Path::new(r"C:\App\Profile");
        let wexe = Path::new(r"C:\App\un-agent-link.exe");
        assert!(!service_path_needs_sync(
            r"c:\app\un-agent-link.exe",
            r"c:\app\profile",
            wexe,
            wdir,
            true
        ));
        assert!(service_path_needs_sync(
            r"c:\app-old\un-agent-link.exe",
            r"c:\app\profile",
            wexe,
            wdir,
            true
        ));
    }
}
