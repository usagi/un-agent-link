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
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new("schtasks")
            .args(["/Query", "/TN", WIN_TASK_NAME])
            .creation_flags(0x0800_0000)
            .output();
        let installed = out.is_ok_and(|o| o.status.success());
        let vbs = vbs_path(dir);
        Ok(json!({
            "platform": "windows-schtasks",
            "installed": installed,
            "enabled": installed,
            "task": WIN_TASK_NAME,
            "path": vbs.display().to_string(),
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
        std::fs::create_dir_all(&abs_dir)?;
        let vbs = vbs_path(&abs_dir);
        std::fs::write(&vbs, render_windows_vbs(&exe, &abs_dir))?;
        let tr = format!("wscript.exe //B //NoLogo \"{}\"", vbs.display());
        let create = std::process::Command::new("schtasks")
            .args([
                "/Create",
                "/F",
                "/SC",
                "ONLOGON",
                "/TN",
                WIN_TASK_NAME,
                "/TR",
                &tr,
            ])
            .creation_flags(0x0800_0000)
            .status()?;
        ensure!(create.success(), "schtasks /Create failed");
        let _ = std::process::Command::new("schtasks")
            .args(["/Run", "/TN", WIN_TASK_NAME])
            .creation_flags(0x0800_0000)
            .status();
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
        let _ = std::process::Command::new("schtasks")
            .args(["/End", "/TN", WIN_TASK_NAME])
            .creation_flags(0x0800_0000)
            .status();
        let _ = std::process::Command::new("schtasks")
            .args(["/Delete", "/F", "/TN", WIN_TASK_NAME])
            .creation_flags(0x0800_0000)
            .status();
        let vbs = vbs_path(dir);
        if vbs.is_file() {
            let _ = std::fs::remove_file(&vbs);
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
    let st = status(dir)?;
    if st["installed"] != true {
        return Ok(ServiceSyncOutcome::NotInstalled);
    }
    let current_exe =
        std::env::current_exe().context("cannot determine current executable path")?;
    let abs_dir = std::path::absolute(dir)?;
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
            let vbs = vbs_path(&abs_dir);
            std::fs::read_to_string(&vbs)
                .ok()
                .and_then(|s| parse_windows_vbs(&s))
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
        return Ok(ServiceSyncOutcome::DifferentProfile);
    };
    let case_insensitive = cfg!(windows);
    let dir_matches = if case_insensitive {
        rec_dir.eq_ignore_ascii_case(&abs_dir.display().to_string())
    } else {
        rec_dir == abs_dir.display().to_string()
    };
    if !dir_matches {
        return Ok(ServiceSyncOutcome::DifferentProfile);
    }
    if !service_path_needs_sync(&rec_exe, &rec_dir, &current_exe, &abs_dir, case_insensitive) {
        return Ok(ServiceSyncOutcome::UpToDate);
    }
    let updated = install(&abs_dir)?;
    Ok(ServiceSyncOutcome::Updated(updated))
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
