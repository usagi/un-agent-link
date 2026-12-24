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
            .args(["--user", "enable", "--now", SYSTEMD_UNIT_NAME])
            .status()?;
        ensure!(s2.success(), "systemctl --user enable --now failed");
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
    }
}
