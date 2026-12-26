use super::*;
use serde_json::value::to_raw_value;

fn quote(path: &Path) -> Result<String> {
    let s = path.to_str().context("non Unicode hook path")?;
    let s = s.strip_prefix(r"\\?\").unwrap_or(s);
    ensure!(
        !s.chars().any(char::is_control) && !s.starts_with(r"UNC\"),
        "unsupported hook path"
    );
    Ok(format!("'{}'", s.replace('\\', "/").replace('\'', "'\\''")))
}

fn edit(raw: &str, exe: &Path, config: &Path, op: &str) -> Result<(bool, Option<String>)> {
    ensure!(
        matches!(op, "on" | "off" | "status"),
        "expected on, off or status"
    );
    let cmd = format!(
        "exec {} --config {} claude-desktop-rewake",
        quote(exe)?,
        quote(config)?
    );
    let group =
        json!({"hooks":[{"type":"command","command":cmd,"asyncRewake":true,"timeout":86400}]});
    let mut root = parse_object(raw)?;
    let mut hooks = root
        .get("hooks")
        .map(|v| parse_object(v.get()))
        .transpose()?
        .unwrap_or_default();
    let mut changed = false;
    let mut enabled = true;
    for event in ["SessionStart", "Stop"] {
        let mut groups: Vec<Box<RawValue>> = hooks
            .get(event)
            .map(|v| serde_json::from_str(v.get()))
            .transpose()?
            .unwrap_or_default();
        let mut index = None;
        for (i, g) in groups.iter().enumerate() {
            let obj = parse_object(g.get())?;
            let commands: Vec<Box<RawValue>> =
                serde_json::from_str(obj.get("hooks").context("invalid hook group")?.get())?;
            for c in commands {
                let fields = parse_object(c.get())?;
                if let Some(command) = fields.get("command") {
                    let text: String = serde_json::from_str(command.get())?;
                    if text.contains("claude-rewake")
                        || text.contains("claude-desktop-rewake")
                        || text.contains("claude-monitor")
                    {
                        ensure!(
                            index.is_none() && serde_json::from_str::<Value>(g.get())? == group,
                            "conflicting Claude monitor in {event}"
                        );
                        index = Some(i);
                    }
                }
            }
        }
        match (index, op) {
            (None, "on") => groups.push(to_raw_value(&group)?),
            (Some(i), "off") => {
                groups.remove(i);
            }
            _ => {
                enabled &= index.is_some();
                continue;
            }
        }
        changed = true;
        if groups.is_empty() {
            hooks.remove(event);
        } else {
            hooks.insert(event.into(), to_raw_value(&groups)?);
        }
    }
    if !changed {
        return Ok((enabled, None));
    }
    if hooks.is_empty() {
        root.remove("hooks");
    } else {
        root.insert("hooks".into(), to_raw_value(&hooks)?);
    }
    Ok((
        op == "on",
        Some(serde_json::to_string_pretty(&root)? + "\n"),
    ))
}

#[cfg(windows)]
pub fn desktop_wake(dir: &Path, op: &str) -> Result<bool> {
    let config = std::path::absolute(dir)?.join("claude.json");
    if op == "on" {
        ensure!(
            config.is_file() && !read_channel_enabled(dir),
            "configure standard Claude MCP first"
        );
    }
    let path = crate::claude_settings_dir()
        .map_err(anyhow::Error::msg)?
        .join("settings.json");
    let old = match fs::read_to_string(&path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let (enabled, data) = edit(
        old.as_deref()
            .unwrap_or("{}")
            .trim_start_matches('\u{feff}'),
        &std::env::current_exe()?,
        &config,
        op,
    )?;
    if let Some(data) = data {
        if let Some(old) = old {
            ensure!(fs::read_to_string(&path)? == old, "Claude settings changed");
            replace_atomic(&path, data.as_bytes())?;
        } else {
            save_new(&path, &data)?;
        }
    }
    Ok(enabled)
}

#[test]
fn reversible() {
    let run = |raw: &str, op: &str| {
        edit(
            raw,
            Path::new("C:/O'Brien/app.exe"),
            Path::new("D:/m cp.json"),
            op,
        )
    };
    let raw = r#"{"n":123456789012345678901234567890,"hooks":{"Stop":[{"hooks":[{"type":"command","command":"other"}]}]}}"#;
    let new = run(raw, "on").unwrap().1.unwrap();
    assert!(new.contains("123456789012345678901234567890"));
    assert!(new.contains("O'\\\\''Brien"));
    assert_eq!(run(&new, "on").unwrap(), (true, None));
    assert_eq!(run(&new, "status").unwrap(), (true, None));
    assert!(run(&new.replace("app.exe", "other.exe"), "on").is_err());
    let old = run(&new, "off").unwrap().1.unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&old).unwrap(),
        serde_json::from_str::<Value>(raw).unwrap()
    );
    assert_eq!(run(&old, "off").unwrap(), (false, None));
    assert!(run(r#"{"hooks":{},"hooks":{}}"#, "on").is_err());
}
