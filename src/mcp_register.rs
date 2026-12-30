//! Safe MCP configuration generator and editor for AI client applications.
//! Preserves unrelated JSON values (including arbitrary-precision integers) and TOML tables,
//! and rejects duplicate JSON keys at every object level.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json, value::RawValue};
use std::{collections::BTreeMap, fs, io::Write, path::Path};
use toml_edit::DocumentMut;

#[cfg(any(windows, test))]
mod desktop;
#[cfg(windows)]
pub use desktop::desktop_wake;
const SERVER_NAME: &str = "un-agent-link";

type Fields = BTreeMap<String, Box<RawValue>>;

fn parse_object(raw: &str) -> Result<Fields> {
    use serde::de::{Deserializer, Error, MapAccess, Visitor};
    struct Object;
    impl<'de> Visitor<'de> for Object {
        type Value = Fields;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Fields, A::Error> {
            let mut fields = Fields::new();
            while let Some((k, v)) = map.next_entry()? {
                if fields.insert(k, v).is_some() {
                    return Err(A::Error::custom("duplicate key"));
                }
            }
            Ok(fields)
        }
    }
    let mut parser = serde_json::Deserializer::from_str(raw);
    let result = parser.deserialize_map(Object).context("invalid MCP JSON")?;
    parser.end()?;
    Ok(result)
}

pub(crate) fn replace_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("file parent")?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn save_new(path: &Path, data: &str) -> Result<()> {
    let parent = path.parent().context("file parent")?;
    fs::create_dir_all(parent)?;
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.write(true).create_new(true).open(path)?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn json_server_matches(old: &Value, target: &Value, remove: bool) -> bool {
    let (Some(old_obj), Some(target_obj)) = (old.as_object(), target.as_object()) else {
        return false;
    };
    if target_obj.len() != 2 {
        return false;
    }
    for (k, v) in old_obj {
        match k.as_str() {
            "command" | "args" => {}
            "disabled" => {
                if remove {
                    if !v.is_boolean() {
                        return false;
                    }
                } else if v.as_bool() != Some(false) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    old_obj.get("command") == target_obj.get("command")
        && old_obj.get("args") == target_obj.get("args")
}

fn json_edit(raw: &str, wanted: &str, remove: bool, replace: bool) -> Result<Option<String>> {
    let mut doc = parse_object(raw)?;
    let mut servers = doc
        .get("mcpServers")
        .map(|m| parse_object(m.get()))
        .transpose()?
        .unwrap_or_default();
    let snippet: Value = serde_json::from_str(wanted)?;
    let target = &snippet["mcpServers"][SERVER_NAME];
    if let Some(old) = servers.get(SERVER_NAME) {
        let _ = parse_object(old.get())?;
        let old_val: Value = serde_json::from_str(old.get())?;
        let matches = json_server_matches(&old_val, target, remove);
        if replace && !remove {
            if matches {
                return Ok(None);
            }
            servers.insert(SERVER_NAME.into(), serde_json::value::to_raw_value(target)?);
        } else {
            ensure!(matches, "conflicting MCP registration; file unchanged");
            if !remove {
                return Ok(None);
            }
            servers.remove(SERVER_NAME);
        }
    } else if remove {
        return Ok(None);
    } else {
        servers.insert(SERVER_NAME.into(), serde_json::value::to_raw_value(target)?);
    }
    doc.insert(
        "mcpServers".into(),
        RawValue::from_string(serde_json::to_string_pretty(&servers)?)?,
    );
    Ok(Some(serde_json::to_string_pretty(&doc)? + "\n"))
}

fn toml_server_matches(old: &toml_edit::Item, target: &toml_edit::Item, remove: bool) -> bool {
    let (Some(old_tbl), Some(target_tbl)) = (old.as_table_like(), target.as_table_like()) else {
        return false;
    };
    if target_tbl.len() != 2 {
        return false;
    }
    for (k, v) in old_tbl.iter() {
        match k {
            "command" | "args" => {}
            "enabled" => {
                if remove {
                    if v.as_bool().is_none() {
                        return false;
                    }
                } else if v.as_bool() != Some(true) {
                    return false;
                }
            }
            _ => return false,
        }
    }
    let old_cmd = old_tbl.get("command").and_then(toml_edit::Item::as_str);
    let target_cmd = target_tbl.get("command").and_then(toml_edit::Item::as_str);
    if old_cmd.is_none() || old_cmd != target_cmd {
        return false;
    }
    let (Some(old_args), Some(target_args)) = (
        old_tbl.get("args").and_then(toml_edit::Item::as_array),
        target_tbl.get("args").and_then(toml_edit::Item::as_array),
    ) else {
        return false;
    };
    old_args.len() == target_args.len()
        && old_args
            .iter()
            .zip(target_args.iter())
            .all(|(a, b)| a.as_str().is_some() && a.as_str() == b.as_str())
}

fn toml_edit_server(
    raw: &str,
    wanted: &str,
    remove: bool,
    replace: bool,
) -> Result<Option<String>> {
    let mut doc = raw
        .parse::<DocumentMut>()
        .map_err(|_| anyhow::anyhow!("invalid MCP TOML"))?;
    let cfg = wanted
        .parse::<DocumentMut>()
        .context("invalid generated TOML")?;
    let target = &cfg["mcp_servers"][SERVER_NAME];
    if !doc.contains_key("mcp_servers") {
        if remove {
            return Ok(None);
        }
        let mut t = toml_edit::Table::new();
        t.set_implicit(true);
        doc["mcp_servers"] = toml_edit::Item::Table(t);
    }
    let servers = doc["mcp_servers"]
        .as_table_mut()
        .context("invalid MCP server table")?;
    if let Some(old) = servers.get(SERVER_NAME) {
        let matches = toml_server_matches(old, target, remove);
        if replace && !remove {
            if matches {
                return Ok(None);
            }
            servers.insert(SERVER_NAME, target.clone());
        } else {
            ensure!(matches, "conflicting MCP registration; file unchanged");
            if !remove {
                return Ok(None);
            }
            servers.remove(SERVER_NAME);
        }
    } else if remove {
        return Ok(None);
    } else {
        servers.insert(SERVER_NAME, target.clone());
    }
    Ok(Some(doc.to_string()))
}

pub(crate) fn read_channel_enabled(dir: &Path) -> bool {
    let toml_path = dir.join("config.toml");
    if toml_path.is_file() {
        return fs::read_to_string(&toml_path)
            .ok()
            .and_then(|raw| raw.parse::<DocumentMut>().ok())
            .and_then(|doc| {
                doc.get("notifications")
                    .and_then(|t| t.as_table())
                    .and_then(|t| t.get("claude_channel"))
                    .and_then(|v| v.as_bool())
            })
            .unwrap_or(false);
    }
    false
}

/// Build an MCP client entry snippet (`mcpServers` JSON or Codex `mcp_servers` TOML).
pub fn print_snippet(dir: &Path, agent: &str, toml: bool) -> Result<String> {
    ensure!(
        crate::cluster::valid_node_name(agent),
        "invalid agent name: {agent}"
    );
    let exe = std::env::current_exe()
        .context("cannot locate current executable")?
        .display()
        .to_string();
    let cfg_path = dir.join(format!("{agent}.json"));
    let mut args = if cfg_path.is_file() {
        vec!["--config".to_owned(), cfg_path.display().to_string()]
    } else {
        vec![
            "--dir".to_owned(),
            dir.display().to_string(),
            "--as".to_owned(),
            agent.to_owned(),
        ]
    };
    if agent == "claude" && read_channel_enabled(dir) {
        args.push("claude-channel".to_owned());
    } else {
        args.push("mcp".to_owned());
    }
    if toml {
        let mut doc = DocumentMut::new();
        let mut srv = toml_edit::Table::new();
        srv["command"] = toml_edit::value(exe);
        let mut arr = toml_edit::Array::new();
        for a in &args {
            arr.push(a.as_str());
        }
        srv["args"] = toml_edit::value(arr);
        let mut root = toml_edit::Table::new();
        root.set_implicit(true);
        root[SERVER_NAME] = toml_edit::Item::Table(srv);
        doc["mcp_servers"] = toml_edit::Item::Table(root);
        Ok(doc.to_string())
    } else {
        let snippet = json!({
            "mcpServers": {
                SERVER_NAME: {
                    "command": exe,
                    "args": args,
                }
            }
        });
        Ok(serde_json::to_string_pretty(&snippet)? + "\n")
    }
}

/// Preview, apply, or remove the U.N. AgentLink MCP server entry in a client settings file.
pub fn change(dir: &Path, app: &str, op: &str, file: &Path) -> Result<Value> {
    ensure!(
        crate::cluster::valid_node_name(app)
            && matches!(op, "diff" | "apply" | "replace" | "remove"),
        "expected APP diff|apply|replace|remove FILE"
    );
    let agent = if app == "claude-desktop" {
        "claude"
    } else {
        app
    };
    let toml = app == "codex" || file.extension().is_some_and(|e| e == "toml");
    let wanted = print_snippet(dir, agent, toml)?;
    let path = std::path::absolute(file)?;
    if let Ok(parent) = path.parent().context("missing parent")?.canonicalize()
        && let Ok(prof) = dir.canonicalize()
    {
        ensure!(
            parent != prof,
            "choose a separate application settings directory"
        );
    }
    let existing = match path.symlink_metadata() {
        Ok(m) => {
            ensure!(
                m.is_file() && m.len() <= 4_194_304,
                "expected regular settings file"
            );
            Some(fs::read_to_string(&path)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let raw = match existing.as_deref() {
        Some(s) if toml || !s.trim().is_empty() => s,
        _ if toml => "",
        _ => "{}",
    };
    let remove = op == "remove";
    let replace = op == "replace";
    let had_existing = existing.is_some();
    let result = if toml {
        toml_edit_server(raw, &wanted, remove, replace)?
    } else {
        json_edit(raw, &wanted, remove, replace)?
    };
    let Some(data) = result else {
        return Ok(json!({"change": "none"}));
    };
    if op == "diff" {
        return Ok(json!({"change": "add", "app": app, "entry": wanted}));
    }
    if let Some(original) = existing {
        ensure!(
            fs::read_to_string(&path)? == original,
            "settings changed during edit"
        );
        replace_atomic(&path, data.as_bytes())?;
    } else {
        save_new(&path, &data)?;
    }
    Ok(json!({
        "change": if remove {
            "removed"
        } else if replace && had_existing {
            "replaced"
        } else {
            "added"
        },
        "app": app,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_keys_never_erase_settings() {
        let entry = r#"{"mcpServers":{"un-agent-link":{"command":"sample","args":[]}}}"#;
        for raw in [
            r#"{"mcpServers":{},"mcpServers":{}}"#,
            r#"{"mcpServers":{"x":0,"x":1}}"#,
            r#"{"mcpServers":{"un-agent-link":{"command":"changed","command":"sample","args":[]}}}"#,
        ] {
            assert!(json_edit(raw, entry, true, false).is_err());
        }
        let n = "12345678901234567890123456789";
        let output = json_edit(&format!("{{\"extra\":{n}}}"), entry, false, false)
            .unwrap()
            .unwrap();
        assert!(output.contains(n));
    }

    #[test]
    fn print_snippet_supports_custom_agents_and_toml() {
        let tmp = tempfile::tempdir().unwrap();
        let json_out = print_snippet(tmp.path(), "cursor", false).unwrap();
        let parsed: Value = serde_json::from_str(&json_out).unwrap();
        assert!(parsed["mcpServers"][SERVER_NAME]["command"].is_string());
        let args = parsed["mcpServers"][SERVER_NAME]["args"]
            .as_array()
            .unwrap();
        assert!(args.iter().any(|v| v == "cursor"));

        let toml_out = print_snippet(tmp.path(), "codex", true).unwrap();
        let doc = toml_out.parse::<DocumentMut>().unwrap();
        assert!(doc["mcp_servers"][SERVER_NAME]["command"].is_str());
    }

    #[test]
    fn toml_edit_matches_semantically_across_quote_and_spacing_styles() {
        let wanted = "[mcp_servers.un-agent-link]\ncommand = 'C:\\Apps\\un-agent-link.exe'\nargs = [\"--config\", 'C:\\Apps\\codex.json', \"mcp\"]\n";

        let double_quoted = r#"[mcp_servers.un-agent-link]
command = "C:\\Apps\\un-agent-link.exe"
args = ["--config","C:\\Apps\\codex.json","mcp"]

[mcp_servers.other]
command = "other-tool"
args = []
"#;
        assert!(
            toml_edit_server(double_quoted, wanted, false, false)
                .unwrap()
                .is_none()
        );
        let removed = toml_edit_server(double_quoted, wanted, true, false)
            .unwrap()
            .unwrap();
        let parsed = removed.parse::<DocumentMut>().unwrap();
        assert!(parsed["mcp_servers"].get(SERVER_NAME).is_none());
        assert_eq!(
            parsed["mcp_servers"]["other"]["command"].as_str(),
            Some("other-tool")
        );

        let inline_table = r#"[mcp_servers]
un-agent-link = { command = "C:\\Apps\\un-agent-link.exe", args = ["--config", "C:\\Apps\\codex.json", "mcp"] }
"#;
        assert!(
            toml_edit_server(inline_table, wanted, false, false)
                .unwrap()
                .is_none()
        );
        let removed_inline = toml_edit_server(inline_table, wanted, true, false)
            .unwrap()
            .unwrap();
        let parsed_inline = removed_inline.parse::<DocumentMut>().unwrap();
        assert!(parsed_inline["mcp_servers"].get(SERVER_NAME).is_none());

        let with_enabled_true = r#"[mcp_servers.un-agent-link]
command = "C:\\Apps\\un-agent-link.exe"
args = ["--config","C:\\Apps\\codex.json","mcp"]
enabled = true

[mcp_servers.other]
command = "other-tool"
args = []
"#;
        assert!(
            toml_edit_server(with_enabled_true, wanted, false, false)
                .unwrap()
                .is_none()
        );
        let removed_enabled = toml_edit_server(with_enabled_true, wanted, true, false)
            .unwrap()
            .unwrap();
        let parsed_enabled = removed_enabled.parse::<DocumentMut>().unwrap();
        assert!(parsed_enabled["mcp_servers"].get(SERVER_NAME).is_none());
        assert_eq!(
            parsed_enabled["mcp_servers"]["other"]["command"].as_str(),
            Some("other-tool")
        );

        let with_enabled_false = r#"[mcp_servers.un-agent-link]
command = "C:\\Apps\\un-agent-link.exe"
args = ["--config","C:\\Apps\\codex.json","mcp"]
enabled = false
"#;
        let err = toml_edit_server(with_enabled_false, wanted, false, false).unwrap_err();
        assert_eq!(
            err.to_string(),
            "conflicting MCP registration; file unchanged"
        );
        let removed_disabled = toml_edit_server(with_enabled_false, wanted, true, false)
            .unwrap()
            .unwrap();
        let parsed_disabled = removed_disabled.parse::<DocumentMut>().unwrap();
        assert!(
            parsed_disabled
                .get("mcp_servers")
                .and_then(|s| s.get(SERVER_NAME))
                .is_none()
        );
    }

    #[test]
    fn toml_edit_rejects_true_conflicts() {
        let wanted = "[mcp_servers.un-agent-link]\ncommand = 'C:\\Apps\\un-agent-link.exe'\nargs = [\"--config\", 'C:\\Apps\\codex.json', \"mcp\"]\n";
        for raw in [
            r#"[mcp_servers.un-agent-link]
command = "C:\\Other\\un-agent-link.exe"
args = ["--config", "C:\\Apps\\codex.json", "mcp"]
"#,
            r#"[mcp_servers.un-agent-link]
command = "C:\\Apps\\un-agent-link.exe"
args = ["--config", "C:\\Apps\\other.json", "mcp"]
"#,
            r#"[mcp_servers.un-agent-link]
command = "C:\\Apps\\un-agent-link.exe"
args = ["--config", "C:\\Apps\\codex.json", "mcp"]
startup_timeout_sec = 60
"#,
            r#"[mcp_servers.un-agent-link]
command = "C:\\Apps\\un-agent-link.exe"
args = ["--config", 123, "mcp"]
"#,
        ] {
            for remove in [false, true] {
                let err = toml_edit_server(raw, wanted, remove, false).unwrap_err();
                assert_eq!(
                    err.to_string(),
                    "conflicting MCP registration; file unchanged"
                );
            }
        }
    }

    #[test]
    fn empty_json_settings_file_accepts_diff_apply_and_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join("profile");
        let app_dir = tmp.path().join("app");
        fs::create_dir_all(&profile).unwrap();
        fs::create_dir_all(&app_dir).unwrap();
        let cfg = app_dir.join("mcp_config.json");
        fs::write(&cfg, "").unwrap();

        let diff = change(&profile, "antigravity", "diff", &cfg).unwrap();
        assert_eq!(diff["change"], "add");
        let applied = change(&profile, "antigravity", "apply", &cfg).unwrap();
        assert_eq!(applied["change"], "added");
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(parsed["mcpServers"][SERVER_NAME]["command"].is_string());

        let diff_again = change(&profile, "antigravity", "diff", &cfg).unwrap();
        assert_eq!(diff_again["change"], "none");

        let removed = change(&profile, "antigravity", "remove", &cfg).unwrap();
        assert_eq!(removed["change"], "removed");
    }

    #[test]
    fn json_disabled_flag_and_replace_repair_preserve_unrelated_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join("profile");
        let app_dir = tmp.path().join("app");
        fs::create_dir_all(&profile).unwrap();
        fs::create_dir_all(&app_dir).unwrap();
        let cfg = app_dir.join("mcp_config.json");

        let snippet: Value =
            serde_json::from_str(&print_snippet(&profile, "antigravity", false).unwrap()).unwrap();
        let mut entry_disabled_false = snippet["mcpServers"][SERVER_NAME].clone();
        entry_disabled_false["disabled"] = json!(false);
        let raw_false = serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "other": { "command": "other-bin", "args": [] },
                SERVER_NAME: entry_disabled_false,
            }
        }))
        .unwrap();
        fs::write(&cfg, raw_false).unwrap();
        assert_eq!(
            change(&profile, "antigravity", "diff", &cfg).unwrap()["change"],
            "none"
        );
        assert_eq!(
            change(&profile, "antigravity", "remove", &cfg).unwrap()["change"],
            "removed"
        );

        let mut entry_disabled_true = snippet["mcpServers"][SERVER_NAME].clone();
        entry_disabled_true["disabled"] = json!(true);
        let raw_true = serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "other": { "command": "other-bin", "args": [] },
                SERVER_NAME: entry_disabled_true,
            }
        }))
        .unwrap();
        fs::write(&cfg, raw_true).unwrap();
        assert!(change(&profile, "antigravity", "diff", &cfg).is_err());
        assert_eq!(
            change(&profile, "antigravity", "remove", &cfg).unwrap()["change"],
            "removed"
        );

        let big = "12345678901234567890123456789";
        let raw_conflict = format!(
            "{{\"extra\":{big},\"mcpServers\":{{\"other\":{{\"command\":\"other-bin\",\"args\":[]}},\"un-agent-link\":{{\"command\":\"old.exe\",\"args\":[]}}}}}}"
        );
        fs::write(&cfg, raw_conflict).unwrap();
        assert!(change(&profile, "antigravity", "apply", &cfg).is_err());
        let replaced = change(&profile, "antigravity", "replace", &cfg).unwrap();
        assert_eq!(replaced["change"], "replaced");
        let after = fs::read_to_string(&cfg).unwrap();
        assert!(after.contains(big));
        assert!(after.contains("other-bin"));
        assert_eq!(
            change(&profile, "antigravity", "diff", &cfg).unwrap()["change"],
            "none"
        );

        let toml_cfg = app_dir.join("config.toml");
        fs::write(
            &toml_cfg,
            "[mcp_servers.un-agent-link]\ncommand = \"old.exe\"\nargs = []\n\n[mcp_servers.other]\ncommand = \"other-tool\"\nargs = []\n",
        )
        .unwrap();
        assert!(change(&profile, "codex", "apply", &toml_cfg).is_err());
        let trep = change(&profile, "codex", "replace", &toml_cfg).unwrap();
        assert_eq!(trep["change"], "replaced");
        let tdoc = fs::read_to_string(&toml_cfg)
            .unwrap()
            .parse::<DocumentMut>()
            .unwrap();
        assert_eq!(
            tdoc["mcp_servers"]["other"]["command"].as_str(),
            Some("other-tool")
        );
        assert_eq!(
            change(&profile, "codex", "diff", &toml_cfg).unwrap()["change"],
            "none"
        );
    }
}
