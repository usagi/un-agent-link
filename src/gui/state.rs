//! Pure state-action permission matrix shared by GUI views and status controls.
use serde_json::Value;
use std::path::Path;
pub use un_agent_link::sqlite::control::{IntakeMode, OverallHealth};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpAppStatus {
    Missing,
    NotRegistered,
    Registered,
    Conflict(String),
}

pub fn inspect_mcp_status(dir: &Path, app: &str, file: &Path) -> McpAppStatus {
    if file.as_os_str().is_empty() || !file.is_file() {
        return McpAppStatus::Missing;
    }
    match crate::mcp_register::change(dir, app, "diff", file) {
        Ok(v) if v["change"] == "none" => McpAppStatus::Registered,
        Ok(_) => McpAppStatus::NotRegistered,
        Err(e) => McpAppStatus::Conflict(e.to_string()),
    }
}

pub fn can_preview_mcp(path: &str, busy: bool) -> bool {
    !busy && !path.trim().is_empty()
}

pub fn can_apply_mcp(status: &McpAppStatus, path: &str, busy: bool) -> bool {
    !busy
        && !path.trim().is_empty()
        && matches!(
            status,
            McpAppStatus::Missing | McpAppStatus::NotRegistered | McpAppStatus::Conflict(_)
        )
}

pub fn can_remove_mcp(status: &McpAppStatus, busy: bool) -> bool {
    !busy && matches!(status, McpAppStatus::Registered)
}

pub fn extract_intake_mode(activity: Option<&Value>) -> IntakeMode {
    IntakeMode::from_mode_str(activity.and_then(|v| v["mode"].as_str()))
}

pub fn extract_health(activity: Option<&Value>) -> OverallHealth {
    let Some(act) = activity else {
        return OverallHealth::Offline;
    };
    if let Some(h) = act["health"].as_str() {
        return OverallHealth::parse(h);
    }
    let mode = act["mode"].as_str().unwrap_or("offline");
    let uncertain = act["status"]["drain"]["uncertain"].as_u64().unwrap_or(0);
    let expired = act["status"]["expired_unanswered"].as_u64().unwrap_or(0);
    let stalled = act["status"]["stalled_notices"].as_u64().unwrap_or(0);
    let has_issue = act["adapter_issues"]
        .as_array()
        .is_some_and(|arr| !arr.is_empty());
    let has_err_issue = act["adapter_issues"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|i| matches!(i["kind"].as_str(), Some("uncertain" | "config_error")))
    });
    if uncertain > 0 || has_err_issue {
        OverallHealth::Error
    } else if mode == "frozen" {
        OverallHealth::Frozen
    } else if mode == "draining" {
        OverallHealth::Paused
    } else if has_issue || expired > 0 || stalled > 0 {
        OverallHealth::Warning
    } else if mode == "open" {
        OverallHealth::Ok
    } else {
        OverallHealth::Offline
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use un_agent_link::sqlite::{control::compute_health, directory::AdapterIssue};

    #[test]
    fn intake_mode_permission_matrix() {
        assert!(IntakeMode::Open.can_pause());
        assert!(!IntakeMode::Open.can_resume());
        assert!(IntakeMode::Open.can_freeze());
        assert!(!IntakeMode::Open.can_thaw());

        assert!(!IntakeMode::Draining.can_pause());
        assert!(IntakeMode::Draining.can_resume());
        assert!(IntakeMode::Draining.can_freeze());
        assert!(!IntakeMode::Draining.can_thaw());

        assert!(!IntakeMode::Frozen.can_pause());
        assert!(!IntakeMode::Frozen.can_resume());
        assert!(!IntakeMode::Frozen.can_freeze());
        assert!(IntakeMode::Frozen.can_thaw());

        assert!(!IntakeMode::Offline.can_pause());
        assert!(!IntakeMode::Offline.can_resume());
        assert!(!IntakeMode::Offline.can_freeze());
        assert!(!IntakeMode::Offline.can_thaw());
    }

    #[test]
    fn health_precedence_rules() {
        let deferred = vec![AdapterIssue {
            app: "codex".into(),
            kind: "deferred".into(),
            detail: "busy".into(),
            at: 10,
            count: 1,
        }];
        let config_err = vec![AdapterIssue {
            app: "antigravity".into(),
            kind: "config_error".into(),
            detail: "missing".into(),
            at: 10,
            count: 1,
        }];
        assert_eq!(compute_health("open", 0, 0, 0, &[]), OverallHealth::Ok);
        assert_eq!(compute_health("open", 0, 1, 0, &[]), OverallHealth::Warning);
        assert_eq!(compute_health("open", 0, 0, 1, &[]), OverallHealth::Warning);
        assert_eq!(
            compute_health("open", 0, 0, 0, &deferred),
            OverallHealth::Warning
        );
        assert_eq!(
            compute_health("draining", 0, 1, 1, &deferred),
            OverallHealth::Paused
        );
        assert_eq!(
            compute_health("frozen", 0, 1, 1, &deferred),
            OverallHealth::Frozen
        );
        assert_eq!(
            compute_health("draining", 1, 0, 0, &[]),
            OverallHealth::Error
        );
        assert_eq!(
            compute_health("frozen", 0, 0, 0, &config_err),
            OverallHealth::Error
        );
    }

    #[test]
    fn inspect_mcp_status_and_action_gating() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join("profile");
        let app_dir = tmp.path().join("client");
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::create_dir_all(&app_dir).unwrap();

        let json_file = app_dir.join("mcp.json");
        assert_eq!(
            inspect_mcp_status(&profile, "cursor", &json_file),
            McpAppStatus::Missing
        );

        std::fs::write(&json_file, r#"{"mcpServers":{}}"#).unwrap();
        assert_eq!(
            inspect_mcp_status(&profile, "cursor", &json_file),
            McpAppStatus::NotRegistered
        );

        crate::mcp_register::change(&profile, "cursor", "apply", &json_file).unwrap();
        assert_eq!(
            inspect_mcp_status(&profile, "cursor", &json_file),
            McpAppStatus::Registered
        );

        std::fs::write(
            &json_file,
            r#"{"mcpServers":{"un-agent-link":{"command":"other","args":[]}}}"#,
        )
        .unwrap();
        assert!(matches!(
            inspect_mcp_status(&profile, "cursor", &json_file),
            McpAppStatus::Conflict(_)
        ));

        let toml_file = app_dir.join("config.toml");
        let snippet = crate::mcp_register::print_snippet(&profile, "codex", true).unwrap();
        let mut with_enabled = snippet.clone();
        with_enabled.push_str("enabled = true\n");
        std::fs::write(&toml_file, with_enabled).unwrap();
        assert_eq!(
            inspect_mcp_status(&profile, "codex", &toml_file),
            McpAppStatus::Registered
        );

        std::fs::write(
            &toml_file,
            "[mcp_servers.un-agent-link]\ncommand = \"other\"\nargs = []\n",
        )
        .unwrap();
        assert!(matches!(
            inspect_mcp_status(&profile, "codex", &toml_file),
            McpAppStatus::Conflict(_)
        ));

        let conflict = McpAppStatus::Conflict("mismatch".into());
        assert!(can_preview_mcp("x", false));
        assert!(!can_preview_mcp("", false));
        assert!(!can_preview_mcp("x", true));

        assert!(can_apply_mcp(&McpAppStatus::Missing, "x", false));
        assert!(can_apply_mcp(&McpAppStatus::NotRegistered, "x", false));
        assert!(!can_apply_mcp(&McpAppStatus::Registered, "x", false));
        assert!(can_apply_mcp(&conflict, "x", false));
        assert!(!can_apply_mcp(&McpAppStatus::NotRegistered, "x", true));

        assert!(can_remove_mcp(&McpAppStatus::Registered, false));
        assert!(!can_remove_mcp(&McpAppStatus::Missing, false));
        assert!(!can_remove_mcp(&McpAppStatus::NotRegistered, false));
        assert!(!can_remove_mcp(&conflict, false));
        assert!(!can_remove_mcp(&McpAppStatus::Registered, true));
    }
}
