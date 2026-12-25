//! Client configuration dialects for `mcp diff|apply|remove` (`docs/mcp-http.md` §5).
//!
//! Supports Claude Code, Codex (TOML), Antigravity (`serverUrl`), Cursor, and
//! Claude Desktop (stdio). Preserves unrelated JSON keys (including
//! arbitrary-precision integers via `RawValue`) and TOML tables, masks Bearer
//! tokens in diffs, refuses plaintext tokens inside Git working trees, removes
//! obsolete keys when switching HTTP <-> stdio, and replaces files atomically.

#![forbid(unsafe_code)]

use crate::v2::tokens::TokenStore;
use serde::de::{Deserializer, Error as DeError, MapAccess, Visitor};
use serde_json::{Value, json, value::RawValue};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use toml_edit::DocumentMut;
use zeroize::Zeroizing;

pub const SERVER_NAME: &str = "un-agent-link";
const MAX_SETTINGS_BYTES: u64 = 4 * 1024 * 1024;
const REDACTED_BEARER: &str = "Bearer <redacted>";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientDialect {
    ClaudeCode,
    Codex,
    Antigravity,
    Cursor,
    ClaudeDesktop,
}

impl ClientDialect {
    pub const fn is_toml(self) -> bool {
        matches!(self, Self::Codex)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Cursor => "cursor",
            Self::ClaudeDesktop => "claude-desktop",
        }
    }
}

pub enum TransportSpec {
    Http {
        url: String,
        bearer_token: Option<Zeroizing<String>>,
        bearer_token_env_var: Option<String>,
    },
    Stdio {
        command: String,
        args: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditOp {
    Diff,
    Apply,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    None,
    Added,
    Updated,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialectEditResult {
    pub dialect: ClientDialect,
    pub change: ChangeKind,
    pub masked_snippet: Option<String>,
}

#[derive(Debug)]
pub enum DialectError {
    Io(io::Error),
    Invalid(&'static str),
    PlaintextTokenInGitRepo,
    ConcurrentModification,
    SymlinkRejected,
}

impl std::fmt::Display for DialectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "dialect config I/O error: {e}"),
            Self::Invalid(msg) => write!(f, "invalid MCP config: {msg}"),
            Self::PlaintextTokenInGitRepo => f.write_str(
                "refusing to write plaintext Bearer token inside a Git working tree; use bearer_token_env_var instead",
            ),
            Self::ConcurrentModification => {
                f.write_str("settings file changed concurrently during edit")
            }
            Self::SymlinkRejected => f.write_str("settings file must not be a symlink"),
        }
    }
}

impl std::error::Error for DialectError {}

impl From<io::Error> for DialectError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub struct EditOptions<'a> {
    pub profile: &'a str,
    pub agent: &'a str,
    pub allow_plaintext_in_git: bool,
    pub token_store: Option<&'a TokenStore>,
}

type RawFields = BTreeMap<String, Box<RawValue>>;

/// Strictly parse a JSON object rejecting duplicate keys at every object level.
fn parse_object_strict(raw: &str) -> Result<RawFields, DialectError> {
    struct ObjVisitor;
    impl<'de> Visitor<'de> for ObjVisitor {
        type Value = RawFields;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<RawFields, A::Error> {
            let mut fields = RawFields::new();
            while let Some((k, v)) = map.next_entry::<String, Box<RawValue>>()? {
                validate_no_duplicate_keys(v.get()).map_err(A::Error::custom)?;
                if fields.insert(k, v).is_some() {
                    return Err(A::Error::custom("duplicate JSON key"));
                }
            }
            Ok(fields)
        }
    }
    let mut de = serde_json::Deserializer::from_str(raw);
    let fields = de
        .deserialize_map(ObjVisitor)
        .map_err(|_| DialectError::Invalid("invalid JSON or duplicate key"))?;
    de.end()
        .map_err(|_| DialectError::Invalid("trailing data after JSON object"))?;
    Ok(fields)
}

fn validate_no_duplicate_keys(raw: &str) -> Result<(), &'static str> {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('{') {
        struct NestedObj;
        impl<'de> Visitor<'de> for NestedObj {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
                let mut seen = std::collections::BTreeSet::new();
                while let Some((k, v)) = map.next_entry::<String, Box<RawValue>>()? {
                    if !seen.insert(k) {
                        return Err(A::Error::custom("duplicate JSON key"));
                    }
                    validate_no_duplicate_keys(v.get()).map_err(A::Error::custom)?;
                }
                Ok(())
            }
        }
        let mut de = serde_json::Deserializer::from_str(trimmed);
        de.deserialize_map(NestedObj)
            .map_err(|_| "duplicate JSON key")?;
        de.end().map_err(|_| "trailing JSON data")?;
    } else if trimmed.starts_with('[') {
        struct NestedArr;
        impl<'de> Visitor<'de> for NestedArr {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON array")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<(), A::Error> {
                while let Some(v) = seq.next_element::<Box<RawValue>>()? {
                    validate_no_duplicate_keys(v.get()).map_err(A::Error::custom)?;
                }
                Ok(())
            }
        }
        let mut de = serde_json::Deserializer::from_str(trimmed);
        de.deserialize_seq(NestedArr)
            .map_err(|_| "invalid JSON array")?;
        de.end().map_err(|_| "trailing JSON data")?;
    }
    Ok(())
}

fn is_inside_git_repo(path: &Path) -> bool {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    // Canonicalize the deepest existing ancestor so symlinked subdirectories inside a Git repo are caught.
    let mut probe = abs.as_path();
    let canonical = loop {
        if probe.exists() {
            match fs::canonicalize(probe) {
                Ok(c) => break c,
                Err(_) => break abs.clone(),
            }
        }
        match probe.parent() {
            Some(p) if !p.as_os_str().is_empty() => probe = p,
            _ => break abs.clone(),
        }
    };
    for ancestor in canonical.ancestors() {
        if ancestor.join(".git").exists() {
            return true;
        }
    }
    false
}

fn extract_bearer_from_auth(auth_val: &str) -> Option<&str> {
    let rest = auth_val.strip_prefix("Bearer ")?;
    (!rest.is_empty()).then_some(rest)
}

fn has_plaintext_token(spec: &TransportSpec) -> bool {
    matches!(
        spec,
        TransportSpec::Http {
            bearer_token: Some(_),
            ..
        }
    )
}

fn redact_json_secrets(val: &mut Value) {
    if let Some(obj) = val.as_object_mut() {
        for (k, v) in obj.iter_mut() {
            if k.eq_ignore_ascii_case("headers") {
                if let Some(hdr) = v.as_object_mut() {
                    for (hk, hv) in hdr.iter_mut() {
                        if hk.eq_ignore_ascii_case("authorization") {
                            *hv = json!(REDACTED_BEARER);
                        }
                    }
                }
            } else if k.eq_ignore_ascii_case("env") {
                if let Some(env_map) = v.as_object_mut() {
                    for ev in env_map.values_mut() {
                        *ev = json!("<redacted>");
                    }
                }
            } else {
                redact_json_secrets(v);
            }
        }
    } else if let Some(arr) = val.as_array_mut() {
        for item in arr {
            redact_json_secrets(item);
        }
    }
}

fn json_entry_matches_digest_only(
    dialect: ClientDialect,
    existing_val: &Value,
    url: &str,
    opts: &EditOptions<'_>,
) -> bool {
    let Some(store) = opts.token_store else {
        return false;
    };
    let Some(obj) = existing_val.as_object() else {
        return false;
    };
    let (keys_ok, url_ok) = match dialect {
        ClientDialect::ClaudeCode => (
            obj.len() == 3
                && obj.get("type").and_then(Value::as_str) == Some("http")
                && obj.contains_key("url")
                && obj.contains_key("headers"),
            obj.get("url").and_then(Value::as_str) == Some(url),
        ),
        ClientDialect::Antigravity => (
            obj.len() == 2 && obj.contains_key("serverUrl") && obj.contains_key("headers"),
            obj.get("serverUrl").and_then(Value::as_str) == Some(url),
        ),
        ClientDialect::Cursor => (
            obj.len() == 2 && obj.contains_key("url") && obj.contains_key("headers"),
            obj.get("url").and_then(Value::as_str) == Some(url),
        ),
        ClientDialect::Codex | ClientDialect::ClaudeDesktop => return false,
    };
    if !keys_ok || !url_ok {
        return false;
    }
    let Some(hdr) = obj.get("headers").and_then(Value::as_object) else {
        return false;
    };
    if hdr.len() != 1 {
        return false;
    }
    let Some(auth) = hdr.get("Authorization").and_then(Value::as_str) else {
        return false;
    };
    let Some(raw_tok) = extract_bearer_from_auth(auth) else {
        return false;
    };
    store.matches_active_digest(opts.profile, opts.agent, raw_tok)
}

fn build_json_entry(
    dialect: ClientDialect,
    spec: &TransportSpec,
    mask: bool,
) -> Result<Value, DialectError> {
    match spec {
        TransportSpec::Stdio { command, args } => Ok(json!({
            "command": command,
            "args": args,
        })),
        TransportSpec::Http {
            url,
            bearer_token,
            bearer_token_env_var,
        } => {
            if matches!(dialect, ClientDialect::ClaudeDesktop) {
                return Err(DialectError::Invalid(
                    "claude-desktop dialect requires stdio transport",
                ));
            }
            if bearer_token.is_some() && bearer_token_env_var.is_some() {
                return Err(DialectError::Invalid(
                    "specify either bearer_token or bearer_token_env_var, not both",
                ));
            }
            let auth_header = if let Some(tok) = bearer_token {
                if mask {
                    REDACTED_BEARER.to_owned()
                } else {
                    format!("Bearer {}", tok.as_str())
                }
            } else if let Some(env_var) = bearer_token_env_var {
                format!("Bearer ${{{env_var}}}")
            } else {
                return Err(DialectError::Invalid(
                    "HTTP transport requires bearer_token or bearer_token_env_var",
                ));
            };
            match dialect {
                ClientDialect::ClaudeCode => Ok(json!({
                    "type": "http",
                    "url": url,
                    "headers": { "Authorization": auth_header },
                })),
                ClientDialect::Antigravity => Ok(json!({
                    "serverUrl": url,
                    "headers": { "Authorization": auth_header },
                })),
                ClientDialect::Cursor => Ok(json!({
                    "url": url,
                    "headers": { "Authorization": auth_header },
                })),
                ClientDialect::Codex | ClientDialect::ClaudeDesktop => {
                    Err(DialectError::Invalid("unexpected dialect for JSON entry"))
                }
            }
        }
    }
}

fn build_toml_table(spec: &TransportSpec, mask: bool) -> Result<toml_edit::Table, DialectError> {
    let mut tbl = toml_edit::Table::new();
    match spec {
        TransportSpec::Stdio { command, args } => {
            tbl["command"] = toml_edit::value(command.as_str());
            let mut arr = toml_edit::Array::new();
            for a in args {
                arr.push(a.as_str());
            }
            tbl["args"] = toml_edit::value(arr);
        }
        TransportSpec::Http {
            url,
            bearer_token,
            bearer_token_env_var,
        } => {
            if bearer_token.is_some() && bearer_token_env_var.is_some() {
                return Err(DialectError::Invalid(
                    "specify either bearer_token or bearer_token_env_var, not both",
                ));
            }
            tbl["url"] = toml_edit::value(url.as_str());
            if let Some(env_var) = bearer_token_env_var {
                tbl["bearer_token_env_var"] = toml_edit::value(env_var.as_str());
            } else if let Some(tok) = bearer_token {
                let auth = if mask {
                    REDACTED_BEARER.to_owned()
                } else {
                    format!("Bearer {}", tok.as_str())
                };
                let mut hdr = toml_edit::InlineTable::new();
                hdr.insert("Authorization", auth.into());
                tbl["http_headers"] = toml_edit::value(hdr);
            } else {
                return Err(DialectError::Invalid(
                    "HTTP transport requires bearer_token_env_var or bearer_token",
                ));
            }
        }
    }
    Ok(tbl)
}

fn json_entry_matches(
    existing_val: &Value,
    target_val: &Value,
    spec: &TransportSpec,
    opts: &EditOptions<'_>,
) -> bool {
    if existing_val == target_val {
        return true;
    }
    // Check digest idempotency ONLY when no explicit plaintext token was supplied.
    if let (
        TransportSpec::Http {
            url,
            bearer_token: None,
            bearer_token_env_var: None,
        },
        Some(store),
    ) = (spec, opts.token_store)
    {
        let existing_url = existing_val
            .get("url")
            .or_else(|| existing_val.get("serverUrl"))
            .and_then(Value::as_str);
        let existing_auth = existing_val
            .get("headers")
            .and_then(|h| h.get("Authorization"))
            .and_then(Value::as_str);
        if existing_url == Some(url.as_str())
            && let Some(raw_tok) = existing_auth.and_then(extract_bearer_from_auth)
        {
            return store.matches_active_digest(opts.profile, opts.agent, raw_tok);
        }
    }
    false
}

fn toml_entry_matches(
    old_item: &toml_edit::Item,
    spec: &TransportSpec,
    opts: &EditOptions<'_>,
) -> bool {
    let Some(tbl) = old_item.as_table_like() else {
        return false;
    };
    let allowed_extra = |k: &str| k == "enabled";
    match spec {
        TransportSpec::Stdio { command, args } => {
            if !tbl
                .iter()
                .all(|(k, _)| k == "command" || k == "args" || allowed_extra(k))
            {
                return false;
            }
            if tbl.get("command").and_then(toml_edit::Item::as_str) != Some(command.as_str()) {
                return false;
            }
            let Some(old_args) = tbl.get("args").and_then(toml_edit::Item::as_array) else {
                return false;
            };
            old_args.len() == args.len()
                && old_args
                    .iter()
                    .zip(args.iter())
                    .all(|(a, b)| a.as_str() == Some(b.as_str()))
        }
        TransportSpec::Http {
            url,
            bearer_token,
            bearer_token_env_var,
        } => {
            if !tbl.iter().all(|(k, _)| {
                k == "url" || k == "bearer_token_env_var" || k == "http_headers" || allowed_extra(k)
            }) {
                return false;
            }
            if tbl.get("url").and_then(toml_edit::Item::as_str) != Some(url.as_str()) {
                return false;
            }
            if let Some(env_var) = bearer_token_env_var {
                return tbl.get("http_headers").is_none()
                    && tbl
                        .get("bearer_token_env_var")
                        .and_then(toml_edit::Item::as_str)
                        == Some(env_var.as_str());
            }
            let Some(auth) = tbl
                .get("http_headers")
                .and_then(toml_edit::Item::as_table_like)
                .and_then(|h| h.get("Authorization"))
                .and_then(toml_edit::Item::as_str)
            else {
                return false;
            };
            let Some(raw) = extract_bearer_from_auth(auth) else {
                return false;
            };
            if tbl.get("bearer_token_env_var").is_some() {
                return false;
            }
            if let Some(tok) = bearer_token {
                // When an explicit new token is provided (e.g. during RotatingOld), require exact match.
                raw == tok.as_str()
            } else {
                opts.token_store
                    .is_some_and(|s| s.matches_active_digest(opts.profile, opts.agent, raw))
            }
        }
    }
}

fn replace_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), DialectError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| DialectError::Io(e.error))?;
    #[cfg(unix)]
    {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Preview, apply, or remove the `un-agent-link` entry using the target client's dialect.
pub fn edit_client_config(
    dialect: ClientDialect,
    op: EditOp,
    file: &Path,
    spec: &TransportSpec,
    opts: &EditOptions<'_>,
) -> Result<DialectEditResult, DialectError> {
    if op == EditOp::Apply
        && has_plaintext_token(spec)
        && !opts.allow_plaintext_in_git
        && is_inside_git_repo(file)
    {
        return Err(DialectError::PlaintextTokenInGitRepo);
    }

    let existing = match fs::symlink_metadata(file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(DialectError::SymlinkRejected);
            }
            if meta.len() > MAX_SETTINGS_BYTES {
                return Err(DialectError::Invalid("settings file exceeds 4 MiB"));
            }
            Some(fs::read_to_string(file)?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(DialectError::Io(e)),
    };

    if dialect.is_toml() {
        edit_toml_config(dialect, op, file, spec, opts, existing)
    } else {
        edit_json_config(dialect, op, file, spec, opts, existing)
    }
}

fn edit_json_config(
    dialect: ClientDialect,
    op: EditOp,
    file: &Path,
    spec: &TransportSpec,
    opts: &EditOptions<'_>,
    existing: Option<String>,
) -> Result<DialectEditResult, DialectError> {
    let raw = match existing.as_deref() {
        Some(s) if !s.trim().is_empty() => s,
        _ => "{}",
    };
    let mut doc = parse_object_strict(raw)?;
    let mut servers = doc
        .get("mcpServers")
        .map(|m| parse_object_strict(m.get()))
        .transpose()?
        .unwrap_or_default();

    let (change, snippet, updated_bytes) = if op == EditOp::Remove {
        if servers.remove(SERVER_NAME).is_none() {
            (ChangeKind::None, None, None)
        } else {
            doc.insert(
                "mcpServers".into(),
                RawValue::from_string(
                    serde_json::to_string_pretty(&servers)
                        .map_err(|_| DialectError::Invalid("failed to serialize mcpServers"))?,
                )
                .map_err(|_| DialectError::Invalid("invalid raw JSON"))?,
            );
            let out = serde_json::to_string_pretty(&doc)
                .map_err(|_| DialectError::Invalid("failed to serialize JSON"))?
                + "\n";
            (ChangeKind::Removed, None, Some(out))
        }
    } else {
        let existing_val = servers
            .get(SERVER_NAME)
            .map(|r| serde_json::from_str::<Value>(r.get()))
            .transpose()
            .map_err(|_| DialectError::Invalid("invalid existing server entry"))?;
        let digest_only = matches!(
            spec,
            TransportSpec::Http {
                bearer_token: None,
                bearer_token_env_var: None,
                ..
            }
        );
        if digest_only
            && let Some(ref ev) = existing_val
            && let TransportSpec::Http { url, .. } = spec
            && json_entry_matches_digest_only(dialect, ev, url, opts)
        {
            let mut masked = ev.clone();
            redact_json_secrets(&mut masked);
            let masked_snippet = serde_json::to_string_pretty(&json!({
                "mcpServers": { SERVER_NAME: masked }
            }))
            .map_err(|_| DialectError::Invalid("failed to serialize snippet"))?
                + "\n";
            (ChangeKind::None, Some(masked_snippet), None)
        } else {
            let mut masked_entry = build_json_entry(dialect, spec, true)?;
            redact_json_secrets(&mut masked_entry);
            let masked_snippet = serde_json::to_string_pretty(&json!({
                "mcpServers": { SERVER_NAME: masked_entry }
            }))
            .map_err(|_| DialectError::Invalid("failed to serialize snippet"))?
                + "\n";
            let target_val = build_json_entry(dialect, spec, false)?;
            if let Some(ref ev) = existing_val
                && json_entry_matches(ev, &target_val, spec, opts)
            {
                (ChangeKind::None, Some(masked_snippet), None)
            } else {
                let change = if existing_val.is_some() {
                    ChangeKind::Updated
                } else {
                    ChangeKind::Added
                };
                // Replace the entire server object so switching HTTP <-> stdio strips all obsolete keys.
                let raw_entry = serde_json::value::to_raw_value(&target_val)
                    .map_err(|_| DialectError::Invalid("failed to serialize target entry"))?;
                servers.insert(SERVER_NAME.into(), raw_entry);
                doc.insert(
                    "mcpServers".into(),
                    RawValue::from_string(
                        serde_json::to_string_pretty(&servers)
                            .map_err(|_| DialectError::Invalid("failed to serialize mcpServers"))?,
                    )
                    .map_err(|_| DialectError::Invalid("invalid raw JSON"))?,
                );
                let out = serde_json::to_string_pretty(&doc)
                    .map_err(|_| DialectError::Invalid("failed to serialize JSON"))?
                    + "\n";
                (change, Some(masked_snippet), Some(out))
            }
        }
    };

    if matches!(op, EditOp::Apply | EditOp::Remove)
        && let Some(bytes) = updated_bytes
    {
        verify_unmodified(file, existing.as_deref())?;
        replace_file_atomic(file, bytes.as_bytes())?;
    }

    Ok(DialectEditResult {
        dialect,
        change,
        masked_snippet: snippet,
    })
}

fn edit_toml_config(
    dialect: ClientDialect,
    op: EditOp,
    file: &Path,
    spec: &TransportSpec,
    opts: &EditOptions<'_>,
    existing: Option<String>,
) -> Result<DialectEditResult, DialectError> {
    let raw = existing.as_deref().unwrap_or("");
    let mut doc = raw
        .parse::<DocumentMut>()
        .map_err(|_| DialectError::Invalid("invalid TOML settings"))?;

    let (change, snippet, updated_bytes) = if op == EditOp::Remove {
        let removed = doc
            .get_mut("mcp_servers")
            .and_then(toml_edit::Item::as_table_like_mut)
            .is_some_and(|t| t.remove(SERVER_NAME).is_some());
        if !removed {
            (ChangeKind::None, None, None)
        } else {
            (ChangeKind::Removed, None, Some(doc.to_string()))
        }
    } else {
        let existing_entry = doc.get("mcp_servers").and_then(|t| t.get(SERVER_NAME));
        let digest_only = matches!(
            spec,
            TransportSpec::Http {
                bearer_token: None,
                bearer_token_env_var: None,
                ..
            }
        );
        if digest_only
            && let Some(old_item) = existing_entry
            && toml_entry_matches(old_item, spec, opts)
        {
            let url = match spec {
                TransportSpec::Http { url, .. } => url.as_str(),
                TransportSpec::Stdio { .. } => unreachable!(),
            };
            let masked_snippet = format!(
                "[mcp_servers.{SERVER_NAME}]\nurl = {url:?}\nhttp_headers = {{ Authorization = \"{REDACTED_BEARER}\" }}\n"
            );
            (ChangeKind::None, Some(masked_snippet), None)
        } else {
            let masked_tbl = build_toml_table(spec, true)?;
            let mut snippet_doc = DocumentMut::new();
            let mut root = toml_edit::Table::new();
            root.set_implicit(true);
            root[SERVER_NAME] = toml_edit::Item::Table(masked_tbl);
            snippet_doc["mcp_servers"] = toml_edit::Item::Table(root);
            let masked_snippet = snippet_doc.to_string();

            if let Some(old_item) = existing_entry
                && toml_entry_matches(old_item, spec, opts)
            {
                (ChangeKind::None, Some(masked_snippet), None)
            } else {
                let change = if existing_entry.is_some() {
                    ChangeKind::Updated
                } else {
                    ChangeKind::Added
                };
                // Preserve `enabled` if it existed previously, while stripping obsolete transport keys.
                let preserved_enabled = existing_entry
                    .and_then(toml_edit::Item::as_table_like)
                    .and_then(|t| t.get("enabled"))
                    .and_then(toml_edit::Item::as_bool);
                let mut new_tbl = build_toml_table(spec, false)?;
                if let Some(enabled) = preserved_enabled {
                    new_tbl["enabled"] = toml_edit::value(enabled);
                }
                if !doc.contains_key("mcp_servers") {
                    let mut t = toml_edit::Table::new();
                    t.set_implicit(true);
                    doc["mcp_servers"] = toml_edit::Item::Table(t);
                }
                let servers = doc["mcp_servers"]
                    .as_table_mut()
                    .ok_or(DialectError::Invalid("mcp_servers must be a TOML table"))?;
                servers.insert(SERVER_NAME, toml_edit::Item::Table(new_tbl));
                (change, Some(masked_snippet), Some(doc.to_string()))
            }
        }
    };

    if matches!(op, EditOp::Apply | EditOp::Remove)
        && let Some(bytes) = updated_bytes
    {
        verify_unmodified(file, existing.as_deref())?;
        replace_file_atomic(file, bytes.as_bytes())?;
    }

    Ok(DialectEditResult {
        dialect,
        change,
        masked_snippet: snippet,
    })
}

fn verify_unmodified(file: &Path, expected: Option<&str>) -> Result<(), DialectError> {
    match (expected, fs::symlink_metadata(file)) {
        (Some(orig), Ok(meta)) if !meta.file_type().is_symlink() && meta.is_file() => {
            if fs::read_to_string(file)? != orig {
                return Err(DialectError::ConcurrentModification);
            }
            Ok(())
        }
        (None, Err(e)) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(DialectError::ConcurrentModification),
    }
}
