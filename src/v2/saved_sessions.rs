//! Versioned `saved-sessions.json` v2 metadata store (`docs/mcp-http.md` §4.2).
//!
//! Persists ONLY `(profile, agent, slot_hint, thread_id, banner, updated_at, expires_at)`.
//! Never stores HTTP `Mcp-Session-Id` values or active mailbox leases.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const SAVED_SESSIONS_VERSION: u32 = 2;
pub const MAX_SAVED_SESSIONS: usize = 256;
pub const MAX_THREAD_ID_LEN: usize = 128;
pub const MAX_SLOT_HINT_LEN: usize = 128;
pub const DEFAULT_SAVED_SESSION_TTL_SECS: u64 = 30 * 24 * 60 * 60; // 30 days
const MAX_SAVED_SESSIONS_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedSessionEntry {
    pub profile: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub banner: String,
    pub updated_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedSessionsFile {
    version: u32,
    entries: Vec<SavedSessionEntry>,
}

impl Default for SavedSessionsFile {
    fn default() -> Self {
        Self {
            version: SAVED_SESSIONS_VERSION,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub enum SavedSessionsError {
    Io(io::Error),
    Invalid(&'static str),
    SymlinkRejected,
}

impl std::fmt::Display for SavedSessionsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "saved-sessions I/O error: {e}"),
            Self::Invalid(msg) => write!(f, "invalid saved-sessions file: {msg}"),
            Self::SymlinkRejected => f.write_str("saved-sessions path must not be a symlink"),
        }
    }
}

impl std::error::Error for SavedSessionsError {}

impl From<io::Error> for SavedSessionsError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub struct SavedSessionsStore {
    path: PathBuf,
    file: SavedSessionsFile,
}

fn validate_entries(entries: &[SavedSessionEntry]) -> Result<(), SavedSessionsError> {
    let mut seen = std::collections::BTreeSet::new();
    for e in entries {
        validate_fields(&e.banner, e.thread_id.as_deref(), e.slot_hint.as_deref())?;
        let hint = if e.thread_id.is_some() {
            None
        } else {
            e.slot_hint.as_ref()
        };
        if e.profile.trim().is_empty()
            || !super::tokens::valid_agent_name(&e.agent)
            || !seen.insert((&e.profile, &e.agent, &e.thread_id, hint))
        {
            return Err(SavedSessionsError::Invalid(
                "invalid or duplicate saved identity",
            ));
        }
    }
    Ok(())
}
fn validate_fields(
    banner: &str,
    thread_id: Option<&str>,
    slot_hint: Option<&str>,
) -> Result<(), SavedSessionsError> {
    if banner.len() > 128 {
        return Err(SavedSessionsError::Invalid("banner exceeds 128 bytes"));
    }
    if let Some(tid) = thread_id
        && tid.len() > MAX_THREAD_ID_LEN
    {
        return Err(SavedSessionsError::Invalid("thread_id exceeds 128 bytes"));
    }
    if let Some(hint) = slot_hint
        && hint.len() > MAX_SLOT_HINT_LEN
    {
        return Err(SavedSessionsError::Invalid("slot_hint exceeds 128 bytes"));
    }
    Ok(())
}
impl SavedSessionsStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, SavedSessionsError> {
        let path = path.into();
        let file = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(SavedSessionsError::SymlinkRejected);
                }
                if meta.len() > MAX_SAVED_SESSIONS_FILE_BYTES {
                    return Err(SavedSessionsError::Invalid("file exceeds size limit"));
                }
                let raw = fs::read(&path)?;
                let parsed: SavedSessionsFile = serde_json::from_slice(&raw)
                    .map_err(|_| SavedSessionsError::Invalid("malformed JSON"))?;
                if parsed.version != SAVED_SESSIONS_VERSION {
                    return Err(SavedSessionsError::Invalid(
                        "unsupported saved-sessions version",
                    ));
                }
                if parsed.entries.len() > MAX_SAVED_SESSIONS {
                    return Err(SavedSessionsError::Invalid("too many entries"));
                }
                validate_entries(&parsed.entries)?;
                parsed
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => SavedSessionsFile::default(),
            Err(e) => return Err(SavedSessionsError::Io(e)),
        };
        Ok(Self { path, file })
    }

    pub fn entries(&self) -> &[SavedSessionEntry] {
        &self.file.entries
    }

    pub fn prune_expired(&mut self, now_unix: u64) -> Result<usize, SavedSessionsError> {
        let mut candidate = self.file.clone();
        let before = candidate.entries.len();
        candidate.entries.retain(|e| e.expires_at > now_unix);
        let removed = before - candidate.entries.len();
        if removed > 0 {
            Self::persist_file(&self.path, &candidate)?;
            self.file = candidate;
        }
        Ok(removed)
    }

    pub fn restore_banner(
        &self,
        profile: &str,
        agent: &str,
        thread_id: Option<&str>,
        slot_hint: Option<&str>,
        now_unix: u64,
    ) -> Option<String> {
        let mut found = self.file.entries.iter().filter(|e| {
            e.expires_at > now_unix && entry_matches_lookup(e, profile, agent, thread_id, slot_hint)
        });
        let first = found.next()?;
        found.next().is_none().then(|| first.banner.clone())
    }

    /// Remove saved banner entries matching the same lookup precedence as `restore_banner`.
    pub fn clear_banner_matching(
        &mut self,
        profile: &str,
        agent: &str,
        slot_hint: Option<&str>,
        thread_id: Option<&str>,
    ) -> Result<bool, SavedSessionsError> {
        if let Some(tid) = thread_id
            && tid.len() > MAX_THREAD_ID_LEN
        {
            return Err(SavedSessionsError::Invalid("thread_id exceeds 128 bytes"));
        }
        if let Some(hint) = slot_hint
            && hint.len() > MAX_SLOT_HINT_LEN
        {
            return Err(SavedSessionsError::Invalid("slot_hint exceeds 128 bytes"));
        }
        let mut candidate = self.file.clone();
        let before = candidate.entries.len();
        candidate
            .entries
            .retain(|e| !entry_matches_lookup(e, profile, agent, thread_id, slot_hint));
        if before - candidate.entries.len() > 1 {
            return Err(SavedSessionsError::Invalid("ambiguous identity"));
        }
        let removed = candidate.entries.len() < before;
        if removed {
            Self::persist_file(&self.path, &candidate)?;
            self.file = candidate;
        }
        Ok(removed)
    }

    pub fn clear_banner(
        &mut self,
        profile: &str,
        agent: &str,
        slot_hint: Option<&str>,
        thread_id: Option<&str>,
    ) -> Result<bool, SavedSessionsError> {
        if let Some(tid) = thread_id
            && tid.len() > MAX_THREAD_ID_LEN
        {
            return Err(SavedSessionsError::Invalid("thread_id exceeds 128 bytes"));
        }
        if let Some(hint) = slot_hint
            && hint.len() > MAX_SLOT_HINT_LEN
        {
            return Err(SavedSessionsError::Invalid("slot_hint exceeds 128 bytes"));
        }
        let mut candidate = self.file.clone();
        let before = candidate.entries.len();
        candidate.entries.retain(|e| {
            !(e.profile == profile
                && e.agent == agent
                && e.slot_hint.as_deref() == slot_hint
                && e.thread_id.as_deref() == thread_id)
        });
        if before - candidate.entries.len() > 1 {
            return Err(SavedSessionsError::Invalid("ambiguous identity"));
        }
        let removed = candidate.entries.len() < before;
        if removed {
            Self::persist_file(&self.path, &candidate)?;
            self.file = candidate;
        }
        Ok(removed)
    }

    pub fn record_banner(
        &mut self,
        profile: &str,
        agent: &str,
        slot_hint: Option<&str>,
        thread_id: Option<&str>,
        banner: &str,
        now_unix: u64,
    ) -> Result<(), SavedSessionsError> {
        validate_fields(banner, thread_id, slot_hint)?;
        let mut candidate = self.file.clone();
        candidate.entries.retain(|e| e.expires_at > now_unix);
        if candidate
            .entries
            .iter()
            .filter(|e| entry_matches_lookup(e, profile, agent, thread_id, slot_hint))
            .nth(1)
            .is_some()
        {
            return Err(SavedSessionsError::Invalid("ambiguous identity"));
        }
        if let Some(existing) = candidate
            .entries
            .iter_mut()
            .find(|e| entry_matches_lookup(e, profile, agent, thread_id, slot_hint))
        {
            existing.slot_hint = slot_hint.map(str::to_owned);
            existing.thread_id = thread_id.map(str::to_owned);
            existing.banner = banner.to_owned();
            existing.updated_at = now_unix;
            existing.expires_at = now_unix.saturating_add(DEFAULT_SAVED_SESSION_TTL_SECS);
        } else {
            if candidate.entries.len() >= MAX_SAVED_SESSIONS {
                // Evict oldest updated entry deterministically.
                if let Some((idx, _)) = candidate
                    .entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.updated_at)
                {
                    candidate.entries.remove(idx);
                }
            }
            candidate.entries.push(SavedSessionEntry {
                profile: profile.to_owned(),
                agent: agent.to_owned(),
                slot_hint: slot_hint.map(str::to_owned),
                thread_id: thread_id.map(str::to_owned),
                banner: banner.to_owned(),
                updated_at: now_unix,
                expires_at: now_unix.saturating_add(DEFAULT_SAVED_SESSION_TTL_SECS),
            });
        }
        Self::persist_file(&self.path, &candidate)?;
        self.file = candidate;
        Ok(())
    }

    fn persist_file(path: &Path, file: &SavedSessionsFile) -> Result<(), SavedSessionsError> {
        validate_entries(&file.entries)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(SavedSessionsError::SymlinkRejected);
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(SavedSessionsError::Io(e)),
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        if fs::symlink_metadata(parent)?.file_type().is_symlink() {
            return Err(SavedSessionsError::SymlinkRejected);
        }
        let bytes = serde_json::to_vec_pretty(file)
            .map_err(|_| SavedSessionsError::Invalid("serialization failed"))?;
        if bytes.len() as u64 > MAX_SAVED_SESSIONS_FILE_BYTES {
            return Err(SavedSessionsError::Invalid("serialized file too large"));
        }
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)
            .map_err(|e| SavedSessionsError::Io(e.error))?;
        #[cfg(unix)]
        {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
}

fn entry_matches_lookup(
    e: &SavedSessionEntry,
    profile: &str,
    agent: &str,
    thread_id: Option<&str>,
    slot_hint: Option<&str>,
) -> bool {
    if e.profile != profile || e.agent != agent {
        return false;
    }
    if let Some(tid) = thread_id {
        e.thread_id.as_deref() == Some(tid)
    } else if let Some(hint) = slot_hint {
        e.slot_hint.as_deref() == Some(hint)
    } else {
        e.thread_id.is_none() && e.slot_hint.is_none()
    }
}
