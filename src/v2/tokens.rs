//! Per-agent Bearer token store and Normal/Emergency rotation state machine
//! (`docs/mcp-http.md` §3 and §3.1).
//!
//! Stores ONLY `SHA-256(token)` digests inside a private file (`0600` on Unix,
//! user-scoped DPAPI on Windows). Compares digests in constant time across the
//! full store without early exits.

#![forbid(unsafe_code)]

use crate::v2::floor::{
    FloorError, decode_hex_fixed, read_private_file, write_private_file_atomic,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use un_agent_link_protocol::crypto::{ct_eq_32, random_bytes, sha256};
use un_agent_link_protocol::identity::to_lower_hex;
use zeroize::Zeroizing;

pub const TOKEN_STORE_VERSION: u32 = 1;
const TOKEN_STORE_ENTROPY: &[u8] = b"UN-AgentLink/v2/mcp-tokens";
const MAX_TOKEN_STORE_BYTES: u64 = 1024 * 1024;
const TOKEN_PREFIX: &str = "ual2_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotationPhase {
    Prepared,
    DualAccepted,
    NewSessionConfirmed,
    Migrated,
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenStatus {
    Active,
    RotatingOld,
    Prepared,
    DualAccepted,
    Retired,
    Revoked,
}

impl TokenStatus {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Active | Self::RotatingOld | Self::DualAccepted)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRecord {
    pub profile: String,
    pub agent: String,
    pub token_family_id: String,
    pub token_id: String,
    pub token_sha256_hex: String,
    pub bound_port: u16,
    pub status: TokenStatus,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<u64>,
}

impl fmt::Debug for TokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRecord")
            .field("profile", &self.profile)
            .field("agent", &self.agent)
            .field("token_family_id", &self.token_family_id)
            .field("token_id", &self.token_id)
            .field("token_sha256_hex", &"[REDACTED]")
            .field("bound_port", &self.bound_port)
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("retired_at", &self.retired_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationRecord {
    pub profile: String,
    pub agent: String,
    pub token_family_id: String,
    pub old_token_id: String,
    pub new_token_id: String,
    pub phase: RotationPhase,
    pub retire_deadline: u64,
    pub grace_secs: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatedToken {
    pub profile: String,
    pub agent: String,
    pub token_family_id: String,
    pub token_id: String,
    pub bound_port: u16,
}

impl fmt::Debug for AuthenticatedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedToken")
            .field("profile", &self.profile)
            .field("agent", &self.agent)
            .field("token_family_id", &self.token_family_id)
            .field("token_id", &self.token_id)
            .field("bound_port", &self.bound_port)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenStoreFile {
    version: u32,
    tokens: Vec<TokenRecord>,
    rotations: Vec<RotationRecord>,
}

impl Default for TokenStoreFile {
    fn default() -> Self {
        Self {
            version: TOKEN_STORE_VERSION,
            tokens: Vec::new(),
            rotations: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub enum TokenError {
    Storage(FloorError),
    Invalid(&'static str),
    AlreadyExists,
    NotFound,
    InvalidState(&'static str),
    Crypto,
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "token store error: {e}"),
            Self::Invalid(msg) => write!(f, "invalid token store input: {msg}"),
            Self::AlreadyExists => f.write_str("active token already exists for agent"),
            Self::NotFound => f.write_str("token or rotation record not found"),
            Self::InvalidState(msg) => write!(f, "invalid rotation state: {msg}"),
            Self::Crypto => f.write_str("CSPRNG failure"),
        }
    }
}

impl std::error::Error for TokenError {}

impl From<FloorError> for TokenError {
    fn from(e: FloorError) -> Self {
        Self::Storage(e)
    }
}

/// Validate `^[a-z0-9][a-z0-9_-]{0,31}$` for HTTP MCP agent names.
pub fn valid_agent_name(agent: &str) -> bool {
    let b = agent.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    let first_ok = b[0].is_ascii_lowercase() || b[0].is_ascii_digit();
    first_ok
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn generate_token_secret() -> Result<(Zeroizing<String>, String), TokenError> {
    let secret = Zeroizing::new(random_bytes::<32>().map_err(|_| TokenError::Crypto)?);
    let raw = Zeroizing::new(format!("{TOKEN_PREFIX}{}", to_lower_hex(&*secret)));
    let digest_hex = to_lower_hex(&sha256(raw.as_bytes()));
    Ok((raw, digest_hex))
}

fn random_id_hex() -> Result<String, TokenError> {
    let b = random_bytes::<16>().map_err(|_| TokenError::Crypto)?;
    Ok(to_lower_hex(&b))
}

pub struct TokenStore {
    path: PathBuf,
    file: TokenStoreFile,
    dirty_revocations: bool,
}

impl TokenStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TokenError> {
        let path = path.as_ref().to_path_buf();
        let file = match read_private_file(&path, TOKEN_STORE_ENTROPY, MAX_TOKEN_STORE_BYTES)? {
            Some(bytes) => {
                let parsed: TokenStoreFile = serde_json::from_slice(&bytes)
                    .map_err(|_| TokenError::Invalid("malformed token store JSON"))?;
                if parsed.version != TOKEN_STORE_VERSION {
                    return Err(TokenError::Invalid("unsupported token store version"));
                }
                for tok in &parsed.tokens {
                    let _ = decode_hex_fixed::<32>(&tok.token_sha256_hex)
                        .map_err(|_| TokenError::Invalid("invalid token digest hex"))?;
                }
                parsed
            }
            None => TokenStoreFile::default(),
        };
        Ok(Self {
            path,
            file,
            dirty_revocations: false,
        })
    }

    pub fn has_dirty_revocations(&self) -> bool {
        self.dirty_revocations
    }

    /// Retry persisting any in-memory emergency revocations whose initial write failed.
    pub fn flush_pending_revocations(&mut self) -> Result<(), TokenError> {
        if !self.dirty_revocations {
            return Ok(());
        }
        Self::persist_file(&self.path, &self.file)?;
        self.dirty_revocations = false;
        Ok(())
    }

    pub fn records(&self) -> &[TokenRecord] {
        &self.file.tokens
    }

    pub fn rotations(&self) -> &[RotationRecord] {
        &self.file.rotations
    }

    fn persist_file(path: &Path, file: &TokenStoreFile) -> Result<(), TokenError> {
        let bytes = Zeroizing::new(
            serde_json::to_vec(file)
                .map_err(|_| TokenError::Invalid("failed to serialize token store"))?,
        );
        write_private_file_atomic(path, &bytes, TOKEN_STORE_ENTROPY, MAX_TOKEN_STORE_BYTES)?;
        Ok(())
    }

    /// Normalize rotation records and surviving peer tokens after emergency revocation
    /// of `revoked` token IDs (shared across token, agent, and port revocation paths).
    fn normalize_rotations_after_revoke(
        file: &mut TokenStoreFile,
        revoked: &[String],
        now_unix: u64,
    ) {
        let mut promote_to_active = Vec::new();
        let mut retire_prepared = Vec::new();
        for rot in &mut file.rotations {
            if rot.phase == RotationPhase::Retired {
                continue;
            }
            let old_revoked = revoked.contains(&rot.old_token_id);
            let new_revoked = revoked.contains(&rot.new_token_id);
            if old_revoked || new_revoked {
                match rot.phase {
                    RotationPhase::Prepared => {
                        if new_revoked && !old_revoked {
                            promote_to_active.push(rot.old_token_id.clone());
                        } else if old_revoked && !new_revoked {
                            // Prepared token was never activated; retire it instead of promoting.
                            retire_prepared.push(rot.new_token_id.clone());
                        }
                    }
                    RotationPhase::DualAccepted
                    | RotationPhase::NewSessionConfirmed
                    | RotationPhase::Migrated => {
                        if old_revoked && !new_revoked {
                            promote_to_active.push(rot.new_token_id.clone());
                        } else if new_revoked && !old_revoked {
                            promote_to_active.push(rot.old_token_id.clone());
                        }
                    }
                    RotationPhase::Retired => {}
                }
                rot.phase = RotationPhase::Retired;
            }
        }
        for tok in &mut file.tokens {
            if promote_to_active.contains(&tok.token_id)
                && matches!(
                    tok.status,
                    TokenStatus::DualAccepted | TokenStatus::RotatingOld
                )
            {
                tok.status = TokenStatus::Active;
            } else if retire_prepared.contains(&tok.token_id) && tok.status == TokenStatus::Prepared
            {
                tok.status = TokenStatus::Retired;
                tok.retired_at = Some(now_unix);
            }
        }
    }

    fn commit_candidate(&mut self, candidate: TokenStoreFile) -> Result<(), TokenError> {
        Self::persist_file(&self.path, &candidate)?;
        self.file = candidate;
        self.dirty_revocations = false;
        Ok(())
    }

    /// Issue an initial per-agent Bearer token bound to `(profile, agent, bound_port)`.
    pub fn issue_token(
        &mut self,
        profile: &str,
        agent: &str,
        bound_port: u16,
        now_unix: u64,
    ) -> Result<(AuthenticatedToken, Zeroizing<String>), TokenError> {
        if profile.is_empty() || !valid_agent_name(agent) {
            return Err(TokenError::Invalid("invalid profile or agent name"));
        }
        if self
            .file
            .tokens
            .iter()
            .any(|t| t.profile == profile && t.agent == agent && t.status.is_accepted())
        {
            return Err(TokenError::AlreadyExists);
        }
        let family_id = random_id_hex()?;
        let token_id = random_id_hex()?;
        let (raw, digest_hex) = generate_token_secret()?;
        let mut candidate = self.file.clone();
        candidate.tokens.push(TokenRecord {
            profile: profile.to_owned(),
            agent: agent.to_owned(),
            token_family_id: family_id.clone(),
            token_id: token_id.clone(),
            token_sha256_hex: digest_hex,
            bound_port,
            status: TokenStatus::Active,
            created_at: now_unix,
            retired_at: None,
        });
        self.commit_candidate(candidate)?;
        Ok((
            AuthenticatedToken {
                profile: profile.to_owned(),
                agent: agent.to_owned(),
                token_family_id: family_id,
                token_id,
                bound_port,
            },
            raw,
        ))
    }

    /// Start Normal rotation (`Prepared` phase). New token is NOT accepted until `activate_dual_accepted`.
    pub fn prepare_rotation(
        &mut self,
        profile: &str,
        agent: &str,
        bound_port: u16,
        grace_secs: u64,
        now_unix: u64,
    ) -> Result<(AuthenticatedToken, Zeroizing<String>), TokenError> {
        if self
            .file
            .rotations
            .iter()
            .any(|r| r.profile == profile && r.agent == agent && r.phase != RotationPhase::Retired)
        {
            return Err(TokenError::InvalidState(
                "rotation already in progress for agent",
            ));
        }
        let old = self
            .file
            .tokens
            .iter()
            .find(|t| t.profile == profile && t.agent == agent && t.status == TokenStatus::Active)
            .cloned()
            .ok_or(TokenError::NotFound)?;

        let new_token_id = random_id_hex()?;
        let (raw, digest_hex) = generate_token_secret()?;
        let mut candidate = self.file.clone();
        candidate.tokens.push(TokenRecord {
            profile: profile.to_owned(),
            agent: agent.to_owned(),
            token_family_id: old.token_family_id.clone(),
            token_id: new_token_id.clone(),
            token_sha256_hex: digest_hex,
            bound_port,
            status: TokenStatus::Prepared,
            created_at: now_unix,
            retired_at: None,
        });
        candidate.rotations.push(RotationRecord {
            profile: profile.to_owned(),
            agent: agent.to_owned(),
            token_family_id: old.token_family_id.clone(),
            old_token_id: old.token_id,
            new_token_id: new_token_id.clone(),
            phase: RotationPhase::Prepared,
            retire_deadline: 0,
            grace_secs,
        });
        self.commit_candidate(candidate)?;
        Ok((
            AuthenticatedToken {
                profile: profile.to_owned(),
                agent: agent.to_owned(),
                token_family_id: old.token_family_id,
                token_id: new_token_id,
                bound_port,
            },
            raw,
        ))
    }

    /// Transition `Prepared -> DualAccepted` and persist the retirement deadline.
    pub fn activate_dual_accepted(
        &mut self,
        profile: &str,
        agent: &str,
        now_unix: u64,
    ) -> Result<(), TokenError> {
        let mut candidate = self.file.clone();
        let rot = candidate
            .rotations
            .iter_mut()
            .find(|r| {
                r.profile == profile && r.agent == agent && r.phase == RotationPhase::Prepared
            })
            .ok_or(TokenError::NotFound)?;
        let old_id = rot.old_token_id.clone();
        let new_id = rot.new_token_id.clone();
        rot.phase = RotationPhase::DualAccepted;
        rot.retire_deadline = now_unix.saturating_add(rot.grace_secs);
        for tok in &mut candidate.tokens {
            if tok.token_id == old_id {
                tok.status = TokenStatus::RotatingOld;
            } else if tok.token_id == new_id {
                tok.status = TokenStatus::DualAccepted;
            }
        }
        self.commit_candidate(candidate)
    }

    /// Transition `DualAccepted -> NewSessionConfirmed` when a new token opens an MCP session.
    pub fn confirm_new_session(&mut self, token_id: &str) -> Result<bool, TokenError> {
        let mut candidate = self.file.clone();
        let Some(rot) = candidate
            .rotations
            .iter_mut()
            .find(|r| r.new_token_id == token_id && r.phase == RotationPhase::DualAccepted)
        else {
            return Ok(false);
        };
        rot.phase = RotationPhase::NewSessionConfirmed;
        self.commit_candidate(candidate)?;
        Ok(true)
    }

    /// Transition `NewSessionConfirmed -> Migrated`.
    pub fn mark_migrated(&mut self, profile: &str, agent: &str) -> Result<(), TokenError> {
        let mut candidate = self.file.clone();
        let rot = candidate
            .rotations
            .iter_mut()
            .find(|r| {
                r.profile == profile
                    && r.agent == agent
                    && r.phase == RotationPhase::NewSessionConfirmed
            })
            .ok_or(TokenError::InvalidState(
                "new session has not been confirmed yet",
            ))?;
        rot.phase = RotationPhase::Migrated;
        self.commit_candidate(candidate)
    }

    /// Retire all `Migrated` or deadline-expired rotations, returning retired old `token_id`s.
    pub fn retire_completed_or_expired(
        &mut self,
        now_unix: u64,
    ) -> Result<Vec<String>, TokenError> {
        let mut candidate = self.file.clone();
        let mut retired_ids = Vec::new();
        let mut promote_ids = Vec::new();
        for rot in &mut candidate.rotations {
            let should_retire = match rot.phase {
                RotationPhase::Migrated => true,
                RotationPhase::DualAccepted | RotationPhase::NewSessionConfirmed => {
                    rot.retire_deadline > 0 && now_unix >= rot.retire_deadline
                }
                RotationPhase::Prepared | RotationPhase::Retired => false,
            };
            if should_retire {
                rot.phase = RotationPhase::Retired;
                retired_ids.push(rot.old_token_id.clone());
                promote_ids.push(rot.new_token_id.clone());
            }
        }
        if retired_ids.is_empty() {
            return Ok(retired_ids);
        }
        for tok in &mut candidate.tokens {
            if retired_ids.contains(&tok.token_id) && tok.status != TokenStatus::Revoked {
                tok.status = TokenStatus::Retired;
                tok.retired_at = Some(now_unix);
            } else if promote_ids.contains(&tok.token_id)
                && matches!(tok.status, TokenStatus::DualAccepted)
            {
                tok.status = TokenStatus::Active;
            }
        }
        self.commit_candidate(candidate)?;
        Ok(retired_ids)
    }

    /// Authenticate a Bearer token in constant time across the entire token list.
    /// First retires any completed or expired rotations, returning their `token_id`s
    /// so the HTTP server can terminate bound sessions and SSE streams.
    pub fn authenticate(
        &mut self,
        raw_bearer: &str,
        now_unix: u64,
    ) -> Result<(Option<AuthenticatedToken>, Vec<String>), TokenError> {
        self.authenticate_inner(raw_bearer, None, None, now_unix)
    }

    /// Authenticate a Bearer token strictly bound to `expected_profile` and (when provided)
    /// `expected_port`, preventing cross-profile or cross-port token replay.
    pub fn authenticate_for_server(
        &mut self,
        raw_bearer: &str,
        expected_profile: &str,
        expected_port: Option<u16>,
        now_unix: u64,
    ) -> Result<(Option<AuthenticatedToken>, Vec<String>), TokenError> {
        self.authenticate_inner(raw_bearer, Some(expected_profile), expected_port, now_unix)
    }

    fn authenticate_inner(
        &mut self,
        raw_bearer: &str,
        expected_profile: Option<&str>,
        expected_port: Option<u16>,
        now_unix: u64,
    ) -> Result<(Option<AuthenticatedToken>, Vec<String>), TokenError> {
        if self.dirty_revocations {
            let _ = self.flush_pending_revocations();
        }
        let newly_retired = self.retire_completed_or_expired(now_unix)?;
        let presented = sha256(raw_bearer.as_bytes());
        let mut matched: Option<AuthenticatedToken> = None;
        for tok in &self.file.tokens {
            let stored = decode_hex_fixed::<32>(&tok.token_sha256_hex)
                .map_err(|_| TokenError::Invalid("corrupt stored token digest"))?;
            let eq = ct_eq_32(&stored, &presented);
            let profile_ok = expected_profile.is_none_or(|p| tok.profile == p);
            let port_ok = expected_port.is_none_or(|port| tok.bound_port == port);
            if eq && tok.status.is_accepted() && profile_ok && port_ok {
                matched = Some(AuthenticatedToken {
                    profile: tok.profile.clone(),
                    agent: tok.agent.clone(),
                    token_family_id: tok.token_family_id.clone(),
                    token_id: tok.token_id.clone(),
                    bound_port: tok.bound_port,
                });
            }
        }
        Ok((matched, newly_retired))
    }

    /// Constant-time check whether `raw_bearer` matches an accepted token for `(profile, agent)`.
    pub fn matches_active_digest(&self, profile: &str, agent: &str, raw_bearer: &str) -> bool {
        let presented = sha256(raw_bearer.as_bytes());
        let mut found = false;
        for tok in &self.file.tokens {
            if let Ok(stored) = decode_hex_fixed::<32>(&tok.token_sha256_hex) {
                let eq = ct_eq_32(&stored, &presented);
                if eq && tok.profile == profile && tok.agent == agent && tok.status.is_accepted() {
                    found = true;
                }
            }
        }
        found
    }

    /// Emergency-revoke a specific token ID immediately in memory and attempt persistence.
    /// Returns `(revoked_ids, persist_result)`. On persist failure, `dirty_revocations` is set
    /// so later `flush_pending_revocations()` or writes persist the revocation.
    pub fn emergency_revoke_token_immediate(
        &mut self,
        token_id: &str,
        now_unix: u64,
    ) -> (Vec<String>, Result<(), TokenError>) {
        let mut revoked = Vec::new();
        for tok in &mut self.file.tokens {
            if tok.token_id == token_id && tok.status != TokenStatus::Revoked {
                tok.status = TokenStatus::Revoked;
                tok.retired_at = Some(now_unix);
                revoked.push(tok.token_id.clone());
            }
        }
        if revoked.is_empty() {
            if self.dirty_revocations {
                return match Self::persist_file(&self.path, &self.file) {
                    Ok(()) => {
                        self.dirty_revocations = false;
                        (revoked, Ok(()))
                    }
                    Err(e) => (revoked, Err(e)),
                };
            }
            return (revoked, Ok(()));
        }
        Self::normalize_rotations_after_revoke(&mut self.file, &revoked, now_unix);
        match Self::persist_file(&self.path, &self.file) {
            Ok(()) => {
                self.dirty_revocations = false;
                (revoked, Ok(()))
            }
            Err(e) => {
                self.dirty_revocations = true;
                (revoked, Err(e))
            }
        }
    }

    /// Emergency-revoke a specific token ID immediately.
    /// When revoking one side of an active rotation, restores/promotes the surviving
    /// peer token back to `Active` so the agent is not stranded.
    pub fn emergency_revoke_token(
        &mut self,
        token_id: &str,
        now_unix: u64,
    ) -> Result<Vec<String>, TokenError> {
        let (revoked, res) = self.emergency_revoke_token_immediate(token_id, now_unix);
        res?;
        Ok(revoked)
    }

    /// Emergency-revoke all non-revoked tokens for `(profile, agent)` immediately in memory.
    pub fn emergency_revoke_agent_immediate(
        &mut self,
        profile: &str,
        agent: &str,
        now_unix: u64,
    ) -> (Vec<String>, Result<(), TokenError>) {
        let mut revoked = Vec::new();
        for tok in &mut self.file.tokens {
            if tok.profile == profile && tok.agent == agent && tok.status != TokenStatus::Revoked {
                tok.status = TokenStatus::Revoked;
                tok.retired_at = Some(now_unix);
                revoked.push(tok.token_id.clone());
            }
        }
        if revoked.is_empty() {
            if self.dirty_revocations {
                return match Self::persist_file(&self.path, &self.file) {
                    Ok(()) => {
                        self.dirty_revocations = false;
                        (revoked, Ok(()))
                    }
                    Err(e) => (revoked, Err(e)),
                };
            }
            return (revoked, Ok(()));
        }
        Self::normalize_rotations_after_revoke(&mut self.file, &revoked, now_unix);
        match Self::persist_file(&self.path, &self.file) {
            Ok(()) => {
                self.dirty_revocations = false;
                (revoked, Ok(()))
            }
            Err(e) => {
                self.dirty_revocations = true;
                (revoked, Err(e))
            }
        }
    }

    /// Emergency-revoke all non-revoked tokens for `(profile, agent)`.
    pub fn emergency_revoke_agent(
        &mut self,
        profile: &str,
        agent: &str,
        now_unix: u64,
    ) -> Result<Vec<String>, TokenError> {
        let (revoked, res) = self.emergency_revoke_agent_immediate(profile, agent, now_unix);
        res?;
        Ok(revoked)
    }

    /// Emergency-revoke all non-revoked tokens bound to `port` immediately in memory
    /// (port-squatting defense, §3).
    pub fn emergency_revoke_port_immediate(
        &mut self,
        port: u16,
        now_unix: u64,
    ) -> (Vec<String>, Result<(), TokenError>) {
        let mut revoked = Vec::new();
        for tok in &mut self.file.tokens {
            if tok.bound_port == port && tok.status != TokenStatus::Revoked {
                tok.status = TokenStatus::Revoked;
                tok.retired_at = Some(now_unix);
                revoked.push(tok.token_id.clone());
            }
        }
        if revoked.is_empty() {
            if self.dirty_revocations {
                return match Self::persist_file(&self.path, &self.file) {
                    Ok(()) => {
                        self.dirty_revocations = false;
                        (revoked, Ok(()))
                    }
                    Err(e) => (revoked, Err(e)),
                };
            }
            return (revoked, Ok(()));
        }
        Self::normalize_rotations_after_revoke(&mut self.file, &revoked, now_unix);
        match Self::persist_file(&self.path, &self.file) {
            Ok(()) => {
                self.dirty_revocations = false;
                (revoked, Ok(()))
            }
            Err(e) => {
                self.dirty_revocations = true;
                (revoked, Err(e))
            }
        }
    }

    /// Emergency-revoke all non-revoked tokens bound to `port` (port-squatting defense, §3).
    pub fn emergency_revoke_port(
        &mut self,
        port: u16,
        now_unix: u64,
    ) -> Result<Vec<String>, TokenError> {
        let (revoked, res) = self.emergency_revoke_port_immediate(port, now_unix);
        res?;
        Ok(revoked)
    }
}
