//! Crash-safe staged artifact journal enforcing §8.5 quotas, opaque filenames,
//! symlink rejection, and startup reconciliation.

#![forbid(unsafe_code)]

use crate::v2::store::{ConsultationState, V2Store, V2StoreError};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use un_agent_link_protocol::crypto::{random_bytes, sha256};
use un_agent_link_protocol::identity::{NodeName, SafeFilename, to_lower_hex};
use un_agent_link_protocol::payloads::{ArtifactAckDetailV2, ArtifactV2};

pub const DEFAULT_GLOBAL_ARTIFACT_QUOTA: u64 = 64 * 1024 * 1024;
pub const DEFAULT_PER_SENDER_ARTIFACT_QUOTA: u64 = 16 * 1024 * 1024;
pub const ARTIFACT_POST_ANSWER_WINDOW_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct ArtifactJournalConfig {
    pub root_dir: PathBuf,
    pub global_quota_bytes: u64,
    pub per_sender_quota_bytes: u64,
}

impl ArtifactJournalConfig {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            global_quota_bytes: DEFAULT_GLOBAL_ARTIFACT_QUOTA,
            per_sender_quota_bytes: DEFAULT_PER_SENDER_ARTIFACT_QUOTA,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactStoreOutcome {
    Committed(ArtifactAckDetailV2),
    Duplicate(ArtifactAckDetailV2),
    IdConflict,
    InProgress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedArtifactHandle {
    pub sender_node: NodeName,
    pub asker_node: NodeName,
    pub request_id: String,
    pub safe_filename: String,
    pub opaque_name: String,
    pub sha256: [u8; 32],
}

pub const DEFAULT_STALE_ARTIFACT_SECS: u64 = 300;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ArtifactReconcileReport {
    pub promoted_committed: usize,
    pub cleaned_incomplete: usize,
    pub removed_orphan_temps: usize,
    pub removed_orphan_files: usize,
}

fn ensure_safe_root_dir(dir: &Path) -> Result<(), V2StoreError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(V2StoreError::InvalidInput(
                    "artifact root_dir must be a regular directory (not a symlink)",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(V2StoreError::InvalidInput(
                    "artifact root_dir must be a regular directory",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Err(e) => Err(V2StoreError::Io(e)),
    }
}

fn remove_file_if_present(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || meta.is_file())
    {
        let _ = fs::remove_file(path);
    }
}

enum ReserveResult {
    Reserved {
        opaque_name: String,
        temp_name: String,
    },
    ResumeFileReady {
        stored_sender: String,
        opaque_name: String,
        stored_sha: [u8; 32],
        stored_size: u64,
        stored_outbound_target: Option<String>,
    },
    Early(ArtifactStoreOutcome),
}

#[allow(clippy::too_many_arguments)]
fn insert_artifact_outbox_tx(
    tx: &rusqlite::Transaction<'_>,
    target_node: &str,
    asker_node: &str,
    request_id: &str,
    safe_filename: &str,
    sha256_bytes: &[u8; 32],
    artifact_size_bytes: u64,
    re_enqueue_failed: bool,
    now_unix: u64,
) -> Result<(), V2StoreError> {
    let parent_ask_failed: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM outbox
            WHERE kind = 'ask' AND asker_node = ?1 AND request_id = ?2 AND state = 'failed'
         )",
        params![asker_node, request_id],
        |r| r.get(0),
    )?;
    if parent_ask_failed {
        return Err(V2StoreError::UnauthorizedOrClosed);
    }
    let payload_json = serde_json::json!({
        "sha256_hex": to_lower_hex(sha256_bytes),
    })
    .to_string();
    let existing: Option<(i64, String)> = tx
        .query_row(
            "SELECT id, state FROM outbox
             WHERE kind = 'artifact' AND asker_node = ?1 AND request_id = ?2 AND safe_filename = ?3",
            params![asker_node, request_id, safe_filename],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match existing {
        Some((id, state)) if state == "failed" && re_enqueue_failed => {
            crate::v2::store::check_outbox_capacity_tx(
                tx,
                (payload_json.len() as u64).saturating_add(artifact_size_bytes),
            )?;
            tx.execute(
                "UPDATE outbox
                 SET state = 'pending', attempts = 0, next_attempt_at = ?2,
                     created_at = ?2, updated_at = ?2
                 WHERE id = ?1",
                params![id, now_unix as i64],
            )?;
        }
        Some(_) => {}
        None => {
            crate::v2::store::check_outbox_capacity_tx(
                tx,
                (payload_json.len() as u64).saturating_add(artifact_size_bytes),
            )?;
            tx.execute(
                "INSERT INTO outbox (
                    kind, target_node, asker_node, request_id, transfer_id, safe_filename,
                    payload_json, state, attempts, next_attempt_at, created_at, updated_at
                ) VALUES ('artifact', ?1, ?2, ?3, NULL, ?4, ?5, 'pending', 0, ?6, ?6, ?6)",
                params![
                    target_node,
                    asker_node,
                    request_id,
                    safe_filename,
                    payload_json,
                    now_unix as i64,
                ],
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reserve_artifact_row(
    store: &mut V2Store,
    cfg: &ArtifactJournalConfig,
    sender_node: &NodeName,
    asker_node: &NodeName,
    artifact: &ArtifactV2,
    outbound_target: Option<&NodeName>,
    now_unix: u64,
) -> Result<ReserveResult, V2StoreError> {
    let size_bytes = artifact.content.len() as u64;
    let tx = store
        .connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;

    type ExistingArtifactRow = (String, Vec<u8>, String, i64, String, Option<String>);
    let existing: Option<ExistingArtifactRow> = tx
        .query_row(
            "SELECT sender_node, sha256, opaque_name, size_bytes, state, outbound_target_node
             FROM artifacts
             WHERE asker_node = ?1 AND request_id = ?2 AND safe_filename = ?3",
            params![
                asker_node.as_str(),
                artifact.request_id.as_str(),
                artifact.safe_filename.as_str(),
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    if let Some((
        stored_sender,
        stored_sha_raw,
        opaque_name,
        stored_size_i64,
        state,
        stored_outbound_target,
    )) = existing
    {
        let stored_sha: [u8; 32] = stored_sha_raw
            .try_into()
            .map_err(|_| V2StoreError::Corrupt("bad stored artifact sha256"))?;
        if stored_sha != artifact.sha256 {
            return Ok(ReserveResult::Early(ArtifactStoreOutcome::IdConflict));
        }
        if stored_sender != sender_node.as_str() {
            return Ok(ReserveResult::Early(ArtifactStoreOutcome::IdConflict));
        }
        let req_outbound_target = outbound_target.map(NodeName::as_str);
        if stored_outbound_target.as_deref() != req_outbound_target {
            return Ok(ReserveResult::Early(ArtifactStoreOutcome::IdConflict));
        }
        if state == "committed" {
            if let Some(target) = req_outbound_target {
                let stored_size = u64::try_from(stored_size_i64)
                    .map_err(|_| V2StoreError::Corrupt("negative stored artifact size"))?;
                insert_artifact_outbox_tx(
                    &tx,
                    target,
                    asker_node.as_str(),
                    artifact.request_id.as_str(),
                    artifact.safe_filename.as_str(),
                    &stored_sha,
                    stored_size,
                    true,
                    now_unix,
                )?;
                tx.commit()?;
            }
            let relative_name = SafeFilename::parse(&opaque_name)
                .map_err(|_| V2StoreError::Corrupt("bad opaque artifact filename"))?;
            return Ok(ReserveResult::Early(ArtifactStoreOutcome::Duplicate(
                ArtifactAckDetailV2 {
                    relative_name,
                    sha256: stored_sha,
                },
            )));
        }
        if state == "file_ready" {
            let stored_size = u64::try_from(stored_size_i64)
                .map_err(|_| V2StoreError::Corrupt("negative stored artifact size"))?;
            return Ok(ReserveResult::ResumeFileReady {
                stored_sender,
                opaque_name,
                stored_sha,
                stored_size,
                stored_outbound_target,
            });
        }
        return Ok(ReserveResult::Early(ArtifactStoreOutcome::InProgress));
    }

    // Participant and consultation window check (§8.5).
    let consult: Option<(String, String, i64, Option<i64>)> = tx
        .query_row(
            "SELECT target_node, state, expires_at, answered_at FROM consultations
             WHERE asker_node = ?1 AND request_id = ?2",
            params![asker_node.as_str(), artifact.request_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((target, state_s, expires_at, answered_at)) = consult else {
        return Err(V2StoreError::UnauthorizedOrClosed);
    };
    let is_participant = sender_node == asker_node || sender_node.as_str() == target;
    if !is_participant {
        return Err(V2StoreError::UnauthorizedOrClosed);
    }
    let state = ConsultationState::parse(&state_s)?;
    let window_open = match state {
        ConsultationState::Open => u64::try_from(expires_at).unwrap_or(0) > now_unix,
        ConsultationState::Answered => answered_at.is_some_and(|at| {
            u64::try_from(at)
                .unwrap_or(0)
                .saturating_add(ARTIFACT_POST_ANSWER_WINDOW_SECS)
                >= now_unix
        }),
        ConsultationState::Expired | ConsultationState::Cancelled => false,
    };
    if !window_open {
        return Err(V2StoreError::UnauthorizedOrClosed);
    }

    // Quota enforcement counting both committed and in-flight reserved rows.
    let global_used: i64 = tx.query_row(
        "SELECT COALESCE(SUM(size_bytes), 0) FROM artifacts",
        [],
        |r| r.get(0),
    )?;
    let sender_used: i64 = tx.query_row(
        "SELECT COALESCE(SUM(size_bytes), 0) FROM artifacts WHERE sender_node = ?1",
        params![sender_node.as_str()],
        |r| r.get(0),
    )?;
    if (global_used as u64).saturating_add(size_bytes) > cfg.global_quota_bytes
        || (sender_used as u64).saturating_add(size_bytes) > cfg.per_sender_quota_bytes
    {
        return Err(V2StoreError::QuotaExceeded);
    }

    let id_hex = to_lower_hex(&random_bytes::<16>()?);
    let opaque_name = format!("{id_hex}.bin");
    let temp_name = format!(".tmp-{id_hex}");
    tx.execute(
        "INSERT INTO artifacts (
            sender_node, asker_node, request_id, safe_filename, sha256,
            size_bytes, opaque_name, temp_name, outbound_target_node, state, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'reserved', ?10)",
        params![
            sender_node.as_str(),
            asker_node.as_str(),
            artifact.request_id.as_str(),
            artifact.safe_filename.as_str(),
            artifact.sha256.as_slice(),
            size_bytes as i64,
            opaque_name,
            temp_name,
            outbound_target.map(NodeName::as_str),
            now_unix as i64,
        ],
    )?;
    tx.commit()?;
    Ok(ReserveResult::Reserved {
        opaque_name,
        temp_name,
    })
}

fn verify_artifact_file_on_disk(
    cfg: &ArtifactJournalConfig,
    opaque_name: &str,
    expected_sha: [u8; 32],
    expected_size: u64,
) -> bool {
    let final_path = cfg.root_dir.join(opaque_name);
    match fs::symlink_metadata(&final_path) {
        Ok(meta)
            if meta.is_file() && !meta.file_type().is_symlink() && meta.len() == expected_size =>
        {
            fs::read(&final_path).is_ok_and(|bytes| sha256(&bytes) == expected_sha)
        }
        _ => false,
    }
}

/// Stage an artifact through atomic temp write and rename, stopping before DB `committed`.
/// Primarily used by crash-recovery tests; normal callers use `stage_and_commit_artifact`.
pub fn stage_artifact_up_to_rename(
    store: &mut V2Store,
    cfg: &ArtifactJournalConfig,
    sender_node: &NodeName,
    asker_node: &NodeName,
    artifact: &ArtifactV2,
    now_unix: u64,
) -> Result<Result<StagedArtifactHandle, ArtifactStoreOutcome>, V2StoreError> {
    artifact.validate()?;
    ensure_safe_root_dir(&cfg.root_dir)?;

    let (opaque_name, temp_name) = match reserve_artifact_row(
        store,
        cfg,
        sender_node,
        asker_node,
        artifact,
        None,
        now_unix,
    )? {
        ReserveResult::Early(outcome) => return Ok(Err(outcome)),
        ReserveResult::ResumeFileReady {
            stored_sender,
            opaque_name,
            stored_sha,
            stored_size,
            stored_outbound_target,
        } => {
            if verify_artifact_file_on_disk(cfg, &opaque_name, stored_sha, stored_size) {
                let tx = store
                    .connection_mut()
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute(
                    "UPDATE artifacts SET state = 'committed', temp_name = NULL
                     WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                    params![
                        stored_sender,
                        asker_node.as_str(),
                        artifact.request_id.as_str(),
                        artifact.safe_filename.as_str(),
                    ],
                )?;
                if let Some(ref target) = stored_outbound_target {
                    insert_artifact_outbox_tx(
                        &tx,
                        target,
                        asker_node.as_str(),
                        artifact.request_id.as_str(),
                        artifact.safe_filename.as_str(),
                        &stored_sha,
                        stored_size,
                        false,
                        now_unix,
                    )?;
                }
                tx.commit()?;
                let relative_name = SafeFilename::parse(&opaque_name)
                    .map_err(|_| V2StoreError::Corrupt("bad opaque artifact filename"))?;
                return Ok(Err(ArtifactStoreOutcome::Committed(ArtifactAckDetailV2 {
                    relative_name,
                    sha256: stored_sha,
                })));
            }
            return Ok(Err(ArtifactStoreOutcome::InProgress));
        }
        ReserveResult::Reserved {
            opaque_name,
            temp_name,
        } => (opaque_name, temp_name),
    };

    let temp_path = cfg.root_dir.join(&temp_name);
    let final_path = cfg.root_dir.join(&opaque_name);

    let write_res: Result<(), V2StoreError> = (|| {
        store.connection_mut().execute(
            "UPDATE artifacts SET state = 'writing'
             WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
            params![
                sender_node.as_str(),
                asker_node.as_str(),
                artifact.request_id.as_str(),
                artifact.safe_filename.as_str(),
            ],
        )?;

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&temp_path)?;
        f.write_all(&artifact.content)?;
        f.sync_all()?;
        drop(f);

        if fs::symlink_metadata(&final_path).is_ok() {
            return Err(V2StoreError::Corrupt(
                "opaque final artifact path already exists",
            ));
        }
        fs::rename(&temp_path, &final_path)?;
        #[cfg(unix)]
        {
            fs::File::open(&cfg.root_dir)?.sync_all()?;
        }
        store.connection_mut().execute(
            "UPDATE artifacts SET state = 'file_ready'
             WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
            params![
                sender_node.as_str(),
                asker_node.as_str(),
                artifact.request_id.as_str(),
                artifact.safe_filename.as_str(),
            ],
        )?;
        Ok(())
    })();

    if let Err(err) = write_res {
        remove_file_if_present(&temp_path);
        remove_file_if_present(&final_path);
        let _ = store.connection_mut().execute(
            "DELETE FROM artifacts
             WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
            params![
                sender_node.as_str(),
                asker_node.as_str(),
                artifact.request_id.as_str(),
                artifact.safe_filename.as_str(),
            ],
        );
        return Err(err);
    }

    Ok(Ok(StagedArtifactHandle {
        sender_node: sender_node.clone(),
        asker_node: asker_node.clone(),
        request_id: artifact.request_id.as_str().to_owned(),
        safe_filename: artifact.safe_filename.as_str().to_owned(),
        opaque_name,
        sha256: artifact.sha256,
    }))
}

/// Atomically reserve (short lock), write/fsync/rename/dir-fsync (zero lock), and commit
/// (short lock) an inbound `ArtifactV2` without blocking concurrent queues on disk I/O.
pub fn stage_and_commit_artifact_shared(
    store: &Mutex<V2Store>,
    cfg: &ArtifactJournalConfig,
    sender_node: &NodeName,
    asker_node: &NodeName,
    artifact: &ArtifactV2,
    now_unix: u64,
) -> Result<ArtifactStoreOutcome, V2StoreError> {
    stage_and_commit_artifact_with_outbox_shared(
        store,
        cfg,
        sender_node,
        asker_node,
        artifact,
        None,
        now_unix,
    )
}

/// Atomically reserve (short lock), write/fsync/rename/dir-fsync (zero lock), and commit
/// (short lock) an `ArtifactV2`, optionally enqueueing a durable outbound `artifact` outbox
/// row in the SAME SQLite transaction as the `committed` transition.
#[allow(clippy::too_many_arguments)]
pub fn stage_and_commit_artifact_with_outbox_shared(
    store: &Mutex<V2Store>,
    cfg: &ArtifactJournalConfig,
    sender_node: &NodeName,
    asker_node: &NodeName,
    artifact: &ArtifactV2,
    outbound_target: Option<&NodeName>,
    now_unix: u64,
) -> Result<ArtifactStoreOutcome, V2StoreError> {
    commit_for_transfer(
        store,
        cfg,
        sender_node,
        asker_node,
        artifact,
        outbound_target,
        now_unix,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn commit_for_transfer(
    store: &Mutex<V2Store>,
    cfg: &ArtifactJournalConfig,
    sender_node: &NodeName,
    asker_node: &NodeName,
    artifact: &ArtifactV2,
    outbound_target: Option<&NodeName>,
    now_unix: u64,
    generation: Option<[u8; 16]>,
) -> Result<ArtifactStoreOutcome, V2StoreError> {
    artifact.validate()?;
    ensure_safe_root_dir(&cfg.root_dir)?;

    let (opaque_name, temp_name) = {
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(expected) = generation
            && s.get_consultation(asker_node, &artifact.request_id)?
                .is_none_or(|c| c.ask_transfer_id != expected)
        {
            return Err(V2StoreError::UnauthorizedOrClosed);
        }
        match reserve_artifact_row(
            &mut s,
            cfg,
            sender_node,
            asker_node,
            artifact,
            outbound_target,
            now_unix,
        )? {
            ReserveResult::Early(outcome) => return Ok(outcome),
            ReserveResult::ResumeFileReady {
                stored_sender,
                opaque_name,
                stored_sha,
                stored_size,
                stored_outbound_target,
            } => {
                drop(s);
                let valid =
                    verify_artifact_file_on_disk(cfg, &opaque_name, stored_sha, stored_size);
                if valid {
                    let commit_res: Result<(), V2StoreError> = {
                        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
                        (|| {
                            let tx = s
                                .connection_mut()
                                .transaction_with_behavior(TransactionBehavior::Immediate)?;
                            tx.execute(
                                "UPDATE artifacts SET state = 'committed', temp_name = NULL
                                 WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                                params![
                                    stored_sender,
                                    asker_node.as_str(),
                                    artifact.request_id.as_str(),
                                    artifact.safe_filename.as_str(),
                                ],
                            )?;
                            if let Some(ref target) = stored_outbound_target {
                                insert_artifact_outbox_tx(
                                    &tx,
                                    target,
                                    asker_node.as_str(),
                                    artifact.request_id.as_str(),
                                    artifact.safe_filename.as_str(),
                                    &stored_sha,
                                    stored_size,
                                    false,
                                    now_unix,
                                )?;
                            }
                            tx.commit()?;
                            Ok(())
                        })()
                    };
                    commit_res?;
                    let relative_name = SafeFilename::parse(&opaque_name)
                        .map_err(|_| V2StoreError::Corrupt("bad opaque artifact filename"))?;
                    return Ok(ArtifactStoreOutcome::Committed(ArtifactAckDetailV2 {
                        relative_name,
                        sha256: stored_sha,
                    }));
                }
                let final_path = cfg.root_dir.join(&opaque_name);
                remove_file_if_present(&final_path);
                let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
                let _ = s.connection_mut().execute(
                    "DELETE FROM artifacts
                     WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                    params![
                        stored_sender,
                        asker_node.as_str(),
                        artifact.request_id.as_str(),
                        artifact.safe_filename.as_str(),
                    ],
                );
                return Err(V2StoreError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "staged artifact file invalid",
                )));
            }
            ReserveResult::Reserved {
                opaque_name,
                temp_name,
            } => {
                if let Err(err) = s.connection_mut().execute(
                    "UPDATE artifacts SET state = 'writing'
                     WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                    params![
                        sender_node.as_str(),
                        asker_node.as_str(),
                        artifact.request_id.as_str(),
                        artifact.safe_filename.as_str(),
                    ],
                ) {
                    let _ = s.connection_mut().execute(
                        "DELETE FROM artifacts
                         WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                        params![
                            sender_node.as_str(),
                            asker_node.as_str(),
                            artifact.request_id.as_str(),
                            artifact.safe_filename.as_str(),
                        ],
                    );
                    return Err(V2StoreError::Database(err));
                }
                (opaque_name, temp_name)
            }
        }
    };

    let temp_path = cfg.root_dir.join(&temp_name);
    let final_path = cfg.root_dir.join(&opaque_name);
    let mut renamed_final = false;
    let io_res: Result<(), V2StoreError> = (|| {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&temp_path)?;
        f.write_all(&artifact.content)?;
        f.sync_all()?;
        drop(f);
        if fs::symlink_metadata(&final_path).is_ok() {
            return Err(V2StoreError::Corrupt(
                "opaque final artifact path already exists",
            ));
        }
        fs::rename(&temp_path, &final_path)?;
        renamed_final = true;
        #[cfg(unix)]
        {
            fs::File::open(&cfg.root_dir)?.sync_all()?;
        }
        Ok(())
    })();

    if let Err(err) = io_res {
        remove_file_if_present(&temp_path);
        if renamed_final {
            remove_file_if_present(&final_path);
        }
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        let _ = s.connection_mut().execute(
            "DELETE FROM artifacts
             WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
            params![
                sender_node.as_str(),
                asker_node.as_str(),
                artifact.request_id.as_str(),
                artifact.safe_filename.as_str(),
            ],
        );
        return Err(err);
    }

    let commit_res: Result<(), V2StoreError> = {
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        (|| {
            let tx = s
                .connection_mut()
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE artifacts SET state = 'committed', temp_name = NULL
                 WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                params![
                    sender_node.as_str(),
                    asker_node.as_str(),
                    artifact.request_id.as_str(),
                    artifact.safe_filename.as_str(),
                ],
            )?;
            if let Some(target) = outbound_target {
                insert_artifact_outbox_tx(
                    &tx,
                    target.as_str(),
                    asker_node.as_str(),
                    artifact.request_id.as_str(),
                    artifact.safe_filename.as_str(),
                    &artifact.sha256,
                    artifact.content.len() as u64,
                    false,
                    now_unix,
                )?;
            }
            tx.commit()?;
            Ok(())
        })()
    };
    if let Err(err) = commit_res {
        // Leave `final_path` in place and mark `file_ready` best-effort so retry or
        // startup reconciliation promotes both the artifact and its outbox intent.
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        let _ = s.connection_mut().execute(
            "UPDATE artifacts SET state = 'file_ready'
             WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
            params![
                sender_node.as_str(),
                asker_node.as_str(),
                artifact.request_id.as_str(),
                artifact.safe_filename.as_str(),
            ],
        );
        return Err(err);
    }

    let relative_name = SafeFilename::parse(&opaque_name)
        .map_err(|_| V2StoreError::Corrupt("bad opaque artifact filename"))?;
    Ok(ArtifactStoreOutcome::Committed(ArtifactAckDetailV2 {
        relative_name,
        sha256: artifact.sha256,
    }))
}

/// Atomically reserve, write, fsync, rename, and commit an inbound `ArtifactV2`.
pub fn stage_and_commit_artifact(
    store: &mut V2Store,
    cfg: &ArtifactJournalConfig,
    sender_node: &NodeName,
    asker_node: &NodeName,
    artifact: &ArtifactV2,
    now_unix: u64,
) -> Result<ArtifactStoreOutcome, V2StoreError> {
    let handle =
        match stage_artifact_up_to_rename(store, cfg, sender_node, asker_node, artifact, now_unix)?
        {
            Ok(h) => h,
            Err(early) => return Ok(early),
        };
    let tx = store
        .connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE artifacts SET state = 'committed', temp_name = NULL
         WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
        params![
            handle.sender_node.as_str(),
            handle.asker_node.as_str(),
            handle.request_id,
            handle.safe_filename,
        ],
    )?;
    tx.commit()?;
    let relative_name = SafeFilename::parse(&handle.opaque_name)
        .map_err(|_| V2StoreError::Corrupt("bad opaque artifact filename"))?;
    Ok(ArtifactStoreOutcome::Committed(ArtifactAckDetailV2 {
        relative_name,
        sha256: handle.sha256,
    }))
}

/// Reconcile incomplete artifact journal entries and remove orphaned temp/backing files on startup.
pub fn reconcile_artifacts_on_startup(
    store: &mut V2Store,
    cfg: &ArtifactJournalConfig,
) -> Result<ArtifactReconcileReport, V2StoreError> {
    reconcile_artifacts_inner(store, cfg, None, 0)
}

/// Periodically reconcile stale incomplete artifact rows older than `stale_secs`
/// and sweep orphaned `.tmp-*` / `.bin` files not tracked in SQLite.
pub fn reconcile_stale_artifacts_periodic(
    store: &mut V2Store,
    cfg: &ArtifactJournalConfig,
    now_unix: u64,
    stale_secs: u64,
) -> Result<ArtifactReconcileReport, V2StoreError> {
    reconcile_artifacts_inner(store, cfg, Some(now_unix), stale_secs)
}

fn reconcile_artifacts_inner(
    store: &mut V2Store,
    cfg: &ArtifactJournalConfig,
    periodic_now_unix: Option<u64>,
    stale_secs: u64,
) -> Result<ArtifactReconcileReport, V2StoreError> {
    ensure_safe_root_dir(&cfg.root_dir)?;
    let mut report = ArtifactReconcileReport::default();

    type PendingArtifactRow = (
        String,
        String,
        String,
        String,
        Vec<u8>,
        i64,
        String,
        Option<String>,
        Option<String>,
        i64,
    );
    let pending: Vec<PendingArtifactRow> = if let Some(now_unix) = periodic_now_unix {
        let cutoff = now_unix.saturating_sub(stale_secs) as i64;
        store
            .connection()
            .prepare(
                "SELECT sender_node, asker_node, request_id, safe_filename,
                        sha256, size_bytes, opaque_name, temp_name, outbound_target_node, created_at
                 FROM artifacts WHERE state != 'committed' AND created_at <= ?1",
            )?
            .query_map(params![cutoff], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
    } else {
        store
            .connection()
            .prepare(
                "SELECT sender_node, asker_node, request_id, safe_filename,
                        sha256, size_bytes, opaque_name, temp_name, outbound_target_node, created_at
                 FROM artifacts WHERE state != 'committed'",
            )?
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
    };

    let tx = store
        .connection_mut()
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (
        sender,
        asker,
        rid,
        safe_fn,
        sha_raw,
        size_i64,
        opaque_name,
        temp_name,
        outbound_target,
        created_at,
    ) in pending
    {
        let final_path = cfg.root_dir.join(&opaque_name);
        let temp_path = temp_name.as_deref().map(|t| cfg.root_dir.join(t));
        let expected_sha: Option<[u8; 32]> = sha_raw.try_into().ok();
        let expected_size = u64::try_from(size_i64).ok();

        let valid_final = match (
            expected_sha,
            expected_size,
            fs::symlink_metadata(&final_path),
        ) {
            (Some(exp_sha), Some(exp_size), Ok(meta))
                if meta.is_file() && !meta.file_type().is_symlink() && meta.len() == exp_size =>
            {
                fs::read(&final_path).is_ok_and(|bytes| sha256(&bytes) == exp_sha)
            }
            _ => false,
        };

        if valid_final {
            if let Some(ref tp) = temp_path {
                remove_file_if_present(tp);
            }
            tx.execute(
                "UPDATE artifacts SET state = 'committed', temp_name = NULL
                 WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                params![sender, asker, rid, safe_fn],
            )?;
            if let (Some(target), Some(exp_sha), Some(exp_size)) =
                (outbound_target.as_deref(), expected_sha, expected_size)
            {
                insert_artifact_outbox_tx(
                    &tx,
                    target,
                    &asker,
                    &rid,
                    &safe_fn,
                    &exp_sha,
                    exp_size,
                    false,
                    u64::try_from(created_at).unwrap_or(0),
                )?;
            }
            report.promoted_committed += 1;
        } else {
            if let Some(ref tp) = temp_path {
                remove_file_if_present(tp);
            }
            remove_file_if_present(&final_path);
            tx.execute(
                "DELETE FROM artifacts
                 WHERE sender_node = ?1 AND asker_node = ?2 AND request_id = ?3 AND safe_filename = ?4",
                params![sender, asker, rid, safe_fn],
            )?;
            report.cleaned_incomplete += 1;
        }
    }
    tx.commit()?;

    let tracked_opaque: std::collections::BTreeSet<String> = store
        .connection()
        .prepare("SELECT opaque_name FROM artifacts")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;
    let sweep_cutoff = periodic_now_unix.and_then(|now| {
        if stale_secs == 0 {
            None
        } else {
            Some(
                std::time::UNIX_EPOCH
                    + std::time::Duration::from_secs(now.saturating_sub(stale_secs)),
            )
        }
    });

    // Sweep orphan `.tmp-*` files and untracked `.bin` files without following symlinks.
    for entry in fs::read_dir(&cfg.root_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !(meta.is_file() || meta.file_type().is_symlink()) {
            continue;
        }
        let is_old_enough = match sweep_cutoff {
            None => true,
            Some(cutoff) => meta.modified().is_ok_and(|m| m <= cutoff),
        };
        if name_str.starts_with(".tmp-") {
            if is_old_enough && fs::remove_file(&path).is_ok() {
                report.removed_orphan_temps += 1;
            }
        } else if name_str.ends_with(".bin")
            && !tracked_opaque.contains(name_str)
            && is_old_enough
            && fs::remove_file(&path).is_ok()
        {
            report.removed_orphan_files += 1;
        }
    }

    Ok(report)
}
