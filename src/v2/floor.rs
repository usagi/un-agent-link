//! External trust-floor marker stored outside SQLite to detect DB deletion or rollback.
//!
//! Uses a two-phase marker (`generation`, `pending`) so legitimate mutations (including
//! `scope = 3` pruning) can recover cleanly from a crash between updating the marker and
//! committing SQLite, while rejecting pre-prune backup rollbacks even when counts are
//! higher than the floor.
//!
//! Uses pure hex encoding so this module compiles with zero optional features.
//! On Windows, serialized JSON is wrapped with user-scoped DPAPI.

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use un_agent_link_protocol::identity::{ClusterId, to_lower_hex};

pub const FLOOR_MARKER_VERSION: u32 = 2;
pub const MAX_FLOOR_DIGESTS: usize = 512;
const MAX_FLOOR_FILE_BYTES: u64 = 128 * 1024;
const DPAPI_ENTROPY: &[u8] = b"UN-AgentLink/v2/trust-floor";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingFloorMarker {
    pub generation: u64,
    pub revocation_floor: u64,
    pub issuance_floor: u64,
    pub revocation_set_hash_hex: String,
    pub issuance_set_hash_hex: String,
    pub last_checkpoint_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_revocation_digests_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_issuance_digests_hex: Vec<String>,
}

impl PendingFloorMarker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        generation: u64,
        revocation_floor: u64,
        issuance_floor: u64,
        revocation_set_hash: [u8; 32],
        issuance_set_hash: [u8; 32],
        last_checkpoint_cbor: Option<&[u8]>,
        required_revocation_digests_hex: Vec<String>,
    ) -> Self {
        Self {
            generation,
            revocation_floor,
            issuance_floor,
            revocation_set_hash_hex: to_lower_hex(&revocation_set_hash),
            issuance_set_hash_hex: to_lower_hex(&issuance_set_hash),
            last_checkpoint_cbor_hex: last_checkpoint_cbor.map(to_lower_hex),
            required_revocation_digests_hex,
            required_issuance_digests_hex: Vec::new(),
        }
    }

    pub fn with_required_issuance_digests(mut self, digests: Vec<String>) -> Self {
        self.required_issuance_digests_hex = digests;
        self
    }

    pub fn revocation_set_hash(&self) -> Result<[u8; 32], FloorError> {
        decode_hex_fixed::<32>(&self.revocation_set_hash_hex)
            .map_err(|_| FloorError::Invalid("invalid pending revocation_set_hash_hex"))
    }

    pub fn issuance_set_hash(&self) -> Result<[u8; 32], FloorError> {
        decode_hex_fixed::<32>(&self.issuance_set_hash_hex)
            .map_err(|_| FloorError::Invalid("invalid pending issuance_set_hash_hex"))
    }

    pub fn last_checkpoint_cbor(&self) -> Result<Option<Vec<u8>>, FloorError> {
        self.last_checkpoint_cbor_hex
            .as_deref()
            .map(|h| {
                decode_hex(h).map_err(|_| FloorError::Invalid("invalid pending checkpoint hex"))
            })
            .transpose()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorMatch {
    /// Current DB generation, counts, and set hashes match the committed marker exactly.
    MatchesCurrent,
    /// Current DB matches the staged two-phase `pending` target (crash occurred after DB commit).
    MatchesPending,
    /// DB does not match committed or pending state (rollback, deletion, or tampering).
    Mismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalFloorMarker {
    pub version: u32,
    pub cluster_id_hex: String,
    pub initialized: bool,
    pub generation: u64,
    pub revocation_floor: u64,
    pub issuance_floor: u64,
    pub revocation_set_hash_hex: String,
    pub issuance_set_hash_hex: String,
    pub last_checkpoint_cbor_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_revocation_digests_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_issuance_digests_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingFloorMarker>,
}

impl ExternalFloorMarker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cluster_id: ClusterId,
        initialized: bool,
        generation: u64,
        revocation_floor: u64,
        issuance_floor: u64,
        revocation_set_hash: [u8; 32],
        issuance_set_hash: [u8; 32],
        last_checkpoint_cbor: Option<&[u8]>,
        required_revocation_digests_hex: Vec<String>,
        pending: Option<PendingFloorMarker>,
    ) -> Self {
        Self {
            version: FLOOR_MARKER_VERSION,
            cluster_id_hex: cluster_id.to_hex(),
            initialized,
            generation,
            revocation_floor,
            issuance_floor,
            revocation_set_hash_hex: to_lower_hex(&revocation_set_hash),
            issuance_set_hash_hex: to_lower_hex(&issuance_set_hash),
            last_checkpoint_cbor_hex: last_checkpoint_cbor.map(to_lower_hex),
            required_revocation_digests_hex,
            required_issuance_digests_hex: Vec::new(),
            pending,
        }
    }

    pub fn with_required_issuance_digests(mut self, digests: Vec<String>) -> Self {
        self.required_issuance_digests_hex = digests;
        self
    }

    pub fn cluster_id(&self) -> Result<ClusterId, FloorError> {
        let bytes = decode_hex_fixed::<16>(&self.cluster_id_hex)
            .map_err(|_| FloorError::Invalid("invalid cluster_id_hex"))?;
        Ok(ClusterId(bytes))
    }

    pub fn revocation_set_hash(&self) -> Result<[u8; 32], FloorError> {
        decode_hex_fixed::<32>(&self.revocation_set_hash_hex)
            .map_err(|_| FloorError::Invalid("invalid revocation_set_hash_hex"))
    }

    pub fn issuance_set_hash(&self) -> Result<[u8; 32], FloorError> {
        decode_hex_fixed::<32>(&self.issuance_set_hash_hex)
            .map_err(|_| FloorError::Invalid("invalid issuance_set_hash_hex"))
    }

    pub fn last_checkpoint_cbor(&self) -> Result<Option<Vec<u8>>, FloorError> {
        self.last_checkpoint_cbor_hex
            .as_deref()
            .map(|h| decode_hex(h).map_err(|_| FloorError::Invalid("invalid checkpoint hex")))
            .transpose()
    }

    /// Compare the verified SQLite state against this external marker (exact generation and hashes).
    pub fn matches_state(
        &self,
        db_initialized: bool,
        db_generation: u64,
        rev_count: u64,
        iss_count: u64,
        rev_hash: [u8; 32],
        iss_hash: [u8; 32],
    ) -> Result<FloorMatch, FloorError> {
        if self.initialized && !db_initialized {
            return Ok(FloorMatch::Mismatch);
        }
        if let Some(ref p) = self.pending {
            let p_rev_hash = p.revocation_set_hash()?;
            let p_iss_hash = p.issuance_set_hash()?;
            if db_generation == p.generation
                && rev_count == p.revocation_floor
                && iss_count == p.issuance_floor
                && rev_hash == p_rev_hash
                && iss_hash == p_iss_hash
            {
                return Ok(FloorMatch::MatchesPending);
            }
        }
        let cur_rev_hash = self.revocation_set_hash()?;
        let cur_iss_hash = self.issuance_set_hash()?;
        if db_generation == self.generation
            && rev_count == self.revocation_floor
            && iss_count == self.issuance_floor
            && rev_hash == cur_rev_hash
            && iss_hash == cur_iss_hash
        {
            return Ok(FloorMatch::MatchesCurrent);
        }
        Ok(FloorMatch::Mismatch)
    }

    /// Promote `pending` to the committed state and clear `pending`.
    pub fn finalize_pending(&mut self, initialized: bool) {
        if let Some(p) = self.pending.take() {
            self.initialized = self.initialized || initialized;
            self.generation = p.generation;
            self.revocation_floor = p.revocation_floor;
            self.issuance_floor = p.issuance_floor;
            self.revocation_set_hash_hex = p.revocation_set_hash_hex;
            self.issuance_set_hash_hex = p.issuance_set_hash_hex;
            self.last_checkpoint_cbor_hex = p.last_checkpoint_cbor_hex;
            self.required_revocation_digests_hex = p.required_revocation_digests_hex;
            self.required_issuance_digests_hex = p.required_issuance_digests_hex;
        }
    }
}

#[derive(Debug)]
pub enum FloorError {
    Io(io::Error),
    Invalid(&'static str),
    SymlinkRejected,
    ProtectionFailed(&'static str),
}

impl std::fmt::Display for FloorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "trust-floor I/O error: {e}"),
            Self::Invalid(msg) => write!(f, "invalid trust-floor marker: {msg}"),
            Self::SymlinkRejected => f.write_str("trust-floor marker must not be a symlink"),
            Self::ProtectionFailed(msg) => write!(f, "trust-floor protection failed: {msg}"),
        }
    }
}

impl std::error::Error for FloorError {}

impl From<io::Error> for FloorError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub fn decode_hex(raw: &str) -> Result<Vec<u8>, &'static str> {
    if !raw.len().is_multiple_of(2) {
        return Err("odd hex length");
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], &'static str> {
    let bytes = decode_hex(raw)?;
    bytes.try_into().map_err(|_| "unexpected hex byte length")
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err("expected lowercase hexadecimal digit"),
    }
}

fn ensure_not_symlink(path: &Path) -> Result<Option<fs::Metadata>, FloorError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(FloorError::SymlinkRejected);
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FloorError::Io(e)),
    }
}

pub(super) fn read_private_file(
    path: &Path,
    #[cfg_attr(not(windows), allow(unused_variables))] dpapi_entropy: &[u8],
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, FloorError> {
    let Some(meta) = ensure_not_symlink(path)? else {
        return Ok(None);
    };
    if meta.len() > max_bytes {
        return Err(FloorError::Invalid("private file exceeds size limit"));
    }
    let raw = fs::read(path)?;
    #[cfg(windows)]
    let bytes = dpapi_seal_or_open(&raw, dpapi_entropy, false)?;
    #[cfg(not(windows))]
    let bytes = raw;
    Ok(Some(bytes))
}

pub(super) fn write_private_file_atomic(
    path: &Path,
    payload: &[u8],
    #[cfg_attr(not(windows), allow(unused_variables))] dpapi_entropy: &[u8],
    max_bytes: u64,
) -> Result<(), FloorError> {
    let _ = ensure_not_symlink(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    if fs::symlink_metadata(parent)?.file_type().is_symlink() {
        return Err(FloorError::SymlinkRejected);
    }
    if payload.len() as u64 > max_bytes {
        return Err(FloorError::Invalid("private file exceeds size limit"));
    }
    #[cfg(windows)]
    let data = dpapi_seal_or_open(payload, dpapi_entropy, true)?;
    #[cfg(not(windows))]
    let data = payload;
    let data_ref: &[u8] = {
        #[cfg(windows)]
        {
            &data
        }
        #[cfg(not(windows))]
        {
            data
        }
    };

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(data_ref)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| FloorError::Io(e.error))?;
    #[cfg(unix)]
    {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub fn read_floor(path: &Path) -> Result<Option<ExternalFloorMarker>, FloorError> {
    let Some(json_bytes) = read_private_file(path, DPAPI_ENTROPY, MAX_FLOOR_FILE_BYTES)? else {
        return Ok(None);
    };
    let marker: ExternalFloorMarker =
        serde_json::from_slice(&json_bytes).map_err(|_| FloorError::Invalid("malformed JSON"))?;
    if marker.version != FLOOR_MARKER_VERSION {
        return Err(FloorError::Invalid("unsupported floor marker version"));
    }
    // Validate hex fields eagerly on load.
    let _ = marker.cluster_id()?;
    let _ = marker.revocation_set_hash()?;
    let _ = marker.issuance_set_hash()?;
    let _ = marker.last_checkpoint_cbor()?;
    if marker.required_revocation_digests_hex.len() > MAX_FLOOR_DIGESTS {
        return Err(FloorError::Invalid("too many required revocation digests"));
    }
    for h in &marker.required_revocation_digests_hex {
        let _ = decode_hex_fixed::<32>(h)
            .map_err(|_| FloorError::Invalid("invalid required revocation digest hex"))?;
    }
    if let Some(ref p) = marker.pending {
        let _ = p.revocation_set_hash()?;
        let _ = p.issuance_set_hash()?;
        let _ = p.last_checkpoint_cbor()?;
        if p.required_revocation_digests_hex.len() > MAX_FLOOR_DIGESTS {
            return Err(FloorError::Invalid(
                "too many pending required revocation digests",
            ));
        }
        for h in &p.required_revocation_digests_hex {
            let _ = decode_hex_fixed::<32>(h).map_err(|_| {
                FloorError::Invalid("invalid pending required revocation digest hex")
            })?;
        }
    }
    Ok(Some(marker))
}

pub fn write_floor_atomic(path: &Path, marker: &ExternalFloorMarker) -> Result<(), FloorError> {
    let json_bytes = serde_json::to_vec(marker)
        .map_err(|_| FloorError::Invalid("failed to serialize marker"))?;
    write_private_file_atomic(path, &json_bytes, DPAPI_ENTROPY, MAX_FLOOR_FILE_BYTES)
}

#[cfg(windows)]
fn dpapi_seal_or_open(
    input: &[u8],
    dpapi_entropy: &[u8],
    seal: bool,
) -> Result<Vec<u8>, FloorError> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    use zeroize::Zeroize;

    fn to_blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, FloorError> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes
                .len()
                .try_into()
                .map_err(|_| FloorError::Invalid("private payload too large"))?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    let data = to_blob(input)?;
    let entropy = to_blob(dpapi_entropy)?;
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input and entropy blobs reference live slices for the duration of the call.
    // Returned buffer is allocated by DPAPI with LocalAlloc and freed after copying & zeroizing.
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &data,
                null(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &data,
                null_mut(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(FloorError::ProtectionFailed("DPAPI operation failed"));
        }
        let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let result = slice.to_vec();
        slice.zeroize();
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}
