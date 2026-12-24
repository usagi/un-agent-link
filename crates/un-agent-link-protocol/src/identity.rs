//! Canonical identifiers, serial normalization, safe filenames, and control-character checks.

use crate::ProtocolError;
use crate::crypto::sha256;
use std::fmt;
use unicode_normalization::is_nfc;

/// Reserved node names rejected by `NodeName::parse` (§6.1).
pub const RESERVED_NODE_NAMES: [&str; 9] = [
    "admin",
    "ca",
    "cluster",
    "revoked",
    "authorized",
    "operators",
    "retired",
    "system",
    "all",
];

/// Validated `NodeNameV2`: `^[a-z0-9][a-z0-9-]{0,62}$`, non-reserved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeName(String);

impl NodeName {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(ProtocolError::InvalidIdentifier(
                "node name length must be 1..=63",
            ));
        }
        let first = bytes[0];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(ProtocolError::InvalidIdentifier(
                "node name must start with lowercase ascii letter or digit",
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(ProtocolError::InvalidIdentifier(
                "node name must contain only [a-z0-9-]",
            ));
        }
        if RESERVED_NODE_NAMES.contains(&raw) {
            return Err(ProtocolError::InvalidIdentifier("node name is reserved"));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated `MailboxIdV2` (§6.2).
///
/// - Fixed: `^[a-z0-9][a-z0-9_-]{0,62}$`
/// - Leased: `^~[a-z0-9][a-z0-9_-]{0,31}/[0-9a-f]{8}$`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailboxId(String);

impl MailboxId {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        if raw.is_empty() || raw.len() > 128 {
            return Err(ProtocolError::InvalidIdentifier(
                "mailbox id length must be 1..=128",
            ));
        }
        if let Some(rest) = raw.strip_prefix('~') {
            let (agent, suffix) = rest
                .split_once('/')
                .ok_or(ProtocolError::InvalidIdentifier(
                    "invalid leased mailbox id",
                ))?;
            if agent.is_empty() || agent.len() > 32 || !is_mailbox_token(agent) {
                return Err(ProtocolError::InvalidIdentifier(
                    "invalid agent in leased mailbox id",
                ));
            }
            if suffix.len() != 8
                || !suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(ProtocolError::InvalidIdentifier(
                    "invalid hex suffix in leased mailbox id",
                ));
            }
            return Ok(Self(raw.to_owned()));
        }
        if raw.len() <= 63 && is_mailbox_token(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(ProtocolError::InvalidIdentifier("invalid fixed mailbox id"))
        }
    }

    pub fn is_leased(&self) -> bool {
        self.0.starts_with('~')
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_mailbox_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

impl fmt::Display for MailboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Composite internal mailbox identity: `(owner_node, mailbox_id)` (§6.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailboxKey {
    pub owner: NodeName,
    pub id: MailboxId,
}

impl MailboxKey {
    pub fn parse_canonical(raw: &str) -> Result<Self, ProtocolError> {
        let (owner, id) = raw.split_once('/').ok_or(ProtocolError::InvalidIdentifier(
            "canonical mailbox address must contain '/'",
        ))?;
        Ok(Self {
            owner: NodeName::parse(owner)?,
            id: MailboxId::parse(id)?,
        })
    }
}

impl fmt::Display for MailboxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.id)
    }
}

/// Validated `RequestIdV2`: 32 lowercase hexadecimal characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(String);

impl RequestId {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        if raw.len() != 32
            || !raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProtocolError::InvalidIdentifier(
                "request_id must be 32 lowercase hex characters",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 128-bit cluster identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClusterId(pub [u8; 16]);

impl ClusterId {
    pub fn to_hex(self) -> String {
        to_lower_hex(&self.0)
    }
}

/// Normalized positive big-endian 128-bit X.509 certificate serial (MSB=0, non-zero, §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CertSerial([u8; 16]);

impl CertSerial {
    /// Construct from already-normalized 16 bytes (rejects all-zero or MSB set).
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, ProtocolError> {
        if bytes[0] & 0x80 != 0 || bytes.iter().all(|b| *b == 0) {
            return Err(ProtocolError::Certificate(
                "serial must be positive 128-bit with MSB=0",
            ));
        }
        Ok(Self(bytes))
    }

    /// Borrow the normalized 16-byte big-endian representation.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Normalize from ASN.1 DER INTEGER content bytes (strips leading `0x00` sign byte, left-zero-pads).
    pub fn from_asn1_integer_bytes(raw: &[u8]) -> Result<Self, ProtocolError> {
        if raw.is_empty() {
            return Err(ProtocolError::Certificate("empty serial number"));
        }
        // Reject negative ASN.1 INTEGER values (MSB set without leading 0x00 pad).
        if raw[0] & 0x80 != 0 {
            return Err(ProtocolError::Certificate("negative serial number"));
        }
        let stripped = raw.strip_prefix(&[0x00]).unwrap_or(raw);
        if stripped.is_empty() || stripped.iter().all(|b| *b == 0) {
            return Err(ProtocolError::Certificate("zero serial number forbidden"));
        }
        if stripped.len() > 16 {
            return Err(ProtocolError::Certificate("serial exceeds 128 bits"));
        }
        let mut out = [0u8; 16];
        out[16 - stripped.len()..].copy_from_slice(stripped);
        if out[0] & 0x80 != 0 {
            return Err(ProtocolError::Certificate("serial MSB must be cleared"));
        }
        Ok(Self(out))
    }

    /// Unsigned big-endian magnitude bytes with leading zero bytes stripped.
    pub fn to_unsigned_be_bytes(self) -> Vec<u8> {
        let first_nz = self.0.iter().position(|b| *b != 0).unwrap_or(15);
        self.0[first_nz..].to_vec()
    }

    /// Minimal positive ASN.1 DER INTEGER content bytes (prepends `0x00` if the top byte has MSB set).
    pub fn to_der_integer_bytes(self) -> Vec<u8> {
        let mag = self.to_unsigned_be_bytes();
        if mag[0] & 0x80 != 0 {
            let mut out = Vec::with_capacity(mag.len() + 1);
            out.push(0x00);
            out.extend_from_slice(&mag);
            out
        } else {
            mag
        }
    }
}

/// Computes `pubkey_sha256 = SHA-256(raw 32-byte Ed25519 public key)` (§6.1).
pub fn pubkey_sha256(raw_ed25519_pub: &[u8; 32]) -> [u8; 32] {
    sha256(raw_ed25519_pub)
}

/// Validate that `s` contains no C0/C1/ESC, BiDi override/isolate, zero-width, or invisible characters (§8.4).
pub fn reject_forbidden_control_chars(s: &str) -> Result<(), ProtocolError> {
    for ch in s.chars() {
        let cp = ch as u32;
        let forbidden = cp <= 0x1F
            || (0x7F..=0x9F).contains(&cp)
            || (0x2028..=0x202E).contains(&cp)
            || (0x2060..=0x2064).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || (0xE0000..=0xE007F).contains(&cp)
            || matches!(
                cp,
                0x034F | 0x061C | 0x115F | 0x1160 | 0x180E | 0x200B
                    ..=0x200F | 0x3164 | 0xFEFF | 0xFFA0
            );
        if forbidden {
            return Err(ProtocolError::InvalidPayload(
                "forbidden control, bidi, or zero-width character",
            ));
        }
    }
    Ok(())
}

/// Validated `ArtifactV2.safe_filename` (§8.5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SafeFilename(String);

impl SafeFilename {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        if raw.is_empty() || raw.len() > 128 {
            return Err(ProtocolError::InvalidPayload(
                "filename length must be 1..=128 bytes",
            ));
        }
        reject_forbidden_control_chars(raw)?;
        if !is_nfc(raw) {
            return Err(ProtocolError::InvalidPayload("filename must be NFC"));
        }
        if raw == "." || raw == ".." || raw.ends_with('.') || raw.ends_with(' ') {
            return Err(ProtocolError::InvalidPayload("invalid filename component"));
        }
        if raw
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        {
            return Err(ProtocolError::InvalidPayload(
                "filename contains forbidden path character",
            ));
        }
        let stem = raw
            .split('.')
            .next()
            .unwrap_or(raw)
            .trim_end()
            .to_uppercase();
        if matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "CONIN$"
                | "CONOUT$"
                | "COM0"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "COM\u{00B9}"
                | "COM\u{00B2}"
                | "COM\u{00B3}"
                | "LPT0"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
                | "LPT\u{00B9}"
                | "LPT\u{00B2}"
                | "LPT\u{00B3}"
        ) {
            return Err(ProtocolError::InvalidPayload(
                "filename matches Windows reserved device name",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Format bytes as lowercase hexadecimal.
pub fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
