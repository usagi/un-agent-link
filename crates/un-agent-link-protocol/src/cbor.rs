//! Strict RFC 8949 §4.2 Deterministic CBOR encoder and decoder (§3.1).
//!
//! Enforces:
//! - Definite lengths only
//! - Shortest integer/length encoding
//! - Unsigned 64-bit integers only (no negative integers)
//! - No tags, floats, null, or undefined (only booleans `0xF4`/`0xF5` in major 7)
//! - Canonical bytewise-sorted map keys with no duplicates
//! - Valid UTF-8 text strings
//! - Maximum nesting depth `MAX_CBOR_DEPTH` (16)
//! - Zero trailing bytes

use crate::{MAX_CBOR_DEPTH, MAX_CBOR_ELEMENTS, ProtocolError};
use std::cmp::Ordering;

/// Strict CBOR value subset allowed in U.N. AgentLink Protocol v2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Array(Vec<CborValue>),
    /// Map keyed by unsigned 64-bit integers. Encoder sorts keys canonically.
    Map(Vec<(u64, CborValue)>),
}

impl CborValue {
    pub fn as_uint(&self) -> Result<u64, ProtocolError> {
        match self {
            Self::Uint(v) => Ok(*v),
            _ => Err(ProtocolError::Cbor("expected unsigned integer")),
        }
    }

    pub fn as_bytes(&self) -> Result<&[u8], ProtocolError> {
        match self {
            Self::Bytes(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected byte string")),
        }
    }

    pub fn as_text(&self) -> Result<&str, ProtocolError> {
        match self {
            Self::Text(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected text string")),
        }
    }

    pub fn as_bool(&self) -> Result<bool, ProtocolError> {
        match self {
            Self::Bool(v) => Ok(*v),
            _ => Err(ProtocolError::Cbor("expected boolean")),
        }
    }

    pub fn as_array(&self) -> Result<&[CborValue], ProtocolError> {
        match self {
            Self::Array(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected array")),
        }
    }

    pub fn as_map(&self) -> Result<&[(u64, CborValue)], ProtocolError> {
        match self {
            Self::Map(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected integer-keyed map")),
        }
    }

    pub fn into_map(self) -> Result<Vec<(u64, CborValue)>, ProtocolError> {
        match self {
            Self::Map(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected integer-keyed map")),
        }
    }

    pub fn into_bytes(self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Bytes(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected byte string")),
        }
    }

    pub fn into_text(self) -> Result<String, ProtocolError> {
        match self {
            Self::Text(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected text string")),
        }
    }

    pub fn into_array(self) -> Result<Vec<CborValue>, ProtocolError> {
        match self {
            Self::Array(v) => Ok(v),
            _ => Err(ProtocolError::Cbor("expected array")),
        }
    }
}

/// Wrapper for closed integer-keyed maps (rejects any unknown key).
pub struct ClosedMap {
    entries: Vec<(u64, CborValue)>,
}

impl ClosedMap {
    pub fn from_value(value: CborValue) -> Result<Self, ProtocolError> {
        Ok(Self {
            entries: value.into_map()?,
        })
    }

    pub fn take(&mut self, key: u64) -> Option<CborValue> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        Some(self.entries.swap_remove(pos).1)
    }

    pub fn require(&mut self, key: u64) -> Result<CborValue, ProtocolError> {
        self.take(key).ok_or(ProtocolError::Cbor("missing map key"))
    }

    pub fn finish(self) -> Result<(), ProtocolError> {
        if self.entries.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::Cbor("unknown key in closed map"))
        }
    }
}

/// Wrapper for inner versioned maps (ignores unknown optional keys).
pub struct OpenMap {
    entries: Vec<(u64, CborValue)>,
}

impl OpenMap {
    pub fn from_value(value: CborValue) -> Result<Self, ProtocolError> {
        Ok(Self {
            entries: value.into_map()?,
        })
    }

    pub fn take(&mut self, key: u64) -> Option<CborValue> {
        let pos = self.entries.iter().position(|(k, _)| *k == key)?;
        Some(self.entries.swap_remove(pos).1)
    }

    pub fn require(&mut self, key: u64) -> Result<CborValue, ProtocolError> {
        self.take(key).ok_or(ProtocolError::Cbor("missing map key"))
    }
}

/// Count cumulative CBOR elements matching `Decoder`'s element budget accounting
/// (each value consumes 1 element; each map entry additionally consumes 1 for its key).
pub fn count_cbor_elements(value: &CborValue) -> usize {
    match value {
        CborValue::Uint(_) | CborValue::Bytes(_) | CborValue::Text(_) | CborValue::Bool(_) => 1,
        CborValue::Array(items) => items
            .iter()
            .fold(1usize, |acc, v| acc.saturating_add(count_cbor_elements(v))),
        CborValue::Map(entries) => entries.iter().fold(1usize, |acc, (_, v)| {
            acc.saturating_add(1).saturating_add(count_cbor_elements(v))
        }),
    }
}

/// Encode a `CborValue` into strict Deterministic CBOR bytes.
pub fn encode(value: &CborValue) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::new();
    encode_into(value, 0, &mut out)?;
    Ok(out)
}

/// Encode a slice of `(key, value)` pairs as a deterministic CBOR map (sorted, no duplicate keys).
pub fn encode_map_entries(entries: Vec<(u64, CborValue)>) -> Result<Vec<u8>, ProtocolError> {
    encode(&CborValue::Map(entries))
}

fn encode_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val <= 23 {
        out.push(prefix | val as u8);
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_key_bytes(key: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(9);
    encode_head(0, key, &mut b);
    b
}

fn encode_into(value: &CborValue, depth: usize, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(ProtocolError::Cbor("nesting depth exceeded"));
    }
    match value {
        CborValue::Uint(v) => encode_head(0, *v, out),
        CborValue::Bytes(b) => {
            encode_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            encode_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Bool(v) => out.push(if *v { 0xF5 } else { 0xF4 }),
        CborValue::Array(items) => {
            if matches!(depth, MAX_CBOR_DEPTH) {
                return Err(ProtocolError::Cbor("nesting depth exceeded"));
            }
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, depth + 1, out)?;
            }
        }
        CborValue::Map(entries) => {
            if matches!(depth, MAX_CBOR_DEPTH) {
                return Err(ProtocolError::Cbor("nesting depth exceeded"));
            }
            let mut keyed: Vec<(Vec<u8>, u64, &CborValue)> = entries
                .iter()
                .map(|(k, v)| (encode_key_bytes(*k), *k, v))
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            for w in keyed.windows(2) {
                if w[0].1 == w[1].1 {
                    return Err(ProtocolError::Cbor("duplicate map key"));
                }
            }
            encode_head(5, keyed.len() as u64, out);
            for (kb, _, v) in keyed {
                out.extend_from_slice(&kb);
                encode_into(v, depth + 1, out)?;
            }
        }
    }
    Ok(())
}

/// Decode bytes as strict Deterministic CBOR enforcing `max_len`, `MAX_CBOR_ELEMENTS`, and zero trailing bytes.
pub fn decode(input: &[u8], max_len: usize) -> Result<CborValue, ProtocolError> {
    decode_with_budget(input, max_len, MAX_CBOR_ELEMENTS)
}

/// Decode bytes as strict Deterministic CBOR with an explicit cumulative element budget.
pub fn decode_with_budget(
    input: &[u8],
    max_len: usize,
    max_elements: usize,
) -> Result<CborValue, ProtocolError> {
    if input.len() > max_len {
        return Err(ProtocolError::SizeLimit("cbor input exceeds limit"));
    }
    let mut decoder = Decoder {
        input,
        pos: 0,
        elements_remaining: max_elements,
    };
    let val = decoder.read_value(0)?;
    if decoder.pos != decoder.input.len() {
        return Err(ProtocolError::Cbor("trailing bytes after cbor value"));
    }
    Ok(val)
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    elements_remaining: usize,
}

impl<'a> Decoder<'a> {
    fn consume_element(&mut self) -> Result<(), ProtocolError> {
        if self.elements_remaining == 0 {
            return Err(ProtocolError::SizeLimit("cbor element budget exceeded"));
        }
        self.elements_remaining -= 1;
        Ok(())
    }
    fn read_byte(&mut self) -> Result<u8, ProtocolError> {
        let b = *self
            .input
            .get(self.pos)
            .ok_or(ProtocolError::Cbor("unexpected end of input"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtocolError::Cbor("length overflow"))?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or(ProtocolError::Cbor("unexpected end of input"))?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads additional-info argument strictly enforcing shortest representation and no indefinite length.
    fn read_arg(&mut self, info: u8) -> Result<u64, ProtocolError> {
        match info {
            0..=23 => Ok(info as u64),
            24 => {
                let v = self.read_byte()? as u64;
                if v < 24 {
                    return Err(ProtocolError::Cbor("non-shortest integer encoding"));
                }
                Ok(v)
            }
            25 => {
                let raw: [u8; 2] = self
                    .read_bytes(2)?
                    .try_into()
                    .map_err(|_| ProtocolError::Cbor("truncated u16"))?;
                let v = u16::from_be_bytes(raw) as u64;
                if v <= u8::MAX as u64 {
                    return Err(ProtocolError::Cbor("non-shortest integer encoding"));
                }
                Ok(v)
            }
            26 => {
                let raw: [u8; 4] = self
                    .read_bytes(4)?
                    .try_into()
                    .map_err(|_| ProtocolError::Cbor("truncated u32"))?;
                let v = u32::from_be_bytes(raw) as u64;
                if v <= u16::MAX as u64 {
                    return Err(ProtocolError::Cbor("non-shortest integer encoding"));
                }
                Ok(v)
            }
            27 => {
                let raw: [u8; 8] = self
                    .read_bytes(8)?
                    .try_into()
                    .map_err(|_| ProtocolError::Cbor("truncated u64"))?;
                let v = u64::from_be_bytes(raw);
                if v <= u32::MAX as u64 {
                    return Err(ProtocolError::Cbor("non-shortest integer encoding"));
                }
                Ok(v)
            }
            31 => Err(ProtocolError::Cbor("indefinite length forbidden")),
            _ => Err(ProtocolError::Cbor("invalid additional info")),
        }
    }

    fn read_value(&mut self, depth: usize) -> Result<CborValue, ProtocolError> {
        if depth > MAX_CBOR_DEPTH {
            return Err(ProtocolError::Cbor("nesting depth exceeded"));
        }
        self.consume_element()?;
        let initial = self.read_byte()?;
        let major = initial >> 5;
        let info = initial & 0x1F;
        match major {
            0 => Ok(CborValue::Uint(self.read_arg(info)?)),
            1 => Err(ProtocolError::Cbor("negative integers forbidden")),
            2 => {
                let len = usize::try_from(self.read_arg(info)?)
                    .map_err(|_| ProtocolError::SizeLimit("byte string too large"))?;
                Ok(CborValue::Bytes(self.read_bytes(len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(self.read_arg(info)?)
                    .map_err(|_| ProtocolError::SizeLimit("text string too large"))?;
                let raw = self.read_bytes(len)?;
                let s = std::str::from_utf8(raw)
                    .map_err(|_| ProtocolError::Cbor("invalid utf-8 text string"))?;
                Ok(CborValue::Text(s.to_owned()))
            }
            4 => {
                if depth >= MAX_CBOR_DEPTH {
                    return Err(ProtocolError::Cbor("nesting depth exceeded"));
                }
                let len = usize::try_from(self.read_arg(info)?)
                    .map_err(|_| ProtocolError::SizeLimit("array too large"))?;
                if len > self.input.len().saturating_sub(self.pos) {
                    return Err(ProtocolError::Cbor("truncated array"));
                }
                let mut items = Vec::with_capacity(len.min(64));
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                if depth >= MAX_CBOR_DEPTH {
                    return Err(ProtocolError::Cbor("nesting depth exceeded"));
                }
                let len = usize::try_from(self.read_arg(info)?)
                    .map_err(|_| ProtocolError::SizeLimit("map too large"))?;
                if len.saturating_mul(2) > self.input.len().saturating_sub(self.pos) {
                    return Err(ProtocolError::Cbor("truncated map"));
                }
                let mut entries = Vec::with_capacity(len.min(64));
                let mut prev_key_bytes: Option<&'a [u8]> = None;
                for _ in 0..len {
                    self.consume_element()?;
                    let key_start = self.pos;
                    let key_head = self.read_byte()?;
                    if key_head >> 5 != 0 {
                        return Err(ProtocolError::Cbor("non-integer map key forbidden"));
                    }
                    let key = self.read_arg(key_head & 0x1F)?;
                    let key_bytes = &self.input[key_start..self.pos];
                    if let Some(prev) = prev_key_bytes {
                        match prev.cmp(key_bytes) {
                            Ordering::Less => {}
                            Ordering::Equal => {
                                return Err(ProtocolError::Cbor("duplicate map key"));
                            }
                            Ordering::Greater => {
                                return Err(ProtocolError::Cbor("unsorted map keys"));
                            }
                        }
                    }
                    prev_key_bytes = Some(key_bytes);
                    let val = self.read_value(depth + 1)?;
                    entries.push((key, val));
                }
                Ok(CborValue::Map(entries))
            }
            6 => Err(ProtocolError::Cbor("cbor tags forbidden")),
            7 => match info {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                _ => Err(ProtocolError::Cbor(
                    "floats, null, undefined, and simple values forbidden",
                )),
            },
            _ => unreachable!(),
        }
    }
}
