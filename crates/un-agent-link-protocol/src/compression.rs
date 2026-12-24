//! Strict single-frame `zstd` compression and decompression (§3.3).

use crate::{MAX_ZSTD_WINDOW_BYTES, ProtocolError};
use ruzstd::decoding::FrameDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use std::io::Cursor;

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const SKIPPABLE_MAGIC_START: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_END: u32 = 0x184D_2A5F;

struct ParsedZstdHeader {
    window_size: u64,
    has_dict_id: bool,
    frame_content_size: Option<u64>,
}

/// Parse RFC 8878 §3.1.1.1 Zstandard frame header strictly.
fn parse_zstd_frame_header(data: &[u8]) -> Result<ParsedZstdHeader, ProtocolError> {
    if data.len() < 5 {
        return Err(ProtocolError::Compression("truncated zstd frame header"));
    }
    let fhd = data[4];
    let fcs_flag = (fhd >> 6) & 0x03;
    let single_segment = (fhd >> 5) & 0x01 == 1;
    let reserved = (fhd >> 3) & 0x01 == 1;
    let dict_id_flag = fhd & 0x03;
    if reserved {
        return Err(ProtocolError::Compression("zstd reserved header bit set"));
    }
    let mut pos = 5usize;
    let window_descriptor = if !single_segment {
        let wd = *data.get(pos).ok_or(ProtocolError::Compression(
            "truncated zstd window descriptor",
        ))?;
        pos += 1;
        Some(wd)
    } else {
        None
    };
    let dict_len = match dict_id_flag {
        0 => 0usize,
        1 => 1,
        2 => 2,
        3 => 4,
        _ => unreachable!(),
    };
    if pos + dict_len > data.len() {
        return Err(ProtocolError::Compression("truncated zstd dict id"));
    }
    pos += dict_len;
    let fcs_len = match fcs_flag {
        0 => {
            if single_segment {
                1
            } else {
                0
            }
        }
        1 => 2,
        2 => 4,
        3 => 8,
        _ => unreachable!(),
    };
    if pos + fcs_len > data.len() {
        return Err(ProtocolError::Compression("truncated zstd content size"));
    }
    let frame_content_size = match fcs_len {
        0 => None,
        1 => Some(data[pos] as u64),
        2 => Some(u16::from_le_bytes([data[pos], data[pos + 1]]) as u64 + 256),
        4 => Some(
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as u64,
        ),
        8 => Some(u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap())),
        _ => unreachable!(),
    };
    let window_size = if let Some(wd) = window_descriptor {
        let exponent = (wd >> 3) as u32;
        let mantissa = (wd & 0x07) as u64;
        let window_log = 10 + exponent;
        let window_base = 1u64
            .checked_shl(window_log)
            .ok_or(ProtocolError::Compression("zstd window overflow"))?;
        let window_add = (window_base / 8).saturating_mul(mantissa);
        window_base.saturating_add(window_add)
    } else {
        frame_content_size.unwrap_or(0)
    };
    Ok(ParsedZstdHeader {
        window_size,
        has_dict_id: dict_id_flag != 0,
        frame_content_size,
    })
}

/// Compress bytes as a single `zstd` frame using pure-Rust `ruzstd`.
pub fn compress_single_frame(input: &[u8]) -> Vec<u8> {
    compress_to_vec(Cursor::new(input), CompressionLevel::Fastest)
}

/// Strictly decompress a single `zstd` frame enforcing every §3.3 rule:
/// - `expected_len <= max_decoded_size`
/// - `compressed.len() < expected_len`
/// - Zstd frame magic (rejects skippable frames and garbage)
/// - No external dictionary
/// - `window_size <= min(max_decoded_size, 4_194_304)`
/// - If frame content size is present, it matches `expected_len`
/// - Actual output length equals `expected_len` exactly
/// - Zero trailing bytes after the single frame
pub fn decompress_strict(
    compressed: &[u8],
    expected_len: usize,
    max_decoded_size: usize,
) -> Result<Vec<u8>, ProtocolError> {
    if expected_len > max_decoded_size {
        return Err(ProtocolError::SizeLimit(
            "declared uncompressed length exceeds purpose limit",
        ));
    }
    if compressed.len() >= expected_len {
        return Err(ProtocolError::Compression(
            "compressed payload did not strictly shrink",
        ));
    }
    if compressed.len() < 4 {
        return Err(ProtocolError::Compression("truncated zstd frame"));
    }
    let magic = u32::from_le_bytes([compressed[0], compressed[1], compressed[2], compressed[3]]);
    if (SKIPPABLE_MAGIC_START..=SKIPPABLE_MAGIC_END).contains(&magic) {
        return Err(ProtocolError::Compression("skippable frames forbidden"));
    }
    if magic != ZSTD_MAGIC {
        return Err(ProtocolError::Compression("invalid zstd frame magic"));
    }

    let max_window = (max_decoded_size as u64).min(MAX_ZSTD_WINDOW_BYTES);
    let header = parse_zstd_frame_header(compressed)?;
    if header.has_dict_id {
        return Err(ProtocolError::Compression(
            "zstd external dictionaries forbidden",
        ));
    }
    if header.window_size > max_window {
        return Err(ProtocolError::Compression(
            "zstd declared window size exceeds limit",
        ));
    }
    if let Some(fcs) = header.frame_content_size
        && fcs != expected_len as u64
    {
        return Err(ProtocolError::Compression(
            "zstd frame content size mismatch",
        ));
    }

    let mut decoder = FrameDecoder::new();
    decoder.set_max_window_size(max_window);

    let mut out = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let mut consumed = 0usize;
    loop {
        let (read, written) = decoder
            .decode_from_to(&compressed[consumed..], &mut chunk)
            .map_err(|_| ProtocolError::Compression("zstd decode failed"))?;
        consumed = consumed
            .checked_add(read)
            .ok_or(ProtocolError::Compression("zstd read overflow"))?;
        if written > 0 {
            let new_len = out
                .len()
                .checked_add(written)
                .ok_or(ProtocolError::Compression("zstd output overflow"))?;
            if new_len > expected_len {
                return Err(ProtocolError::Compression(
                    "zstd output exceeded declared uncompressed length",
                ));
            }
            out.extend_from_slice(&chunk[..written]);
        }
        if decoder.is_finished() {
            break;
        }
        if read == 0 && written == 0 {
            return Err(ProtocolError::Compression("truncated zstd frame"));
        }
    }

    let total_read = usize::try_from(decoder.bytes_read_from_source())
        .map_err(|_| ProtocolError::Compression("zstd source length overflow"))?;
    if total_read != compressed.len() {
        return Err(ProtocolError::Compression(
            "trailing bytes after single zstd frame",
        ));
    }
    if out.len() != expected_len {
        return Err(ProtocolError::Compression(
            "zstd output length did not match declared uncompressed length",
        ));
    }
    Ok(out)
}
