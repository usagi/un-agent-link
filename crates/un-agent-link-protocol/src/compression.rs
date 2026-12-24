//! Strict single-frame `zstd` compression and decompression (§3.3).

use crate::{MAX_ZSTD_WINDOW_BYTES, ProtocolError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use std::io::Cursor;

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const SKIPPABLE_MAGIC_START: u32 = 0x184D_2A50;
const SKIPPABLE_MAGIC_END: u32 = 0x184D_2A5F;

struct ParsedZstdHeader {
    header_len: usize,
    window_size: u64,
    has_dict_id: bool,
    has_checksum: bool,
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
    let has_checksum = (fhd >> 2) & 0x01 == 1;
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
    pos += fcs_len;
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
        header_len: pos,
        window_size,
        has_dict_id: dict_id_flag != 0,
        has_checksum,
        frame_content_size,
    })
}

/// Compress bytes as a single `zstd` frame using pure-Rust `ruzstd`.
pub fn compress_single_frame(input: &[u8]) -> Vec<u8> {
    compress_to_vec(Cursor::new(input), CompressionLevel::Fastest)
}

/// Compress bytes as a single `zstd` frame whose declared window satisfies `max_decoded_size`.
///
/// For inputs up to 128 KiB, rewrites the frame header to RFC 8878 `single_segment = 1`
/// with exact `Frame_Content_Size`, so small-limit purposes (such as `Info` 32 KiB,
/// `CaRenew` 16 KiB, and `CaRenewCommit` 8 KiB) pass strict window validation.
/// Returns `None` if the input is empty, exceeds `max_decoded_size`, does not strictly
/// shrink, or fails the receiver header check.
pub fn compress_single_frame_bounded(input: &[u8], max_decoded_size: usize) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() > max_decoded_size {
        return None;
    }
    let raw = compress_single_frame(input);
    let parsed = parse_zstd_frame_header(&raw).ok()?;
    let candidate = if input.len() <= 131_072 {
        let mut out = Vec::with_capacity(raw.len() + 4);
        out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        let checksum_bit = if parsed.has_checksum { 0x04 } else { 0x00 };
        if input.len() <= 255 {
            out.push(0x20 | checksum_bit);
            out.push(input.len() as u8);
        } else if input.len() <= 65_791 {
            out.push(0x60 | checksum_bit);
            out.extend_from_slice(&((input.len() - 256) as u16).to_le_bytes());
        } else {
            out.push(0xA0 | checksum_bit);
            out.extend_from_slice(&(input.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(&raw[parsed.header_len..]);
        out
    } else {
        raw
    };

    if candidate.len() >= input.len() {
        return None;
    }
    let max_window = (max_decoded_size as u64).min(MAX_ZSTD_WINDOW_BYTES);
    let check = parse_zstd_frame_header(&candidate).ok()?;
    if check.has_dict_id || check.window_size > max_window {
        return None;
    }
    if let Some(fcs) = check.frame_content_size
        && fcs != input.len() as u64
    {
        return None;
    }
    Some(candidate)
}

/// Strictly decompress a single `zstd` frame enforcing every §3.3 rule:
/// - `expected_len <= max_decoded_size`
/// - `compressed.len() < expected_len`
/// - Zstd frame magic (rejects skippable frames and garbage)
/// - No external dictionary
/// - `window_size <= min(max_decoded_size, 4_194_304)`
/// - If frame content size is present, it matches `expected_len`
/// - Incremental block-by-block decode checking `expected_len` before collecting output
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

    let mut cursor = Cursor::new(compressed);
    let mut decoder = FrameDecoder::new();
    decoder.set_max_window_size(max_window);
    decoder
        .init(&mut cursor)
        .map_err(|_| ProtocolError::Compression("zstd header init failed"))?;

    let mut out = Vec::new();
    while !decoder.is_finished() {
        let pos_before = cursor.position();
        let finished = decoder
            .decode_blocks(&mut cursor, BlockDecodingStrategy::UptoBlocks(1))
            .map_err(|_| ProtocolError::Compression("zstd block decode failed"))?;
        let avail = decoder.can_collect();
        if avail > 0 {
            let new_len = out
                .len()
                .checked_add(avail)
                .ok_or(ProtocolError::Compression("zstd output overflow"))?;
            if new_len > expected_len {
                return Err(ProtocolError::Compression(
                    "zstd output exceeded declared uncompressed length",
                ));
            }
            if let Some(chunk) = decoder.collect() {
                let actual_new_len = out
                    .len()
                    .checked_add(chunk.len())
                    .ok_or(ProtocolError::Compression("zstd output overflow"))?;
                if actual_new_len > expected_len {
                    return Err(ProtocolError::Compression(
                        "zstd output exceeded declared uncompressed length",
                    ));
                }
                out.extend_from_slice(&chunk);
            }
        }
        if finished || decoder.is_finished() {
            break;
        }
        if cursor.position() == pos_before && avail == 0 {
            return Err(ProtocolError::Compression("truncated zstd frame"));
        }
    }

    // Drain any remaining buffered output after the final block completed.
    while decoder.can_collect() > 0 {
        let avail = decoder.can_collect();
        let new_len = out
            .len()
            .checked_add(avail)
            .ok_or(ProtocolError::Compression("zstd output overflow"))?;
        if new_len > expected_len {
            return Err(ProtocolError::Compression(
                "zstd output exceeded declared uncompressed length",
            ));
        }
        let Some(chunk) = decoder.collect() else {
            break;
        };
        if chunk.is_empty() {
            break;
        }
        let actual_new_len = out
            .len()
            .checked_add(chunk.len())
            .ok_or(ProtocolError::Compression("zstd output overflow"))?;
        if actual_new_len > expected_len {
            return Err(ProtocolError::Compression(
                "zstd output exceeded declared uncompressed length",
            ));
        }
        out.extend_from_slice(&chunk);
    }

    let total_read = usize::try_from(decoder.bytes_read_from_source())
        .map_err(|_| ProtocolError::Compression("zstd source length overflow"))?;
    if cursor.position() as usize != compressed.len() || total_read != compressed.len() {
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
