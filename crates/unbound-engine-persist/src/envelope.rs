//! 固定二进制存档信封头、双模载荷编解码（Dev `RON` / Ship `rmp-serde` named）与 `CRC32`/`BLAKE3` 完整性校验。
//!
//! 固定头布局（总计 24 字节，全 Little-Endian）：
//! - `[0..4]`:   Magic = `b"UBND"`
//! - `[4..6]`:   `envelope_ver` (`u16`)
//! - `[6]`:      `encoding` (`u8`: `1 = Ron`, `2 = MsgPackNamed`)
//! - `[7]`:      `compression` (`u8`: `0 = None`)
//! - `[8]`:      `checksum_kind` (`u8`: `1 = Crc32`, `2 = Blake3`)
//! - `[9]`:      `reserved` (`u8`, 必须为 `0`)
//! - `[10..12]`: `preview_len` (`u16`)
//! - `[12..16]`: `schema_version` (`u32`)
//! - `[16..24]`: `payload_len` (`u64`)
//!
//! 紧随固定头之后依次为：`preview_bytes`（`rmp-serde` named 编码的 [`SlotPreview`]）、
//! `payload_bytes`（按 `encoding` 编码）以及尾部 `checksum_bytes`（覆盖从字节 `0` 到 `payload_bytes` 末尾的全部字节）。

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{PersistError, PersistResult};

/// 存档二进制信封固定魔数：`UBND`。
pub const ENVELOPE_MAGIC: [u8; 4] = *b"UBND";

/// 当前信封协议版本号。
pub const ENVELOPE_VERSION: u16 = 1;

/// 固定二进制信封头字节长度。
pub const ENVELOPE_FIXED_HEADER_LEN: usize = 24;

/// Default upper bound (64 MiB) on declared payload bytes to prevent OOM pre-allocation.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum container nesting depth for RON and MessagePack payloads.
pub const DEFAULT_MAX_NESTING_DEPTH: usize = 64;

/// 载荷编码模式：Dev 选用可读 `RON`，Ship 选用自描述 `rmp-serde` named 模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PayloadEncoding {
    /// 开发调试模式：人类可读的 RON 文本编码。
    Ron = 1,
    /// 发行模式：自描述 MessagePack（named map）二进制编码。
    MsgPackNamed = 2,
}

impl PayloadEncoding {
    /// 从信封头标志字节解码载荷编码模式。
    pub fn from_byte(byte: u8) -> PersistResult<Self> {
        match byte {
            1 => Ok(Self::Ron),
            2 => Ok(Self::MsgPackNamed),
            other => Err(PersistError::InvalidEncodingFlag(other)),
        }
    }

    /// 转换为信封头标志字节。
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// 载荷压缩模式标志（当前仅启用无压缩，保留标志位供后续向后兼容扩展）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionKind {
    /// 不压缩原始载荷。
    None = 0,
}

impl CompressionKind {
    /// 从信封头标志字节解码压缩模式。
    pub fn from_byte(byte: u8) -> PersistResult<Self> {
        match byte {
            0 => Ok(Self::None),
            other => Err(PersistError::InvalidCompressionFlag(other)),
        }
    }

    /// 转换为信封头标志字节。
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// 信封尾部完整性校验和算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChecksumKind {
    /// 32 位 `CRC32`（4 字节 Little-Endian）。
    Crc32 = 1,
    /// 256 位 `BLAKE3` 密码学摘要（32 字节）。
    Blake3 = 2,
}

impl ChecksumKind {
    /// 从信封头标志字节解码校验和算法。
    pub fn from_byte(byte: u8) -> PersistResult<Self> {
        match byte {
            1 => Ok(Self::Crc32),
            2 => Ok(Self::Blake3),
            other => Err(PersistError::InvalidChecksumKind(other)),
        }
    }

    /// 转换为信封头标志字节。
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// 返回该校验和算法对应的摘要字节数。
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Crc32 => 4,
            Self::Blake3 => 32,
        }
    }

    /// 计算输入字节切片的摘要字节数组。
    #[must_use]
    pub fn compute(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Crc32 => crc32fast::hash(data).to_le_bytes().to_vec(),
            Self::Blake3 => blake3::hash(data).as_bytes().to_vec(),
        }
    }

    /// Verifies that `data` matches `expected_digest` under this checksum algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::ChecksumMismatch`] when the computed digest differs.
    pub fn verify(self, data: &[u8], expected_digest: &[u8]) -> PersistResult<()> {
        let computed = self.compute(data);
        if computed.as_slice() == expected_digest {
            Ok(())
        } else {
            Err(PersistError::ChecksumMismatch {
                kind: self,
                expected: encode_hex(expected_digest),
                actual: encode_hex(&computed),
            })
        }
    }
}

/// 槽位预览元数据，存储在信封头之后，无需反序列化完整业务载荷即可展示存档列表信息。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotPreview {
    /// 槽位显示标签或自定义标题。
    pub label: String,
    /// 累计仿真步数（确定性 tick 计数，避免强依赖墙钟）。
    pub playtime_ticks: u64,
    /// 可选的保存时间戳（由调用方显式传入的 Unix 秒数；无头确定性测试可固定为 `0`）。
    pub saved_epoch_secs: u64,
    /// 通用键值预览标签（使用 `BTreeMap` 保证确定性序列化顺序）。
    pub tags: BTreeMap<String, String>,
}

/// 解析并通过完整性校验后的存档信封头信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// 信封协议版本。
    pub envelope_version: u16,
    /// 业务载荷编码方式（Dev RON 或 Ship MessagePack named）。
    pub encoding: PayloadEncoding,
    /// 业务载荷压缩方式。
    pub compression: CompressionKind,
    /// 完整性校验和算法。
    pub checksum_kind: ChecksumKind,
    /// 业务存档 Schema 版本号。
    pub schema_version: u32,
    /// 业务载荷字节长度。
    pub payload_len: u64,
    /// 槽位预览元数据。
    pub preview: SlotPreview,
}

/// Deterministic integrity verification report for a binary save envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeIntegrityReport {
    /// Validated envelope header and slot preview metadata.
    pub header: EnvelopeHeader,
    /// Lowercase hexadecimal string of the envelope's trailing checksum.
    pub checksum_hex: String,
    /// Deterministic 32-byte BLAKE3 content digest over the entire envelope byte stream.
    pub content_digest: [u8; 32],
    /// Total verified byte length of the envelope.
    pub total_bytes: usize,
}

/// Computes a deterministic 32-byte BLAKE3 content digest over arbitrary bytes.
#[must_use]
pub fn compute_content_digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Computes a lowercase hexadecimal BLAKE3 content digest over arbitrary bytes.
#[must_use]
pub fn compute_content_digest_hex(bytes: &[u8]) -> String {
    encode_hex(&compute_content_digest(bytes))
}

/// Verifies that `bytes` matches an expected 32-byte BLAKE3 content digest.
///
/// # Errors
///
/// Returns [`PersistError::ChecksumMismatch`] when the computed digest does not match.
pub fn verify_content_digest(bytes: &[u8], expected_digest: &[u8; 32]) -> PersistResult<()> {
    ChecksumKind::Blake3.verify(bytes, expected_digest)
}

/// 按指定编码模式将任意可序列化载荷编码为字节数组。
///
/// # Errors
///
/// 当 RON 或 MessagePack 序列化失败时返回对应 [`PersistError`]。
pub fn encode_payload<T: Serialize>(
    value: &T,
    encoding: PayloadEncoding,
) -> PersistResult<Vec<u8>> {
    match encoding {
        PayloadEncoding::Ron => {
            let text = ron::ser::to_string_pretty(value, ron::ser::PrettyConfig::default())
                .map_err(|err| PersistError::RonEncode(err.to_string()))?;
            Ok(text.into_bytes())
        }
        PayloadEncoding::MsgPackNamed => rmp_serde::to_vec_named(value)
            .map_err(|err| PersistError::MsgPackEncode(err.to_string())),
    }
}

/// 按指定编码模式将字节数组反序列化为目标类型。
///
/// # Errors
///
/// 当 RON 或 MessagePack 反序列化失败时返回对应 [`PersistError`]。
pub fn decode_payload<T: DeserializeOwned>(
    bytes: &[u8],
    encoding: PayloadEncoding,
) -> PersistResult<T> {
    decode_payload_with_depth(bytes, encoding, DEFAULT_MAX_NESTING_DEPTH)
}

/// Decodes a payload with an explicit maximum container nesting depth limit.
///
/// # Errors
///
/// Returns [`PersistError::NestingDepthExceeded`], [`PersistError::MalformedPayload`],
/// [`PersistError::RonDecode`], or [`PersistError::MsgPackDecode`] on invalid input.
pub fn decode_payload_with_depth<T: DeserializeOwned>(
    bytes: &[u8],
    encoding: PayloadEncoding,
    max_depth: usize,
) -> PersistResult<T> {
    validate_payload_structure(bytes, encoding, max_depth)?;
    match encoding {
        PayloadEncoding::Ron => {
            ron::Options::default()
                .from_bytes(bytes)
                .map_err(|source| PersistError::RonDecode {
                    context: String::from("save payload"),
                    source: Box::new(source),
                })
        }
        PayloadEncoding::MsgPackNamed => {
            rmp_serde::from_slice(bytes).map_err(|err| PersistError::MsgPackDecode(err.to_string()))
        }
    }
}

/// Validates raw payload bytes for nesting depth and structural safety without recursion.
///
/// # Errors
///
/// Returns [`PersistError::NestingDepthExceeded`] or [`PersistError::MalformedPayload`]
/// when the input is over-nested, truncated, or contains impossible container lengths.
pub fn validate_payload_structure(
    bytes: &[u8],
    encoding: PayloadEncoding,
    max_depth: usize,
) -> PersistResult<()> {
    match encoding {
        PayloadEncoding::Ron => validate_ron_structure(bytes, max_depth),
        PayloadEncoding::MsgPackNamed => validate_msgpack_structure(bytes, max_depth),
    }
}

/// 将已编码载荷与槽位预览封装为完整二进制信封，并附加覆盖全段的 `CRC32` 或 `BLAKE3` 校验和。
///
/// # Errors
///
/// 当预览元数据序列化失败或其字节长度超过 `u16::MAX` 时返回错误。
pub fn encode_envelope(
    schema_version: u32,
    encoding: PayloadEncoding,
    checksum_kind: ChecksumKind,
    preview: &SlotPreview,
    payload_bytes: &[u8],
) -> PersistResult<Vec<u8>> {
    let preview_bytes = rmp_serde::to_vec_named(preview)
        .map_err(|err| PersistError::MsgPackEncode(err.to_string()))?;
    let preview_len =
        u16::try_from(preview_bytes.len()).map_err(|_| PersistError::PreviewTooLarge {
            len: preview_bytes.len(),
        })?;
    let payload_len =
        u64::try_from(payload_bytes.len()).map_err(|_| PersistError::PayloadLengthMismatch {
            declared: u64::MAX,
            actual: payload_bytes.len(),
        })?;

    let total_capacity = ENVELOPE_FIXED_HEADER_LEN
        .saturating_add(preview_bytes.len())
        .saturating_add(payload_bytes.len())
        .saturating_add(checksum_kind.digest_len());
    let mut out = Vec::with_capacity(total_capacity);

    out.extend_from_slice(&ENVELOPE_MAGIC);
    out.extend_from_slice(&ENVELOPE_VERSION.to_le_bytes());
    out.push(encoding.to_byte());
    out.push(CompressionKind::None.to_byte());
    out.push(checksum_kind.to_byte());
    out.push(0_u8);
    out.extend_from_slice(&preview_len.to_le_bytes());
    out.extend_from_slice(&schema_version.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&preview_bytes);
    out.extend_from_slice(payload_bytes);

    let digest = checksum_kind.compute(&out);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// 严格校验并解包二进制信封，返回信封头与原始业务载荷字节。
///
/// 任何截断、魔数不符、未知标志、长度不匹配或任意单字节篡改都会在零 panic 下被拒绝。
///
/// # Errors
///
/// 返回具体的信封结构或校验和错误变体。
pub fn decode_envelope(bytes: &[u8]) -> PersistResult<(EnvelopeHeader, Vec<u8>)> {
    decode_envelope_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
}

/// Decodes and validates a binary envelope with an explicit maximum payload size limit.
///
/// # Errors
///
/// Returns a structured [`PersistError`] if header fields, payload size, checksum, or
/// preview metadata fail validation.
pub fn decode_envelope_with_limit(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<(EnvelopeHeader, Vec<u8>)> {
    let (header, payload_slice, _) = verify_and_split_envelope(bytes, max_payload_bytes)?;
    Ok((header, payload_slice.to_vec()))
}

/// 仅校验并读取信封头与槽位预览元数据，不复制或反序列化完整业务载荷。
///
/// # Errors
///
/// 当信封损坏、截断或校验和失败时返回错误。
pub fn peek_header(bytes: &[u8]) -> PersistResult<EnvelopeHeader> {
    peek_header_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
}

/// Validates and reads an envelope header with an explicit maximum payload size limit.
///
/// # Errors
///
/// Returns a structured [`PersistError`] if the envelope is corrupted, oversized, or truncated.
pub fn peek_header_with_limit(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<EnvelopeHeader> {
    let (header, _, _) = verify_and_split_envelope(bytes, max_payload_bytes)?;
    Ok(header)
}

/// Performs full envelope integrity, checksum, preview, and payload structural verification.
///
/// # Errors
///
/// Returns a structured [`PersistError`] when any header, size, checksum, or structural
/// check fails.
pub fn verify_envelope_integrity(bytes: &[u8]) -> PersistResult<EnvelopeIntegrityReport> {
    verify_envelope_integrity_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
}

/// Performs full envelope integrity verification with an explicit maximum payload byte limit.
///
/// # Errors
///
/// Returns a structured [`PersistError`] when any header, size, checksum, or structural
/// check fails.
pub fn verify_envelope_integrity_with_limit(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<EnvelopeIntegrityReport> {
    let (header, payload_slice, stored_digest) =
        verify_and_split_envelope(bytes, max_payload_bytes)?;
    validate_payload_structure(payload_slice, header.encoding, DEFAULT_MAX_NESTING_DEPTH)?;
    Ok(EnvelopeIntegrityReport {
        header,
        checksum_hex: encode_hex(stored_digest),
        content_digest: compute_content_digest(bytes),
        total_bytes: bytes.len(),
    })
}

fn verify_and_split_envelope(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<(EnvelopeHeader, &[u8], &[u8])> {
    if bytes.len() < ENVELOPE_FIXED_HEADER_LEN {
        return Err(PersistError::TruncatedEnvelope {
            expected: ENVELOPE_FIXED_HEADER_LEN,
            actual: bytes.len(),
        });
    }

    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if magic != ENVELOPE_MAGIC {
        return Err(PersistError::InvalidMagic { found: magic });
    }

    let envelope_version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if envelope_version != ENVELOPE_VERSION {
        return Err(PersistError::UnsupportedEnvelopeVersion {
            found: envelope_version,
            expected: ENVELOPE_VERSION,
        });
    }

    let encoding = PayloadEncoding::from_byte(bytes[6])?;
    let compression = CompressionKind::from_byte(bytes[7])?;
    let checksum_kind = ChecksumKind::from_byte(bytes[8])?;
    let reserved = bytes[9];
    if reserved != 0 {
        return Err(PersistError::NonZeroReservedByte(reserved));
    }

    let preview_len = usize::from(u16::from_le_bytes([bytes[10], bytes[11]]));
    let schema_version = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let payload_len_u64 = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let max_payload_u64 = u64::try_from(max_payload_bytes).unwrap_or(u64::MAX);
    if payload_len_u64 > max_payload_u64 {
        return Err(PersistError::PayloadTooLarge {
            declared: payload_len_u64,
            max_allowed: max_payload_bytes,
        });
    }
    let payload_len =
        usize::try_from(payload_len_u64).map_err(|_| PersistError::PayloadLengthMismatch {
            declared: payload_len_u64,
            actual: bytes.len().saturating_sub(ENVELOPE_FIXED_HEADER_LEN),
        })?;

    let digest_len = checksum_kind.digest_len();
    let preview_end = ENVELOPE_FIXED_HEADER_LEN.checked_add(preview_len).ok_or(
        PersistError::TruncatedEnvelope {
            expected: usize::MAX,
            actual: bytes.len(),
        },
    )?;
    let payload_end =
        preview_end
            .checked_add(payload_len)
            .ok_or(PersistError::PayloadLengthMismatch {
                declared: payload_len_u64,
                actual: bytes.len().saturating_sub(preview_end),
            })?;
    let expected_total =
        payload_end
            .checked_add(digest_len)
            .ok_or(PersistError::TruncatedEnvelope {
                expected: usize::MAX,
                actual: bytes.len(),
            })?;

    if bytes.len() < expected_total {
        return Err(PersistError::TruncatedEnvelope {
            expected: expected_total,
            actual: bytes.len(),
        });
    }
    if bytes.len() > expected_total {
        let actual_payload = bytes
            .len()
            .saturating_sub(preview_end)
            .saturating_sub(digest_len);
        return Err(PersistError::PayloadLengthMismatch {
            declared: payload_len_u64,
            actual: actual_payload,
        });
    }

    let signed_region = &bytes[..payload_end];
    let stored_digest = &bytes[payload_end..];
    checksum_kind.verify(signed_region, stored_digest)?;

    let preview_bytes = &bytes[ENVELOPE_FIXED_HEADER_LEN..preview_end];
    validate_msgpack_structure(preview_bytes, DEFAULT_MAX_NESTING_DEPTH)?;
    let preview: SlotPreview = rmp_serde::from_slice(preview_bytes)
        .map_err(|err| PersistError::PreviewDecodeFailed(err.to_string()))?;

    let header = EnvelopeHeader {
        envelope_version,
        encoding,
        compression,
        checksum_kind,
        schema_version,
        payload_len: payload_len_u64,
        preview,
    };
    let payload_slice = &bytes[preview_end..payload_end];
    Ok((header, payload_slice, stored_digest))
}

fn validate_ron_structure(bytes: &[u8], max_depth: usize) -> PersistResult<()> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        PersistError::MalformedPayload(format!("invalid UTF-8 in RON payload: {err}"))
    })?;
    let raw = text.as_bytes();
    let mut i = 0_usize;
    let mut depth = 0_usize;

    while i < raw.len() {
        let b = raw[i];
        if b == b'/' && i + 1 < raw.len() {
            if raw[i + 1] == b'/' {
                i += 2;
                while i < raw.len() && raw[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if raw[i + 1] == b'*' {
                i += 2;
                let mut comment_depth = 1_usize;
                while i < raw.len() && comment_depth > 0 {
                    if i + 1 < raw.len() && raw[i] == b'/' && raw[i + 1] == b'*' {
                        comment_depth += 1;
                        i += 2;
                    } else if i + 1 < raw.len() && raw[i] == b'*' && raw[i + 1] == b'/' {
                        comment_depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
        }

        if b == b'"' {
            i += 1;
            while i < raw.len() {
                if raw[i] == b'\\' {
                    i = i.saturating_add(2);
                } else if raw[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        if b == b'r' {
            let mut j = i + 1;
            let mut hashes = 0_usize;
            while j < raw.len() && raw[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < raw.len() && raw[j] == b'"' {
                i = j + 1;
                while i < raw.len() {
                    if raw[i] == b'"' {
                        let mut matched = 0_usize;
                        while matched < hashes && i + 1 + matched < raw.len() {
                            if raw[i + 1 + matched] == b'#' {
                                matched += 1;
                            } else {
                                break;
                            }
                        }
                        if matched == hashes {
                            i += 1 + hashes;
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }
        }

        if b == b'\'' {
            i += 1;
            while i < raw.len() {
                if raw[i] == b'\\' {
                    i = i.saturating_add(2);
                } else if raw[i] == b'\'' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        match b {
            b'(' | b'[' | b'{' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(PersistError::NestingDepthExceeded { depth, max_depth });
                }
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        i += 1;
    }

    Ok(())
}

fn validate_msgpack_structure(bytes: &[u8], max_depth: usize) -> PersistResult<()> {
    if bytes.is_empty() {
        return Err(PersistError::MalformedPayload(String::from(
            "empty MessagePack payload",
        )));
    }

    let mut pos = 0_usize;
    let mut stack = vec![1_usize];
    let mut pending_items = 1_usize;

    while let Some(top) = stack.last_mut() {
        if *top == 0 {
            stack.pop();
            continue;
        }
        *top -= 1;
        pending_items -= 1;

        let marker = read_mp_u8(bytes, &mut pos)?;
        let container_items = match marker {
            0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => None,
            0xc1 => {
                return Err(PersistError::MalformedPayload(String::from(
                    "invalid reserved MessagePack marker 0xc1",
                )));
            }
            0x80..=0x8f => Some(usize::from(marker & 0x0f).saturating_mul(2)),
            0x90..=0x9f => Some(usize::from(marker & 0x0f)),
            0xa0..=0xbf => {
                skip_mp_bytes(bytes, &mut pos, usize::from(marker & 0x1f))?;
                None
            }
            0xc4 | 0xd9 => {
                let len = usize::from(read_mp_u8(bytes, &mut pos)?);
                skip_mp_bytes(bytes, &mut pos, len)?;
                None
            }
            0xc5 | 0xda => {
                let len = usize::from(read_mp_u16(bytes, &mut pos)?);
                skip_mp_bytes(bytes, &mut pos, len)?;
                None
            }
            0xc6 | 0xdb => {
                let len = mp_u32_to_usize(read_mp_u32(bytes, &mut pos)?)?;
                skip_mp_bytes(bytes, &mut pos, len)?;
                None
            }
            0xc7 => {
                let len = usize::from(read_mp_u8(bytes, &mut pos)?);
                let total = len.checked_add(1).ok_or_else(|| {
                    PersistError::MalformedPayload(String::from("MessagePack ext8 length overflow"))
                })?;
                skip_mp_bytes(bytes, &mut pos, total)?;
                None
            }
            0xc8 => {
                let len = usize::from(read_mp_u16(bytes, &mut pos)?);
                let total = len.checked_add(1).ok_or_else(|| {
                    PersistError::MalformedPayload(String::from(
                        "MessagePack ext16 length overflow",
                    ))
                })?;
                skip_mp_bytes(bytes, &mut pos, total)?;
                None
            }
            0xc9 => {
                let len = mp_u32_to_usize(read_mp_u32(bytes, &mut pos)?)?;
                let total = len.checked_add(1).ok_or_else(|| {
                    PersistError::MalformedPayload(String::from(
                        "MessagePack ext32 length overflow",
                    ))
                })?;
                skip_mp_bytes(bytes, &mut pos, total)?;
                None
            }
            0xca | 0xce | 0xd2 => {
                skip_mp_bytes(bytes, &mut pos, 4)?;
                None
            }
            0xcb | 0xcf | 0xd3 => {
                skip_mp_bytes(bytes, &mut pos, 8)?;
                None
            }
            0xcc | 0xd0 => {
                skip_mp_bytes(bytes, &mut pos, 1)?;
                None
            }
            0xcd | 0xd1 | 0xd4 => {
                skip_mp_bytes(bytes, &mut pos, 2)?;
                None
            }
            0xd5 => {
                skip_mp_bytes(bytes, &mut pos, 3)?;
                None
            }
            0xd6 => {
                skip_mp_bytes(bytes, &mut pos, 5)?;
                None
            }
            0xd7 => {
                skip_mp_bytes(bytes, &mut pos, 9)?;
                None
            }
            0xd8 => {
                skip_mp_bytes(bytes, &mut pos, 17)?;
                None
            }
            0xdc => Some(usize::from(read_mp_u16(bytes, &mut pos)?)),
            0xdd => Some(mp_u32_to_usize(read_mp_u32(bytes, &mut pos)?)?),
            0xde => {
                let pairs = usize::from(read_mp_u16(bytes, &mut pos)?);
                Some(pairs.checked_mul(2).ok_or_else(|| {
                    PersistError::MalformedPayload(String::from(
                        "MessagePack map16 length overflow",
                    ))
                })?)
            }
            0xdf => {
                let pairs = mp_u32_to_usize(read_mp_u32(bytes, &mut pos)?)?;
                Some(pairs.checked_mul(2).ok_or_else(|| {
                    PersistError::MalformedPayload(String::from(
                        "MessagePack map32 length overflow",
                    ))
                })?)
            }
        };

        if let Some(items) = container_items {
            let next_depth = stack.len();
            if next_depth > max_depth {
                return Err(PersistError::NestingDepthExceeded {
                    depth: next_depth,
                    max_depth,
                });
            }
            let remaining = bytes.len().saturating_sub(pos);
            let new_pending = pending_items.checked_add(items).ok_or_else(|| {
                PersistError::MalformedPayload(String::from(
                    "MessagePack declared container length overflow",
                ))
            })?;
            if new_pending > remaining {
                return Err(PersistError::MalformedPayload(format!(
                    "MessagePack declared {new_pending} pending element(s) with only {remaining} byte(s) remaining"
                )));
            }
            if items > 0 {
                stack.push(items);
                pending_items = new_pending;
                continue;
            }
        }

        while matches!(stack.last(), Some(0)) {
            stack.pop();
        }
    }

    if pos != bytes.len() {
        return Err(PersistError::MalformedPayload(format!(
            "trailing {trailing} byte(s) after MessagePack root value",
            trailing = bytes.len().saturating_sub(pos)
        )));
    }

    Ok(())
}

fn read_mp_u8(bytes: &[u8], pos: &mut usize) -> PersistResult<u8> {
    let Some(&byte) = bytes.get(*pos) else {
        return Err(PersistError::MalformedPayload(String::from(
            "unexpected end of MessagePack input",
        )));
    };
    *pos += 1;
    Ok(byte)
}

fn read_mp_u16(bytes: &[u8], pos: &mut usize) -> PersistResult<u16> {
    let b0 = read_mp_u8(bytes, pos)?;
    let b1 = read_mp_u8(bytes, pos)?;
    Ok(u16::from_be_bytes([b0, b1]))
}

fn read_mp_u32(bytes: &[u8], pos: &mut usize) -> PersistResult<u32> {
    let b0 = read_mp_u8(bytes, pos)?;
    let b1 = read_mp_u8(bytes, pos)?;
    let b2 = read_mp_u8(bytes, pos)?;
    let b3 = read_mp_u8(bytes, pos)?;
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

fn mp_u32_to_usize(len: u32) -> PersistResult<usize> {
    usize::try_from(len).map_err(|_| {
        PersistError::MalformedPayload(format!(
            "MessagePack declared length {len} exceeds platform usize"
        ))
    })
}

fn skip_mp_bytes(bytes: &[u8], pos: &mut usize, count: usize) -> PersistResult<()> {
    let end = pos.checked_add(count).ok_or_else(|| {
        PersistError::MalformedPayload(String::from("MessagePack byte length overflow"))
    })?;
    if end > bytes.len() {
        return Err(PersistError::MalformedPayload(format!(
            "MessagePack truncated: needed {count} byte(s), only {} remaining",
            bytes.len().saturating_sub(*pos)
        )));
    }
    *pos = end;
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Serialize};

    use super::{
        ChecksumKind, ENVELOPE_MAGIC, ENVELOPE_VERSION, PayloadEncoding, SlotPreview,
        compute_content_digest, decode_envelope, decode_envelope_with_limit, decode_payload,
        encode_envelope, encode_payload, peek_header, validate_payload_structure,
        verify_content_digest, verify_envelope_integrity,
    };
    use crate::error::PersistError;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SamplePayload {
        tick: u64,
        label: String,
        counters: BTreeMap<String, u32>,
    }

    fn sample_preview() -> SlotPreview {
        let mut tags = BTreeMap::new();
        tags.insert(String::from("chapter"), String::from("01"));
        SlotPreview {
            label: String::from("slot_alpha"),
            playtime_ticks: 1200,
            saved_epoch_secs: 0,
            tags,
        }
    }

    fn sample_payload() -> SamplePayload {
        let mut counters = BTreeMap::new();
        counters.insert(String::from("alpha"), 10);
        counters.insert(String::from("beta"), 20);
        SamplePayload {
            tick: 42,
            label: String::from("checkpoint"),
            counters,
        }
    }

    #[test]
    fn roundtrip_ron_and_msgpack_named_with_crc32_and_blake3() {
        let payload = sample_payload();
        let preview = sample_preview();

        for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
            for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
                let raw = encode_payload(&payload, encoding);
                assert!(raw.is_ok());
                let Ok(raw_bytes) = raw else {
                    return;
                };

                let envelope = encode_envelope(3, encoding, checksum, &preview, &raw_bytes);
                assert!(envelope.is_ok());
                let Ok(envelope_bytes) = envelope else {
                    return;
                };

                assert_eq!(&envelope_bytes[0..4], &ENVELOPE_MAGIC);
                let peeked = peek_header(&envelope_bytes);
                assert!(peeked.is_ok());

                let decoded = decode_envelope(&envelope_bytes);
                assert!(decoded.is_ok());
                let Ok((header, body)) = decoded else {
                    return;
                };

                assert_eq!(header.envelope_version, ENVELOPE_VERSION);
                assert_eq!(header.encoding, encoding);
                assert_eq!(header.checksum_kind, checksum);
                assert_eq!(header.schema_version, 3);
                assert_eq!(header.preview, preview);

                let restored: Result<SamplePayload, PersistError> = decode_payload(&body, encoding);
                assert_eq!(restored.ok(), Some(payload.clone()));
            }
        }
    }

    #[test]
    fn flipping_any_single_byte_is_rejected_without_panic() {
        let payload = sample_payload();
        let preview = sample_preview();
        let Ok(raw_bytes) = encode_payload(&payload, PayloadEncoding::MsgPackNamed) else {
            panic!("encode_payload failed");
        };

        for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake3] {
            let Ok(envelope_bytes) = encode_envelope(
                1,
                PayloadEncoding::MsgPackNamed,
                checksum,
                &preview,
                &raw_bytes,
            ) else {
                panic!("encode_envelope failed");
            };

            for idx in 0..envelope_bytes.len() {
                let mut mutated = envelope_bytes.clone();
                mutated[idx] ^= 0x01;
                let res = decode_envelope(&mutated);
                assert!(
                    res.is_err(),
                    "tampering byte {idx} under {checksum:?} must fail validation"
                );
            }
        }
    }

    #[test]
    fn invalid_magic_and_truncated_input_are_rejected() {
        let err = decode_envelope(b"BAD");
        assert!(matches!(err, Err(PersistError::TruncatedEnvelope { .. })));

        let mut wrong_magic = vec![0_u8; 32];
        wrong_magic[0..4].copy_from_slice(b"NOPE");
        let err = decode_envelope(&wrong_magic);
        assert!(matches!(err, Err(PersistError::InvalidMagic { .. })));
    }

    #[test]
    fn integrity_report_content_digest_and_hardening_guards_work() {
        let payload = sample_payload();
        let preview = sample_preview();
        let Ok(raw_bytes) = encode_payload(&payload, PayloadEncoding::MsgPackNamed) else {
            panic!("encode_payload failed");
        };
        let Ok(envelope_bytes) = encode_envelope(
            2,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
            &preview,
            &raw_bytes,
        ) else {
            panic!("encode_envelope failed");
        };

        let Ok(report) = verify_envelope_integrity(&envelope_bytes) else {
            panic!("verify_envelope_integrity failed");
        };
        assert_eq!(report.total_bytes, envelope_bytes.len());
        assert_eq!(
            report.content_digest,
            compute_content_digest(&envelope_bytes)
        );
        assert!(verify_content_digest(&envelope_bytes, &report.content_digest).is_ok());

        let mut wrong_digest = report.content_digest;
        wrong_digest[0] ^= 0xff;
        assert!(matches!(
            verify_content_digest(&envelope_bytes, &wrong_digest),
            Err(PersistError::ChecksumMismatch { .. })
        ));

        let oversize = decode_envelope_with_limit(&envelope_bytes, 4);
        assert!(matches!(
            oversize,
            Err(PersistError::PayloadTooLarge { .. })
        ));

        let deep_ron = format!("{}{}", "(".repeat(100), ")".repeat(100));
        assert!(matches!(
            validate_payload_structure(deep_ron.as_bytes(), PayloadEncoding::Ron, 64),
            Err(PersistError::NestingDepthExceeded { .. })
        ));

        let mut deep_mp = vec![0x91_u8; 80];
        deep_mp.push(0x01);
        assert!(matches!(
            validate_payload_structure(&deep_mp, PayloadEncoding::MsgPackNamed, 64),
            Err(PersistError::NestingDepthExceeded { .. })
        ));

        let oom_mp = [0xdd_u8, 0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            validate_payload_structure(&oom_mp, PayloadEncoding::MsgPackNamed, 64),
            Err(PersistError::MalformedPayload(_))
        ));
    }
}
