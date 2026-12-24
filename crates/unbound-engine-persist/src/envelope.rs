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
    let (header, payload_slice) = verify_and_split_envelope(bytes)?;
    Ok((header, payload_slice.to_vec()))
}

/// 仅校验并读取信封头与槽位预览元数据，不复制或反序列化完整业务载荷。
///
/// # Errors
///
/// 当信封损坏、截断或校验和失败时返回错误。
pub fn peek_header(bytes: &[u8]) -> PersistResult<EnvelopeHeader> {
    let (header, _) = verify_and_split_envelope(bytes)?;
    Ok(header)
}

fn verify_and_split_envelope(bytes: &[u8]) -> PersistResult<(EnvelopeHeader, &[u8])> {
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
    let computed_digest = checksum_kind.compute(signed_region);
    if stored_digest != computed_digest.as_slice() {
        return Err(PersistError::ChecksumMismatch {
            kind: checksum_kind,
            expected: encode_hex(stored_digest),
            actual: encode_hex(&computed_digest),
        });
    }

    let preview_bytes = &bytes[ENVELOPE_FIXED_HEADER_LEN..preview_end];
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
    Ok((header, payload_slice))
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
        decode_envelope, decode_payload, encode_envelope, encode_payload, peek_header,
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
}
