use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{PersistError, PersistResult};

pub const ENVELOPE_MAGIC: [u8; 4] = *b"UBND";

pub const ENVELOPE_VERSION: u16 = 1;

pub const ENVELOPE_FIXED_HEADER_LEN: usize = 24;

pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

pub const DEFAULT_MAX_NESTING_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PayloadEncoding {
    Ron = 1,
    MsgPackNamed = 2,
}

impl PayloadEncoding {
    pub fn from_byte(byte: u8) -> PersistResult<Self> {
        match byte {
            1 => Ok(Self::Ron),
            2 => Ok(Self::MsgPackNamed),
            other => Err(PersistError::InvalidEncodingFlag(other)),
        }
    }

    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionKind {
    None = 0,
}

impl CompressionKind {
    pub fn from_byte(byte: u8) -> PersistResult<Self> {
        match byte {
            0 => Ok(Self::None),
            other => Err(PersistError::InvalidCompressionFlag(other)),
        }
    }

    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChecksumKind {
    Crc32 = 1,
    Blake3 = 2,
}

impl ChecksumKind {
    pub fn from_byte(byte: u8) -> PersistResult<Self> {
        match byte {
            1 => Ok(Self::Crc32),
            2 => Ok(Self::Blake3),
            other => Err(PersistError::InvalidChecksumKind(other)),
        }
    }

    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Crc32 => 4,
            Self::Blake3 => 32,
        }
    }

    #[must_use]
    pub fn compute(self, data: &[u8]) -> Vec<u8> {
        self.compute_stack(data).as_slice().to_vec()
    }

    pub fn compute_into(self, data: &[u8], out: &mut Vec<u8>) {
        let digest = self.compute_stack(data);
        out.clear();
        out.extend_from_slice(digest.as_slice());
    }

    pub fn compute_hex_into(self, data: &[u8], out: &mut String) {
        let digest = self.compute_stack(data);
        encode_hex_into(digest.as_slice(), out);
    }

    fn compute_stack(self, data: &[u8]) -> StackChecksum {
        match self {
            Self::Crc32 => StackChecksum::Crc32(crc32fast::hash(data).to_le_bytes()),
            Self::Blake3 => StackChecksum::Blake3(*blake3::hash(data).as_bytes()),
        }
    }

    pub fn verify(self, data: &[u8], expected_digest: &[u8]) -> PersistResult<()> {
        let computed = self.compute_stack(data);
        if computed.as_slice() == expected_digest {
            Ok(())
        } else {
            Err(PersistError::ChecksumMismatch {
                kind: self,
                expected: encode_hex(expected_digest),
                actual: encode_hex(computed.as_slice()),
            })
        }
    }
}

enum StackChecksum {
    Crc32([u8; 4]),
    Blake3([u8; 32]),
}

impl StackChecksum {
    const fn as_slice(&self) -> &[u8] {
        match self {
            Self::Crc32(bytes) => bytes,
            Self::Blake3(bytes) => bytes,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotPreview {
    pub label: String,
    pub playtime_ticks: u64,
    pub saved_epoch_secs: u64,
    pub tags: BTreeMap<String, String>,
}

impl SlotPreview {
    pub fn mod_fingerprint(
        &self,
    ) -> PersistResult<Option<crate::mod_fingerprint::ModStackFingerprint>> {
        crate::mod_fingerprint::ModStackFingerprint::from_preview(self)
    }

    pub fn set_mod_fingerprint(
        &mut self,
        fingerprint: &crate::mod_fingerprint::ModStackFingerprint,
    ) -> PersistResult<()> {
        fingerprint.stamp_into_preview(self)
    }

    pub fn clear_mod_fingerprint(&mut self) {
        self.tags
            .remove(crate::mod_fingerprint::SLOT_MOD_FINGERPRINT_TAG);
        self.tags
            .remove(crate::slot_manager::SLOT_ACTIVE_MODS_DIGEST_TAG);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub envelope_version: u16,
    pub encoding: PayloadEncoding,
    pub compression: CompressionKind,
    pub checksum_kind: ChecksumKind,
    pub schema_version: u32,
    pub payload_len: u64,
    pub preview: SlotPreview,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeIntegrityReport {
    pub header: EnvelopeHeader,
    pub checksum_hex: String,
    pub content_digest: [u8; 32],
    pub total_bytes: usize,
}

#[must_use]
pub fn compute_content_digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeFrameRef<'a> {
    pub envelope_version: u16,
    pub encoding: PayloadEncoding,
    pub compression: CompressionKind,
    pub checksum_kind: ChecksumKind,
    pub schema_version: u32,
    pub payload_len: u64,
    pub preview_bytes: &'a [u8],
    pub payload_bytes: &'a [u8],
    pub checksum_bytes: &'a [u8],
}

#[derive(Debug, Default, Clone)]
pub struct EnvelopeScratch {
    buffer: Vec<u8>,
}

impl EnvelopeScratch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(capacity),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buffer
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buffer.capacity()
    }

    pub fn clear(&mut self) {
        self.buffer.clear();
    }

    pub fn encode_envelope(
        &mut self,
        schema_version: u32,
        encoding: PayloadEncoding,
        checksum_kind: ChecksumKind,
        preview: &SlotPreview,
        payload_bytes: &[u8],
    ) -> PersistResult<&[u8]> {
        encode_envelope_into(
            schema_version,
            encoding,
            checksum_kind,
            preview,
            payload_bytes,
            &mut self.buffer,
        )?;
        Ok(&self.buffer)
    }

    pub fn encode_envelope_with_payload<T: Serialize>(
        &mut self,
        schema_version: u32,
        encoding: PayloadEncoding,
        checksum_kind: ChecksumKind,
        preview: &SlotPreview,
        value: &T,
    ) -> PersistResult<&[u8]> {
        encode_envelope_with_payload_into(
            schema_version,
            encoding,
            checksum_kind,
            preview,
            value,
            &mut self.buffer,
        )?;
        Ok(&self.buffer)
    }
}

#[must_use]
pub fn compute_content_digest_hex(bytes: &[u8]) -> String {
    encode_hex(&compute_content_digest(bytes))
}

pub fn compute_content_digest_hex_into(bytes: &[u8], out: &mut String) {
    let digest = compute_content_digest(bytes);
    encode_hex_into(&digest, out);
}

pub fn verify_content_digest(bytes: &[u8], expected_digest: &[u8; 32]) -> PersistResult<()> {
    ChecksumKind::Blake3.verify(bytes, expected_digest)
}

pub fn encode_payload<T: Serialize>(
    value: &T,
    encoding: PayloadEncoding,
) -> PersistResult<Vec<u8>> {
    let mut bytes = Vec::new();
    encode_payload_into(value, encoding, &mut bytes)?;
    Ok(bytes)
}

pub fn encode_payload_into<T: Serialize>(
    value: &T,
    encoding: PayloadEncoding,
    out: &mut Vec<u8>,
) -> PersistResult<()> {
    out.clear();
    append_payload_into(value, encoding, out)
}

fn append_payload_into<T: Serialize>(
    value: &T,
    encoding: PayloadEncoding,
    out: &mut Vec<u8>,
) -> PersistResult<()> {
    let start = out.len();
    match encoding {
        PayloadEncoding::Ron => {
            struct VecUtf8Writer<'a>(&'a mut Vec<u8>);
            impl std::fmt::Write for VecUtf8Writer<'_> {
                fn write_str(&mut self, s: &str) -> std::fmt::Result {
                    self.0.extend_from_slice(s.as_bytes());
                    Ok(())
                }
            }

            ron::ser::to_writer_pretty(
                VecUtf8Writer(out),
                value,
                crate::canonical_ron::canonical_pretty_config(),
            )
            .map_err(|err| PersistError::RonEncode(err.to_string()))?;
            crate::canonical_ron::validate_ron_bytes_safety(
                &out[start..],
                "canonical RON encode",
                usize::MAX,
            )?;
            Ok(())
        }
        PayloadEncoding::MsgPackNamed => {
            rmp_serde::encode::write_named(&mut *out, value)
                .map_err(|err| PersistError::MsgPackEncode(err.to_string()))?;
            sanitize_msgpack_payload(&mut out[start..], "canonical MsgPack encode")?;
            Ok(())
        }
    }
}

pub fn decode_payload<T: DeserializeOwned>(
    bytes: &[u8],
    encoding: PayloadEncoding,
) -> PersistResult<T> {
    decode_payload_with_depth(bytes, encoding, DEFAULT_MAX_NESTING_DEPTH)
}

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

pub fn encode_envelope(
    schema_version: u32,
    encoding: PayloadEncoding,
    checksum_kind: ChecksumKind,
    preview: &SlotPreview,
    payload_bytes: &[u8],
) -> PersistResult<Vec<u8>> {
    let mut out = Vec::new();
    encode_envelope_into(
        schema_version,
        encoding,
        checksum_kind,
        preview,
        payload_bytes,
        &mut out,
    )?;
    Ok(out)
}

pub fn encode_envelope_into(
    schema_version: u32,
    encoding: PayloadEncoding,
    checksum_kind: ChecksumKind,
    preview: &SlotPreview,
    payload_bytes: &[u8],
    out: &mut Vec<u8>,
) -> PersistResult<()> {
    let payload_len =
        u64::try_from(payload_bytes.len()).map_err(|_| PersistError::PayloadLengthMismatch {
            declared: u64::MAX,
            actual: payload_bytes.len(),
        })?;

    out.clear();
    let estimated_capacity = ENVELOPE_FIXED_HEADER_LEN
        .saturating_add(64)
        .saturating_add(payload_bytes.len())
        .saturating_add(checksum_kind.digest_len());
    out.reserve(estimated_capacity);
    out.resize(ENVELOPE_FIXED_HEADER_LEN, 0);

    rmp_serde::encode::write_named(&mut *out, preview)
        .map_err(|err| PersistError::MsgPackEncode(err.to_string()))?;
    let preview_byte_len = out.len().saturating_sub(ENVELOPE_FIXED_HEADER_LEN);
    let preview_len =
        u16::try_from(preview_byte_len).map_err(|_| PersistError::PreviewTooLarge {
            len: preview_byte_len,
        })?;

    write_fixed_header(
        &mut out[..ENVELOPE_FIXED_HEADER_LEN],
        encoding,
        checksum_kind,
        preview_len,
        schema_version,
        payload_len,
    );
    out.extend_from_slice(payload_bytes);

    let digest = checksum_kind.compute_stack(out);
    out.extend_from_slice(digest.as_slice());
    Ok(())
}

pub fn encode_envelope_with_payload_into<T: Serialize>(
    schema_version: u32,
    encoding: PayloadEncoding,
    checksum_kind: ChecksumKind,
    preview: &SlotPreview,
    value: &T,
    out: &mut Vec<u8>,
) -> PersistResult<()> {
    out.clear();
    let estimated_capacity = ENVELOPE_FIXED_HEADER_LEN
        .saturating_add(128)
        .saturating_add(checksum_kind.digest_len());
    out.reserve(estimated_capacity);
    out.resize(ENVELOPE_FIXED_HEADER_LEN, 0);

    rmp_serde::encode::write_named(&mut *out, preview)
        .map_err(|err| PersistError::MsgPackEncode(err.to_string()))?;
    let preview_byte_len = out.len().saturating_sub(ENVELOPE_FIXED_HEADER_LEN);
    let preview_len =
        u16::try_from(preview_byte_len).map_err(|_| PersistError::PreviewTooLarge {
            len: preview_byte_len,
        })?;

    let payload_start = out.len();
    append_payload_into(value, encoding, out)?;
    let payload_byte_len = out.len().saturating_sub(payload_start);
    let payload_len =
        u64::try_from(payload_byte_len).map_err(|_| PersistError::PayloadLengthMismatch {
            declared: u64::MAX,
            actual: payload_byte_len,
        })?;

    write_fixed_header(
        &mut out[..ENVELOPE_FIXED_HEADER_LEN],
        encoding,
        checksum_kind,
        preview_len,
        schema_version,
        payload_len,
    );

    let digest = checksum_kind.compute_stack(out);
    out.extend_from_slice(digest.as_slice());
    Ok(())
}

fn write_fixed_header(
    header_buf: &mut [u8],
    encoding: PayloadEncoding,
    checksum_kind: ChecksumKind,
    preview_len: u16,
    schema_version: u32,
    payload_len: u64,
) {
    header_buf[0..4].copy_from_slice(&ENVELOPE_MAGIC);
    header_buf[4..6].copy_from_slice(&ENVELOPE_VERSION.to_le_bytes());
    header_buf[6] = encoding.to_byte();
    header_buf[7] = CompressionKind::None.to_byte();
    header_buf[8] = checksum_kind.to_byte();
    header_buf[9] = 0_u8;
    header_buf[10..12].copy_from_slice(&preview_len.to_le_bytes());
    header_buf[12..16].copy_from_slice(&schema_version.to_le_bytes());
    header_buf[16..24].copy_from_slice(&payload_len.to_le_bytes());
}

pub fn decode_envelope(bytes: &[u8]) -> PersistResult<(EnvelopeHeader, Vec<u8>)> {
    decode_envelope_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
}

pub fn decode_envelope_with_limit(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<(EnvelopeHeader, Vec<u8>)> {
    let (header, payload_slice) = decode_envelope_borrowed(bytes, max_payload_bytes)?;
    Ok((header, payload_slice.to_vec()))
}

pub fn decode_envelope_borrowed(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<(EnvelopeHeader, &[u8])> {
    let (header, payload_slice, _) = verify_and_split_envelope(bytes, max_payload_bytes)?;
    Ok((header, payload_slice))
}

pub fn decode_envelope_frame_borrowed(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<EnvelopeFrameRef<'_>> {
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
    let checksum_bytes = &bytes[payload_end..];
    checksum_kind.verify(signed_region, checksum_bytes)?;

    let preview_bytes = &bytes[ENVELOPE_FIXED_HEADER_LEN..preview_end];
    validate_msgpack_structure(preview_bytes, DEFAULT_MAX_NESTING_DEPTH)?;

    let payload_bytes = &bytes[preview_end..payload_end];
    Ok(EnvelopeFrameRef {
        envelope_version,
        encoding,
        compression,
        checksum_kind,
        schema_version,
        payload_len: payload_len_u64,
        preview_bytes,
        payload_bytes,
        checksum_bytes,
    })
}

pub fn verify_envelope_frame_integrity_with_limit(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<(EnvelopeFrameRef<'_>, [u8; 32])> {
    let frame = decode_envelope_frame_borrowed(bytes, max_payload_bytes)?;
    validate_payload_structure(
        frame.payload_bytes,
        frame.encoding,
        DEFAULT_MAX_NESTING_DEPTH,
    )?;
    Ok((frame, compute_content_digest(bytes)))
}

pub fn peek_header(bytes: &[u8]) -> PersistResult<EnvelopeHeader> {
    peek_header_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
}

pub fn peek_header_with_limit(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<EnvelopeHeader> {
    let (header, _, _) = verify_and_split_envelope(bytes, max_payload_bytes)?;
    Ok(header)
}

pub fn verify_envelope_integrity(bytes: &[u8]) -> PersistResult<EnvelopeIntegrityReport> {
    verify_envelope_integrity_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
}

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

pub(crate) fn verify_envelope_integrity_without_hex(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<(EnvelopeHeader, [u8; 32], usize)> {
    let (header, payload_slice, _) = verify_and_split_envelope(bytes, max_payload_bytes)?;
    validate_payload_structure(payload_slice, header.encoding, DEFAULT_MAX_NESTING_DEPTH)?;
    Ok((header, compute_content_digest(bytes), bytes.len()))
}

fn verify_and_split_envelope(
    bytes: &[u8],
    max_payload_bytes: usize,
) -> PersistResult<(EnvelopeHeader, &[u8], &[u8])> {
    let frame = decode_envelope_frame_borrowed(bytes, max_payload_bytes)?;
    let preview: SlotPreview = rmp_serde::from_slice(frame.preview_bytes)
        .map_err(|err| PersistError::PreviewDecodeFailed(err.to_string()))?;

    let header = EnvelopeHeader {
        envelope_version: frame.envelope_version,
        encoding: frame.encoding,
        compression: frame.compression,
        checksum_kind: frame.checksum_kind,
        schema_version: frame.schema_version,
        payload_len: frame.payload_len,
        preview,
    };
    Ok((header, frame.payload_bytes, frame.checksum_bytes))
}

fn validate_ron_structure(bytes: &[u8], max_depth: usize) -> PersistResult<()> {
    crate::canonical_ron::validate_ron_bytes_safety(bytes, "save payload", max_depth)
}

#[derive(Clone, Copy)]
enum MpFrame<'a> {
    Root {
        remaining: usize,
    },
    Array {
        remaining: usize,
    },
    Map {
        remaining: usize,
        expecting_key: bool,
        current_key: Option<&'a str>,
    },
}

impl MpFrame<'_> {
    const fn remaining(&self) -> usize {
        match self {
            Self::Root { remaining } | Self::Array { remaining } | Self::Map { remaining, .. } => {
                *remaining
            }
        }
    }

    fn decrement(&mut self) {
        match self {
            Self::Root { remaining } | Self::Array { remaining } | Self::Map { remaining, .. } => {
                *remaining -= 1
            }
        }
    }
}

const INLINE_MP_STACK_CAP: usize = 32;

struct MpFrameStack<'a> {
    inline: [MpFrame<'a>; INLINE_MP_STACK_CAP],
    inline_len: usize,
    overflow: Vec<MpFrame<'a>>,
}

impl<'a> MpFrameStack<'a> {
    const fn new_with_root() -> Self {
        let mut inline = [MpFrame::Root { remaining: 0 }; INLINE_MP_STACK_CAP];
        inline[0] = MpFrame::Root { remaining: 1 };
        Self {
            inline,
            inline_len: 1,
            overflow: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.inline_len + self.overflow.len()
    }

    fn push(&mut self, frame: MpFrame<'a>) {
        if self.inline_len < INLINE_MP_STACK_CAP {
            self.inline[self.inline_len] = frame;
            self.inline_len += 1;
        } else {
            self.overflow.push(frame);
        }
    }

    fn pop(&mut self) {
        if !self.overflow.is_empty() {
            let _ = self.overflow.pop();
        } else if self.inline_len > 0 {
            self.inline_len -= 1;
        }
    }

    fn last(&self) -> Option<&MpFrame<'a>> {
        if let Some(frame) = self.overflow.last() {
            Some(frame)
        } else if self.inline_len > 0 {
            Some(&self.inline[self.inline_len - 1])
        } else {
            None
        }
    }

    fn last_mut(&mut self) -> Option<&mut MpFrame<'a>> {
        if let Some(frame) = self.overflow.last_mut() {
            Some(frame)
        } else if self.inline_len > 0 {
            Some(&mut self.inline[self.inline_len - 1])
        } else {
            None
        }
    }

    fn active_map_field(&self) -> Option<String> {
        let from_overflow = self.overflow.iter().rev().find_map(|frame| match frame {
            MpFrame::Map { current_key, .. } => *current_key,
            MpFrame::Root { .. } | MpFrame::Array { .. } => None,
        });
        if let Some(key) = from_overflow {
            return Some(key.to_owned());
        }
        self.inline[..self.inline_len]
            .iter()
            .rev()
            .find_map(|frame| match frame {
                MpFrame::Map { current_key, .. } => *current_key,
                MpFrame::Root { .. } | MpFrame::Array { .. } => None,
            })
            .map(ToOwned::to_owned)
    }
}

enum MpContainer {
    Array(usize),
    Map(usize),
}

impl MpContainer {
    const fn items(&self) -> usize {
        match self {
            Self::Array(items) | Self::Map(items) => *items,
        }
    }
}

const INLINE_OFFSET_STACK_CAP: usize = 32;

struct InlineOffsetStack {
    inline: [usize; INLINE_OFFSET_STACK_CAP],
    inline_len: usize,
    overflow: Vec<usize>,
}

impl InlineOffsetStack {
    const fn new() -> Self {
        Self {
            inline: [0; INLINE_OFFSET_STACK_CAP],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    fn push(&mut self, offset: usize) {
        if self.inline_len < INLINE_OFFSET_STACK_CAP {
            self.inline[self.inline_len] = offset;
            self.inline_len += 1;
        } else {
            self.overflow.push(offset);
        }
    }

    fn for_each<F: FnMut(usize)>(&self, mut f: F) {
        for &offset in &self.inline[..self.inline_len] {
            f(offset);
        }
        for &offset in &self.overflow {
            f(offset);
        }
    }
}

fn sanitize_msgpack_payload(bytes: &mut [u8], context: &str) -> PersistResult<()> {
    let mut neg_zero_f32_offsets = InlineOffsetStack::new();
    let mut neg_zero_f64_offsets = InlineOffsetStack::new();
    inspect_msgpack_structure(
        bytes,
        usize::MAX,
        context,
        Some(&mut neg_zero_f32_offsets),
        Some(&mut neg_zero_f64_offsets),
    )?;
    neg_zero_f32_offsets.for_each(|offset| {
        bytes[offset..offset + 4].copy_from_slice(&0.0_f32.to_be_bytes());
    });
    neg_zero_f64_offsets.for_each(|offset| {
        bytes[offset..offset + 8].copy_from_slice(&0.0_f64.to_be_bytes());
    });
    Ok(())
}

fn validate_msgpack_structure(bytes: &[u8], max_depth: usize) -> PersistResult<()> {
    inspect_msgpack_structure(bytes, max_depth, "save payload", None, None)
}

fn inspect_msgpack_structure(
    bytes: &[u8],
    max_depth: usize,
    context: &str,
    mut neg_zero_f32_offsets: Option<&mut InlineOffsetStack>,
    mut neg_zero_f64_offsets: Option<&mut InlineOffsetStack>,
) -> PersistResult<()> {
    if bytes.is_empty() {
        return Err(PersistError::MalformedPayload(String::from(
            "empty MessagePack payload",
        )));
    }

    let mut pos = 0_usize;
    let mut stack = MpFrameStack::new_with_root();
    let mut pending_items = 1_usize;

    while let Some(top) = stack.last_mut() {
        if top.remaining() == 0 {
            stack.pop();
            continue;
        }
        top.decrement();
        pending_items -= 1;

        let is_map_key = match top {
            MpFrame::Map { expecting_key, .. } => {
                let was_expecting_key = *expecting_key;
                *expecting_key = !was_expecting_key;
                was_expecting_key
            }
            MpFrame::Root { .. } | MpFrame::Array { .. } => false,
        };

        let marker_pos = pos;
        let marker = read_mp_u8(bytes, &mut pos)?;
        let mut key_name: Option<&str> = None;
        let container = match marker {
            0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => None,
            0xc1 => {
                return Err(PersistError::MalformedPayload(String::from(
                    "invalid reserved MessagePack marker 0xc1",
                )));
            }
            0x80..=0x8f => Some(MpContainer::Map(
                usize::from(marker & 0x0f).saturating_mul(2),
            )),
            0x90..=0x9f => Some(MpContainer::Array(usize::from(marker & 0x0f))),
            0xa0..=0xbf => {
                let len = usize::from(marker & 0x1f);
                let str_start = pos;
                skip_mp_bytes(bytes, &mut pos, len)?;
                if is_map_key {
                    key_name = std::str::from_utf8(&bytes[str_start..pos]).ok();
                }
                None
            }
            0xc4 => {
                let len = usize::from(read_mp_u8(bytes, &mut pos)?);
                skip_mp_bytes(bytes, &mut pos, len)?;
                None
            }
            0xc5 => {
                let len = usize::from(read_mp_u16(bytes, &mut pos)?);
                skip_mp_bytes(bytes, &mut pos, len)?;
                None
            }
            0xc6 => {
                let len = mp_u32_to_usize(read_mp_u32(bytes, &mut pos)?)?;
                skip_mp_bytes(bytes, &mut pos, len)?;
                None
            }
            0xd9 => {
                let len = usize::from(read_mp_u8(bytes, &mut pos)?);
                let str_start = pos;
                skip_mp_bytes(bytes, &mut pos, len)?;
                if is_map_key {
                    key_name = std::str::from_utf8(&bytes[str_start..pos]).ok();
                }
                None
            }
            0xda => {
                let len = usize::from(read_mp_u16(bytes, &mut pos)?);
                let str_start = pos;
                skip_mp_bytes(bytes, &mut pos, len)?;
                if is_map_key {
                    key_name = std::str::from_utf8(&bytes[str_start..pos]).ok();
                }
                None
            }
            0xdb => {
                let len = mp_u32_to_usize(read_mp_u32(bytes, &mut pos)?)?;
                let str_start = pos;
                skip_mp_bytes(bytes, &mut pos, len)?;
                if is_map_key {
                    key_name = std::str::from_utf8(&bytes[str_start..pos]).ok();
                }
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
            0xca => {
                let float_start = pos;
                let raw = read_mp_array::<4>(bytes, &mut pos)?;
                let value = f32::from_be_bytes(raw);
                if !value.is_finite() {
                    return Err(PersistError::NonFiniteFloat {
                        context: context.to_owned(),
                        field: stack.active_map_field(),
                        literal: non_finite_literal(value.is_nan(), value.is_sign_negative()),
                        line: 1,
                        col: marker_pos.saturating_add(1),
                    });
                }
                if value == 0.0
                    && value.is_sign_negative()
                    && let Some(offsets) = neg_zero_f32_offsets.as_deref_mut()
                {
                    offsets.push(float_start);
                }
                None
            }
            0xcb => {
                let float_start = pos;
                let raw = read_mp_array::<8>(bytes, &mut pos)?;
                let value = f64::from_be_bytes(raw);
                if !value.is_finite() {
                    return Err(PersistError::NonFiniteFloat {
                        context: context.to_owned(),
                        field: stack.active_map_field(),
                        literal: non_finite_literal(value.is_nan(), value.is_sign_negative()),
                        line: 1,
                        col: marker_pos.saturating_add(1),
                    });
                }
                if value == 0.0
                    && value.is_sign_negative()
                    && let Some(offsets) = neg_zero_f64_offsets.as_deref_mut()
                {
                    offsets.push(float_start);
                }
                None
            }
            0xce | 0xd2 => {
                skip_mp_bytes(bytes, &mut pos, 4)?;
                None
            }
            0xcf | 0xd3 => {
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
            0xdc => Some(MpContainer::Array(usize::from(read_mp_u16(
                bytes, &mut pos,
            )?))),
            0xdd => Some(MpContainer::Array(mp_u32_to_usize(read_mp_u32(
                bytes, &mut pos,
            )?)?)),
            0xde => {
                let pairs = usize::from(read_mp_u16(bytes, &mut pos)?);
                Some(MpContainer::Map(pairs.checked_mul(2).ok_or_else(|| {
                    PersistError::MalformedPayload(String::from(
                        "MessagePack map16 length overflow",
                    ))
                })?))
            }
            0xdf => {
                let pairs = mp_u32_to_usize(read_mp_u32(bytes, &mut pos)?)?;
                Some(MpContainer::Map(pairs.checked_mul(2).ok_or_else(|| {
                    PersistError::MalformedPayload(String::from(
                        "MessagePack map32 length overflow",
                    ))
                })?))
            }
        };

        if is_map_key && let Some(MpFrame::Map { current_key, .. }) = stack.last_mut() {
            *current_key = key_name;
        }

        if let Some(container) = container {
            let items = container.items();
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
                let frame = match container {
                    MpContainer::Array(remaining) => MpFrame::Array { remaining },
                    MpContainer::Map(remaining) => MpFrame::Map {
                        remaining,
                        expecting_key: true,
                        current_key: None,
                    },
                };
                stack.push(frame);
                pending_items = new_pending;
                continue;
            }
        }

        while stack.last().is_some_and(|frame| frame.remaining() == 0) {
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

fn non_finite_literal(is_nan: bool, is_negative: bool) -> String {
    if is_nan {
        String::from("NaN")
    } else if is_negative {
        String::from("-inf")
    } else {
        String::from("inf")
    }
}

fn read_mp_array<const N: usize>(bytes: &[u8], pos: &mut usize) -> PersistResult<[u8; N]> {
    let start = *pos;
    skip_mp_bytes(bytes, pos, N)?;
    let mut out = [0_u8; N];
    out.copy_from_slice(&bytes[start..*pos]);
    Ok(out)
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

pub(crate) fn encode_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    let needed = bytes.len().saturating_mul(2);
    if out.capacity() < needed {
        out.reserve(needed);
    }
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
}

pub(crate) fn digest_to_hex_stack(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0_u8; 64];
    for (idx, &byte) in digest.iter().enumerate() {
        out[idx * 2] = HEX[usize::from(byte >> 4)];
        out[idx * 2 + 1] = HEX[usize::from(byte & 0x0f)];
    }
    out
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    encode_hex_into(bytes, &mut out);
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

    #[test]
    fn msgpack_named_rejects_non_finite_floats_matching_canonical_ron() {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        struct FloatPayload {
            note: String,
            ratio: f32,
            precise: f64,
            coords: Vec<f32>,
        }

        let valid = FloatPayload {
            note: String::from("NaN inf -inf infinity"),
            ratio: 1.5,
            precise: -42.25,
            coords: vec![0.0, 2.0, -3.5],
        };
        for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
            let encoded = encode_payload(&valid, encoding).expect("finite payload must encode");
            let decoded: FloatPayload =
                decode_payload(&encoded, encoding).expect("finite payload must decode");
            assert_eq!(decoded, valid);
        }

        let cases = [
            (
                FloatPayload {
                    ratio: f32::NAN,
                    ..valid.clone()
                },
                "ratio",
                "NaN",
            ),
            (
                FloatPayload {
                    ratio: f32::INFINITY,
                    ..valid.clone()
                },
                "ratio",
                "inf",
            ),
            (
                FloatPayload {
                    ratio: f32::NEG_INFINITY,
                    ..valid.clone()
                },
                "ratio",
                "-inf",
            ),
            (
                FloatPayload {
                    precise: f64::NAN,
                    ..valid.clone()
                },
                "precise",
                "NaN",
            ),
            (
                FloatPayload {
                    precise: f64::INFINITY,
                    ..valid.clone()
                },
                "precise",
                "inf",
            ),
            (
                FloatPayload {
                    precise: f64::NEG_INFINITY,
                    ..valid.clone()
                },
                "precise",
                "-inf",
            ),
            (
                FloatPayload {
                    coords: vec![1.0, f32::NAN],
                    ..valid.clone()
                },
                "coords",
                "NaN",
            ),
        ];

        for (bad_payload, expected_field, expected_literal) in cases {
            for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
                let err = encode_payload(&bad_payload, encoding);
                assert!(
                    matches!(
                        err,
                        Err(PersistError::NonFiniteFloat {
                            ref field,
                            ref literal,
                            ..
                        }) if field.as_deref() == Some(expected_field)
                            && literal == expected_literal
                    ),
                    "encoding={encoding:?} expected NonFiniteFloat({expected_field}, {expected_literal}), got {err:?}"
                );
            }

            let raw_mp =
                rmp_serde::to_vec_named(&bad_payload).expect("raw rmp_serde encode for guard test");
            let decode_err: Result<FloatPayload, PersistError> =
                decode_payload(&raw_mp, PayloadEncoding::MsgPackNamed);
            assert!(
                matches!(
                    decode_err,
                    Err(PersistError::NonFiniteFloat {
                        ref field,
                        ref literal,
                        ..
                    }) if field.as_deref() == Some(expected_field)
                        && literal == expected_literal
                ),
                "decode expected NonFiniteFloat({expected_field}, {expected_literal}), got {decode_err:?}"
            );
        }
    }

    #[test]
    fn msgpack_named_canonicalizes_negative_zero_f32_and_f64() {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        struct ZeroPayload {
            a: f32,
            b: f64,
            nested: Vec<f32>,
        }

        let pos = ZeroPayload {
            a: 0.0_f32,
            b: 0.0_f64,
            nested: vec![0.0_f32, 1.0_f32],
        };
        let neg = ZeroPayload {
            a: -0.0_f32,
            b: -0.0_f64,
            nested: vec![-0.0_f32, 1.0_f32],
        };

        let bytes_pos =
            encode_payload(&pos, PayloadEncoding::MsgPackNamed).expect("encode +0.0 payload");
        let bytes_neg =
            encode_payload(&neg, PayloadEncoding::MsgPackNamed).expect("encode -0.0 payload");
        assert_eq!(bytes_pos, bytes_neg);

        let decoded: ZeroPayload =
            decode_payload(&bytes_neg, PayloadEncoding::MsgPackNamed).expect("decode normalized");
        assert!(decoded.a.is_sign_positive());
        assert!(decoded.b.is_sign_positive());
        assert!(decoded.nested[0].is_sign_positive());
    }
}
