use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::canonical_ron::{
    CANONICAL_RON_NEWLINE, canonical_pretty_config, parse_ron_strict_bytes,
};

pub const SAVE_GENERATION_ENVELOPE_MAGIC: [u8; 4] = *b"UGEN";
pub const SAVE_GENERATION_ENVELOPE_VERSION: u16 = 1;
pub const SAVE_GENERATION_FIXED_HEADER_LEN: usize = 104;
pub const DEFAULT_MAX_GENERATIONS: usize = 4;
pub const MAX_ALLOWED_GENERATIONS: usize = 64;
pub const SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SLOT_NAME_LEN: usize = 128;
pub const DEFAULT_MAX_QUARANTINE_RECORDS: usize = 64;
pub const DEFAULT_MAX_AUDIT_HISTORY: usize = 64;

pub const SAVE_INTEGRITY_HEADER_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.save_integrity_repair.header.v1";
pub const SAVE_INTEGRITY_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.save_integrity_repair.payload.v1";
pub const SAVE_INTEGRITY_RING_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_integrity_repair.ring_state.v1";
pub const SAVE_INTEGRITY_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound.persist.save_integrity_repair.report.v1";
pub const SAVE_INTEGRITY_RAW_QUARANTINE_DOMAIN: &[u8] =
    b"unbound.persist.save_integrity_repair.quarantine_raw.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SaveRepairCode {
    HealthyPrimary,
    RecoveredFromFallbackGeneration,
    InvalidMagic,
    UnsupportedEnvelopeVersion,
    NonZeroReservedField,
    TruncatedHeader,
    TruncatedSlotName,
    TruncatedPayload,
    TrailingBytes,
    PayloadTooLarge,
    InvalidSlotName,
    SlotNameMismatch,
    GenerationSeqMismatch,
    SchemaVersionMismatch,
    HeaderDigestMismatch,
    PayloadDigestMismatch,
    MalformedRon,
    NoHealthyGenerationAvailable,
}

impl SaveRepairCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HealthyPrimary => "SAVE_REPAIR_HEALTHY_PRIMARY",
            Self::RecoveredFromFallbackGeneration => "SAVE_REPAIR_RECOVERED_FALLBACK",
            Self::InvalidMagic => "SAVE_REPAIR_INVALID_MAGIC",
            Self::UnsupportedEnvelopeVersion => "SAVE_REPAIR_UNSUPPORTED_VERSION",
            Self::NonZeroReservedField => "SAVE_REPAIR_NON_ZERO_RESERVED",
            Self::TruncatedHeader => "SAVE_REPAIR_TRUNCATED_HEADER",
            Self::TruncatedSlotName => "SAVE_REPAIR_TRUNCATED_SLOT_NAME",
            Self::TruncatedPayload => "SAVE_REPAIR_TRUNCATED_PAYLOAD",
            Self::TrailingBytes => "SAVE_REPAIR_TRAILING_BYTES",
            Self::PayloadTooLarge => "SAVE_REPAIR_PAYLOAD_TOO_LARGE",
            Self::InvalidSlotName => "SAVE_REPAIR_INVALID_SLOT_NAME",
            Self::SlotNameMismatch => "SAVE_REPAIR_SLOT_NAME_MISMATCH",
            Self::GenerationSeqMismatch => "SAVE_REPAIR_GENERATION_SEQ_MISMATCH",
            Self::SchemaVersionMismatch => "SAVE_REPAIR_SCHEMA_VERSION_MISMATCH",
            Self::HeaderDigestMismatch => "SAVE_REPAIR_HEADER_DIGEST_MISMATCH",
            Self::PayloadDigestMismatch => "SAVE_REPAIR_PAYLOAD_DIGEST_MISMATCH",
            Self::MalformedRon => "SAVE_REPAIR_MALFORMED_RON",
            Self::NoHealthyGenerationAvailable => "SAVE_REPAIR_NO_HEALTHY_GENERATION",
        }
    }

    #[must_use]
    pub const fn is_corruption(self) -> bool {
        !matches!(
            self,
            Self::HealthyPrimary | Self::RecoveredFromFallbackGeneration
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationDiagnostic {
    pub generation_seq: u64,
    pub code: SaveRepairCode,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SaveIntegrityRepairError {
    InvalidPolicy {
        reason: String,
    },
    InvalidSlotName {
        slot_name: String,
        reason: String,
    },
    SchemaVersionZero,
    GenerationSeqZero,
    SlotNotFound {
        slot_name: String,
    },
    GenerationNotFound {
        slot_name: String,
        generation_seq: u64,
    },
    BitOffsetOutOfBounds {
        byte_offset: usize,
        bit_index: u8,
        length: usize,
    },
    PayloadTooLarge {
        actual: usize,
        max_allowed: usize,
    },
    InvalidMagic {
        actual: [u8; 4],
    },
    UnsupportedEnvelopeVersion {
        actual: u16,
        expected: u16,
    },
    NonZeroReservedField {
        actual: u16,
    },
    TruncatedHeader {
        expected_min: usize,
        actual: usize,
    },
    TruncatedSlotName {
        expected_end: usize,
        actual: usize,
    },
    TruncatedPayload {
        expected_end: usize,
        actual: usize,
    },
    TrailingBytes {
        expected: usize,
        actual: usize,
    },
    HeaderDigestMismatch {
        slot_name: String,
        generation_seq: u64,
        expected_hex: String,
        actual_hex: String,
    },
    PayloadDigestMismatch {
        slot_name: String,
        generation_seq: u64,
        expected_hex: String,
        actual_hex: String,
    },
    SlotNameMismatch {
        expected: String,
        actual: String,
    },
    GenerationSeqMismatch {
        expected: u64,
        actual: u64,
    },
    SchemaVersionMismatch {
        expected: u32,
        actual: u32,
    },
    AllGenerationsCorrupted {
        slot_name: String,
        inspected_count: usize,
        diagnostics: Vec<GenerationDiagnostic>,
    },
    MalformedRon {
        reason: String,
    },
    RonEncodeFailed {
        reason: String,
    },
}

impl SaveIntegrityRepairError {
    #[must_use]
    pub const fn repair_code(&self) -> SaveRepairCode {
        match self {
            Self::InvalidMagic { .. } => SaveRepairCode::InvalidMagic,
            Self::UnsupportedEnvelopeVersion { .. } => SaveRepairCode::UnsupportedEnvelopeVersion,
            Self::NonZeroReservedField { .. } => SaveRepairCode::NonZeroReservedField,
            Self::TruncatedHeader { .. } => SaveRepairCode::TruncatedHeader,
            Self::TruncatedSlotName { .. } => SaveRepairCode::TruncatedSlotName,
            Self::TruncatedPayload { .. } => SaveRepairCode::TruncatedPayload,
            Self::TrailingBytes { .. } => SaveRepairCode::TrailingBytes,
            Self::PayloadTooLarge { .. } => SaveRepairCode::PayloadTooLarge,
            Self::InvalidSlotName { .. } => SaveRepairCode::InvalidSlotName,
            Self::SlotNameMismatch { .. } => SaveRepairCode::SlotNameMismatch,
            Self::GenerationSeqMismatch { .. } => SaveRepairCode::GenerationSeqMismatch,
            Self::SchemaVersionMismatch { .. } => SaveRepairCode::SchemaVersionMismatch,
            Self::HeaderDigestMismatch { .. } => SaveRepairCode::HeaderDigestMismatch,
            Self::PayloadDigestMismatch { .. } => SaveRepairCode::PayloadDigestMismatch,
            Self::MalformedRon { .. } | Self::RonEncodeFailed { .. } => {
                SaveRepairCode::MalformedRon
            }
            Self::InvalidPolicy { .. }
            | Self::SchemaVersionZero
            | Self::GenerationSeqZero
            | Self::SlotNotFound { .. }
            | Self::GenerationNotFound { .. }
            | Self::BitOffsetOutOfBounds { .. }
            | Self::AllGenerationsCorrupted { .. } => SaveRepairCode::NoHealthyGenerationAvailable,
        }
    }
}

impl fmt::Display for SaveIntegrityRepairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => write!(f, "invalid save repair policy: {reason}"),
            Self::InvalidSlotName { slot_name, reason } => {
                write!(f, "invalid save slot name '{slot_name}': {reason}")
            }
            Self::SchemaVersionZero => write!(f, "schema_version must be greater than zero"),
            Self::GenerationSeqZero => write!(f, "generation_seq must be greater than zero"),
            Self::SlotNotFound { slot_name } => write!(f, "save slot '{slot_name}' not found"),
            Self::GenerationNotFound {
                slot_name,
                generation_seq,
            } => write!(
                f,
                "generation {generation_seq} not found in slot '{slot_name}'"
            ),
            Self::BitOffsetOutOfBounds {
                byte_offset,
                bit_index,
                length,
            } => write!(
                f,
                "bit flip target byte={byte_offset} bit={bit_index} out of bounds for len={length}"
            ),
            Self::PayloadTooLarge {
                actual,
                max_allowed,
            } => write!(
                f,
                "save payload size {actual} exceeds maximum allowed {max_allowed} bytes"
            ),
            Self::InvalidMagic { actual } => write!(f, "invalid envelope magic: {actual:?}"),
            Self::UnsupportedEnvelopeVersion { actual, expected } => write!(
                f,
                "unsupported envelope version {actual} (expected {expected})"
            ),
            Self::NonZeroReservedField { actual } => {
                write!(f, "non-zero reserved header field: {actual}")
            }
            Self::TruncatedHeader {
                expected_min,
                actual,
            } => write!(
                f,
                "truncated envelope header: expected at least {expected_min} bytes, got {actual}"
            ),
            Self::TruncatedSlotName {
                expected_end,
                actual,
            } => write!(
                f,
                "truncated envelope slot name: expected {expected_end} bytes, got {actual}"
            ),
            Self::TruncatedPayload {
                expected_end,
                actual,
            } => write!(
                f,
                "truncated envelope payload: expected {expected_end} bytes, got {actual}"
            ),
            Self::TrailingBytes { expected, actual } => write!(
                f,
                "unexpected trailing bytes in envelope: expected {expected}, got {actual}"
            ),
            Self::HeaderDigestMismatch {
                slot_name,
                generation_seq,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "header digest mismatch for slot '{slot_name}' gen {generation_seq}: expected {expected_hex}, got {actual_hex}"
            ),
            Self::PayloadDigestMismatch {
                slot_name,
                generation_seq,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "payload digest mismatch for slot '{slot_name}' gen {generation_seq}: expected {expected_hex}, got {actual_hex}"
            ),
            Self::SlotNameMismatch { expected, actual } => {
                write!(
                    f,
                    "slot name mismatch: expected '{expected}', got '{actual}'"
                )
            }
            Self::GenerationSeqMismatch { expected, actual } => write!(
                f,
                "generation sequence mismatch: expected {expected}, got {actual}"
            ),
            Self::SchemaVersionMismatch { expected, actual } => write!(
                f,
                "schema version mismatch: expected {expected}, got {actual}"
            ),
            Self::AllGenerationsCorrupted {
                slot_name,
                inspected_count,
                ..
            } => write!(
                f,
                "all {inspected_count} generations in slot '{slot_name}' failed integrity verification"
            ),
            Self::MalformedRon { reason } => write!(f, "malformed RON input: {reason}"),
            Self::RonEncodeFailed { reason } => write!(f, "canonical RON encode failed: {reason}"),
        }
    }
}

impl std::error::Error for SaveIntegrityRepairError {}

pub fn validate_repair_slot_name(slot_name: &str) -> Result<(), SaveIntegrityRepairError> {
    if slot_name.is_empty() {
        return Err(SaveIntegrityRepairError::InvalidSlotName {
            slot_name: String::from(slot_name),
            reason: String::from("slot name must not be empty"),
        });
    }
    if slot_name.len() > MAX_SLOT_NAME_LEN {
        return Err(SaveIntegrityRepairError::InvalidSlotName {
            slot_name: String::from(slot_name),
            reason: format!("slot name length exceeds {MAX_SLOT_NAME_LEN}"),
        });
    }
    if !slot_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(SaveIntegrityRepairError::InvalidSlotName {
            slot_name: String::from(slot_name),
            reason: String::from("slot name contains disallowed characters"),
        });
    }
    if slot_name == "." || slot_name == ".." || slot_name.contains("..") {
        return Err(SaveIntegrityRepairError::InvalidSlotName {
            slot_name: String::from(slot_name),
            reason: String::from("slot name must not contain path traversal segments"),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveRepairPolicy {
    pub max_generations: usize,
    pub max_payload_bytes: usize,
    pub quarantine_corrupted: bool,
    pub max_quarantine_records: usize,
    pub max_audit_history: usize,
    pub require_schema_version: Option<u32>,
}

impl SaveRepairPolicy {
    #[must_use]
    pub const fn new(max_generations: usize, max_payload_bytes: usize) -> Self {
        Self {
            max_generations,
            max_payload_bytes,
            quarantine_corrupted: true,
            max_quarantine_records: DEFAULT_MAX_QUARANTINE_RECORDS,
            max_audit_history: DEFAULT_MAX_AUDIT_HISTORY,
            require_schema_version: None,
        }
    }

    #[must_use]
    pub const fn with_quarantine(
        mut self,
        quarantine_corrupted: bool,
        max_quarantine_records: usize,
    ) -> Self {
        self.quarantine_corrupted = quarantine_corrupted;
        self.max_quarantine_records = max_quarantine_records;
        self
    }

    #[must_use]
    pub const fn with_audit_history_limit(mut self, max_audit_history: usize) -> Self {
        self.max_audit_history = max_audit_history;
        self
    }

    #[must_use]
    pub const fn with_required_schema_version(mut self, schema_version: Option<u32>) -> Self {
        self.require_schema_version = schema_version;
        self
    }

    pub fn validate(&self) -> Result<(), SaveIntegrityRepairError> {
        if self.max_generations == 0 {
            return Err(SaveIntegrityRepairError::InvalidPolicy {
                reason: String::from("max_generations must be at least 1"),
            });
        }
        if self.max_generations > MAX_ALLOWED_GENERATIONS {
            return Err(SaveIntegrityRepairError::InvalidPolicy {
                reason: format!("max_generations exceeds hard limit {MAX_ALLOWED_GENERATIONS}"),
            });
        }
        if self.max_payload_bytes == 0 {
            return Err(SaveIntegrityRepairError::InvalidPolicy {
                reason: String::from("max_payload_bytes must be at least 1"),
            });
        }
        if self.require_schema_version == Some(0) {
            return Err(SaveIntegrityRepairError::InvalidPolicy {
                reason: String::from("require_schema_version must not be 0"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveGenerationEnvelope {
    pub envelope_version: u16,
    pub schema_version: u32,
    pub slot_name: String,
    pub generation_seq: u64,
    pub tick: u64,
    pub payload: Vec<u8>,
    pub payload_digest: [u8; 32],
    pub header_digest: [u8; 32],
}

impl SaveGenerationEnvelope {
    pub fn seal(
        slot_name: impl Into<String>,
        schema_version: u32,
        generation_seq: u64,
        tick: u64,
        payload: Vec<u8>,
        max_payload_bytes: usize,
    ) -> Result<Self, SaveIntegrityRepairError> {
        let slot_name = slot_name.into();
        validate_repair_slot_name(&slot_name)?;
        if schema_version == 0 {
            return Err(SaveIntegrityRepairError::SchemaVersionZero);
        }
        if generation_seq == 0 {
            return Err(SaveIntegrityRepairError::GenerationSeqZero);
        }
        if payload.len() > max_payload_bytes {
            return Err(SaveIntegrityRepairError::PayloadTooLarge {
                actual: payload.len(),
                max_allowed: max_payload_bytes,
            });
        }
        let payload_digest = Self::compute_payload_digest(&payload);
        let header_digest = Self::compute_header_digest(
            SAVE_GENERATION_ENVELOPE_VERSION,
            schema_version,
            &slot_name,
            generation_seq,
            tick,
            payload.len() as u64,
            &payload_digest,
        );
        Ok(Self {
            envelope_version: SAVE_GENERATION_ENVELOPE_VERSION,
            schema_version,
            slot_name,
            generation_seq,
            tick,
            payload,
            payload_digest,
            header_digest,
        })
    }

    #[must_use]
    pub fn compute_payload_digest(payload: &[u8]) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SAVE_INTEGRITY_PAYLOAD_DIGEST_DOMAIN);
        hasher.write_u64(payload.len() as u64);
        hasher.write_bytes(payload);
        hasher.finalize()
    }

    #[must_use]
    pub fn compute_header_digest(
        envelope_version: u16,
        schema_version: u32,
        slot_name: &str,
        generation_seq: u64,
        tick: u64,
        payload_len: u64,
        payload_digest: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SAVE_INTEGRITY_HEADER_DIGEST_DOMAIN);
        hasher.write_bytes(&SAVE_GENERATION_ENVELOPE_MAGIC);
        hasher.write_u32(u32::from(envelope_version));
        hasher.write_u32(schema_version);
        hasher.write_str(slot_name);
        hasher.write_u64(generation_seq);
        hasher.write_u64(tick);
        hasher.write_u64(payload_len);
        hasher.write_bytes(payload_digest);
        hasher.finalize()
    }

    pub fn verify(&self, max_payload_bytes: usize) -> Result<(), SaveIntegrityRepairError> {
        if self.envelope_version != SAVE_GENERATION_ENVELOPE_VERSION {
            return Err(SaveIntegrityRepairError::UnsupportedEnvelopeVersion {
                actual: self.envelope_version,
                expected: SAVE_GENERATION_ENVELOPE_VERSION,
            });
        }
        validate_repair_slot_name(&self.slot_name)?;
        if self.schema_version == 0 {
            return Err(SaveIntegrityRepairError::SchemaVersionZero);
        }
        if self.generation_seq == 0 {
            return Err(SaveIntegrityRepairError::GenerationSeqZero);
        }
        if self.payload.len() > max_payload_bytes {
            return Err(SaveIntegrityRepairError::PayloadTooLarge {
                actual: self.payload.len(),
                max_allowed: max_payload_bytes,
            });
        }
        let expected_header = Self::compute_header_digest(
            self.envelope_version,
            self.schema_version,
            &self.slot_name,
            self.generation_seq,
            self.tick,
            self.payload.len() as u64,
            &self.payload_digest,
        );
        if self.header_digest != expected_header {
            return Err(SaveIntegrityRepairError::HeaderDigestMismatch {
                slot_name: self.slot_name.clone(),
                generation_seq: self.generation_seq,
                expected_hex: hash_to_hex(&expected_header),
                actual_hex: hash_to_hex(&self.header_digest),
            });
        }
        let expected_payload = Self::compute_payload_digest(&self.payload);
        if self.payload_digest != expected_payload {
            return Err(SaveIntegrityRepairError::PayloadDigestMismatch {
                slot_name: self.slot_name.clone(),
                generation_seq: self.generation_seq,
                expected_hex: hash_to_hex(&expected_payload),
                actual_hex: hash_to_hex(&self.payload_digest),
            });
        }
        Ok(())
    }

    pub fn encode_binary(
        &self,
        max_payload_bytes: usize,
    ) -> Result<Vec<u8>, SaveIntegrityRepairError> {
        self.verify(max_payload_bytes)?;
        let slot_bytes = self.slot_name.as_bytes();
        let slot_len = u32::try_from(slot_bytes.len()).map_err(|_| {
            SaveIntegrityRepairError::InvalidSlotName {
                slot_name: self.slot_name.clone(),
                reason: String::from("slot name length overflow"),
            }
        })?;
        let total_len = SAVE_GENERATION_FIXED_HEADER_LEN
            .checked_add(slot_bytes.len())
            .and_then(|v| v.checked_add(self.payload.len()))
            .ok_or(SaveIntegrityRepairError::PayloadTooLarge {
                actual: self.payload.len(),
                max_allowed: max_payload_bytes,
            })?;

        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&SAVE_GENERATION_ENVELOPE_MAGIC);
        out.extend_from_slice(&self.envelope_version.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&slot_len.to_le_bytes());
        out.extend_from_slice(&self.generation_seq.to_le_bytes());
        out.extend_from_slice(&self.tick.to_le_bytes());
        out.extend_from_slice(&(self.payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.payload_digest);
        out.extend_from_slice(&self.header_digest);
        out.extend_from_slice(slot_bytes);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode_binary(
        bytes: &[u8],
        max_payload_bytes: usize,
    ) -> Result<Self, SaveIntegrityRepairError> {
        if bytes.len() < SAVE_GENERATION_FIXED_HEADER_LEN {
            return Err(SaveIntegrityRepairError::TruncatedHeader {
                expected_min: SAVE_GENERATION_FIXED_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != SAVE_GENERATION_ENVELOPE_MAGIC {
            return Err(SaveIntegrityRepairError::InvalidMagic { actual: magic });
        }
        let envelope_version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if envelope_version != SAVE_GENERATION_ENVELOPE_VERSION {
            return Err(SaveIntegrityRepairError::UnsupportedEnvelopeVersion {
                actual: envelope_version,
                expected: SAVE_GENERATION_ENVELOPE_VERSION,
            });
        }
        let reserved = u16::from_le_bytes([bytes[6], bytes[7]]);
        if reserved != 0 {
            return Err(SaveIntegrityRepairError::NonZeroReservedField { actual: reserved });
        }
        let schema_version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let slot_name_len =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        if slot_name_len == 0 || slot_name_len > MAX_SLOT_NAME_LEN {
            return Err(SaveIntegrityRepairError::InvalidSlotName {
                slot_name: String::new(),
                reason: format!("declared slot name length {slot_name_len} out of bounds"),
            });
        }
        let generation_seq = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let tick = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let payload_len_u64 = u64::from_le_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);
        let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
            SaveIntegrityRepairError::PayloadTooLarge {
                actual: usize::MAX,
                max_allowed: max_payload_bytes,
            }
        })?;
        if payload_len > max_payload_bytes {
            return Err(SaveIntegrityRepairError::PayloadTooLarge {
                actual: payload_len,
                max_allowed: max_payload_bytes,
            });
        }

        let mut payload_digest = [0_u8; 32];
        payload_digest.copy_from_slice(&bytes[40..72]);
        let mut header_digest = [0_u8; 32];
        header_digest.copy_from_slice(&bytes[72..104]);

        let slot_end = SAVE_GENERATION_FIXED_HEADER_LEN
            .checked_add(slot_name_len)
            .ok_or(SaveIntegrityRepairError::TruncatedSlotName {
                expected_end: usize::MAX,
                actual: bytes.len(),
            })?;
        if bytes.len() < slot_end {
            return Err(SaveIntegrityRepairError::TruncatedSlotName {
                expected_end: slot_end,
                actual: bytes.len(),
            });
        }
        let slot_name = std::str::from_utf8(&bytes[SAVE_GENERATION_FIXED_HEADER_LEN..slot_end])
            .map_err(|err| SaveIntegrityRepairError::InvalidSlotName {
                slot_name: String::new(),
                reason: format!("invalid UTF-8 slot name: {err}"),
            })?
            .to_owned();
        validate_repair_slot_name(&slot_name)?;

        let payload_end =
            slot_end
                .checked_add(payload_len)
                .ok_or(SaveIntegrityRepairError::PayloadTooLarge {
                    actual: payload_len,
                    max_allowed: max_payload_bytes,
                })?;
        if bytes.len() < payload_end {
            return Err(SaveIntegrityRepairError::TruncatedPayload {
                expected_end: payload_end,
                actual: bytes.len(),
            });
        }
        if bytes.len() > payload_end {
            return Err(SaveIntegrityRepairError::TrailingBytes {
                expected: payload_end,
                actual: bytes.len(),
            });
        }

        let payload = bytes[slot_end..payload_end].to_vec();
        let envelope = Self {
            envelope_version,
            schema_version,
            slot_name,
            generation_seq,
            tick,
            payload,
            payload_digest,
            header_digest,
        };
        envelope.verify(max_payload_bytes)?;
        Ok(envelope)
    }

    pub fn to_canonical_ron(&self) -> Result<String, SaveIntegrityRepairError> {
        encode_canonical_ron_lf(self)
    }

    pub fn from_ron_str(
        ron_text: &str,
        max_payload_bytes: usize,
    ) -> Result<Self, SaveIntegrityRepairError> {
        let envelope: Self = parse_ron_strict_bytes(ron_text.as_bytes(), "SaveGenerationEnvelope")
            .map_err(|err| SaveIntegrityRepairError::MalformedRon {
                reason: err.to_string(),
            })?;
        envelope.verify(max_payload_bytes)?;
        Ok(envelope)
    }

    #[must_use]
    pub fn payload_digest_hex(&self) -> String {
        hash_to_hex(&self.payload_digest)
    }

    #[must_use]
    pub fn header_digest_hex(&self) -> String {
        hash_to_hex(&self.header_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinedGenerationRecord {
    pub slot_name: String,
    pub generation_seq: u64,
    pub detected_at_tick: u64,
    pub code: SaveRepairCode,
    pub raw_size_bytes: usize,
    pub raw_digest_hex: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SaveRecoveryStatus {
    HealthyPrimary,
    DegradedToBackup,
    Unrecoverable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveRecoveryReport {
    pub slot_name: String,
    pub status: SaveRecoveryStatus,
    pub primary_code: SaveRepairCode,
    pub selected_generation_seq: Option<u64>,
    pub selected_tick: Option<u64>,
    pub selected_schema_version: Option<u32>,
    pub selected_payload_digest_hex: Option<String>,
    pub inspected_generations: Vec<u64>,
    pub corrupted_generations: BTreeSet<u64>,
    pub quarantined_generations: BTreeSet<u64>,
    pub diagnostics: Vec<GenerationDiagnostic>,
}

impl SaveRecoveryReport {
    #[must_use]
    pub fn report_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SAVE_INTEGRITY_REPORT_DIGEST_DOMAIN);
        hasher.write_str(&self.slot_name);
        hasher.write_u32(match self.status {
            SaveRecoveryStatus::HealthyPrimary => 1,
            SaveRecoveryStatus::DegradedToBackup => 2,
            SaveRecoveryStatus::Unrecoverable => 3,
        });
        hasher.write_str(self.primary_code.as_str());
        write_opt_u64(&mut hasher, self.selected_generation_seq);
        write_opt_u64(&mut hasher, self.selected_tick);
        write_opt_u32(&mut hasher, self.selected_schema_version);
        write_opt_str(&mut hasher, self.selected_payload_digest_hex.as_deref());
        hasher.write_u64(self.inspected_generations.len() as u64);
        for &seq in &self.inspected_generations {
            hasher.write_u64(seq);
        }
        hasher.write_u64(self.corrupted_generations.len() as u64);
        for &seq in &self.corrupted_generations {
            hasher.write_u64(seq);
        }
        hasher.write_u64(self.quarantined_generations.len() as u64);
        for &seq in &self.quarantined_generations {
            hasher.write_u64(seq);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hasher.write_u64(diag.generation_seq);
            hasher.write_str(diag.code.as_str());
            hasher.write_str(&diag.detail);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn report_hash_hex(&self) -> String {
        hash_to_hex(&self.report_hash())
    }

    pub fn to_canonical_ron(&self) -> Result<String, SaveIntegrityRepairError> {
        encode_canonical_ron_lf(self)
    }

    pub fn from_ron_str(ron_text: &str) -> Result<Self, SaveIntegrityRepairError> {
        parse_ron_strict_bytes(ron_text.as_bytes(), "SaveRecoveryReport").map_err(|err| {
            SaveIntegrityRepairError::MalformedRon {
                reason: err.to_string(),
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveRecoveryOutcome {
    pub envelope: SaveGenerationEnvelope,
    pub report: SaveRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotRingState {
    next_generation_seq: u64,
    generations: BTreeMap<u64, Vec<u8>>,
    quarantined: BTreeMap<u64, QuarantinedGenerationRecord>,
}

impl SlotRingState {
    const fn new() -> Self {
        Self {
            next_generation_seq: 1,
            generations: BTreeMap::new(),
            quarantined: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveGenerationRingState {
    policy: SaveRepairPolicy,
    slots: BTreeMap<String, SlotRingState>,
    audit_history: Vec<SaveRecoveryReport>,
}

#[derive(Debug, Clone)]
pub struct SaveGenerationRing {
    state: SaveGenerationRingState,
    pie_snapshot: Option<SaveGenerationRingState>,
}

impl PartialEq for SaveGenerationRing {
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state
    }
}

impl Eq for SaveGenerationRing {}

impl SaveGenerationRing {
    pub fn new(policy: SaveRepairPolicy) -> Result<Self, SaveIntegrityRepairError> {
        policy.validate()?;
        Ok(Self {
            state: SaveGenerationRingState {
                policy,
                slots: BTreeMap::new(),
                audit_history: Vec::new(),
            },
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn policy(&self) -> SaveRepairPolicy {
        self.state.policy
    }

    pub fn write_generation(
        &mut self,
        slot_name: &str,
        schema_version: u32,
        tick: u64,
        payload: Vec<u8>,
    ) -> Result<SaveGenerationEnvelope, SaveIntegrityRepairError> {
        validate_repair_slot_name(slot_name)?;
        if let Some(required) = self.state.policy.require_schema_version
            && schema_version != required
        {
            return Err(SaveIntegrityRepairError::SchemaVersionMismatch {
                expected: required,
                actual: schema_version,
            });
        }
        let next_seq = self
            .state
            .slots
            .get(slot_name)
            .map_or(1, |slot| slot.next_generation_seq);
        let envelope = SaveGenerationEnvelope::seal(
            slot_name,
            schema_version,
            next_seq,
            tick,
            payload,
            self.state.policy.max_payload_bytes,
        )?;
        let encoded = envelope.encode_binary(self.state.policy.max_payload_bytes)?;
        let slot = self
            .state
            .slots
            .entry(String::from(slot_name))
            .or_insert_with(SlotRingState::new);
        slot.generations.insert(next_seq, encoded);
        slot.next_generation_seq = next_seq.saturating_add(1);
        while slot.generations.len() > self.state.policy.max_generations {
            let _ = slot.generations.pop_first();
        }
        Ok(envelope)
    }

    pub fn recover_slot(
        &mut self,
        slot_name: &str,
        recovery_tick: u64,
    ) -> Result<SaveRecoveryOutcome, SaveIntegrityRepairError> {
        validate_repair_slot_name(slot_name)?;
        let policy = self.state.policy;
        let slot = self.state.slots.get_mut(slot_name).ok_or_else(|| {
            SaveIntegrityRepairError::SlotNotFound {
                slot_name: String::from(slot_name),
            }
        })?;
        if slot.generations.is_empty() {
            return Err(SaveIntegrityRepairError::SlotNotFound {
                slot_name: String::from(slot_name),
            });
        }

        let mut inspected_generations = Vec::with_capacity(slot.generations.len());
        let mut corrupted_generations = BTreeSet::new();
        let mut quarantined_generations = BTreeSet::new();
        let mut diagnostics = Vec::new();
        let mut recovered: Option<SaveGenerationEnvelope> = None;

        for (&seq, raw_bytes) in slot.generations.iter().rev() {
            inspected_generations.push(seq);
            match verify_slot_generation(slot_name, seq, raw_bytes, policy) {
                Ok(envelope) => {
                    recovered = Some(envelope);
                    break;
                }
                Err(err) => {
                    let code = err.repair_code();
                    let detail = err.to_string();
                    corrupted_generations.insert(seq);
                    diagnostics.push(GenerationDiagnostic {
                        generation_seq: seq,
                        code,
                        detail: detail.clone(),
                    });
                    if policy.quarantine_corrupted && policy.max_quarantine_records > 0 {
                        let record = QuarantinedGenerationRecord {
                            slot_name: String::from(slot_name),
                            generation_seq: seq,
                            detected_at_tick: recovery_tick,
                            code,
                            raw_size_bytes: raw_bytes.len(),
                            raw_digest_hex: compute_raw_quarantine_digest_hex(raw_bytes),
                            detail,
                        };
                        slot.quarantined.insert(seq, record);
                        while slot.quarantined.len() > policy.max_quarantine_records {
                            let _ = slot.quarantined.pop_first();
                        }
                        quarantined_generations.insert(seq);
                    }
                }
            }
        }

        if let Some(envelope) = recovered {
            let (status, primary_code) = if corrupted_generations.is_empty() {
                (
                    SaveRecoveryStatus::HealthyPrimary,
                    SaveRepairCode::HealthyPrimary,
                )
            } else {
                (
                    SaveRecoveryStatus::DegradedToBackup,
                    SaveRepairCode::RecoveredFromFallbackGeneration,
                )
            };
            let report = SaveRecoveryReport {
                slot_name: String::from(slot_name),
                status,
                primary_code,
                selected_generation_seq: Some(envelope.generation_seq),
                selected_tick: Some(envelope.tick),
                selected_schema_version: Some(envelope.schema_version),
                selected_payload_digest_hex: Some(envelope.payload_digest_hex()),
                inspected_generations,
                corrupted_generations,
                quarantined_generations,
                diagnostics,
            };
            self.push_audit_report(report.clone());
            Ok(SaveRecoveryOutcome { envelope, report })
        } else {
            let inspected_count = inspected_generations.len();
            let report = SaveRecoveryReport {
                slot_name: String::from(slot_name),
                status: SaveRecoveryStatus::Unrecoverable,
                primary_code: SaveRepairCode::NoHealthyGenerationAvailable,
                selected_generation_seq: None,
                selected_tick: None,
                selected_schema_version: None,
                selected_payload_digest_hex: None,
                inspected_generations,
                corrupted_generations,
                quarantined_generations,
                diagnostics: diagnostics.clone(),
            };
            self.push_audit_report(report);
            Err(SaveIntegrityRepairError::AllGenerationsCorrupted {
                slot_name: String::from(slot_name),
                inspected_count,
                diagnostics,
            })
        }
    }

    pub fn inspect_slot_readonly(
        &self,
        slot_name: &str,
    ) -> Result<SaveRecoveryReport, SaveIntegrityRepairError> {
        validate_repair_slot_name(slot_name)?;
        let slot = self.state.slots.get(slot_name).ok_or_else(|| {
            SaveIntegrityRepairError::SlotNotFound {
                slot_name: String::from(slot_name),
            }
        })?;
        if slot.generations.is_empty() {
            return Err(SaveIntegrityRepairError::SlotNotFound {
                slot_name: String::from(slot_name),
            });
        }

        let mut inspected_generations = Vec::with_capacity(slot.generations.len());
        let mut corrupted_generations = BTreeSet::new();
        let mut diagnostics = Vec::new();
        let mut selected: Option<SaveGenerationEnvelope> = None;

        for (&seq, raw_bytes) in slot.generations.iter().rev() {
            inspected_generations.push(seq);
            match verify_slot_generation(slot_name, seq, raw_bytes, self.state.policy) {
                Ok(envelope) => {
                    selected = Some(envelope);
                    break;
                }
                Err(err) => {
                    corrupted_generations.insert(seq);
                    diagnostics.push(GenerationDiagnostic {
                        generation_seq: seq,
                        code: err.repair_code(),
                        detail: err.to_string(),
                    });
                }
            }
        }

        let quarantined_generations = slot.quarantined.keys().copied().collect();
        if let Some(envelope) = selected {
            let (status, primary_code) = if corrupted_generations.is_empty() {
                (
                    SaveRecoveryStatus::HealthyPrimary,
                    SaveRepairCode::HealthyPrimary,
                )
            } else {
                (
                    SaveRecoveryStatus::DegradedToBackup,
                    SaveRepairCode::RecoveredFromFallbackGeneration,
                )
            };
            Ok(SaveRecoveryReport {
                slot_name: String::from(slot_name),
                status,
                primary_code,
                selected_generation_seq: Some(envelope.generation_seq),
                selected_tick: Some(envelope.tick),
                selected_schema_version: Some(envelope.schema_version),
                selected_payload_digest_hex: Some(envelope.payload_digest_hex()),
                inspected_generations,
                corrupted_generations,
                quarantined_generations,
                diagnostics,
            })
        } else {
            Ok(SaveRecoveryReport {
                slot_name: String::from(slot_name),
                status: SaveRecoveryStatus::Unrecoverable,
                primary_code: SaveRepairCode::NoHealthyGenerationAvailable,
                selected_generation_seq: None,
                selected_tick: None,
                selected_schema_version: None,
                selected_payload_digest_hex: None,
                inspected_generations,
                corrupted_generations,
                quarantined_generations,
                diagnostics,
            })
        }
    }

    #[must_use]
    pub fn raw_generation_bytes(&self, slot_name: &str, generation_seq: u64) -> Option<&[u8]> {
        self.state
            .slots
            .get(slot_name)
            .and_then(|slot| slot.generations.get(&generation_seq))
            .map(Vec::as_slice)
    }

    pub fn replace_raw_generation_bytes(
        &mut self,
        slot_name: &str,
        generation_seq: u64,
        raw_bytes: Vec<u8>,
    ) -> Result<(), SaveIntegrityRepairError> {
        let slot = self.state.slots.get_mut(slot_name).ok_or_else(|| {
            SaveIntegrityRepairError::SlotNotFound {
                slot_name: String::from(slot_name),
            }
        })?;
        let entry = slot.generations.get_mut(&generation_seq).ok_or_else(|| {
            SaveIntegrityRepairError::GenerationNotFound {
                slot_name: String::from(slot_name),
                generation_seq,
            }
        })?;
        *entry = raw_bytes;
        Ok(())
    }

    pub fn flip_generation_bit(
        &mut self,
        slot_name: &str,
        generation_seq: u64,
        byte_offset: usize,
        bit_index: u8,
    ) -> Result<(), SaveIntegrityRepairError> {
        if bit_index >= 8 {
            let length = self
                .raw_generation_bytes(slot_name, generation_seq)
                .map_or(0, <[u8]>::len);
            return Err(SaveIntegrityRepairError::BitOffsetOutOfBounds {
                byte_offset,
                bit_index,
                length,
            });
        }
        let slot = self.state.slots.get_mut(slot_name).ok_or_else(|| {
            SaveIntegrityRepairError::SlotNotFound {
                slot_name: String::from(slot_name),
            }
        })?;
        let raw = slot.generations.get_mut(&generation_seq).ok_or_else(|| {
            SaveIntegrityRepairError::GenerationNotFound {
                slot_name: String::from(slot_name),
                generation_seq,
            }
        })?;
        let Some(target) = raw.get_mut(byte_offset) else {
            return Err(SaveIntegrityRepairError::BitOffsetOutOfBounds {
                byte_offset,
                bit_index,
                length: raw.len(),
            });
        };
        *target ^= 1_u8 << bit_index;
        Ok(())
    }

    pub fn truncate_generation(
        &mut self,
        slot_name: &str,
        generation_seq: u64,
        new_len: usize,
    ) -> Result<(), SaveIntegrityRepairError> {
        let slot = self.state.slots.get_mut(slot_name).ok_or_else(|| {
            SaveIntegrityRepairError::SlotNotFound {
                slot_name: String::from(slot_name),
            }
        })?;
        let raw = slot.generations.get_mut(&generation_seq).ok_or_else(|| {
            SaveIntegrityRepairError::GenerationNotFound {
                slot_name: String::from(slot_name),
                generation_seq,
            }
        })?;
        raw.truncate(new_len);
        Ok(())
    }

    #[must_use]
    pub fn slot_names(&self) -> BTreeSet<String> {
        self.state.slots.keys().cloned().collect()
    }

    #[must_use]
    pub fn generation_seqs(&self, slot_name: &str) -> Vec<u64> {
        self.state
            .slots
            .get(slot_name)
            .map_or_else(Vec::new, |slot| slot.generations.keys().copied().collect())
    }

    #[must_use]
    pub fn quarantined_records(&self, slot_name: &str) -> Vec<QuarantinedGenerationRecord> {
        self.state
            .slots
            .get(slot_name)
            .map_or_else(Vec::new, |slot| {
                slot.quarantined.values().cloned().collect()
            })
    }

    #[must_use]
    pub fn total_quarantined_count(&self) -> usize {
        self.state
            .slots
            .values()
            .map(|slot| slot.quarantined.len())
            .sum()
    }

    #[must_use]
    pub fn audit_history(&self) -> &[SaveRecoveryReport] {
        &self.state.audit_history
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SAVE_INTEGRITY_RING_STATE_DOMAIN);
        hasher.write_u64(self.state.policy.max_generations as u64);
        hasher.write_u64(self.state.policy.max_payload_bytes as u64);
        hasher.write_bool(self.state.policy.quarantine_corrupted);
        hasher.write_u64(self.state.policy.max_quarantine_records as u64);
        hasher.write_u64(self.state.policy.max_audit_history as u64);
        write_opt_u32(&mut hasher, self.state.policy.require_schema_version);

        hasher.write_u64(self.state.slots.len() as u64);
        for (slot_name, slot) in &self.state.slots {
            hasher.write_str(slot_name);
            hasher.write_u64(slot.next_generation_seq);
            hasher.write_u64(slot.generations.len() as u64);
            for (&seq, raw) in &slot.generations {
                hasher.write_u64(seq);
                hasher.write_u64(raw.len() as u64);
                hasher.write_bytes(raw);
            }
            hasher.write_u64(slot.quarantined.len() as u64);
            for (&seq, record) in &slot.quarantined {
                hasher.write_u64(seq);
                hasher.write_str(&record.slot_name);
                hasher.write_u64(record.detected_at_tick);
                hasher.write_str(record.code.as_str());
                hasher.write_u64(record.raw_size_bytes as u64);
                hasher.write_str(&record.raw_digest_hex);
                hasher.write_str(&record.detail);
            }
        }

        hasher.write_u64(self.state.audit_history.len() as u64);
        for report in &self.state.audit_history {
            hasher.write_bytes(&report.report_hash());
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn to_canonical_ron(&self) -> Result<String, SaveIntegrityRepairError> {
        encode_canonical_ron_lf(&self.state)
    }

    pub fn from_ron_str(ron_text: &str) -> Result<Self, SaveIntegrityRepairError> {
        let state: SaveGenerationRingState =
            parse_ron_strict_bytes(ron_text.as_bytes(), "SaveGenerationRing").map_err(|err| {
                SaveIntegrityRepairError::MalformedRon {
                    reason: err.to_string(),
                }
            })?;
        state.policy.validate()?;
        for slot_name in state.slots.keys() {
            validate_repair_slot_name(slot_name)?;
        }
        Ok(Self {
            state,
            pie_snapshot: None,
        })
    }

    fn push_audit_report(&mut self, report: SaveRecoveryReport) {
        if self.state.policy.max_audit_history == 0 {
            return;
        }
        self.state.audit_history.push(report);
        if self.state.audit_history.len() > self.state.policy.max_audit_history {
            let overflow = self.state.audit_history.len() - self.state.policy.max_audit_history;
            self.state.audit_history.drain(0..overflow);
        }
    }
}

impl PieParticipant for SaveGenerationRing {
    fn participant_name(&self) -> &'static str {
        "SaveGenerationRing"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.state.slots.clear();
        self.state.audit_history.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn verify_slot_generation(
    expected_slot_name: &str,
    expected_seq: u64,
    raw_bytes: &[u8],
    policy: SaveRepairPolicy,
) -> Result<SaveGenerationEnvelope, SaveIntegrityRepairError> {
    let envelope = SaveGenerationEnvelope::decode_binary(raw_bytes, policy.max_payload_bytes)?;
    if envelope.slot_name != expected_slot_name {
        return Err(SaveIntegrityRepairError::SlotNameMismatch {
            expected: String::from(expected_slot_name),
            actual: envelope.slot_name,
        });
    }
    if envelope.generation_seq != expected_seq {
        return Err(SaveIntegrityRepairError::GenerationSeqMismatch {
            expected: expected_seq,
            actual: envelope.generation_seq,
        });
    }
    if let Some(required_schema) = policy.require_schema_version
        && envelope.schema_version != required_schema
    {
        return Err(SaveIntegrityRepairError::SchemaVersionMismatch {
            expected: required_schema,
            actual: envelope.schema_version,
        });
    }
    Ok(envelope)
}

fn compute_raw_quarantine_digest_hex(raw_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(SAVE_INTEGRITY_RAW_QUARANTINE_DOMAIN);
    hasher.write_u64(raw_bytes.len() as u64);
    hasher.write_bytes(raw_bytes);
    hasher.finalize_hex()
}

fn encode_canonical_ron_lf<T: Serialize>(value: &T) -> Result<String, SaveIntegrityRepairError> {
    let raw = ron::ser::to_string_pretty(value, canonical_pretty_config()).map_err(|err| {
        SaveIntegrityRepairError::RonEncodeFailed {
            reason: err.to_string(),
        }
    })?;
    let normalized = raw.replace("\r\n", CANONICAL_RON_NEWLINE);
    if normalized.ends_with(CANONICAL_RON_NEWLINE) {
        Ok(normalized)
    } else {
        Ok(format!("{normalized}{CANONICAL_RON_NEWLINE}"))
    }
}

fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => {
            hasher.write_bool(false);
        }
    }
}

fn write_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u32(v);
        }
        None => {
            hasher.write_bool(false);
        }
    }
}

fn write_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_str(v);
        }
        None => {
            hasher.write_bool(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::PieParticipant;

    use super::{
        SAVE_GENERATION_FIXED_HEADER_LEN, SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES,
        SaveGenerationEnvelope, SaveGenerationRing, SaveIntegrityRepairError, SaveRecoveryStatus,
        SaveRepairCode, SaveRepairPolicy,
    };

    #[test]
    fn envelope_binary_and_canonical_ron_roundtrip() {
        let Ok(env) = SaveGenerationEnvelope::seal(
            "slot_alpha",
            2,
            1,
            120,
            b"world_state_bytes".to_vec(),
            SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES,
        ) else {
            panic!("seal must succeed");
        };
        let Ok(encoded) = env.encode_binary(SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES) else {
            panic!("encode_binary must succeed");
        };
        let Ok(decoded) = SaveGenerationEnvelope::decode_binary(
            &encoded,
            SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES,
        ) else {
            panic!("decode_binary must succeed");
        };
        assert_eq!(env, decoded);

        let Ok(ron_text) = env.to_canonical_ron() else {
            panic!("to_canonical_ron must succeed");
        };
        assert!(!ron_text.contains('\r'));
        assert!(ron_text.ends_with('\n'));
        let Ok(from_ron) = SaveGenerationEnvelope::from_ron_str(
            &ron_text,
            SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES,
        ) else {
            panic!("from_ron_str must succeed");
        };
        assert_eq!(env, from_ron);
    }

    #[test]
    fn single_bit_flip_in_header_and_payload_detected() {
        let policy = SaveRepairPolicy::new(3, 4096);
        let Ok(mut ring) = SaveGenerationRing::new(policy) else {
            panic!("ring init must succeed");
        };
        assert!(
            ring.write_generation("hero", 1, 10, b"gen1".to_vec())
                .is_ok()
        );
        assert!(
            ring.write_generation("hero", 1, 20, b"gen2".to_vec())
                .is_ok()
        );
        assert!(
            ring.write_generation("hero", 1, 30, b"gen3".to_vec())
                .is_ok()
        );

        let Some(raw_gen3_len) = ring.raw_generation_bytes("hero", 3).map(<[u8]>::len) else {
            panic!("gen3 must exist");
        };
        assert!(
            ring.flip_generation_bit("hero", 3, raw_gen3_len - 1, 0)
                .is_ok()
        );
        assert!(ring.flip_generation_bit("hero", 2, 24, 3).is_ok());

        let Ok(outcome) = ring.recover_slot("hero", 40) else {
            panic!("fallback to gen1 must succeed");
        };
        assert_eq!(outcome.envelope.generation_seq, 1);
        assert_eq!(outcome.report.status, SaveRecoveryStatus::DegradedToBackup);
        assert_eq!(
            outcome.report.primary_code,
            SaveRepairCode::RecoveredFromFallbackGeneration
        );
        assert_eq!(outcome.report.diagnostics.len(), 2);
        assert_eq!(
            outcome.report.diagnostics[0].code,
            SaveRepairCode::PayloadDigestMismatch
        );
        assert_eq!(
            outcome.report.diagnostics[1].code,
            SaveRepairCode::HeaderDigestMismatch
        );
    }

    #[test]
    fn boundary_errors_return_structured_err_without_panic() {
        let err_magic = SaveGenerationEnvelope::decode_binary(
            &[b'B'; SAVE_GENERATION_FIXED_HEADER_LEN],
            SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES,
        );
        assert!(matches!(
            err_magic,
            Err(SaveIntegrityRepairError::InvalidMagic { .. })
        ));

        let err_trunc = SaveGenerationEnvelope::decode_binary(
            b"UGEN",
            SAVE_INTEGRITY_DEFAULT_MAX_PAYLOAD_BYTES,
        );
        assert!(matches!(
            err_trunc,
            Err(SaveIntegrityRepairError::TruncatedHeader { .. })
        ));

        let err_oversize = SaveGenerationEnvelope::seal("slot_a", 1, 1, 1, vec![0_u8; 64], 32);
        assert!(matches!(
            err_oversize,
            Err(SaveIntegrityRepairError::PayloadTooLarge {
                actual: 64,
                max_allowed: 32
            })
        ));

        let err_ron = SaveGenerationRing::from_ron_str("((invalid ron");
        assert!(matches!(
            err_ron,
            Err(SaveIntegrityRepairError::MalformedRon { .. })
        ));
    }

    #[test]
    fn pie_participant_roundtrip_leaves_zero_residue() {
        let policy = SaveRepairPolicy::new(3, 4096);
        let Ok(mut ring) = SaveGenerationRing::new(policy) else {
            panic!("ring init must succeed");
        };
        assert!(
            ring.write_generation("campaign", 1, 100, b"editor_save".to_vec())
                .is_ok()
        );
        let baseline_hash = PieParticipant::state_hash(&ring);

        ring.capture_pie_snapshot();
        assert!(
            ring.write_generation("pie_temp", 1, 101, b"temp_a".to_vec())
                .is_ok()
        );
        assert!(
            ring.write_generation("pie_temp", 1, 102, b"temp_b".to_vec())
                .is_ok()
        );
        assert!(ring.truncate_generation("pie_temp", 2, 12).is_ok());
        assert!(ring.recover_slot("pie_temp", 103).is_ok());
        assert_ne!(PieParticipant::state_hash(&ring), baseline_hash);
        assert_eq!(ring.total_quarantined_count(), 1);
        assert_eq!(ring.audit_history().len(), 1);

        ring.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&ring), baseline_hash);
        assert_eq!(ring.total_quarantined_count(), 0);
        assert!(ring.audit_history().is_empty());
        assert!(!ring.slot_names().contains("pie_temp"));
    }
}
