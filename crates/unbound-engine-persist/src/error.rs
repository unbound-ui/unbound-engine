use std::fmt;
use std::path::PathBuf;

use crate::config::ValidationError;
use crate::envelope::ChecksumKind;
use crate::mod_fingerprint::ModCompatibilityReport;

pub type PersistResult<T> = Result<T, PersistError>;

#[derive(Debug)]
pub enum PersistError {
    RonDecode {
        context: String,
        source: Box<ron::error::SpannedError>,
    },
    RonEncode(String),
    TomlDecode(String),
    TomlEncode(String),
    MsgPackDecode(String),
    MsgPackEncode(String),
    ValidationFailed(Vec<ValidationError>),
    TableCapacityExceeded {
        len: usize,
    },
    TruncatedEnvelope {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        found: [u8; 4],
    },
    UnsupportedEnvelopeVersion {
        found: u16,
        expected: u16,
    },
    InvalidEncodingFlag(u8),
    InvalidCompressionFlag(u8),
    InvalidChecksumKind(u8),
    NonZeroReservedByte(u8),
    PreviewTooLarge {
        len: usize,
    },
    PreviewDecodeFailed(String),
    PayloadLengthMismatch {
        declared: u64,
        actual: usize,
    },
    PayloadTooLarge {
        declared: u64,
        max_allowed: usize,
    },
    NestingDepthExceeded {
        depth: usize,
        max_depth: usize,
    },
    MalformedPayload(String),
    ChecksumMismatch {
        kind: ChecksumKind,
        expected: String,
        actual: String,
    },
    VersionTooNew {
        found: u32,
        current: u32,
    },
    MissingMigration {
        from: u32,
        to: u32,
    },
    DuplicateMigration {
        from: u32,
    },
    MigrationCycle {
        version: u32,
    },
    MigrationDowngrade {
        from: u32,
        to: u32,
    },
    InvalidUtf8 {
        context: String,
        valid_up_to: usize,
        message: String,
    },
    NonFiniteFloat {
        context: String,
        field: Option<String>,
        literal: String,
        line: usize,
        col: usize,
    },
    NonCanonicalOutput {
        context: String,
        first_digest: String,
        second_digest: String,
    },
    MigrationFailed {
        from: u32,
        to: u32,
        message: String,
    },
    SnapshotDiffConflict {
        key: String,
        reason: String,
    },
    InvalidSlotName(String),
    InvalidAutosaveQuota {
        max_slots: usize,
    },
    AppDirUnavailable,
    BackupFallbackFailed {
        primary: Box<PersistError>,
        backup: Box<PersistError>,
    },
    DirectoryLockBusy {
        path: PathBuf,
        attempts: usize,
    },
    IndexCorrupted {
        path: PathBuf,
        reason: String,
    },
    IndexDigestMismatch {
        expected: String,
        actual: String,
    },
    UnsupportedIndexVersion {
        found: u32,
        expected: u32,
    },
    ModStackIncompatible {
        report: Box<ModCompatibilityReport>,
    },
    Io {
        operation: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
}

impl PersistError {
    #[must_use]
    pub fn io(operation: &'static str, path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            source,
        }
    }
}

impl fmt::Display for PersistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RonDecode { context, source } => {
                write!(f, "failed to decode RON ({context}): {source}")
            }
            Self::RonEncode(msg) => write!(f, "failed to encode RON: {msg}"),
            Self::TomlDecode(msg) => write!(f, "failed to decode TOML preferences: {msg}"),
            Self::TomlEncode(msg) => write!(f, "failed to encode TOML preferences: {msg}"),
            Self::MsgPackDecode(msg) => write!(f, "failed to decode MessagePack payload: {msg}"),
            Self::MsgPackEncode(msg) => write!(f, "failed to encode MessagePack payload: {msg}"),
            Self::ValidationFailed(errors) => {
                write!(f, "config validation failed with {} error(s)", errors.len())
            }
            Self::TableCapacityExceeded { len } => {
                write!(f, "dense table capacity exceeded u32::MAX: {len}")
            }
            Self::TruncatedEnvelope { expected, actual } => {
                write!(
                    f,
                    "truncated save envelope: expected at least {expected} bytes, got {actual}"
                )
            }
            Self::InvalidMagic { found } => {
                write!(f, "invalid envelope magic bytes: {found:?}")
            }
            Self::UnsupportedEnvelopeVersion { found, expected } => {
                write!(
                    f,
                    "unsupported envelope version: found {found}, expected {expected}"
                )
            }
            Self::InvalidEncodingFlag(flag) => {
                write!(f, "invalid payload encoding flag: {flag}")
            }
            Self::InvalidCompressionFlag(flag) => {
                write!(f, "unsupported compression flag: {flag}")
            }
            Self::InvalidChecksumKind(flag) => {
                write!(f, "invalid checksum kind flag: {flag}")
            }
            Self::NonZeroReservedByte(byte) => {
                write!(f, "non-zero reserved header byte: {byte}")
            }
            Self::PreviewTooLarge { len } => {
                write!(f, "encoded slot preview exceeds u16::MAX bytes: {len}")
            }
            Self::PreviewDecodeFailed(msg) => {
                write!(f, "failed to decode slot preview metadata: {msg}")
            }
            Self::PayloadLengthMismatch { declared, actual } => {
                write!(
                    f,
                    "payload length mismatch: header declared {declared} bytes, actual {actual}"
                )
            }
            Self::PayloadTooLarge {
                declared,
                max_allowed,
            } => {
                write!(
                    f,
                    "declared payload length {declared} bytes exceeds maximum allowed {max_allowed} bytes"
                )
            }
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(
                    f,
                    "payload nesting depth {depth} exceeds maximum allowed depth {max_depth}"
                )
            }
            Self::MalformedPayload(msg) => write!(f, "malformed save payload: {msg}"),
            Self::ChecksumMismatch {
                kind,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "{kind:?} checksum mismatch: expected {expected}, computed {actual}"
                )
            }
            Self::VersionTooNew { found, current } => {
                write!(
                    f,
                    "save schema version {found} is newer than supported version {current}"
                )
            }
            Self::MissingMigration { from, to } => {
                write!(f, "missing save migration step from v{from} to v{to}")
            }
            Self::DuplicateMigration { from } => {
                write!(f, "duplicate save migration registration from v{from}")
            }
            Self::MigrationCycle { version } => {
                write!(f, "migration cycle detected at schema version v{version}")
            }
            Self::MigrationDowngrade { from, to } => {
                write!(
                    f,
                    "save migration edge from v{from} to v{to} is a version downgrade"
                )
            }
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => {
                write!(
                    f,
                    "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
                )
            }
            Self::NonFiniteFloat {
                context,
                field,
                literal,
                line,
                col,
            } => {
                if let Some(field_name) = field {
                    write!(
                        f,
                        "non-finite float literal '{literal}' in {context} (field '{field_name}' at {line}:{col})"
                    )
                } else {
                    write!(
                        f,
                        "non-finite float literal '{literal}' in {context} (at {line}:{col})"
                    )
                }
            }
            Self::NonCanonicalOutput {
                context,
                first_digest,
                second_digest,
            } => {
                write!(
                    f,
                    "canonical RON round-trip divergence in {context}: first={first_digest}, second={second_digest}"
                )
            }
            Self::MigrationFailed { from, to, message } => {
                write!(f, "save migration from v{from} to v{to} failed: {message}")
            }
            Self::SnapshotDiffConflict { key, reason } => {
                write!(f, "snapshot diff conflict at key {key}: {reason}")
            }
            Self::InvalidSlotName(name) => {
                write!(f, "invalid save slot name: {name:?}")
            }
            Self::InvalidAutosaveQuota { max_slots } => {
                write!(
                    f,
                    "invalid autosave ring quota: {max_slots} (must be at least 1)"
                )
            }
            Self::AppDirUnavailable => {
                write!(
                    f,
                    "unable to resolve platform application storage directory"
                )
            }
            Self::BackupFallbackFailed { primary, backup } => {
                write!(
                    f,
                    "both primary save ({primary}) and backup ({backup}) failed to load"
                )
            }
            Self::DirectoryLockBusy { path, attempts } => {
                write!(
                    f,
                    "save directory write lock busy at {} after {attempts} attempt(s)",
                    path.display()
                )
            }
            Self::IndexCorrupted { path, reason } => {
                write!(
                    f,
                    "save slot index corrupted at {}: {reason}",
                    path.display()
                )
            }
            Self::IndexDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "save slot index BLAKE3 digest mismatch: expected {expected}, computed {actual}"
                )
            }
            Self::UnsupportedIndexVersion { found, expected } => {
                write!(
                    f,
                    "unsupported save slot index schema version: found {found}, expected {expected}"
                )
            }
            Self::ModStackIncompatible { report } => write!(f, "{report}"),
            Self::Io {
                operation,
                path,
                source,
            } => {
                write!(f, "io {operation} failed at {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for PersistError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RonDecode { source, .. } => Some(source.as_ref()),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
