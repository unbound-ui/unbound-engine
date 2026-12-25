//! 持久化子系统统一错误类型定义。

use std::fmt;
use std::path::PathBuf;

use crate::config::ValidationError;
use crate::envelope::ChecksumKind;

/// 持久化子系统统一结果类型别名。
pub type PersistResult<T> = Result<T, PersistError>;

/// 持久化子系统错误枚举，覆盖配置表加载校验、二进制信封解析、版本迁移与原子落盘全链路。
#[derive(Debug)]
pub enum PersistError {
    /// RON 配置或 Dev 存档反序列化失败（含未知字段被 `deny_unknown_fields` 拦截）。
    RonDecode {
        /// 触发反序列化的上下文标识。
        context: String,
        /// 底层 RON 语法或字段错误。
        source: Box<ron::error::SpannedError>,
    },
    /// RON 序列化失败。
    RonEncode(String),
    /// TOML 用户偏好反序列化失败。
    TomlDecode(String),
    /// TOML 用户偏好序列化失败。
    TomlEncode(String),
    /// Ship 模式 MessagePack（named）反序列化失败。
    MsgPackDecode(String),
    /// Ship 模式 MessagePack（named）序列化失败。
    MsgPackEncode(String),
    /// 配置表二阶段语义校验失败，一次性汇总全部外键悬空与数值越界错误。
    ValidationFailed(Vec<ValidationError>),
    /// 稠密表条目数超过 `u32::MAX` 上限。
    TableCapacityExceeded {
        /// 当前表条目数量。
        len: usize,
    },
    /// 二进制信封长度不足，无法容纳固定头、预览元数据、载荷或校验和。
    TruncatedEnvelope {
        /// 期望的最小字节长度。
        expected: usize,
        /// 实际输入的字节长度。
        actual: usize,
    },
    /// 二进制信封魔数不是预期的 `UBND`。
    InvalidMagic {
        /// 实际读取到的前 4 字节魔数。
        found: [u8; 4],
    },
    /// 信封协议版本不受支持。
    UnsupportedEnvelopeVersion {
        /// 存档中的信封版本号。
        found: u16,
        /// 当前引擎支持的信封版本号。
        expected: u16,
    },
    /// 信封载荷编码标志无效。
    InvalidEncodingFlag(u8),
    /// 信封压缩标志不受支持。
    InvalidCompressionFlag(u8),
    /// 信封校验和算法标志无效。
    InvalidChecksumKind(u8),
    /// 信封保留位非零。
    NonZeroReservedByte(u8),
    /// 预览元数据编码长度超过 `u16::MAX` 上限。
    PreviewTooLarge {
        /// 实际编码字节数。
        len: usize,
    },
    /// 预览元数据解码失败。
    PreviewDecodeFailed(String),
    /// 载荷长度声明与实际字节长度不一致。
    PayloadLengthMismatch {
        /// 信封头中声明的载荷字节数。
        declared: u64,
        /// 实际可用载荷字节数。
        actual: usize,
    },
    /// Declared envelope payload length exceeds the configured safety limit.
    PayloadTooLarge {
        /// Payload byte count declared in the envelope header.
        declared: u64,
        /// Maximum permitted payload byte count.
        max_allowed: usize,
    },
    /// Payload or preview container nesting exceeds the configured safety depth.
    NestingDepthExceeded {
        /// Observed nesting depth.
        depth: usize,
        /// Maximum permitted nesting depth.
        max_depth: usize,
    },
    /// Structural validation failed on a malformed payload before deserialization.
    MalformedPayload(String),
    /// 信封校验和（CRC32 或 BLAKE3）校验不通过，说明数据已损坏或被篡改。
    ChecksumMismatch {
        /// 使用的校验和算法。
        kind: ChecksumKind,
        /// 信封尾部记录的十六进制期望摘要。
        expected: String,
        /// 重新计算得到的十六进制实际摘要。
        actual: String,
    },
    /// 存档 Schema 版本高于当前运行版本，拒绝降级加载。
    VersionTooNew {
        /// 存档中记录的 Schema 版本。
        found: u32,
        /// 当前程序支持的最新 Schema 版本。
        current: u32,
    },
    /// 缺少从旧版本到下一版本的连续迁移钩子。
    MissingMigration {
        /// 源版本号。
        from: u32,
        /// 目标版本号。
        to: u32,
    },
    /// Duplicate migration step registered for the same source schema version.
    DuplicateMigration {
        /// Source schema version registered more than once.
        from: u32,
    },
    /// Cycle detected while validating or executing a schema migration chain.
    MigrationCycle {
        /// Schema version where the cycle was detected.
        version: u32,
    },
    /// Migration edge attempts to downgrade from a higher version to a lower version.
    MigrationDowngrade {
        /// Source schema version.
        from: u32,
        /// Lower target schema version.
        to: u32,
    },
    /// Input byte stream is not valid UTF-8.
    InvalidUtf8 {
        /// Context identifying the input being parsed.
        context: String,
        /// Byte offset up to which the input was valid UTF-8.
        valid_up_to: usize,
        /// Underlying UTF-8 validation error message.
        message: String,
    },
    /// Non-finite floating-point literal (`NaN` / `inf` / `-inf`) encountered in RON input or output.
    NonFiniteFloat {
        /// Context identifying the RON document or payload.
        context: String,
        /// Nearest enclosing field name if determinable.
        field: Option<String>,
        /// Raw non-finite literal token encountered.
        literal: String,
        /// 1-based line number of the offending token.
        line: usize,
        /// 1-based column number of the offending token.
        col: usize,
    },
    /// Canonical RON round-trip stability check detected byte or digest divergence.
    NonCanonicalOutput {
        /// Context identifying the document under verification.
        context: String,
        /// BLAKE3 hex digest from the first canonical encode.
        first_digest: String,
        /// BLAKE3 hex digest from the second canonical encode.
        second_digest: String,
    },
    /// 版本迁移钩子执行失败。
    MigrationFailed {
        /// 源版本号。
        from: u32,
        /// 目标版本号。
        to: u32,
        /// 迁移失败原因说明。
        message: String,
    },
    /// Deterministic incremental snapshot diff could not be applied to base state.
    SnapshotDiffConflict {
        /// Conflicting snapshot key.
        key: String,
        /// Reason the diff entry could not be applied.
        reason: String,
    },
    /// 存档槽位名称不合法（防止路径穿越与非法字符）。
    InvalidSlotName(String),
    /// 自动存档轮转环配额不合法（上限必须至少为 1）。
    InvalidAutosaveQuota {
        /// 调用方传入的非法最大自动存档槽位数。
        max_slots: usize,
    },
    /// 无法通过平台目录规范解析用户数据目录。
    AppDirUnavailable,
    /// 主存档与 `.bak` 滚动备份均无法通过完整性校验或解码。
    BackupFallbackFailed {
        /// 主存档失败原因。
        primary: Box<PersistError>,
        /// `.bak` 备份失败原因。
        backup: Box<PersistError>,
    },
    /// 文件系统 I/O 操作失败。
    Io {
        /// 失败的操作名称。
        operation: &'static str,
        /// 涉及的文件或目录路径。
        path: PathBuf,
        /// 底层操作系统 I/O 错误。
        source: std::io::Error,
    },
}

impl PersistError {
    /// 构造带上下文路径的 I/O 错误。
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
