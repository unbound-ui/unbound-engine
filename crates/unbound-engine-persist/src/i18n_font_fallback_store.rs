//! 多语言字体回退链与字形覆盖策略原子存储引擎（Spec #297）。
//!
//! 本模块为不同区域语言（CJK / Latin / RTL / Emoji / Cyrillic / Devanagari / Symbol 变体）的
//! 字体回退链、字形覆盖率基线快照、回退策略版本历史与两版差异比对提供确定性、零墙钟、抗崩溃的
//! 原子持久化能力：
//! - 严格字体回退策略快照模式（[`I18nFontFallbackPolicySnapshot`]、[`I18nLocaleFontPolicy`]、
//!   [`I18nFontFallbackEntry`]、[`I18nGlyphCoverageDiagnostic`]），强制 `#[serde(deny_unknown_fields)]`、
//!   显式 `schema_version` 与单调逻辑序号 `snapshot_seq`（零墙钟）、BCP-47 语言标签校验、
//!   虚拟字体资产路径安全校验、纯整数基点覆盖率（`0..=10_000 bps`，零浮点）、域隔离 BLAKE3 策略摘要
//!   （`policy_blake3_hex`）与整档完整性摘要（`content_blake3_hex`）双重防篡改校验；
//! - 原子保存与有界历史版本环（[`I18nFontFallbackStore`]），采用临时文件写入 + `sync_all` + `.bak` 备份 +
//!   原子重命名替换 + 回读校验机制，支持故障注入回滚与超限历史按最旧逻辑序号确定性裁剪；
//! - 支持按逻辑序号回滚至历史版本（[`I18nFontFallbackStore::rollback_to_sequence`]）与任意两版快照的
//!   区域字体回退链增删改及字形覆盖率净变化对比（[`diff_i18n_font_fallback_snapshots`]）；
//! - 损坏/篡改自动隔离与安全降级恢复（[`I18nFontFallbackStore::recover`]、
//!   [`I18nFontFallbackStore::load_active_safe`]），发现损坏、篡改或不支持的 schema 版本时按确定性哈希
//!   隔离至 `quarantine/`，并按 `.bak` -> 最新有效历史 -> 安全空状态降级自愈；
//! - 规范 LF 结尾 RON / JSON 往返编解码与 `*_into(&mut String)` 复用缓冲逐字节一致导出接口。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::PersistError;
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 多语言字体回退策略快照当前支持的模式版本号。
pub const I18N_FONT_FALLBACK_SCHEMA_VERSION: u32 = 1;

/// 默认多语言字体回退策略存储子目录名。
pub const I18N_FONT_FALLBACK_STORE_DIR_NAME: &str = "i18n_font_fallback_policies";

/// 当前生效的多语言字体回退策略快照文件名。
pub const I18N_FONT_FALLBACK_ACTIVE_FILE_NAME: &str = "active_font_fallback_policy.ron";

/// 有界历史快照子目录名。
pub const I18N_FONT_FALLBACK_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const I18N_FONT_FALLBACK_FILE_EXTENSION: &str = ".font_fallback.ron";

/// 原子替换备份文件后缀。
pub const I18N_FONT_FALLBACK_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const I18N_FONT_FALLBACK_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const I18N_FONT_FALLBACK_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 字体回退策略主体内容 BLAKE3 域隔离前缀（与序号/标签/扩展元数据无关）。
pub const I18N_FONT_FALLBACK_POLICY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-font-fallback-policy:v1\0";

/// 快照文档整体完整性 BLAKE3 域隔离前缀。
pub const I18N_FONT_FALLBACK_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-font-fallback-snapshot:v1\0";

/// 两版字体回退策略差异报告 BLAKE3 域隔离前缀。
pub const I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-font-fallback-diff:v1\0";

/// 单个快照允许的最大区域语言策略数。
pub const I18N_FONT_FALLBACK_MAX_LOCALES: usize = 256;

/// 单条区域语言字体回退链允许的最大字体条目数。
pub const I18N_FONT_FALLBACK_MAX_CHAIN_LEN: usize = 32;

/// 单个快照允许的最大字形覆盖率诊断记录数。
pub const I18N_FONT_FALLBACK_MAX_DIAGNOSTICS: usize = 4096;

/// 默认有界历史版本保留上限。
pub const I18N_FONT_FALLBACK_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const I18N_FONT_FALLBACK_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 纯整数覆盖率基点满值（100.00% = 10_000 bps）。
pub const I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE: u32 = 10_000;

/// 字体字重等级合法下限（Thin = 100）。
pub const I18N_FONT_FALLBACK_MIN_WEIGHT_CLASS: u16 = 100;

/// 字体字重等级合法上限（Black = 900）。
pub const I18N_FONT_FALLBACK_MAX_WEIGHT_CLASS: u16 = 900;

/// 字体缩放校准基点合法下限（50.00% = 5_000 bps）。
pub const I18N_FONT_FALLBACK_MIN_SIZE_ADJUST_BPS: u32 = 5_000;

/// 字体缩放校准基点合法上限（200.00% = 20_000 bps）。
pub const I18N_FONT_FALLBACK_MAX_SIZE_ADJUST_BPS: u32 = 20_000;

const MAX_FONT_FAMILY_LEN: usize = 128;
const MAX_VIRTUAL_PATH_LEN: usize = 512;
const MAX_SAMPLE_MISSING_CODEPOINTS: usize = 64;
const MAX_RESOLVED_BY_FONTS: usize = 32;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 保留虚拟路径命名空间前缀（禁止普通字体资产占用）。
const RESERVED_VIRTUAL_PATH_PREFIXES: &[&str] = &["engine/internal/", "crash-bundle/", "meta/"];

/// 多语言字体回退策略存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackStoreError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型标识。
        kind: &'static str,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 逻辑快照序号非法（必须 >= 1）。
    InvalidSequence {
        /// 非法序号值。
        sequence: u64,
    },
    /// 新保存的逻辑快照序号未严格递增。
    NonMonotonicSequence {
        /// 当前磁盘上的逻辑序号。
        current: u64,
        /// 提议保存的新逻辑序号。
        proposed: u64,
    },
    /// 语言标签不符合 BCP-47 规范或未规范化。
    InvalidLocale {
        /// 字段名称。
        field: &'static str,
        /// 原始非法语言标签。
        locale: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 虚拟字体路径非法（空串、绝对路径、路径穿越、反斜杠或控制字符）。
    InvalidVirtualPath {
        /// 字段名称。
        field: &'static str,
        /// 原始非法路径。
        raw_path: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 虚拟字体路径命中保留命名空间。
    ReservedVirtualPath {
        /// 字段名称。
        field: &'static str,
        /// 规范化后的保留路径。
        path: String,
    },
    /// 字体条目字段或回退链约束非法。
    InvalidFontEntry {
        /// 字段名称。
        field: &'static str,
        /// 校验失败原因。
        reason: String,
    },
    /// 同一区域语言回退链中存在重复字体条目。
    DuplicateFallbackEntry {
        /// 区域语言标签。
        locale_tag: String,
        /// 重复字体族名称。
        font_family: String,
        /// 重复字体资产路径。
        asset_virtual_path: String,
    },
    /// 字形覆盖率诊断记录语义不一致或越界。
    InvalidCoverageDiagnostic {
        /// 区域语言标签。
        locale_tag: String,
        /// 失败原因。
        reason: String,
    },
    /// 同一 `(locale_tag, script_profile)` 字形覆盖率诊断重复。
    DuplicateCoverageDiagnostic {
        /// 区域语言标签。
        locale_tag: String,
        /// 脚本配置档。
        script_profile: I18nFontScriptProfile,
    },
    /// 字形覆盖率诊断列表未按 `(locale_tag, script_profile)` 严格升序排列。
    DiagnosticsNotCanonical {
        /// 前一项键描述。
        previous_key: String,
        /// 乱序项键描述。
        out_of_order_key: String,
    },
    /// 十六进制 BLAKE3 摘要格式非法。
    InvalidDigestHex {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        value: String,
    },
    /// 条目数或载荷大小超出上限。
    LimitExceeded {
        /// 字段或约束名称。
        field: &'static str,
        /// 实际大小或数量。
        actual: usize,
        /// 允许的最大值。
        max_allowed: usize,
    },
    /// 标签或扩展元数据字段非法。
    InvalidMetadataField {
        /// 字段名称。
        field: &'static str,
        /// 校验失败原因。
        reason: String,
    },
    /// 域隔离 BLAKE3 摘要或结构完整性校验失败。
    IntegrityMismatch {
        /// 校验上下文。
        context: String,
        /// 期望摘要或状态。
        expected: String,
        /// 实际计算摘要或状态。
        actual: String,
    },
    /// 目标逻辑序号对应的快照不存在。
    SnapshotNotFound {
        /// 目标逻辑序号。
        sequence: u64,
    },
    /// 存储配置参数非法。
    InvalidStoreConfig {
        /// 参数字段名。
        field: &'static str,
        /// 请求配置值。
        value: usize,
        /// 允许的最大值。
        max_allowed: usize,
    },
    /// 输入字节流不是合法 UTF-8。
    InvalidUtf8 {
        /// 上下文或路径。
        context: String,
        /// 合法 UTF-8 前缀字节数。
        valid_up_to: usize,
        /// 错误详情。
        message: String,
    },
    /// 文档嵌套深度超过安全上限。
    NestingDepthExceeded {
        /// 实际深度。
        depth: usize,
        /// 允许最大深度。
        max_depth: usize,
    },
    /// RON 编码或解码失败。
    RonCodec {
        /// 上下文描述。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// JSON 编码或解码失败。
    JsonCodec {
        /// 上下文描述。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// 事务执行期间注入或遇到故障，已自动回滚至原状态。
    RolledBack {
        /// 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 回滚原因。
        reason: String,
    },
    /// 故障注入模拟了进程半写崩溃，残留损坏目标与 `.bak` 备份等待恢复。
    CrashSimulated {
        /// 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 模拟崩溃原因。
        reason: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// I/O 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 错误详情。
        message: String,
    },
}

impl I18nFontFallbackStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    /// 返回机器可判定的稳定错误码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "I18N_FONT_FALLBACK_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "I18N_FONT_FALLBACK_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "I18N_FONT_FALLBACK_NON_MONOTONIC_SEQUENCE",
            Self::InvalidLocale { .. } => "I18N_FONT_FALLBACK_INVALID_LOCALE",
            Self::InvalidVirtualPath { .. } => "I18N_FONT_FALLBACK_INVALID_VIRTUAL_PATH",
            Self::ReservedVirtualPath { .. } => "I18N_FONT_FALLBACK_RESERVED_VIRTUAL_PATH",
            Self::InvalidFontEntry { .. } => "I18N_FONT_FALLBACK_INVALID_FONT_ENTRY",
            Self::DuplicateFallbackEntry { .. } => "I18N_FONT_FALLBACK_DUPLICATE_ENTRY",
            Self::InvalidCoverageDiagnostic { .. } => {
                "I18N_FONT_FALLBACK_INVALID_COVERAGE_DIAGNOSTIC"
            }
            Self::DuplicateCoverageDiagnostic { .. } => {
                "I18N_FONT_FALLBACK_DUPLICATE_COVERAGE_DIAGNOSTIC"
            }
            Self::DiagnosticsNotCanonical { .. } => "I18N_FONT_FALLBACK_DIAGNOSTICS_NOT_CANONICAL",
            Self::InvalidDigestHex { .. } => "I18N_FONT_FALLBACK_INVALID_DIGEST_HEX",
            Self::LimitExceeded { .. } => "I18N_FONT_FALLBACK_LIMIT_EXCEEDED",
            Self::InvalidMetadataField { .. } => "I18N_FONT_FALLBACK_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "I18N_FONT_FALLBACK_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "I18N_FONT_FALLBACK_SNAPSHOT_NOT_FOUND",
            Self::InvalidStoreConfig { .. } => "I18N_FONT_FALLBACK_INVALID_STORE_CONFIG",
            Self::InvalidUtf8 { .. } => "I18N_FONT_FALLBACK_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "I18N_FONT_FALLBACK_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "I18N_FONT_FALLBACK_RON_CODEC",
            Self::JsonCodec { .. } => "I18N_FONT_FALLBACK_JSON_CODEC",
            Self::RolledBack { .. } => "I18N_FONT_FALLBACK_ROLLED_BACK",
            Self::CrashSimulated { .. } => "I18N_FONT_FALLBACK_CRASH_SIMULATED",
            Self::Io { .. } => "I18N_FONT_FALLBACK_IO",
        }
    }
}

impl fmt::Display for I18nFontFallbackStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                found,
                expected,
            } => write!(
                f,
                "unsupported {kind} schema_version {found} (expected {expected})"
            ),
            Self::InvalidSequence { sequence } => {
                write!(f, "invalid snapshot sequence {sequence} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => write!(
                f,
                "snapshot sequence must strictly increase: current {current}, proposed {proposed}"
            ),
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => write!(f, "invalid locale `{locale}` in `{field}`: {reason}"),
            Self::InvalidVirtualPath {
                field,
                raw_path,
                reason,
            } => write!(
                f,
                "invalid virtual path `{raw_path}` in `{field}`: {reason}"
            ),
            Self::ReservedVirtualPath { field, path } => write!(
                f,
                "virtual path `{path}` in `{field}` targets a reserved namespace"
            ),
            Self::InvalidFontEntry { field, reason } => {
                write!(f, "invalid font fallback entry field `{field}`: {reason}")
            }
            Self::DuplicateFallbackEntry {
                locale_tag,
                font_family,
                asset_virtual_path,
            } => write!(
                f,
                "duplicate fallback font entry `{font_family}` ({asset_virtual_path}) in locale `{locale_tag}`"
            ),
            Self::InvalidCoverageDiagnostic { locale_tag, reason } => write!(
                f,
                "invalid glyph coverage diagnostic for `{locale_tag}`: {reason}"
            ),
            Self::DuplicateCoverageDiagnostic {
                locale_tag,
                script_profile,
            } => write!(
                f,
                "duplicate glyph coverage diagnostic for `{locale_tag}` [{script_profile:?}]"
            ),
            Self::DiagnosticsNotCanonical {
                previous_key,
                out_of_order_key,
            } => write!(
                f,
                "coverage diagnostics are not in canonical ascending order: `{previous_key}` precedes `{out_of_order_key}`"
            ),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid lowercase 64-hex BLAKE3 digest `{value}` in `{field}`"
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for `{field}`: actual {actual}, max allowed {max_allowed}"
            ),
            Self::InvalidMetadataField { field, reason } => {
                write!(f, "invalid metadata field `{field}`: {reason}")
            }
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected {expected}, actual {actual}"
            ),
            Self::SnapshotNotFound { sequence } => write!(
                f,
                "i18n font fallback policy snapshot sequence {sequence} not found"
            ),
            Self::InvalidStoreConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config `{field}` = {value} (must be in 1..={max_allowed})"
            ),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => write!(
                f,
                "document nesting depth {depth} exceeds maximum allowed {max_depth}"
            ),
            Self::RonCodec { context, message } => {
                write!(f, "RON codec error in {context}: {message}")
            }
            Self::JsonCodec { context, message } => {
                write!(f, "JSON codec error in {context}: {message}")
            }
            Self::RolledBack {
                operation,
                path,
                reason,
            } => write!(
                f,
                "atomic operation `{operation}` on `{path}` rolled back: {reason}"
            ),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(
                f,
                "simulated half-write crash during `{operation}` on `{path}`: {reason}"
            ),
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during `{operation}` on `{path}`: {message}"),
        }
    }
}

impl std::error::Error for I18nFontFallbackStoreError {}

/// 多语言脚本配置档（覆盖 Latin / CJK / RTL / Emoji 等文字体系）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontScriptProfile {
    /// 拉丁字母文字体系。
    Latin,
    /// 中日韩统一表意文字与假名/谚文体系。
    Cjk,
    /// 从右到左文字体系（阿拉伯文、希伯来文等）。
    Rtl,
    /// 彩色/单色 Emoji 表情符号体系。
    Emoji,
    /// 西里尔字母文字体系。
    Cyrillic,
    /// 天城文等南亚文字体系。
    Devanagari,
    /// 数学与通用技术符号体系。
    Symbol,
}

impl I18nFontScriptProfile {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "Latin",
            Self::Cjk => "Cjk",
            Self::Rtl => "Rtl",
            Self::Emoji => "Emoji",
            Self::Cyrillic => "Cyrillic",
            Self::Devanagari => "Devanagari",
            Self::Symbol => "Symbol",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Latin => 1,
            Self::Cjk => 2,
            Self::Rtl => 3,
            Self::Emoji => 4,
            Self::Cyrillic => 5,
            Self::Devanagari => 6,
            Self::Symbol => 7,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nFontFallbackStoreError> {
        match raw {
            "Latin" => Ok(Self::Latin),
            "Cjk" => Ok(Self::Cjk),
            "Rtl" => Ok(Self::Rtl),
            "Emoji" => Ok(Self::Emoji),
            "Cyrillic" => Ok(Self::Cyrillic),
            "Devanagari" => Ok(Self::Devanagari),
            "Symbol" => Ok(Self::Symbol),
            other => Err(json_err(
                context,
                format!("unknown I18nFontScriptProfile `{other}`"),
            )),
        }
    }
}

/// 字体条目在回退链中的角色定位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackRole {
    /// 区域首选主字体。
    Primary,
    /// 同脚本或跨脚本次级回退字体。
    ScriptFallback,
    /// 专用 Emoji 符号回退字体。
    EmojiFallback,
    /// 兜底字形回退字体（Last Resort）。
    LastResort,
}

impl I18nFontFallbackRole {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "Primary",
            Self::ScriptFallback => "ScriptFallback",
            Self::EmojiFallback => "EmojiFallback",
            Self::LastResort => "LastResort",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Primary => 1,
            Self::ScriptFallback => 2,
            Self::EmojiFallback => 3,
            Self::LastResort => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nFontFallbackStoreError> {
        match raw {
            "Primary" => Ok(Self::Primary),
            "ScriptFallback" => Ok(Self::ScriptFallback),
            "EmojiFallback" => Ok(Self::EmojiFallback),
            "LastResort" => Ok(Self::LastResort),
            other => Err(json_err(
                context,
                format!("unknown I18nFontFallbackRole `{other}`"),
            )),
        }
    }
}

/// 字体回退链中的单条字体条目（纯整数参数、防篡改摘要与安全虚拟路径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackEntry {
    /// 字体族名称（如 `Noto Sans CJK SC`、`Inter`、`Noto Naskh Arabic`）。
    pub font_family: String,
    /// 规范化字体资产虚拟路径（如 `fonts/cjk/NotoSansCJKsc-Regular.otf`）。
    pub asset_virtual_path: String,
    /// 目标脚本配置档。
    pub script_profile: I18nFontScriptProfile,
    /// 在回退链中的角色定位。
    pub role: I18nFontFallbackRole,
    /// 字重等级（`100..=900`，常规为 `400`）。
    pub weight_class: u16,
    /// 相对字号视觉校准基点（`5_000..=20_000`，其中 `10_000` 表示 100.00%）。
    pub size_adjust_bps: u32,
    /// 字体资产文件内容 64 位小写十六进制 BLAKE3 摘要。
    pub font_blake3_hex: String,
    /// 字体包含的可用字形数量（必须 >= 1）。
    pub glyph_count: u32,
}

impl I18nFontFallbackEntry {
    /// 构造并规范化校验一条字体回退链条目。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        font_family: impl Into<String>,
        asset_virtual_path: impl AsRef<str>,
        script_profile: I18nFontScriptProfile,
        role: I18nFontFallbackRole,
        weight_class: u16,
        size_adjust_bps: u32,
        font_blake3_hex: impl Into<String>,
        glyph_count: u32,
    ) -> Result<Self, I18nFontFallbackStoreError> {
        let asset_virtual_path =
            normalize_and_validate_virtual_path("asset_virtual_path", asset_virtual_path.as_ref())?;
        let entry = Self {
            font_family: font_family.into(),
            asset_virtual_path,
            script_profile,
            role,
            weight_class,
            size_adjust_bps,
            font_blake3_hex: font_blake3_hex.into(),
            glyph_count,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验条目所有字段及边界约束。
    pub fn validate(&self) -> Result<(), I18nFontFallbackStoreError> {
        validate_font_family("font_family", &self.font_family)?;
        let norm_path =
            normalize_and_validate_virtual_path("asset_virtual_path", &self.asset_virtual_path)?;
        if norm_path != self.asset_virtual_path {
            return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
                field: "asset_virtual_path",
                raw_path: self.asset_virtual_path.clone(),
                reason: format!("expected canonical normalized path `{norm_path}`"),
            });
        }
        if !(I18N_FONT_FALLBACK_MIN_WEIGHT_CLASS..=I18N_FONT_FALLBACK_MAX_WEIGHT_CLASS)
            .contains(&self.weight_class)
        {
            return Err(I18nFontFallbackStoreError::InvalidFontEntry {
                field: "weight_class",
                reason: format!(
                    "weight_class {} out of range {}..={}",
                    self.weight_class,
                    I18N_FONT_FALLBACK_MIN_WEIGHT_CLASS,
                    I18N_FONT_FALLBACK_MAX_WEIGHT_CLASS
                ),
            });
        }
        if !(I18N_FONT_FALLBACK_MIN_SIZE_ADJUST_BPS..=I18N_FONT_FALLBACK_MAX_SIZE_ADJUST_BPS)
            .contains(&self.size_adjust_bps)
        {
            return Err(I18nFontFallbackStoreError::InvalidFontEntry {
                field: "size_adjust_bps",
                reason: format!(
                    "size_adjust_bps {} out of range {}..={}",
                    self.size_adjust_bps,
                    I18N_FONT_FALLBACK_MIN_SIZE_ADJUST_BPS,
                    I18N_FONT_FALLBACK_MAX_SIZE_ADJUST_BPS
                ),
            });
        }
        validate_digest_hex("font_blake3_hex", &self.font_blake3_hex)?;
        if self.glyph_count == 0 {
            return Err(I18nFontFallbackStoreError::InvalidFontEntry {
                field: "glyph_count",
                reason: String::from("glyph_count must be >= 1"),
            });
        }
        Ok(())
    }
}

/// 单个区域语言的字体回退链策略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleFontPolicy {
    /// 规范化 BCP-47 语言标签（如 `zh-Hans-CN`、`ar-SA`、`en-US`）。
    pub locale_tag: String,
    /// 该区域语言的主脚本配置档。
    pub primary_script: I18nFontScriptProfile,
    /// 该区域语言默认是否为 RTL 排版方向。
    pub is_rtl: bool,
    /// 该区域语言允许的最低字形覆盖率基点阈值（`0..=10_000`）。
    pub min_acceptable_coverage_bps: u32,
    /// 按优先级排列的有序字体回退链（1..=32 项）。
    pub fallback_chain: Vec<I18nFontFallbackEntry>,
}

impl I18nLocaleFontPolicy {
    /// 构造并规范化校验一条区域语言字体回退策略。
    pub fn new(
        locale_tag: impl AsRef<str>,
        primary_script: I18nFontScriptProfile,
        is_rtl: bool,
        min_acceptable_coverage_bps: u32,
        fallback_chain: Vec<I18nFontFallbackEntry>,
    ) -> Result<Self, I18nFontFallbackStoreError> {
        let locale_tag = validate_policy_locale("locale_tag", locale_tag.as_ref())?;
        let policy = Self {
            locale_tag,
            primary_script,
            is_rtl,
            min_acceptable_coverage_bps,
            fallback_chain,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// 校验区域语言字体策略所有字段及回退链唯一性约束。
    pub fn validate(&self) -> Result<(), I18nFontFallbackStoreError> {
        let norm_locale = validate_policy_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(I18nFontFallbackStoreError::InvalidLocale {
                field: "locale_tag",
                locale: self.locale_tag.clone(),
                reason: format!("expected canonical locale `{norm_locale}`"),
            });
        }
        if self.min_acceptable_coverage_bps > I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE {
            return Err(I18nFontFallbackStoreError::InvalidFontEntry {
                field: "min_acceptable_coverage_bps",
                reason: format!(
                    "min_acceptable_coverage_bps {} exceeds {}",
                    self.min_acceptable_coverage_bps, I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE
                ),
            });
        }
        if self.fallback_chain.is_empty() {
            return Err(I18nFontFallbackStoreError::InvalidFontEntry {
                field: "fallback_chain",
                reason: String::from("fallback_chain must contain at least 1 font entry"),
            });
        }
        if self.fallback_chain.len() > I18N_FONT_FALLBACK_MAX_CHAIN_LEN {
            return Err(I18nFontFallbackStoreError::LimitExceeded {
                field: "fallback_chain",
                actual: self.fallback_chain.len(),
                max_allowed: I18N_FONT_FALLBACK_MAX_CHAIN_LEN,
            });
        }
        let mut seen = BTreeSet::new();
        for entry in &self.fallback_chain {
            entry.validate()?;
            let key = (
                entry.font_family.as_str(),
                entry.asset_virtual_path.as_str(),
            );
            if !seen.insert(key) {
                return Err(I18nFontFallbackStoreError::DuplicateFallbackEntry {
                    locale_tag: self.locale_tag.clone(),
                    font_family: entry.font_family.clone(),
                    asset_virtual_path: entry.asset_virtual_path.clone(),
                });
            }
        }
        Ok(())
    }
}

/// 字形覆盖率诊断状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlyphCoverageStatus {
    /// 全部所需码位均已覆盖（`missing_codepoints == 0`）。
    Full,
    /// 存在部分缺失码位，但仍满足或处于可降级观察状态。
    Degraded,
    /// 存在关键码位缺失（覆盖率低于可接受基线或缺失必须字符）。
    MissingRequired,
}

impl I18nGlyphCoverageStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "Full",
            Self::Degraded => "Degraded",
            Self::MissingRequired => "MissingRequired",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Full => 1,
            Self::Degraded => 2,
            Self::MissingRequired => 3,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nFontFallbackStoreError> {
        match raw {
            "Full" => Ok(Self::Full),
            "Degraded" => Ok(Self::Degraded),
            "MissingRequired" => Ok(Self::MissingRequired),
            other => Err(json_err(
                context,
                format!("unknown I18nGlyphCoverageStatus `{other}`"),
            )),
        }
    }
}

/// 单个 `(locale_tag, script_profile)` 的字形覆盖率基线诊断记录（纯整数、确定性）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlyphCoverageDiagnostic {
    /// 规范化 BCP-47 语言标签。
    pub locale_tag: String,
    /// 目标脚本配置档。
    pub script_profile: I18nFontScriptProfile,
    /// 语料/规范要求覆盖的总码位数。
    pub required_codepoints: u32,
    /// 当前字体回退链已覆盖的码位数。
    pub covered_codepoints: u32,
    /// 缺失码位数（必须等于 `required_codepoints - covered_codepoints`）。
    pub missing_codepoints: u32,
    /// 纯整数覆盖率基点（`0..=10_000`，其中 `10_000` 表示 100.00%）。
    pub coverage_bps: u32,
    /// 有序去重的缺失码位抽样集合（Unicode Scalar Value）。
    pub sample_missing_codepoints: BTreeSet<u32>,
    /// 诊断结论状态。
    pub status: I18nGlyphCoverageStatus,
    /// 实际命中的回退链字体族列表（按命中顺序去重）。
    pub resolved_by_fonts: Vec<String>,
}

impl I18nGlyphCoverageDiagnostic {
    /// 构造并规范化校验一条字形覆盖率基线诊断记录。
    pub fn new(
        locale_tag: impl AsRef<str>,
        script_profile: I18nFontScriptProfile,
        required_codepoints: u32,
        covered_codepoints: u32,
        sample_missing_codepoints: BTreeSet<u32>,
        status: I18nGlyphCoverageStatus,
        resolved_by_fonts: Vec<String>,
    ) -> Result<Self, I18nFontFallbackStoreError> {
        let locale_tag = validate_policy_locale("locale_tag", locale_tag.as_ref())?;
        if covered_codepoints > required_codepoints {
            return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                locale_tag,
                reason: format!(
                    "covered_codepoints ({covered_codepoints}) exceeds required_codepoints ({required_codepoints})"
                ),
            });
        }
        let missing_codepoints = required_codepoints - covered_codepoints;
        let coverage_bps = compute_glyph_coverage_bps(covered_codepoints, required_codepoints);
        let diagnostic = Self {
            locale_tag,
            script_profile,
            required_codepoints,
            covered_codepoints,
            missing_codepoints,
            coverage_bps,
            sample_missing_codepoints,
            status,
            resolved_by_fonts,
        };
        diagnostic.validate()?;
        Ok(diagnostic)
    }

    /// 校验诊断记录所有数值一致性与边界约束。
    pub fn validate(&self) -> Result<(), I18nFontFallbackStoreError> {
        let norm_locale = validate_policy_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(I18nFontFallbackStoreError::InvalidLocale {
                field: "locale_tag",
                locale: self.locale_tag.clone(),
                reason: format!("expected canonical locale `{norm_locale}`"),
            });
        }
        if self.covered_codepoints > self.required_codepoints {
            return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                locale_tag: self.locale_tag.clone(),
                reason: format!(
                    "covered_codepoints ({}) exceeds required_codepoints ({})",
                    self.covered_codepoints, self.required_codepoints
                ),
            });
        }
        let expected_missing = self.required_codepoints - self.covered_codepoints;
        if self.missing_codepoints != expected_missing {
            return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                locale_tag: self.locale_tag.clone(),
                reason: format!(
                    "missing_codepoints ({}) does not equal required - covered ({expected_missing})",
                    self.missing_codepoints
                ),
            });
        }
        let expected_bps =
            compute_glyph_coverage_bps(self.covered_codepoints, self.required_codepoints);
        if self.coverage_bps != expected_bps {
            return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                locale_tag: self.locale_tag.clone(),
                reason: format!(
                    "coverage_bps ({}) does not match computed {expected_bps}",
                    self.coverage_bps
                ),
            });
        }
        if self.status == I18nGlyphCoverageStatus::Full && self.missing_codepoints > 0 {
            return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                locale_tag: self.locale_tag.clone(),
                reason: String::from("status is Full but missing_codepoints > 0"),
            });
        }
        if self.sample_missing_codepoints.len() > MAX_SAMPLE_MISSING_CODEPOINTS {
            return Err(I18nFontFallbackStoreError::LimitExceeded {
                field: "sample_missing_codepoints",
                actual: self.sample_missing_codepoints.len(),
                max_allowed: MAX_SAMPLE_MISSING_CODEPOINTS,
            });
        }
        if self.missing_codepoints == 0 && !self.sample_missing_codepoints.is_empty() {
            return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                locale_tag: self.locale_tag.clone(),
                reason: String::from(
                    "sample_missing_codepoints must be empty when missing_codepoints == 0",
                ),
            });
        }
        for &cp in &self.sample_missing_codepoints {
            if char::from_u32(cp).is_none() {
                return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                    locale_tag: self.locale_tag.clone(),
                    reason: format!("invalid Unicode scalar value 0x{cp:X}"),
                });
            }
        }
        if self.resolved_by_fonts.len() > MAX_RESOLVED_BY_FONTS {
            return Err(I18nFontFallbackStoreError::LimitExceeded {
                field: "resolved_by_fonts",
                actual: self.resolved_by_fonts.len(),
                max_allowed: MAX_RESOLVED_BY_FONTS,
            });
        }
        let mut seen_fonts = BTreeSet::new();
        for family in &self.resolved_by_fonts {
            validate_font_family("resolved_by_fonts", family)?;
            if !seen_fonts.insert(family.as_str()) {
                return Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic {
                    locale_tag: self.locale_tag.clone(),
                    reason: format!("duplicate font family `{family}` in resolved_by_fonts"),
                });
            }
        }
        Ok(())
    }
}

/// 纯整数计算字形覆盖率基点（`0..=10_000`，其中 `10_000` 表示 100.00%）。
#[must_use]
pub fn compute_glyph_coverage_bps(covered_codepoints: u32, required_codepoints: u32) -> u32 {
    if required_codepoints == 0 {
        return I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE;
    }
    let clamped = covered_codepoints.min(required_codepoints);
    let scaled = u64::from(clamped)
        .saturating_mul(u64::from(I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE))
        / u64::from(required_codepoints);
    u32::try_from(scaled).unwrap_or(I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE)
}

/// 多语言字体回退链与字形覆盖策略持久化快照文档（零墙钟、域分离 BLAKE3 防篡改）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackPolicySnapshot {
    /// 模式版本号（当前固定为 [`I18N_FONT_FALLBACK_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（>= 1，零墙钟）。
    pub snapshot_seq: u64,
    /// 默认回退语言标签（规范化 BCP-47）。
    pub default_locale: String,
    /// 按规范化 BCP-47 语言标签有序映射的区域字体回退策略表。
    pub locale_policies: BTreeMap<String, I18nLocaleFontPolicy>,
    /// 按 `(locale_tag, script_profile)` 严格升序排列的字形覆盖率基线诊断记录。
    pub coverage_diagnostics: Vec<I18nGlyphCoverageDiagnostic>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 仅覆盖策略主体（`default_locale` + `locale_policies` + `coverage_diagnostics`）的域分离 BLAKE3 摘要。
    pub policy_blake3_hex: String,
    /// 覆盖整份快照文档的域分离 BLAKE3 完整性摘要。
    pub content_blake3_hex: String,
}

impl I18nFontFallbackPolicySnapshot {
    /// 构造一份规范化排序并带双摘要的多语言字体回退策略快照。
    pub fn new(
        snapshot_seq: u64,
        default_locale: impl AsRef<str>,
        locale_policies: Vec<I18nLocaleFontPolicy>,
        coverage_diagnostics: Vec<I18nGlyphCoverageDiagnostic>,
    ) -> Result<Self, I18nFontFallbackStoreError> {
        Self::with_metadata(
            snapshot_seq,
            default_locale,
            locale_policies,
            coverage_diagnostics,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带标签与扩展元数据的规范化多语言字体回退策略快照（跨输入顺序确定性）。
    pub fn with_metadata(
        snapshot_seq: u64,
        default_locale: impl AsRef<str>,
        locale_policies: Vec<I18nLocaleFontPolicy>,
        coverage_diagnostics: Vec<I18nGlyphCoverageDiagnostic>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, I18nFontFallbackStoreError> {
        if snapshot_seq == 0 {
            return Err(I18nFontFallbackStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let default_locale = validate_policy_locale("default_locale", default_locale.as_ref())?;

        if locale_policies.len() > I18N_FONT_FALLBACK_MAX_LOCALES {
            return Err(I18nFontFallbackStoreError::LimitExceeded {
                field: "locale_policies",
                actual: locale_policies.len(),
                max_allowed: I18N_FONT_FALLBACK_MAX_LOCALES,
            });
        }
        let mut normalized_policies = BTreeMap::new();
        for policy in locale_policies {
            let norm_policy = I18nLocaleFontPolicy::new(
                &policy.locale_tag,
                policy.primary_script,
                policy.is_rtl,
                policy.min_acceptable_coverage_bps,
                policy.fallback_chain,
            )?;
            if normalized_policies
                .insert(norm_policy.locale_tag.clone(), norm_policy)
                .is_some()
            {
                return Err(I18nFontFallbackStoreError::InvalidLocale {
                    field: "locale_policies",
                    locale: policy.locale_tag,
                    reason: String::from("duplicate locale policy entry"),
                });
            }
        }

        if coverage_diagnostics.len() > I18N_FONT_FALLBACK_MAX_DIAGNOSTICS {
            return Err(I18nFontFallbackStoreError::LimitExceeded {
                field: "coverage_diagnostics",
                actual: coverage_diagnostics.len(),
                max_allowed: I18N_FONT_FALLBACK_MAX_DIAGNOSTICS,
            });
        }
        let mut normalized_diags = Vec::with_capacity(coverage_diagnostics.len());
        for diag in coverage_diagnostics {
            let norm_diag = I18nGlyphCoverageDiagnostic::new(
                &diag.locale_tag,
                diag.script_profile,
                diag.required_codepoints,
                diag.covered_codepoints,
                diag.sample_missing_codepoints,
                diag.status,
                diag.resolved_by_fonts,
            )?;
            normalized_diags.push(norm_diag);
        }
        normalized_diags.sort_by(|a, b| {
            a.locale_tag
                .cmp(&b.locale_tag)
                .then_with(|| a.script_profile.cmp(&b.script_profile))
        });

        let mut snapshot = Self {
            schema_version: I18N_FONT_FALLBACK_SCHEMA_VERSION,
            snapshot_seq,
            default_locale,
            locale_policies: normalized_policies,
            coverage_diagnostics: normalized_diags,
            tags,
            metadata,
            policy_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.policy_blake3_hex = snapshot.compute_policy_blake3_hex()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        Ok(snapshot)
    }

    /// 计算域分离字体回退策略主体 BLAKE3 32 字节摘要。
    pub fn compute_policy_digest(&self) -> Result<[u8; 32], I18nFontFallbackStoreError> {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_FONT_FALLBACK_POLICY_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.default_locale);

        encode_len(&mut scratch, self.locale_policies.len());
        for (locale_key, policy) in &self.locale_policies {
            encode_str(&mut scratch, locale_key);
            encode_locale_policy(&mut scratch, policy);
        }

        encode_len(&mut scratch, self.coverage_diagnostics.len());
        for diag in &self.coverage_diagnostics {
            encode_coverage_diagnostic(&mut scratch, diag);
        }

        Ok(*blake3::hash(&scratch).as_bytes())
    }

    /// 计算域分离字体回退策略主体 64 位小写十六进制 BLAKE3 摘要。
    pub fn compute_policy_blake3_hex(&self) -> Result<String, I18nFontFallbackStoreError> {
        let digest = self.compute_policy_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 计算域分离整档快照完整性 BLAKE3 32 字节摘要。
    pub fn compute_content_digest(&self) -> Result<[u8; 32], I18nFontFallbackStoreError> {
        let policy_hex = self.compute_policy_blake3_hex()?;
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_FONT_FALLBACK_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &self.default_locale);
        encode_str(&mut scratch, &policy_hex);

        encode_len(&mut scratch, self.tags.len());
        for tag in &self.tags {
            encode_str(&mut scratch, tag);
        }

        encode_len(&mut scratch, self.metadata.len());
        for (k, v) in &self.metadata {
            encode_str(&mut scratch, k);
            encode_str(&mut scratch, v);
        }

        Ok(*blake3::hash(&scratch).as_bytes())
    }

    /// 计算域分离整档快照完整性 64 位小写十六进制 BLAKE3 摘要。
    pub fn compute_content_blake3_hex(&self) -> Result<String, I18nFontFallbackStoreError> {
        let digest = self.compute_content_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 完整校验快照的 schema 版本、字段合法性、规范排序与双 BLAKE3 防篡改摘要。
    pub fn validate(&self) -> Result<(), I18nFontFallbackStoreError> {
        self.validate_fields()?;
        validate_digest_hex("policy_blake3_hex", &self.policy_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_policy = self.compute_policy_blake3_hex()?;
        if self.policy_blake3_hex != expected_policy {
            return Err(I18nFontFallbackStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} policy_blake3_hex", self.snapshot_seq),
                expected: expected_policy,
                actual: self.policy_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex()?;
        if self.content_blake3_hex != expected_content {
            return Err(I18nFontFallbackStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} content_blake3_hex", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), I18nFontFallbackStoreError> {
        if self.schema_version != I18N_FONT_FALLBACK_SCHEMA_VERSION {
            return Err(I18nFontFallbackStoreError::UnsupportedSchemaVersion {
                kind: "i18n_font_fallback_policy_snapshot",
                found: self.schema_version,
                expected: I18N_FONT_FALLBACK_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(I18nFontFallbackStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        let norm_default = validate_policy_locale("default_locale", &self.default_locale)?;
        if norm_default != self.default_locale {
            return Err(I18nFontFallbackStoreError::InvalidLocale {
                field: "default_locale",
                locale: self.default_locale.clone(),
                reason: format!("expected canonical locale `{norm_default}`"),
            });
        }
        if self.locale_policies.len() > I18N_FONT_FALLBACK_MAX_LOCALES {
            return Err(I18nFontFallbackStoreError::LimitExceeded {
                field: "locale_policies",
                actual: self.locale_policies.len(),
                max_allowed: I18N_FONT_FALLBACK_MAX_LOCALES,
            });
        }
        for (key, policy) in &self.locale_policies {
            policy.validate()?;
            if key != &policy.locale_tag {
                return Err(I18nFontFallbackStoreError::InvalidLocale {
                    field: "locale_policies",
                    locale: key.clone(),
                    reason: format!(
                        "map key `{key}` does not match policy.locale_tag `{}`",
                        policy.locale_tag
                    ),
                });
            }
        }
        if self.coverage_diagnostics.len() > I18N_FONT_FALLBACK_MAX_DIAGNOSTICS {
            return Err(I18nFontFallbackStoreError::LimitExceeded {
                field: "coverage_diagnostics",
                actual: self.coverage_diagnostics.len(),
                max_allowed: I18N_FONT_FALLBACK_MAX_DIAGNOSTICS,
            });
        }
        for (idx, diag) in self.coverage_diagnostics.iter().enumerate() {
            diag.validate()?;
            if idx > 0 {
                let prev = &self.coverage_diagnostics[idx - 1];
                let prev_key = (prev.locale_tag.as_str(), prev.script_profile);
                let cur_key = (diag.locale_tag.as_str(), diag.script_profile);
                match prev_key.cmp(&cur_key) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(I18nFontFallbackStoreError::DuplicateCoverageDiagnostic {
                            locale_tag: diag.locale_tag.clone(),
                            script_profile: diag.script_profile,
                        });
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(I18nFontFallbackStoreError::DiagnosticsNotCanonical {
                            previous_key: format!(
                                "{}[{}]",
                                prev.locale_tag,
                                prev.script_profile.as_str()
                            ),
                            out_of_order_key: format!(
                                "{}[{}]",
                                diag.locale_tag,
                                diag.script_profile.as_str()
                            ),
                        });
                    }
                }
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 返回当前快照中所有诊断记录的最低字形覆盖率基点（若无诊断则返回 `10_000`）。
    #[must_use]
    pub fn min_coverage_bps(&self) -> u32 {
        self.coverage_diagnostics
            .iter()
            .map(|d| d.coverage_bps)
            .min()
            .unwrap_or(I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE)
    }

    /// 统计所有区域语言策略中的回退链字体条目总数。
    #[must_use]
    pub fn total_fallback_entries(&self) -> usize {
        self.locale_policies
            .values()
            .map(|p| p.fallback_chain.len())
            .sum()
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, I18nFontFallbackStoreError> {
        to_canonical_i18n_font_fallback_snapshot_ron(self)
    }

    /// 将规范 LF 结尾 RON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nFontFallbackStoreError> {
        to_canonical_i18n_font_fallback_snapshot_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, I18nFontFallbackStoreError> {
        to_canonical_i18n_font_fallback_snapshot_json(self)
    }

    /// 将规范 LF 结尾 JSON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nFontFallbackStoreError> {
        to_canonical_i18n_font_fallback_snapshot_json_into(self, out)
    }
}

/// 字体回退策略或字形覆盖诊断的差异类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackDiffKind {
    /// 新增条目。
    Added,
    /// 移除条目。
    Removed,
    /// 修改条目。
    Modified,
}

impl I18nFontFallbackDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 单个区域语言字体回退策略的差异记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleFontPolicyDiff {
    /// 区域语言标签。
    pub locale_tag: String,
    /// 差异类型。
    pub kind: I18nFontFallbackDiffKind,
    /// 变更前策略（`Added` 时为 `None`）。
    pub before: Option<I18nLocaleFontPolicy>,
    /// 变更后策略（`Removed` 时为 `None`）。
    pub after: Option<I18nLocaleFontPolicy>,
    /// 相对变更前新增的字体族集合（按字典序）。
    pub added_fonts: BTreeSet<String>,
    /// 相对变更前移除的字体族集合（按字典序）。
    pub removed_fonts: BTreeSet<String>,
    /// 保留字体族在回退链中的相对顺序是否发生变化。
    pub reordered: bool,
}

/// 单个 `(locale_tag, script_profile)` 的字形覆盖率基线差异记录（纯整数）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlyphCoverageDiff {
    /// 区域语言标签。
    pub locale_tag: String,
    /// 脚本配置档。
    pub script_profile: I18nFontScriptProfile,
    /// 差异类型。
    pub kind: I18nFontFallbackDiffKind,
    /// 变更前诊断记录（`Added` 时为 `None`）。
    pub before: Option<I18nGlyphCoverageDiagnostic>,
    /// 变更后诊断记录（`Removed` 时为 `None`）。
    pub after: Option<I18nGlyphCoverageDiagnostic>,
    /// 已覆盖码位数净变化（`after - before`）。
    pub covered_codepoints_delta: i64,
    /// 缺失码位数净变化（`after - before`）。
    pub missing_codepoints_delta: i64,
    /// 覆盖率基点净变化（`after - before`，纯整数 bps）。
    pub coverage_bps_delta: i32,
}

/// 两版多语言字体回退策略快照的结构化差异报告（确定性摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackPolicyDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准快照策略主体 BLAKE3 摘要。
    pub from_policy_blake3_hex: String,
    /// 目标快照策略主体 BLAKE3 摘要。
    pub to_policy_blake3_hex: String,
    /// 新增区域语言策略数。
    pub added_locale_count: usize,
    /// 移除区域语言策略数。
    pub removed_locale_count: usize,
    /// 修改区域语言策略数。
    pub modified_locale_count: usize,
    /// 保持不变的区域语言策略数。
    pub unchanged_locale_count: usize,
    /// 按语言标签升序排列的区域字体回退策略差异列表。
    pub locale_policy_diffs: Vec<I18nLocaleFontPolicyDiff>,
    /// 按 `(locale_tag, script_profile)` 升序排列的字形覆盖率差异列表。
    pub coverage_diffs: Vec<I18nGlyphCoverageDiff>,
    /// 覆盖整个差异报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nFontFallbackPolicyDiff {
    /// 判断两版策略与覆盖率诊断是否完全无变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.locale_policy_diffs.is_empty() && self.coverage_diffs.is_empty()
    }
}

/// 对比任意两版多语言字体回退策略快照的回退链变更与纯整数覆盖率差异。
pub fn diff_i18n_font_fallback_snapshots(
    before: &I18nFontFallbackPolicySnapshot,
    after: &I18nFontFallbackPolicySnapshot,
) -> Result<I18nFontFallbackPolicyDiff, I18nFontFallbackStoreError> {
    before.validate()?;
    after.validate()?;

    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
    all_locales.extend(before.locale_policies.keys().map(String::as_str));
    all_locales.extend(after.locale_policies.keys().map(String::as_str));

    let mut locale_policy_diffs = Vec::new();
    let mut added_locale_count = 0usize;
    let mut removed_locale_count = 0usize;
    let mut modified_locale_count = 0usize;
    let mut unchanged_locale_count = 0usize;

    for locale in all_locales {
        match (
            before.locale_policies.get(locale),
            after.locale_policies.get(locale),
        ) {
            (None, Some(after_policy)) => {
                added_locale_count += 1;
                let added_fonts = after_policy
                    .fallback_chain
                    .iter()
                    .map(|e| e.font_family.clone())
                    .collect();
                locale_policy_diffs.push(I18nLocaleFontPolicyDiff {
                    locale_tag: after_policy.locale_tag.clone(),
                    kind: I18nFontFallbackDiffKind::Added,
                    before: None,
                    after: Some(after_policy.clone()),
                    added_fonts,
                    removed_fonts: BTreeSet::new(),
                    reordered: false,
                });
            }
            (Some(before_policy), None) => {
                removed_locale_count += 1;
                let removed_fonts = before_policy
                    .fallback_chain
                    .iter()
                    .map(|e| e.font_family.clone())
                    .collect();
                locale_policy_diffs.push(I18nLocaleFontPolicyDiff {
                    locale_tag: before_policy.locale_tag.clone(),
                    kind: I18nFontFallbackDiffKind::Removed,
                    before: Some(before_policy.clone()),
                    after: None,
                    added_fonts: BTreeSet::new(),
                    removed_fonts,
                    reordered: false,
                });
            }
            (Some(before_policy), Some(after_policy)) => {
                if before_policy == after_policy {
                    unchanged_locale_count += 1;
                } else {
                    modified_locale_count += 1;
                    let before_set: BTreeSet<&str> = before_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .collect();
                    let after_set: BTreeSet<&str> = after_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .collect();
                    let added_fonts: BTreeSet<String> = after_set
                        .difference(&before_set)
                        .map(|&s| s.to_owned())
                        .collect();
                    let removed_fonts: BTreeSet<String> = before_set
                        .difference(&after_set)
                        .map(|&s| s.to_owned())
                        .collect();
                    let before_common: Vec<&str> = before_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .filter(|f| after_set.contains(f))
                        .collect();
                    let after_common: Vec<&str> = after_policy
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.as_str())
                        .filter(|f| before_set.contains(f))
                        .collect();
                    let reordered = before_common != after_common;
                    locale_policy_diffs.push(I18nLocaleFontPolicyDiff {
                        locale_tag: before_policy.locale_tag.clone(),
                        kind: I18nFontFallbackDiffKind::Modified,
                        before: Some(before_policy.clone()),
                        after: Some(after_policy.clone()),
                        added_fonts,
                        removed_fonts,
                        reordered,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut before_diags: BTreeMap<(&str, I18nFontScriptProfile), &I18nGlyphCoverageDiagnostic> =
        BTreeMap::new();
    for diag in &before.coverage_diagnostics {
        before_diags.insert((diag.locale_tag.as_str(), diag.script_profile), diag);
    }
    let mut after_diags: BTreeMap<(&str, I18nFontScriptProfile), &I18nGlyphCoverageDiagnostic> =
        BTreeMap::new();
    for diag in &after.coverage_diagnostics {
        after_diags.insert((diag.locale_tag.as_str(), diag.script_profile), diag);
    }

    let mut all_diag_keys: BTreeSet<(&str, I18nFontScriptProfile)> = BTreeSet::new();
    all_diag_keys.extend(before_diags.keys().copied());
    all_diag_keys.extend(after_diags.keys().copied());

    let mut coverage_diffs = Vec::new();
    for key in all_diag_keys {
        match (before_diags.get(&key), after_diags.get(&key)) {
            (None, Some(&after_diag)) => {
                coverage_diffs.push(I18nGlyphCoverageDiff {
                    locale_tag: after_diag.locale_tag.clone(),
                    script_profile: after_diag.script_profile,
                    kind: I18nFontFallbackDiffKind::Added,
                    before: None,
                    after: Some(after_diag.clone()),
                    covered_codepoints_delta: i64::from(after_diag.covered_codepoints),
                    missing_codepoints_delta: i64::from(after_diag.missing_codepoints),
                    coverage_bps_delta: i32::try_from(after_diag.coverage_bps).unwrap_or(0),
                });
            }
            (Some(&before_diag), None) => {
                coverage_diffs.push(I18nGlyphCoverageDiff {
                    locale_tag: before_diag.locale_tag.clone(),
                    script_profile: before_diag.script_profile,
                    kind: I18nFontFallbackDiffKind::Removed,
                    before: Some(before_diag.clone()),
                    after: None,
                    covered_codepoints_delta: -i64::from(before_diag.covered_codepoints),
                    missing_codepoints_delta: -i64::from(before_diag.missing_codepoints),
                    coverage_bps_delta: -i32::try_from(before_diag.coverage_bps).unwrap_or(0),
                });
            }
            (Some(&before_diag), Some(&after_diag)) => {
                if before_diag != after_diag {
                    let covered_delta = i64::from(after_diag.covered_codepoints)
                        - i64::from(before_diag.covered_codepoints);
                    let missing_delta = i64::from(after_diag.missing_codepoints)
                        - i64::from(before_diag.missing_codepoints);
                    let bps_delta = i32::try_from(
                        i64::from(after_diag.coverage_bps) - i64::from(before_diag.coverage_bps),
                    )
                    .unwrap_or(0);
                    coverage_diffs.push(I18nGlyphCoverageDiff {
                        locale_tag: before_diag.locale_tag.clone(),
                        script_profile: before_diag.script_profile,
                        kind: I18nFontFallbackDiffKind::Modified,
                        before: Some(before_diag.clone()),
                        after: Some(after_diag.clone()),
                        covered_codepoints_delta: covered_delta,
                        missing_codepoints_delta: missing_delta,
                        coverage_bps_delta: bps_delta,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = I18nFontFallbackPolicyDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_policy_blake3_hex: before.policy_blake3_hex.clone(),
        to_policy_blake3_hex: after.policy_blake3_hex.clone(),
        added_locale_count,
        removed_locale_count,
        modified_locale_count,
        unchanged_locale_count,
        locale_policy_diffs,
        coverage_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

/// 原子存储配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackStoreConfig {
    /// 有界历史版本保留上限（`1..=I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
    /// 隔离区坏文件保留上限（`1..=I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT`）。
    pub max_quarantine_files: usize,
}

impl Default for I18nFontFallbackStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_FONT_FALLBACK_DEFAULT_MAX_HISTORY,
            max_quarantine_files: I18N_FONT_FALLBACK_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl I18nFontFallbackStoreConfig {
    /// 校验存储配置范围。
    pub const fn validate(&self) -> Result<(), I18nFontFallbackStoreError> {
        if self.max_history == 0 || self.max_history > I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT {
            return Err(I18nFontFallbackStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_FONT_FALLBACK_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT
        {
            return Err(I18nFontFallbackStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: I18N_FONT_FALLBACK_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入选项（用于集成测试与崩溃恢复验证）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum I18nFontFallbackFaultInjection {
    /// 正常执行，不注入故障。
    #[default]
    None,
    /// 在临时文件写入并落盘后、原子替换生效前中止。
    FailBeforeReplace,
    /// 在 `.bak` 备份完成后、原子替换期间失败并立即从 `.bak` 回滚。
    FailDuringReplaceRollback,
    /// 模拟进程在替换中半写崩溃：保留 `.tmp` 与 `.bak` 并将主目标截断损坏，等待恢复。
    SimulateHalfWriteCrash,
}

/// 历史快照索引摘要条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackSnapshotSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 默认回退语言。
    pub default_locale: String,
    /// 区域语言策略总数。
    pub locale_count: usize,
    /// 全部区域回退链中的字体条目总数。
    pub total_fallback_entries: usize,
    /// 字形覆盖率诊断记录总数。
    pub diagnostic_count: usize,
    /// 当前快照的最低字形覆盖率基点（`0..=10_000`）。
    pub min_coverage_bps: u32,
    /// 策略主体摘要。
    pub policy_blake3_hex: String,
    /// 整档快照摘要。
    pub content_blake3_hex: String,
}

impl I18nFontFallbackSnapshotSummary {
    fn from_snapshot(snapshot: &I18nFontFallbackPolicySnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            default_locale: snapshot.default_locale.clone(),
            locale_count: snapshot.locale_policies.len(),
            total_fallback_entries: snapshot.total_fallback_entries(),
            diagnostic_count: snapshot.coverage_diagnostics.len(),
            min_coverage_bps: snapshot.min_coverage_bps(),
            policy_blake3_hex: snapshot.policy_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存快照后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackSaveReport {
    /// 新保存并生效的逻辑快照序号。
    pub saved_seq: u64,
    /// 保存前处于激活状态的逻辑序号（首次保存为 `None`）。
    pub previous_active_seq: Option<u64>,
    /// 策略主体 BLAKE3 摘要。
    pub policy_blake3_hex: String,
    /// 整档快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 本次因超出 `max_history` 被确定性淘汰的最旧历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
    /// 保存后磁盘保留的历史版本总数。
    pub retained_history_count: usize,
}

/// 回滚至历史版本后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackRollbackReport {
    /// 回滚前的激活逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后生效的历史逻辑序号。
    pub restored_seq: u64,
    /// 回滚后生效快照的策略主体摘要。
    pub policy_blake3_hex: String,
    /// 回滚后生效快照的整档摘要。
    pub content_blake3_hex: String,
}

/// 损坏/篡改文件的隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackQuarantineRecord {
    /// 原损坏文件路径。
    pub original_path: String,
    /// 隔离后的目标文件路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的错误码。
    pub error_code: &'static str,
    /// 触发隔离的诊断原因。
    pub reason: String,
}

/// 恢复来源枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nFontFallbackRecoverySource {
    /// 主激活文件本身健康完整，无需恢复。
    PrimaryIntact,
    /// 磁盘无激活快照且无历史可恢复（空库）。
    Empty,
    /// 从 `.bak` 备份文件无损恢复。
    BackupFile,
    /// 隔离损坏主文件后降级恢复至最新有效历史版本。
    LatestValidHistory,
    /// 隔离损坏主文件后无有效备份或历史，安全降级为空状态。
    DegradedToEmpty,
}

/// 启动或损坏检测后的恢复报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackRecoveryReport {
    /// 激活快照恢复结果来源。
    pub active_recovery_source: I18nFontFallbackRecoverySource,
    /// 恢复后生效的逻辑序号（空库或降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表（升序）。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<I18nFontFallbackQuarantineRecord>,
    /// 因超出 `max_quarantine_files` 被淘汰的旧隔离文件名列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
}

impl I18nFontFallbackRecoveryReport {
    /// 返回本次恢复是否执行了任何清理、恢复或隔离动作。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                I18nFontFallbackRecoverySource::BackupFile
                    | I18nFontFallbackRecoverySource::LatestValidHistory
                    | I18nFontFallbackRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载激活快照的返回结果（含自动损坏隔离与降级恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackSafeLoadOutcome {
    /// 最终可用的激活快照（空库或全部损坏降级时为 `None`）。
    pub snapshot: Option<I18nFontFallbackPolicySnapshot>,
    /// 若触发自动恢复/隔离则包含详细恢复报告。
    pub recovery_report: Option<I18nFontFallbackRecoveryReport>,
}

/// 多语言字体回退链与字形覆盖策略原子存储引擎。
#[derive(Debug, Clone)]
pub struct I18nFontFallbackStore {
    root: PathBuf,
    config: I18nFontFallbackStoreConfig,
}

impl I18nFontFallbackStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: I18nFontFallbackStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: I18nFontFallbackStoreConfig,
    ) -> Result<Self, I18nFontFallbackStoreError> {
        config.validate()?;
        Ok(Self {
            root: root.into(),
            config,
        })
    }

    /// 返回存储根目录。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回当前生效的存储配置。
    #[must_use]
    pub const fn config(&self) -> I18nFontFallbackStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{I18N_FONT_FALLBACK_FILE_EXTENSION}"
        ))
    }

    /// 原子保存并激活新的多语言字体回退策略快照，并维护有界历史版本环。
    pub fn save_snapshot(
        &self,
        snapshot: &I18nFontFallbackPolicySnapshot,
    ) -> Result<I18nFontFallbackSaveReport, I18nFontFallbackStoreError> {
        self.save_snapshot_with_fault(snapshot, I18nFontFallbackFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nFontFallbackPolicySnapshot,
        fault: I18nFontFallbackFaultInjection,
    ) -> Result<I18nFontFallbackSaveReport, I18nFontFallbackStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(I18nFontFallbackStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        // 1. 先原子落盘历史快照文件并回读校验
        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        // 2. 再原子替换当前激活快照（含 .bak 备份、故障注入与回读校验）
        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_digest = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_i18n_font_fallback_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_i18n_font_fallback_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.content_blake3_hex != expected_digest
                {
                    return Err(I18nFontFallbackStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={expected_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, I18nFontFallbackStoreError::RolledBack { .. }) && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        // 3. 按最旧逻辑序号确定性裁剪超限历史版本（绝不裁剪刚激活的版本）
        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(I18nFontFallbackSaveReport {
            saved_seq: snapshot.snapshot_seq,
            previous_active_seq,
            policy_blake3_hex: snapshot.policy_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
            retained_history_count,
        })
    }

    /// 严格加载当前生效的激活快照（若文件损坏或被篡改直接返回错误，不修改磁盘）。
    pub fn load_active(
        &self,
    ) -> Result<Option<I18nFontFallbackPolicySnapshot>, I18nFontFallbackStoreError> {
        let active_path = self.active_snapshot_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot(&active_path, None)?;
        Ok(Some(snapshot))
    }

    /// 安全加载当前激活快照：若文件损坏、篡改或 schema 不兼容，自动隔离坏文件并安全降级恢复。
    pub fn load_active_safe(
        &self,
    ) -> Result<I18nFontFallbackSafeLoadOutcome, I18nFontFallbackStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(I18nFontFallbackSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(I18nFontFallbackSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(I18nFontFallbackSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(I18nFontFallbackSafeLoadOutcome {
                    snapshot,
                    recovery_report: Some(report),
                })
            }
        }
    }

    /// 按逻辑序号加载指定历史快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<I18nFontFallbackPolicySnapshot, I18nFontFallbackStoreError> {
        if sequence == 0 {
            return Err(I18nFontFallbackStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(I18nFontFallbackStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 列出有界历史版本环中当前保留的所有有效快照索引摘要（按逻辑序号严格升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<I18nFontFallbackSnapshotSummary>, I18nFontFallbackStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(I18nFontFallbackSnapshotSummary::from_snapshot(&snapshot));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效策略至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<I18nFontFallbackRollbackReport, I18nFontFallbackStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, I18nFontFallbackFaultInjection::None)
    }

    /// 带确定性故障注入的原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: I18nFontFallbackFaultInjection,
    ) -> Result<I18nFontFallbackRollbackReport, I18nFontFallbackStoreError> {
        if target_seq == 0 {
            return Err(I18nFontFallbackStoreError::InvalidSequence {
                sequence: target_seq,
            });
        }
        let target_snapshot = self.load_history_sequence(target_seq)?;
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let expected_digest = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_i18n_font_fallback_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_i18n_font_fallback_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq || parsed.content_blake3_hex != expected_digest
                {
                    return Err(I18nFontFallbackStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={target_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(I18nFontFallbackRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            policy_blake3_hex: target_snapshot.policy_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 直接对比历史环中任意两个逻辑序号快照的字体回退链与字形覆盖率差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nFontFallbackPolicyDiff, I18nFontFallbackStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_i18n_font_fallback_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(&self) -> Result<Vec<String>, I18nFontFallbackStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir)
            .map_err(|err| I18nFontFallbackStoreError::io("read_quarantine_dir", &q_dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                I18nFontFallbackStoreError::io("read_quarantine_entry", &q_dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// 幂等启动恢复与损坏隔离：
    /// 1. 清理残留 `.tmp` 临时文件；
    /// 2. 扫描历史目录，隔离损坏/篡改文件并尽可能从 `.bak` 恢复；
    /// 3. 校验当前激活快照，若损坏/篡改则自动隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 -> 安全空状态降级恢复。
    pub fn recover(&self) -> Result<I18nFontFallbackRecoveryReport, I18nFontFallbackStoreError> {
        let mut report = I18nFontFallbackRecoveryReport {
            active_recovery_source: I18nFontFallbackRecoverySource::Empty,
            active_seq: None,
            removed_temp_files: Vec::new(),
            cleaned_backups: Vec::new(),
            restored_history_sequences: Vec::new(),
            quarantined_files: Vec::new(),
            pruned_quarantine_files: Vec::new(),
        };

        if !self.root.exists() {
            return Ok(report);
        }

        // 1. 清理根目录与历史目录残留的 .tmp 文件
        cleanup_temp_files_in_dir(&self.root, &mut report.removed_temp_files)?;
        let history_dir = self.history_dir();
        if history_dir.exists() {
            cleanup_temp_files_in_dir(&history_dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

        // 2. 扫描并修复/隔离历史快照文件
        if history_dir.exists() {
            let candidate_seqs = collect_candidate_history_sequences(&history_dir)?;
            for seq in candidate_seqs {
                let primary_path = self.history_snapshot_path(seq);
                let bak_path = backup_path_for(&primary_path);
                let primary_exists = primary_path.exists();
                let bak_exists = bak_path.exists();

                let primary_check = if primary_exists {
                    Some(read_and_validate_snapshot(&primary_path, Some(seq)))
                } else {
                    None
                };

                match primary_check {
                    Some(Ok(_)) => {
                        if bak_exists {
                            fs::remove_file(&bak_path).map_err(|err| {
                                I18nFontFallbackStoreError::io(
                                    "remove_stale_history_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.cleaned_backups.push(bak_path.display().to_string());
                        }
                    }
                    Some(Err(primary_err)) => {
                        let rec = self.quarantine_corrupted_file(&primary_path, &primary_err)?;
                        report.quarantined_files.push(rec);

                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        I18nFontFallbackStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        I18nFontFallbackStoreError::io(
                                            "remove_restored_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                    None => {
                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        I18nFontFallbackStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        I18nFontFallbackStoreError::io(
                                            "remove_restored_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. 校验、隔离并安全降级恢复当前激活快照
        let active_path = self.active_snapshot_path();
        let active_bak = self.active_backup_path();
        let active_exists = active_path.exists();
        let active_bak_exists = active_bak.exists();

        let active_check = if active_exists {
            Some(read_and_validate_snapshot(&active_path, None))
        } else {
            None
        };

        match active_check {
            Some(Ok(valid_active)) => {
                if active_bak_exists {
                    fs::remove_file(&active_bak).map_err(|err| {
                        I18nFontFallbackStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = I18nFontFallbackRecoverySource::PrimaryIntact;
                report.active_seq = Some(valid_active.snapshot_seq);
            }
            Some(Err(active_err)) => {
                let rec = self.quarantine_corrupted_file(&active_path, &active_err)?;
                report.quarantined_files.push(rec);
                self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
            }
            None => {
                if active_bak_exists {
                    self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
                } else {
                    report.active_recovery_source = I18nFontFallbackRecoverySource::Empty;
                    report.active_seq = None;
                }
            }
        }

        report.cleaned_backups.sort();
        report.restored_history_sequences.sort();
        report.pruned_quarantine_files = self.prune_quarantine()?;
        Ok(report)
    }

    fn restore_active_fallback(
        &self,
        active_path: &Path,
        active_bak: &Path,
        report: &mut I18nFontFallbackRecoveryReport,
    ) -> Result<(), I18nFontFallbackStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        I18nFontFallbackStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        I18nFontFallbackStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source = I18nFontFallbackRecoverySource::BackupFile;
                    report.active_seq = Some(valid_bak.snapshot_seq);
                    return Ok(());
                }
                Err(bak_err) => {
                    let rec = self.quarantine_corrupted_file(active_bak, &bak_err)?;
                    report.quarantined_files.push(rec);
                }
            }
        }

        let history_dir = self.history_dir();
        if history_dir.exists() {
            let seqs = list_history_sequences_in_dir(&history_dir)?;
            for &seq in seqs.iter().rev() {
                let hist_path = self.history_snapshot_path(seq);
                if let Ok(valid_hist) = read_and_validate_snapshot(&hist_path, Some(seq)) {
                    let hist_bytes = fs::read(&hist_path).map_err(|err| {
                        I18nFontFallbackStoreError::io("read_fallback_history", &hist_path, &err)
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        I18nFontFallbackRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = I18nFontFallbackRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &I18nFontFallbackStoreError,
    ) -> Result<I18nFontFallbackQuarantineRecord, I18nFontFallbackStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            I18nFontFallbackStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            I18nFontFallbackStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name =
            format!("{base_name}.corrupt.{short_hash}{I18N_FONT_FALLBACK_QUARANTINE_SUFFIX}");
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            I18nFontFallbackStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(I18nFontFallbackQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), I18nFontFallbackStoreError> {
        fs::create_dir_all(&self.root)
            .map_err(|err| I18nFontFallbackStoreError::io("create_store_root", &self.root, &err))?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            I18nFontFallbackStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, I18nFontFallbackStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        if seqs.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let excess = seqs.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for seq in seqs {
            if pruned.len() >= excess {
                break;
            }
            if protected_seq == Some(seq) {
                continue;
            }
            let path = self.history_snapshot_path(seq);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    I18nFontFallbackStoreError::io("prune_old_history_snapshot", &path, &err)
                })?;
            }
            let bak = backup_path_for(&path);
            if bak.exists() {
                let _ = fs::remove_file(&bak);
            }
            pruned.push(seq);
        }
        Ok(pruned)
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, I18nFontFallbackStoreError> {
        let names = self.list_quarantined_files()?;
        if names.len() <= self.config.max_quarantine_files {
            return Ok(Vec::new());
        }
        let excess = names.len() - self.config.max_quarantine_files;
        let q_dir = self.quarantine_dir();
        let mut pruned = Vec::with_capacity(excess);
        for name in names.into_iter().take(excess) {
            let path = q_dir.join(&name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    I18nFontFallbackStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 将多语言字体回退策略快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_i18n_font_fallback_snapshot_ron(
    snapshot: &I18nFontFallbackPolicySnapshot,
) -> Result<String, I18nFontFallbackStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_i18n_font_fallback_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将多语言字体回退策略快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_i18n_font_fallback_snapshot_ron_into(
    snapshot: &I18nFontFallbackPolicySnapshot,
    out: &mut String,
) -> Result<(), I18nFontFallbackStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        I18nFontFallbackStoreError::RonCodec {
            context: format!("serialize snapshot seq {}", snapshot.snapshot_seq),
            message: err.to_string(),
        }
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 从 RON 字符串严格解析并校验多语言字体回退策略快照。
pub fn parse_i18n_font_fallback_snapshot_ron_str(
    input: &str,
) -> Result<I18nFontFallbackPolicySnapshot, I18nFontFallbackStoreError> {
    if input.len() > I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "i18n_font_fallback_policy_snapshot")?;
    let snapshot: I18nFontFallbackPolicySnapshot =
        ron::from_str(input).map_err(|err| I18nFontFallbackStoreError::RonCodec {
            context: String::from("i18n_font_fallback_policy_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验多语言字体回退策略快照。
pub fn parse_i18n_font_fallback_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nFontFallbackPolicySnapshot, I18nFontFallbackStoreError> {
    if bytes.len() > I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| I18nFontFallbackStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_i18n_font_fallback_snapshot_ron_str(text)
}

/// 将多语言字体回退策略快照序列化为规范 LF 结尾 JSON 字符串。
pub fn to_canonical_i18n_font_fallback_snapshot_json(
    snapshot: &I18nFontFallbackPolicySnapshot,
) -> Result<String, I18nFontFallbackStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_i18n_font_fallback_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将多语言字体回退策略快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_i18n_font_fallback_snapshot_json_into(
    snapshot: &I18nFontFallbackPolicySnapshot,
    out: &mut String,
) -> Result<(), I18nFontFallbackStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);
    write_indent(out, 2);
    out.push_str("\"default_locale\": ");
    write_json_string(out, &snapshot.default_locale);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"locale_policies\": ");
    write_locale_policies_json(out, &snapshot.locale_policies, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"coverage_diagnostics\": ");
    write_coverage_diagnostics_json(out, &snapshot.coverage_diagnostics, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &snapshot.tags, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &snapshot.metadata, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"policy_blake3_hex\": ");
    write_json_string(out, &snapshot.policy_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push('\n');
    out.push_str("}\n");
    Ok(())
}

/// 从 JSON 字符串严格解析并校验多语言字体回退策略快照。
pub fn parse_i18n_font_fallback_snapshot_json_str(
    input: &str,
) -> Result<I18nFontFallbackPolicySnapshot, I18nFontFallbackStoreError> {
    if input.len() > I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "i18n_font_fallback_policy_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验多语言字体回退策略快照。
pub fn parse_i18n_font_fallback_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nFontFallbackPolicySnapshot, I18nFontFallbackStoreError> {
    if bytes.len() > I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_FONT_FALLBACK_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| I18nFontFallbackStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_i18n_font_fallback_snapshot_json_str(text)
}

/// 校验并规范化虚拟字体资产路径（拒绝绝对路径、路径穿越、反斜杠、空段、控制字符与保留命名空间）。
pub fn validate_i18n_font_virtual_path(
    raw_path: &str,
) -> Result<String, I18nFontFallbackStoreError> {
    normalize_and_validate_virtual_path("virtual_path", raw_path)
}

fn normalize_and_validate_virtual_path(
    field: &'static str,
    raw_path: &str,
) -> Result<String, I18nFontFallbackStoreError> {
    if raw_path.is_empty() {
        return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("virtual path must not be empty"),
        });
    }
    if raw_path.len() > MAX_VIRTUAL_PATH_LEN {
        return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: format!("virtual path exceeds max length {MAX_VIRTUAL_PATH_LEN}"),
        });
    }
    if raw_path.contains('\\') {
        return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("backslashes are forbidden in virtual paths"),
        });
    }
    if raw_path.starts_with('/') || raw_path.ends_with('/') {
        return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("leading or trailing `/` is forbidden"),
        });
    }
    if raw_path.chars().any(|ch| ch.is_control() || ch == '\0') {
        return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("control characters are forbidden"),
        });
    }
    if raw_path.contains(':') {
        return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("drive letters or `:` are forbidden"),
        });
    }

    let mut segments = Vec::new();
    for segment in raw_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(I18nFontFallbackStoreError::InvalidVirtualPath {
                field,
                raw_path: raw_path.to_owned(),
                reason: format!("forbidden path segment `{segment}`"),
            });
        }
        segments.push(segment);
    }

    let normalized = segments.join("/");
    for prefix in RESERVED_VIRTUAL_PATH_PREFIXES {
        if normalized.starts_with(prefix) {
            return Err(I18nFontFallbackStoreError::ReservedVirtualPath {
                field,
                path: normalized,
            });
        }
    }
    Ok(normalized)
}

fn validate_policy_locale(
    field: &'static str,
    raw: &str,
) -> Result<String, I18nFontFallbackStoreError> {
    validate_bcp47_locale(raw, field).map_err(|err| I18nFontFallbackStoreError::InvalidLocale {
        field,
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_font_family(
    field: &'static str,
    family: &str,
) -> Result<(), I18nFontFallbackStoreError> {
    if family.is_empty() {
        return Err(I18nFontFallbackStoreError::InvalidFontEntry {
            field,
            reason: String::from("font family must not be empty"),
        });
    }
    if family.len() > MAX_FONT_FAMILY_LEN {
        return Err(I18nFontFallbackStoreError::InvalidFontEntry {
            field,
            reason: format!("font family exceeds max length {MAX_FONT_FAMILY_LEN}"),
        });
    }
    if family.trim() != family {
        return Err(I18nFontFallbackStoreError::InvalidFontEntry {
            field,
            reason: String::from("font family must not have leading or trailing whitespace"),
        });
    }
    if family.chars().any(char::is_control) {
        return Err(I18nFontFallbackStoreError::InvalidFontEntry {
            field,
            reason: String::from("font family must not contain control characters"),
        });
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), I18nFontFallbackStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(I18nFontFallbackStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), I18nFontFallbackStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(I18nFontFallbackStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(I18nFontFallbackStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(I18nFontFallbackStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), I18nFontFallbackStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(I18nFontFallbackStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(I18nFontFallbackStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(I18nFontFallbackStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(I18nFontFallbackStoreError::InvalidMetadataField {
                field: "metadata",
                reason: String::from("metadata key/value must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn compute_diff_blake3_hex(diff: &I18nFontFallbackPolicyDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_policy_blake3_hex);
    encode_str(&mut scratch, &diff.to_policy_blake3_hex);
    encode_len(&mut scratch, diff.added_locale_count);
    encode_len(&mut scratch, diff.removed_locale_count);
    encode_len(&mut scratch, diff.modified_locale_count);
    encode_len(&mut scratch, diff.unchanged_locale_count);

    encode_len(&mut scratch, diff.locale_policy_diffs.len());
    for item in &diff.locale_policy_diffs {
        encode_str(&mut scratch, &item.locale_tag);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(p) => {
                scratch.push(1);
                encode_locale_policy(&mut scratch, p);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(p) => {
                scratch.push(1);
                encode_locale_policy(&mut scratch, p);
            }
            None => scratch.push(0),
        }
        encode_len(&mut scratch, item.added_fonts.len());
        for f in &item.added_fonts {
            encode_str(&mut scratch, f);
        }
        encode_len(&mut scratch, item.removed_fonts.len());
        for f in &item.removed_fonts {
            encode_str(&mut scratch, f);
        }
        scratch.push(u8::from(item.reordered));
    }

    encode_len(&mut scratch, diff.coverage_diffs.len());
    for item in &diff.coverage_diffs {
        encode_str(&mut scratch, &item.locale_tag);
        scratch.push(item.script_profile.digest_tag());
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(d) => {
                scratch.push(1);
                encode_coverage_diagnostic(&mut scratch, d);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(d) => {
                scratch.push(1);
                encode_coverage_diagnostic(&mut scratch, d);
            }
            None => scratch.push(0),
        }
        encode_i64(&mut scratch, item.covered_codepoints_delta);
        encode_i64(&mut scratch, item.missing_codepoints_delta);
        encode_i32(&mut scratch, item.coverage_bps_delta);
    }

    encode_hex(blake3::hash(&scratch).as_bytes())
}

fn encode_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_font_entry(out: &mut Vec<u8>, entry: &I18nFontFallbackEntry) {
    encode_str(out, &entry.font_family);
    encode_str(out, &entry.asset_virtual_path);
    out.push(entry.script_profile.digest_tag());
    out.push(entry.role.digest_tag());
    encode_u16(out, entry.weight_class);
    encode_u32(out, entry.size_adjust_bps);
    encode_str(out, &entry.font_blake3_hex);
    encode_u32(out, entry.glyph_count);
}

fn encode_locale_policy(out: &mut Vec<u8>, policy: &I18nLocaleFontPolicy) {
    encode_str(out, &policy.locale_tag);
    out.push(policy.primary_script.digest_tag());
    out.push(u8::from(policy.is_rtl));
    encode_u32(out, policy.min_acceptable_coverage_bps);
    encode_len(out, policy.fallback_chain.len());
    for entry in &policy.fallback_chain {
        encode_font_entry(out, entry);
    }
}

fn encode_coverage_diagnostic(out: &mut Vec<u8>, diag: &I18nGlyphCoverageDiagnostic) {
    encode_str(out, &diag.locale_tag);
    out.push(diag.script_profile.digest_tag());
    encode_u32(out, diag.required_codepoints);
    encode_u32(out, diag.covered_codepoints);
    encode_u32(out, diag.missing_codepoints);
    encode_u32(out, diag.coverage_bps);
    encode_len(out, diag.sample_missing_codepoints.len());
    for &cp in &diag.sample_missing_codepoints {
        encode_u32(out, cp);
    }
    out.push(diag.status.digest_tag());
    encode_len(out, diag.resolved_by_fonts.len());
    for family in &diag.resolved_by_fonts {
        encode_str(out, family);
    }
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<I18nFontFallbackPolicySnapshot, I18nFontFallbackStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| I18nFontFallbackStoreError::io("read_snapshot", path, &err))?;
    let ctx = path.display().to_string();
    let snapshot = parse_i18n_font_fallback_snapshot_ron_bytes(&bytes, &ctx)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(I18nFontFallbackStoreError::IntegrityMismatch {
            context: ctx,
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_FONT_FALLBACK_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), I18nFontFallbackStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nFontFallbackStoreError::io("read_dir_for_tmp_cleanup", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| I18nFontFallbackStoreError::io("read_tmp_cleanup_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(I18N_FONT_FALLBACK_TEMP_SUFFIX)
        {
            fs::remove_file(&path)
                .map_err(|err| I18nFontFallbackStoreError::io("remove_stale_tmp", &path, &err))?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, I18nFontFallbackStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nFontFallbackStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| I18nFontFallbackStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(I18N_FONT_FALLBACK_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    seqs.dedup();
    Ok(seqs)
}

fn collect_candidate_history_sequences(
    dir: &Path,
) -> Result<BTreeSet<u64>, I18nFontFallbackStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!("{I18N_FONT_FALLBACK_FILE_EXTENSION}{I18N_FONT_FALLBACK_BACKUP_SUFFIX}");
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nFontFallbackStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| I18nFontFallbackStoreError::io("scan_history_entry", dir, &err))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&bak_ext))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        } else if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(I18N_FONT_FALLBACK_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        }
    }
    Ok(seqs)
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, I18nFontFallbackStoreError> {
    let mut temp = Builder::new()
        .prefix(".i18n-font-fallback-")
        .suffix(I18N_FONT_FALLBACK_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| I18nFontFallbackStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| I18nFontFallbackStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| I18nFontFallbackStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), I18nFontFallbackStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    I18nFontFallbackStoreError::io("sync_target_file", target, &err)
                })?;
                return Ok(());
            }
            Err(err) => {
                if attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS
                    && matches!(
                        err.error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    temp = err.file;
                    continue;
                }
                return Err(I18nFontFallbackStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(I18nFontFallbackStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(target: &Path, bytes: &[u8]) -> Result<(), I18nFontFallbackStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| I18nFontFallbackStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nFontFallbackStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: I18nFontFallbackFaultInjection,
    verify_readback: F,
) -> Result<(), I18nFontFallbackStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), I18nFontFallbackStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| I18nFontFallbackStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nFontFallbackStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == I18nFontFallbackFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(I18nFontFallbackStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    let bak_path = backup_path_for(target);
    let previous_bytes = match fs::read(target) {
        Ok(bytes) => {
            atomic_write_new_file(&bak_path, &bytes)?;
            Some(bytes)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(I18nFontFallbackStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == I18nFontFallbackFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            I18nFontFallbackStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            I18nFontFallbackStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(I18nFontFallbackStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == I18nFontFallbackFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nFontFallbackStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nFontFallbackStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| I18nFontFallbackStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nFontFallbackStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            I18nFontFallbackStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), I18nFontFallbackStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            I18nFontFallbackStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            I18nFontFallbackStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), I18nFontFallbackStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            I18nFontFallbackStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => I18nFontFallbackStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_font_entry_json(out: &mut String, entry: &I18nFontFallbackEntry, indent: usize) {
    out.push_str("{\n");

    write_indent(out, indent + 2);
    out.push_str("\"font_family\": ");
    write_json_string(out, &entry.font_family);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"asset_virtual_path\": ");
    write_json_string(out, &entry.asset_virtual_path);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"script_profile\": ");
    write_json_string(out, entry.script_profile.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"role\": ");
    write_json_string(out, entry.role.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"weight_class\": {},", entry.weight_class);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"size_adjust_bps\": {},", entry.size_adjust_bps);

    write_indent(out, indent + 2);
    out.push_str("\"font_blake3_hex\": ");
    write_json_string(out, &entry.font_blake3_hex);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"glyph_count\": {}", entry.glyph_count);

    write_indent(out, indent);
    out.push('}');
}

fn write_locale_policies_json(
    out: &mut String,
    policies: &BTreeMap<String, I18nLocaleFontPolicy>,
    indent: usize,
) {
    if policies.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = policies.len();
    for (idx, (locale_key, policy)) in policies.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, locale_key);
        out.push_str(": {\n");

        write_indent(out, indent + 4);
        out.push_str("\"locale_tag\": ");
        write_json_string(out, &policy.locale_tag);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"primary_script\": ");
        write_json_string(out, policy.primary_script.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"is_rtl\": {},", policy.is_rtl);

        write_indent(out, indent + 4);
        let _ = writeln!(
            out,
            "\"min_acceptable_coverage_bps\": {},",
            policy.min_acceptable_coverage_bps
        );

        write_indent(out, indent + 4);
        out.push_str("\"fallback_chain\": [\n");
        let chain_len = policy.fallback_chain.len();
        for (c_idx, entry) in policy.fallback_chain.iter().enumerate() {
            write_indent(out, indent + 6);
            write_font_entry_json(out, entry, indent + 6);
            if c_idx + 1 < chain_len {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 4);
        out.push_str("]\n");

        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_coverage_diagnostics_json(
    out: &mut String,
    diagnostics: &[I18nGlyphCoverageDiagnostic],
    indent: usize,
) {
    if diagnostics.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = diagnostics.len();
    for (idx, diag) in diagnostics.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");

        write_indent(out, indent + 4);
        out.push_str("\"locale_tag\": ");
        write_json_string(out, &diag.locale_tag);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"script_profile\": ");
        write_json_string(out, diag.script_profile.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(
            out,
            "\"required_codepoints\": {},",
            diag.required_codepoints
        );

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"covered_codepoints\": {},", diag.covered_codepoints);

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"missing_codepoints\": {},", diag.missing_codepoints);

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"coverage_bps\": {},", diag.coverage_bps);

        write_indent(out, indent + 4);
        out.push_str("\"sample_missing_codepoints\": ");
        write_u32_set_json(out, &diag.sample_missing_codepoints, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"status\": ");
        write_json_string(out, diag.status.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"resolved_by_fonts\": ");
        write_string_slice_json(out, &diag.resolved_by_fonts, indent + 4);
        out.push('\n');

        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_u32_set_json(out: &mut String, values: &BTreeSet<u32>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = values.len();
    for (idx, value) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        let _ = write!(out, "{value}");
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_slice_json(out: &mut String, values: &[String], indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = values.len();
    for (idx, value) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, value);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = values.len();
    for (idx, value) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, value);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_json_string(out, value);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

#[derive(Debug, Clone)]
enum JsonValue {
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn err(&self, message: impl Into<String>) -> I18nFontFallbackStoreError {
        I18nFontFallbackStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: message.into(),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<JsonValue, I18nFontFallbackStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, I18nFontFallbackStoreError> {
        if depth > self.max_depth {
            return Err(I18nFontFallbackStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(self.err(format!(
                "unexpected token `{}` at byte {}",
                ch as char, self.pos
            ))),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), I18nFontFallbackStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!("invalid JSON literal at byte {}", self.pos)))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, I18nFontFallbackStoreError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err(format!("expected `:` at byte {}", self.pos)));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected `,` or `}}` at byte {}", self.pos))),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, I18nFontFallbackStoreError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value(depth)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected `,` or `]` at byte {}", self.pos))),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, I18nFontFallbackStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err(format!("expected string at byte {}", self.pos)));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                self.err(format!("invalid unicode escape \\u{code:04x}"))
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(
                                self.err(format!("invalid JSON escape `\\{}`", other as char))
                            );
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(
                        self.err(format!("unescaped control character at byte {}", self.pos))
                    );
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in JSON string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, I18nFontFallbackStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| self.err(format!("invalid hex escape `{slice}`")))
    }

    fn parse_int(&mut self) -> Result<JsonValue, I18nFontFallbackStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(self.err(format!("invalid integer at byte {start}")));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        let num = slice
            .parse::<i128>()
            .map_err(|_| self.err(format!("integer out of range `{slice}`")))?;
        Ok(JsonValue::Int(num))
    }
}

fn json_err(context: &str, message: impl Into<String>) -> I18nFontFallbackStoreError {
    I18nFontFallbackStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, I18nFontFallbackStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), I18nFontFallbackStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown field `{key}`")));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, I18nFontFallbackStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a str, I18nFontFallbackStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(field, "expected string")),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, I18nFontFallbackStoreError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(field, "expected boolean")),
    }
}

fn expect_u16(value: &JsonValue, field: &str) -> Result<u16, I18nFontFallbackStoreError> {
    match value {
        JsonValue::Int(n) => u16::try_from(*n).map_err(|_| json_err(field, "invalid u16")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, I18nFontFallbackStoreError> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(field, "invalid u32")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, I18nFontFallbackStoreError> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(field, "invalid u64")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_array<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a [JsonValue], I18nFontFallbackStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(field, "expected array")),
    }
}

fn decode_font_entry_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nFontFallbackEntry, I18nFontFallbackStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "font_family",
            "asset_virtual_path",
            "script_profile",
            "role",
            "weight_class",
            "size_adjust_bps",
            "font_blake3_hex",
            "glyph_count",
        ],
        context,
    )?;
    Ok(I18nFontFallbackEntry {
        font_family: expect_str(req_field(obj, "font_family", context)?, "font_family")?.to_owned(),
        asset_virtual_path: expect_str(
            req_field(obj, "asset_virtual_path", context)?,
            "asset_virtual_path",
        )?
        .to_owned(),
        script_profile: I18nFontScriptProfile::from_json_str(
            expect_str(req_field(obj, "script_profile", context)?, "script_profile")?,
            context,
        )?,
        role: I18nFontFallbackRole::from_json_str(
            expect_str(req_field(obj, "role", context)?, "role")?,
            context,
        )?,
        weight_class: expect_u16(req_field(obj, "weight_class", context)?, "weight_class")?,
        size_adjust_bps: expect_u32(
            req_field(obj, "size_adjust_bps", context)?,
            "size_adjust_bps",
        )?,
        font_blake3_hex: expect_str(
            req_field(obj, "font_blake3_hex", context)?,
            "font_blake3_hex",
        )?
        .to_owned(),
        glyph_count: expect_u32(req_field(obj, "glyph_count", context)?, "glyph_count")?,
    })
}

fn decode_locale_policy_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nLocaleFontPolicy, I18nFontFallbackStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "locale_tag",
            "primary_script",
            "is_rtl",
            "min_acceptable_coverage_bps",
            "fallback_chain",
        ],
        context,
    )?;
    let chain_arr = expect_array(req_field(obj, "fallback_chain", context)?, "fallback_chain")?;
    let mut fallback_chain = Vec::with_capacity(chain_arr.len());
    for item in chain_arr {
        fallback_chain.push(decode_font_entry_json(item, "fallback_chain[]")?);
    }
    Ok(I18nLocaleFontPolicy {
        locale_tag: expect_str(req_field(obj, "locale_tag", context)?, "locale_tag")?.to_owned(),
        primary_script: I18nFontScriptProfile::from_json_str(
            expect_str(req_field(obj, "primary_script", context)?, "primary_script")?,
            context,
        )?,
        is_rtl: expect_bool(req_field(obj, "is_rtl", context)?, "is_rtl")?,
        min_acceptable_coverage_bps: expect_u32(
            req_field(obj, "min_acceptable_coverage_bps", context)?,
            "min_acceptable_coverage_bps",
        )?,
        fallback_chain,
    })
}

fn decode_coverage_diagnostic_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nGlyphCoverageDiagnostic, I18nFontFallbackStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "locale_tag",
            "script_profile",
            "required_codepoints",
            "covered_codepoints",
            "missing_codepoints",
            "coverage_bps",
            "sample_missing_codepoints",
            "status",
            "resolved_by_fonts",
        ],
        context,
    )?;

    let sample_arr = expect_array(
        req_field(obj, "sample_missing_codepoints", context)?,
        "sample_missing_codepoints",
    )?;
    let mut sample_missing_codepoints = BTreeSet::new();
    for item in sample_arr {
        sample_missing_codepoints.insert(expect_u32(item, "sample_missing_codepoints[]")?);
    }

    let fonts_arr = expect_array(
        req_field(obj, "resolved_by_fonts", context)?,
        "resolved_by_fonts",
    )?;
    let mut resolved_by_fonts = Vec::with_capacity(fonts_arr.len());
    for item in fonts_arr {
        resolved_by_fonts.push(expect_str(item, "resolved_by_fonts[]")?.to_owned());
    }

    Ok(I18nGlyphCoverageDiagnostic {
        locale_tag: expect_str(req_field(obj, "locale_tag", context)?, "locale_tag")?.to_owned(),
        script_profile: I18nFontScriptProfile::from_json_str(
            expect_str(req_field(obj, "script_profile", context)?, "script_profile")?,
            context,
        )?,
        required_codepoints: expect_u32(
            req_field(obj, "required_codepoints", context)?,
            "required_codepoints",
        )?,
        covered_codepoints: expect_u32(
            req_field(obj, "covered_codepoints", context)?,
            "covered_codepoints",
        )?,
        missing_codepoints: expect_u32(
            req_field(obj, "missing_codepoints", context)?,
            "missing_codepoints",
        )?,
        coverage_bps: expect_u32(req_field(obj, "coverage_bps", context)?, "coverage_bps")?,
        sample_missing_codepoints,
        status: I18nGlyphCoverageStatus::from_json_str(
            expect_str(req_field(obj, "status", context)?, "status")?,
            context,
        )?,
        resolved_by_fonts,
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nFontFallbackPolicySnapshot, I18nFontFallbackStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "default_locale",
            "locale_policies",
            "coverage_diagnostics",
            "tags",
            "metadata",
            "policy_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let schema_version = expect_u32(req_field(obj, "schema_version", context)?, "schema_version")?;
    let snapshot_seq = expect_u64(req_field(obj, "snapshot_seq", context)?, "snapshot_seq")?;
    let default_locale =
        expect_str(req_field(obj, "default_locale", context)?, "default_locale")?.to_owned();

    let policies_obj = expect_object(
        req_field(obj, "locale_policies", context)?,
        "locale_policies",
    )?;
    let mut locale_policies = BTreeMap::new();
    for (locale_key, policy_val) in policies_obj {
        let policy = decode_locale_policy_json(policy_val, "locale_policies{}")?;
        locale_policies.insert(locale_key.clone(), policy);
    }

    let diags_arr = expect_array(
        req_field(obj, "coverage_diagnostics", context)?,
        "coverage_diagnostics",
    )?;
    let mut coverage_diagnostics = Vec::with_capacity(diags_arr.len());
    for item in diags_arr {
        coverage_diagnostics.push(decode_coverage_diagnostic_json(
            item,
            "coverage_diagnostics[]",
        )?);
    }

    let tags_arr = expect_array(req_field(obj, "tags", context)?, "tags")?;
    let mut tags = BTreeSet::new();
    for item in tags_arr {
        tags.insert(expect_str(item, "tags[]")?.to_owned());
    }

    let meta_obj = expect_object(req_field(obj, "metadata", context)?, "metadata")?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        metadata.insert(k.clone(), expect_str(v, "metadata.value")?.to_owned());
    }

    let policy_blake3_hex = expect_str(
        req_field(obj, "policy_blake3_hex", context)?,
        "policy_blake3_hex",
    )?
    .to_owned();
    let content_blake3_hex = expect_str(
        req_field(obj, "content_blake3_hex", context)?,
        "content_blake3_hex",
    )?
    .to_owned();

    Ok(I18nFontFallbackPolicySnapshot {
        schema_version,
        snapshot_seq,
        default_locale,
        locale_policies,
        coverage_diagnostics,
        tags,
        metadata,
        policy_blake3_hex,
        content_blake3_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(seed: &[u8]) -> String {
        blake3::hash(seed).to_hex().to_string()
    }

    fn sample_entry(
        family: &str,
        path: &str,
        script: I18nFontScriptProfile,
        role: I18nFontFallbackRole,
        glyphs: u32,
    ) -> I18nFontFallbackEntry {
        I18nFontFallbackEntry::new(
            family,
            path,
            script,
            role,
            400,
            10_000,
            hex_of(family.as_bytes()),
            glyphs,
        )
        .expect("valid font entry")
    }

    #[test]
    fn compute_glyph_coverage_bps_handles_bounds_and_zero() {
        assert_eq!(
            compute_glyph_coverage_bps(0, 0),
            I18N_FONT_FALLBACK_COVERAGE_BPS_SCALE
        );
        assert_eq!(compute_glyph_coverage_bps(0, 100), 0);
        assert_eq!(compute_glyph_coverage_bps(50, 100), 5_000);
        assert_eq!(compute_glyph_coverage_bps(100, 100), 10_000);
        assert_eq!(compute_glyph_coverage_bps(250, 100), 10_000);
    }

    #[test]
    fn font_entry_and_diagnostic_validation_reject_invalid_inputs() {
        assert!(matches!(
            I18nFontFallbackEntry::new(
                " Inter ",
                "fonts/inter.ttf",
                I18nFontScriptProfile::Latin,
                I18nFontFallbackRole::Primary,
                400,
                10_000,
                hex_of(b"inter"),
                1000,
            ),
            Err(I18nFontFallbackStoreError::InvalidFontEntry {
                field: "font_family",
                ..
            })
        ));
        assert!(matches!(
            I18nFontFallbackEntry::new(
                "Inter",
                "../escape/inter.ttf",
                I18nFontScriptProfile::Latin,
                I18nFontFallbackRole::Primary,
                400,
                10_000,
                hex_of(b"inter"),
                1000,
            ),
            Err(I18nFontFallbackStoreError::InvalidVirtualPath { .. })
        ));
        assert!(matches!(
            I18nFontFallbackEntry::new(
                "Inter",
                "engine/internal/inter.ttf",
                I18nFontScriptProfile::Latin,
                I18nFontFallbackRole::Primary,
                400,
                10_000,
                hex_of(b"inter"),
                1000,
            ),
            Err(I18nFontFallbackStoreError::ReservedVirtualPath { .. })
        ));
        assert!(matches!(
            I18nGlyphCoverageDiagnostic::new(
                "zh-Hans-CN",
                I18nFontScriptProfile::Cjk,
                100,
                120,
                BTreeSet::new(),
                I18nGlyphCoverageStatus::Full,
                vec![String::from("Noto Sans CJK SC")],
            ),
            Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic { .. })
        ));
        assert!(matches!(
            I18nGlyphCoverageDiagnostic::new(
                "zh-Hans-CN",
                I18nFontScriptProfile::Cjk,
                100,
                95,
                BTreeSet::from([0x9F99]),
                I18nGlyphCoverageStatus::Full,
                vec![String::from("Noto Sans CJK SC")],
            ),
            Err(I18nFontFallbackStoreError::InvalidCoverageDiagnostic { .. })
        ));
    }

    #[test]
    fn snapshot_cross_order_determinism_and_tamper_detection() {
        let p_en = I18nLocaleFontPolicy::new(
            "en-us",
            I18nFontScriptProfile::Latin,
            false,
            9_900,
            vec![
                sample_entry(
                    "Inter",
                    "fonts/latin/Inter-Regular.ttf",
                    I18nFontScriptProfile::Latin,
                    I18nFontFallbackRole::Primary,
                    2_400,
                ),
                sample_entry(
                    "Noto Color Emoji",
                    "fonts/emoji/NotoColorEmoji.ttf",
                    I18nFontScriptProfile::Emoji,
                    I18nFontFallbackRole::EmojiFallback,
                    3_600,
                ),
            ],
        )
        .expect("en policy");
        let p_ar = I18nLocaleFontPolicy::new(
            "ar-sa",
            I18nFontScriptProfile::Rtl,
            true,
            9_500,
            vec![sample_entry(
                "Noto Naskh Arabic",
                "fonts/rtl/NotoNaskhArabic-Regular.ttf",
                I18nFontScriptProfile::Rtl,
                I18nFontFallbackRole::Primary,
                1_800,
            )],
        )
        .expect("ar policy");

        let d_en = I18nGlyphCoverageDiagnostic::new(
            "en-us",
            I18nFontScriptProfile::Latin,
            200,
            200,
            BTreeSet::new(),
            I18nGlyphCoverageStatus::Full,
            vec![String::from("Inter")],
        )
        .expect("en diag");
        let d_ar = I18nGlyphCoverageDiagnostic::new(
            "ar-sa",
            I18nFontScriptProfile::Rtl,
            400,
            390,
            BTreeSet::from([0x0600, 0x0601]),
            I18nGlyphCoverageStatus::Degraded,
            vec![String::from("Noto Naskh Arabic")],
        )
        .expect("ar diag");

        let s1 = I18nFontFallbackPolicySnapshot::new(
            1,
            "en-us",
            vec![p_en.clone(), p_ar.clone()],
            vec![d_en.clone(), d_ar.clone()],
        )
        .expect("s1");
        let s2 =
            I18nFontFallbackPolicySnapshot::new(1, "EN-US", vec![p_ar, p_en], vec![d_ar, d_en])
                .expect("s2");

        assert_eq!(s1, s2);
        assert_eq!(s1.policy_blake3_hex, s2.policy_blake3_hex);
        assert_eq!(s1.content_blake3_hex, s2.content_blake3_hex);

        let mut tampered = s1.clone();
        tampered.default_locale = String::from("fr-FR");
        assert!(matches!(
            tampered.validate(),
            Err(I18nFontFallbackStoreError::IntegrityMismatch { .. })
        ));
    }
}
