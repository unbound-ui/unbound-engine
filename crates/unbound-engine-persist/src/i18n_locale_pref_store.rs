//! 用户语言与回退链偏好持久化存储引擎（Spec #297）。
//!
//! 本模块为 Spec #297（i18n 本地化管线）提供可审计、抗损坏、确定性的用户本地化偏好存取与事务回滚能力：
//! - 版本化用户语言偏好记录（[`LocalePreferenceRecord`]、[`LocaleTypographyPreferences`]），
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version`、BCP-47 语言标签规范化、
//!   自定义回退链去重与校验、字体/排版参数边界约束；
//! - 修订号与期望前置状态乐观并发控制（[`LocalePrefExpectedState`]），在落盘前严格拦截
//!   并发漂移、修订号回退、缺失前置状态或重复新建冲突；
//! - 基于临时文件 + 回滚日志（[`LocalePrefRollbackJournal`]）的原子保存、确定性故障注入点
//!   （[`LocalePrefFaultInjection`]：覆盖写入前、写入后提交前、提交后校验失败、模拟半写崩溃）
//!   与幂等崩溃恢复接口（[`LocalePrefStore::recover_from_journal`]、
//!   [`recover_locale_pref_from_journal`]）；
//! - 规范 LF RON / JSON 往返解析与 `*_into` 复用缓冲导出接口，配合域隔离 BLAKE3 指纹，
//!   保证跨输入顺序、不同大小写及复用脏缓冲区均逐字节一致。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, compute_content_digest, encode_hex};
use crate::error::PersistError;
use crate::i18n_ron_bundle::{LocRonError, validate_bcp47_locale};
use crate::storage::TEMP_FILE_SUFFIX;

/// 用户语言偏好记录当前支持的模式版本号。
pub const LOCALE_PREF_SCHEMA_VERSION: u32 = 1;

/// 用户语言偏好文件标准扩展名。
pub const LOCALE_PREF_FILE_EXTENSION: &str = ".locale.pref.ron";

/// 目录下默认的用户语言偏好文件名。
pub const LOCALE_PREF_DEFAULT_FILE_NAME: &str = "locale_preferences.ron";

/// 用户语言偏好内容摘要域隔离前缀。
pub const LOCALE_PREF_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:i18n-locale-pref:v1\0";

/// 用户语言偏好回滚日志当前支持的模式版本号。
pub const LOCALE_PREF_JOURNAL_SCHEMA_VERSION: u32 = 1;

/// 用户语言偏好回滚日志标准扩展名。
pub const LOCALE_PREF_JOURNAL_EXTENSION: &str = ".rollback.ron";

/// 用户语言偏好回滚日志内容摘要域隔离前缀。
pub const LOCALE_PREF_JOURNAL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-pref-journal:v1\0";

/// 自定义回退链允许的最大唯一语言数量。
pub const MAX_CUSTOM_FALLBACK_LOCALES: usize = 16;

/// 字体缩放百分比允许下限（50%）。
pub const MIN_FONT_SCALE_PERCENT: u16 = 50;

/// 字体缩放百分比允许上限（300%）。
pub const MAX_FONT_SCALE_PERCENT: u16 = 300;

/// 行高百分比允许下限（100%）。
pub const MIN_LINE_HEIGHT_PERCENT: u16 = 100;

/// 行高百分比允许上限（250%）。
pub const MAX_LINE_HEIGHT_PERCENT: u16 = 250;

/// 字距偏移（千分之 em）允许下限（-0.200 em）。
pub const MIN_LETTER_SPACING_MILLI_EM: i16 = -200;

/// 字距偏移（千分之 em）允许上限（+0.500 em）。
pub const MAX_LETTER_SPACING_MILLI_EM: i16 = 500;

const DIGEST_HEX_LEN: usize = 64;
const MAX_FONT_FAMILY_LEN: usize = 128;
const MAX_TAG_LEN: usize = 64;
const MAX_UPDATED_BY_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 5;

const fn default_true() -> bool {
    true
}

/// 用户语言与回退链偏好持久化存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalePrefError {
    /// 记录或回滚日志模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型（如 `locale_pref` 或 `locale_pref_journal`）。
        kind: String,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 修订号非法（必须 >= 1）。
    InvalidRevision {
        /// 非法修订号值。
        revision: u64,
    },
    /// BCP-47 语言标签非法。
    InvalidLocale {
        /// 出错字段名称。
        field: String,
        /// 原始非法值。
        value: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 语言标签未按 BCP-47 规范大小写格式书写（严格校验模式下拒绝）。
    NonCanonicalLocale {
        /// 出错字段名称。
        field: String,
        /// 实际值。
        actual: String,
        /// 规范化后的期望值。
        canonical: String,
    },
    /// 回退链中包含与主语言相同的标签。
    SelfFallbackLocale {
        /// 冲突的规范化语言标签。
        locale: String,
    },
    /// 回退链中包含重复语言标签（严格校验模式下拒绝）。
    DuplicateFallbackLocale {
        /// 重复的规范化语言标签。
        locale: String,
    },
    /// 自定义回退链超出最大允许长度。
    FallbackChainTooLong {
        /// 实际长度。
        actual: usize,
        /// 允许的最大长度。
        max_allowed: usize,
    },
    /// 字体或排版参数超出合法范围或格式非法。
    InvalidTypography {
        /// 出错字段名称。
        field: String,
        /// 失败原因。
        reason: String,
    },
    /// 扩展标签或来源字段格式非法。
    InvalidMetadataField {
        /// 出错字段名称。
        field: String,
        /// 失败原因。
        reason: String,
    },
    /// 十六进制 BLAKE3 指纹格式非法。
    InvalidDigestHex {
        /// 出错字段名称。
        field: String,
        /// 原始非法值。
        value: String,
    },
    /// 期望目标文件不存在，但磁盘上已存在有效偏好记录。
    AlreadyExists {
        /// 目标文件路径。
        path: String,
        /// 现有记录修订号。
        existing_revision: u64,
        /// 现有记录域隔离 BLAKE3 指纹。
        existing_digest_hex: String,
    },
    /// 期望目标文件已存在（并匹配指定修订号/指纹），但目标文件缺失。
    MissingExpectedState {
        /// 目标文件路径。
        path: String,
        /// 期望修订号。
        expected_revision: Option<u64>,
        /// 期望指纹。
        expected_digest_hex: Option<String>,
    },
    /// 乐观并发校验失败：磁盘当前修订号与期望修订号不一致。
    RevisionConflict {
        /// 调用方期望的当前修订号。
        expected: u64,
        /// 磁盘实际修订号。
        actual: u64,
    },
    /// 乐观并发校验失败：新记录修订号未严格大于磁盘当前修订号。
    NonMonotonicRevision {
        /// 磁盘当前修订号。
        current: u64,
        /// 提议写入的新修订号。
        proposed: u64,
    },
    /// 乐观并发校验失败：磁盘当前记录指纹与期望指纹不一致。
    BaseDigestMismatch {
        /// 期望指纹。
        expected: String,
        /// 实际指纹。
        actual: String,
    },
    /// 目标文件回读校验指纹与预期不一致。
    TargetDigestMismatch {
        /// 期望指纹。
        expected: String,
        /// 实际指纹。
        actual: String,
    },
    /// 输入字节流不是合法 UTF-8。
    InvalidUtf8 {
        /// 文档上下文或文件路径。
        context: String,
        /// 合法 UTF-8 前缀字节数。
        valid_up_to: usize,
        /// 底层 UTF-8 错误消息。
        message: String,
    },
    /// 嵌套深度超过安全上限。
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
    /// 原子保存期间发生故障，已依据回滚日志自动恢复前置状态。
    RolledBack {
        /// 触发回滚的故障原因。
        reason: String,
        /// 目标文件路径。
        target_path: String,
        /// 回滚日志路径。
        journal_path: String,
        /// 恢复后的前置记录指纹（若先前不存在文件则为 `None`）。
        restored_digest_hex: Option<String>,
    },
    /// 故障注入模拟了进程崩溃，回滚日志保留为 `Prepared` 状态以待显式崩溃恢复。
    CrashSimulated {
        /// 故障原因。
        reason: String,
        /// 目标文件路径。
        target_path: String,
        /// 回滚日志路径。
        journal_path: String,
    },
    /// 回滚日志损坏、缺失备份或恢复校验失败。
    RollbackFailed {
        /// 失败原因。
        reason: String,
        /// 回滚日志路径。
        journal_path: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 操作名称。
        operation: String,
        /// 涉及路径。
        path: String,
        /// 错误详情。
        message: String,
    },
}

impl LocalePrefError {
    /// 返回稳定的机器可读错误码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "LOCALE_PREF_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidRevision { .. } => "LOCALE_PREF_INVALID_REVISION",
            Self::InvalidLocale { .. } => "LOCALE_PREF_INVALID_LOCALE",
            Self::NonCanonicalLocale { .. } => "LOCALE_PREF_NON_CANONICAL_LOCALE",
            Self::SelfFallbackLocale { .. } => "LOCALE_PREF_SELF_FALLBACK_LOCALE",
            Self::DuplicateFallbackLocale { .. } => "LOCALE_PREF_DUPLICATE_FALLBACK_LOCALE",
            Self::FallbackChainTooLong { .. } => "LOCALE_PREF_FALLBACK_CHAIN_TOO_LONG",
            Self::InvalidTypography { .. } => "LOCALE_PREF_INVALID_TYPOGRAPHY",
            Self::InvalidMetadataField { .. } => "LOCALE_PREF_INVALID_METADATA_FIELD",
            Self::InvalidDigestHex { .. } => "LOCALE_PREF_INVALID_DIGEST_HEX",
            Self::AlreadyExists { .. } => "LOCALE_PREF_ALREADY_EXISTS",
            Self::MissingExpectedState { .. } => "LOCALE_PREF_MISSING_EXPECTED_STATE",
            Self::RevisionConflict { .. } => "LOCALE_PREF_REVISION_CONFLICT",
            Self::NonMonotonicRevision { .. } => "LOCALE_PREF_NON_MONOTONIC_REVISION",
            Self::BaseDigestMismatch { .. } => "LOCALE_PREF_BASE_DIGEST_MISMATCH",
            Self::TargetDigestMismatch { .. } => "LOCALE_PREF_TARGET_DIGEST_MISMATCH",
            Self::InvalidUtf8 { .. } => "LOCALE_PREF_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "LOCALE_PREF_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "LOCALE_PREF_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "LOCALE_PREF_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "LOCALE_PREF_ROLLED_BACK",
            Self::CrashSimulated { .. } => "LOCALE_PREF_CRASH_SIMULATED",
            Self::RollbackFailed { .. } => "LOCALE_PREF_ROLLBACK_FAILED",
            Self::Io { .. } => "LOCALE_PREF_IO_ERROR",
        }
    }

    fn io(operation: &str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation: operation.to_owned(),
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }
}

impl From<LocRonError> for LocalePrefError {
    fn from(err: LocRonError) -> Self {
        match err {
            LocRonError::InvalidLocale {
                field,
                value,
                reason,
            } => Self::InvalidLocale {
                field,
                value,
                reason,
            },
            other => Self::InvalidLocale {
                field: String::from("locale"),
                value: String::new(),
                reason: other.to_string(),
            },
        }
    }
}

impl fmt::Display for LocalePrefError {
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
            Self::InvalidRevision { revision } => {
                write!(
                    f,
                    "invalid locale preference revision {revision} (must be >= 1)"
                )
            }
            Self::InvalidLocale {
                field,
                value,
                reason,
            } => write!(f, "invalid BCP-47 locale in {field} ({value:?}): {reason}"),
            Self::NonCanonicalLocale {
                field,
                actual,
                canonical,
            } => write!(
                f,
                "non-canonical BCP-47 locale in {field}: got {actual:?}, expected {canonical:?}"
            ),
            Self::SelfFallbackLocale { locale } => {
                write!(
                    f,
                    "fallback_chain must not contain primary_locale {locale:?}"
                )
            }
            Self::DuplicateFallbackLocale { locale } => {
                write!(f, "duplicate locale {locale:?} in fallback_chain")
            }
            Self::FallbackChainTooLong {
                actual,
                max_allowed,
            } => write!(
                f,
                "fallback_chain length {actual} exceeds maximum allowed {max_allowed}"
            ),
            Self::InvalidTypography { field, reason } => {
                write!(f, "invalid typography preference {field}: {reason}")
            }
            Self::InvalidMetadataField { field, reason } => {
                write!(f, "invalid metadata field {field}: {reason}")
            }
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid 64-char lowercase BLAKE3 hex digest in {field} ({value:?})"
            ),
            Self::AlreadyExists {
                path,
                existing_revision,
                existing_digest_hex,
            } => write!(
                f,
                "locale preference file {path} already exists (revision={existing_revision}, digest={existing_digest_hex})"
            ),
            Self::MissingExpectedState {
                path,
                expected_revision,
                expected_digest_hex,
            } => write!(
                f,
                "locale preference file {path} does not exist (expected revision={expected_revision:?}, digest={expected_digest_hex:?})"
            ),
            Self::RevisionConflict { expected, actual } => write!(
                f,
                "optimistic concurrency revision conflict: expected {expected}, found {actual}"
            ),
            Self::NonMonotonicRevision { current, proposed } => write!(
                f,
                "proposed revision {proposed} must be strictly greater than current revision {current}"
            ),
            Self::BaseDigestMismatch { expected, actual } => write!(
                f,
                "optimistic concurrency base digest mismatch: expected {expected}, found {actual}"
            ),
            Self::TargetDigestMismatch { expected, actual } => write!(
                f,
                "target digest verification mismatch: expected {expected}, found {actual}"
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
                "nesting depth {depth} exceeds maximum allowed {max_depth}"
            ),
            Self::RonCodec { context, message } => {
                write!(f, "RON codec error in {context}: {message}")
            }
            Self::JsonCodec { context, message } => {
                write!(f, "JSON codec error in {context}: {message}")
            }
            Self::RolledBack {
                reason,
                target_path,
                journal_path,
                restored_digest_hex,
            } => write!(
                f,
                "atomic save rolled back for {target_path} via {journal_path} (restored_digest={restored_digest_hex:?}): {reason}"
            ),
            Self::CrashSimulated {
                reason,
                target_path,
                journal_path,
            } => write!(
                f,
                "simulated crash for {target_path} with prepared journal {journal_path}: {reason}"
            ),
            Self::RollbackFailed {
                reason,
                journal_path,
            } => write!(f, "rollback/recovery failed for {journal_path}: {reason}"),
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
        }
    }
}

impl std::error::Error for LocalePrefError {}

/// 界面排版文字方向偏好。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum LocaleLayoutDirectionPreference {
    /// 按当前激活语言的脚本方向自动决定（默认）。
    #[default]
    Auto,
    /// 强制从左到右（LTR）。
    LeftToRight,
    /// 强制从右到左（RTL）。
    RightToLeft,
}

impl LocaleLayoutDirectionPreference {
    /// 返回稳定的小写蛇形字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::LeftToRight => "left_to_right",
            Self::RightToLeft => "right_to_left",
        }
    }

    fn from_json_str(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "left_to_right" => Some(Self::LeftToRight),
            "right_to_left" => Some(Self::RightToLeft),
            _ => None,
        }
    }
}

/// 界面默认字重偏好。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum LocaleFontWeightPreference {
    /// 标准常规字重（400）。
    #[default]
    Regular,
    /// 中等字重（500）。
    Medium,
    /// 半粗字重（600）。
    SemiBold,
    /// 粗体字重（700）。
    Bold,
}

impl LocaleFontWeightPreference {
    /// 返回稳定的小写蛇形字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::Medium => "medium",
            Self::SemiBold => "semi_bold",
            Self::Bold => "bold",
        }
    }

    fn from_json_str(value: &str) -> Option<Self> {
        match value {
            "regular" => Some(Self::Regular),
            "medium" => Some(Self::Medium),
            "semi_bold" => Some(Self::SemiBold),
            "bold" => Some(Self::Bold),
            _ => None,
        }
    }
}

/// 用户字体与排版偏好配置（全整数确定性编码，避免跨平台浮点格式漂移）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleTypographyPreferences {
    /// 首选字体族名称（可选；设置时不可为空且首尾不可含空白）。
    #[serde(default)]
    pub preferred_font_family: Option<String>,
    /// 字体缩放百分比（合法范围：[`MIN_FONT_SCALE_PERCENT`]..=[`MAX_FONT_SCALE_PERCENT`]，默认 100）。
    pub font_scale_percent: u16,
    /// 行高百分比（合法范围：[`MIN_LINE_HEIGHT_PERCENT`]..=[`MAX_LINE_HEIGHT_PERCENT`]，默认 120）。
    pub line_height_percent: u16,
    /// 字距偏移（千分之 em，合法范围：[`MIN_LETTER_SPACING_MILLI_EM`]..=[`MAX_LETTER_SPACING_MILLI_EM`]，默认 0）。
    pub letter_spacing_milli_em: i16,
    /// 排版文字方向偏好。
    #[serde(default)]
    pub layout_direction: LocaleLayoutDirectionPreference,
    /// 默认字重偏好。
    #[serde(default)]
    pub font_weight: LocaleFontWeightPreference,
    /// 是否启用等宽数字（tabular numerals）。
    #[serde(default)]
    pub tabular_numerals: bool,
    /// 是否启用字体连字（ligatures）。
    #[serde(default = "default_true")]
    pub enable_ligatures: bool,
    /// 是否启用多脚本回退字体链路（如 CJK / Arabic / Emoji 回退）。
    #[serde(default = "default_true")]
    pub enable_script_fallback: bool,
}

impl Default for LocaleTypographyPreferences {
    fn default() -> Self {
        Self {
            preferred_font_family: None,
            font_scale_percent: 100,
            line_height_percent: 120,
            letter_spacing_milli_em: 0,
            layout_direction: LocaleLayoutDirectionPreference::Auto,
            font_weight: LocaleFontWeightPreference::Regular,
            tabular_numerals: false,
            enable_ligatures: true,
            enable_script_fallback: true,
        }
    }
}

impl LocaleTypographyPreferences {
    /// 校验所有字体与排版参数是否在合法范围内。
    ///
    /// # Errors
    ///
    /// 当字体族名称非法或缩放/行高/字距越界时返回 [`LocalePrefError::InvalidTypography`]。
    pub fn validate(&self) -> Result<(), LocalePrefError> {
        if let Some(family) = &self.preferred_font_family {
            if family.is_empty() {
                return Err(LocalePrefError::InvalidTypography {
                    field: String::from("typography.preferred_font_family"),
                    reason: String::from("preferred_font_family must not be empty"),
                });
            }
            if family.len() > MAX_FONT_FAMILY_LEN {
                return Err(LocalePrefError::InvalidTypography {
                    field: String::from("typography.preferred_font_family"),
                    reason: format!(
                        "preferred_font_family exceeds maximum length of {MAX_FONT_FAMILY_LEN} bytes"
                    ),
                });
            }
            if family.trim() != family {
                return Err(LocalePrefError::InvalidTypography {
                    field: String::from("typography.preferred_font_family"),
                    reason: String::from(
                        "preferred_font_family must not have leading or trailing whitespace",
                    ),
                });
            }
            if family.chars().any(char::is_control) {
                return Err(LocalePrefError::InvalidTypography {
                    field: String::from("typography.preferred_font_family"),
                    reason: String::from(
                        "preferred_font_family must not contain control characters",
                    ),
                });
            }
        }

        if !(MIN_FONT_SCALE_PERCENT..=MAX_FONT_SCALE_PERCENT).contains(&self.font_scale_percent) {
            return Err(LocalePrefError::InvalidTypography {
                field: String::from("typography.font_scale_percent"),
                reason: format!(
                    "font_scale_percent {} out of range {}..={}",
                    self.font_scale_percent, MIN_FONT_SCALE_PERCENT, MAX_FONT_SCALE_PERCENT
                ),
            });
        }

        if !(MIN_LINE_HEIGHT_PERCENT..=MAX_LINE_HEIGHT_PERCENT).contains(&self.line_height_percent)
        {
            return Err(LocalePrefError::InvalidTypography {
                field: String::from("typography.line_height_percent"),
                reason: format!(
                    "line_height_percent {} out of range {}..={}",
                    self.line_height_percent, MIN_LINE_HEIGHT_PERCENT, MAX_LINE_HEIGHT_PERCENT
                ),
            });
        }

        if !(MIN_LETTER_SPACING_MILLI_EM..=MAX_LETTER_SPACING_MILLI_EM)
            .contains(&self.letter_spacing_milli_em)
        {
            return Err(LocalePrefError::InvalidTypography {
                field: String::from("typography.letter_spacing_milli_em"),
                reason: format!(
                    "letter_spacing_milli_em {} out of range {}..={}",
                    self.letter_spacing_milli_em,
                    MIN_LETTER_SPACING_MILLI_EM,
                    MAX_LETTER_SPACING_MILLI_EM
                ),
            });
        }

        Ok(())
    }
}

/// 版本化用户语言与回退链偏好记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePreferenceRecord {
    /// 模式版本号（当前固定为 [`LOCALE_PREF_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 单调递增修订号（从 1 开始，用于乐观并发控制）。
    pub revision: u64,
    /// 主语言 BCP-47 标签（例如 `zh-Hans-CN`、`en-US`、`ja-JP`）。
    pub primary_locale: String,
    /// 用户自定义有序回退链（规范化后不含主语言且无重复项）。
    #[serde(default)]
    pub fallback_chain: Vec<String>,
    /// 字体与排版偏好配置。
    #[serde(default)]
    pub typography: LocaleTypographyPreferences,
    /// 确定性有序扩展标签集合（自动去重并按字典序排列）。
    #[serde(default)]
    pub tags: BTreeSet<String>,
    /// 可选的写入来源或用户标识。
    #[serde(default)]
    pub updated_by: Option<String>,
}

impl LocalePreferenceRecord {
    /// 构造默认修订号为 1 的用户语言偏好记录。
    #[must_use]
    pub fn new(primary_locale: impl Into<String>) -> Self {
        Self {
            schema_version: LOCALE_PREF_SCHEMA_VERSION,
            revision: 1,
            primary_locale: primary_locale.into(),
            fallback_chain: Vec::new(),
            typography: LocaleTypographyPreferences::default(),
            tags: BTreeSet::new(),
            updated_by: None,
        }
    }

    /// 设置修订号（链式构建器）。
    #[must_use]
    pub const fn with_revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }

    /// 设置自定义回退链（链式构建器）。
    #[must_use]
    pub fn with_fallback_chain<I, S>(mut self, locales: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fallback_chain = locales.into_iter().map(Into::into).collect();
        self
    }

    /// 设置字体与排版偏好（链式构建器）。
    #[must_use]
    pub fn with_typography(mut self, typography: LocaleTypographyPreferences) -> Self {
        self.typography = typography;
        self
    }

    /// 设置扩展标签集合（链式构建器）。
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// 设置写入来源标识（链式构建器）。
    #[must_use]
    pub fn with_updated_by(mut self, updated_by: impl Into<String>) -> Self {
        self.updated_by = Some(updated_by.into());
        self
    }

    /// 执行规范化与全量语义校验：
    /// - 校验 `schema_version` 与 `revision >= 1`；
    /// - 校验并将 `primary_locale` 规范化为标准 BCP-47 大小写；
    /// - 校验并将 `fallback_chain` 逐项规范化，按首次出现顺序去重并剔除与主语言重复的项；
    /// - 校验回退链长度上限、字体/排版边界、标签集合及来源标识。
    ///
    /// # Errors
    ///
    /// 当任意字段非法或越界时返回 [`LocalePrefError`]。
    pub fn normalize(&self) -> Result<Self, LocalePrefError> {
        if self.schema_version != LOCALE_PREF_SCHEMA_VERSION {
            return Err(LocalePrefError::UnsupportedSchemaVersion {
                kind: String::from("locale_pref"),
                found: self.schema_version,
                expected: LOCALE_PREF_SCHEMA_VERSION,
            });
        }
        if self.revision == 0 {
            return Err(LocalePrefError::InvalidRevision {
                revision: self.revision,
            });
        }

        let canonical_primary = validate_bcp47_locale(&self.primary_locale, "primary_locale")?;
        let mut seen = BTreeSet::new();
        seen.insert(canonical_primary.clone());

        let mut canonical_fallbacks = Vec::with_capacity(self.fallback_chain.len());
        for (idx, raw_locale) in self.fallback_chain.iter().enumerate() {
            let field = format!("fallback_chain[{idx}]");
            let canonical_fb = validate_bcp47_locale(raw_locale, &field)?;
            if seen.insert(canonical_fb.clone()) {
                canonical_fallbacks.push(canonical_fb);
            }
        }

        if canonical_fallbacks.len() > MAX_CUSTOM_FALLBACK_LOCALES {
            return Err(LocalePrefError::FallbackChainTooLong {
                actual: canonical_fallbacks.len(),
                max_allowed: MAX_CUSTOM_FALLBACK_LOCALES,
            });
        }

        self.typography.validate()?;
        validate_tags(&self.tags)?;
        if let Some(updated_by) = &self.updated_by {
            validate_updated_by(updated_by)?;
        }

        Ok(Self {
            schema_version: self.schema_version,
            revision: self.revision,
            primary_locale: canonical_primary,
            fallback_chain: canonical_fallbacks,
            typography: self.typography.clone(),
            tags: self.tags.clone(),
            updated_by: self.updated_by.clone(),
        })
    }

    /// 执行严格校验（不静默去重或改写大小写）：
    /// 要求主语言与回退链均已是规范 BCP-47 大小写、回退链无自环、无重复项且未超长。
    ///
    /// # Errors
    ///
    /// 当存在非规范大小写、自环、重复回退语言、超长或其他字段非法时返回 [`LocalePrefError`]。
    pub fn validate(&self) -> Result<(), LocalePrefError> {
        if self.schema_version != LOCALE_PREF_SCHEMA_VERSION {
            return Err(LocalePrefError::UnsupportedSchemaVersion {
                kind: String::from("locale_pref"),
                found: self.schema_version,
                expected: LOCALE_PREF_SCHEMA_VERSION,
            });
        }
        if self.revision == 0 {
            return Err(LocalePrefError::InvalidRevision {
                revision: self.revision,
            });
        }

        let canonical_primary = validate_bcp47_locale(&self.primary_locale, "primary_locale")?;
        if self.primary_locale != canonical_primary {
            return Err(LocalePrefError::NonCanonicalLocale {
                field: String::from("primary_locale"),
                actual: self.primary_locale.clone(),
                canonical: canonical_primary,
            });
        }

        if self.fallback_chain.len() > MAX_CUSTOM_FALLBACK_LOCALES {
            return Err(LocalePrefError::FallbackChainTooLong {
                actual: self.fallback_chain.len(),
                max_allowed: MAX_CUSTOM_FALLBACK_LOCALES,
            });
        }

        let mut seen = BTreeSet::new();
        for (idx, raw_locale) in self.fallback_chain.iter().enumerate() {
            let field = format!("fallback_chain[{idx}]");
            let canonical_fb = validate_bcp47_locale(raw_locale, &field)?;
            if raw_locale != &canonical_fb {
                return Err(LocalePrefError::NonCanonicalLocale {
                    field,
                    actual: raw_locale.clone(),
                    canonical: canonical_fb,
                });
            }
            if canonical_fb == canonical_primary {
                return Err(LocalePrefError::SelfFallbackLocale {
                    locale: canonical_fb,
                });
            }
            if !seen.insert(canonical_fb.clone()) {
                return Err(LocalePrefError::DuplicateFallbackLocale {
                    locale: canonical_fb,
                });
            }
        }

        self.typography.validate()?;
        validate_tags(&self.tags)?;
        if let Some(updated_by) = &self.updated_by {
            validate_updated_by(updated_by)?;
        }

        Ok(())
    }

    /// 返回生效的完整有序语言解析链：`[primary_locale, fallback_chain...]`（规范化且无重复）。
    ///
    /// # Errors
    ///
    /// 当记录校验失败时返回 [`LocalePrefError`]。
    pub fn effective_locale_chain(&self) -> Result<Vec<String>, LocalePrefError> {
        let normalized = self.normalize()?;
        let mut chain = Vec::with_capacity(1 + normalized.fallback_chain.len());
        chain.push(normalized.primary_locale);
        chain.extend(normalized.fallback_chain);
        Ok(chain)
    }

    /// 序列化为规范化 LF 换行 RON 文本（内部先执行规范化与校验）。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_ron(&self) -> Result<String, LocalePrefError> {
        to_canonical_locale_pref_ron(self)
    }

    /// 复用调用方缓冲区写入规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocalePrefError> {
        to_canonical_locale_pref_ron_into(self, out)
    }

    /// 序列化为规范化 LF 换行 JSON 文本（内部先执行规范化与校验）。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_json(&self) -> Result<String, LocalePrefError> {
        to_canonical_locale_pref_json(self)
    }

    /// 复用调用方缓冲区写入规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), LocalePrefError> {
        to_canonical_locale_pref_json_into(self, out)
    }

    /// 计算域隔离的 32 字节 BLAKE3 偏好记录内容摘要。
    ///
    /// # Errors
    ///
    /// 当校验或规范化编码失败时返回 [`LocalePrefError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], LocalePrefError> {
        compute_locale_pref_digest(self)
    }

    /// 计算域隔离的 64 字符小写十六进制 BLAKE3 偏好记录内容摘要。
    ///
    /// # Errors
    ///
    /// 当校验或规范化编码失败时返回 [`LocalePrefError`]。
    pub fn compute_digest_hex(&self) -> Result<String, LocalePrefError> {
        compute_locale_pref_digest_hex(self)
    }
}

/// 原子保存用户语言偏好时的期望前置状态（乐观并发校验条件）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LocalePrefExpectedState {
    /// 不限制前置状态（允许新建或直接覆盖）。
    #[default]
    Any,
    /// 期望目标文件尚不存在（仅允许首次创建）。
    Absent,
    /// 期望目标文件已存在且满足指定的修订号与/或指纹约束。
    Existing {
        /// 期望的当前磁盘修订号（`Some` 时必须严格相等）。
        expected_revision: Option<u64>,
        /// 期望的当前磁盘域隔离 BLAKE3 十六进制指纹（`Some` 时必须严格相等）。
        expected_digest_hex: Option<String>,
        /// 是否强制新记录修订号严格大于当前磁盘修订号（默认 `true`）。
        require_monotonic_revision: bool,
    },
}

impl LocalePrefExpectedState {
    /// 不限制前置状态。
    #[must_use]
    pub const fn any() -> Self {
        Self::Any
    }

    /// 期望目标文件尚不存在。
    #[must_use]
    pub const fn absent() -> Self {
        Self::Absent
    }

    /// 期望当前磁盘修订号等于 `expected_revision`，且新记录修订号严格递增。
    #[must_use]
    pub const fn revision(expected_revision: u64) -> Self {
        Self::Existing {
            expected_revision: Some(expected_revision),
            expected_digest_hex: None,
            require_monotonic_revision: true,
        }
    }

    /// 期望当前磁盘指纹等于 `expected_digest_hex`，且新记录修订号严格递增。
    #[must_use]
    pub fn digest(expected_digest_hex: impl Into<String>) -> Self {
        Self::Existing {
            expected_revision: None,
            expected_digest_hex: Some(expected_digest_hex.into()),
            require_monotonic_revision: true,
        }
    }

    /// 同时校验当前磁盘修订号与指纹，并要求新记录修订号严格递增。
    #[must_use]
    pub fn revision_and_digest(
        expected_revision: u64,
        expected_digest_hex: impl Into<String>,
    ) -> Self {
        Self::Existing {
            expected_revision: Some(expected_revision),
            expected_digest_hex: Some(expected_digest_hex.into()),
            require_monotonic_revision: true,
        }
    }
}

/// 原子保存语言偏好时的确定性故障注入点（用于原子回滚与崩溃恢复验证）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocalePrefFaultInjection {
    /// 无故障注入（正常完成原子落盘与提交）。
    #[default]
    None,
    /// 在回滚日志落盘后、覆盖写入目标文件前注入故障，触发自动回滚。
    BeforeTargetWrite,
    /// 在目标文件被模拟损坏半写覆盖后、提交前注入故障，触发自动回滚恢复前置状态。
    AfterTargetWriteBeforeCommit,
    /// 在目标文件原子落盘后模拟提交后校验失败，触发自动回滚恢复前置状态。
    PostCommitVerificationFailure,
    /// 在回滚日志落盘为 `Prepared` 且目标文件被损坏半写后模拟进程崩溃（不自动回滚，保留现场供显式恢复）。
    SimulateCrashAfterPartialWrite,
}

/// 用户语言偏好原子保存回滚日志的事务状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LocalePrefJournalState {
    /// 已持久化前置状态快照，准备覆盖写入目标文件。
    Prepared,
    /// 目标文件已原子落盘并通过回读指纹校验。
    Committed,
    /// 写入或校验期间发生故障，已依据回滚日志恢复前置状态。
    RolledBack,
}

impl LocalePrefJournalState {
    /// 返回稳定的小写蛇形字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }

    fn from_json_str(value: &str) -> Option<Self> {
        match value {
            "prepared" => Some(Self::Prepared),
            "committed" => Some(Self::Committed),
            "rolled_back" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 用户语言偏好磁盘原子保存事务的持久化回滚日志。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePrefRollbackJournal {
    /// 回滚日志模式版本号（固定为 [`LOCALE_PREF_JOURNAL_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 当前事务状态。
    pub state: LocalePrefJournalState,
    /// 目标语言偏好文件路径字符串。
    pub target_path: String,
    /// 事务开始前目标文件是否已存在。
    pub had_previous_file: bool,
    /// 事务开始前目标文件的修订号（新建时为 `None`）。
    #[serde(default)]
    pub previous_revision: Option<u64>,
    /// 事务开始前目标文件的域隔离 BLAKE3 指纹（新建时为 `None`）。
    #[serde(default)]
    pub previous_digest_hex: Option<String>,
    /// 本次拟提交目标记录的修订号。
    pub target_revision: u64,
    /// 本次拟提交目标记录的域隔离 BLAKE3 指纹。
    pub target_digest_hex: String,
    /// 事务开始前目标文件的完整 UTF-8 原始快照（`had_previous_file == true` 时必填）。
    #[serde(default)]
    pub backup_content: Option<String>,
    /// 故障或回滚原因说明（正常提交时为 `None`）。
    #[serde(default)]
    pub failure_reason: Option<String>,
}

impl LocalePrefRollbackJournal {
    /// 校验回滚日志版本、指纹格式及前置备份快照与前置指纹的一致性。
    ///
    /// # Errors
    ///
    /// 当字段不合法或备份内容与 `previous_digest_hex` 不一致时返回 [`LocalePrefError`]。
    pub fn validate(&self) -> Result<(), LocalePrefError> {
        if self.schema_version != LOCALE_PREF_JOURNAL_SCHEMA_VERSION {
            return Err(LocalePrefError::UnsupportedSchemaVersion {
                kind: String::from("locale_pref_journal"),
                found: self.schema_version,
                expected: LOCALE_PREF_JOURNAL_SCHEMA_VERSION,
            });
        }
        if self.target_path.is_empty() {
            return Err(LocalePrefError::RollbackFailed {
                reason: String::from("journal target_path must not be empty"),
                journal_path: String::from("<in-memory>"),
            });
        }
        if self.target_revision == 0 {
            return Err(LocalePrefError::InvalidRevision {
                revision: self.target_revision,
            });
        }
        validate_digest_hex("target_digest_hex", &self.target_digest_hex)?;

        if self.had_previous_file {
            let Some(prev_rev) = self.previous_revision else {
                return Err(LocalePrefError::RollbackFailed {
                    reason: String::from(
                        "had_previous_file is true but previous_revision is missing",
                    ),
                    journal_path: String::from("<in-memory>"),
                });
            };
            if prev_rev == 0 {
                return Err(LocalePrefError::InvalidRevision { revision: prev_rev });
            }
            let Some(prev_digest) = &self.previous_digest_hex else {
                return Err(LocalePrefError::RollbackFailed {
                    reason: String::from(
                        "had_previous_file is true but previous_digest_hex is missing",
                    ),
                    journal_path: String::from("<in-memory>"),
                });
            };
            validate_digest_hex("previous_digest_hex", prev_digest)?;
            let Some(backup) = &self.backup_content else {
                return Err(LocalePrefError::RollbackFailed {
                    reason: String::from("had_previous_file is true but backup_content is missing"),
                    journal_path: String::from("<in-memory>"),
                });
            };
            let parsed_backup = parse_locale_pref_ron_str(backup, "locale_pref_journal.backup")?;
            if parsed_backup.revision != prev_rev {
                return Err(LocalePrefError::RevisionConflict {
                    expected: prev_rev,
                    actual: parsed_backup.revision,
                });
            }
            let actual_backup_digest = compute_locale_pref_digest_hex(&parsed_backup)?;
            if actual_backup_digest != *prev_digest {
                return Err(LocalePrefError::BaseDigestMismatch {
                    expected: prev_digest.clone(),
                    actual: actual_backup_digest,
                });
            }
        } else if self.previous_revision.is_some()
            || self.previous_digest_hex.is_some()
            || self.backup_content.is_some()
        {
            return Err(LocalePrefError::RollbackFailed {
                reason: String::from(
                    "had_previous_file is false but previous state fields are present",
                ),
                journal_path: String::from("<in-memory>"),
            });
        }

        Ok(())
    }

    /// 序列化为规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_ron(&self) -> Result<String, LocalePrefError> {
        to_canonical_locale_pref_journal_ron(self)
    }

    /// 复用调用方缓冲区写入规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocalePrefError> {
        to_canonical_locale_pref_journal_ron_into(self, out)
    }

    /// 序列化为规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_json(&self) -> Result<String, LocalePrefError> {
        to_canonical_locale_pref_journal_json(self)
    }

    /// 复用调用方缓冲区写入规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`LocalePrefError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), LocalePrefError> {
        to_canonical_locale_pref_journal_json_into(self, out)
    }

    /// 计算域隔离的 32 字节 BLAKE3 回滚日志摘要。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocalePrefError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], LocalePrefError> {
        let canonical = self.to_canonical_ron()?;
        Ok(compute_domain_digest(
            LOCALE_PREF_JOURNAL_DIGEST_DOMAIN,
            canonical.as_bytes(),
        ))
    }

    /// 计算域隔离的 64 字符小写十六进制 BLAKE3 回滚日志摘要。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocalePrefError`]。
    pub fn compute_digest_hex(&self) -> Result<String, LocalePrefError> {
        let digest = self.compute_digest()?;
        Ok(encode_hex(&digest))
    }
}

/// 磁盘原子保存用户语言偏好成功后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalePrefSaveReport {
    /// 目标偏好文件路径。
    pub target_path: PathBuf,
    /// 回滚日志路径。
    pub journal_path: PathBuf,
    /// 写入前的修订号（首次创建时为 `None`）。
    pub previous_revision: Option<u64>,
    /// 写入前的域隔离 BLAKE3 指纹（首次创建时为 `None`）。
    pub previous_digest_hex: Option<String>,
    /// 提交后的规范化记录修订号。
    pub target_revision: u64,
    /// 提交后的域隔离 BLAKE3 指纹。
    pub target_digest_hex: String,
    /// 实际落盘的规范化记录副本。
    pub record: LocalePreferenceRecord,
}

/// 从回滚日志执行幂等崩溃恢复后的状态分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalePrefRecoveryOutcome {
    /// 不存在待处理的回滚日志。
    NoPendingJournal,
    /// 回滚日志已处于 `Committed` 状态且目标文件指纹核验一致。
    AlreadyCommitted,
    /// 已依据回滚日志备份快照无损恢复前置偏好文件并核验指纹一致。
    RestoredPrevious,
    /// 原先不存在偏好文件，已清理未完成的目标文件以恢复空状态。
    RemovedIncompleteTarget,
}

/// 幂等崩溃恢复执行后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalePrefRecoveryReport {
    /// 恢复结果分类。
    pub outcome: LocalePrefRecoveryOutcome,
    /// 目标语言偏好文件路径。
    pub target_path: PathBuf,
    /// 回滚日志路径。
    pub journal_path: PathBuf,
    /// 恢复后目标文件当前验证一致的修订号（无文件时为 `None`）。
    pub verified_revision: Option<u64>,
    /// 恢复后目标文件当前验证一致的域隔离 BLAKE3 指纹（无文件时为 `None`）。
    pub verified_digest_hex: Option<String>,
}

/// 面向磁盘的用户语言与回退链偏好持久化存储句柄。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalePrefStore {
    target_path: PathBuf,
    journal_path: PathBuf,
}

impl LocalePrefStore {
    /// 使用目标文件路径及同目录默认回滚日志路径构造存储句柄。
    #[must_use]
    pub fn new(target_path: impl Into<PathBuf>) -> Self {
        let target_path = target_path.into();
        let journal_path = locale_pref_journal_path_for(&target_path);
        Self {
            target_path,
            journal_path,
        }
    }

    /// 使用显式目标文件路径与自定义回滚日志路径构造存储句柄。
    #[must_use]
    pub fn with_journal_path(
        target_path: impl Into<PathBuf>,
        journal_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            target_path: target_path.into(),
            journal_path: journal_path.into(),
        }
    }

    /// 在指定目录下使用默认文件名 [`LOCALE_PREF_DEFAULT_FILE_NAME`] 构造存储句柄。
    #[must_use]
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        Self::new(dir.as_ref().join(LOCALE_PREF_DEFAULT_FILE_NAME))
    }

    /// 返回目标语言偏好文件路径。
    #[must_use]
    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    /// 返回关联回滚日志路径。
    #[must_use]
    pub fn journal_path(&self) -> &Path {
        &self.journal_path
    }

    /// 加载磁盘上的用户语言偏好记录；若目标文件不存在则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当文件读取失败、包含非法 UTF-8、语法损坏或语义校验失败时返回 [`LocalePrefError`]。
    pub fn load(&self) -> Result<Option<LocalePreferenceRecord>, LocalePrefError> {
        load_locale_pref_file(&self.target_path)
    }

    /// 加载磁盘上的用户语言偏好记录；若文件不存在则返回基于 `default_primary_locale` 规范化的默认记录。
    ///
    /// # Errors
    ///
    /// 当默认语言标签非法，或磁盘文件损坏/校验失败时返回 [`LocalePrefError`]。
    pub fn load_or_default(
        &self,
        default_primary_locale: &str,
    ) -> Result<LocalePreferenceRecord, LocalePrefError> {
        if let Some(record) = self.load()? {
            return Ok(record);
        }
        LocalePreferenceRecord::new(default_primary_locale).normalize()
    }

    /// 以事务方式原子保存用户语言偏好记录并执行乐观并发前置校验。
    ///
    /// # Errors
    ///
    /// 当记录非法、前置状态漂移、I/O 失败或触发自动回滚时返回 [`LocalePrefError`]。
    pub fn save_atomic(
        &self,
        record: &LocalePreferenceRecord,
        expected: &LocalePrefExpectedState,
    ) -> Result<LocalePrefSaveReport, LocalePrefError> {
        save_locale_pref_atomic_with_fault(
            &self.target_path,
            &self.journal_path,
            record,
            expected,
            LocalePrefFaultInjection::None,
        )
    }

    /// 带故障注入点的原子保存接口（用于测试自动回滚与崩溃恢复）。
    ///
    /// # Errors
    ///
    /// 当记录非法、前置状态漂移、触发自动回滚或模拟崩溃时返回 [`LocalePrefError`]。
    pub fn save_atomic_with_fault(
        &self,
        record: &LocalePreferenceRecord,
        expected: &LocalePrefExpectedState,
        fault: LocalePrefFaultInjection,
    ) -> Result<LocalePrefSaveReport, LocalePrefError> {
        save_locale_pref_atomic_with_fault(
            &self.target_path,
            &self.journal_path,
            record,
            expected,
            fault,
        )
    }

    /// 执行幂等崩溃恢复：若回滚日志不存在则返回 [`LocalePrefRecoveryOutcome::NoPendingJournal`]，
    /// 否则依据日志状态核验提交或无损恢复前置状态。
    ///
    /// # Errors
    ///
    /// 当回滚日志损坏或恢复校验失败时返回 [`LocalePrefError`]。
    pub fn recover_from_journal(&self) -> Result<LocalePrefRecoveryReport, LocalePrefError> {
        if !self.journal_path.exists() {
            let existing = self.load()?;
            let (verified_revision, verified_digest_hex) = match existing {
                Some(rec) => (Some(rec.revision), Some(rec.compute_digest_hex()?)),
                None => (None, None),
            };
            return Ok(LocalePrefRecoveryReport {
                outcome: LocalePrefRecoveryOutcome::NoPendingJournal,
                target_path: self.target_path.clone(),
                journal_path: self.journal_path.clone(),
                verified_revision,
                verified_digest_hex,
            });
        }
        recover_locale_pref_from_journal(&self.journal_path)
    }
}

/// 根据目标偏好文件路径推导同目录默认回滚日志路径。
#[must_use]
pub fn locale_pref_journal_path_for(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(LOCALE_PREF_JOURNAL_EXTENSION);
    PathBuf::from(os)
}

/// 计算 [`LocalePreferenceRecord`] 规范化后的域隔离 32 字节 BLAKE3 摘要。
///
/// # Errors
///
/// 当记录校验或规范化编码失败时返回 [`LocalePrefError`]。
pub fn compute_locale_pref_digest(
    record: &LocalePreferenceRecord,
) -> Result<[u8; 32], LocalePrefError> {
    let canonical = to_canonical_locale_pref_ron(record)?;
    Ok(compute_domain_digest(
        LOCALE_PREF_DIGEST_DOMAIN,
        canonical.as_bytes(),
    ))
}

/// 计算 [`LocalePreferenceRecord`] 规范化后的域隔离 64 字符小写十六进制 BLAKE3 摘要。
///
/// # Errors
///
/// 当记录校验或规范化编码失败时返回 [`LocalePrefError`]。
pub fn compute_locale_pref_digest_hex(
    record: &LocalePreferenceRecord,
) -> Result<String, LocalePrefError> {
    let digest = compute_locale_pref_digest(record)?;
    Ok(encode_hex(&digest))
}

/// 将 [`LocalePreferenceRecord`] 规范化并序列化为统一 LF 换行的 RON 文本。
///
/// # Errors
///
/// 当记录校验或 RON 编码失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_ron(
    record: &LocalePreferenceRecord,
) -> Result<String, LocalePrefError> {
    let mut out = String::new();
    to_canonical_locale_pref_ron_into(record, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocalePreferenceRecord`] 规范化并序列化为统一 LF 换行的 RON 文本。
///
/// # Errors
///
/// 当记录校验或 RON 编码失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_ron_into(
    record: &LocalePreferenceRecord,
    out: &mut String,
) -> Result<(), LocalePrefError> {
    let normalized = record.normalize()?;
    let encoded =
        ron::ser::to_string_pretty(&normalized, canonical_pretty_config()).map_err(|err| {
            LocalePrefError::RonCodec {
                context: String::from("LocalePreferenceRecord::to_canonical_ron"),
                message: err.to_string(),
            }
        })?;
    out.clear();
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 严格解析 RON 格式的 [`LocalePreferenceRecord`] 并执行规范校验。
///
/// # Errors
///
/// 当嵌套超限、RON 语法错误、存在未知字段或语义校验失败时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_ron_str(
    input: &str,
    context: &str,
) -> Result<LocalePreferenceRecord, LocalePrefError> {
    validate_ron_safety(input, context)?;
    let record: LocalePreferenceRecord =
        ron::Options::default()
            .from_str(input)
            .map_err(|err| LocalePrefError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    record.validate()?;
    Ok(record)
}

/// 严格解析 UTF-8 RON 字节流格式的 [`LocalePreferenceRecord`] 并执行规范校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、RON 语法错误或语义校验失败时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<LocalePreferenceRecord, LocalePrefError> {
    let text = std::str::from_utf8(bytes).map_err(|err| LocalePrefError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_locale_pref_ron_str(text, context)
}

/// 将 [`LocalePreferenceRecord`] 规范化并序列化为统一 LF 换行的 JSON 文本。
///
/// # Errors
///
/// 当记录校验失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_json(
    record: &LocalePreferenceRecord,
) -> Result<String, LocalePrefError> {
    let mut out = String::new();
    to_canonical_locale_pref_json_into(record, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocalePreferenceRecord`] 规范化并序列化为统一 LF 换行的 JSON 文本。
///
/// # Errors
///
/// 当记录校验失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_json_into(
    record: &LocalePreferenceRecord,
    out: &mut String,
) -> Result<(), LocalePrefError> {
    let normalized = record.normalize()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", normalized.schema_version);
    let _ = writeln!(out, "  \"revision\": {},", normalized.revision);
    out.push_str("  \"primary_locale\": ");
    write_json_string(out, &normalized.primary_locale);
    out.push_str(",\n");
    out.push_str("  \"fallback_chain\": ");
    write_string_slice_json(out, &normalized.fallback_chain, 2);
    out.push_str(",\n");
    out.push_str("  \"typography\": ");
    write_typography_json(out, &normalized.typography, 2);
    out.push_str(",\n");
    out.push_str("  \"tags\": ");
    write_string_set_json(out, &normalized.tags, 2);
    out.push_str(",\n");
    out.push_str("  \"updated_by\": ");
    match &normalized.updated_by {
        Some(updated_by) => write_json_string(out, updated_by),
        None => out.push_str("null"),
    }
    out.push_str("\n}\n");
    Ok(())
}

/// 严格解析规范化 JSON 格式的 [`LocalePreferenceRecord`] 并执行规范校验。
///
/// # Errors
///
/// 当 JSON 语法错误、存在重复/未知字段、超深嵌套或语义校验失败时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_json_str(
    input: &str,
    context: &str,
) -> Result<LocalePreferenceRecord, LocalePrefError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let record = decode_record_from_json(&value, context)?;
    record.validate()?;
    Ok(record)
}

/// 严格解析 UTF-8 JSON 字节流格式的 [`LocalePreferenceRecord`] 并执行规范校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、JSON 解析错误或语义校验失败时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<LocalePreferenceRecord, LocalePrefError> {
    let text = std::str::from_utf8(bytes).map_err(|err| LocalePrefError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_locale_pref_json_str(text, context)
}

/// 将 [`LocalePrefRollbackJournal`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当校验或编码失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_journal_ron(
    journal: &LocalePrefRollbackJournal,
) -> Result<String, LocalePrefError> {
    let mut out = String::new();
    to_canonical_locale_pref_journal_ron_into(journal, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocalePrefRollbackJournal`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当校验或编码失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_journal_ron_into(
    journal: &LocalePrefRollbackJournal,
    out: &mut String,
) -> Result<(), LocalePrefError> {
    journal.validate()?;
    let encoded =
        ron::ser::to_string_pretty(journal, canonical_pretty_config()).map_err(|err| {
            LocalePrefError::RonCodec {
                context: String::from("LocalePrefRollbackJournal::to_canonical_ron"),
                message: err.to_string(),
            }
        })?;
    out.clear();
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 严格解析 RON 格式的 [`LocalePrefRollbackJournal`] 并验证备份完整性。
///
/// # Errors
///
/// 当语法错误、存在未知字段或备份指纹不匹配时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_journal_ron_str(
    input: &str,
    context: &str,
) -> Result<LocalePrefRollbackJournal, LocalePrefError> {
    validate_ron_safety(input, context)?;
    let journal: LocalePrefRollbackJournal =
        ron::Options::default()
            .from_str(input)
            .map_err(|err| LocalePrefError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    journal.validate()?;
    Ok(journal)
}

/// 严格解析 UTF-8 RON 字节流格式的 [`LocalePrefRollbackJournal`] 并验证备份完整性。
///
/// # Errors
///
/// 当包含非法 UTF-8、RON 语法错误或备份校验失败时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_journal_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<LocalePrefRollbackJournal, LocalePrefError> {
    let text = std::str::from_utf8(bytes).map_err(|err| LocalePrefError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_locale_pref_journal_ron_str(text, context)
}

/// 将 [`LocalePrefRollbackJournal`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当校验失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_journal_json(
    journal: &LocalePrefRollbackJournal,
) -> Result<String, LocalePrefError> {
    let mut out = String::new();
    to_canonical_locale_pref_journal_json_into(journal, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocalePrefRollbackJournal`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当校验失败时返回 [`LocalePrefError`]。
pub fn to_canonical_locale_pref_journal_json_into(
    journal: &LocalePrefRollbackJournal,
    out: &mut String,
) -> Result<(), LocalePrefError> {
    journal.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", journal.schema_version);
    out.push_str("  \"state\": ");
    write_json_string(out, journal.state.as_str());
    out.push_str(",\n");
    out.push_str("  \"target_path\": ");
    write_json_string(out, &journal.target_path);
    out.push_str(",\n");
    let _ = writeln!(
        out,
        "  \"had_previous_file\": {},",
        journal.had_previous_file
    );
    out.push_str("  \"previous_revision\": ");
    match journal.previous_revision {
        Some(rev) => {
            let _ = write!(out, "{rev}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"previous_digest_hex\": ");
    match &journal.previous_digest_hex {
        Some(digest) => write_json_string(out, digest),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    let _ = writeln!(out, "  \"target_revision\": {},", journal.target_revision);
    out.push_str("  \"target_digest_hex\": ");
    write_json_string(out, &journal.target_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"backup_content\": ");
    match &journal.backup_content {
        Some(backup) => write_json_string(out, backup),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"failure_reason\": ");
    match &journal.failure_reason {
        Some(reason) => write_json_string(out, reason),
        None => out.push_str("null"),
    }
    out.push_str("\n}\n");
    Ok(())
}

/// 严格解析规范化 JSON 格式的 [`LocalePrefRollbackJournal`] 并验证备份完整性。
///
/// # Errors
///
/// 当 JSON 语法错误、存在重复/未知字段或备份校验失败时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_journal_json_str(
    input: &str,
    context: &str,
) -> Result<LocalePrefRollbackJournal, LocalePrefError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let journal = decode_journal_from_json(&value, context)?;
    journal.validate()?;
    Ok(journal)
}

/// 严格解析 UTF-8 JSON 字节流格式的 [`LocalePrefRollbackJournal`] 并验证备份完整性。
///
/// # Errors
///
/// 当包含非法 UTF-8、JSON 解析错误或备份校验失败时返回 [`LocalePrefError`]。
pub fn parse_locale_pref_journal_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<LocalePrefRollbackJournal, LocalePrefError> {
    let text = std::str::from_utf8(bytes).map_err(|err| LocalePrefError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_locale_pref_journal_json_str(text, context)
}

/// 从磁盘加载用户语言偏好文件；若目标文件不存在则返回 `Ok(None)`。
///
/// # Errors
///
/// 当 I/O 读取失败、UTF-8 非法、RON 损坏或语义校验失败时返回 [`LocalePrefError`]。
pub fn load_locale_pref_file(
    target_path: &Path,
) -> Result<Option<LocalePreferenceRecord>, LocalePrefError> {
    match fs::read(target_path) {
        Ok(bytes) => {
            let ctx = target_path.display().to_string();
            let record = parse_locale_pref_ron_bytes(&bytes, &ctx)?;
            Ok(Some(record))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(LocalePrefError::io("read_locale_pref", target_path, &err)),
    }
}

/// 使用同目录默认回滚日志路径，原子地保存用户语言偏好记录。
///
/// # Errors
///
/// 当记录非法、乐观并发校验失败、I/O 失败或触发自动回滚时返回 [`LocalePrefError`]。
pub fn save_locale_pref_atomic(
    target_path: &Path,
    record: &LocalePreferenceRecord,
    expected: &LocalePrefExpectedState,
) -> Result<LocalePrefSaveReport, LocalePrefError> {
    let journal_path = locale_pref_journal_path_for(target_path);
    save_locale_pref_atomic_with_fault(
        target_path,
        &journal_path,
        record,
        expected,
        LocalePrefFaultInjection::None,
    )
}

/// 带显式回滚日志路径与故障注入点的原子保存事务执行器。
///
/// 执行流程：
/// 1. 规范化并全量校验待写入记录（失败直接返回，零落盘）；
/// 2. 读取磁盘现有状态并校验 [`LocalePrefExpectedState`] 乐观并发约束（漂移立即拒绝，零落盘）；
/// 3. 原子持久化 `Prepared` 状态的 [`LocalePrefRollbackJournal`]（含前置文件完整原始快照）；
/// 4. 通过临时文件 + `sync_all` + 回读校验 + 原子 rename 写入规范化目标文件；
/// 5. 回读目标文件并核验修订号与域隔离 BLAKE3 指纹；
/// 6. 若写入或校验期间发生任何故障，自动通过回滚日志无损恢复前置状态并将日志更新为 `RolledBack`。
///
/// # Errors
///
/// 前置校验失败直接返回对应错误；进入写盘阶段后发生故障并成功自动回滚时返回
/// [`LocalePrefError::RolledBack`]；若注入崩溃模拟则返回 [`LocalePrefError::CrashSimulated`]。
pub fn save_locale_pref_atomic_with_fault(
    target_path: &Path,
    journal_path: &Path,
    record: &LocalePreferenceRecord,
    expected: &LocalePrefExpectedState,
    fault: LocalePrefFaultInjection,
) -> Result<LocalePrefSaveReport, LocalePrefError> {
    let normalized = record.normalize()?;
    let target_canonical_ron = to_canonical_locale_pref_ron(&normalized)?;
    let target_digest_hex = compute_locale_pref_digest_hex(&normalized)?;
    let target_ctx = target_path.display().to_string();

    let existing_snapshot = match fs::read(target_path) {
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|err| LocalePrefError::InvalidUtf8 {
                context: target_ctx.clone(),
                valid_up_to: err.valid_up_to(),
                message: err.to_string(),
            })?;
            let existing_record = parse_locale_pref_ron_str(text, &target_ctx)?;
            let existing_digest = compute_locale_pref_digest_hex(&existing_record)?;
            Some((existing_record, existing_digest, text.to_owned()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(LocalePrefError::io(
                "read_existing_locale_pref",
                target_path,
                &err,
            ));
        }
    };

    check_expected_state(
        target_path,
        &normalized,
        existing_snapshot
            .as_ref()
            .map(|(rec, dig, _)| (rec, dig.as_str())),
        expected,
    )?;

    let (had_previous_file, previous_revision, previous_digest_hex, backup_content) =
        match existing_snapshot {
            Some((rec, dig, text)) => (true, Some(rec.revision), Some(dig), Some(text)),
            None => (false, None, None, None),
        };

    let mut journal = LocalePrefRollbackJournal {
        schema_version: LOCALE_PREF_JOURNAL_SCHEMA_VERSION,
        state: LocalePrefJournalState::Prepared,
        target_path: target_ctx,
        had_previous_file,
        previous_revision,
        previous_digest_hex: previous_digest_hex.clone(),
        target_revision: normalized.revision,
        target_digest_hex: target_digest_hex.clone(),
        backup_content,
        failure_reason: None,
    };
    write_journal_atomic(journal_path, &journal)?;

    if fault == LocalePrefFaultInjection::BeforeTargetWrite {
        let reason = String::from("fault injected before target file write");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    if fault == LocalePrefFaultInjection::AfterTargetWriteBeforeCommit {
        let partial_corrupt = b"(schema_version: 1, revision: 999, primary_locale: \"corrupted";
        if let Err(err) = fs::write(target_path, partial_corrupt) {
            let reason = format!("fault injection write error: {err}");
            return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
        }
        let reason = String::from("fault injected after partial target write before commit");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    if fault == LocalePrefFaultInjection::SimulateCrashAfterPartialWrite {
        let partial_corrupt = b"(schema_version: 1, revision: 999, primary_locale: \"crashed";
        fs::write(target_path, partial_corrupt).map_err(|err| {
            LocalePrefError::io("simulate_crash_partial_write", target_path, &err)
        })?;
        return Err(LocalePrefError::CrashSimulated {
            reason: String::from(
                "simulated process crash after partial target write with prepared journal",
            ),
            target_path: target_path.display().to_string(),
            journal_path: journal_path.display().to_string(),
        });
    }

    if let Err(err) = atomic_write_verified_bytes(
        target_path,
        ".locale-pref-",
        target_canonical_ron.as_bytes(),
    ) {
        let reason = format!("atomic write failed: {err}");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    if fault == LocalePrefFaultInjection::PostCommitVerificationFailure {
        let reason =
            String::from("fault injected during post-write target verification before commit");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    if let Err(reason) = verify_disk_record(target_path, normalized.revision, &target_digest_hex) {
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    journal.state = LocalePrefJournalState::Committed;
    journal.failure_reason = None;
    write_journal_atomic(journal_path, &journal)?;

    Ok(LocalePrefSaveReport {
        target_path: target_path.to_path_buf(),
        journal_path: journal_path.to_path_buf(),
        previous_revision,
        previous_digest_hex,
        target_revision: normalized.revision,
        target_digest_hex,
        record: normalized,
    })
}

/// 从磁盘回滚日志执行显式崩溃恢复（幂等）。
///
/// - 若日志已处于 `Committed` 状态，直接核验磁盘目标文件修订号与指纹并返回
///   [`LocalePrefRecoveryOutcome::AlreadyCommitted`]；
/// - 若日志处于 `Prepared` 或 `RolledBack` 状态且 `had_previous_file == true`，
///   原子恢复前置快照、核验修订号与指纹并将日志标记为 `RolledBack`；
/// - 若日志处于 `Prepared` 或 `RolledBack` 状态且 `had_previous_file == false`，
///   清理残留的目标文件并将日志标记为 `RolledBack`。
///
/// # Errors
///
/// 当回滚日志缺失、损坏、备份指纹不匹配或恢复校验失败时返回 [`LocalePrefError`]。
pub fn recover_locale_pref_from_journal(
    journal_path: &Path,
) -> Result<LocalePrefRecoveryReport, LocalePrefError> {
    let raw = fs::read(journal_path)
        .map_err(|err| LocalePrefError::io("read_locale_pref_journal", journal_path, &err))?;
    let journal_ctx = journal_path.display().to_string();
    let text = std::str::from_utf8(&raw).map_err(|err| LocalePrefError::InvalidUtf8 {
        context: journal_ctx.clone(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    let mut journal = parse_locale_pref_journal_ron_str(text, &journal_ctx)?;
    let target_path = PathBuf::from(&journal.target_path);

    if journal.state == LocalePrefJournalState::Committed {
        verify_disk_record(
            &target_path,
            journal.target_revision,
            &journal.target_digest_hex,
        )
        .map_err(|reason| LocalePrefError::RollbackFailed {
            reason,
            journal_path: journal_ctx,
        })?;
        return Ok(LocalePrefRecoveryReport {
            outcome: LocalePrefRecoveryOutcome::AlreadyCommitted,
            target_path,
            journal_path: journal_path.to_path_buf(),
            verified_revision: Some(journal.target_revision),
            verified_digest_hex: Some(journal.target_digest_hex),
        });
    }

    let (outcome, verified_revision, verified_digest_hex) = if journal.had_previous_file {
        let Some(backup_text) = &journal.backup_content else {
            return Err(LocalePrefError::RollbackFailed {
                reason: String::from("missing backup_content in rollback journal"),
                journal_path: journal_ctx,
            });
        };
        let Some(prev_rev) = journal.previous_revision else {
            return Err(LocalePrefError::RollbackFailed {
                reason: String::from("missing previous_revision in rollback journal"),
                journal_path: journal_ctx,
            });
        };
        let Some(prev_digest) = &journal.previous_digest_hex else {
            return Err(LocalePrefError::RollbackFailed {
                reason: String::from("missing previous_digest_hex in rollback journal"),
                journal_path: journal_ctx,
            });
        };

        atomic_write_verified_bytes(
            &target_path,
            ".locale-pref-restore-",
            backup_text.as_bytes(),
        )
        .map_err(|err| LocalePrefError::RollbackFailed {
            reason: err.to_string(),
            journal_path: journal_ctx.clone(),
        })?;
        verify_disk_record(&target_path, prev_rev, prev_digest).map_err(|reason| {
            LocalePrefError::RollbackFailed {
                reason,
                journal_path: journal_ctx.clone(),
            }
        })?;
        (
            LocalePrefRecoveryOutcome::RestoredPrevious,
            Some(prev_rev),
            Some(prev_digest.clone()),
        )
    } else {
        remove_file_if_exists(&target_path).map_err(|err| LocalePrefError::RollbackFailed {
            reason: err.to_string(),
            journal_path: journal_ctx.clone(),
        })?;
        (
            LocalePrefRecoveryOutcome::RemovedIncompleteTarget,
            None,
            None,
        )
    };

    journal.state = LocalePrefJournalState::RolledBack;
    if journal.failure_reason.is_none() {
        journal.failure_reason = Some(String::from("recovered from prepared rollback journal"));
    }
    write_journal_atomic(journal_path, &journal)?;

    Ok(LocalePrefRecoveryReport {
        outcome,
        target_path,
        journal_path: journal_path.to_path_buf(),
        verified_revision,
        verified_digest_hex,
    })
}

fn check_expected_state(
    target_path: &Path,
    next: &LocalePreferenceRecord,
    existing: Option<(&LocalePreferenceRecord, &str)>,
    expected: &LocalePrefExpectedState,
) -> Result<(), LocalePrefError> {
    match expected {
        LocalePrefExpectedState::Any => Ok(()),
        LocalePrefExpectedState::Absent => {
            if let Some((rec, digest)) = existing {
                return Err(LocalePrefError::AlreadyExists {
                    path: target_path.display().to_string(),
                    existing_revision: rec.revision,
                    existing_digest_hex: digest.to_owned(),
                });
            }
            Ok(())
        }
        LocalePrefExpectedState::Existing {
            expected_revision,
            expected_digest_hex,
            require_monotonic_revision,
        } => {
            if let Some(exp_digest) = expected_digest_hex {
                validate_digest_hex("expected_digest_hex", exp_digest)?;
            }
            let Some((rec, actual_digest)) = existing else {
                return Err(LocalePrefError::MissingExpectedState {
                    path: target_path.display().to_string(),
                    expected_revision: *expected_revision,
                    expected_digest_hex: expected_digest_hex.clone(),
                });
            };
            if let Some(exp_rev) = expected_revision
                && rec.revision != *exp_rev
            {
                return Err(LocalePrefError::RevisionConflict {
                    expected: *exp_rev,
                    actual: rec.revision,
                });
            }
            if let Some(exp_digest) = expected_digest_hex
                && actual_digest != exp_digest.as_str()
            {
                return Err(LocalePrefError::BaseDigestMismatch {
                    expected: exp_digest.clone(),
                    actual: actual_digest.to_owned(),
                });
            }
            if *require_monotonic_revision && next.revision <= rec.revision {
                return Err(LocalePrefError::NonMonotonicRevision {
                    current: rec.revision,
                    proposed: next.revision,
                });
            }
            Ok(())
        }
    }
}

fn execute_automatic_rollback(
    target_path: &Path,
    journal_path: &Path,
    journal: &mut LocalePrefRollbackJournal,
    reason: String,
) -> Result<LocalePrefSaveReport, LocalePrefError> {
    let journal_ctx = journal_path.display().to_string();

    if journal.had_previous_file {
        let Some(backup_text) = &journal.backup_content else {
            return Err(LocalePrefError::RollbackFailed {
                reason: format!("missing backup_content during rollback ({reason})"),
                journal_path: journal_ctx,
            });
        };
        let Some(prev_rev) = journal.previous_revision else {
            return Err(LocalePrefError::RollbackFailed {
                reason: format!("missing previous_revision during rollback ({reason})"),
                journal_path: journal_ctx,
            });
        };
        let Some(prev_digest) = &journal.previous_digest_hex else {
            return Err(LocalePrefError::RollbackFailed {
                reason: format!("missing previous_digest_hex during rollback ({reason})"),
                journal_path: journal_ctx,
            });
        };

        atomic_write_verified_bytes(target_path, ".locale-pref-restore-", backup_text.as_bytes())
            .map_err(|err| LocalePrefError::RollbackFailed {
            reason: format!("failed to restore backup after ({reason}): {err}"),
            journal_path: journal_ctx.clone(),
        })?;
        verify_disk_record(target_path, prev_rev, prev_digest).map_err(|verify_err| {
            LocalePrefError::RollbackFailed {
                reason: format!("restored file verification failed: {verify_err}"),
                journal_path: journal_ctx.clone(),
            }
        })?;
    } else {
        remove_file_if_exists(target_path).map_err(|err| LocalePrefError::RollbackFailed {
            reason: format!("failed to remove incomplete target file after ({reason}): {err}"),
            journal_path: journal_ctx.clone(),
        })?;
    }

    journal.state = LocalePrefJournalState::RolledBack;
    journal.failure_reason = Some(reason.clone());
    write_journal_atomic(journal_path, journal)?;

    Err(LocalePrefError::RolledBack {
        reason,
        target_path: target_path.display().to_string(),
        journal_path: journal_ctx,
        restored_digest_hex: journal.previous_digest_hex.clone(),
    })
}

fn verify_disk_record(
    path: &Path,
    expected_revision: u64,
    expected_digest_hex: &str,
) -> Result<(), String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let ctx = path.display().to_string();
    let parsed = parse_locale_pref_ron_bytes(&bytes, &ctx)
        .map_err(|err| format!("failed to parse {}: {err}", path.display()))?;
    if parsed.revision != expected_revision {
        return Err(format!(
            "disk revision mismatch for {}: expected {expected_revision}, got {}",
            path.display(),
            parsed.revision
        ));
    }
    let actual_digest = compute_locale_pref_digest_hex(&parsed)
        .map_err(|err| format!("failed to hash {}: {err}", path.display()))?;
    if actual_digest != expected_digest_hex {
        return Err(format!(
            "disk digest mismatch for {}: expected {expected_digest_hex}, got {actual_digest}",
            path.display()
        ));
    }
    Ok(())
}

fn remove_file_if_exists(path: &Path) -> Result<(), LocalePrefError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LocalePrefError::io("remove_incomplete_target", path, &err)),
    }
}

fn write_journal_atomic(
    journal_path: &Path,
    journal: &LocalePrefRollbackJournal,
) -> Result<(), LocalePrefError> {
    let canonical = to_canonical_locale_pref_journal_ron(journal)?;
    atomic_write_verified_bytes(journal_path, ".locale-pref-journal-", canonical.as_bytes())
}

fn atomic_write_verified_bytes(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), LocalePrefError> {
    let expected_raw_digest = compute_content_digest(bytes);
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|err| LocalePrefError::io("create_dir_all", parent, &err))?;

    let mut temp = Builder::new()
        .prefix(prefix)
        .suffix(TEMP_FILE_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| LocalePrefError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| LocalePrefError::io("write_temp_file", path, &err))?;
    temp.flush()
        .map_err(|err| LocalePrefError::io("flush_temp_file", path, &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| LocalePrefError::io("fsync_temp_file", path, &err))?;

    let mut verify_buf = Vec::with_capacity(bytes.len());
    temp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|err| LocalePrefError::io("seek_temp_file", path, &err))?;
    temp.as_file_mut()
        .read_to_end(&mut verify_buf)
        .map_err(|err| LocalePrefError::io("verify_read_temp_file", path, &err))?;

    let actual_raw_digest = compute_content_digest(&verify_buf);
    if actual_raw_digest != expected_raw_digest {
        return Err(LocalePrefError::TargetDigestMismatch {
            expected: encode_hex(&expected_raw_digest),
            actual: encode_hex(&actual_raw_digest),
        });
    }

    persist_temp_with_retry(temp, path)?;
    if let Ok(handle) = fs::File::open(parent) {
        let _ = handle.sync_all();
    }
    Ok(())
}

fn persist_temp_with_retry(mut temp: NamedTempFile, target: &Path) -> Result<(), LocalePrefError> {
    for attempt in 1..=ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(_) => return Ok(()),
            Err(err) => {
                let retryable = matches!(
                    err.error.kind(),
                    std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                );
                if retryable && attempt < ATOMIC_PERSIST_MAX_ATTEMPTS {
                    temp = err.file;
                    continue;
                }
                return Err(LocalePrefError::io("persist_temp_file", target, &err.error));
            }
        }
    }
    Err(LocalePrefError::Io {
        operation: String::from("persist_temp_file"),
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), LocalePrefError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            LocalePrefError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => LocalePrefError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => LocalePrefError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), LocalePrefError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(LocalePrefError::InvalidDigestHex {
            field: field.to_owned(),
            value: value.to_owned(),
        })
    }
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), LocalePrefError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(LocalePrefError::InvalidMetadataField {
            field: String::from("tags"),
            reason: format!(
                "tags count {} exceeds maximum allowed {MAX_TAG_COUNT}",
                tags.len()
            ),
        });
    }
    for tag in tags {
        if tag.is_empty() {
            return Err(LocalePrefError::InvalidMetadataField {
                field: String::from("tags"),
                reason: String::from("tag must not be empty"),
            });
        }
        if tag.len() > MAX_TAG_LEN {
            return Err(LocalePrefError::InvalidMetadataField {
                field: String::from("tags"),
                reason: format!("tag {tag:?} exceeds maximum length of {MAX_TAG_LEN} bytes"),
            });
        }
        if tag.trim() != tag {
            return Err(LocalePrefError::InvalidMetadataField {
                field: String::from("tags"),
                reason: format!("tag {tag:?} must not have leading or trailing whitespace"),
            });
        }
        let valid_chars = tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'));
        if !valid_chars {
            return Err(LocalePrefError::InvalidMetadataField {
                field: String::from("tags"),
                reason: format!(
                    "tag {tag:?} must contain only ASCII alphanumeric characters or '.', '_', '-', '/', ':'"
                ),
            });
        }
    }
    Ok(())
}

fn validate_updated_by(updated_by: &str) -> Result<(), LocalePrefError> {
    if updated_by.is_empty() {
        return Err(LocalePrefError::InvalidMetadataField {
            field: String::from("updated_by"),
            reason: String::from("updated_by must not be empty"),
        });
    }
    if updated_by.len() > MAX_UPDATED_BY_LEN {
        return Err(LocalePrefError::InvalidMetadataField {
            field: String::from("updated_by"),
            reason: format!("updated_by exceeds maximum length of {MAX_UPDATED_BY_LEN} bytes"),
        });
    }
    if updated_by.trim() != updated_by {
        return Err(LocalePrefError::InvalidMetadataField {
            field: String::from("updated_by"),
            reason: String::from("updated_by must not have leading or trailing whitespace"),
        });
    }
    if updated_by.chars().any(char::is_control) {
        return Err(LocalePrefError::InvalidMetadataField {
            field: String::from("updated_by"),
            reason: String::from("updated_by must not contain control characters"),
        });
    }
    Ok(())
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
            '\u{0c}' => out.push_str("\\f"),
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

fn write_string_slice_json(out: &mut String, values: &[String], indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < total {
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
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_typography_json(
    out: &mut String,
    typography: &LocaleTypographyPreferences,
    indent: usize,
) {
    out.push_str("{\n");

    write_indent(out, indent + 2);
    out.push_str("\"preferred_font_family\": ");
    match &typography.preferred_font_family {
        Some(family) => write_json_string(out, family),
        None => out.push_str("null"),
    }
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"font_scale_percent\": {},",
        typography.font_scale_percent
    );

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"line_height_percent\": {},",
        typography.line_height_percent
    );

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"letter_spacing_milli_em\": {},",
        typography.letter_spacing_milli_em
    );

    write_indent(out, indent + 2);
    out.push_str("\"layout_direction\": ");
    write_json_string(out, typography.layout_direction.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"font_weight\": ");
    write_json_string(out, typography.font_weight.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"tabular_numerals\": {},",
        typography.tabular_numerals
    );

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"enable_ligatures\": {},",
        typography.enable_ligatures
    );

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"enable_script_fallback\": {}",
        typography.enable_script_fallback
    );

    write_indent(out, indent);
    out.push('}');
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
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

    fn err(&self, message: impl Into<String>) -> LocalePrefError {
        LocalePrefError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, LocalePrefError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, LocalePrefError> {
        if depth > self.max_depth {
            return Err(LocalePrefError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_integer(),
            _ => Err(self.err(format!("unexpected JSON token byte 0x{b:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, LocalePrefError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_integer(&mut self) -> Result<JsonValue, LocalePrefError> {
        let start = self.pos;
        let is_negative = self.bytes.get(self.pos) == Some(&b'-');
        if is_negative {
            self.pos += 1;
        }
        let Some(&first_digit) = self.bytes.get(self.pos) else {
            return Err(self.err("expected digit in JSON integer"));
        };
        if !first_digit.is_ascii_digit() {
            return Err(self.err("expected digit after '-' in JSON integer"));
        }
        if first_digit == b'0' {
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(self.err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in JSON integer"))?;
        if is_negative {
            slice
                .parse::<i64>()
                .map(JsonValue::I64)
                .map_err(|err| self.err(format!("invalid i64 JSON number: {err}")))
        } else {
            slice
                .parse::<u64>()
                .map(JsonValue::U64)
                .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
        }
    }

    fn parse_string(&mut self) -> Result<String, LocalePrefError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"' to start JSON string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated escape sequence in JSON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code_unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code_unit) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("missing low surrogate in JSON \\u escape"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate in JSON \\u escape"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code_unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let Some(ch) = char::from_u32(combined) else {
                                return Err(self.err("invalid Unicode scalar from surrogate pair"));
                            };
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                            return Err(self.err("unpaired low surrogate in JSON \\u escape"));
                        } else {
                            let Some(ch) = char::from_u32(u32::from(code_unit)) else {
                                return Err(self.err("invalid Unicode scalar in JSON \\u escape"));
                            };
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err(format!("invalid JSON escape byte 0x{esc:02x}"))),
                }
                continue;
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            }
            let remaining = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| self.err("invalid UTF-8 inside JSON string"))?;
            let Some(ch) = remaining.chars().next() else {
                return Err(self.err("unexpected end of JSON string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, LocalePrefError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape in JSON string"));
        };
        let text = std::str::from_utf8(slice)
            .map_err(|_| self.err("non-UTF-8 hex digits in \\uXXXX escape"))?;
        let parsed = u16::from_str_radix(text, 16)
            .map_err(|_| self.err("invalid hex digits in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(parsed)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, LocalePrefError> {
        if depth > self.max_depth {
            return Err(LocalePrefError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, LocalePrefError> {
        if depth > self.max_depth {
            return Err(LocalePrefError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key {key:?}")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> LocalePrefError {
    LocalePrefError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, LocalePrefError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(
            context,
            format!("expected JSON object for {field}"),
        )),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    object_name: &str,
) -> Result<(), LocalePrefError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field {key:?} in {object_name}"),
            ));
        }
    }
    Ok(())
}

fn expect_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u64, LocalePrefError> {
    match map.get(key) {
        Some(JsonValue::U64(v)) => Ok(*v),
        Some(_) => Err(json_err(
            context,
            format!("expected unsigned integer for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_u32(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u32, LocalePrefError> {
    let raw = expect_u64(map, key, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u32")))
}

fn expect_u16(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u16, LocalePrefError> {
    let raw = expect_u64(map, key, context)?;
    u16::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u16")))
}

fn expect_i16(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<i16, LocalePrefError> {
    match map.get(key) {
        Some(JsonValue::I64(v)) => {
            i16::try_from(*v).map_err(|_| json_err(context, format!("field {key} overflows i16")))
        }
        Some(JsonValue::U64(v)) => {
            i16::try_from(*v).map_err(|_| json_err(context, format!("field {key} overflows i16")))
        }
        Some(_) => Err(json_err(context, format!("expected integer for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, LocalePrefError> {
    match map.get(key) {
        Some(JsonValue::Bool(v)) => Ok(*v),
        Some(_) => Err(json_err(context, format!("expected boolean for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<String, LocalePrefError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(json_err(context, format!("expected string for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_optional_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<String>, LocalePrefError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(json_err(
            context,
            format!("expected string or null for {key}"),
        )),
    }
}

fn expect_optional_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<u64>, LocalePrefError> {
    match map.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::U64(v)) => Ok(Some(*v)),
        Some(_) => Err(json_err(
            context,
            format!("expected unsigned integer or null for {key}"),
        )),
    }
}

fn expect_string_vec(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Vec<String>, LocalePrefError> {
    let Some(val) = map.get(key) else {
        return Ok(Vec::new());
    };
    let JsonValue::Array(items) = val else {
        return Err(json_err(
            context,
            format!("expected array of strings for {key}"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::String(s) = item else {
            return Err(json_err(context, format!("expected string item in {key}")));
        };
        out.push(s.clone());
    }
    Ok(out)
}

fn expect_string_set(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<BTreeSet<String>, LocalePrefError> {
    let vec = expect_string_vec(map, key, context)?;
    Ok(vec.into_iter().collect())
}

fn decode_typography_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<LocaleTypographyPreferences, LocalePrefError> {
    let map = expect_object(value, context, "typography")?;
    reject_unknown_keys(
        map,
        &[
            "preferred_font_family",
            "font_scale_percent",
            "line_height_percent",
            "letter_spacing_milli_em",
            "layout_direction",
            "font_weight",
            "tabular_numerals",
            "enable_ligatures",
            "enable_script_fallback",
        ],
        context,
        "LocaleTypographyPreferences",
    )?;
    let layout_str = expect_string(map, "layout_direction", context)?;
    let Some(layout_direction) = LocaleLayoutDirectionPreference::from_json_str(&layout_str) else {
        return Err(json_err(
            context,
            format!("invalid layout_direction value {layout_str:?}"),
        ));
    };
    let weight_str = expect_string(map, "font_weight", context)?;
    let Some(font_weight) = LocaleFontWeightPreference::from_json_str(&weight_str) else {
        return Err(json_err(
            context,
            format!("invalid font_weight value {weight_str:?}"),
        ));
    };
    Ok(LocaleTypographyPreferences {
        preferred_font_family: expect_optional_string(map, "preferred_font_family", context)?,
        font_scale_percent: expect_u16(map, "font_scale_percent", context)?,
        line_height_percent: expect_u16(map, "line_height_percent", context)?,
        letter_spacing_milli_em: expect_i16(map, "letter_spacing_milli_em", context)?,
        layout_direction,
        font_weight,
        tabular_numerals: expect_bool(map, "tabular_numerals", context)?,
        enable_ligatures: expect_bool(map, "enable_ligatures", context)?,
        enable_script_fallback: expect_bool(map, "enable_script_fallback", context)?,
    })
}

fn decode_record_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<LocalePreferenceRecord, LocalePrefError> {
    let map = expect_object(value, context, "LocalePreferenceRecord")?;
    reject_unknown_keys(
        map,
        &[
            "schema_version",
            "revision",
            "primary_locale",
            "fallback_chain",
            "typography",
            "tags",
            "updated_by",
        ],
        context,
        "LocalePreferenceRecord",
    )?;
    let typography = match map.get("typography") {
        Some(v) => decode_typography_from_json(v, context)?,
        None => LocaleTypographyPreferences::default(),
    };
    Ok(LocalePreferenceRecord {
        schema_version: expect_u32(map, "schema_version", context)?,
        revision: expect_u64(map, "revision", context)?,
        primary_locale: expect_string(map, "primary_locale", context)?,
        fallback_chain: expect_string_vec(map, "fallback_chain", context)?,
        typography,
        tags: expect_string_set(map, "tags", context)?,
        updated_by: expect_optional_string(map, "updated_by", context)?,
    })
}

fn decode_journal_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<LocalePrefRollbackJournal, LocalePrefError> {
    let map = expect_object(value, context, "LocalePrefRollbackJournal")?;
    reject_unknown_keys(
        map,
        &[
            "schema_version",
            "state",
            "target_path",
            "had_previous_file",
            "previous_revision",
            "previous_digest_hex",
            "target_revision",
            "target_digest_hex",
            "backup_content",
            "failure_reason",
        ],
        context,
        "LocalePrefRollbackJournal",
    )?;
    let state_str = expect_string(map, "state", context)?;
    let Some(state) = LocalePrefJournalState::from_json_str(&state_str) else {
        return Err(json_err(
            context,
            format!("invalid journal state {state_str:?}"),
        ));
    };
    Ok(LocalePrefRollbackJournal {
        schema_version: expect_u32(map, "schema_version", context)?,
        state,
        target_path: expect_string(map, "target_path", context)?,
        had_previous_file: expect_bool(map, "had_previous_file", context)?,
        previous_revision: expect_optional_u64(map, "previous_revision", context)?,
        previous_digest_hex: expect_optional_string(map, "previous_digest_hex", context)?,
        target_revision: expect_u64(map, "target_revision", context)?,
        target_digest_hex: expect_string(map, "target_digest_hex", context)?,
        backup_content: expect_optional_string(map, "backup_content", context)?,
        failure_reason: expect_optional_string(map, "failure_reason", context)?,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn normalize_deduplicates_and_canonicalizes_bcp47_and_rejects_invalid_in_validate() {
        let raw = LocalePreferenceRecord::new("zh-hans-cn")
            .with_revision(2)
            .with_fallback_chain(["en-us", "ZH-HANS-CN", "EN-US", "ja-jp", "zh-hant-tw"])
            .with_tags(["cjk", "desktop"])
            .with_updated_by("settings-ui");

        assert!(matches!(
            raw.validate(),
            Err(LocalePrefError::NonCanonicalLocale { .. })
        ));

        let Ok(normalized) = raw.normalize() else {
            panic!("normalize should succeed for valid mixed-case BCP-47");
        };
        assert_eq!(normalized.primary_locale, "zh-Hans-CN");
        assert_eq!(
            normalized.fallback_chain,
            vec![
                String::from("en-US"),
                String::from("ja-JP"),
                String::from("zh-Hant-TW")
            ]
        );
        assert!(normalized.validate().is_ok());

        let Ok(effective) = normalized.effective_locale_chain() else {
            panic!("effective_locale_chain should succeed");
        };
        assert_eq!(
            effective,
            vec![
                String::from("zh-Hans-CN"),
                String::from("en-US"),
                String::from("ja-JP"),
                String::from("zh-Hant-TW")
            ]
        );

        let self_fb = LocalePreferenceRecord::new("en-US").with_fallback_chain(["en-US"]);
        assert!(matches!(
            self_fb.validate(),
            Err(LocalePrefError::SelfFallbackLocale { .. })
        ));

        let dup_fb = LocalePreferenceRecord::new("en-US").with_fallback_chain(["ja-JP", "ja-JP"]);
        assert!(matches!(
            dup_fb.validate(),
            Err(LocalePrefError::DuplicateFallbackLocale { .. })
        ));
    }

    #[test]
    fn typography_and_revision_bounds_are_enforced() {
        let zero_rev = LocalePreferenceRecord::new("en-US").with_revision(0);
        assert!(matches!(
            zero_rev.normalize(),
            Err(LocalePrefError::InvalidRevision { revision: 0 })
        ));

        let bad_scale =
            LocalePreferenceRecord::new("en-US").with_typography(LocaleTypographyPreferences {
                font_scale_percent: 40,
                ..LocaleTypographyPreferences::default()
            });
        assert!(matches!(
            bad_scale.normalize(),
            Err(LocalePrefError::InvalidTypography { .. })
        ));

        let bad_spacing =
            LocalePreferenceRecord::new("en-US").with_typography(LocaleTypographyPreferences {
                letter_spacing_milli_em: -250,
                ..LocaleTypographyPreferences::default()
            });
        assert!(matches!(
            bad_spacing.normalize(),
            Err(LocalePrefError::InvalidTypography { .. })
        ));

        let bad_font =
            LocalePreferenceRecord::new("en-US").with_typography(LocaleTypographyPreferences {
                preferred_font_family: Some(String::from(" Noto Sans ")),
                ..LocaleTypographyPreferences::default()
            });
        assert!(matches!(
            bad_font.normalize(),
            Err(LocalePrefError::InvalidTypography { .. })
        ));
    }

    #[test]
    fn canonical_ron_and_json_roundtrip_and_buffer_reuse_are_byte_identical() {
        let record_a = LocalePreferenceRecord::new("zh-hans-cn")
            .with_revision(3)
            .with_fallback_chain(["en-us", "ja-jp", "zh-Hans-CN", "EN-US"])
            .with_typography(LocaleTypographyPreferences {
                preferred_font_family: Some(String::from("Noto Sans CJK SC")),
                font_scale_percent: 125,
                line_height_percent: 140,
                letter_spacing_milli_em: -25,
                layout_direction: LocaleLayoutDirectionPreference::LeftToRight,
                font_weight: LocaleFontWeightPreference::Medium,
                tabular_numerals: true,
                enable_ligatures: false,
                enable_script_fallback: true,
            })
            .with_tags(["zeta", "alpha", "mid"])
            .with_updated_by("profile-sync");

        let record_b = LocalePreferenceRecord::new("ZH-HANS-CN")
            .with_revision(3)
            .with_fallback_chain(["EN-US", "JA-JP"])
            .with_typography(record_a.typography.clone())
            .with_tags(["mid", "zeta", "alpha"])
            .with_updated_by("profile-sync");

        let Ok(ron_a) = to_canonical_locale_pref_ron(&record_a) else {
            panic!("ron_a failed");
        };
        let Ok(ron_b) = to_canonical_locale_pref_ron(&record_b) else {
            panic!("ron_b failed");
        };
        assert_eq!(ron_a, ron_b);
        assert!(!ron_a.contains("\r\n"));
        assert!(ron_a.ends_with('\n'));

        let mut dirty_ron = String::from("dirty-prefix-payload\r\n");
        assert!(to_canonical_locale_pref_ron_into(&record_a, &mut dirty_ron).is_ok());
        assert_eq!(dirty_ron, ron_a);

        let Ok(json_a) = to_canonical_locale_pref_json(&record_a) else {
            panic!("json_a failed");
        };
        let Ok(json_b) = to_canonical_locale_pref_json(&record_b) else {
            panic!("json_b failed");
        };
        assert_eq!(json_a, json_b);
        assert!(!json_a.contains("\r\n"));
        assert!(json_a.ends_with('\n'));

        let mut dirty_json = String::from("dirty-json-buffer\r\n");
        assert!(to_canonical_locale_pref_json_into(&record_a, &mut dirty_json).is_ok());
        assert_eq!(dirty_json, json_a);

        let Ok(from_ron) = parse_locale_pref_ron_bytes(ron_a.as_bytes(), "pref.ron") else {
            panic!("parse_locale_pref_ron_bytes failed");
        };
        let Ok(from_json) = parse_locale_pref_json_bytes(json_a.as_bytes(), "pref.json") else {
            panic!("parse_locale_pref_json_bytes failed");
        };
        assert_eq!(from_ron, from_json);
        assert_eq!(
            compute_locale_pref_digest_hex(&record_a),
            compute_locale_pref_digest_hex(&from_json)
        );
    }

    #[test]
    fn store_atomic_save_optimistic_concurrency_and_fault_recovery() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("failed to create TempDir");
        };
        let store = LocalePrefStore::in_dir(temp_dir.path());
        assert_eq!(store.load(), Ok(None));

        let v1 = LocalePreferenceRecord::new("en-us")
            .with_revision(1)
            .with_fallback_chain(["fr-fr"]);
        let Ok(r1) = store.save_atomic(&v1, &LocalePrefExpectedState::absent()) else {
            panic!("v1 save failed");
        };
        assert_eq!(r1.target_revision, 1);
        assert_eq!(r1.record.primary_locale, "en-US");

        // 并发冲突：重复使用 Absent 必须被拦截。
        assert!(matches!(
            store.save_atomic(&v1, &LocalePrefExpectedState::absent()),
            Err(LocalePrefError::AlreadyExists {
                existing_revision: 1,
                ..
            })
        ));

        // 故障注入：模拟半写崩溃后显式幂等恢复。
        let v2 = LocalePreferenceRecord::new("zh-hans-cn")
            .with_revision(2)
            .with_fallback_chain(["en-us"]);
        let crash = store.save_atomic_with_fault(
            &v2,
            &LocalePrefExpectedState::revision_and_digest(1, r1.target_digest_hex.clone()),
            LocalePrefFaultInjection::SimulateCrashAfterPartialWrite,
        );
        assert!(matches!(crash, Err(LocalePrefError::CrashSimulated { .. })));
        assert!(store.load().is_err());

        let Ok(rec1) = store.recover_from_journal() else {
            panic!("first crash recovery failed");
        };
        assert_eq!(rec1.outcome, LocalePrefRecoveryOutcome::RestoredPrevious);
        assert_eq!(rec1.verified_revision, Some(1));
        assert_eq!(
            rec1.verified_digest_hex.as_deref(),
            Some(r1.target_digest_hex.as_str())
        );

        // 幂等二次恢复必须保持一致。
        let Ok(rec2) = store.recover_from_journal() else {
            panic!("second idempotent recovery failed");
        };
        assert_eq!(rec2.outcome, LocalePrefRecoveryOutcome::RestoredPrevious);
        assert_eq!(rec2.verified_digest_hex, rec1.verified_digest_hex);
    }
}
